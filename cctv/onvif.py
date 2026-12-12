"""ONVIF device search (WS-Discovery, UDP 3702): the only search Uniview and Ajax share."""

import http.client
import uuid
from urllib.parse import unquote, urlsplit

from cctv.models import AJAX, DAHUA, HIKVISION, UNIVIEW, CctvDevice, clean_text, normalize_mac, to_port, valid_ip
from cctv.xml_util import local_name, parse_xml

PORT = 3702
MULTICAST = "239.255.255.250"
SOURCE = "ONVIF"

_PROBE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"'
    ' xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
    ' xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"'
    ' xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
    "<e:Header><w:MessageID>uuid:{id}</w:MessageID>"
    "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>"
    "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>"
    "<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"
)

_DETAILS_REQUEST = (
    '<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
    '<GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>'
)

_BRAND_WORDS = (("dahua", DAHUA), ("hikvision", HIKVISION), ("uniview", UNIVIEW), ("ajax", AJAX))


def search_packet():
    return _PROBE.format(id=uuid.uuid4()).encode("utf-8")


def read_details(ip, port, timeout=3):
    """{"maker", "model", "serial", "firmware"} from a device that tells anyone who asks,
    as Ajax cameras do.

    No login is sent, so a device that wants one just says no: {}. Ajax cameras
    don't answer the matching question about their network, so their MAC can't be read.
    """
    connection = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        connection.request(
            "POST", "/onvif/device_service", _DETAILS_REQUEST, {"Content-Type": "application/soap+xml; charset=utf-8"}
        )
        response = connection.getresponse()
        data = response.read(65536) if response.status == 200 else b""
    except (OSError, http.client.HTTPException):
        return {}
    finally:
        connection.close()
    root = parse_xml(data) if data else None
    if root is None:
        return {}
    found = {local_name(element): clean_text(element.text) for element in root.iter()}
    names = {"maker": "Manufacturer", "model": "Model", "serial": "SerialNumber", "firmware": "FirmwareVersion"}
    return {key: found[name] for key, name in names.items() if found.get(name)}


def parse_reply(data, sender_ip=""):
    """A device, possibly without a brand (the caller then goes by its MAC address)."""
    root = parse_xml(data)
    if root is None:
        return None
    match = next((el for el in root.iter() if local_name(el) == "ProbeMatch"), None)
    if match is None:
        return None
    scopes, addresses, endpoint = [], [], ""
    for element in match.iter():
        if local_name(element) == "Address":
            endpoint = endpoint or clean_text(element.text).lower().rsplit("uuid:", 1)[-1]
        elif local_name(element) == "Scopes":
            scopes = (element.text or "").split()
        elif local_name(element) == "XAddrs":
            addresses = (element.text or "").split()

    if not any(scope.lower().startswith("onvif://") for scope in scopes):
        return None  # printers and PCs use the same search for other things

    scope_values = {}
    for scope in scopes:
        parts = urlsplit(scope).path.strip("/").split("/", 1)
        if len(parts) == 2:
            scope_values.setdefault(parts[0].lower(), unquote(parts[1]))

    http_port = 0
    ip = valid_ip(sender_ip)
    for address in addresses:
        try:
            url = urlsplit(address)
            host, port = valid_ip(url.hostname), url.port
        except ValueError:
            continue
        if host and (not ip or host == ip):
            ip = host
            http_port = to_port(port or (443 if url.scheme == "https" else 80))
            break
    if not ip:
        return None

    def scope(*names):
        return next((scope_values[key] for key in names if scope_values.get(key)), "")

    name = clean_text(scope("name"))
    searchable = f"{name} {scope_values.get('manufacturer', '')}".lower()
    brand = next((brand for word, brand in _BRAND_WORDS if word in searchable), "")
    return CctvDevice(
        brand=brand,
        maker="" if brand else clean_text(scope("manufacturer"), 40),
        ip=ip,
        # Not part of ONVIF, so each maker has its own names, or none. "macaddr", "serial"
        # and "version" are Uniview's; the rest are allowed for but not seen on a device.
        mac=normalize_mac(scope("macaddr", "mac", "macaddress")),
        serial=clean_text(scope("serial", "serialnumber")),
        firmware=clean_text(scope("version", "firmware")),
        endpoint=endpoint,
        # The "name" is usually just the maker; that isn't worth showing as a device name.
        name="" if brand and name.lower() == brand.lower() else name,
        model=clean_text(scope("hardware")),
        http_port=http_port,
        sources={SOURCE},
    )
