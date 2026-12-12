"""Asks devices for their own name and model, for those that DNS knows nothing about.

NetBIOS (Windows, NAS), mDNS (printers, Apple, Chromecast) and SSDP (TVs, routers, media
players). Only private addresses are asked, and everything received is treated as untrusted.
"""

import concurrent.futures
import http.client
import ipaddress
import re
import select
import socket
import struct
import time
from urllib.parse import urlsplit

import dns_client
import npcap
from cctv.models import clean_text
from cctv.xml_util import parse_xml, texts

MDNS_GROUP, MDNS_PORT = "224.0.0.251", 5353
SSDP_GROUP, SSDP_PORT = "239.255.255.250", 1900
NETBIOS_PORT = 137
LISTEN_SECONDS = 3.5
SEND_TIMES = (0.0, 1.2)
DESCRIPTION_LIMIT = 128 * 1024

MDNS_SERVICES = (
    "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp",
    "_device-info._tcp", "_hap._tcp", "_sonos._tcp", "_workstation._tcp", "_smb._tcp", "_http._tcp",
)
_SSDP_SEARCH = (
    f'M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nMAN: "ssdp:discover"\r\nMX: 2\r\n'
    "ST: upnp:rootdevice\r\n\r\n"
).encode("ascii")
# "Node status" request for the name "*"
_NETBIOS_QUERY = struct.pack("!6H", 0x4E54, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack("!HH", 33, 1)


# -------------------------------------------------------------------- parsing

def parse_netbios(data):
    """Computer name from a node status reply, or ''."""
    start = 12 + 34 + 10  # header, name, then type, class, TTL and length
    if len(data) <= start or struct.unpack("!H", data[46:48])[0] != 33:
        return ""
    for index in range(data[start]):
        entry = data[start + 1 + index * 18:start + 19 + index * 18]
        if len(entry) < 18:
            break
        is_group = entry[16] & 0x80
        if entry[15] == 0 and not is_group:
            return clean_text(entry[:15].decode("ascii", "replace"), 60)
    return ""


def _useful_name(name):
    """'' for generated names such as 'a1b2c3d4-…' or a bare MAC address."""
    name = clean_text(name, 60)
    compact = re.sub(r"[-_:. ]", "", name)
    return "" if len(compact) >= 12 and re.fullmatch(r"[0-9a-fA-F]+", compact) else name


def parse_mdns(data):
    """{"name", "model"} from an mDNS reply; either can be missing."""
    message = dns_client.parse_message(data)
    if message is None or not message.response:
        return {}
    names, host_names, models = [], [], []
    for record in message.records:
        if record.kind == "TXT":
            values = dict(text.split("=", 1) for text in record.texts if "=" in text)
            values = {key.lower(): value for key, value in values.items()}
            if values.get("md") == "Google Cast Group":  # several speakers, not this device
                continue
            names.append(values.get("fn", ""))  # Chromecast: the name its owner gave it
            # Printers, Chromecast, then Apple
            models.append(next((values[key] for key in ("ty", "usb_mdl", "md", "model", "am") if values.get(key)), ""))
        elif record.kind == "SRV":
            host_names.append(record.value.split(" ", 3)[-1])
        elif record.kind == "PTR" and record.name.lower().endswith("in-addr.arpa"):
            host_names.append(record.value)
        elif record.kind in ("A", "AAAA"):
            host_names.append(record.name)
    host_names = [re.sub(r"\.local\.?$", "", name, flags=re.IGNORECASE) for name in host_names]
    name = next(filter(None, map(_useful_name, [*names, *host_names])), "")
    model = next((clean_text(model, 60) for model in models if model.strip()), "")
    return {key: value for key, value in (("name", name), ("model", model)) if value}


def ssdp_location(data, sender):
    """(port, path) of a device's description, only if it is on the device that replied."""
    match = re.search(rb"^LOCATION:[ \t]*(\S+)", data[:4096], re.IGNORECASE | re.MULTILINE)
    if not match:
        return None
    try:
        url = urlsplit(match.group(1).decode("ascii"))
        port = url.port or 80
    except ValueError:
        return None
    if url.scheme != "http" or url.hostname != sender:
        return None
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    return None if re.search(r"[\x00-\x20\x7f]", path) else (port, path)


def parse_description(data, ip):
    root = parse_xml(data)
    if root is None:
        return {}
    found = texts(root)  # the first of each tag is the main device's
    name = _useful_name(found.get("friendlyName", ""))
    # "192.168.1.20 - Sonos Play:1"
    name = re.sub(rf"^{re.escape(ip)}\s*-?\s*|\s*[\[(]?{re.escape(ip)}[\])]?$", "", name)
    model, number = clean_text(found.get("modelName", ""), 60), clean_text(found.get("modelNumber", ""), 30)
    if number and number.lower() not in model.lower() and not re.fullmatch(r"[\d.]{1,4}", number):
        model = f"{model} {number}".strip()
    return {key: value for key, value in (("name", name), ("model", model)) if value}


def _read_description(ip, location):
    port, path = location
    connection = http.client.HTTPConnection(ip, port, timeout=2)
    try:
        connection.request("GET", path, headers={"User-Agent": "NetworkToolkit"})
        response = connection.getresponse()  # redirects are not followed
        return parse_description(response.read(DESCRIPTION_LIMIT), ip) if response.status == 200 else {}
    except (OSError, http.client.HTTPException):
        return {}
    finally:
        connection.close()


# ------------------------------------------------------------------ searching

def can_ask(ip):
    address = ipaddress.IPv4Address(ip)
    return address.is_private and not address.is_loopback


def _open_sockets(ips):
    """[(socket, addresses to ask with it, is on their network)]: one per adapter sharing a
    network with the devices, plus one for devices behind a router or VPN."""
    remaining, sockets = set(ips), []
    for adapter in npcap.adapters():
        if not adapter.connected:
            continue
        for address in adapter.addresses:
            local = {ip for ip in remaining if ipaddress.IPv4Address(ip) in address.network}
            if not local:
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.bind((str(address.ip), 0))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, address.ip.packed)
            except OSError:  # an adapter that isn't connected
                sock.close()
                continue
            remaining -= local
            sockets.append((sock, sorted(local), True))
    if remaining:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("", 0))
        sockets.append((sock, sorted(remaining), False))
    for sock, _, _ in sockets:
        sock.setblocking(False)
    return sockets


def _send(sock, packet, target):
    try:
        sock.sendto(packet, target)
    except OSError:
        pass


def _ask(sock, ips, is_local, stopped):
    if is_local:
        for service in MDNS_SERVICES:
            _send(sock, dns_client.build_query(f"{service}.local", "PTR", recursive=False), (MDNS_GROUP, MDNS_PORT))
        _send(sock, _SSDP_SEARCH, (SSDP_GROUP, SSDP_PORT))
    for ip in ips:
        if stopped():
            return
        _send(sock, _NETBIOS_QUERY, (ip, NETBIOS_PORT))
        reverse = ipaddress.IPv4Address(ip).reverse_pointer
        _send(sock, dns_client.build_query(reverse, "PTR", recursive=False), (ip, MDNS_PORT))
        _send(sock, _SSDP_SEARCH, (ip, SSDP_PORT))
        time.sleep(0.002)  # paces the burst


def find_names(ips, stopped=lambda: False):
    """{ip: (name, model)} for the devices that say something about themselves."""
    wanted = {ip for ip in ips if can_ask(ip)}
    if not wanted:
        return {}
    netbios, mdns, descriptions = {}, {}, {}
    sockets = _open_sockets(wanted)
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        try:
            started, to_send = time.monotonic(), list(SEND_TIMES)
            while not stopped() and time.monotonic() - started < LISTEN_SECONDS:
                if to_send and time.monotonic() - started >= to_send[0]:
                    to_send.pop(0)
                    for sock, targets, is_local in sockets:
                        _ask(sock, targets, is_local, stopped)
                for sock in select.select([sock for sock, _, _ in sockets], [], [], 0.1)[0]:
                    for _ in range(200):  # bounded, so a chatty device can't hold this up
                        try:
                            data, (sender, port) = sock.recvfrom(65535)
                        except BlockingIOError:
                            break
                        except OSError:
                            continue  # "port unreachable" from a device without that service
                        if sender not in wanted:
                            continue
                        if port == NETBIOS_PORT:
                            netbios[sender] = netbios.get(sender) or parse_netbios(data)
                        elif data[:5].upper() == b"HTTP/":
                            location = ssdp_location(data, sender)
                            if location and sender not in descriptions:
                                descriptions[sender] = pool.submit(_read_description, sender, location)
                        else:
                            known = mdns.setdefault(sender, {})
                            for key, value in parse_mdns(data).items():
                                known.setdefault(key, value)
        finally:
            for sock, _, _ in sockets:
                sock.close()
        described = {ip: future.result() for ip, future in descriptions.items()}

    results = {}
    for ip in wanted:
        upnp, bonjour = described.get(ip, {}), mdns.get(ip, {})
        name = netbios.get(ip) or bonjour.get("name") or upnp.get("name", "")
        model = bonjour.get("model") or upnp.get("model", "")
        if name or model:
            results[ip] = (name, model)
    return results
