"""Hikvision device search ("SADP", XML over UDP 37020).

Address and port confirmed from HiTools Delivery's own log. The reply fields follow
published descriptions of the protocol and have NOT been checked against a real device.
"""

import uuid

from cctv.models import (
    HIKVISION, NEEDS_SETUP, READY, UNKNOWN, CctvDevice, clean_text, normalize_mac, to_port, valid_ip,
)
from cctv.xml_util import local_name, parse_xml, texts

PORT = 37020
MULTICAST = "239.255.255.250"
SOURCE = "Hikvision search"


def search_packet():
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        f"<Probe><Uuid>{str(uuid.uuid4()).upper()}</Uuid><Types>inquiry</Types></Probe>"
    ).encode("utf-8")


def _flag(value):
    return {"true": True, "false": False}.get(str(value or "").strip().lower())


def parse_reply(data, sender_ip=""):
    root = parse_xml(data)
    # Other PCs running SADP send <Probe> to the same group: only <ProbeMatch> is a device.
    if root is None or local_name(root) != "ProbeMatch":
        return None
    info = texts(root)
    mac = normalize_mac(info.get("MAC"))
    ip = valid_ip(info.get("IPv4Address")) or valid_ip(sender_ip)
    if not (mac or ip):
        return None
    return CctvDevice(
        brand=HIKVISION,
        ip=ip,
        mac=mac,
        name=clean_text(info.get("DeviceName")),
        model=clean_text(info.get("DeviceDescription") or info.get("DeviceType")),
        serial=clean_text(info.get("DeviceSN")),
        firmware=clean_text(info.get("SoftwareVersion")),
        mask=valid_ip(info.get("IPv4SubnetMask")),
        gateway=valid_ip(info.get("IPv4Gateway")),
        dhcp=_flag(info.get("DHCP")),
        http_port=to_port(info.get("HttpPort")),
        device_port=to_port(info.get("CommandPort")),
        setup={True: READY, False: NEEDS_SETUP}.get(_flag(info.get("Activated")), UNKNOWN),
        sources={SOURCE},
    )
