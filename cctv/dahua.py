"""Dahua device search ("DHIP", UDP 37810).

Packet: 32-byte header, then JSON. Checked against an IPC-HDW3549TM (firmware 2.800).
"""

import json
import struct

from cctv.models import (
    DAHUA, NEEDS_SETUP, READY, UNKNOWN, CctvDevice, clean_text, normalize_mac, to_port, valid_ip,
)

PORT = 37810
MULTICAST = "239.255.255.251"
SOURCE = "Dahua search"

_HEADER = struct.Struct("<I4sIIIIII")


def build_packet(message):
    body = json.dumps(message, separators=(",", ":")).encode("utf-8")
    return _HEADER.pack(0x20, b"DHIP", 0, 0, len(body), 0, len(body), 0) + body


def search_packet():
    return build_packet({"method": "DHDiscover.search", "params": {"mac": "", "uni": 1}})


def parse_packet(data):
    """The JSON message in a DHIP packet, or None."""
    if len(data) < _HEADER.size or data[4:8] != b"DHIP":
        return None
    length = struct.unpack_from("<I", data, 16)[0]
    body = data[_HEADER.size:_HEADER.size + length]
    if len(body) < length:
        return None
    try:
        message = json.loads(body.rstrip(b"\x00\n ").decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None
    return message if isinstance(message, dict) else None


def parse_reply(data, sender_ip=""):
    message = parse_packet(data)
    if not message or message.get("method") != "client.notifyDevInfo":
        return None
    params = message.get("params")
    info = params.get("deviceInfo") if isinstance(params, dict) else None
    if not isinstance(info, dict):
        return None
    ipv4 = info.get("IPv4Address")
    ipv4 = ipv4 if isinstance(ipv4, dict) else {}
    mac = normalize_mac(message.get("mac"))
    ip = valid_ip(ipv4.get("IPAddress")) or valid_ip(sender_ip)
    if not (mac or ip):
        return None

    # The low two bits of Init: 0 = too old to have a set-up step, 1 = not set up, 2 = set up.
    init = info.get("Init")
    setup = UNKNOWN
    if isinstance(init, int):
        setup = {0: READY, 1: NEEDS_SETUP, 2: READY}.get(init & 3, UNKNOWN)
    dhcp = ipv4.get("DhcpEnable")
    return CctvDevice(
        brand=DAHUA,
        ip=ip,
        mac=mac,
        name=clean_text(info.get("MachineName")),
        model=clean_text(info.get("DeviceType")),
        device_class=clean_text(info.get("DeviceClass")),
        serial=clean_text(info.get("SerialNo")),
        firmware=clean_text(info.get("Version")),
        mask=valid_ip(ipv4.get("SubnetMask")),
        gateway=valid_ip(ipv4.get("DefaultGateway")),
        dhcp=dhcp if isinstance(dhcp, bool) else None,
        http_port=to_port(info.get("HttpPort")),
        device_port=to_port(info.get("Port")),
        setup=setup,
        sources={SOURCE},
    )
