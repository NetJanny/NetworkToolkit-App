"""Finds the DHCP servers on a network by asking for an address, without ever accepting one."""

import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

import npcap
from cctv.models import clean_text

# Offers come from port 67. "vlan" because some Wi-Fi adapters add a tag.
CAPTURE_FILTER = "(udp src port 67) or (vlan and udp src port 67)"
LISTEN_SECONDS = 6.0
SEND_TIMES = (0.0, 2.5)
_COOKIE = b"\x63\x82\x53\x63"
_OFFER = 2


@dataclass
class Offer:
    server: str
    mac: str
    fields: list = field(default_factory=list)  # (name, value) to show, in order
    address: str = ""  # the one offered
    network: ipaddress.IPv4Network | None = None  # None: no usable mask was given
    fixed: tuple = ()  # addresses of the routers and servers it names, itself included


def _checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_frame(source_mac, target_mac, source_ip, target_ip, source_port, target_port, payload):
    """Ethernet frame with one UDP packet."""
    source, target = socket.inet_aton(source_ip), socket.inet_aton(target_ip)
    length = 8 + len(payload)
    udp = struct.pack("!4H", source_port, target_port, length, 0) + payload
    checksum = _checksum(source + target + struct.pack("!BBH", 0, 17, length) + udp) or 0xFFFF
    udp = udp[:6] + struct.pack("!H", checksum) + udp[8:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length, secrets.randbelow(65536), 0, 64, 17, 0, source, target)
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return target_mac + source_mac + b"\x08\x00" + header + udp


def build_discover(mac, transaction):
    """Ethernet frame asking every DHCP server for an offer."""
    # 0x8000: please answer by broadcast
    bootp = struct.pack("!BBBB4sHH", 1, 1, 6, 0, transaction, 0, 0x8000)
    bootp += b"\x00" * 16 + mac.ljust(16, b"\x00") + b"\x00" * 192
    wanted = bytes([1, 3, 6, 15, 42, 43, 51, 54, 66, 67])
    # The same client identifier as Windows sends, so that a server sees this PC and not a new device.
    options = b"\x35\x01\x01" + b"\x3d\x07\x01" + mac + bytes([55, len(wanted)]) + wanted + b"\xff"
    payload = (bootp + _COOKIE + options).ljust(300, b"\x00")
    return build_frame(mac, npcap.BROADCAST, "0.0.0.0", "255.255.255.255", 68, 67, payload)


def _options(data):
    found, offset = {}, 0
    while offset < len(data) and data[offset] != 255:
        if data[offset] == 0:
            offset += 1
            continue
        if offset + 2 > len(data):
            break
        code, length = data[offset], data[offset + 1]
        value = data[offset + 2:offset + 2 + length]
        if len(value) < length:
            break
        found[code] = found.get(code, b"") + value  # long options are sent in parts
        offset += 2 + length
    return found


def _addresses(data):
    return ", ".join(socket.inet_ntoa(data[i:i + 4]) for i in range(0, len(data) - 3, 4))


def _duration(data):
    if len(data) != 4:
        return ""
    seconds = struct.unpack("!I", data)[0]
    if seconds == 0xFFFFFFFF:
        return "Never expires"
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            count = round(seconds / size, 1)
            return f"{count:g} {unit}{'' if count == 1 else 's'}"
    return f"{seconds} seconds"


def parse_offer(frame, transaction):
    """Ethernet frame -> Offer, or None if it isn't an offer for this transaction."""
    body = frame[12:]
    if body[:2] == b"\x81\x00":  # VLAN tag
        body = body[4:]
    packet = body[2:]
    if body[:2] != b"\x08\x00" or len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    bootp = packet[(packet[0] & 0x0F) * 4 + 8:]
    if len(bootp) < 240 or bootp[0] != 2 or bootp[4:8] != transaction or bootp[236:240] != _COOKIE:
        return None
    options = _options(bootp[240:])
    if options.get(53) != bytes([_OFFER]):
        return None
    relay = socket.inet_ntoa(bootp[24:28])
    mask = _addresses(options.get(1, b"")[:4])
    address = socket.inet_ntoa(bootp[16:20])
    try:
        network = ipaddress.IPv4Network(f"{address}/{mask}", strict=False) if mask else None
    except ValueError:
        network = None
    prefix = f" (/{network.prefixlen})" if network else ""

    def text(code):
        return clean_text(options.get(code, b"").rstrip(b"\x00").decode("utf-8", "replace"))

    fields = [
        ("Relayed by", "" if relay == "0.0.0.0" else relay),
        ("Offered address", address),
        ("Subnet mask", mask + prefix),
        ("Gateway", _addresses(options.get(3, b"")) or "None given"),
        ("DNS servers", _addresses(options.get(6, b"")) or "None given"),
        ("Lease time", _duration(options.get(51, b""))),
        ("Domain", text(15)),
        ("Time servers", _addresses(options.get(42, b""))),
        ("Boot server", text(66)),
        ("Boot file", text(67)),
        ("Vendor options (43)", options.get(43, b"").hex(" ")),
    ]
    server = _addresses(options.get(54, b"")[:4]) or socket.inet_ntoa(packet[12:16])
    fixed = {server}
    for code in (3, 6, 42):
        fixed.update(filter(None, _addresses(options.get(code, b"")).split(", ")))
    return Offer(server, frame[6:12].hex(":").upper(), [(name, value) for name, value in fields if value],
                 address, network, tuple(sorted(fixed)))


def find_servers(adapter_names, on_offer, stopped=lambda: False):
    """Calls on_offer(adapter name, Offer) once per server. Returns the adapters' error texts."""
    captures, errors, seen = {}, [], set()
    try:
        available = npcap.adapters()
        for name in adapter_names:
            try:
                adapter = npcap.find_adapter(name, available)
                if not adapter.mac:
                    raise npcap.NpcapError(f"{name} has no MAC address")
                captures[name] = (npcap.Capture(adapter, CAPTURE_FILTER), adapter.mac, secrets.token_bytes(4))
            except npcap.NpcapError as exc:
                errors.append(str(exc))
        started, to_send = time.monotonic(), list(SEND_TIMES)
        while captures and not stopped():
            elapsed = time.monotonic() - started
            if elapsed >= LISTEN_SECONDS:
                break
            send = bool(to_send) and elapsed >= to_send[0]
            if send:
                to_send.pop(0)
            for name, (capture, mac, transaction) in list(captures.items()):
                try:
                    if send:
                        capture.send(build_discover(mac, transaction))
                    frames = [frame for frame in capture.frames(0.1) if frame]
                except npcap.NpcapError as exc:
                    errors.append(f"{name}: {exc}")
                    captures.pop(name)[0].close()
                    continue
                for frame in frames:
                    offer = parse_offer(frame, transaction)
                    if offer and (name, offer.server, offer.mac) not in seen:
                        seen.add((name, offer.server, offer.mac))
                        on_offer(name, offer)
    finally:
        for capture, _mac, _transaction in captures.values():
            capture.close()
    return errors
