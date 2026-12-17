"""What the frames reaching this PC say about the network, for the Live Network tab.

On an ordinary switch port this PC hears broadcasts and multicasts: devices announcing themselves
(DHCP, ARP, mDNS, SSDP, NetBIOS, camera and UniFi discovery, LLDP / CDP, IGMP, IPv6 router adverts).
That is enough to list the devices heard, find DHCP servers and the IGMP querier, and spot IP
conflicts, a router whose MAC address changes, and devices scanning the network.

On a mirror (SPAN) port it also hears the traffic between other devices. That is noticed by itself,
and then the conversations, the protocols in use and each device's data are counted too.

Nothing here talks to the network: it only reads frames handed to it.
"""

import ipaddress
import socket
import struct
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field, replace
from datetime import datetime

from cctv.models import clean_text

WARM_UP = 30.0  # seconds before devices heard count as new ones
DEVICE_LIMIT = 4096
CONVERSATION_LIMIT = 20000
EVENT_LIMIT = 2000
CONFLICT_SECONDS = 60.0  # two MACs claiming one address within this long is a conflict
SCAN_SECONDS, SCAN_ADDRESSES = 10.0, 64  # asking for this many addresses this fast is a scan
DHCP_RETRIES, DHCP_SECONDS = 4, 60.0  # DHCP discovers from one device, unanswered, in this long
QUERIER_WAIT = 130.0  # IGMP queriers ask every 125 seconds by default
MIRROR_FRAMES, MIRROR_PAIRS, MIRROR_SECONDS = 50, 3, 5  # traffic between others that means a mirror port
MIRROR_HOLD = 30  # seconds of quiet before going back to "standard port"
REPEAT_SECONDS = 300.0  # the same event isn't repeated sooner than this

_COOKIE = b"\x63\x82\x53\x63"

SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 123: "NTP", 135: "Windows RPC", 137: "NetBIOS", 138: "NetBIOS",
    139: "SMB", 143: "IMAP", 161: "SNMP", 162: "SNMP trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    500: "IPsec", 514: "Syslog", 515: "Printing (LPD)", 554: "RTSP (video)", 587: "SMTP", 631: "Printing (IPP)",
    636: "LDAPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server",
    1883: "MQTT", 1900: "SSDP", 1935: "RTMP (video)", 3306: "MySQL", 3389: "Remote Desktop", 3478: "STUN",
    3702: "ONVIF discovery", 4500: "IPsec NAT-T", 5060: "SIP (phones)", 5061: "SIP TLS (phones)",
    5353: "mDNS", 5355: "LLMNR", 5900: "VNC", 8000: "Hikvision SDK", 8008: "Chromecast", 8009: "Chromecast",
    8080: "HTTP (8080)", 8443: "HTTPS (8443)", 8843: "UniFi portal", 8883: "MQTT TLS", 9100: "Printing (raw)",
    10001: "UniFi discovery", 37020: "Hikvision SADP", 37777: "Dahua", 37778: "Dahua", 37810: "Dahua discovery",
    51820: "WireGuard",
}
IP_PROTOCOLS = {1: "ICMP (ping)", 2: "IGMP", 47: "GRE", 50: "IPsec ESP", 89: "OSPF", 112: "VRRP"}
ETHERTYPES = {0x0806: "ARP", 0x86DD: "IPv6", 0x88CC: "LLDP", 0x8100: "VLAN", 0x888E: "802.1X",
              0x8863: "PPPoE", 0x8864: "PPPoE", 0x88B5: "Loop test"}


def mac_text(data):
    return data.hex(":").upper()


# ----------------------------------------------------------------------- frames

@dataclass
class Packet:
    """The parts of one frame this module looks at."""
    source: str
    target: str
    ethertype: int
    length: int
    vlan: int | None = None
    ip_source: str = ""
    ip_target: str = ""
    protocol: int = 0  # IP protocol (or IPv6 next header)
    source_port: int = 0
    target_port: int = 0
    payload: bytes = b""  # after the UDP / TCP header; for other IP protocols, after the IP header
    ipv6: bool = False
    body: bytes = b""  # after the Ethernet (and VLAN) header


def dissect(raw):
    """A Packet, or None if the frame is too short."""
    if len(raw) < 14:
        return None
    ethertype, body, vlan = int.from_bytes(raw[12:14], "big"), raw[14:], None
    if ethertype == 0x8100 and len(body) >= 4:
        vlan = int.from_bytes(body[:2], "big") & 0x0FFF
        ethertype, body = int.from_bytes(body[2:4], "big"), body[4:]
    packet = Packet(mac_text(raw[6:12]), mac_text(raw[:6]), ethertype, len(raw), vlan, body=body)
    if ethertype == 0x0800 and len(body) >= 20 and body[0] >> 4 == 4:
        header = (body[0] & 0x0F) * 4
        total = int.from_bytes(body[2:4], "big")
        packet.ip_source, packet.ip_target = socket.inet_ntoa(body[12:16]), socket.inet_ntoa(body[16:20])
        packet.protocol = body[9]
        data = body[header:total] if header <= total <= len(body) else body[header:]
        first_fragment = int.from_bytes(body[6:8], "big") & 0x1FFF == 0
        _transport(packet, data if first_fragment else b"", first_fragment)
    elif ethertype == 0x86DD and len(body) >= 40:
        packet.ipv6 = True
        packet.ip_source = socket.inet_ntop(socket.AF_INET6, body[8:24])
        packet.ip_target = socket.inet_ntop(socket.AF_INET6, body[24:40])
        packet.protocol = body[6]
        _transport(packet, body[40:], True)
    return packet


def _transport(packet, data, ports_known):
    if packet.protocol in (6, 17) and ports_known and len(data) >= 4:
        packet.source_port = int.from_bytes(data[0:2], "big")
        packet.target_port = int.from_bytes(data[2:4], "big")
        offset = 8 if packet.protocol == 17 else ((data[12] >> 4) * 4 if len(data) > 12 else len(data))
        packet.payload = data[offset:]
    else:
        packet.payload = data


def service(packet):
    """What a frame is, in words: "HTTPS", "TCP 8081", "ARP"…"""
    if packet.protocol in (6, 17) and (packet.source_port or packet.target_port):
        name = "TCP" if packet.protocol == 6 else "UDP"
        ports = sorted((packet.source_port, packet.target_port))
        for port in ports:
            if port in SERVICES:
                return SERVICES[port]
        return f"{name} {ports[0]}" if ports[0] < 49152 else f"{name} (high ports)"
    if packet.ip_source:
        if packet.ipv6 and packet.protocol == 58:
            return "ICMPv6"
        return IP_PROTOCOLS.get(packet.protocol, f"IP protocol {packet.protocol}")
    if packet.ethertype < 0x0600:
        if packet.body[:8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            return "CDP"
        if packet.body[:3] == b"\x42\x42\x03":
            return "Spanning Tree"
        return "802.3 / LLC"
    return ETHERTYPES.get(packet.ethertype, f"EtherType 0x{packet.ethertype:04X}")


def netbios_name(payload):
    """The computer name a NetBIOS name registration announces, or ''."""
    if len(payload) < 12 + 34:
        return ""
    opcode = (int.from_bytes(payload[2:4], "big") >> 11) & 0x0F
    if opcode not in (5, 8, 9) or payload[12] != 32:  # registration or refresh, with a 32-letter name
        return ""
    encoded = payload[13:45]
    try:
        raw = bytes(((encoded[i] - 65) << 4) | (encoded[i + 1] - 65) for i in range(0, 32, 2))
    except ValueError:
        return ""
    if raw[15] != 0x00:  # 0x00: the workstation's own name, not a group or service
        return ""
    return clean_text(raw[:15].decode("ascii", "replace").strip(), 60)


def ssdp_fields(payload):
    """{header: value} of an SSDP announcement, upper-case headers."""
    fields = {}
    for line in payload[:4096].split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            fields[name.strip().upper().decode("ascii", "replace")] = clean_text(value.decode("utf-8", "replace"), 120)
    return fields


def _ssdp_kind(fields):
    text = (fields.get("NT", "") + " " + fields.get("ST", "") + " " + fields.get("USN", "")).lower()
    for word, kind in (("internetgatewaydevice", "Router"), ("mediarenderer", "Media player"),
                       ("printer", "Printer"), ("networkvideotransmitter", "Camera"), ("dial", "Media player"),
                       ("mediaserver", "Media server"), ("sonos", "Speaker")):
        if word in text:
            return kind
    return ""


# ------------------------------------------------------------------------- what was heard

@dataclass
class Device:
    mac: str
    ip: str = ""
    name: str = ""
    model: str = ""
    kind: str = ""  # Camera, Printer, Switch, DHCP server…
    detail: str = ""  # firmware, DHCP vendor class, SSDP server…
    heard: Counter = field(default_factory=Counter)  # how it was heard: "ARP", "mDNS"…
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    frames: int = 0
    sent: int = 0  # bytes, from a mirror port
    received: int = 0
    rate: float = 0.0  # bytes a second sent and received, in the last second
    _interval: int = 0
    _last: float = 0.0  # clock time last heard

    def label(self):
        return self.name or self.ip or self.mac


@dataclass
class Conversation:
    a: str  # IP address (or MAC address, for other traffic), the lower one first
    b: str
    service: str
    frames: int = 0
    bytes: int = 0
    rate: float = 0.0  # bytes a second, in the last second
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    _interval: int = 0
    _last: float = 0.0


@dataclass
class Event:
    when: datetime
    color: str  # error, warning, online or muted
    text: str


@dataclass
class Tile:
    title: str
    color: str
    text: str
    tip: str = ""


@dataclass
class InsightSnapshot:
    mirror: bool
    foreign_frames: float  # a second, between other devices
    foreign_bits: float  # bits a second, between other devices
    devices: list
    conversations: list  # the busiest, most first
    protocols: list  # (service, frames, bytes, bytes a second), most first
    events: list  # new since the last snapshot
    dhcp_servers: dict  # IP -> MAC ("" if only named in a request)
    querier: tuple | None  # (IP, MAC) of the IGMP querier
    groups: int  # multicast groups devices joined
    ipv6_routers: dict  # MAC -> (link-local IP, prefixes)
    neighbours: dict  # MAC -> (protocol, {field: value}) from LLDP / CDP
    router_macs: list  # MACs seen answering for the router's address, first first
    conflicts: dict  # IP -> MACs, current
    findings: list  # traffic_watch.Finding


# What a device is, from the name, model and description it announces. First match wins.
_ROLE_TEXT = (
    ("Access point", r"^(UAP|U6|U7|UAL|UAE|UACC|UK-ULTRA|UWB)|\bUAP-|UNIFI AP|ACCESS POINT|\bAIR-C?AP|\bC9\d{2}0AXI|"
                     r"\bAP\d{3}|\bAP-\d{3}|\bEAP\d{3}|\bWAP\d{3}|RUCKUS R\d|\bMR\d{2}\b|CAP\s?AC|\bOMADA EAP"),
    ("Gateway", r"^(UDM|UXG|USG|UCG|UDR|UDW|UX\b|EFG)|\bDREAM (MACHINE|ROUTER)|GATEWAY|FORTIGATE|SONICWALL|"
                r"MIKROTIK|DRAYTEK|VIGOR|PFSENSE|\bISR\d"),
    ("IP phone", r"PHONE|YEALINK|POLYCOM|GRANDSTREAM|\bSNOM|AVAYA|\bCP-\d{4}|\bSIP-T"),
    ("NVR", r"^UNVR|\bNVR\b"),
    ("Camera", r"^UVC|CAMERA"),
    ("Controller", r"^UCK|CLOUD ?KEY"),
)
_SWITCH_TEXT = (r"^(USW|US-\d|US\d|USL|USM)|SWITCH|CATALYST|\bWS-C\d|\bC9[23]00|PROCURVE|\bGS\d{3}|\bTL-SG|"
                r"\bDGS-|\bEX\d{4}|\bPFS\d|^NSW|\bSG\d{3}|\bCBS\d{3}")
# LLDP / CDP capabilities, in the order they decide: an access point also bridges, a gateway also switches.
_ROLE_CAPABILITIES = (("Wi-Fi AP", "Access point"), ("Phone", "IP phone"), ("Switch", "Switch"),
                      ("Router", "Router"), ("Bridge", "Switch"), ("Repeater", "Repeater"), ("Station", "Device"),
                      ("Host", "Device"))
# Kinds a better-informed one may replace.
_GENERIC_KINDS = ("", "UniFi", "Switch", "Network device", "IPv6 router", "Device", "Router")


def device_role(name="", model="", description="", capabilities=""):
    """"Access point", "Switch", "Gateway", "IP phone"… from what a device says about itself, or ""."""
    import re

    texts = [text.upper() for text in (model, name, description) if text]
    for role, pattern in _ROLE_TEXT:
        if any(re.search(pattern, text) for text in texts):
            return role
    have = [part.strip() for part in capabilities.replace(",", "/").split("/")]
    for capability, role in _ROLE_CAPABILITIES:
        if capability in have:
            return role
    if any(re.search(_SWITCH_TEXT, text) for text in texts):
        return "Switch"
    return ""


class Insight:
    def __init__(self, own_mac, gateways=(), vendor_of=None, clock=time.monotonic, now=datetime.now):
        """own_mac: MAC text of this PC. gateways: the router addresses this PC uses."""
        self._own = own_mac
        self._gateways = set(gateways)
        self._vendor_of = vendor_of or (lambda mac: "")
        self._clock = clock
        self._now = now
        self.started = self._last = clock()
        self.devices = {}
        self.conversations = {}
        self.protocols = {}  # service -> [frames, bytes, bytes this interval]
        self.events = []
        self._new_events = []
        self._arrived = []
        self._said = {}  # event key -> clock time last said
        self._ip_owners = {}  # IP -> {MAC: clock time}
        self.conflicts = {}
        self.router_macs = []
        self._asked = {}  # MAC -> deque of (clock time, target IP)
        self._discovers = {}  # MAC -> deque of clock times
        self._answered = {}  # MAC -> clock time of its last DHCP ack
        self.dhcp_servers = {}
        self.querier = None
        self._querier_at = None
        self.groups = set()
        self.ipv6_routers = {}
        self.neighbours = {}
        self._foreign = deque(maxlen=MIRROR_SECONDS)  # (frames, distinct pairs) a second
        self._interval_frames = 0
        self._interval_bytes = 0
        self._pairs = set()
        self.mirror = False
        self._quiet = 0

    # -- helpers -----------------------------------------------------------------

    def _event(self, color, text, key=None):
        now = self._clock()
        key = key or text
        if key in self._said and now - self._said[key] < REPEAT_SECONDS:
            return
        self._said[key] = now
        event = Event(self._now(), color, text)
        self.events.append(event)
        self._new_events.append(event)
        if len(self.events) > EVENT_LIMIT:
            del self.events[:len(self.events) - EVENT_LIMIT]

    def describe(self, mac, ip=""):
        device = self.devices.get(mac)
        name = device.name if device else ""
        ip = ip or (device.ip if device else "")
        vendor = self._vendor_of(mac)
        vendor = "" if not vendor or vendor == "Unknown" else vendor
        parts = [part for part in (name, ip) if part]
        extra = ", ".join(part for part in (vendor, mac) if part)
        return f"{' '.join(parts)} ({extra})" if parts else extra

    def _device(self, mac, via=None):
        device = self.devices.get(mac)
        now = self._clock()
        if device is None:
            if len(self.devices) >= DEVICE_LIMIT or mac == self._own:
                return None
            device = self.devices[mac] = Device(mac, first_seen=self._now())
            if now - self.started >= WARM_UP:
                self._arrived.append(mac)  # said at the end of the second, once its address is known
        device.last_seen = self._now()
        device._last = now
        device.frames += 1
        if via:
            device.heard[via] += 1
        return device

    def _set(self, device, name="", model="", kind="", detail=""):
        if device is None:
            return
        if name and not device.name:
            device.name = name
        if model and not device.model:
            device.model = model
        if kind and not device.kind:
            device.kind = kind
        if detail and not device.detail:
            device.detail = detail

    # -- frames ------------------------------------------------------------------

    def heard(self, raw, packet=None):
        """A broadcast or multicast frame from another device."""
        packet = packet or dissect(raw)
        if packet is None or packet.source == self._own:
            return
        device = self._device(packet.source, service(packet))
        if device is None:
            return
        if packet.ip_source and not packet.ipv6 and packet.ip_source != "0.0.0.0" and not device.ip:
            device.ip = packet.ip_source
        self._read(raw, packet, device)

    def passing(self, raw, packet=None):
        """A unicast frame between two other devices (a mirror port, or a switch flooding)."""
        packet = packet or dissect(raw)
        if packet is None:
            return
        self._interval_frames += 1
        self._interval_bytes += packet.length
        if len(self._pairs) < 1000:
            self._pairs.add((packet.source, packet.target))
        now = self._clock()
        source, target = self._device(packet.source), self.devices.get(packet.target)
        if target is None:
            target = self._device(packet.target)
        for device, sent in ((source, True), (target, False)):
            if device is None:
                continue
            device._interval += packet.length
            if sent:
                device.sent += packet.length
            else:
                device.received += packet.length
        if source is not None and packet.ip_source and not packet.ipv6 and not source.ip:
            if _is_local(packet.ip_source):
                source.ip = packet.ip_source
        name = service(packet)
        counts = self.protocols.setdefault(name, [0, 0, 0])
        counts[0] += 1
        counts[1] += packet.length
        counts[2] += packet.length
        if packet.ip_source:
            a, b = sorted((packet.ip_source, packet.ip_target))
        else:
            a, b = sorted((packet.source, packet.target))
        key = (a, b, name)
        talk = self.conversations.get(key)
        if talk is None:
            if len(self.conversations) >= CONVERSATION_LIMIT:
                self._prune_conversations()
            talk = self.conversations[key] = Conversation(a, b, name, first_seen=self._now())
        talk.frames += 1
        talk.bytes += packet.length
        talk._interval += packet.length
        talk._last = now
        talk.last_seen = self._now()
        if source is not None:
            self._read(raw, packet, source)

    def _prune_conversations(self):
        keep = sorted(self.conversations.items(), key=lambda item: item[1]._last, reverse=True)
        self.conversations = dict(keep[:CONVERSATION_LIMIT * 3 // 4])

    def _read(self, raw, packet, device):
        """What the frame says about its sender and the network."""
        if packet.ethertype == 0x0806:
            self._arp(packet)
        elif packet.ethertype == 0x88CC or (packet.ethertype <= 1500  # 802.3 length, then the CDP header
                                            and packet.body[:8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00"):
            self._neighbour(raw, device)
        elif packet.ipv6:
            if packet.protocol == 58 and packet.payload[:1] == b"\x86":
                self._router_advert(packet, device)
        elif packet.protocol == 2:
            self._igmp(packet, device)
        elif packet.protocol == 17:
            ports = (packet.source_port, packet.target_port)
            payload = packet.payload
            try:
                if 67 in ports or 68 in ports:
                    self._dhcp(packet, payload)
                elif 5353 in ports:
                    self._mdns(payload, device)
                elif 1900 in ports:
                    self._ssdp(payload, device)
                elif 137 in ports:
                    self._set(device, name=netbios_name(payload))
                elif 37020 in ports or 37810 in ports:
                    self._camera(payload, packet, device, 37020 in ports)
                elif 10001 in ports:
                    self._unifi(payload, packet, device)
            except Exception:  # a malformed announcement says nothing
                pass

    # -- ARP: addresses, conflicts, the router, scans --------------------------------------------

    def _arp(self, packet):
        body = packet.body
        if len(body) < 28:
            return
        operation = int.from_bytes(body[6:8], "big")
        sender, sender_ip, target_ip = mac_text(body[8:14]), socket.inet_ntoa(body[14:18]), socket.inet_ntoa(body[24:28])
        if sender == self._own:
            return
        if sender_ip != "0.0.0.0":
            self._owns(sender_ip, sender)
        if operation == 1 and sender_ip != target_ip:
            self._scan_check(sender, target_ip)

    def _owns(self, ip, mac):
        now = self._clock()
        device = self.devices.get(mac) or self._device(mac, "ARP")
        if device is not None:
            device.ip = ip
        owners = self._ip_owners.setdefault(ip, {})
        owners[mac] = now
        for other, seen in list(owners.items()):
            if now - seen > CONFLICT_SECONDS * 2:
                del owners[other]
        active = sorted(other for other, seen in owners.items() if now - seen <= CONFLICT_SECONDS)
        if ip in self._gateways:
            if not self.router_macs:
                self.router_macs.append(mac)
                self._set(device, kind="Router")
            elif mac not in self.router_macs:
                old = self.router_macs[-1]
                self.router_macs.append(mac)
                self._event("error", f"The router's MAC address changed from {old} to {mac} ({ip}): a new router, "
                                     "a failover, or a device pretending to be the router (ARP spoofing).",
                            f"router {mac}")
        if len(active) > 1:
            self.conflicts[ip] = active
            names = " and ".join(self.describe(other, ip) for other in active)
            what = "the router's address" if ip in self._gateways else ip
            self._event("error", f"IP conflict on {what}: used by {names}.", f"conflict {ip} {' '.join(active)}")
        else:
            self.conflicts.pop(ip, None)

    def _scan_check(self, mac, target):
        now = self._clock()
        asked = self._asked.setdefault(mac, deque())
        asked.append((now, target))
        while asked and now - asked[0][0] > SCAN_SECONDS:
            asked.popleft()
        if len(asked) >= SCAN_ADDRESSES:
            count = len({ip for _, ip in asked})
            if count >= SCAN_ADDRESSES:
                self._event("warning", f"{self.describe(mac)} is scanning the network: it asked for {count} "
                                       f"addresses in {SCAN_SECONDS:g} seconds. Fine for a scanner or a monitoring "
                                       "tool; otherwise check the device.", f"scan {mac}")
        if len(self._asked) > DEVICE_LIMIT:
            self._asked.clear()

    # -- DHCP -------------------------------------------------------------------------------------

    def _dhcp(self, packet, bootp):
        if len(bootp) < 240 or bootp[236:240] != _COOKIE:
            return
        from dhcp_discovery import _options

        options = _options(bootp[240:])
        kind = (options.get(53) or b"\x00")[0]
        client = mac_text(bootp[28:34])
        now = self._clock()
        if bootp[0] == 1:  # from a client
            device = self.devices.get(client) or self._device(client, "DHCP")
            hostname = clean_text(options.get(12, b"").decode("utf-8", "replace"), 60)
            vendor = clean_text(options.get(60, b"").decode("utf-8", "replace"), 60)
            self._set(device, name=hostname, detail=f"DHCP: {vendor}" if vendor else "")
            if kind == 1:  # discover
                tries = self._discovers.setdefault(client, deque())
                tries.append(now)
                while tries and now - tries[0] > DHCP_SECONDS:
                    tries.popleft()
                if len(tries) >= DHCP_RETRIES and now - self._answered.get(client, -1e9) > DHCP_SECONDS:
                    self._event("warning", f"{self.describe(client)} isn't getting an address: {len(tries)} DHCP "
                                           "requests in a minute. The DHCP server may be down, out of addresses, "
                                           "or not reach this VLAN.", f"dhcp retry {client}")
            if kind == 3 and len(options.get(54, b"")) >= 4:  # request, naming the server chosen
                self._dhcp_server(socket.inet_ntoa(options[54][:4]), "")
        elif bootp[0] == 2 and kind in (2, 5):  # offer or acknowledgement
            server = socket.inet_ntoa(options[54][:4]) if len(options.get(54, b"")) >= 4 else packet.ip_source
            self._dhcp_server(server, packet.source)
            if kind == 5:
                self._answered[client] = now
                self._discovers.pop(client, None)

    def _dhcp_server(self, ip, mac):
        if not ip or ip == "0.0.0.0":
            return
        known = ip in self.dhcp_servers
        if mac or not known:
            self.dhcp_servers[ip] = mac or self.dhcp_servers.get(ip, "")
        if mac:
            self._set(self.devices.get(mac), kind="DHCP server")
        if known:
            return
        if len(self.dhcp_servers) == 1:
            self._event("online", f"DHCP server: {ip}", f"dhcp server {ip}")
        else:
            others = ", ".join(other for other in self.dhcp_servers if other != ip)
            self._event("error", f"Another DHCP server is handing out addresses: {ip}, as well as {others}. A second "
                                 "server (often a router plugged in the wrong way round) gives devices wrong addresses.",
                        f"dhcp server {ip}")

    # -- names from announcements ---------------------------------------------------------------

    def _mdns(self, payload, device):
        from device_names import parse_mdns

        found = parse_mdns(payload)
        self._set(device, name=found.get("name", ""), model=found.get("model", ""))

    def _ssdp(self, payload, device):
        if not payload.startswith((b"NOTIFY", b"HTTP/1.1 200")):
            return
        fields = ssdp_fields(payload)
        server = fields.get("SERVER", "")
        self._set(device, kind=_ssdp_kind(fields), detail=f"UPnP: {server}" if server else "")

    def _camera(self, payload, packet, device, hikvision):
        from cctv import dahua, device_types, hikvision as hik

        found = (hik if hikvision else dahua).parse_reply(payload, packet.ip_source)
        if found is None:
            return
        try:
            kind = device_types.device_kind(found)
        except Exception:
            kind = "Camera"
        brand = "Hikvision" if hikvision else "Dahua"
        detail = ", ".join(part for part in (f"firmware {found.firmware}" if found.firmware else "",
                                             f"serial {found.serial}" if found.serial else "") if part)
        self._set(device, name=found.name, model=found.model, kind=f"{brand} {kind}".strip(), detail=detail)

    def _unifi(self, payload, packet, device):
        from unifi.discovery import parse_reply

        found = parse_reply(payload, packet.ip_source)
        if found is not None:
            role = device_role(model=found.model)
            self._set(device, name=found.name, model=found.model,
                      detail=f"firmware {found.firmware}" if found.firmware else "")
            self._better_kind(device, f"UniFi {role.lower()}" if role else "UniFi")

    def _better_kind(self, device, kind):
        """Replaces a vague kind (or none) with this one."""
        if device is None or not kind:
            return
        # Vague, or the same thing said with less (Access point -> UniFi access point)
        if device.kind in _GENERIC_KINDS or kind.lower().endswith(" " + device.kind.lower()):
            device.kind = kind

    def _neighbour(self, raw, device):
        from lldp_discovery import parse_frame

        found = parse_frame(raw)
        if found is None:
            return
        protocol, mac, info = found
        role = device_role(info.get("Device name", ""), info.get("Model", ""), info.get("Description", ""),
                           info.get("Device type", "")) or "Network device"
        info = dict(info, Role=role)
        first = info.get("Description", "").split(",")[0].strip()
        looks_like_model = " " not in first and len(first) <= 24 and any(c.isdigit() for c in first)
        if not info.get("Model") and first and looks_like_model:
            info["Model"] = first  # UniFi starts its description with the model: "U6-Lite, 6.6.55"
        is_new = mac not in self.neighbours
        self.neighbours[mac] = (protocol, info)
        self._set(device, name=info.get("Device name", ""), model=info.get("Model", ""))
        if device is not None and device.kind == "UniFi" and role != "Network device":
            device.kind = f"UniFi {role.lower()}"  # keep the brand UniFi discovery found
        else:
            self._better_kind(device, role)
        if is_new:
            name = info.get("Device name") or mac
            if role == "Switch":
                port = info.get("Port description") or info.get("Port", "")
                self._event("muted", f"{protocol}: switch {name}{', port ' + port if port else ''}.",
                            f"neighbour {mac}")
            else:
                model = info.get("Model", "")
                self._event("muted", f"{protocol}: {role.lower()} {name}{' (' + model + ')' if model else ''} "
                                     "announced itself.", f"neighbour {mac}")

    # -- multicast and IPv6 ------------------------------------------------------------------------

    def _igmp(self, packet, device):
        kind = packet.payload[:1]
        if kind == b"\x11":
            if self.querier is None or self.querier[0] != packet.ip_source:
                self._event("muted", f"IGMP querier: {self.describe(packet.source, packet.ip_source)}.",
                            f"querier {packet.ip_source}")
            self.querier = (packet.ip_source, packet.source)
            self._querier_at = self._clock()
            self._set(device, kind="IGMP querier")
        elif kind in (b"\x12", b"\x16") and len(packet.payload) >= 8:
            self.groups.add(socket.inet_ntoa(packet.payload[4:8]))
        elif kind == b"\x22" and len(packet.payload) >= 8:
            count, offset = int.from_bytes(packet.payload[6:8], "big"), 8
            for _ in range(min(count, 64)):
                record = packet.payload[offset:offset + 8]
                if len(record) < 8:
                    break
                self.groups.add(socket.inet_ntoa(record[4:8]))
                offset += 8 + record[1] * 4 + int.from_bytes(record[2:4], "big") * 4

    def _router_advert(self, packet, device):
        prefixes, options = [], packet.payload[16:]
        while len(options) >= 8:
            kind, length = options[0], options[1] * 8
            if not length:
                break
            if kind == 3 and length >= 32:
                try:
                    prefix = ipaddress.IPv6Network((options[16:32], options[2]), strict=False)
                    prefixes.append(str(prefix))
                except ValueError:
                    pass
            options = options[length:]
        is_new = packet.source not in self.ipv6_routers
        self.ipv6_routers[packet.source] = (packet.ip_source, prefixes)
        self._set(device, kind=device.kind or "IPv6 router")
        if is_new:
            not_router = self.router_macs and packet.source not in self.router_macs
            color = "warning" if not_router else "muted"
            extra = " It isn't the IPv4 router: check it is meant to route IPv6, or devices may lose their way." \
                if not_router else ""
            self._event(color, f"IPv6 router: {self.describe(packet.source)}"
                               f"{', prefix ' + ', '.join(prefixes) if prefixes else ''}.{extra}",
                        f"ipv6 router {packet.source}")

    # -- each second -------------------------------------------------------------------------------

    def tick(self, video_seen=False):
        now = self._clock()
        elapsed = max(now - self._last, 1e-3)
        self._last = now
        self._foreign.append((self._interval_frames, len(self._pairs)))
        frames, pairs = sum(count for count, _ in self._foreign), max((n for _, n in self._foreign), default=0)
        foreign_frames, foreign_bits = self._interval_frames / elapsed, self._interval_bytes * 8 / elapsed
        self._interval_frames = self._interval_bytes = 0
        self._pairs = set()
        if frames >= MIRROR_FRAMES and pairs >= MIRROR_PAIRS:
            self._quiet = 0
            if not self.mirror:
                self.mirror = True
                self._event("online", "Mirror port: traffic between other devices reaches this PC, so the "
                                      "conversations and protocols in use are counted too.", "mirror on")
        elif self.mirror:
            self._quiet += 1
            if self._quiet >= MIRROR_HOLD:
                self.mirror = False
                self._event("muted", "Traffic between other devices has stopped reaching this PC: back to "
                                     "what an ordinary port hears.", "mirror off")

        for mac in self._arrived:
            self._event("online", f"New device: {self.describe(mac)}", f"new {mac}")
        self._arrived = []
        devices = []
        for device in self.devices.values():
            device.rate = device._interval / elapsed
            device._interval = 0
            devices.append(replace(device, heard=Counter(device.heard)))
        talks = []
        for talk in self.conversations.values():
            talk.rate = talk._interval / elapsed
            talk._interval = 0
        for talk in sorted(self.conversations.values(), key=lambda item: (item.rate, item.bytes), reverse=True)[:300]:
            talks.append(replace(talk))
        protocols = []
        for name, counts in self.protocols.items():
            protocols.append((name, counts[0], counts[1], counts[2] / elapsed))
            counts[2] = 0
        protocols.sort(key=lambda row: row[2], reverse=True)

        events, self._new_events = self._new_events, []
        return InsightSnapshot(
            self.mirror, foreign_frames, foreign_bits, devices, talks, protocols, events, dict(self.dhcp_servers),
            self.querier, len(self.groups), dict(self.ipv6_routers), dict(self.neighbours), list(self.router_macs),
            {ip: list(macs) for ip, macs in self.conflicts.items()}, self._findings(now, video_seen),
        )

    def _findings(self, now, video_seen):
        from traffic_watch import Finding

        found = []
        if len(self.dhcp_servers) > 1:
            found.append(Finding("error", f"{len(self.dhcp_servers)} DHCP servers: "
                                          f"{', '.join(self.dhcp_servers)}. There should be one."))
        for ip, macs in self.conflicts.items():
            found.append(Finding("error", f"IP conflict: {ip} is used by {len(macs)} devices "
                                          f"({', '.join(macs)})."))
        if len(self.router_macs) > 1:
            found.append(Finding("warning", f"The router's MAC address has changed {len(self.router_macs) - 1} "
                                            f"time{'s' if len(self.router_macs) > 2 else ''}: see Events."))
        if video_seen and self.querier is None and now - self.started >= QUERIER_WAIT:
            found.append(Finding("warning", "No IGMP querier heard. Without one, IGMP snooping stops working and "
                                            "multicast video floods every port: turn on the querier on one switch "
                                            "or the router."))
        if len(self.ipv6_routers) > 1:
            found.append(Finding("warning", f"{len(self.ipv6_routers)} devices announce themselves as IPv6 routers."))
        return found


def _is_local(ip):
    try:
        address = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return address.is_private or address.is_link_local


# ------------------------------------------------------------------- health at a glance

def health(snapshot):
    """The tiles across the top of the Live Network tab, from a traffic_watch.Snapshot."""
    insight = snapshot.insight
    tiles = []
    if insight and insight.mirror:
        tiles.append(Tile("Port", "online", "Mirror port", "Traffic between other devices is reaching this PC"))
    else:
        tiles.append(Tile("Port", "muted", "Standard port",
                          "Hears broadcasts, multicasts and announcements. Use a mirror port to see everything"))

    if snapshot.loops or any("loop" in finding.text.lower() and finding.color == "error"
                             for finding in snapshot.findings):
        tiles.append(Tile("Loops", "error", "Loop found"))
    elif snapshot.duplicates:
        tiles.append(Tile("Loops", "warning", "Loop earlier"))
    else:
        tiles.append(Tile("Loops", "online", "None"))

    import traffic_watch as tw
    rate = snapshot.broadcast_rate
    color = "error" if rate > tw.BROADCAST_STORM else "warning" if rate > tw.BROADCAST_HIGH else "online"
    tiles.append(Tile("Broadcasts", color, f"{rate:.0f} a second", f"Peak {snapshot.peak_broadcast:.0f} a second"))

    if not snapshot.bridges:
        tiles.append(Tile("Spanning Tree", "muted", "None heard" if snapshot.seconds >= tw.STP_WAIT else "Listening…"))
    else:
        protocols = "/".join(sorted({bpdu.protocol for bpdu in snapshot.bridges.values()}))
        trouble = len(snapshot.roots) > 1 or snapshot.topology_changes >= 3
        tiles.append(Tile("Spanning Tree", "warning" if trouble else "online", protocols,
                          f"{len(snapshot.roots)} root(s), {snapshot.topology_changes} topology change(s)"))

    if insight is None:
        return tiles
    servers = insight.dhcp_servers
    if len(servers) > 1:
        tiles.append(Tile("DHCP", "error", f"{len(servers)} servers", ", ".join(servers)))
    elif servers:
        tiles.append(Tile("DHCP", "online", next(iter(servers))))
    else:
        tiles.append(Tile("DHCP", "muted", "None heard yet", "Shows when a device asks for an address"))

    conflicts = insight.conflicts
    tiles.append(Tile("IP conflicts", "error" if conflicts else "online",
                      f"{len(conflicts)} address{'es' if len(conflicts) > 1 else ''}" if conflicts else "None",
                      ", ".join(conflicts)))

    if not insight.router_macs:
        tiles.append(Tile("Router", "muted", "Not heard yet", "Shows once the router answers an ARP request"))
    elif len(insight.router_macs) > 1:
        tiles.append(Tile("Router", "error", "MAC changed", " → ".join(insight.router_macs)))
    else:
        tiles.append(Tile("Router", "online", "Steady", insight.router_macs[0]))

    if insight.querier:
        tiles.append(Tile("IGMP querier", "online", insight.querier[0]))
    else:
        video = any(finding.text.startswith("No IGMP querier") for finding in insight.findings)
        tiles.append(Tile("IGMP querier", "warning" if video else "muted", "None heard",
                          "Queriers ask every two minutes"))
    return tiles


# ---------------------------------------------------------------------- capture buffer

class CaptureBuffer:
    """The last frames heard, to save as a .pcap file for Wireshark. Safe to use from two threads."""

    def __init__(self, max_bytes=96 * 1024 * 1024, snap=512, link_type=1):
        """link_type: 1 for Ethernet, 127 for Wi-Fi with radio headers, 105 for Wi-Fi without."""
        self.link_type = link_type
        self._frames = deque()
        self._lock = threading.Lock()
        self._size = 0
        self.max_bytes = max_bytes
        self.snap = snap  # bytes kept of each frame: the headers, and most announcements whole

    def add(self, raw, when=None):
        data = raw[:self.snap]
        with self._lock:
            self._frames.append((when or time.time(), len(raw), data))
            self._size += len(data) + 16
            while self._size > self.max_bytes and self._frames:
                self._size -= len(self._frames.popleft()[2]) + 16

    def clear(self):
        with self._lock:
            self._frames.clear()
            self._size = 0

    def span(self):
        """(frames kept, seconds they cover)."""
        with self._lock:
            if not self._frames:
                return 0, 0.0
            return len(self._frames), self._frames[-1][0] - self._frames[0][0]

    def save(self, path):
        """Writes a classic .pcap file; returns the number of frames."""
        with self._lock:
            frames = list(self._frames)
        with open(path, "wb") as handle:
            handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, self.snap, self.link_type))
            for when, length, data in frames:
                seconds = int(when)
                handle.write(struct.pack("<IIII", seconds, int((when - seconds) * 1_000_000), len(data), length))
                handle.write(data)
        return len(frames)
