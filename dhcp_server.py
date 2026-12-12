"""A small, temporary DHCP server, for networks that have none.

It only hands out addresses: no gateway and no DNS servers, so nothing is routed through this PC.
Frames go through Npcap, so it needs no administrator rights and no firewall rule."""

import ipaddress
import socket
import struct
import time
from dataclasses import dataclass

import npcap
from cctv.models import clean_text
from dhcp_discovery import _COOKIE, _options, build_frame

MAX_MINUTES = 30
MAX_POOL = 1024
# Longer than the server can run, so that nothing has to be renewed, but short enough for
# devices to look for the real DHCP server soon afterwards.
LEASE_SECONDS = 3600
OFFER_SECONDS = 60  # how long an offered address is kept for a device that hasn't taken it
CAPTURE_FILTER = "(udp dst port 67 or udp src port 67) or (vlan and (udp dst port 67 or udp src port 67))"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE = 1, 2, 3, 4, 5, 6, 7


@dataclass(frozen=True)
class Config:
    server: ipaddress.IPv4Address  # the address this PC answers from
    network: ipaddress.IPv4Network
    first: ipaddress.IPv4Address
    last: ipaddress.IPv4Address
    minutes: int


@dataclass
class Lease:
    ip: str
    mac: str
    name: str = ""
    given_at: float = 0.0  # time.time() when the device took it; 0 while only offered
    offered_at: float = 0.0


def make_config(server, mask, first, last, minutes):
    """Config from what the user typed. Raises ValueError in words fit for them."""
    def address(text, label):
        try:
            return ipaddress.IPv4Address(text.strip())
        except ValueError:
            raise ValueError(f"{label} is not a valid IP address.") from None

    server, first, last = address(server, "This PC's address"), address(first, "The pool start"), address(last, "The pool end")
    try:
        network = ipaddress.IPv4Network(f"{server}/{mask.strip().lstrip('/')}", strict=False)
    except ValueError:
        raise ValueError("The subnet mask is not valid.") from None
    if network.prefixlen > 30 or network.prefixlen < 8:
        raise ValueError("The subnet mask must be between /8 and /30.")
    if server.is_loopback or server.is_multicast or server.is_reserved or server.is_unspecified:
        raise ValueError("This PC's address can't be used on a network.")
    for ip, label in ((server, "This PC's address"), (first, "The pool start"), (last, "The pool end")):
        if ip not in network or ip in (network.network_address, network.broadcast_address):
            raise ValueError(f"{label} must be a usable address in {network}.")
    if first > last:
        raise ValueError("The pool start must not be above the pool end.")
    size = int(last) - int(first) + 1
    if size > MAX_POOL:
        raise ValueError(f"The pool can hold at most {MAX_POOL} addresses.")
    if size == 1 and first == server:
        raise ValueError("The pool only contains this PC's own address.")
    return Config(server, network, first, last, max(1, min(MAX_MINUTES, int(minutes))))


def pool_ips(config):
    return [str(ipaddress.IPv4Address(n)) for n in range(int(config.first), int(config.last) + 1)]


@dataclass
class Message:
    kind: int
    transaction: bytes
    flags: bytes
    client_ip: str  # the address the device already uses, or 0.0.0.0
    mac: bytes
    requested: str
    server: str
    name: str


def parse_request(frame):
    """Ethernet frame -> Message from a DHCP client, or None."""
    body = frame[12:]
    if body[:2] == b"\x81\x00":  # VLAN tag
        body = body[4:]
    packet = body[2:]
    if body[:2] != b"\x08\x00" or len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    udp = packet[(packet[0] & 0x0F) * 4:]
    bootp = udp[8:]
    if udp[2:4] != b"\x00\x43" or len(bootp) < 240 or bootp[:3] != b"\x01\x01\x06" or bootp[236:240] != _COOKIE:
        return None
    if bootp[24:28] != bytes(4):  # relayed from another network
        return None
    options = _options(bootp[240:])
    if len(options.get(53, b"")) != 1:
        return None

    def address(code):
        value = options.get(code, b"")
        return socket.inet_ntoa(value) if len(value) == 4 else ""

    name = clean_text(options.get(12, b"").rstrip(b"\x00").decode("utf-8", "replace"))
    return Message(options[53][0], bootp[4:8], bootp[10:12], socket.inet_ntoa(bootp[12:16]), bootp[28:34],
                   address(50), address(54), name[:64])


def _server_reply(frame):
    """Address of the DHCP server that sent this frame, or ''."""
    body = frame[12:]
    if body[:2] == b"\x81\x00":
        body = body[4:]
    packet = body[2:]
    if body[:2] != b"\x08\x00" or len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 17:
        return ""
    udp = packet[(packet[0] & 0x0F) * 4:]
    if udp[:2] != b"\x00\x43" or udp[8:9] != b"\x02" or udp[244:248] != _COOKIE:
        return ""
    return socket.inet_ntoa(packet[12:16])


class Server:
    def __init__(self, config, mac, in_use=None):
        """mac: this PC's, as bytes. in_use: {ip: MACs} already on the network."""
        self.config = config
        self._mac = mac
        self._server = str(config.server)
        self._pool = [ip for ip in pool_ips(config) if ip != self._server]
        self._in_use = {ip: set(macs) for ip, macs in (in_use or {}).items()}
        self._leases = {}  # MAC -> Lease
        self.others = set()  # other DHCP servers noticed while running
        self.full = False  # a device was turned away

    def leases(self):
        """Copies of those taken, newest first."""
        taken = [Lease(**vars(lease)) for lease in self._leases.values() if lease.given_at]
        return sorted(taken, key=lambda lease: lease.given_at, reverse=True)

    def _choose(self, mac, wanted, now):
        held = {
            lease.ip for other, lease in self._leases.items()
            if other != mac and (lease.given_at or now - lease.offered_at < OFFER_SECONDS)
        }

        def free(ip):
            return ip not in held and not self._in_use.get(ip, set()) - {mac}

        if mac in self._leases and free(self._leases[mac].ip):
            return self._leases[mac].ip
        # A device already known to use an address here keeps it, then comes what it asks for.
        own = [ip for ip, macs in self._in_use.items() if mac in macs]
        for ip in [*own, wanted]:
            if ip in self._pool and free(ip):
                return ip
        return next((ip for ip in self._pool if free(ip)), "")

    def handle(self, frame, now=None):
        """Returns the frame to answer with, or None."""
        now = time.time() if now is None else now
        if frame[6:12] == self._mac:  # this PC's own requests, and the answers sent from here
            return None
        other = _server_reply(frame)
        if other and other != self._server:
            self.others.add(other)
            return None
        message = parse_request(frame)
        if not message or message.mac == self._mac:
            return None
        mac = message.mac.hex(":").upper()
        lease = self._leases.get(mac)

        if message.kind == DISCOVER:
            ip = self._choose(mac, message.requested, now)
            if not ip:
                self.full = True
                return None
            if not lease or lease.ip != ip:
                lease = self._leases[mac] = Lease(ip, mac)
            lease.name, lease.offered_at = message.name or lease.name, now
            return self._reply(message, OFFER, ip)

        if message.kind == REQUEST:
            if message.server and message.server != self._server:
                # It chose another server's offer.
                self.others.add(message.server)
                self._leases.pop(mac, None)
                return None
            wanted = message.requested or message.client_ip
            if lease and lease.ip == wanted and self._choose(mac, wanted, now) == wanted:
                lease.name, lease.given_at = message.name or lease.name, lease.given_at or now
                return self._reply(message, ACK, lease.ip)
            # Saying no to a device that never spoke to this server could take away an
            # address that another server gave it, so stay silent unless it was meant for us.
            return self._reply(message, NAK, "") if lease or message.server else None

        if message.kind == DECLINE and message.server == self._server and lease:
            # The device found someone else using the address.
            self._in_use.setdefault(lease.ip, set()).add("declined")
            del self._leases[mac]
        elif message.kind == RELEASE and message.server == self._server:
            self._leases.pop(mac, None)
        return None

    def _reply(self, message, kind, ip):
        server = self.config.server.packed
        renewing = kind == ACK and message.client_ip != "0.0.0.0"
        bootp = struct.pack("!BBBB", 2, 1, 6, 0) + message.transaction + b"\x00\x00" + message.flags
        bootp += socket.inet_aton(message.client_ip if renewing else "0.0.0.0")
        bootp += socket.inet_aton(ip or "0.0.0.0") + bytes(8) + message.mac.ljust(16, b"\x00") + bytes(192)
        options = bytes([53, 1, kind, 54, 4]) + server
        if kind != NAK:
            options += b"\x33\x04" + struct.pack("!I", LEASE_SECONDS) + b"\x01\x04" + self.config.network.netmask.packed
        payload = (bootp + _COOKIE + options + b"\xff").ljust(300, b"\x00")
        # A device without an address can't always receive anything but broadcasts.
        target_mac, target_ip = (message.mac, message.client_ip) if renewing else (npcap.BROADCAST, "255.255.255.255")
        return build_frame(self._mac, target_mac, self._server, target_ip, 67, 68, payload)

    def run(self, adapter, on_change, stopped=lambda: False):
        """Serves until stopped or out of time. Calls on_change() at the start and whenever something
        to show has changed. Raises npcap.NpcapError if the adapter goes away."""
        deadline = time.monotonic() + self.config.minutes * 60
        with npcap.Capture(adapter, CAPTURE_FILTER) as capture:
            on_change()
            shown = None
            while not stopped() and time.monotonic() < deadline:
                frame = capture.read()
                if not frame:
                    continue
                answer = self.handle(frame)
                if answer:
                    capture.send(answer)
                state = ([(lease.ip, lease.mac, lease.name) for lease in self.leases()], set(self.others), self.full)
                if state != shown:
                    shown = state
                    on_change()
