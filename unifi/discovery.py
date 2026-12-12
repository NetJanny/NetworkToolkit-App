"""Finds Ubiquiti devices: their own search (UDP 10001), plus an ARP scan matched on MAC prefix."""

import ipaddress
import queue
import re
import select
import socket
import threading
import time
from dataclasses import replace

from PyQt6 import QtCore
from PyQt6.QtCore import pyqtSignal

from cctv.discovery import MAC_SOURCE, MAX_DIRECT_HOSTS, _MacScanner, can_query_directly
from cctv.models import clean_text, normalize_mac
from unifi.models import LIKELY, MANAGED, NEW, UNKNOWN, DeviceRegistry, UnifiDevice

PORT = 10001
MULTICAST = "233.89.188.1"
SOURCE = "Ubiquiti search"
PROBES = (b"\x01\x00\x00\x00", b"\x02\x08\x00\x00")  # protocol versions 1 and 2
_REPLY_COMMANDS = {1: (0,), 2: (6, 9, 11)}


def parse_reply(data, sender_ip):
    """A UnifiDevice, or None if this isn't a complete reply from a Ubiquiti device."""
    if len(data) <= 4 or data[1] not in _REPLY_COMMANDS.get(data[0], ()):
        return None
    if int.from_bytes(data[2:4], "big") != len(data) - 4:
        return None
    fields, macs_by_ip = {}, {}
    pos = 4
    while pos + 3 <= len(data):
        kind, length = data[pos], int.from_bytes(data[pos + 1:pos + 3], "big")
        value = data[pos + 3:pos + 3 + length]
        if len(value) != length:
            return None
        if kind == 0x02 and length == 10:
            macs_by_ip[socket.inet_ntoa(value[6:])] = normalize_mac(value[:6].hex())
        fields.setdefault(kind, value)
        pos += 3 + length

    def text(*kinds):
        values = (clean_text(fields.get(kind, b"").decode("utf-8", "replace").strip("\0")) for kind in kinds)
        return next(filter(None, values), "")

    # The MAC that goes with this address first, so that it matches the ARP scan's.
    mac = macs_by_ip.get(sender_ip) or normalize_mac(fields.get(0x01, b"").hex())
    mac = mac or next(iter(macs_by_ip.values()), "")
    if not mac:
        return None
    firmware = text(0x16)
    if not firmware:  # the full build name, such as BZ.mt7621_6.5.28+14491.230127.2313
        build = text(0x03)
        version = re.search(r"[._]v?(\d+\.\d+\.\d+)", build)
        firmware = version.group(1) if version else build
    device = UnifiDevice(
        ip=sender_ip, mac=mac, name=text(0x0B), model=text(0x15, 0x14, 0x0C), firmware=firmware, sources={SOURCE}
    )
    if fields.get(0x17):
        device.state = NEW if any(fields[0x17]) else MANAGED
    return device


class UnifiDiscoveryWorker(QtCore.QThread):
    device_found = pyqtSignal(object)  # a UnifiDevice copy; the same uid again = updated
    status_update = pyqtSignal(str)
    scan_finished = pyqtSignal(str)  # error text

    SEND_TIMES = (0.0, 1.0, 2.5)
    LISTEN_SECONDS = 4.5
    DIRECT_REPLY_SECONDS = 1.5

    def __init__(self, local_ip, networks, local_network, oui_dict, iface=None, iface_label="", chunk_size=50):
        super().__init__()
        self._local_ip = local_ip
        self._local_network = ipaddress.IPv4Network(local_network, strict=False) if local_network else None
        self._registry = DeviceRegistry(oui_dict)
        self._stop_requested = False
        self._macs = queue.Queue()
        networks = [ipaddress.IPv4Network(network, strict=False) for network in networks]
        # ARP and broadcasts only reach this PC's own subnet: the rest are asked one by one.
        local = [n for n in networks if self._local_network and n.subnet_of(self._local_network)]
        self._routed = [n for n in networks if n not in local]
        self._mac_scanner = _MacScanner(
            [str(n) for n in local], self._local_network, self._macs,
            chunk_size=chunk_size, iface=iface, iface_label=iface_label,
        )
        self._sockets = []
        self._routed_socket = None

    def request_stop(self):
        self._stop_requested = True
        self._mac_scanner.request_stop()

    def run(self):
        error = ""
        try:
            self._scan()
        except Exception as exc:
            error = str(exc) or type(exc).__name__
            self._mac_scanner.request_stop()
        finally:
            for sock in (*self._sockets, self._routed_socket):
                if sock is not None:
                    sock.close()
            self.scan_finished.emit(error)

    def _scan(self):
        self.status_update.emit("Searching for UniFi devices...")
        self._open_sockets()
        mac_thread = threading.Thread(target=self._mac_scanner.run, daemon=True)
        mac_thread.start()
        started = time.monotonic()
        to_send = list(self.SEND_TIMES)
        routed = self._routed_hosts()
        while not self._stop_requested:
            elapsed = time.monotonic() - started
            if to_send and elapsed >= to_send[0]:
                to_send.pop(0)
                for sock in self._sockets:
                    self._send(sock, MULTICAST)
                    self._send(sock, "255.255.255.255")
                self._send_routed(routed)
            self._receive(0.1)
            self._take_macs()
            if not to_send and elapsed >= self.LISTEN_SECONDS and not mac_thread.is_alive():
                break
        mac_thread.join(timeout=3)
        self._take_macs()
        self._ask_silent_devices()

    def _silent_devices(self):
        return [device for device in self._registry.devices if device.sources == {MAC_SOURCE}]

    def _ask_silent_devices(self):
        """Ask them one by one, as Wi-Fi often loses broadcasts. New devices answer, so the
        ones that still don't have probably been adopted."""
        silent = self._silent_devices()
        if not silent:
            return
        deadline = time.monotonic() + self.DIRECT_REPLY_SECONDS
        for device in silent:
            for sock in self._sockets:
                self._send(sock, device.ip)
        while time.monotonic() < deadline and not self._stop_requested:
            self._receive(0.1)
        if self._stop_requested:
            return
        for device in self._silent_devices():
            if device.state == UNKNOWN:
                self._report(UnifiDevice(ip=device.ip, mac=device.mac, state=LIKELY, sources={MAC_SOURCE}))

    def _open_sockets(self):
        # Port 10001 as well as any other: new devices also announce themselves to it.
        for port in (PORT, 0):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.bind((self._local_ip, port))
                local = socket.inet_aton(self._local_ip)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
                if port:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(MULTICAST) + local)
                sock.setblocking(False)
                self._sockets.append(sock)
            except OSError:
                sock.close()
        if not self._sockets:
            raise OSError(f"could not open a socket on {self._local_ip}")
        # Not tied to the adapter: other networks may be behind a VPN.
        self._routed_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._routed_socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        self._routed_socket.bind(("", 0))
        self._routed_socket.setblocking(False)

    def _routed_hosts(self):
        hosts = []
        for network in self._routed:
            for host in network.hosts():
                if len(hosts) >= MAX_DIRECT_HOSTS:
                    return hosts
                if can_query_directly(str(host)):
                    hosts.append(str(host))
        return hosts

    @staticmethod
    def _send(sock, host):
        for probe in PROBES:
            try:
                sock.sendto(probe, (host, PORT))
            except OSError:
                pass

    def _send_routed(self, hosts):
        for count, host in enumerate(hosts, 1):
            if self._stop_requested:
                return
            self._send(self._routed_socket, host)
            if count % 32 == 0:
                self._receive(0.02)  # paces the burst and keeps the buffers empty

    def _receive(self, timeout):
        for sock in select.select([*self._sockets, self._routed_socket], [], [], timeout)[0]:
            for _ in range(200):  # bounded, so a chatty device can't hold up the scan
                try:
                    data, sender = sock.recvfrom(65535)
                except BlockingIOError:
                    break
                except OSError:
                    continue  # "port unreachable" from some other host
                device = parse_reply(data, sender[0]) if sender[0] != self._local_ip else None
                if device is not None:
                    self._report(device)

    def _take_macs(self):
        while not self._macs.empty():
            ip, mac = self._macs.get_nowait()
            if mac and self._registry.is_ubiquiti(mac):
                self._report(UnifiDevice(ip=ip, mac=mac, sources={MAC_SOURCE}))

    def _report(self, device):
        record = self._registry.add(device)
        if record is not None:
            # A copy: this thread keeps updating the original.
            self.device_found.emit(replace(record, sources=set(record.sources)))
