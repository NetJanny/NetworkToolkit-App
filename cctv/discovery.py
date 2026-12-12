"""Finds CCTV devices: every brand's search at once, plus an ARP scan matched on MAC prefix."""

import concurrent.futures
import ipaddress
import queue
import select
import socket
import threading
import time
from dataclasses import replace

from PyQt6 import QtCore
from PyQt6.QtCore import pyqtSignal

from cctv import dahua, hikvision, onvif
from cctv.models import AJAX, DAHUA, HIKVISION, OTHER, UNIVIEW, CctvDevice, DeviceRegistry, normalize_mac
from scanner_workers import ArpScanWorker, PortScanWorker

PROTOCOLS = (dahua, hikvision, onvif)
MAC_SOURCE = "MAC address"

# Where each brand is asked directly when it didn't answer the general search.
_BRAND_PROTOCOLS = {
    DAHUA: (dahua, onvif), HIKVISION: (hikvision, onvif), UNIVIEW: (onvif,), AJAX: (onvif,), OTHER: (onvif,),
}
CHECK_PORTS = [80, 443, 554, 8000, 8080, 8554, 37777]
MAX_DIRECT_HOSTS = 4096


def can_query_directly(ip):
    """Only ever send searches to private addresses: these protocols are abused for
    reflection attacks on the internet, where a probe would be unwelcome."""
    address = ipaddress.IPv4Address(ip)
    return address.is_private and not address.is_loopback


class _MacScanner(ArpScanWorker):
    """The Net Scan ARP sweep, run on a plain thread and reporting through a queue."""

    def __init__(self, networks, local_network, results, **kwargs):
        super().__init__(networks, **kwargs)
        self._local_network = local_network
        self._results = results

    def needs_backup_ping(self, network):
        # A camera on this subnet can't be reached without answering ARP, so pinging
        # the silent addresses only costs time. Other subnets never answer ARP.
        return not (self._local_network and ipaddress.IPv4Network(network, strict=False).subnet_of(self._local_network))

    def _emit_device(self, ip, mac):
        # ARP only works on this PC's own subnet. Windows' ARP table can still hold an old
        # entry for another one (a camera's factory address, say), which isn't a device.
        if not self._local_network or ipaddress.IPv4Address(ip) not in self._local_network:
            return
        if ip not in self._emitted_ips:
            self._emitted_ips.add(ip)
            self._results.put((ip, normalize_mac(mac)))


class CctvDiscoveryWorker(QtCore.QThread):
    device_found = pyqtSignal(object)  # a CctvDevice copy; the same uid again = updated
    status_update = pyqtSignal(str)
    scan_finished = pyqtSignal(str)  # error text

    SEND_TIMES = (0.0, 0.8, 2.0)
    LISTEN_SECONDS = 4.0
    DIRECT_REPLY_SECONDS = 1.5
    ARP_SECONDS = 1.0

    def __init__(self, local_ip, networks, local_network, oui_dict, iface=None, iface_label="", chunk_size=50):
        super().__init__()
        self._local_ip = local_ip
        self._networks = networks
        self._local_network = ipaddress.IPv4Network(local_network, strict=False) if local_network else None
        self._registry = DeviceRegistry(oui_dict)
        self._stop_requested = False
        self._macs = queue.Queue()
        self._mac_scanner = _MacScanner(
            networks, self._local_network, self._macs,
            chunk_size=chunk_size, iface=iface, iface_label=iface_label,
        )
        self._port_scanner = PortScanWorker([], [])
        self._sockets = {}  # bound to the chosen adapter, for its own network
        self._routed_sockets = {}  # Windows picks the adapter: other networks may be behind a VPN

    def request_stop(self):
        self._stop_requested = True
        self._mac_scanner.request_stop()
        self._port_scanner.request_stop()

    def run(self):
        error = ""
        try:
            self._scan()
        except Exception as exc:
            error = str(exc) or type(exc).__name__
            self._mac_scanner.request_stop()
        finally:
            for sock in (*self._sockets, *self._routed_sockets):
                sock.close()
            self._sockets.clear()
            self._routed_sockets.clear()
            self.scan_finished.emit(error)

    def _scan(self):
        self.status_update.emit("Searching for cameras...")
        for protocol in PROTOCOLS:
            self._open_socket(protocol)
        mac_thread = threading.Thread(target=self._mac_scanner.run, daemon=True)
        mac_thread.start()

        started = time.monotonic()
        to_send = list(self.SEND_TIMES)
        direct = self._routed_hosts()
        while not self._stop_requested:
            elapsed = time.monotonic() - started
            if to_send and elapsed >= to_send[0]:
                to_send.pop(0)
                self._send_general_search()
                self._send_direct(direct, PROTOCOLS)
            self._receive(0.1)
            self._take_macs()
            if elapsed >= self.LISTEN_SECONDS and not mac_thread.is_alive():
                break
        mac_thread.join(timeout=3)
        self._take_macs()
        self._list_other_makers()
        if not self._stop_requested:
            self._follow_up()
            self._list_other_makers()
        if not self._stop_requested:
            self._read_onvif_details()
        if not self._stop_requested and self._registry.devices:
            self.status_update.emit("Checking for devices that share an address...")
            answers = self._all_arp_answers()
            for ip, macs in answers.items():
                for mac in macs:
                    self._report(CctvDevice(ip=ip, mac=mac, sources={MAC_SOURCE}))
            for record in self._registry.mark_shared(answers):
                self._emit_record(record)

    # -- sockets ---------------------------------------------------------------

    def _open_socket(self, protocol):
        """Listen on the brand's own port when possible: cameras on the wrong subnet
        can only answer by multicast/broadcast to that port."""
        for port in (protocol.PORT, 0):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
                sock.bind((self._local_ip, port))
                local = socket.inet_aton(self._local_ip)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, local)
                if port:
                    group = socket.inet_aton(protocol.MULTICAST)
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + local)
                sock.setblocking(False)
                self._sockets[sock] = protocol
            except OSError:
                sock.close()
        if protocol not in self._sockets.values():
            raise OSError(f"could not open a socket on {self._local_ip}")
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        sock.bind(("", 0))
        sock.setblocking(False)
        self._routed_sockets[sock] = protocol

    def _is_routed(self, host):
        address = ipaddress.IPv4Address(host)
        if address.is_multicast or host == "255.255.255.255":
            return False
        return not (self._local_network and address in self._local_network)

    def _send(self, protocol, host):
        packet = protocol.search_packet()
        for sock, owner in (self._routed_sockets if self._is_routed(host) else self._sockets).items():
            if owner is protocol:
                try:
                    sock.sendto(packet, (host, protocol.PORT))
                except OSError:
                    pass

    def _send_general_search(self):
        for protocol in PROTOCOLS:
            self._send(protocol, protocol.MULTICAST)
            if protocol is not onvif:
                self._send(protocol, "255.255.255.255")

    def _send_direct(self, hosts, protocols):
        for count, host in enumerate(hosts, 1):
            if self._stop_requested:
                return
            for protocol in protocols:
                self._send(protocol, host)
            if count % 32 == 0:
                self._receive(0.02)  # paces the burst and keeps the buffers empty

    def _routed_hosts(self):
        """Addresses on other subnets/VPNs, which multicast doesn't reach."""
        hosts = []
        for text in self._networks:
            network = ipaddress.IPv4Network(text, strict=False)
            if self._local_network and network.subnet_of(self._local_network):
                continue
            for host in network.hosts():
                if len(hosts) >= MAX_DIRECT_HOSTS:
                    return hosts
                if can_query_directly(str(host)):
                    hosts.append(str(host))
        return hosts

    def _receive(self, timeout):
        try:
            ready = select.select([*self._sockets, *self._routed_sockets], [], [], timeout)[0]
        except OSError:
            return
        for sock in ready:
            for _ in range(200):  # bounded, so a chatty device can't hold up the scan
                try:
                    data, sender = sock.recvfrom(65535)
                except BlockingIOError:
                    break
                except OSError:
                    continue  # "port unreachable" from a host that isn't a camera
                protocol = self._sockets.get(sock) or self._routed_sockets[sock]
                if sender[0] == self._local_ip:
                    continue
                device = protocol.parse_reply(data, sender[0])
                if device is not None:
                    self._report(device, precise=protocol is not onvif)

    # -- results ---------------------------------------------------------------

    def _report(self, device, precise=False):
        record = self._registry.add(device, precise)
        if record is not None:
            self._emit_record(record)

    def _list_other_makers(self):
        for record in self._registry.list_unbranded():
            self._emit_record(record)

    def _emit_record(self, record):
        # A copy: this thread keeps updating the original.
        self.device_found.emit(replace(record, sources=set(record.sources), open_ports=list(record.open_ports)))

    def _take_macs(self):
        while True:
            try:
                ip, mac = self._macs.get_nowait()
            except queue.Empty:
                return
            # Anything else is still worth matching to an ONVIF camera of unknown brand.
            if mac:
                self._report(CctvDevice(ip=ip, mac=mac, sources={MAC_SOURCE}))

    def _follow_up(self):
        """Ask devices with details still missing directly, by their brand's own protocol,
        then see which ports the ones that never answered anything have open."""
        silent = [d for d in self._registry.devices if d.sources == {MAC_SOURCE} and d.ip]
        incomplete = [
            d for d in self._registry.devices
            if d.ip and d not in silent and _BRAND_PROTOCOLS[d.brand][0] is not onvif
            and not (d.mac and d.serial and d.firmware)
        ]
        if not silent and not incomplete:
            return
        self.status_update.emit(f"Asking {len(silent) + len(incomplete)} device(s) for missing details...")
        for device in silent + incomplete:
            if can_query_directly(device.ip):
                self._send_direct([device.ip], _BRAND_PROTOCOLS[device.brand])
        deadline = time.monotonic() + self.DIRECT_REPLY_SECONDS
        while time.monotonic() < deadline and not self._stop_requested:
            self._receive(0.1)
        for device in silent:
            if self._stop_requested:
                return
            if device.sources == {MAC_SOURCE}:
                ports = self._port_scanner.port_scan(device.ip, CHECK_PORTS)
                if ports:
                    self._report(CctvDevice(brand=device.brand, ip=device.ip, mac=device.mac, open_ports=ports))

    def _read_onvif_details(self):
        devices = [
            d for d in self._registry.devices
            if onvif.SOURCE in d.sources and d.http_port and can_query_directly(d.ip)
            and not (d.serial and d.firmware and (d.maker or d.brand != OTHER))
        ]
        if not devices:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
            answers = list(pool.map(
                lambda d: {} if self._stop_requested else onvif.read_details(d.ip, d.http_port), devices
            ))
        for device, details in zip(devices, answers):
            if device.brand != OTHER:
                details.pop("maker", None)
            if details:
                self._report(CctvDevice(
                    brand=device.brand, ip=device.ip, mac=device.mac, endpoint=device.endpoint,
                    sources={onvif.SOURCE}, **details,
                ))

    def _all_arp_answers(self):
        """{ip: MACs} of everything answering for the addresses of the devices found. The
        normal scan (and Windows' own ARP table) keeps only one answer per address."""
        ips = {
            d.ip for d in self._registry.devices
            if d.ip and self._local_network and ipaddress.IPv4Address(d.ip) in self._local_network
        }
        answers = {}
        if not ips:
            return answers
        try:
            from scapy.all import ARP, AsyncSniffer, Ether, conf, sendp

            # Chosen by address, and the source given: scapy doesn't know Windows' adapter
            # ids, and would otherwise use the address of whichever adapter it prefers.
            adapter = next(i for i in conf.ifaces.values() if i.ip == self._local_ip and i.mac)
            request = Ether(dst="ff:ff:ff:ff:ff:ff", src=adapter.mac) / ARP(psrc=adapter.ip, hwsrc=adapter.mac, pdst="")
            packets = []
            for ip in sorted(ips):
                packet = request.copy()
                packet[ARP].pdst = ip
                packets.append(packet)

            # Listening, not srp(): some Wi-Fi adapters add a VLAN tag to what they receive,
            # and srp() then doesn't recognise the replies.
            ready = threading.Event()
            sniffer = AsyncSniffer(
                iface=adapter, filter="arp or (vlan and arp)", lfilter=lambda p: ARP in p and p[ARP].psrc in ips,
                started_callback=ready.set,
            )
            sniffer.start()
            if not ready.wait(3):
                raise RuntimeError("the adapter could not be listened on")
            try:
                for _ in range(2):  # twice, as Wi-Fi often loses broadcasts
                    sendp(packets, iface=adapter, verbose=0)
                    time.sleep(self.ARP_SECONDS / 2)
            finally:
                replies = sniffer.stop()
            for reply in replies:
                mac = normalize_mac(reply[ARP].hwsrc)
                if mac and mac != normalize_mac(adapter.mac):
                    answers.setdefault(reply[ARP].psrc, set()).add(mac)
        except StopIteration:
            self.status_update.emit("Could not check for shared addresses: this adapter isn't available to Npcap.")
        except Exception as exc:  # no Npcap, or an adapter it can't use: the search itself still counts
            self.status_update.emit(f"Could not check for shared addresses: {exc}")
        return answers
