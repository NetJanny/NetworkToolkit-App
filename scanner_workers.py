import concurrent.futures
import errno
import ipaddress
import re
import select
import socket
import subprocess
import time

from PyQt6 import QtCore
from PyQt6.QtCore import pyqtSignal

import diagnostics
import npcap

log = diagnostics.logger(__name__)


# QThread objects must outlive the OS thread they run. If the last Python reference
# to a running QThread is dropped (e.g. `self.worker = None` in a finished-slot, or a
# new worker overwriting the attribute), Qt aborts with "QThread: Destroyed while
# thread is still running". Every worker is registered here until it has finished.
_LIVE_THREADS = {}

# connect_ex() codes meaning "still connecting" for a non-blocking socket (incl. WSAEWOULDBLOCK).
_CONNECT_IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035, 10036, 10037}


def retain_thread(thread):
    """Keep `thread` alive until its `finished` signal fires. Returns the thread."""
    key = id(thread)
    _LIVE_THREADS[key] = thread
    # The lambda captures only the integer key, so it creates no reference cycle.
    thread.finished.connect(lambda key=key: _LIVE_THREADS.pop(key, None))
    return thread


def threads_running():
    """True while any background worker is still going."""
    return bool(_LIVE_THREADS)


def stop_all_threads(timeout_ms=3000):
    """Ask every live worker to stop, then wait (bounded) for them to exit."""
    threads = list(_LIVE_THREADS.values())
    for thread in threads:
        for method_name in ("request_stop", "stop"):
            method = getattr(thread, method_name, None)
            if callable(method):
                try:
                    method()
                except Exception:
                    pass
                break
    deadline = QtCore.QDeadlineTimer(timeout_ms)
    for thread in threads:
        try:
            thread.wait(deadline)
        except RuntimeError:
            pass


class TaskWorker(QtCore.QThread):
    """Runs job(worker) on a thread. The job reports with `worker.item.emit(anything)` and
    should return soon once `worker.stopped()` is true."""

    item = pyqtSignal(object)
    done = pyqtSignal(str)  # error text

    def __init__(self, job):
        super().__init__()
        self._job = job
        self._stop_requested = False

    def request_stop(self):
        self._stop_requested = True

    def stopped(self):
        return self._stop_requested

    def run(self):
        error = ""
        try:
            self._job(self)
        except Exception as exc:
            log.exception("Background task failed")
            error = str(exc) or type(exc).__name__
        self.done.emit(error)


_MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


def is_real_mac(mac):
    """True for a usable MAC ("UNKNOWN"/blank come from hosts found by ping only)."""
    return bool(_MAC_RE.match((mac or "").strip().upper().replace("-", ":")))


def host_count(network):
    """Number of scannable hosts in a network, without materialising the list."""
    net = ipaddress.IPv4Network(network, strict=False)
    return net.num_addresses if net.prefixlen >= 31 else net.num_addresses - 2


class ArpScanWorker(QtCore.QThread):
    device_found = pyqtSignal(dict)
    shared_found = pyqtSignal(dict)  # {ip: MACs} where more than one device uses the address
    scan_finished = pyqtSignal()
    status_update = pyqtSignal(str)
    progress_update = pyqtSignal(int)
    current_ip_update = pyqtSignal(str)

    def __init__(self, networks, chunk_size=50, iface=None, iface_label=""):
        super().__init__()
        self.networks = networks if isinstance(networks, list) else [networks]
        self.chunk_size = chunk_size
        self.iface = iface
        self.iface_label = iface_label or ""
        self._emitted_ips = set()
        self._local_mac_map = None
        self._stop_requested = False
        self.total_ips = sum(host_count(net) for net in self.networks)

    def request_stop(self):
        self._stop_requested = True

    def run(self):
        self.status_update.emit("ARP scan started...")
        self.progress_update.emit(0)
        scanned_count = 0
        try:
            for network in self.networks:
                if self._stop_requested:
                    self.status_update.emit("ARP scan cancelled by user.")
                    break
                try:
                    self.arp_scan(network, scanned_count)
                except Exception as exc:
                    log.exception("ARP scan of %s failed", network)
                    self.status_update.emit(f"ARP scan warning on {network}: {exc}")
                scanned_count += host_count(network)
            if not self._stop_requested and self._emitted_ips:
                self.status_update.emit("Checking for devices that share an address...")
                shared = self.find_shared()
                if shared:
                    self.shared_found.emit(shared)
            if not self._stop_requested:
                self.status_update.emit("ARP scan finished.")
        except Exception as exc:
            self.status_update.emit(f"ARP scan failed: {exc}")
        finally:
            self.scan_finished.emit()

    def find_shared(self):
        """{ip: sorted MACs} of the addresses found that more than one device answers for.
        Needs Npcap, and only works on this PC's own networks."""
        shared = {}
        if not self.USE_NPCAP:
            return shared
        try:
            available = [adapter for adapter in npcap.adapters() if adapter.connected]
            own = {adapter.mac.hex(":").upper() for adapter in available if adapter.mac}
            own_ips = {str(address.ip): adapter.mac.hex(":").upper()
                       for adapter in available for address in adapter.addresses}
            waiting = set(self._emitted_ips)
            chosen = [npcap.find_adapter(self.iface, available)] if self.iface else available
            for adapter in chosen:
                for address in adapter.addresses:
                    ips = {ip for ip in waiting if ipaddress.IPv4Address(ip) in address.network}
                    if not ips or not adapter.mac or self._stop_requested:
                        continue
                    waiting -= ips
                    answers = npcap.arp_answers(
                        adapter, str(address.ip), ips, stopped=lambda: self._stop_requested
                    )
                    # This PC's own adapters don't clash with each other.
                    answers = {ip: macs - own for ip, macs in answers.items()}
                    for ip, macs in npcap.direct_answers(answers).items():
                        if ip in own_ips and macs:
                            macs = macs | {own_ips[ip]}
                        if len(macs) > 1:
                            shared[ip] = sorted(macs)
        except Exception:  # no Npcap, or an adapter it can't use: the scan itself still counts
            log.debug("IP conflict check skipped", exc_info=True)
        return shared

    # Raw ARP requests are cheap: send this many, then listen for RAW_ARP_TIMEOUT. The gap
    # between two keeps switches from treating the burst as a broadcast storm.
    RAW_ARP_BATCH = 256
    RAW_ARP_TIMEOUT = 1.5
    RAW_ARP_GAP = 0.001
    PING_SWEEP_MAX_WORKERS = 64
    USE_NPCAP = True  # Settings > Diagnostics can turn raw ARP off

    def arp_scan(self, network, scanned_so_far):
        net = ipaddress.IPv4Network(network, strict=False)
        hosts = list(net.hosts())
        if not hosts:
            self.status_update.emit(f"No usable hosts found in {network}.")
            return

        if not self.USE_NPCAP:
            self.status_update.emit("Npcap is turned off in Settings; using compatibility scan (ping + ARP table).")
            log.info("Scanning %s without Npcap (turned off in Settings)", network)
            self.compatibility_scan(network, scanned_so_far)
            return
        if self._prefer_compatibility_scan():
            self.status_update.emit(
                "Wi-Fi adapter detected; using compatibility scan (ping + ARP table)."
            )
            log.info("Scanning %s without Npcap (Wi-Fi adapter)", network)
            self.compatibility_scan(network, scanned_so_far)
            return
        log.info("Scanning %s with raw ARP (%d addresses, listening %.1f s)", network, len(hosts), self.RAW_ARP_TIMEOUT)

        # Phase 1 (first half of the progress bar): raw ARP broadcast.
        half = len(hosts) // 2
        try:
            self._raw_arp_pass(network, hosts, scanned_so_far, half)
        except Exception as exc:
            log.warning("Raw ARP failed on %s, using compatibility scan", network, exc_info=True)
            self.status_update.emit(
                f"Raw ARP probing failed on {network} ({exc}); switching to compatibility mode."
            )
            self.compatibility_scan(network, scanned_so_far)
            return
        if self._stop_requested:
            return

        # Phase 2 (second half): ping every address that did not answer ARP. This
        # catches devices that missed the broadcast and hosts on routed subnets
        # (which never answer ARP from here).
        missing = []
        if self.needs_backup_ping(network):
            missing = [ip for ip in hosts if str(ip) not in self._emitted_ips]
        self._ping_sweep(network, missing, scanned_so_far + half, len(hosts) - half, "Backup ping")

    def needs_backup_ping(self, network):
        """Hook for scans that only care about devices answering ARP (the CCTV tab)."""
        return True

    def _open_arp(self, network):
        """(capture, source MAC, source IP) on the chosen adapter, or else on the one
        Windows would use for this network."""
        net = ipaddress.IPv4Network(network, strict=False)

        def start(adapter):
            source_ip = adapter.source_ip(net)
            if not adapter.mac or not source_ip:
                raise npcap.NpcapError(f"{adapter.name} has no MAC or IPv4 address")
            return npcap.Capture(adapter, npcap.ARP_FILTER), adapter.mac, source_ip

        if self.iface:
            try:
                return start(npcap.find_adapter(self.iface))
            except npcap.NpcapError as exc:
                log.warning("Selected adapter %s could not be used: %s", self.iface, exc)
                self.status_update.emit(
                    f"Selected interface scan failed ({exc}); retrying with auto-selected adapter."
                )
        return start(npcap.adapter_for(net))

    def _raw_arp_pass(self, network, hosts, progress_base, progress_span):
        wanted = {str(ip) for ip in hosts}
        capture, source_mac, source_ip = self._open_arp(network)
        with capture:
            for i in range(0, len(hosts), self.RAW_ARP_BATCH):
                batch = hosts[i:i + self.RAW_ARP_BATCH]
                for ip in batch:
                    if self._stop_requested:
                        return
                    capture.send(npcap.build_arp_request(source_mac, source_ip, str(ip)))
                    time.sleep(self.RAW_ARP_GAP)

                for frame in capture.frames(self.RAW_ARP_TIMEOUT):
                    if self._stop_requested:
                        return
                    reply = npcap.parse_arp(frame) if frame else None
                    if reply and reply[0] == npcap.ARP_REPLY and reply[1] in wanted:
                        self._emit_device(reply[1], reply[2])

                done = min(len(hosts), i + len(batch))
                self.progress_update.emit(progress_base + int(progress_span * done / len(hosts)))
                self.current_ip_update.emit(f"ARP: {done}/{len(hosts)} in {network} ({len(self._emitted_ips)} found)")

    def _prefer_compatibility_scan(self):
        identifier = f"{self.iface} {self.iface_label}".lower()
        wifi_markers = ("wi-fi", "wifi", "wlan", "wireless")
        return any(marker in identifier for marker in wifi_markers)

    def _local_macs(self):
        """{ip: mac} for this PC's own adapters (it never appears in its own ARP table)."""
        if self._local_mac_map is None:
            mapping = {}
            try:
                import netifaces

                for iface in netifaces.interfaces():
                    addrs = netifaces.ifaddresses(iface)
                    links = addrs.get(netifaces.AF_LINK) or []
                    mac = links[0].get("addr", "") if links else ""
                    for entry in addrs.get(netifaces.AF_INET) or []:
                        if entry.get("addr") and mac:
                            mapping[entry["addr"]] = mac
            except Exception:
                pass
            self._local_mac_map = mapping
        return self._local_mac_map

    def _emit_device(self, ip, mac):
        ip_value = str(ip).strip()
        if not ip_value or ip_value in self._emitted_ips:
            return
        self._emitted_ips.add(ip_value)
        if not is_real_mac(mac):
            mac = self._local_macs().get(ip_value, mac)
        device = {"ip": ip_value, "mac": self._normalize_mac(mac), "ports": []}
        self.device_found.emit(device)

    def _normalize_mac(self, mac):
        value = (mac or "").strip().upper().replace("-", ":")
        return value if value else "UNKNOWN"

    def _probe_ip(self, ip):
        """Single quick ping. Returns True on a real echo reply; also fills the OS ARP table."""
        try:
            result = subprocess.run(
                ["ping", "-n", "1", "-w", "250", str(ip)],
                capture_output=True,
                text=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=2,
            )
            return "ttl=" in (result.stdout or "").lower()
        except Exception:
            return False

    def _read_arp_table(self):
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=4,
        )
        entries = {}
        for line in (result.stdout or "").splitlines():
            match = re.search(r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F-]{17})\s+", line)
            if not match:
                continue
            ip_addr, mac_addr = match.group(1), self._normalize_mac(match.group(2))
            if mac_addr in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"}:
                continue
            entries[ip_addr] = mac_addr
        return entries

    def compatibility_scan(self, network, scanned_so_far):
        net = ipaddress.IPv4Network(network, strict=False)
        hosts = list(net.hosts())
        if not hosts:
            self.status_update.emit(f"No usable hosts found in {network}.")
            return
        self._ping_sweep(network, hosts, scanned_so_far, len(hosts), "Compatibility scan")

    def _ping_sweep(self, network, hosts, progress_base, progress_span, label):
        """Ping `hosts` in chunks; report repliers, with MACs from the OS ARP table."""
        if not hosts:
            self.progress_update.emit(progress_base + progress_span)
            return

        chunk_size = max(1, min(self.chunk_size, len(hosts)))
        probed = 0

        for i in range(0, len(hosts), chunk_size):
            if self._stop_requested:
                return
            chunk = hosts[i:i + chunk_size]
            replied = []

            workers = min(self.PING_SWEEP_MAX_WORKERS, len(chunk))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {executor.submit(self._probe_ip, ip): str(ip) for ip in chunk}
                for future in concurrent.futures.as_completed(futures):
                    if self._stop_requested:
                        executor.shutdown(wait=False, cancel_futures=True)
                        return
                    probed += 1
                    self.progress_update.emit(progress_base + int(progress_span * probed / len(hosts)))
                    try:
                        if future.result():
                            replied.append(futures[future])
                    except Exception:
                        pass

            self.current_ip_update.emit(f"{label}: {probed}/{len(hosts)} in {network}")

            try:
                arp_entries = self._read_arp_table()
            except Exception as exc:
                self.status_update.emit(f"ARP table read warning: {exc}")
                arp_entries = {}

            chunk_ips = {str(ip) for ip in chunk}
            # Anything in the ARP table answered at layer 2, even if it ignores ping.
            for ip_addr, mac_addr in arp_entries.items():
                if ip_addr in chunk_ips:
                    self._emit_device(ip_addr, mac_addr)
            # Ping repliers with no ARP entry are on a routed subnet: no MAC available.
            for ip_addr in replied:
                self._emit_device(ip_addr, "")


class PingWorker(QtCore.QThread):
    ping_updated = pyqtSignal(int, str)
    scan_finished = pyqtSignal()
    current_ip_update = pyqtSignal(str)

    def __init__(self, devices, max_threads=10, ping_count=4):
        super().__init__()
        self.devices = devices
        self.max_threads = max(1, int(max_threads))
        self.ping_count = max(1, int(ping_count))
        self._stop_requested = False

    def request_stop(self):
        self._stop_requested = True

    def run(self):
        if not self.devices:
            self.scan_finished.emit()
            return

        workers = min(self.max_threads, len(self.devices))
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        futures = {
            executor.submit(self.ping_device, device["ip"]): (idx, device["ip"])
            for idx, device in enumerate(self.devices)
        }
        try:
            for future in concurrent.futures.as_completed(futures):
                if self._stop_requested:
                    for pending in futures:
                        pending.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)
                    self.scan_finished.emit()
                    return

                idx, ip = futures[future]
                self.current_ip_update.emit(f"Pinging: {ip}")
                try:
                    ping_time = future.result()
                except Exception:
                    ping_time = "Error"
                if not self._stop_requested:
                    self.ping_updated.emit(idx, ping_time)
        finally:
            if not self._stop_requested:
                executor.shutdown(wait=True)
        self.scan_finished.emit()

    def ping_device(self, ip):
        if self._stop_requested:
            return "Cancelled"
        try:
            result = subprocess.run(
                ["ping", "-n", str(self.ping_count), ip],
                capture_output=True,
                text=True,
                timeout=max(10, self.ping_count * 2 + 2),
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode == 0:
                lines = result.stdout.split("\n")
                # Prefer the Average line for a true multi-ping average RTT
                for line in lines:
                    if "Average" in line:
                        match = re.search(r"Average\s*=\s*(<?\d+)ms", line, re.IGNORECASE)
                        if match:
                            val = match.group(1)
                            return "<1 ms" if val == "<1" else f"{val} ms"
                # Fall back to the first individual reply if the summary is absent
                for line in lines:
                    lower = line.lower()
                    if "time<" in lower:
                        return "<1 ms"
                    if "time=" in lower:
                        match = re.search(r"time=(\d+)ms", line, re.IGNORECASE)
                        if match:
                            return f"{match.group(1)} ms"
            return "No response"
        except Exception:
            return "Error"


class HostnameWorker(QtCore.QThread):
    hostname_updated = pyqtSignal(int, str)

    def __init__(self, devices, hostname_cache):
        super().__init__()
        # Snapshots: the GUI thread owns (and keeps mutating) the real list and cache.
        # The worker only reads; results flow back through `hostname_updated` and the
        # GUI thread writes them into the cache. This avoids cross-thread dict mutation
        # ("dictionary changed size during iteration") and keeps indices stable.
        self.devices = list(devices)
        self.hostname_cache = dict(hostname_cache)
        self._stop_requested = False

    def request_stop(self):
        self._stop_requested = True

    def run(self):
        if not self.devices:
            return
        workers = min(16, len(self.devices))
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
        try:
            futures = {
                executor.submit(
                    self.get_hostname, device["ip"], device.get("mac", ""), bool(device.get("shared_with"))
                ): idx
                for idx, device in enumerate(self.devices)
            }
            for future in concurrent.futures.as_completed(futures):
                if self._stop_requested:
                    break
                idx = futures[future]
                try:
                    hostname = future.result()
                except Exception:
                    hostname = "Unknown"
                self.hostname_updated.emit(idx, hostname)
        finally:
            executor.shutdown(wait=not self._stop_requested, cancel_futures=self._stop_requested)

    def _normalize_mac(self, mac):
        return (mac or "").upper().replace("-", ":")

    def _cache_hostname(self, cache_value):
        if isinstance(cache_value, dict):
            return cache_value.get("hostname", "Unknown")
        return cache_value

    def _normalize_hostname(self, hostname, ip):
        value = (hostname or "").strip()
        if not value:
            return "Unknown"
        lowered = value.lower()
        # "---" is what the table shows (and the cache stores) for an unresolved host;
        # treating it as a real name would stop that device from ever being re-resolved.
        if lowered in {"unknown", "localhost", "---", "(resolving...)"}:
            return "Unknown"
        if value == ip:
            return "Unknown"
        return value

    def _hostname_from_ping(self, ip):
        """Use Windows ping -a output as a fast hostname hint with strict timeout."""
        try:
            result = subprocess.run(
                ["ping", "-a", "-n", "1", "-w", "450", ip],
                capture_output=True,
                text=True,
                timeout=2,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            # ping -a resolves the name before sending, so the "Pinging name [ip]"
            # header is present even when the host does not reply; don't discard it.
            for line in (result.stdout or "").splitlines():
                # Localized Windows ping output still contains [x.x.x.x] around the target IP.
                match = re.search(r"([^\s\[]+)\s+\[\d{1,3}(?:\.\d{1,3}){3}\]", line.strip(), re.IGNORECASE)
                if match:
                    return self._normalize_hostname(match.group(1), ip)
        except Exception:
            return "Unknown"
        return "Unknown"

    def get_hostname(self, ip, mac, shared=False):
        """shared: another device uses this address too, so only the MAC says which one this is."""
        if self._stop_requested:
            return "Unknown"
        mac_key = self._normalize_mac(mac) if is_real_mac(mac) else ""

        # Read-only cache lookup: MAC first (stable across DHCP changes), then IP.
        for key in (mac_key,) if shared else (mac_key, ip):
            if key and key in self.hostname_cache:
                cached = self._normalize_hostname(self._cache_hostname(self.hostname_cache[key]), ip)
                if cached != "Unknown":
                    return cached

        if shared:
            return "Unknown"

        # Fast first pass for LAN names on Windows.
        hostname = self._hostname_from_ping(ip)

        # Fallback to reverse DNS if ping did not return a usable name.
        if hostname == "Unknown" and not self._stop_requested:
            try:
                hostname = self._normalize_hostname(socket.gethostbyaddr(ip)[0], ip)
            except Exception:
                hostname = "Unknown"

        return hostname


class PortScanWorker(QtCore.QThread):
    device_updated = pyqtSignal(int, list)
    online_checked = pyqtSignal(int, bool)
    scan_target_count = pyqtSignal(int)
    scan_finished = pyqtSignal()
    status_update = pyqtSignal(str)
    current_ip_update = pyqtSignal(str)

    def __init__(self, devices, selected_indices, max_threads=10, ports_list="22,23,25,53,80,110,135,139,143,443,445,993,995,3389"):
        super().__init__()
        self.devices = devices
        self.selected_indices = list(selected_indices)
        self.max_threads = max(1, int(max_threads))
        self.ports_list = parse_ports(ports_list)
        self._stop_requested = False

    def request_stop(self):
        self._stop_requested = True

    def run(self):
        self.scan_target_count.emit(len(self.selected_indices))
        self.status_update.emit("Running quick ping checks and port scans...")

        if not self.selected_indices:
            self.status_update.emit("Port scan finished.")
            self.scan_finished.emit()
            return

        log.info("Port scan of %d devices: ports %s, %d threads, %.1f s timeout",
                 len(self.selected_indices), ",".join(map(str, self.ports_list)), self.max_threads, self.PORT_TIMEOUT)
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.max_threads)
        ping_futures = {
            executor.submit(self.quick_ping_online, self.devices[idx]["ip"]): idx
            for idx in self.selected_indices
        }
        scan_futures = {}

        try:
            for future in concurrent.futures.as_completed(ping_futures):
                if self._stop_requested:
                    for pending in ping_futures:
                        pending.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)
                    self.status_update.emit("Port scan cancelled.")
                    self.scan_finished.emit()
                    return

                idx = ping_futures[future]
                ip = self.devices[idx]["ip"]
                try:
                    online = bool(future.result())
                except Exception as e:
                    online = False
                    log.warning("Ping check of %s failed: %s", ip, e)

                if self._stop_requested:
                    continue
                self.online_checked.emit(idx, online)
                self.current_ip_update.emit(f"Ping complete for {ip}; scanning ports...")
                scan_futures[executor.submit(self.port_scan, ip, self.ports_list)] = idx

            for future in concurrent.futures.as_completed(scan_futures):
                if self._stop_requested:
                    for pending in scan_futures:
                        pending.cancel()
                    executor.shutdown(wait=False, cancel_futures=True)
                    self.status_update.emit("Port scan cancelled.")
                    self.scan_finished.emit()
                    return

                idx = scan_futures[future]
                ip = self.devices[idx]["ip"]
                try:
                    if not self._stop_requested:
                        self.device_updated.emit(idx, future.result())
                except Exception as e:
                    log.warning("Port scan of %s failed: %s", ip, e)
        finally:
            if not self._stop_requested:
                executor.shutdown(wait=True)

        self.status_update.emit("Port scan finished.")
        self.scan_finished.emit()

    PORT_TIMEOUT = 1.0
    # Windows select() handles at most 512 sockets per call.
    PORT_BATCH = 256

    def port_scan(self, ip, ports):
        """Probe all ports of one host concurrently with non-blocking connects.

        A host now costs ~PORT_TIMEOUT in total instead of PORT_TIMEOUT per filtered
        port (a firewalled host with 14 ports used to take 14 s).
        """
        open_ports = []
        for i in range(0, len(ports), self.PORT_BATCH):
            if self._stop_requested:
                break
            open_ports.extend(self._probe_ports(ip, ports[i:i + self.PORT_BATCH]))
        return sorted(open_ports)

    def _probe_ports(self, ip, ports):
        open_ports = []
        pending = {}
        try:
            for port in ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.setblocking(False)
                try:
                    err = sock.connect_ex((ip, port))
                except OSError:
                    sock.close()
                    continue
                if err == 0:
                    open_ports.append(port)
                    sock.close()
                elif err in _CONNECT_IN_PROGRESS:
                    pending[sock] = port
                else:
                    sock.close()

            deadline = time.monotonic() + self.PORT_TIMEOUT
            while pending and not self._stop_requested:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                socks = list(pending)
                # Windows reports a completed connect as writable, a failed one in "exceptional".
                _, writable, failed = select.select([], socks, socks, min(remaining, 0.25))
                for sock in set(writable) | set(failed):
                    port = pending.pop(sock, None)
                    if port is None:
                        continue
                    try:
                        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0 and sock not in failed:
                            open_ports.append(port)
                    except OSError:
                        pass
                    sock.close()
        finally:
            for sock in pending:
                sock.close()
        return open_ports

    def quick_ping_online(self, ip):
        if self._stop_requested:
            return False
        try:
            result = subprocess.run(["ping", "-n", "2", "-w", "900", ip], capture_output=True, text=True, timeout=6, creationflags=subprocess.CREATE_NO_WINDOW)
            # Windows ping exits 0 for "Reply from <gateway>: Destination host unreachable",
            # so the exit code alone gives false "online" results. A real echo reply
            # always carries a TTL (in every display language).
            return "ttl=" in (result.stdout or "").lower()
        except Exception:
            return False


def parse_ports(ports_text):
    """Parse '22, 80,443' into a de-duplicated list of valid TCP ports (1-65535)."""
    ports = []
    for part in str(ports_text or "").split(","):
        value = part.strip().strip('"')
        if value.isdigit() and 0 < int(value) < 65536 and int(value) not in ports:
            ports.append(int(value))
    return ports
