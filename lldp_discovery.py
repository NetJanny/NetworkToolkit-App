"""Find the switch port this PC is plugged into, using LLDP and CDP.

Switches announce themselves every 30 s (LLDP) or 60 s (CDP). With Npcap installed
we listen directly and stop at the first answer. We also announce this PC briefly:
switches that support LLDP "fast start" reply to a new neighbour within a second or
two instead of waiting for their next turn.

Without Npcap we fall back to the PSDiscoveryProtocol PowerShell module, which needs
administrator rights and always records for a fixed 62 seconds.
"""

import json
import os
import re
import struct
import subprocess
import threading
import time

from PyQt6 import QtCore
from PyQt6.QtCore import pyqtSignal

LLDP_MULTICAST = "01:80:c2:00:00:0e"
CAPTURE_FILTER = "ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc"


def npcap_ready():
    """True if Npcap is installed and usable by this (possibly non-admin) process."""
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    if not any(os.path.exists(os.path.join(system32, *p)) for p in (("Npcap", "wpcap.dll"), ("wpcap.dll",))):
        return False
    try:
        import ctypes
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            admin_only = bool(winreg.QueryValueEx(key, "AdminOnly")[0])
        return not admin_only or bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return True


# --------------------------------------------------------------------- parsing

def _mac(data):
    return ":".join(f"{byte:02X}" for byte in data)


def _text(data):
    return data.decode("utf-8", errors="replace").replace("\x00", "").strip()


def _address(family, data):
    if family == 1 and len(data) == 4:
        return ".".join(str(byte) for byte in data)
    if family == 2 and len(data) == 16:
        import ipaddress
        return str(ipaddress.IPv6Address(data))
    if family == 6 and len(data) == 6:
        return _mac(data)
    return ""


def _add(info, key, value):
    """Set a field; repeated fields (addresses, VLANs) are joined."""
    value = str(value).strip()
    if not value:
        return
    if key not in info:
        info[key] = value
    elif value not in info[key].split(", "):
        info[key] += ", " + value


_LLDP_CAPABILITIES = {1: "Repeater", 2: "Switch", 3: "Wi-Fi AP", 4: "Router", 5: "Phone", 6: "Cable modem", 7: "Station"}
# dot3MauType values for the copper links worth naming.
_MAU_TYPES = {10: "10 Mbps half duplex", 11: "10 Mbps full duplex", 15: "100 Mbps half duplex",
              16: "100 Mbps full duplex", 29: "1 Gbps half duplex", 30: "1 Gbps full duplex", 54: "10 Gbps full duplex"}
_MED_INVENTORY = {5: "Hardware", 6: "Firmware", 7: "Software", 8: "Serial number", 9: "Manufacturer", 10: "Model"}


def _parse_lldp_org(info, oui, subtype, data):
    if oui == b"\x00\x80\xc2":
        if subtype == 1 and len(data) >= 2:
            vlan = struct.unpack("!H", data[:2])[0]
            if vlan:
                info["Native VLAN"] = str(vlan)
        elif subtype == 3 and len(data) >= 3:
            vlan = struct.unpack("!H", data[:2])[0]
            _add(info, "VLANs", f"{vlan} ({_text(data[3:3 + data[2]])})")
    elif oui == b"\x00\x12\x0f":
        if subtype == 1 and len(data) >= 5:
            _add(info, "Link", _MAU_TYPES.get(struct.unpack("!H", data[3:5])[0], ""))
        elif subtype == 2 and len(data) >= 3:
            if data[0] & 0x02:
                enabled = bool(data[0] & 0x04)
                info["PoE"] = f"Enabled, class {max(0, data[2] - 1)}" if enabled else "Supported, not enabled"
        elif subtype == 4 and len(data) >= 2:
            info["Max frame size"] = str(struct.unpack("!H", data[:2])[0])
    elif oui == b"\x00\x12\xbb":
        if subtype == 2 and len(data) >= 4 and data[0] == 1:
            vlan = (int.from_bytes(data[1:4], "big") >> 9) & 0x0FFF
            if vlan:
                info["Voice VLAN"] = str(vlan)
        elif subtype in _MED_INVENTORY:
            _add(info, _MED_INVENTORY[subtype], _text(data))


def parse_lldp(payload):
    """LLDP data unit (everything after the EtherType) -> {field: text}."""
    info = {}
    ttl = None
    offset = 0
    while offset + 2 <= len(payload):
        header = struct.unpack("!H", payload[offset:offset + 2])[0]
        kind, length = header >> 9, header & 0x1FF
        data = payload[offset + 2:offset + 2 + length]
        offset += 2 + length
        if kind == 0 or len(data) < length:
            break
        if not data:
            continue
        if kind == 1:
            info["Chassis ID"] = (_mac(data[1:]) if data[0] == 4
                                  else _address(data[1], data[2:]) if data[0] == 5 and len(data) > 2
                                  else _text(data[1:]))
        elif kind == 2:
            info["Port"] = _mac(data[1:]) if data[0] == 3 else _text(data[1:])
        elif kind == 3 and len(data) >= 2:
            ttl = struct.unpack("!H", data[:2])[0]
        elif kind == 4:
            info["Port description"] = _text(data)
        elif kind == 5:
            info["Device name"] = _text(data)
        elif kind == 6:
            info["Description"] = " ".join(_text(data).split())
        elif kind == 7 and len(data) >= 4:
            enabled = struct.unpack("!H", data[2:4])[0]
            names = [name for bit, name in _LLDP_CAPABILITIES.items() if enabled & (1 << bit)]
            _add(info, "Device type", " / ".join(names))
        elif kind == 8 and data[0] >= 1:
            _add(info, "Management IP", _address(data[1] if len(data) > 1 else 0, data[2:1 + data[0]]))
        elif kind == 127 and len(data) >= 4:
            _parse_lldp_org(info, data[:3], data[3], data[4:])
    # TTL 0 means "forget me": the neighbour is leaving, not introducing itself.
    return {} if ttl == 0 else info


def _cdp_addresses(data):
    result = []
    count = struct.unpack("!I", data[:4])[0] if len(data) >= 4 else 0
    offset = 4
    for _ in range(min(count, 16)):
        if offset + 2 > len(data):
            break
        offset += 2 + data[offset + 1]
        if offset + 2 > len(data):
            break
        length = struct.unpack("!H", data[offset:offset + 2])[0]
        address = data[offset + 2:offset + 2 + length]
        offset += 2 + length
        result.append(_address(1 if length == 4 else 2, address))
    return [address for address in result if address]


def parse_cdp(payload):
    """CDP packet (starting at the version byte) -> {field: text}."""
    info = {}
    offset = 4
    while offset + 4 <= len(payload):
        kind, length = struct.unpack("!HH", payload[offset:offset + 4])
        if length < 4:
            break
        data = payload[offset + 4:offset + length]
        offset += length
        if kind == 0x0001:
            info["Device name"] = _text(data)
        elif kind in (0x0002, 0x0016):
            for address in _cdp_addresses(data):
                _add(info, "Management IP", address)
        elif kind == 0x0003:
            info["Port"] = _text(data)
        elif kind == 0x0005:
            info["Description"] = " ".join(_text(data).split())
        elif kind == 0x0006:
            info["Model"] = _text(data)
        elif kind == 0x000A and len(data) >= 2:
            info["Native VLAN"] = str(struct.unpack("!H", data[:2])[0])
        elif kind == 0x000B and data:
            info["Duplex"] = "Full" if data[0] else "Half"
        elif kind == 0x000E and len(data) >= 3:
            info["Voice VLAN"] = str(struct.unpack("!H", data[1:3])[0])
    return info


def parse_frame(raw):
    """Ethernet frame -> (protocol, source MAC, fields), or None if it is neither."""
    if len(raw) < 22:
        return None
    source = _mac(raw[6:12])
    body = raw[12:]
    if body[:2] == b"\x81\x00":  # VLAN tag
        body = body[4:]
    if body[:2] == b"\x88\xcc":
        info = parse_lldp(body[2:])
        return ("LLDP", source, info) if info else None
    # 802.3 length + SNAP header with Cisco's CDP protocol ID (not VTP, DTP, ...).
    if body[2:10] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
        info = parse_cdp(body[10:])
        return ("CDP", source, info) if info else None
    return None


def build_announcement(mac, ttl):
    """Minimal LLDP frame: just this adapter's MAC address, nothing identifying."""
    address = bytes.fromhex(mac.replace(":", "").replace("-", ""))

    def tlv(kind, data):
        return struct.pack("!H", (kind << 9) | len(data)) + data

    payload = tlv(1, b"\x04" + address) + tlv(2, b"\x03" + address) + tlv(3, struct.pack("!H", ttl)) + tlv(0, b"")
    frame = bytes.fromhex(LLDP_MULTICAST.replace(":", "")) + address + b"\x88\xcc" + payload
    return frame.ljust(60, b"\x00")


# ---------------------------------------------------------------------- worker

class LldpDiscoveryWorker(QtCore.QThread):
    neighbour_found = pyqtSignal(str, str, dict)  # adapter, protocol, fields
    progress = pyqtSignal(int, int, str)  # elapsed seconds, total seconds, message
    lldp_finished = pyqtSignal(bool, str)  # found something, closing message

    LISTEN_SECONDS = 65  # one full CDP interval
    ENOUGH_SECONDS = 35  # one full LLDP interval: stop here if anything has answered
    SETTLE_SECONDS = 2  # after an answer, wait this long for a second protocol
    MODULE_SECONDS = 62

    def __init__(self, adapters, use_npcap=True):
        super().__init__()
        self.adapters = list(adapters)
        self.use_npcap = use_npcap
        self._stop_requested = False
        self._process = None

    def request_stop(self):
        self._stop_requested = True
        process = self._process
        if process is not None and process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass

    def run(self):
        try:
            found = self._listen() if self.use_npcap else self._run_powershell_module()
            if self._stop_requested:
                self.lldp_finished.emit(bool(found), "Stopped.")
            elif found:
                self.lldp_finished.emit(True, f"Found {found} announcement{'s' if found != 1 else ''}.")
            else:
                self.lldp_finished.emit(
                    False,
                    "No switch announced itself. It may be unmanaged, or have LLDP/CDP turned off on this port.",
                )
        except Exception as exc:
            self.lldp_finished.emit(False, f"LLDP scan failed: {exc}")

    # -- Npcap ---------------------------------------------------------------

    def _listen(self):
        self.progress.emit(0, self.LISTEN_SECONDS, "Opening the network adapter…")
        from scapy.all import AsyncSniffer, Raw, conf, sendp

        lock = threading.Lock()
        seen = set()
        answered = set()
        last_answer = [0.0]
        own_macs = {}
        sniffers = []
        errors = []

        for name in self.adapters:
            try:
                own_macs[name] = str(conf.ifaces.dev_from_name(name).mac or "").upper().replace("-", ":")
            except Exception as exc:
                errors.append(f"{name}: {exc}")
        ignore = {mac for mac in own_macs.values() if mac}

        def handler(adapter):
            def on_packet(packet):
                parsed = parse_frame(bytes(getattr(packet, "original", b"") or bytes(packet)))
                if parsed is None or parsed[1] in ignore:
                    return
                protocol, source, info = parsed
                key = (adapter, protocol, info.get("Chassis ID") or info.get("Device name") or source, info.get("Port"))
                with lock:
                    if key in seen:
                        return
                    seen.add(key)
                    answered.add(adapter)
                    last_answer[0] = time.monotonic()
                self.neighbour_found.emit(adapter, protocol, info)
            return on_packet

        def announce(ttl):
            for adapter in listening:
                if own_macs.get(adapter):
                    try:
                        sendp(Raw(build_announcement(own_macs[adapter], ttl)), iface=adapter, verbose=0)
                    except Exception:
                        pass  # only a speed-up: normal announcements still arrive

        listening = []
        for name in own_macs:
            ready = threading.Event()
            sniffer = AsyncSniffer(
                iface=name, filter=CAPTURE_FILTER, store=False, prn=handler(name), started_callback=ready.set
            )
            sniffer.start()
            if ready.wait(5):
                sniffers.append(sniffer)
                listening.append(name)
            else:
                errors.append(f"{name}: {getattr(sniffer, 'exception', None) or 'could not start listening'}")

        if not sniffers:
            raise RuntimeError("; ".join(errors) or "no wired adapter to listen on")

        start = time.monotonic()
        label = ", ".join(listening)
        try:
            announce(ttl=120)
            while not self._stop_requested:
                elapsed = time.monotonic() - start
                if elapsed >= self.LISTEN_SECONDS:
                    break
                with lock:
                    settled = bool(answered) and time.monotonic() - last_answer[0] >= self.SETTLE_SECONDS
                    everyone = len(answered) == len(listening)
                if settled and (everyone or elapsed >= self.ENOUGH_SECONDS):
                    break
                self.progress.emit(int(elapsed), self.LISTEN_SECONDS, f"Listening on {label}…")
                time.sleep(0.2)
        finally:
            announce(ttl=0)  # tell the switch to forget us straight away
            for sniffer in sniffers:
                try:
                    sniffer.stop(join=False)
                except Exception:
                    pass
        return len(seen)

    # -- PSDiscoveryProtocol ---------------------------------------------------

    def _powershell(self, script, seconds, message):
        """Run a script, reporting progress while it works. Returns (exit code, output)."""
        self._process = subprocess.Popen(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             "$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; " + script],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        start = time.monotonic()
        while True:
            try:
                output, _ = self._process.communicate(timeout=0.5)
                return self._process.returncode, output or ""
            except subprocess.TimeoutExpired:
                elapsed = time.monotonic() - start
                if elapsed > seconds + 120:
                    self._process.kill()
                    raise RuntimeError("PowerShell did not finish in time")
                self.progress.emit(min(int(elapsed), seconds), seconds, message)

    def _run_powershell_module(self):
        code, output = self._powershell(
            "if (-not (Get-Module -ListAvailable PSDiscoveryProtocol)) { "
            "Install-Module PSDiscoveryProtocol -Force -Scope AllUsers -ErrorAction Stop }",
            30, "Checking for the PSDiscoveryProtocol module (installed on first use)…",
        )
        if self._stop_requested:
            return 0
        if code != 0:
            raise RuntimeError(f"PSDiscoveryProtocol could not be installed: {output.strip()[:300]}")

        code, output = self._powershell(
            "Import-Module PSDiscoveryProtocol -ErrorAction Stop; "
            "ConvertTo-Json -Depth 3 -Compress @(Invoke-DiscoveryProtocolCapture -Force | Get-DiscoveryProtocolData)",
            self.MODULE_SECONDS, "Recording announcements (installing Npcap makes this much faster)…",
        )
        if self._stop_requested:
            return 0
        match = re.search(r"^\[.*\]\s*$", output, re.MULTILINE)
        if code != 0 or not match:
            raise RuntimeError(output.strip()[:300] or f"exit code {code}")

        names = {"Device": "Device name", "Port": "Port", "PortDescription": "Port description",
                 "IPAddress": "Management IP", "Management": "Management IP", "Model": "Model", "VLAN": "Native VLAN",
                 "ChassisId": "Chassis ID", "SystemDescription": "Description"}
        rows = [row for row in json.loads(match.group(0)) if isinstance(row, dict)]
        for row in rows:
            info = {}
            for source, target in names.items():
                values = row.get(source)
                for value in values if isinstance(values, list) else [values]:
                    if value is not None:
                        _add(info, target, " ".join(str(value).split()))
            self.neighbour_found.emit(
                str(row.get("Connection") or row.get("Interface") or "Ethernet"), str(row.get("Type") or "LLDP"), info
            )
        return len(rows)
