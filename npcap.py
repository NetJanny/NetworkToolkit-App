"""Sends and receives raw Ethernet frames through Npcap, and finds the adapters to do it on.

Npcap's wpcap.dll is called directly. It is loaded on first use, so everything else in
the app works without it; NpcapError says what is wrong in words fit for the user.
"""

import ctypes
import ipaddress
import os
import socket
import struct
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field

BROADCAST = b"\xff" * 6
ARP_REPLY = 2
# Some Wi-Fi adapters add a VLAN tag to what they receive.
ARP_FILTER = "arp or (vlan and arp)"


class NpcapError(RuntimeError):
    pass


def _dll_paths():
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    return [path for path in (os.path.join(system32, "Npcap", "wpcap.dll"), os.path.join(system32, "wpcap.dll"))
            if os.path.exists(path)]


def npcap_ready():
    """True if Npcap is installed and usable by this (possibly non-admin) process."""
    if not _dll_paths():
        return False
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
            admin_only = bool(winreg.QueryValueEx(key, "AdminOnly")[0])
        return not admin_only or bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return True


# ------------------------------------------------------------------- adapters

@dataclass
class Adapter:
    guid: str  # with braces, upper case
    name: str  # as shown in Windows, e.g. "Ethernet"
    index: int = 0
    mac: bytes = b""
    addresses: list = field(default_factory=list)  # of ipaddress.IPv4Interface
    connected: bool = True  # an unplugged adapter can still hold an address

    def source_ip(self, network=None):
        """This adapter's address to send from: the one inside `network` if it has one."""
        for address in self.addresses:
            if network is not None and network.overlaps(address.network):
                return str(address.ip)
        return str(self.addresses[0].ip) if self.addresses else ""


class _SocketAddress(ctypes.Structure):
    _fields_ = [("sockaddr", ctypes.c_void_p), ("length", ctypes.c_int)]


class _UnicastAddress(ctypes.Structure):  # IP_ADAPTER_UNICAST_ADDRESS_LH
    pass


_UnicastAddress._fields_ = [
    ("length", wintypes.ULONG), ("flags", wintypes.DWORD),
    ("next", ctypes.POINTER(_UnicastAddress)),
    ("address", _SocketAddress),
    ("prefix_origin", ctypes.c_int), ("suffix_origin", ctypes.c_int), ("dad_state", ctypes.c_int),
    ("valid_lifetime", wintypes.ULONG), ("preferred_lifetime", wintypes.ULONG), ("lease_lifetime", wintypes.ULONG),
    ("prefix_length", ctypes.c_uint8),
]


class _AdapterAddresses(ctypes.Structure):  # the start of IP_ADAPTER_ADDRESSES_LH
    pass


_AdapterAddresses._fields_ = [
    ("length", wintypes.ULONG), ("index", wintypes.DWORD),
    ("next", ctypes.POINTER(_AdapterAddresses)),
    ("adapter_name", ctypes.c_char_p),
    ("first_unicast", ctypes.POINTER(_UnicastAddress)),
    ("first_anycast", ctypes.c_void_p), ("first_multicast", ctypes.c_void_p), ("first_dns_server", ctypes.c_void_p),
    ("dns_suffix", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p), ("friendly_name", ctypes.c_wchar_p),
    ("physical_address", ctypes.c_uint8 * 8), ("physical_address_length", wintypes.DWORD),
    ("flags", wintypes.DWORD), ("mtu", wintypes.DWORD), ("type", wintypes.DWORD), ("oper_status", ctypes.c_int),
]


def adapters():
    """Every network adapter Windows knows, connected or not."""
    get_addresses = ctypes.WinDLL("iphlpapi").GetAdaptersAddresses
    get_addresses.argtypes = [
        wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG),
    ]
    get_addresses.restype = wintypes.ULONG
    skip_unneeded = 0x2 | 0x4 | 0x8  # anycast, multicast, DNS servers
    size = wintypes.ULONG(16384)
    for _ in range(4):  # the list can grow between two calls
        buffer = ctypes.create_string_buffer(size.value)
        code = get_addresses(socket.AF_UNSPEC, skip_unneeded, None, buffer, ctypes.byref(size))
        if code != 111:  # ERROR_BUFFER_OVERFLOW
            break
    if code == 232:  # ERROR_NO_DATA
        return []
    if code:
        raise NpcapError(f"Windows could not list the network adapters (error {code})")

    result = []
    entry = ctypes.cast(buffer, ctypes.POINTER(_AdapterAddresses))
    while entry:
        item = entry.contents
        adapter = Adapter(
            guid=item.adapter_name.decode("ascii", "replace").upper(), name=item.friendly_name or "", index=item.index,
            mac=bytes(item.physical_address[:6]) if item.physical_address_length == 6 else b"",
            connected=item.oper_status == 1,  # IfOperStatusUp
        )
        unicast = item.first_unicast
        while unicast:
            address = unicast.contents
            # sockaddr_in: family (2 bytes), port (2), address (4)
            raw = ctypes.string_at(address.address.sockaddr, 8)
            if struct.unpack("=H", raw[:2])[0] == socket.AF_INET:
                adapter.addresses.append(ipaddress.IPv4Interface((raw[4:8], min(address.prefix_length, 32))))
            unicast = address.next
        result.append(adapter)
        entry = item.next
    return result


def find_adapter(identifier, available=None):
    """The adapter with this name or GUID (with or without braces)."""
    wanted = str(identifier).strip().upper()
    for adapter in adapters() if available is None else available:
        if wanted and wanted in (adapter.name.upper(), adapter.guid, adapter.guid.strip("{}")):
            return adapter
    raise NpcapError(f"network adapter {identifier} was not found")


def _best_route_index(ip):
    get_best = ctypes.WinDLL("iphlpapi").GetBestInterface
    get_best.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    get_best.restype = wintypes.DWORD
    index = wintypes.DWORD()
    code = get_best(struct.unpack("=I", socket.inet_aton(str(ip)))[0], ctypes.byref(index))
    return None if code else index.value


def adapter_for(network, available=None):
    """The adapter Windows would use to reach an ipaddress.IPv4Network."""
    index = _best_route_index(network[1] if network.num_addresses > 1 else network[0])
    for adapter in adapters() if available is None else available:
        if adapter.index and adapter.index == index:
            return adapter
    raise NpcapError(f"no network adapter leads to {network}")


# ------------------------------------------------------------------------ ARP

def build_arp_request(source_mac, source_ip, target_ip):
    """Ethernet frame asking everyone who has `target_ip`."""
    arp = struct.pack(
        "!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1,
        source_mac, socket.inet_aton(source_ip), b"\x00" * 6, socket.inet_aton(target_ip),
    )
    return (BROADCAST + source_mac + b"\x08\x06" + arp).ljust(60, b"\x00")


def parse_arp(frame):
    """Ethernet frame -> (operation, sender IP, sender MAC), or None if it isn't IPv4 ARP."""
    body = frame[12:]
    if body[:2] == b"\x81\x00":  # VLAN tag
        body = body[4:]
    if len(body) < 30 or body[:8] != b"\x08\x06\x00\x01\x08\x00\x06\x04":
        return None
    return struct.unpack("!H", body[8:10])[0], socket.inet_ntoa(body[16:20]), body[10:16].hex(":").upper()


def arp_answers(adapter, source_ip, ips, seconds=1.0, stopped=lambda: False):
    """{ip: MACs} of everything on the local network answering for these addresses. A normal
    scan (and Windows' own ARP table) keeps only one answer per address."""
    ips, answers = set(ips), {}
    with Capture(adapter, ARP_FILTER) as capture:
        for _ in range(2):  # twice, as Wi-Fi often loses broadcasts
            for ip in sorted(ips):
                if stopped():
                    return answers
                capture.send(build_arp_request(adapter.mac, source_ip, ip))
                time.sleep(0.001)
            for frame in capture.frames(seconds / 2):
                # Requests count too: they show who uses the address just as well.
                sighting = parse_arp(frame) if frame else None
                if sighting and sighting[1] in ips and sighting[2] != "00:00:00:00:00:00":
                    answers.setdefault(sighting[1], set()).add(sighting[2])
    return answers


def direct_answers(answers):
    """The same without a router doing "proxy ARP": it answers for many addresses, which
    isn't a clash."""
    counts = {}
    for macs in answers.values():
        for mac in macs:
            counts[mac] = counts.get(mac, 0) + 1
    return {ip: {mac for mac in macs if counts[mac] == 1} for ip, macs in answers.items()}


# -------------------------------------------------------------------- capture

class _PacketHeader(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_long), ("microseconds", ctypes.c_long),
                ("captured", ctypes.c_uint32), ("length", ctypes.c_uint32)]


class _BpfProgram(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint), ("instructions", ctypes.c_void_p)]


class _Stats(ctypes.Structure):
    _fields_ = [("received", ctypes.c_uint), ("dropped", ctypes.c_uint), ("interface_dropped", ctypes.c_uint)]


_library = None
_library_lock = threading.Lock()


def _load():
    global _library
    with _library_lock:
        if _library is not None:
            return _library
        paths = _dll_paths()
        if not paths:
            raise NpcapError("Npcap is not installed")
        try:
            # Full path, and Packet.dll only from beside it or System32.
            library = ctypes.CDLL(paths[0], winmode=0x100 | 0x800)
        except OSError as exc:
            raise NpcapError(f"Npcap could not be loaded: {exc}") from exc
        handle, text, number = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int
        for name, result, arguments in (
            ("pcap_open_live", handle, [text, number, number, number, text]),
            ("pcap_close", None, [handle]),
            ("pcap_create", handle, [text, text]),
            ("pcap_set_snaplen", number, [handle, number]),
            ("pcap_set_promisc", number, [handle, number]),
            ("pcap_set_timeout", number, [handle, number]),
            ("pcap_set_buffer_size", number, [handle, number]),
            ("pcap_can_set_rfmon", number, [handle]),
            ("pcap_set_rfmon", number, [handle, number]),
            ("pcap_activate", number, [handle]),
            ("pcap_set_datalink", number, [handle, number]),
            ("pcap_geterr", text, [handle]),
            ("pcap_datalink", number, [handle]),
            ("pcap_setmintocopy", number, [handle, number]),
            ("pcap_compile", number, [handle, ctypes.POINTER(_BpfProgram), text, number, ctypes.c_uint32]),
            ("pcap_setfilter", number, [handle, ctypes.POINTER(_BpfProgram)]),
            ("pcap_freecode", None, [ctypes.POINTER(_BpfProgram)]),
            ("pcap_sendpacket", number, [handle, text, number]),
            ("pcap_setbuff", number, [handle, number]),
            ("pcap_stats", number, [handle, ctypes.POINTER(_Stats)]),
            ("pcap_next_ex", number, [handle, ctypes.POINTER(ctypes.POINTER(_PacketHeader)),
                                      ctypes.POINTER(ctypes.c_void_p)]),
        ):
            function = getattr(library, name)
            function.restype = result
            function.argtypes = arguments
        _library = library
        return library


class Capture:
    """One adapter, open for sending and for receiving what matches `capture_filter`.

    Listening starts when this returns, so replies to anything sent afterwards are kept
    until they are read. Use it from one thread at a time, and close it (or use `with`).
    """

    READ_TIMEOUT_MS = 50

    def __init__(self, adapter, capture_filter, buffer_bytes=0):
        """buffer_bytes: Npcap's kernel buffer, for busy links (it is 1 MB unless set)."""
        self._handle = None
        self._pcap = _load()
        error = ctypes.create_string_buffer(256)
        device = rf"\Device\NPF_{adapter.guid}".encode("ascii")
        self._handle = self._pcap.pcap_open_live(device, 65535, 1, self.READ_TIMEOUT_MS, error)
        if not self._handle:
            reason = error.value.decode("utf-8", "replace").strip()
            raise NpcapError(f"Npcap could not open {adapter.name}: {reason or 'unknown error'}")
        try:
            if self._pcap.pcap_datalink(self._handle) != 1:
                raise NpcapError(f"{adapter.name} is not an Ethernet or Wi-Fi adapter")
            self._check(self._pcap.pcap_setmintocopy(self._handle, 0))  # hand packets over as they arrive
            if buffer_bytes:
                self._check(self._pcap.pcap_setbuff(self._handle, buffer_bytes))
            program = _BpfProgram()
            self._check(self._pcap.pcap_compile(
                self._handle, ctypes.byref(program), capture_filter.encode("ascii"), 1, 0xFFFFFFFF,
            ))
            try:
                self._check(self._pcap.pcap_setfilter(self._handle, ctypes.byref(program)))
            finally:
                self._pcap.pcap_freecode(ctypes.byref(program))
        except Exception:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        if self._handle:
            self._pcap.pcap_close(self._handle)
            self._handle = None

    def _check(self, code):
        if code < 0:
            raise NpcapError((self._pcap.pcap_geterr(self._handle) or b"").decode("utf-8", "replace") or "Npcap failed")
        return code

    def send(self, frame):
        self._check(self._pcap.pcap_sendpacket(self._handle, frame, len(frame)))

    def read(self):
        """The next frame, or None if none arrives within READ_TIMEOUT_MS."""
        header = ctypes.POINTER(_PacketHeader)()
        data = ctypes.c_void_p()
        if self._check(self._pcap.pcap_next_ex(self._handle, ctypes.byref(header), ctypes.byref(data))) != 1:
            return None
        return ctypes.string_at(data, header.contents.captured)

    def stats(self):
        """(frames received, frames dropped because they weren't read in time) since opening."""
        stats = _Stats()
        self._check(self._pcap.pcap_stats(self._handle, ctypes.byref(stats)))
        return stats.received, stats.dropped + stats.interface_dropped

    def frames(self, seconds):
        """Everything arriving in the next `seconds`; yields None in quiet moments, so the
        caller gets the chance to stop."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            yield self.read()


# ------------------------------------------------------------- Wi-Fi monitor mode

RADIOTAP, RAW_80211 = 127, 105  # link types of raw Wi-Fi frames, with and without radio headers


class RadioCapture(Capture):
    """A Wi-Fi adapter in monitor mode: every Wi-Fi frame it hears on its channel, from any network.

    Needs Npcap installed with "Support raw 802.11 traffic" and an adapter and driver that allow
    monitor mode. NpcapError says, in words fit for the user, which of these is missing. While open,
    the adapter is off its network, and the channel is the one it was last on (set it with
    WlanHelper.exe, which comes with Npcap).
    """

    def __init__(self, adapter, buffer_bytes=8 * 1024 * 1024):  # pylint: disable=super-init-not-called
        self._handle = None
        self._pcap = _load()
        error = ctypes.create_string_buffer(256)
        device = rf"\Device\NPF_{adapter.guid}".encode("ascii")
        self._handle = self._pcap.pcap_create(device, error)
        if not self._handle:
            reason = error.value.decode("utf-8", "replace").strip()
            raise NpcapError(f"Npcap could not open {adapter.name}: {reason or 'unknown error'}")
        try:
            can = self._pcap.pcap_can_set_rfmon(self._handle)
            if can < 0:
                raise NpcapError(f"Npcap could not check {adapter.name} for monitor mode: {self._error()}. "
                                 "Reinstall Npcap with \"Support raw 802.11 traffic\" ticked.")
            if can == 0:
                raise NpcapError(f"{adapter.name} (or its driver) can't do monitor mode, or Npcap was installed "
                                 "without \"Support raw 802.11 traffic\".")
            for call, value in ((self._pcap.pcap_set_rfmon, 1), (self._pcap.pcap_set_snaplen, 65535),
                                (self._pcap.pcap_set_promisc, 1), (self._pcap.pcap_set_timeout, self.READ_TIMEOUT_MS),
                                (self._pcap.pcap_set_buffer_size, buffer_bytes)):
                self._check(call(self._handle, value))
            code = self._pcap.pcap_activate(self._handle)
            if code < 0:
                raise NpcapError(f"{adapter.name} would not start monitor mode: {self._error()} (run the app as "
                                 "administrator, and check no other program is using the adapter).")
            if self._pcap.pcap_datalink(self._handle) not in (RADIOTAP, RAW_80211):
                self._pcap.pcap_set_datalink(self._handle, RADIOTAP)
            self.link_type = self._pcap.pcap_datalink(self._handle)
            if self.link_type not in (RADIOTAP, RAW_80211):
                raise NpcapError(f"{adapter.name} stayed in normal mode: its driver hands over Ethernet-style frames "
                                 "only.")
            self._check(self._pcap.pcap_setmintocopy(self._handle, 0))
        except Exception:
            self.close()
            raise

    def _error(self):
        return (self._pcap.pcap_geterr(self._handle) or b"").decode("utf-8", "replace") or "unknown error"


def monitor_mode_possible(adapter):
    """(True, "") or (False, why not), without changing the adapter."""
    try:
        pcap = _load()
    except NpcapError as exc:
        return False, str(exc)
    error = ctypes.create_string_buffer(256)
    handle = pcap.pcap_create(rf"\Device\NPF_{adapter.guid}".encode("ascii"), error)
    if not handle:
        return False, error.value.decode("utf-8", "replace").strip() or "Npcap could not open the adapter"
    try:
        can = pcap.pcap_can_set_rfmon(handle)
    finally:
        pcap.pcap_close(handle)
    if can == 1:
        return True, ""
    return False, ("the adapter or its driver can't do monitor mode, or Npcap was installed without "
                   "\"Support raw 802.11 traffic\"")


def set_channel(adapter, channel, quiet=False):
    """Tunes a Wi-Fi adapter in monitor mode, with WlanHelper.exe from Npcap. quiet: ignore failures (a
    channel this country or adapter doesn't allow, while hopping)."""
    import subprocess

    helper = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "WlanHelper.exe")
    if not os.path.exists(helper):
        if quiet:
            return
        raise NpcapError("WlanHelper.exe, which comes with Npcap, was not found: the channel can't be changed")
    try:
        result = subprocess.run([helper, adapter.guid.strip("{}"), "channel", str(channel)], capture_output=True,
                                text=True, timeout=5, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError) as exc:
        if not quiet:
            raise NpcapError(f"Could not change to channel {channel}: {exc}") from exc
        return
    if result.returncode and not quiet:
        reason = (result.stdout + result.stderr).strip().splitlines()
        raise NpcapError(f"{adapter.name} would not change to channel {channel}"
                         + (f": {reason[-1]}" if reason else ""))
