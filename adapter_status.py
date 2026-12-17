"""Live status of the network adapters in use: Ethernet, Wi-Fi and VPNs.

Everything comes from Windows' iphlpapi and wlanapi, so a poll takes a few milliseconds and starts no process.
Pings and internet checks run on a small pool and are picked up by a later poll, so a poll never waits for them.
"""

import concurrent.futures
import ctypes
import re
import socket
import time
import uuid
from collections import deque
from ctypes import wintypes
from dataclasses import dataclass, field

import wifi_info
import windows_net

ETHERNET, WIFI, VPN = "ethernet", "wifi", "vpn"

AF_INET = 2
_ERROR_BUFFER_OVERFLOW = 111
_GAA_FLAGS = 0x2 | 0x4 | 0x80  # skip anycast and multicast, include gateways
_DHCP_ENABLED = 0x4
_OPER_UP = 1
_IF_ETHERNET, _IF_PPP, _IF_WIFI, _IF_TUNNEL = 6, 23, 71, 131

INTERNET_HOSTS = (("1.1.1.1", 443), ("8.8.8.8", 443))
_VPN_WORDS = re.compile(
    r"vpn|wireguard|wintun|tap-|tun\b|tunnel|tailscale|zerotier|anyconnect|forti|globalprotect|pangp|sonicwall"
    r"|juniper|pulse secure|zscaler|cloudflare warp|nordlynx|openvpn|proton|mullvad|surfshark|ipsec|l2tp|pptp|sstp",
    re.IGNORECASE,
)
# Virtual adapters that are not VPNs: they are left out of the window.
_NOT_VPN = re.compile(r"hyper-v|virtualbox|vmware|loopback|bluetooth|wsl|docker|npcap", re.IGNORECASE)

PING_SECONDS = 2.0
INTERNET_SECONDS = 5.0
LOST_SECONDS = 2.0  # how often to check again while the internet can't be reached
WIFI_DETAIL_SECONDS = 5.0
HISTORY = 40  # pings kept for the strip of bars


# -------------------------------------------------------------------- Windows structures

class _Header(ctypes.Union):
    _fields_ = [("alignment", ctypes.c_uint64), ("pair", wintypes.ULONG * 2)]


class _SocketAddress(ctypes.Structure):
    _fields_ = [("sockaddr", ctypes.c_void_p), ("length", ctypes.c_int)]

    def ipv4(self):
        if not self.sockaddr or self.length < 8:
            return ""
        data = ctypes.string_at(self.sockaddr, 8)
        return socket.inet_ntoa(data[4:8]) if int.from_bytes(data[:2], "little") == AF_INET else ""


class _Unicast(ctypes.Structure):  # IP_ADAPTER_UNICAST_ADDRESS_LH
    pass


_Unicast._fields_ = [
    ("header", _Header), ("next", ctypes.POINTER(_Unicast)), ("address", _SocketAddress),
    ("prefix_origin", ctypes.c_int), ("suffix_origin", ctypes.c_int), ("dad_state", ctypes.c_int),
    ("valid_lifetime", wintypes.ULONG), ("preferred_lifetime", wintypes.ULONG), ("lease_lifetime", wintypes.ULONG),
    ("prefix_length", ctypes.c_ubyte),
]


class _Listed(ctypes.Structure):  # the gateway and DNS server entries share this shape
    pass


_Listed._fields_ = [("header", _Header), ("next", ctypes.POINTER(_Listed)), ("address", _SocketAddress)]


class _Adapter(ctypes.Structure):  # IP_ADAPTER_ADDRESSES_LH, as far as it is read
    pass


_Adapter._fields_ = [
    ("header", _Header), ("next", ctypes.POINTER(_Adapter)), ("adapter_name", ctypes.c_char_p),
    ("first_unicast", ctypes.POINTER(_Unicast)), ("first_anycast", ctypes.c_void_p),
    ("first_multicast", ctypes.c_void_p), ("first_dns", ctypes.POINTER(_Listed)),
    ("dns_suffix", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p), ("friendly_name", ctypes.c_wchar_p),
    ("physical_address", ctypes.c_ubyte * 8), ("physical_address_length", wintypes.ULONG),
    ("flags", wintypes.ULONG), ("mtu", wintypes.ULONG), ("if_type", wintypes.ULONG), ("oper_status", ctypes.c_int),
    ("ipv6_if_index", wintypes.ULONG), ("zone_indices", wintypes.ULONG * 16), ("first_prefix", ctypes.c_void_p),
    ("transmit_link_speed", ctypes.c_uint64), ("receive_link_speed", ctypes.c_uint64),
    ("first_wins", ctypes.c_void_p), ("first_gateway", ctypes.POINTER(_Listed)),
]


class _IfRow(ctypes.Structure):  # MIB_IF_ROW2
    _fields_ = [
        ("luid", ctypes.c_uint64), ("index", wintypes.ULONG), ("guid", ctypes.c_ubyte * 16),
        ("alias", wintypes.WCHAR * 257), ("description", wintypes.WCHAR * 257),
        ("physical_address_length", wintypes.ULONG), ("physical_address", ctypes.c_ubyte * 32),
        ("permanent_physical_address", ctypes.c_ubyte * 32), ("mtu", wintypes.ULONG), ("type", wintypes.ULONG),
        ("tunnel_type", ctypes.c_int), ("media_type", ctypes.c_int), ("physical_medium_type", ctypes.c_int),
        ("access_type", ctypes.c_int), ("direction_type", ctypes.c_int), ("status_flags", ctypes.c_ubyte),
        ("oper_status", ctypes.c_int), ("admin_status", ctypes.c_int), ("media_connect_state", ctypes.c_int),
        ("network_guid", ctypes.c_ubyte * 16), ("connection_type", ctypes.c_int),
        ("transmit_link_speed", ctypes.c_uint64), ("receive_link_speed", ctypes.c_uint64),
    ] + [(name, ctypes.c_uint64) for name in (
        "in_octets", "in_ucast_pkts", "in_nucast_pkts", "in_discards", "in_errors", "in_unknown_protos",
        "in_ucast_octets", "in_multicast_octets", "in_broadcast_octets", "out_octets", "out_ucast_pkts",
        "out_nucast_pkts", "out_discards", "out_errors", "out_ucast_octets", "out_multicast_octets",
        "out_broadcast_octets", "out_q_len",
    )]


_iphlpapi = ctypes.WinDLL("iphlpapi")
_iphlpapi.GetAdaptersAddresses.argtypes = [
    wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG),
]
_iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG
_iphlpapi.GetIfEntry2.argtypes = [ctypes.POINTER(_IfRow)]
_iphlpapi.GetIfEntry2.restype = wintypes.ULONG


# -------------------------------------------------------------------- reading

@dataclass
class RawAdapter:
    index: int
    guid: str  # "{...}", as wlanapi knows the adapter
    name: str
    description: str
    if_type: int
    up: bool
    addresses: list  # [(ip, prefix length)]
    gateway: str
    dns: list
    dhcp: bool
    link_speed: int  # bits per second


def _walk(pointer):
    while pointer:
        item = pointer.contents
        yield item
        pointer = item.next


def read_adapters():
    """Every adapter Windows has, with its IPv4 settings."""
    size = wintypes.ULONG(16 * 1024)
    for _ in range(4):
        buffer = ctypes.create_string_buffer(size.value)
        code = _iphlpapi.GetAdaptersAddresses(AF_INET, _GAA_FLAGS, None, buffer, ctypes.byref(size))
        if code != _ERROR_BUFFER_OVERFLOW:
            break
    else:
        code = _ERROR_BUFFER_OVERFLOW
    if code == 232:  # ERROR_NO_DATA: no adapter has an IPv4 address
        return []
    if code:
        raise OSError(f"Windows could not list the network adapters (error {code})")
    found = []
    for adapter in _walk(ctypes.cast(buffer, ctypes.POINTER(_Adapter))):
        addresses = [(item.address.ipv4(), item.prefix_length) for item in _walk(adapter.first_unicast)]
        gateways = [item.address.ipv4() for item in _walk(adapter.first_gateway)]
        found.append(RawAdapter(
            index=adapter.header.pair[1],
            guid=(adapter.adapter_name or b"").decode("ascii", "replace").upper(),
            name=adapter.friendly_name or "",
            description=adapter.description or "",
            if_type=adapter.if_type,
            up=adapter.oper_status == _OPER_UP,
            addresses=[(ip, prefix) for ip, prefix in addresses if ip],
            gateway=next((ip for ip in gateways if ip and ip != "0.0.0.0"), ""),
            dns=[ip for ip in (item.address.ipv4() for item in _walk(adapter.first_dns)) if ip],
            dhcp=bool(adapter.flags & _DHCP_ENABLED),
            link_speed=adapter.receive_link_speed if adapter.receive_link_speed < 1 << 62 else 0,
        ))
    return found


def read_counters(index):
    """(bytes received, bytes sent, is a hardware adapter), or None if the adapter has gone."""
    row = _IfRow(index=index)
    if _iphlpapi.GetIfEntry2(ctypes.byref(row)):
        return None
    return row.in_octets, row.out_octets, bool(row.status_flags & 1)


def kind_of(adapter, hardware):
    """ETHERNET, WIFI, VPN, or None for adapters the window leaves out."""
    text = f"{adapter.name} {adapter.description}"
    if adapter.if_type == _IF_WIFI:
        return WIFI
    if adapter.if_type in (_IF_PPP, _IF_TUNNEL) or (not hardware and _VPN_WORDS.search(text)):
        return VPN
    if adapter.if_type == _IF_ETHERNET and hardware and not _NOT_VPN.search(text):
        return ETHERNET
    return None


def _connect(target, source=""):
    """Milliseconds to open a TCP connection, or None. With `source`, only through that address's adapter."""
    started = time.perf_counter()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            if source:
                connection.bind((source, 0))
            connection.connect(target)
    except OSError:
        return None
    return (time.perf_counter() - started) * 1000


def internet_check(source=""):
    """Milliseconds to reach a well-known server, or None if none could be reached."""
    for target in INTERNET_HOSTS:
        milliseconds = _connect(target, source)
        if milliseconds is not None:
            return milliseconds
    return None


def ping_once(ip):
    echo = windows_net.ping(ip, timeout_ms=1000)
    if echo and echo.status == windows_net.ICMP_OK:
        return float(echo.milliseconds)
    return None


# -------------------------------------------------------------------- Wi-Fi extras

def access_point_name(elements):
    """The name an access point puts in its beacon: Cisco and Aruba do. '' if it gives none."""
    for identifier, value in elements:
        if identifier == 133 and len(value) >= 26:  # Cisco CCX: the name follows ten other bytes
            raw = value[10:26]
        elif identifier == 221 and value[:3] == b"\x00\x0b\x86" and len(value) > 5 and value[3] == 3:  # Aruba
            raw = value[5:]
        else:
            continue
        name = raw.split(b"\x00")[0].decode("utf-8", "replace").strip()
        if name and name.isprintable():
            return name
    return ""


@dataclass
class WifiDetail:
    ssid: str = ""
    bssid: str = ""
    quality: int = 0
    rssi: int = 0
    standard: str = ""
    security: str = ""
    receive: float = 0.0  # Mbps
    transmit: float = 0.0
    band: str = ""
    channel: int = 0
    ap_name: str = ""
    problem: str = ""  # why there are no details, if there are none


# -------------------------------------------------------------------- the snapshot

@dataclass
class Status:
    index: int
    kind: str
    name: str
    description: str
    addresses: list
    gateway: str
    dns: list
    dhcp: bool
    link_speed: int
    receive_rate: float = 0.0  # bytes per second
    send_rate: float = 0.0
    ping_target: str = ""
    pings: list = field(default_factory=list)  # oldest first: milliseconds, or None for no answer
    internet: object = None  # None not known yet, else milliseconds or False
    up_since: float = 0.0  # time.monotonic()
    seen_from_start: bool = False  # already up when watching began, so up_since is a lower bound
    carries_internet: bool = False  # Windows sends internet traffic through it
    wifi: object = None  # WifiDetail


@dataclass
class Snapshot:
    adapters: list
    internet: object = None  # None not known yet, else milliseconds or False
    internet_adapter: str = ""  # name of the adapter internet traffic leaves by
    problem: str = ""


def guid_text(raw):
    return "{" + str(uuid.UUID(bytes_le=bytes(raw))).upper() + "}"


class Monitor:
    """Call poll() about once a second, always from the same thread; call close() at the end."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="status")
        self._started = clock()
        self._first_poll = True
        self._counters = {}  # index -> (time, received, sent)
        self._rates = {}  # index -> (received, sent) bytes per second
        self._pings = {}  # index -> deque of results
        self._up_since = {}  # index -> (time, already up when watching began)
        self._jobs = {}  # key -> Future
        self._due = {}  # key -> time
        self._internet = {}  # index or "all" -> result
        self._shown = set()  # adapter indexes in the last poll
        self._wlan = None
        self._wlan_problem = ""
        self._wifi = {}  # guid -> WifiDetail
        self._wifi_extras = {}  # guid -> (bssid, band, channel, ap name)

    def close(self):
        self._pool.shutdown(wait=False, cancel_futures=True)
        if self._wlan is not None:
            self._wlan.__exit__(None, None, None)
            self._wlan = None

    # ---------------------------------------------------------------- background jobs

    def _run(self, key, every, function, *arguments):
        """Starts function(*arguments) when it is due, and returns the last finished result (or None)."""
        job = self._jobs.get(key)
        if job is not None and job.done():
            del self._jobs[key]
            try:
                return_value = job.result()
            except Exception:
                return_value = None
            self._store(key, return_value)
        if key not in self._jobs and self._clock() >= self._due.get(key, 0):
            self._due[key] = self._clock() + every
            self._jobs[key] = self._pool.submit(function, *arguments)

    def _check_internet_soon(self, index=None, within=0.0):
        """Brings the next internet check forward: for one adapter, and the overall one."""
        for key in (("internet", index), ("internet", "all")) if index is not None else (("internet", "all"),):
            self._due[key] = min(self._due.get(key, 0), self._clock() + within)

    def _store(self, key, result):
        kind, index = key[0], key[1]
        if kind == "ping":
            pings = self._pings.setdefault(index, deque(maxlen=HISTORY))
            if pings and (pings[-1] is None) != (result is None):
                self._check_internet_soon(index)  # the router stopped answering, or started again
            pings.append(result)
        elif kind == "internet":
            self._internet[index] = result if result is not None else False
            if result is None:  # lost: keep looking, so its return shows quickly
                self._check_internet_soon(None if index == "all" else index, LOST_SECONDS)

    def _forget(self, index):
        for store in (self._counters, self._rates, self._pings, self._up_since, self._internet):
            store.pop(index, None)
        for key in [key for key in self._due if key[1] == index]:
            self._due.pop(key, None)

    # ---------------------------------------------------------------- Wi-Fi

    def _read_wifi(self):
        """{guid: WifiDetail} for the connected Wi-Fi adapters."""
        try:
            if self._wlan is None:
                self._wlan = wifi_info.Wlan()
            details = {}
            for raw_guid, name, connected in self._wlan.adapters():
                if not connected:
                    continue
                guid = guid_text(raw_guid)
                try:
                    connection = self._wlan.connection(raw_guid, name)
                except wifi_info.LocationOffError:
                    raise
                except wifi_info.WifiError:
                    continue  # it disconnected just now
                detail = WifiDetail(
                    connection.ssid, connection.bssid, connection.quality, connection.rssi, connection.standard,
                    connection.security, connection.receive, connection.transmit,
                )
                extras = self._wifi_extras.get(guid)
                if extras is None or extras[0] != detail.bssid or self._clock() >= self._due.get(("wifi", guid), 0):
                    self._due[("wifi", guid)] = self._clock() + WIFI_DETAIL_SECONDS
                    extras = self._access_point(raw_guid, detail.bssid)
                    self._wifi_extras[guid] = extras
                detail.band, detail.channel, detail.ap_name = extras[1:]
                details[guid] = detail
            self._wlan_problem = ""
            return details
        except wifi_info.LocationOffError:
            self._wlan_problem = "Turn on location access in Windows to see the Wi-Fi name and signal."
        except wifi_info.WifiError as exc:
            self._wlan_problem = str(exc)
        if self._wlan is not None:
            self._wlan.__exit__(None, None, None)
            self._wlan = None
        return {}

    def _access_point(self, raw_guid, bssid):
        """(bssid, band, channel, access point name) from the last search Windows did; it starts none."""
        try:
            for network in self._wlan.networks(raw_guid, with_elements=True):
                if network.bssid == bssid:
                    return bssid, network.band, network.channel, access_point_name(network.elements)
        except wifi_info.WifiError:
            pass
        return bssid, "", 0, ""

    # ---------------------------------------------------------------- the poll

    def poll(self):
        now = self._clock()
        try:
            adapters = read_adapters()
        except OSError as exc:
            return Snapshot([], problem=str(exc))
        route = windows_net.route_index(INTERNET_HOSTS[0][0])
        wifi = None
        shown = []
        for adapter in adapters:
            if not adapter.up:
                continue
            counters = read_counters(adapter.index)
            if counters is None:
                continue
            kind = kind_of(adapter, counters[2])
            if kind is None or (kind != WIFI and not adapter.addresses):
                continue
            if kind == WIFI and wifi is None:
                wifi = self._read_wifi()
            shown.append(self._status(adapter, kind, counters, now, route, wifi))

        for index in set(self._up_since) - {status.index for status in shown}:
            self._forget(index)
        indexes = {status.index for status in shown}
        if indexes != self._shown and not self._first_poll:
            self._check_internet_soon()  # an adapter connected or went away
        self._shown = indexes
        self._run(("internet", "all"), INTERNET_SECONDS, internet_check)
        self._first_poll = False
        order = {ETHERNET: 0, WIFI: 1, VPN: 2}
        shown.sort(key=lambda status: (order[status.kind], not status.carries_internet, status.name.lower()))
        snapshot = Snapshot(shown, self._internet.get("all"))
        snapshot.internet_adapter = next((status.name for status in shown if status.carries_internet), "")
        return snapshot

    def _status(self, adapter, kind, counters, now, route, wifi):
        index = adapter.index
        status = Status(
            index, kind, adapter.name, adapter.description, adapter.addresses, adapter.gateway, adapter.dns,
            adapter.dhcp, adapter.link_speed, carries_internet=index == route,
        )
        if index not in self._up_since:
            self._up_since[index] = (now, self._first_poll)
        status.up_since, status.seen_from_start = self._up_since[index]

        previous = self._counters.get(index)
        self._counters[index] = (now, counters[0], counters[1])
        if previous and now > previous[0]:
            elapsed = now - previous[0]
            self._rates[index] = (
                max(0, counters[0] - previous[1]) / elapsed, max(0, counters[1] - previous[2]) / elapsed,
            )
        status.receive_rate, status.send_rate = self._rates.get(index, (0.0, 0.0))

        if kind == WIFI:
            status.wifi = (wifi or {}).get(adapter.guid) or WifiDetail(problem=self._wlan_problem)

        # What to ping: the router, or for a VPN without one its DNS server, or the internet through it.
        target = adapter.gateway or (adapter.dns[0] if kind == VPN and adapter.dns else "")
        if not target and kind == VPN and status.carries_internet:
            target = INTERNET_HOSTS[0][0]
        status.ping_target = target
        if target:
            self._run(("ping", index), PING_SECONDS, ping_once, target)
        status.pings = list(self._pings.get(index, ()))

        # A VPN carries internet traffic or not (split tunnel), which `carries_internet` says already.
        if kind != VPN and adapter.gateway and adapter.addresses:
            self._run(("internet", index), INTERNET_SECONDS, internet_check, adapter.addresses[0][0])
            status.internet = self._internet.get(index)
        return status


# -------------------------------------------------------------------- text

def rate_text(bytes_per_second):
    bits = bytes_per_second * 8
    for limit, unit in ((1e9, "Gb/s"), (1e6, "Mb/s"), (1e3, "kb/s")):
        if bits >= limit:
            value = bits / limit
            return f"{value:.1f} {unit}" if value < 100 else f"{value:.0f} {unit}"
    return f"{bits:.0f} b/s"


def link_speed_text(bits):
    if bits <= 0:
        return ""
    if bits >= 1e9:
        return f"{bits / 1e9:g} Gbps"
    return f"{bits / 1e6:g} Mbps"


def duration_text(seconds):
    seconds = int(max(0, seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m {seconds:02d}s"
    return f"{seconds}s"


def ping_summary(pings):
    """(last answer in ms or None, average ms or None, loss %), over the pings kept."""
    if not pings:
        return None, None, 0
    answered = [ms for ms in pings if ms is not None]
    average = sum(answered) / len(answered) if answered else None
    return pings[-1], average, round(100 * (len(pings) - len(answered)) / len(pings))
