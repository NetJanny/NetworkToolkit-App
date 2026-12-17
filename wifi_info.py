"""The Wi-Fi connection and the networks around it, from Windows' own wlanapi.dll."""

import contextlib
import ctypes
from collections import Counter
from ctypes import wintypes
from dataclasses import dataclass, field

_ACCESS_DENIED = 5
_CONNECTED = 1
_CURRENT_CONNECTION, _RSSI = 7, 0x10000102  # WLAN_INTF_OPCODE

_STANDARDS = {4: "802.11a", 5: "802.11b", 6: "802.11g", 7: "Wi-Fi 4 (802.11n)", 8: "Wi-Fi 5 (802.11ac)",
              10: "Wi-Fi 6 (802.11ax)", 11: "Wi-Fi 7 (802.11be)"}
_SECURITY = {1: "Open", 2: "WEP", 3: "WPA Enterprise", 4: "WPA Personal", 6: "WPA2 Enterprise", 7: "WPA2 Personal",
             8: "WPA3 Enterprise", 9: "WPA3 Personal", 10: "Enhanced Open", 11: "WPA3 Enterprise"}


class WifiError(RuntimeError):
    pass


class LocationOffError(WifiError):
    """Windows 11 hides Wi-Fi details from programs unless location access is on."""


class _Ssid(ctypes.Structure):
    _fields_ = [("length", wintypes.ULONG), ("raw", ctypes.c_ubyte * 32)]

    def text(self):
        raw = bytes(self.raw[:min(self.length, 32)])
        text = "".join(ch if ch.isprintable() else " " for ch in raw.decode("utf-8", "replace")).strip()
        return text or "(hidden)"


class _InterfaceInfo(ctypes.Structure):
    _fields_ = [("guid", ctypes.c_ubyte * 16), ("description", wintypes.WCHAR * 256), ("state", ctypes.c_int)]


class _InterfaceList(ctypes.Structure):
    _fields_ = [("count", wintypes.DWORD), ("index", wintypes.DWORD), ("first", _InterfaceInfo)]


class _Connection(ctypes.Structure):  # WLAN_CONNECTION_ATTRIBUTES
    _fields_ = [
        ("state", ctypes.c_int), ("mode", ctypes.c_int), ("profile", wintypes.WCHAR * 256),
        ("ssid", _Ssid), ("bss_type", ctypes.c_int), ("bssid", ctypes.c_ubyte * 6), ("phy", ctypes.c_int),
        ("phy_index", wintypes.ULONG), ("quality", wintypes.ULONG), ("receive", wintypes.ULONG),
        ("transmit", wintypes.ULONG),
        ("secured", wintypes.BOOL), ("one_x", wintypes.BOOL), ("auth", ctypes.c_int), ("cipher", ctypes.c_int),
    ]


class _Bss(ctypes.Structure):  # WLAN_BSS_ENTRY
    _fields_ = [
        ("ssid", _Ssid), ("phy_id", wintypes.ULONG), ("bssid", ctypes.c_ubyte * 6), ("bss_type", ctypes.c_int),
        ("phy", ctypes.c_int), ("rssi", wintypes.LONG), ("quality", wintypes.ULONG), ("in_domain", ctypes.c_ubyte),
        ("beacon", wintypes.USHORT), ("timestamp", ctypes.c_uint64), ("host_timestamp", ctypes.c_uint64),
        ("capability", wintypes.USHORT), ("frequency", wintypes.ULONG),
        ("rate_count", wintypes.ULONG), ("rates", wintypes.USHORT * 126),
        ("elements_offset", wintypes.ULONG), ("elements_size", wintypes.ULONG),
    ]


class _BssList(ctypes.Structure):
    _fields_ = [("total", wintypes.DWORD), ("count", wintypes.DWORD), ("first", _Bss)]


@dataclass
class Network:
    ssid: str
    bssid: str
    rssi: int  # dBm
    band: str
    channel: int
    width: int  # MHz
    standard: str
    security: str
    elements: tuple = field(default=(), repr=False, compare=False)  # [(id, value)], only if asked for


@dataclass
class Connection:
    adapter: str
    ssid: str
    bssid: str
    quality: int  # %
    rssi: int
    standard: str
    security: str
    receive: float  # Mbps
    transmit: float


# -------------------------------------------------------------------- reading

def band_and_channel(megahertz):
    if megahertz == 2484:
        return "2.4 GHz", 14
    if megahertz < 3000:
        return "2.4 GHz", (megahertz - 2407) // 5
    if megahertz < 5935:
        return "5 GHz", (megahertz - 5000) // 5
    return "6 GHz", (megahertz - 5950) // 5


def _elements(data):
    """[(id, value)] of the information elements in a beacon."""
    found, offset = [], 0
    while offset + 2 <= len(data):
        value = data[offset + 2:offset + 2 + data[offset + 1]]
        if len(value) < data[offset + 1]:
            break
        found.append((data[offset], value))
        offset += 2 + len(value)
    return found


def security_of(elements, privacy):
    """Security from a beacon's RSN (WPA2 / WPA3) and WPA elements."""
    for identifier, value in elements:
        if identifier != 48 or len(value) < 8:
            continue
        offset = 6  # version, group cipher
        offset += 2 + 4 * int.from_bytes(value[offset:offset + 2], "little")  # pairwise ciphers
        count = int.from_bytes(value[offset:offset + 2], "little")
        kinds = {value[offset + 2 + 4 * i + 3] for i in range(count) if offset + 6 + 4 * i <= len(value)}
        personal3, personal2 = bool(kinds & {8, 9, 24, 25}), bool(kinds & {2, 4, 6})
        if personal3 and personal2:
            return "WPA2/WPA3 Personal"
        if personal3 or personal2:
            return "WPA3 Personal" if personal3 else "WPA2 Personal"
        if kinds & {12, 13}:
            return "WPA3 Enterprise"
        if kinds & {1, 3, 5}:
            return "WPA2 Enterprise"
        return "Enhanced Open" if 18 in kinds else "WPA2"
    if any(identifier == 221 and value[:4] == b"\x00\x50\xf2\x01" for identifier, value in elements):
        return "WPA (old)"
    return "WEP (old)" if privacy else "Open"


def width_of(elements):
    """Channel width in MHz, from the HT and VHT operation elements."""
    width = 20
    for identifier, value in elements:
        if identifier == 61 and len(value) >= 2 and value[1] & 3:
            width = max(width, 40)
        elif identifier == 192 and len(value) >= 3 and value[0]:
            wide = value[0] > 1 or (value[2] and abs(value[2] - value[1]) in (8, 16))
            width = max(width, 160 if wide else 80)
    return width


def _mac(raw):
    return bytes(raw).hex(":").upper()


class Wlan:
    """An open connection to Windows' Wi-Fi service. Use it with `with`, from one thread."""

    def __init__(self):
        try:
            self._api = ctypes.WinDLL("wlanapi")
        except OSError as exc:
            raise WifiError("Windows has no Wi-Fi support installed on this PC") from exc
        pointer, handle = ctypes.c_void_p, wintypes.HANDLE
        for name, arguments in (
            ("WlanOpenHandle", [wintypes.DWORD, pointer, pointer, pointer]),
            ("WlanCloseHandle", [handle, pointer]),
            ("WlanEnumInterfaces", [handle, pointer, pointer]),
            ("WlanQueryInterface", [handle, pointer, ctypes.c_int, pointer, pointer, pointer, pointer]),
            ("WlanScan", [handle, pointer, pointer, pointer, pointer]),
            ("WlanGetNetworkBssList", [handle, pointer, pointer, ctypes.c_int, wintypes.BOOL, pointer, pointer]),
            ("WlanFreeMemory", [pointer]),
        ):
            function = getattr(self._api, name)
            function.argtypes = arguments
            function.restype = wintypes.DWORD if name != "WlanFreeMemory" else None
        self._handle = wintypes.HANDLE()
        version = wintypes.DWORD()
        self._check(self._api.WlanOpenHandle(2, None, ctypes.byref(version), ctypes.byref(self._handle)))

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._api.WlanCloseHandle(self._handle, None)

    @staticmethod
    def _check(code):
        if code == _ACCESS_DENIED:
            raise LocationOffError("Windows needs location access to be on before it shows Wi-Fi details.")
        if code == 1062:  # ERROR_SERVICE_NOT_ACTIVE
            raise WifiError("Windows' Wi-Fi service isn't running, so there is probably no Wi-Fi adapter")
        if code:
            raise WifiError(f"Windows could not read the Wi-Fi details (error {code})")

    @contextlib.contextmanager
    def _result(self, function, *arguments):
        """Calls a function whose last argument returns memory that has to be freed."""
        data = ctypes.c_void_p()
        self._check(function(self._handle, *arguments, ctypes.byref(data)))
        try:
            yield data
        finally:
            self._api.WlanFreeMemory(data)

    def adapters(self):
        """[(id, description, is connected)]"""
        with self._result(self._api.WlanEnumInterfaces, None) as data:
            listing = ctypes.cast(data, ctypes.POINTER(_InterfaceList)).contents
            start = data.value + _InterfaceList.first.offset
            items = (_InterfaceInfo * listing.count).from_address(start)
            return [(bytes(item.guid), item.description, item.state == _CONNECTED) for item in items]

    def _query(self, guid, opcode, structure):
        size, data = wintypes.DWORD(), ctypes.c_void_p()
        self._check(self._api.WlanQueryInterface(
            self._handle, guid, opcode, None, ctypes.byref(size), ctypes.byref(data), None,
        ))
        try:
            if size.value < ctypes.sizeof(structure):
                raise WifiError("Windows gave an unexpected answer about the Wi-Fi adapter")
            return structure.from_buffer_copy(ctypes.string_at(data, ctypes.sizeof(structure)))
        finally:
            self._api.WlanFreeMemory(data)

    def connection(self, guid, adapter_name):
        found = self._query(guid, _CURRENT_CONNECTION, _Connection)
        try:
            rssi = self._query(guid, _RSSI, wintypes.LONG).value
        except LocationOffError:
            raise
        except WifiError:  # not offered by every driver
            rssi = found.quality // 2 - 100
        return Connection(
            adapter_name, found.ssid.text(), _mac(found.bssid), found.quality, rssi,
            _STANDARDS.get(found.phy, "Unknown"), _SECURITY.get(found.auth, "Unknown") if found.secured else "Open",
            found.receive / 1000, found.transmit / 1000,
        )

    def scan(self, guid):
        """Asks for a fresh search. The results arrive within about four seconds."""
        self._api.WlanScan(self._handle, guid, None, None, None)  # refused while one is running: no matter

    def networks(self, guid, with_elements=False):
        with self._result(self._api.WlanGetNetworkBssList, guid, None, 3, False, None) as data:
            listing = ctypes.cast(data, ctypes.POINTER(_BssList)).contents
            start = data.value + _BssList.first.offset
            found = []
            for index in range(listing.count):
                address = start + index * ctypes.sizeof(_Bss)
                item = _Bss.from_address(address)
                elements = _elements(ctypes.string_at(address + item.elements_offset, item.elements_size))
                band, channel = band_and_channel(item.frequency // 1000)
                found.append(Network(
                    item.ssid.text(), _mac(item.bssid), item.rssi, band, channel, width_of(elements),
                    _STANDARDS.get(item.phy, "Unknown"), security_of(elements, bool(item.capability & 0x10)),
                    tuple(elements) if with_elements else (),
                ))
            return sorted(found, key=lambda network: -network.rssi)


# -------------------------------------------------------------------- meaning

def bss_load(elements):
    """(clients, channel busy %) from the BSS Load element, or None if the access point doesn't send it."""
    for identifier, value in elements:
        if identifier == 11 and len(value) >= 5:
            return int.from_bytes(value[0:2], "little"), round(value[2] * 100 / 255)
    return None


def _rsn_capabilities(value):
    """The RSN capabilities field of an RSN element, or None."""
    offset = 6
    for _ in range(2):  # pairwise ciphers, then key management suites
        if offset + 2 > len(value):
            return None
        offset += 2 + 4 * int.from_bytes(value[offset:offset + 2], "little")
    return int.from_bytes(value[offset:offset + 2], "little") if offset + 2 <= len(value) else None


def features_of(elements):
    """[(short name, meaning)] of what an access point supports, from its beacon."""
    found = []
    ids = {identifier for identifier, _ in elements}
    for identifier, value in elements:
        if identifier == 48:
            capabilities = _rsn_capabilities(value)
            if capabilities is not None and capabilities & 0x40:
                found.append(("PMF required", "Protected management frames: required"))
            elif capabilities is not None and capabilities & 0x80:
                found.append(("PMF", "Protected management frames: supported"))
        elif identifier == 127 and len(value) >= 3 and value[2] & 0x08:
            found.append(("11v", "802.11v: helps devices move to a better access point"))
        elif identifier == 255 and value[:1] == b"\x23":
            found.append(("Wi-Fi 6", "802.11ax"))
        elif identifier == 255 and value[:1] == b"\x6c":
            found.append(("Wi-Fi 7", "802.11be"))
        elif identifier == 221 and value[:4] == b"\x00\x50\xf2\x04":
            found.append(("WPS", "Wi-Fi Protected Setup: a PIN or button can join devices"))
    if 70 in ids:
        found.insert(0, ("11k", "802.11k: tells devices about nearby access points"))
    if 54 in ids:
        found.insert(0, ("11r", "802.11r: fast roaming"))
    return list(dict.fromkeys(found))


def country_of(elements):
    for identifier, value in elements:
        if identifier == 7 and len(value) >= 2:
            return value[:2].decode("ascii", "replace")
    return ""


def is_hidden(ssid, elements):
    """True for a network that doesn't broadcast its name."""
    if ssid.strip("\x00 "):
        return False
    return True


def rate_signal(rssi):
    """(words, theme colour)"""
    for limit, words, color in ((-55, "Excellent", "online"), (-67, "Good", "online"), (-75, "Weak", "warning")):
        if rssi >= limit:
            return words, color
    return "Very weak", "error"


def same_channel(networks, band, channel):
    """Access points competing for this channel. On 2.4 GHz the neighbouring ones do too."""
    reach = 4 if band == "2.4 GHz" else 0
    return [n for n in networks if n.band == band and abs(n.channel - channel) <= reach]


def channel_summary(networks):
    """[(band, "ch 1: 3, ch 6: 2")] with the number of access points per channel."""
    rows = []
    for band in ("2.4 GHz", "5 GHz", "6 GHz"):
        counts = Counter(network.channel for network in networks if network.band == band)
        if counts:
            rows.append((band, ", ".join(f"ch {channel}: {count}" for channel, count in sorted(counts.items()))))
    return rows
