"""The device record shared by every brand, and the list that merges what each scan finds."""

import ipaddress
import re
from dataclasses import dataclass, field

DAHUA = "Dahua"
HIKVISION = "Hikvision"
UNIVIEW = "Uniview"
AJAX = "Ajax"
BRANDS = (DAHUA, HIKVISION, UNIVIEW, AJAX)
OTHER = "Other"  # any other maker's CCTV equipment: `maker` says whose, if known
GROUPS = (*BRANDS, OTHER)

# Set-up state reported by the device itself.
NEEDS_SETUP = "needs_setup"  # factory state: no admin password yet
READY = "ready"
UNKNOWN = "unknown"

# Text looked for in the registered owner of a MAC prefix (oui.csv).
_OUI_MARKERS = (
    ("dahua", DAHUA),
    ("hikvision", HIKVISION),
    ("uniview", UNIVIEW),
    ("ajax systems", AJAX),
)

# Makers of nothing (or little) but CCTV, so a MAC address alone is enough to list a device.
_OTHER_OUI_MARKERS = (
    ("axis communications", "Axis"), ("hanwha vision", "Hanwha"), ("hanwha techwin", "Hanwha"),
    ("samsung techwin", "Hanwha"), ("vivotek", "Vivotek"), ("mobotix", "Mobotix"), ("reolink", "Reolink"),
    ("avigilon", "Avigilon"), ("milesight", "Milesight"), ("tiandy", "Tiandy"), ("amcrest", "Amcrest"),
    ("acti corporation", "ACTi"), ("geovision", "GeoVision"), ("arecont vision", "Arecont"),
    ("verkada", "Verkada"), ("ezviz", "EZVIZ"), ("lorex technology", "Lorex"), ("swann communications", "Swann"),
    ("dallmeier", "Dallmeier"), ("sunell", "Sunell"), ("tvt co", "TVT"), ("raysharp", "Raysharp"),
    ("march networks", "March Networks"), ("provision-isr", "Provision-ISR"), ("i-pro co", "i-PRO"),
)


def normalize_mac(mac):
    """'c0-39-5a-…' -> 'C0:39:5A:…'; '' if it isn't a usable MAC address."""
    digits = re.sub(r"[^0-9A-F]", "", str(mac or "").upper())
    if len(digits) != 12 or digits in ("0" * 12, "F" * 12):
        return ""
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def valid_ip(value):
    """The address as text, or '' if it isn't a usable IPv4 address."""
    try:
        address = ipaddress.IPv4Address(str(value or "").strip())
    except ValueError:
        return ""
    return "" if address.is_unspecified else str(address)


def clean_text(value, limit=120):
    """Text from the network, made safe to show: one line, printable, bounded."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(value or ""))
    return " ".join(text.split())[:limit]


def to_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return 0
    return port if 0 < port < 65536 else 0


def brand_from_mac(mac, oui_dict):
    owner = oui_dict.get(normalize_mac(mac).replace(":", "")[:6], "").lower()
    return next((brand for marker, brand in _OUI_MARKERS if marker in owner), "")


def other_maker_from_mac(mac, oui_dict):
    """Name of a CCTV maker outside the four main brands, or ''."""
    owner = oui_dict.get(normalize_mac(mac).replace(":", "")[:6], "").lower()
    return next((name for marker, name in _OTHER_OUI_MARKERS if marker in owner), "")


@dataclass
class CctvDevice:
    brand: str = ""
    maker: str = ""  # only for OTHER: the name to show
    ip: str = ""
    mac: str = ""
    name: str = ""
    model: str = ""
    device_class: str = ""  # the maker's own name for the kind of device, if reported
    serial: str = ""
    firmware: str = ""
    mask: str = ""
    gateway: str = ""
    dhcp: bool | None = None  # None: not reported
    http_port: int = 0
    device_port: int = 0  # the brand's own service port (37777, 8000…)
    setup: str = UNKNOWN
    open_ports: list = field(default_factory=list)
    endpoint: str = ""  # permanent ONVIF id: tells apart two devices on one IP
    shared_with: list = field(default_factory=list)  # MACs of other devices using the same IP
    sources: set = field(default_factory=set)  # "Dahua search", "ONVIF", "MAC address"…
    uid: int = 0

    def merge(self, other, overwrite=False):
        """Take what `other` knows and this record doesn't (or, with `overwrite`, everything
        it knows). Returns True if anything changed."""
        changed = False
        if self.brand == OTHER and other.brand in BRANDS:
            self.brand, self.maker, changed = other.brand, "", True
        for name in ("brand", "maker", "ip", "mac", "name", "model", "device_class", "serial", "firmware", "mask",
                     "gateway", "dhcp", "http_port", "device_port", "setup", "open_ports", "endpoint", "shared_with"):
            new, current = getattr(other, name), getattr(self, name)
            empty = (None, "", 0, UNKNOWN, [])
            # `False` is a real DHCP answer, but compares equal to 0.
            if new is not False and new in empty:
                continue
            if (overwrite or (current is not False and current in empty)) and new != current:
                setattr(self, name, new)
                changed = True
        if not other.sources <= self.sources:
            self.sources |= other.sources
            changed = True
        return changed


class DeviceRegistry:
    """One record per physical device, whichever way (and however often) it answered.

    An IP address alone doesn't identify a device: factory-fresh cameras all start on the
    same one. The MAC address decides, then the ONVIF id, and only then the IP.
    """

    def __init__(self, oui_dict):
        self._oui = oui_dict
        self._devices = []
        # (ip, endpoint) -> ONVIF device of no known brand. Kept back until list_unbranded(),
        # as its MAC address may still show that it is one of the main brands.
        self._unbranded = {}
        self._macs = {}  # ip -> MACs of every host seen there, whoever made it
        self._next_uid = 1

    @property
    def devices(self):
        return list(self._devices)

    @property
    def unbranded_count(self):
        return len(self._unbranded)

    def _find(self, device):
        if device.mac:
            for known in self._devices:
                if known.mac == device.mac:
                    return known
        same_ip = [
            known for known in self._devices
            if device.ip and known.ip == device.ip
            and not (known.mac and device.mac)
            and not (known.endpoint and device.endpoint and known.endpoint != device.endpoint)
            and (known.brand == device.brand or known.brand in ("", OTHER) or device.brand in ("", OTHER))
        ]
        for known in same_ip:
            if device.endpoint and known.endpoint == device.endpoint:
                return known
        for known in same_ip:
            if device.model and known.model == device.model:
                return known
        return same_ip[0] if same_ip else None

    def _is_ambiguous(self, device):
        """No MAC, and several devices on that IP it could equally belong to."""
        if device.mac or not device.ip:
            return False
        rivals = [known for known in self._devices if known.ip == device.ip and known.mac]
        return len(rivals) > 1 and not any(
            (device.endpoint and known.endpoint == device.endpoint) or (device.model and known.model == device.model)
            for known in rivals
        )

    def _spare_mac(self, device):
        """The MAC seen at this device's IP, if only one can be meant."""
        taken = {known.mac for known in self._devices}
        spare = [mac for mac in self._macs.get(device.ip, ()) if mac not in taken]
        matching = [mac for mac in spare if device.brand and brand_from_mac(mac, self._oui) == device.brand]
        choice = matching or spare
        return choice[0] if len(choice) == 1 else ""

    def add(self, device, precise=False):
        """Merge in a sighting. Returns the changed/new record, or None if nothing is new.

        `precise`: from the brand's own protocol, which beats what ONVIF or ARP said.
        """
        if not device.mac and device.endpoint:
            # Some makers end the id with the MAC. Others put random digits there, so it
            # only counts if it starts with a prefix registered to this brand.
            mac = normalize_mac(device.endpoint[-12:])
            owner = brand_from_mac(mac, self._oui)
            if owner and device.brand in ("", owner):
                device.mac = mac
        if device.mac and device.ip:
            self._macs.setdefault(device.ip, set()).add(device.mac)

        held = [key for key in self._unbranded if key[0] == device.ip and device.ip]
        if device.endpoint:
            held = [key for key in held if key[1] == device.endpoint]
        if len(held) == 1:
            device.merge(self._unbranded[held[0]])
        if not device.brand:
            self._set_brand(device)
        if self._is_ambiguous(device):
            return None  # better blank than another camera's details
        known = self._find(device)
        if known is None and not device.mac:
            device.mac = self._spare_mac(device)
            if not device.brand:
                self._set_brand(device)
        if known is not None or device.brand in GROUPS:
            for key in held if len(held) == 1 else ():
                del self._unbranded[key]
        if known is not None:
            return known if known.merge(device, overwrite=precise) else None
        if device.brand not in GROUPS:
            if "ONVIF" in device.sources:
                self._unbranded[(device.ip, device.endpoint)] = device
            return None
        return self._append(device)

    def _set_brand(self, device):
        device.brand = brand_from_mac(device.mac, self._oui)
        if not device.brand:
            maker = other_maker_from_mac(device.mac, self._oui)
            if maker:
                device.brand, device.maker = OTHER, maker

    def _append(self, device):
        if device.brand != OTHER:
            device.maker = ""
        device.uid = self._next_uid
        self._next_uid += 1
        self._devices.append(device)
        return device

    def list_unbranded(self):
        """The ONVIF devices still of no main brand, now listed as OTHER."""
        waiting, self._unbranded = list(self._unbranded.values()), {}
        for device in waiting:
            device.brand = OTHER
        return [self._append(device) for device in waiting]

    def mark_shared(self, answers):
        """Fill in `shared_with`. `answers`: {ip: MACs that answered ARP for it}.
        Returns the records that changed."""
        # A router doing "proxy ARP" answers for many addresses: that isn't a clash.
        counts = {}
        for macs in answers.values():
            for mac in macs:
                counts[mac] = counts.get(mac, 0) + 1
        changed = []
        for device in self._devices:
            if not device.ip:
                continue
            others = {known.mac or "unknown MAC" for known in self._devices
                      if known is not device and known.ip == device.ip}
            answered = {mac for mac in answers.get(device.ip, ()) if counts[mac] == 1}
            if len(answered) > 1:
                others |= answered - {device.mac}
            if sorted(others) != device.shared_with:
                device.shared_with = sorted(others)
                changed.append(device)
        return changed
