"""The device record, and the list that merges what each way of searching finds."""

from dataclasses import dataclass, field

from cctv.models import normalize_mac

# What is known about a device's controller.
NEW = "new"  # not adopted by any controller
MANAGED = "managed"  # adopted, but it didn't say by which controller
LIKELY = "likely"  # on the network but silent, as adopted devices are
WAITING = "waiting"  # has reached our controller, where somebody must click Adopt
CONNECTED = "connected"  # adopted by our controller
ELSEWHERE = "elsewhere"  # connected to a different controller
PROBLEM = "problem"  # can't reach our controller
UNKNOWN = "unknown"


@dataclass
class UnifiDevice:
    ip: str = ""
    mac: str = ""
    name: str = ""
    model: str = ""
    firmware: str = ""
    state: str = UNKNOWN
    detail: str = ""  # the device's own words about its controller
    remembered: str = ""  # the date, if some details come from an earlier Check Status
    sources: set = field(default_factory=set)
    uid: int = 0
    brand: str = "Ubiquiti"  # shown by the dialogs when there is no name or model

    def merge(self, other):
        """Take everything `other` knows. Returns True if anything changed."""
        changed = False
        for name in ("ip", "name", "model", "firmware", "state"):
            new = getattr(other, name)
            if new not in ("", UNKNOWN) and new != getattr(self, name):
                setattr(self, name, new)
                changed = True
        if not other.sources <= self.sources:
            self.sources |= other.sources
            changed = True
        return changed


class DeviceMemory:
    """Names and models learnt over SSH, by MAC address: adopted devices don't give them to a
    search. `entries` is what gets saved, and never holds a login."""

    FIELDS = ("name", "model", "firmware")

    def __init__(self, entries):
        self.entries = entries

    def remember(self, device, today):
        details = {name: getattr(device, name) for name in self.FIELDS if getattr(device, name)}
        if details:
            self.entries[device.mac] = {**details, "date": today}

    def fill_in(self, device):
        """Add what is missing. Anything the device has just said itself is kept."""
        entry = self.entries.get(device.mac)
        if not isinstance(entry, dict):
            return
        for name in self.FIELDS:
            if entry.get(name) and not getattr(device, name):
                setattr(device, name, str(entry[name]))
                device.remembered = str(entry.get("date") or "an earlier check")


class DeviceRegistry:
    """One record per MAC address. The IP can't tell devices apart: without a DHCP server,
    every new access point is on the same fallback address (192.168.1.20)."""

    def __init__(self, oui_dict):
        self._oui = oui_dict
        self.devices = []

    def is_ubiquiti(self, mac):
        return "ubiquiti" in self._oui.get(normalize_mac(mac).replace(":", "")[:6], "").lower()

    def add(self, device):
        """Merge in a sighting. Returns the new or changed record, or None."""
        for known in self.devices:
            if known.mac == device.mac:
                return known if known.merge(device) else None
        device.uid = len(self.devices) + 1
        self.devices.append(device)
        return device
