"""What a Wi-Fi adapter in monitor mode hears: every frame on its channel, from every network.

dissect() reads one captured frame (with or without its radiotap header) and Air keeps the picture:
access points with their clients, retries and airtime; client devices and the networks they look
for; deauthentication floods, failed joins and rates that waste airtime. No Qt here, so it is
easy to test. A monitor-mode adapter hears one channel at a time.
"""

import struct
import time
from collections import Counter, deque
from dataclasses import dataclass, field, replace
from datetime import datetime

import wifi_info
from network_insight import Event, Tile
from traffic_watch import Finding

BROADCAST = "FF:FF:FF:FF:FF:FF"
MANAGEMENT, CONTROL, DATA = 0, 1, 2
BEACON, PROBE_REQUEST, PROBE_RESPONSE = 8, 4, 5
ASSOC_REQUEST, ASSOC_RESPONSE, REASSOC_REQUEST, REASSOC_RESPONSE = 0, 1, 2, 3
DISASSOC, AUTH, DEAUTH, ACTION = 10, 11, 12, 13
EAPOL_LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"

DEAUTH_FLOOD = 20  # deauthentications and disassociations in WINDOW seconds
WINDOW = 10.0
RETRY_HIGH, RETRY_BAD = 15, 30  # % of frames sent again
BUSY_HIGH = 60  # % of airtime estimated in use
SLOW_RATE = 12  # Mbps and below count as slow, old rates
SLOW_SHARE = 30  # % of airtime at slow rates that is worth a warning
BAD_FCS = 10  # % of frames damaged in the air
EAPOL_TRIES = 3  # handshakes started without finishing, before calling it a failed join
GONE_SECONDS = 120.0
REPEAT_SECONDS = 300.0

REASONS = {
    1: "unspecified", 2: "previous authentication no longer valid", 3: "the device is leaving",
    4: "inactive too long", 5: "the access point is full", 6: "frame from a device not joined",
    7: "frame from a device not associated", 8: "the device is leaving the access point",
    9: "not authenticated", 14: "message integrity check failure", 15: "4-way handshake timeout (wrong password?)",
    16: "group key handshake timeout", 23: "802.1X authentication failed", 34: "too many lost frames",
}
STATUS = {1: "refused", 12: "refused for another reason", 17: "the access point is full",
          37: "request declined", 53: "invalid password identifier", 77: "authentication method not supported"}


def _mac(raw):
    return raw.hex(":").upper()


@dataclass
class Frame:
    kind: int  # MANAGEMENT, CONTROL or DATA
    subtype: int
    length: int  # bytes in the air
    to: str = ""  # receiver
    sender: str = ""  # transmitter, "" for control frames without one
    bssid: str = ""
    retry: bool = False
    protected: bool = False
    power_save: bool = False
    bad_fcs: bool = False
    rssi: int | None = None  # dBm
    rate: float | None = None  # Mbps, from the radio header
    frequency: int = 0  # MHz
    body: bytes = b""  # after the 802.11 header
    from_ds: bool = False
    to_ds: bool = False


# ------------------------------------------------------------------ reading frames

# radiotap fields in order, up to VHT: (alignment, size)
_RADIOTAP = [(8, 8), (1, 1), (1, 1), (2, 4), (1, 2), (1, 1), (1, 1), (2, 2), (2, 2), (2, 2), (1, 1), (1, 1), (1, 1),
             (1, 1), (2, 2), (2, 2), (1, 1), (1, 1), (4, 8), (1, 3), (4, 8), (2, 12)]
_HT_RATES = (6.5, 13, 19.5, 26, 39, 52, 58.5, 65)  # Mbps for one stream at 20 MHz
_VHT_RATES = _HT_RATES + (78, 86.7)
_VHT_WIDTHS = {0: 1, 1: 27 / 13, 2: 27 / 13, 3: 27 / 13, 4: 4.5, 11: 9}  # bandwidth code -> times the 20 MHz rate
MODERN_RATE = 100.0  # Mbps assumed for data frames whose rate the radio header doesn't give


def _ht_rate(field):
    known, flags, index = field
    rate = _HT_RATES[index % 8] * (index // 8 + 1)
    if known & 1 and flags & 3 == 1:
        rate *= 27 / 13  # 40 MHz: 108 data subcarriers, not 52
    return rate * (10 / 9 if known & 4 and flags & 4 else 1)  # short guard interval


def _vht_rate(field):
    width = _VHT_WIDTHS.get(field[3] & 0x1F, 1)
    for user in field[4:8]:
        mcs, streams = user >> 4, user & 15
        if streams and mcs < len(_VHT_RATES):
            return _VHT_RATES[mcs] * streams * width * (10 / 9 if field[2] & 4 else 1)
    return None


def _radiotap(raw):
    """(header length, flags, rate in Mbps, frequency, signal dBm) from a radiotap header."""
    if len(raw) < 8 or raw[0] != 0:
        raise ValueError("not a radiotap header")
    length = struct.unpack_from("<H", raw, 2)[0]
    present = [struct.unpack_from("<I", raw, 4)[0]]
    offset = 8
    while present[-1] & 0x80000000 and offset + 4 <= length:
        present.append(struct.unpack_from("<I", raw, offset)[0])
        offset += 4
    flags, rate, frequency, signal = 0, None, 0, None
    for bit, (align, size) in enumerate(_RADIOTAP):
        if not present[0] & (1 << bit):
            continue
        offset = (offset + align - 1) // align * align
        if offset + size > length:
            break
        if bit == 1:
            flags = raw[offset]
        elif bit == 2 and raw[offset]:
            rate = raw[offset] / 2
        elif bit == 3:
            frequency = struct.unpack_from("<H", raw, offset)[0]
        elif bit == 5:
            signal = struct.unpack_from("<b", raw, offset)[0]
        elif bit == 19 and raw[offset + 2] < 32:
            rate = round(_ht_rate(raw[offset:offset + 3]), 1)
        elif bit == 21:
            rate = rate if rate is not None else _vht_rate(raw[offset:offset + 12])
            rate = round(rate, 1) if rate else None
        offset += size
    return length, flags, rate, frequency, signal


def dissect(raw, link_type=127):
    """One captured frame -> Frame, or None if it is too short to read."""
    flags = 0
    rssi = rate = None
    frequency = 0
    if link_type == 127:
        try:
            header, flags, rate, frequency, rssi = _radiotap(raw)
        except (ValueError, struct.error):
            return None
        raw = raw[header:]
    if flags & 0x10 and len(raw) >= 4:  # ends with the checksum
        raw = raw[:-4]
    if len(raw) < 10:
        return None
    control, frame_flags = raw[0], raw[1]
    kind, subtype = (control >> 2) & 3, (control >> 4) & 15
    frame = Frame(kind, subtype, len(raw), to=_mac(raw[4:10]), retry=bool(frame_flags & 0x08),
                  protected=bool(frame_flags & 0x40), power_save=bool(frame_flags & 0x10),
                  bad_fcs=bool(flags & 0x40), rssi=rssi, rate=rate, frequency=frequency,
                  to_ds=bool(frame_flags & 1), from_ds=bool(frame_flags & 2))
    if kind == CONTROL:
        if len(raw) >= 16 and subtype in (8, 9, 10, 11):  # block ack request, block ack, PS-poll, RTS
            frame.sender = _mac(raw[10:16])
        return frame
    if len(raw) < 24:
        return None
    frame.sender, third = _mac(raw[10:16]), _mac(raw[16:22])
    start = 24
    if kind == MANAGEMENT:
        frame.bssid = third
    else:
        if frame.to_ds and frame.from_ds:
            start += 6  # a bridge between access points (WDS / mesh)
            frame.bssid = frame.to
        elif frame.to_ds:
            frame.bssid = frame.to
        elif frame.from_ds:
            frame.bssid = frame.sender
        else:
            frame.bssid = third
        if subtype & 8:  # QoS
            start += 2
    frame.body = raw[start:]
    return frame


def _ssid(elements):
    for identifier, value in elements:
        if identifier == 0:
            return value.decode("utf-8", "replace")
    return ""


def _channel_of(elements):
    for identifier, value in elements:
        if identifier == 3 and value:
            return value[0]
        if identifier == 61 and value:
            return value[0]
    return 0


def eapol_message(body):
    """1-4 for a step of the WPA 4-way handshake in an unprotected data frame, else 0."""
    if not body.startswith(EAPOL_LLC) or len(body) < 8 + 7 or body[9] != 3:  # EAPOL-Key
        return 0
    info = struct.unpack_from(">H", body, 8 + 5)[0]
    pairwise, install, ack, mic, secure = info & 8, info & 0x40, info & 0x80, info & 0x100, info & 0x200
    if not pairwise:
        return 0
    if ack and not mic:
        return 1
    if ack and mic and install:
        return 3
    if mic and not ack and not secure:
        return 2
    if mic and not ack:
        return 4
    return 0


def airtime(frame):
    """Microseconds the frame held the air, roughly: preamble and the bits at its rate."""
    rate = frame.rate or (MODERN_RATE if frame.kind == DATA else
                          1.0 if frame.frequency and frame.frequency < 3000 else 6.0)
    preamble = 192 if rate <= 2 else 20
    return preamble + frame.length * 8 / rate


# ------------------------------------------------------------------ the picture

@dataclass
class Radio:
    """An access point heard in the air."""
    bssid: str
    ssid: str = ""
    channel: int = 0
    band: str = ""
    security: str = ""
    width: int = 20
    rssi: int | None = None
    vendor: str = ""
    beacons: int = 0
    hidden: bool = False
    clients: set = field(default_factory=set)
    frames: int = 0
    retries: int = 0
    data_bytes: int = 0
    airtime: float = 0.0  # microseconds since the last snapshot
    share: float = 0.0  # % of the air it used then
    busy: int | None = None  # % from its own BSS Load element
    features: list = field(default_factory=list)
    last_seen: float = 0.0


@dataclass
class Station:
    """A client device."""
    mac: str
    vendor: str = ""
    bssid: str = ""  # access point it is joined to
    rssi: int | None = None
    probes: set = field(default_factory=set)  # network names it asked for
    frames: int = 0
    retries: int = 0
    data_bytes: int = 0
    power_save: bool = False
    rates: Counter = field(default_factory=Counter)  # Mbps -> frames sent
    handshakes: int = 0  # finished
    tries: int = 0  # started, not finished
    last_seen: float = 0.0
    randomised: bool = False  # a private (random) MAC address


@dataclass
class AirSnapshot:
    seconds: float
    channel: str  # e.g. "6 (2.4 GHz)"
    radios: list
    stations: list
    events: list
    findings: list
    tiles: list
    management: float  # frames a second
    control: float
    data: float
    retry_percent: float
    busy_percent: float
    deauths: float  # a second
    bad_fcs_percent: float
    slow_percent: float
    frames: int


class Air:
    def __init__(self, vendor_of=None, clock=time.monotonic, now=datetime.now):
        self._vendor_of = vendor_of or (lambda mac: "")
        self._clock = clock
        self._now = now
        self.started = clock()
        self.radios = {}
        self.stations = {}
        self.events = []
        self._new_events = []
        self._said = {}
        self._window = deque()  # (time, kind, retry, bad, airtime, slow, deauth)
        self._deauths = deque()  # (time, to, sender, reason)
        self._frequencies = Counter()
        self._ssid_security = {}
        self._last_snapshot = self.started
        self.frames = 0

    def _event(self, color, text, key=None):
        now = self._clock()
        key = key or text
        if key in self._said and now - self._said[key] < REPEAT_SECONDS:
            return
        self._said[key] = now
        event = Event(self._now(), color, text)
        self.events.append(event)
        self._new_events.append(event)

    def _vendor(self, mac):
        vendor = self._vendor_of(mac)
        return "" if not vendor or vendor == "Unknown" else vendor

    def _radio(self, bssid):
        radio = self.radios.get(bssid)
        if radio is None:
            radio = self.radios[bssid] = Radio(bssid, vendor=self._vendor(bssid))
        return radio

    def _station(self, mac):
        station = self.stations.get(mac)
        if station is None:
            first = int(mac[:2], 16)
            if first & 1:
                return None  # group address
            station = self.stations[mac] = Station(mac, vendor=self._vendor(mac), randomised=bool(first & 2))
        return station

    def _name(self, mac):
        radio = self.radios.get(mac)
        if radio and radio.ssid:
            return f"{mac} ({radio.ssid})"
        vendor = self._vendor(mac)
        return f"{mac} ({vendor})" if vendor else mac

    def heard(self, frame):
        if frame is None:
            return
        now = self._clock()
        self.frames += 1
        if frame.frequency:
            self._frequencies[frame.frequency] += 1
        used = airtime(frame)
        slow = frame.kind == DATA and frame.rate is not None and frame.rate <= SLOW_RATE
        deauth = frame.kind == MANAGEMENT and frame.subtype in (DEAUTH, DISASSOC)
        self._window.append((now, frame.kind, frame.retry, frame.bad_fcs, used, used if slow else 0.0, deauth))
        if frame.bad_fcs:
            return  # damaged: the rest can't be trusted
        if frame.kind == MANAGEMENT:
            self._management(frame, now)
        elif frame.kind == DATA:
            self._data(frame, now, used)
        if frame.bssid in self.radios:
            radio = self.radios[frame.bssid]
            radio.frames += 1
            radio.retries += frame.retry
            radio.airtime += used

    def _management(self, frame, now):
        subtype = frame.subtype
        if subtype in (BEACON, PROBE_RESPONSE) and len(frame.body) >= 12:
            elements = wifi_info._elements(frame.body[12:])
            radio = self._radio(frame.bssid)
            ssid = _ssid(elements)
            if subtype == BEACON:
                radio.beacons += 1
                radio.hidden = not ssid.strip("\x00 ")
                if frame.rssi is not None:
                    radio.rssi = frame.rssi
            if ssid.strip("\x00 "):
                if radio.hidden and subtype == PROBE_RESPONSE and radio.ssid != ssid:
                    self._event("muted", f"Hidden network at {frame.bssid} is called '{ssid}' (from a probe answer).",
                                f"hidden {frame.bssid}")
                radio.ssid = ssid
            privacy = bool(struct.unpack_from("<H", frame.body, 10)[0] & 0x10)
            security = wifi_info.security_of(elements, privacy)
            first_heard = not radio.security
            radio.security = security
            channel = _channel_of(elements)
            if channel:
                radio.channel = channel
                radio.band = wifi_info.band_and_channel(frame.frequency)[0] if frame.frequency else (
                    "2.4 GHz" if channel <= 14 else "5 GHz")
            radio.width = wifi_info.width_of(elements)
            load = wifi_info.bss_load(elements)
            radio.busy = load[1] if load else None
            radio.features = [name for name, _ in wifi_info.features_of(elements)]
            radio.last_seen = now
            if first_heard and radio.ssid and not radio.hidden:
                known = self._ssid_security.setdefault(radio.ssid, security)
                if known != security:
                    self._event("error", f"'{radio.ssid}' is also offered with {security} (not {known}) by "
                                         f"{self._name(frame.bssid)}: possibly a fake copy of the network.",
                                f"twin {radio.ssid} {security}")
        elif subtype == PROBE_REQUEST:
            station = self._station(frame.sender)
            if station is None:
                return
            ssid = _ssid(wifi_info._elements(frame.body))
            if ssid.strip("\x00 "):
                station.probes.add(ssid)
            self._seen(station, frame, now)
        elif subtype in (ASSOC_RESPONSE, REASSOC_RESPONSE) and len(frame.body) >= 4:
            status = struct.unpack_from("<H", frame.body, 2)[0]
            station = self._station(frame.to)
            if station is None:
                return
            if status == 0:
                if station.bssid and station.bssid != frame.bssid:
                    self._event("muted", f"{self._name(station.mac)} roamed to {self._name(frame.bssid)}.",
                                f"roam {station.mac} {frame.bssid}")
                station.bssid = frame.bssid
                self._radio(frame.bssid).clients.add(station.mac)
            else:
                self._event("warning", f"{self._name(frame.bssid)} refused {self._name(station.mac)}: "
                                       f"{STATUS.get(status, f'status {status}')}.", f"refused {station.mac}")
        elif subtype == AUTH and len(frame.body) >= 6:
            status = struct.unpack_from("<H", frame.body, 4)[0]
            if status:
                self._event("warning", f"{self._name(frame.sender)} refused to authenticate {self._name(frame.to)}: "
                                       f"{STATUS.get(status, f'status {status}')}.", f"auth {frame.to}")
        elif subtype in (DEAUTH, DISASSOC) and len(frame.body) >= 2:
            reason = struct.unpack_from("<H", frame.body, 0)[0]
            self._deauths.append((now, frame.to, frame.sender, reason, frame.protected))
            if reason in (14, 15, 23):
                station_mac = frame.to if frame.sender == frame.bssid else frame.sender
                self._event("warning", f"{self._name(station_mac)} was dropped: {REASONS[reason]}.",
                            f"drop {station_mac} {reason}")
            for station_mac in (frame.to, frame.sender):
                station = self.stations.get(station_mac)
                if station is not None and station.bssid == frame.bssid:
                    station.bssid = ""
                    self.radios.get(frame.bssid, Radio("")).clients.discard(station_mac)
        if frame.sender in self.stations:
            self._seen(self.stations[frame.sender], frame, now)

    def _seen(self, station, frame, now):
        station.frames += 1
        station.retries += frame.retry
        station.last_seen = now
        if frame.rssi is not None:
            station.rssi = frame.rssi

    def _data(self, frame, now, used):
        if frame.to_ds and frame.from_ds:
            return  # between access points
        if frame.to_ds:
            mac, from_station = frame.sender, True
        elif frame.from_ds:
            mac, from_station = frame.to, False
        else:
            return  # ad hoc
        radio = self._radio(frame.bssid)
        radio.data_bytes += frame.length
        radio.last_seen = now
        station = self._station(mac)
        if station is None:
            return
        if station.bssid != frame.bssid:
            station.bssid = frame.bssid
        radio.clients.add(mac)
        station.data_bytes += frame.length
        station.last_seen = now
        if from_station:
            self._seen(station, frame, now)
            station.power_save = frame.power_save
            if frame.rate is not None:
                station.rates[frame.rate] += 1
        if not frame.protected:
            step = eapol_message(frame.body)
            if step == 1:
                station.tries += 1
                if station.tries >= EAPOL_TRIES:
                    self._event("warning", f"{self._name(mac)} keeps failing to join {self._name(frame.bssid)}: "
                                           "the password is probably wrong.", f"eapol {mac}")
            elif step == 4:
                station.handshakes += 1
                station.tries = 0

    # -- summaries -------------------------------------------------------------------

    def snapshot(self):
        now = self._clock()
        while self._window and now - self._window[0][0] > WINDOW:
            self._window.popleft()
        while self._deauths and now - self._deauths[0][0] > WINDOW:
            self._deauths.popleft()
        span = min(WINDOW, max(now - self.started, 1.0))
        counts = Counter(entry[1] for entry in self._window)
        total = len(self._window) or 1
        retries = sum(entry[2] for entry in self._window)
        bad = sum(entry[3] for entry in self._window)
        used = sum(entry[4] for entry in self._window)
        slow = sum(entry[5] for entry in self._window)
        data_air = sum(entry[4] for entry in self._window if entry[1] == DATA) or 1
        busy = min(100.0, used / (span * 1_000_000) * 100)
        deauths = len(self._deauths)
        self._check_deauths(deauths)
        for bssid, radio in list(self.radios.items()):
            if radio.last_seen and now - radio.last_seen > GONE_SECONDS:
                del self.radios[bssid]
        for mac, station in list(self.stations.items()):
            if now - station.last_seen > GONE_SECONDS:
                del self.stations[mac]
        channel = ""
        if self._frequencies:  # the one heard most in the last second, as it may be hopping
            band, number = wifi_info.band_and_channel(self._frequencies.most_common(1)[0][0])
            channel = f"{number} ({band})"
            self._frequencies.clear()
        elapsed = max(now - self._last_snapshot, 1e-3)
        self._last_snapshot = now
        for radio in self.radios.values():
            radio.share, radio.airtime = min(100.0, radio.airtime / (elapsed * 10_000)), 0.0
        # Copies: the snapshot is read on another thread while listening goes on.
        radios = sorted((replace(radio, clients=set(radio.clients), features=list(radio.features))
                         for radio in self.radios.values()),
                        key=lambda radio: -(radio.rssi if radio.rssi is not None else -200))
        stations = sorted((replace(station, probes=set(station.probes), rates=Counter(station.rates))
                           for station in self.stations.values()), key=lambda station: -station.data_bytes)
        events, self._new_events = self._new_events, []
        snapshot = AirSnapshot(
            now - self.started, channel, radios, stations, events, [], [],
            counts[MANAGEMENT] / span, counts[CONTROL] / span, counts[DATA] / span,
            100 * retries / total, busy, deauths / span, 100 * bad / total, 100 * slow / data_air, self.frames,
        )
        snapshot.findings = air_findings(snapshot)
        snapshot.tiles = air_tiles(snapshot)
        return snapshot

    def _check_deauths(self, count):
        if count < DEAUTH_FLOOD:
            return
        senders = Counter(entry[2] for entry in self._deauths)
        broadcast = sum(1 for entry in self._deauths if entry[1] == BROADCAST)
        unprotected = sum(1 for entry in self._deauths if not entry[4])
        sender = senders.most_common(1)[0][0]
        text = (f"{count} deauthentications in {int(WINDOW)} s, mostly 'from' {self._name(sender)}"
                + (f", {broadcast} to everyone" if broadcast else "")
                + (": looks like a deauthentication attack knocking devices off." if unprotected and broadcast
                   else ": devices are being knocked off the network."))
        self._event("error", text, f"flood {sender}")


def air_findings(snapshot):
    found = []
    if snapshot.frames == 0:
        return [Finding("warning", "Nothing heard yet. Check the adapter is in monitor mode and on a busy channel.")]
    if snapshot.deauths * WINDOW >= DEAUTH_FLOOD:
        found.append(Finding("error", f"{snapshot.deauths:.1f} deauthentications a second: devices are being "
                                      "knocked off. If nobody is changing the network, this is an attack."))
    if snapshot.retry_percent >= RETRY_BAD:
        found.append(Finding("error", f"{snapshot.retry_percent:.0f}% of frames are sent again: heavy interference "
                                      "or weak signals on this channel."))
    elif snapshot.retry_percent >= RETRY_HIGH:
        found.append(Finding("warning", f"{snapshot.retry_percent:.0f}% of frames are sent again: some interference "
                                        "or weak signals."))
    if snapshot.busy_percent >= BUSY_HIGH:
        found.append(Finding("warning", f"About {snapshot.busy_percent:.0f}% of airtime is in use on channel "
                                        f"{snapshot.channel}: the channel is crowded."))
    if snapshot.bad_fcs_percent >= BAD_FCS:
        found.append(Finding("warning", f"{snapshot.bad_fcs_percent:.0f}% of frames arrive damaged: non-Wi-Fi "
                                        "interference (microwave, video sender, Bluetooth) or a weak signal."))
    if snapshot.slow_percent >= SLOW_SHARE:
        found.append(Finding("warning", f"{snapshot.slow_percent:.0f}% of data airtime is at {SLOW_RATE} Mbps or "
                                        "less: old or far-away devices slow everyone down."))
    open_radios = [radio for radio in snapshot.radios if radio.security in ("Open", "WEP (old)") and radio.ssid]
    if open_radios:
        found.append(Finding("warning", f"{len(open_radios)} open or WEP network{'s' if len(open_radios) > 1 else ''} "
                                        f"on this channel: {', '.join(sorted({r.ssid for r in open_radios}))[:80]}."))
    struggling = [station for station in snapshot.stations if station.frames >= 50
                  and station.retries * 100 / station.frames >= RETRY_BAD]
    if struggling:
        found.append(Finding("warning", f"{len(struggling)} device{'s are' if len(struggling) > 1 else ' is'} "
                                        f"resending a third of their frames or more."))
    order = {"error": 0, "warning": 1, "online": 2, "muted": 3}
    found.sort(key=lambda finding: order.get(finding.color, 4))
    if not found:
        found.append(Finding("online", "Nothing wrong heard on this channel."))
    found.append(Finding("muted", "Monitor mode hears one channel at a time: change channel to check the others."))
    return found


def air_tiles(snapshot):
    def level(value, warn, bad):
        return "error" if value >= bad else "warning" if value >= warn else "online"

    joined = sum(1 for station in snapshot.stations if station.bssid)
    return [
        Tile("Channel", "online" if snapshot.channel else "muted", snapshot.channel or "–"),
        Tile("Airtime used", level(snapshot.busy_percent, BUSY_HIGH, 85), f"{snapshot.busy_percent:.0f}%",
             "Estimated from every frame's length and rate"),
        Tile("Retries", level(snapshot.retry_percent, RETRY_HIGH, RETRY_BAD), f"{snapshot.retry_percent:.0f}%"),
        Tile("Damaged frames", level(snapshot.bad_fcs_percent, BAD_FCS, 25), f"{snapshot.bad_fcs_percent:.0f}%"),
        Tile("Deauth attacks", "error" if snapshot.deauths * WINDOW >= DEAUTH_FLOOD else "online",
             "Flood" if snapshot.deauths * WINDOW >= DEAUTH_FLOOD else "None",
             f"{snapshot.deauths:.1f} deauthentications a second"),
        Tile("Slow rates", level(snapshot.slow_percent, SLOW_SHARE, 60), f"{snapshot.slow_percent:.0f}%",
             f"Share of data airtime at {SLOW_RATE} Mbps or less"),
        Tile("Access points", "online" if snapshot.radios else "muted", str(len(snapshot.radios))),
        Tile("Clients", "online" if snapshot.stations else "muted", f"{joined} joined",
             f"{len(snapshot.stations)} devices heard"),
    ]


HOP_CHANNELS = (1, 6, 11, 2, 7, 12, 3, 8, 13, 4, 9, 5, 10, 36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116,
                120, 124, 128, 132, 136, 140, 149, 153, 157, 161, 165)
HOP_SECONDS = 0.5
STAY, HOP = 0, -1  # channel choices besides a channel number


def watch(adapter, on_snapshot, stopped, vendor_of=None, buffer=None, get_channel=lambda: STAY):
    """Listens in monitor mode until stopped(), calling on_snapshot(AirSnapshot) every second.
    get_channel() -> STAY, HOP or a channel number, read as it goes so it can be changed while running."""
    import npcap

    air = Air(vendor_of)
    with npcap.RadioCapture(adapter) as capture:
        if buffer is not None:
            buffer.link_type = capture.link_type
        last = hopped = time.monotonic()
        tuned, hop = STAY, 0
        while not stopped():
            now = time.monotonic()
            wanted = get_channel()
            if wanted == HOP and now >= hopped + HOP_SECONDS:
                hopped, hop = now, hop + 1
                npcap.set_channel(adapter, HOP_CHANNELS[hop % len(HOP_CHANNELS)], quiet=True)
            elif wanted not in (STAY, HOP, tuned):
                try:
                    npcap.set_channel(adapter, wanted)
                except npcap.NpcapError as exc:
                    air._event("warning", str(exc), f"tune {wanted} {now:.0f}")
            tuned = wanted
            if now >= last + 1:
                last = now
                on_snapshot(air.snapshot())
            for _ in range(500):
                raw = capture.read()
                if not raw:
                    break
                if buffer is not None:
                    buffer.add(raw)
                air.heard(dissect(raw, capture.link_type))
