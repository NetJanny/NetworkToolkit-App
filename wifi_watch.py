"""The Wi-Fi tab's view of the air through Windows' own Wi-Fi service, which works with any adapter.

Every couple of seconds it is given the connection and the access points in range (with what their
beacons say), and keeps: each access point's history, the networks (SSIDs) and channels in use,
events (roaming, signal drops, lookalike networks) and findings. No Qt here, so it is easy to test.
"""

import time
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime

import wifi_info
from network_insight import Event, Tile

WARM_UP = 20.0  # seconds before access points count as new
GONE_SECONDS = 60.0  # an access point not heard for this long has gone
WEAK, VERY_WEAK = -70, -80  # dBm
RECOVERED = -67
BUSY_CHANNEL = 70  # % busy, from the access point's own BSS Load
CROWDED = 4  # other access points on the same channel
GOOD_24 = {1, 6, 11}  # 2.4 GHz channels that don't overlap (13 is fine where allowed)
WEAK_SECURITY = ("Open", "WEP (old)", "WPA (old)")
REPEAT_SECONDS = 300.0


@dataclass
class AccessPoint:
    bssid: str
    ssid: str
    rssi: int
    band: str
    channel: int
    width: int
    standard: str
    security: str
    vendor: str = ""
    clients: int | None = None  # from BSS Load
    busy: int | None = None  # % of airtime in use, from BSS Load
    features: list = field(default_factory=list)  # short names
    country: str = ""
    hidden: bool = False
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    best_rssi: int = -200
    _last: float = 0.0


@dataclass
class Ssid:
    name: str
    access_points: int
    bands: str
    best_rssi: int
    security: str
    vendors: str


@dataclass
class Channel:
    band: str
    channel: int
    access_points: int
    strongest: int
    busy: int | None  # highest % busy any access point on it reports
    overlapping: int  # access points on channels close enough to interfere (2.4 GHz)


@dataclass
class WifiSnapshot:
    seconds: float
    connection: object  # wifi_info.Connection or None
    connected_ap: AccessPoint | None
    access_points: list
    ssids: list
    channels: list
    events: list  # new since the last snapshot
    findings: list
    tiles: list
    roams: int


class WifiWatch:
    def __init__(self, vendor_of=None, clock=time.monotonic, now=datetime.now):
        self._vendor_of = vendor_of or (lambda mac: "")
        self._clock = clock
        self._now = now
        self.started = clock()
        self.access_points = {}
        self.events = []
        self._new_events = []
        self._said = {}
        self._connection = None
        self._was_weak = False
        self.roams = 0
        self._security_of_ssid = {}  # SSID -> security first seen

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

    def update(self, connection, networks):
        """connection: wifi_info.Connection or None; networks: wifi_info.Network with elements."""
        now = self._clock()
        warm = now - self.started >= WARM_UP
        for network in networks:
            ap = self.access_points.get(network.bssid)
            elements = network.elements
            load = wifi_info.bss_load(elements)
            if ap is None:
                ap = self.access_points[network.bssid] = AccessPoint(
                    network.bssid, network.ssid, network.rssi, network.band, network.channel, network.width,
                    network.standard, network.security, self._vendor(network.bssid), first_seen=self._now(),
                )
                self._new_access_point(ap, warm)
            elif ap.channel != network.channel and network.channel:
                if connection and connection.bssid == ap.bssid:
                    self._event("warning", f"The access point you're connected to moved from channel {ap.channel} "
                                           f"to {network.channel} ({network.band}): devices may drop briefly.",
                                f"channel {ap.bssid} {network.channel}")
            ap.ssid, ap.rssi, ap.band, ap.channel, ap.width = (network.ssid, network.rssi, network.band,
                                                              network.channel, network.width)
            ap.standard, ap.security = network.standard, network.security
            ap.clients, ap.busy = load if load else (None, None)
            ap.features = [name for name, _ in wifi_info.features_of(elements)]
            ap.country = wifi_info.country_of(elements) or ap.country
            ap.hidden = wifi_info.is_hidden(network.ssid, elements)
            ap.last_seen, ap._last = self._now(), now
            ap.best_rssi = max(ap.best_rssi, network.rssi)
        for bssid, ap in list(self.access_points.items()):
            if now - ap._last > GONE_SECONDS:
                del self.access_points[bssid]
                if connection and ap.ssid == connection.ssid:
                    self._event("muted", f"Access point {ap.bssid} ({ap.ssid}, channel {ap.channel}) is no longer "
                                         "heard.", f"gone {bssid}")
        self._follow_connection(connection)
        return self._snapshot(connection, now)

    def _new_access_point(self, ap, warm):
        if ap.ssid and not ap.hidden:
            first = self._security_of_ssid.setdefault(ap.ssid, ap.security)
            if first != ap.security:
                self._event("error", f"'{ap.ssid}' is also offered with different security ({ap.security}, not "
                                     f"{first}) by {ap.bssid}{' (' + ap.vendor + ')' if ap.vendor else ''}: possibly "
                                     "a fake copy of the network (an evil twin).", f"twin {ap.ssid} {ap.security}")
        if warm:
            name = ap.ssid or "a hidden network"
            self._event("muted", f"New access point: {name} on channel {ap.channel} ({ap.band}), {ap.rssi} dBm, "
                                 f"{ap.bssid}{' (' + ap.vendor + ')' if ap.vendor else ''}.", f"new {ap.bssid}")

    def _follow_connection(self, connection):
        old, self._connection = self._connection, connection
        if connection is None:
            if old is not None:
                self._event("error", f"Disconnected from {old.ssid}.", f"disconnect {self._clock():.0f}")
            return
        if old is None:
            self._event("online", f"Connected to {connection.ssid} through {connection.bssid}, {connection.rssi} dBm.",
                        f"connect {self._clock():.0f}")
        elif old.bssid != connection.bssid:
            self.roams += 1
            new_ap = self.access_points.get(connection.bssid)
            where = f" on channel {new_ap.channel} ({new_ap.band})" if new_ap else ""
            self._event("warning" if connection.rssi < WEAK else "online",
                        f"Roamed from {old.bssid} ({old.rssi} dBm) to {connection.bssid}{where}, {connection.rssi} dBm.",
                        f"roam {self._clock():.0f}")
        # Back to good only well above the line, so a signal hovering on it doesn't flood the events.
        weak = connection.rssi < WEAK if not self._was_weak else connection.rssi < RECOVERED
        if weak and not self._was_weak:
            self._event("warning", f"Signal dropped to {connection.rssi} dBm.", f"weak {self._clock():.0f}")
        elif not weak and self._was_weak:
            self._event("online", f"Signal back to {connection.rssi} dBm.", f"strong {self._clock():.0f}")
        self._was_weak = weak

    # -- summaries -------------------------------------------------------------------

    def _snapshot(self, connection, now):
        aps = sorted((replace(ap, features=list(ap.features)) for ap in self.access_points.values()),
                     key=lambda ap: -ap.rssi)
        connected = next((ap for ap in aps if connection and ap.bssid == connection.bssid), None)
        ssids = []
        by_name = {}
        for ap in aps:
            by_name.setdefault(ap.ssid if not ap.hidden else "(hidden)", []).append(ap)
        for name, group in by_name.items():
            ssids.append(Ssid(
                name, len(group), ", ".join(sorted({ap.band for ap in group})), max(ap.rssi for ap in group),
                ", ".join(sorted({ap.security for ap in group})),
                ", ".join(sorted({ap.vendor for ap in group if ap.vendor}))[:60],
            ))
        ssids.sort(key=lambda ssid: -ssid.best_rssi)
        channels = []
        for band, channel in sorted({(ap.band, ap.channel) for ap in aps}):
            on = [ap for ap in aps if ap.band == band and ap.channel == channel]
            near = wifi_info.same_channel(aps, band, channel)
            loads = [ap.busy for ap in on if ap.busy is not None]
            channels.append(Channel(band, channel, len(on), max(ap.rssi for ap in on), max(loads) if loads else None,
                                    len(near) - len(on)))
        events, self._new_events = self._new_events, []
        snapshot = WifiSnapshot(now - self.started, connection, connected, aps, ssids, channels, events, [], [],
                                self.roams)
        snapshot.findings = findings(snapshot)
        snapshot.tiles = tiles(snapshot)
        return snapshot


def findings(snapshot):
    from traffic_watch import Finding

    found = []
    connection, ap = snapshot.connection, snapshot.connected_ap
    if connection is None:
        found.append(Finding("warning", "Not connected to Wi-Fi: only the access points around are shown."))
    else:
        if connection.rssi < VERY_WEAK:
            found.append(Finding("error", f"Very weak signal ({connection.rssi} dBm): expect drop-outs. Move closer "
                                          "or add an access point."))
        elif connection.rssi < WEAK:
            found.append(Finding("warning", f"Weak signal ({connection.rssi} dBm): calls and video may stutter."))
        if ap is not None:
            if ap.busy is not None and ap.busy >= BUSY_CHANNEL:
                found.append(Finding("warning", f"Channel {ap.channel} is {ap.busy}% busy, by the access point's own "
                                                "count: the air is crowded."))
            sharing = len(wifi_info.same_channel(snapshot.access_points, ap.band, ap.channel)) - 1
            if sharing >= CROWDED:
                found.append(Finding("warning", f"{sharing} other access points share channel {ap.channel} or overlap "
                                                "it."))
            if ap.band == "2.4 GHz":
                faster = [other for other in snapshot.access_points if other.ssid == ap.ssid and other.band != "2.4 GHz"
                          and other.rssi >= WEAK]
                if faster:
                    found.append(Finding("warning", f"Connected on 2.4 GHz although {ap.ssid} is also on "
                                                    f"{faster[0].band} here ({faster[0].rssi} dBm), which is faster."))
            if ap.security in WEAK_SECURITY:
                found.append(Finding("error", f"This network's security is {ap.security}: traffic can be read or "
                                              "the network joined by others."))
        if snapshot.roams >= 5:
            found.append(Finding("warning", f"Roamed {snapshot.roams} times: the access points' coverage may "
                                            "overlap too much or too little here."))
    for ssid in snapshot.ssids:
        securities = ssid.security.split(", ")
        if ssid.name != "(hidden)" and len(securities) > 1:
            found.append(Finding("error", f"'{ssid.name}' is offered with different security ({ssid.security}): "
                                          "check none of them is a fake copy."))
    overlap = [ap for ap in snapshot.access_points if ap.band == "2.4 GHz" and ap.channel not in GOOD_24 | {13}]
    if overlap:
        found.append(Finding("warning", f"{len(overlap)} access point{'s use' if len(overlap) > 1 else ' uses'} 2.4 GHz "
                                        "channels other than 1, 6 and 11, so they interfere with both neighbours."))
    wide = [ap for ap in snapshot.access_points if ap.band == "2.4 GHz" and ap.width >= 40]
    if wide:
        found.append(Finding("muted", f"{len(wide)} access point{'s use' if len(wide) > 1 else ' uses'} 40 MHz on "
                                      "2.4 GHz, which takes most of the band."))
    order = {"error": 0, "warning": 1, "online": 2, "muted": 3}
    found.sort(key=lambda finding: order.get(finding.color, 4))
    if not any(finding.color in ("error", "warning") for finding in found):
        found.insert(0, Finding("online", "Nothing wrong seen."))
    return found


def tiles(snapshot):
    connection, ap = snapshot.connection, snapshot.connected_ap
    result = []
    if connection is None:
        result.append(Tile("Connection", "warning", "Not connected"))
        result.append(Tile("Signal", "muted", "–"))
        result.append(Tile("Channel", "muted", "–"))
        result.append(Tile("Channel load", "muted", "–"))
    else:
        result.append(Tile("Connection", "online", connection.ssid or "(hidden)", connection.bssid))
        words, color = wifi_info.rate_signal(connection.rssi)
        result.append(Tile("Signal", color, f"{connection.rssi} dBm", words))
        if ap is None:
            result.append(Tile("Channel", "muted", "–"))
            result.append(Tile("Channel load", "muted", "–"))
        else:
            sharing = len(wifi_info.same_channel(snapshot.access_points, ap.band, ap.channel)) - 1
            result.append(Tile("Channel", "warning" if sharing >= CROWDED else "online",
                               f"{ap.channel} ({ap.band})", f"{ap.width} MHz wide, shared with {sharing}"))
            if ap.busy is None:
                result.append(Tile("Channel load", "muted", "Not reported", "This access point doesn't send BSS Load"))
            else:
                color = "error" if ap.busy >= 85 else "warning" if ap.busy >= BUSY_CHANNEL else "online"
                result.append(Tile("Channel load", color, f"{ap.busy}% busy",
                                   f"{ap.clients} client{'s' if ap.clients != 1 else ''} on this access point"))
    result.append(Tile("Access points", "online" if snapshot.access_points else "muted",
                       str(len(snapshot.access_points)), f"{len(snapshot.ssids)} networks"))
    bands = Counter(ap.band for ap in snapshot.access_points)
    result.append(Tile("Bands", "online" if bands else "muted",
                       " · ".join(f"{band.split()[0]}: {count}" for band, count in sorted(bands.items())) or "–"))
    result.append(Tile("Roams", "warning" if snapshot.roams >= 5 else "online", str(snapshot.roams)))
    if connection is None:
        result.append(Tile("Security", "muted", "–"))
    else:
        weak = (connection.security in ("Open", "WEP", "WPA Personal", "WPA Enterprise")
                or (ap is not None and ap.security in WEAK_SECURITY))
        result.append(Tile("Security", "error" if weak else "online", connection.security))
    return result
