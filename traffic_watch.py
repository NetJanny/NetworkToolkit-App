"""Traffic Watch: listens to the broadcast and multicast traffic that reaches this PC, to find network
loops, broadcast storms, chatty devices, flooded multicast video, Spanning Tree and VLANs.

Every device on a network segment receives broadcasts, so this PC sees them wherever it is plugged in.
A loop test frame is also sent now and then: if it comes back more than once, the network has a loop.

What the frames say about devices and the network (and, on a mirror port, the traffic between other
devices) is read by network_insight, which this hands every frame to."""

import os
import socket
import time
from collections import Counter
from dataclasses import dataclass, field

import network_insight
import npcap

CAPTURE_FILTER = "ether multicast or vlan"
CAPTURE_BUFFER = 16 * 1024 * 1024  # Npcap's buffer: a mirror port of a busy link fills 1 MB in moments


def capture_filter(own_mac):
    # Everything but this PC's own unicast traffic: on a mirror port, that is the traffic between others.
    return f"not ether host {mac_text(own_mac).lower()} or ether multicast or vlan"
LOOP_ETHERTYPE = 0x88B5  # set aside for local experiments (IEEE 802)
LOOP_MAGIC = b"NTKLOOP"
LOOP_EVERY = 2.0  # seconds between loop test frames
LOOP_COPIES = 3  # copies of one test frame that mean a loop: Npcap shows our own once, Wi-Fi may echo one
LOOP_KEEP = 10.0  # seconds a test frame is looked out for
DUPLICATE_FRAMES = 10  # the same broadcast frame this often in one second means a loop

BROADCAST_STORM = 500  # frames per second
BROADCAST_HIGH = 100
MULTICAST_FLOOD = 2000
STORM_SECONDS = 3
CHATTY_RATE = 50  # one device's broadcasts per second
STP_WAIT = 10  # seconds without BPDUs before saying there are none
STREAM_BYTES = 1000  # multicast UDP packets this big are taken for video

STP_ADDRESS = bytes.fromhex("0180c2000000")
PVST_ADDRESS = bytes.fromhex("01000ccccccd")

_UDP_KINDS = {
    67: "DHCP", 68: "DHCP", 137: "NetBIOS", 138: "NetBIOS", 1900: "SSDP", 3702: "ONVIF discovery",
    5353: "mDNS", 5355: "LLMNR", 10001: "UniFi discovery", 37020: "Hikvision SADP", 37810: "Dahua discovery",
}


def mac_text(data):
    return data.hex(":").upper()


@dataclass
class Bpdu:
    protocol: str  # "STP", "RSTP" or "MSTP"
    root: str  # "priority / MAC"
    root_mac: str
    root_cost: int
    bridge: str
    bridge_mac: str
    port: int
    topology_change: bool
    vlan: int | None = None  # PVST+


def _bridge_id(data):
    priority = int.from_bytes(data[:2], "big")
    return f"{priority & 0xF000} / {mac_text(data[2:8])}", mac_text(data[2:8])


def parse_bpdu(bpdu, vlan=None):
    """A configuration or RSTP/MSTP BPDU (from the protocol ID on), or None."""
    if len(bpdu) < 35 or bpdu[:2] != b"\x00\x00" or bpdu[3] not in (0x00, 0x02):
        return None
    version = bpdu[2]
    protocol = {0: "STP", 2: "RSTP", 3: "MSTP"}.get(version, f"STP v{version}")
    flags = bpdu[4]
    root, root_mac = _bridge_id(bpdu[5:13])
    bridge, bridge_mac = _bridge_id(bpdu[17:25])
    return Bpdu(protocol, root, root_mac, int.from_bytes(bpdu[13:17], "big"), bridge, bridge_mac,
                int.from_bytes(bpdu[25:27], "big") & 0x0FFF, bool(flags & 0x01), vlan)


@dataclass
class Frame:
    """What one captured frame says."""
    source: str
    broadcast: bool
    kind: str
    ip: str = ""
    vlan: int | None = None
    bpdu: Bpdu | None = None
    loop_token: bytes = b""


def read_frame(frame):
    """A Frame, or None if it is too short to be one."""
    if len(frame) < 14:
        return None
    target, source = frame[:6], frame[6:12]
    broadcast = target == npcap.BROADCAST
    ethertype, body, vlan = int.from_bytes(frame[12:14], "big"), frame[14:], None
    if ethertype == 0x8100 and len(body) >= 4:
        vlan = int.from_bytes(body[:2], "big") & 0x0FFF
        ethertype, body = int.from_bytes(body[2:4], "big"), body[4:]
    found = Frame(mac_text(source), broadcast, f"EtherType 0x{ethertype:04X}", vlan=vlan)

    if ethertype < 0x0600:  # 802.3 length, then LLC
        if target == STP_ADDRESS and body[:3] == b"\x42\x42\x03":
            found.kind, found.bpdu = "Spanning Tree", parse_bpdu(body[3:], vlan)
        elif body[:8] == b"\xaa\xaa\x03\x00\x00\x0c\x01\x0b" and target == PVST_ADDRESS:
            found.kind, found.bpdu = "Spanning Tree", parse_bpdu(body[8:], vlan)
        elif body[:8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            found.kind = "CDP"
        else:
            found.kind = "Other (802.3)"
    elif ethertype == 0x0806:
        found.kind = "ARP"
        if len(body) >= 18:
            found.ip = socket.inet_ntoa(body[14:18])
    elif ethertype == 0x0800 and len(body) >= 20 and body[0] >> 4 == 4:
        found.ip = socket.inet_ntoa(body[12:16])
        found.kind = _ipv4_kind(body)
    elif ethertype == 0x86DD:
        found.kind = "IPv6"
    elif ethertype == 0x88CC:
        found.kind = "LLDP"
    elif ethertype == LOOP_ETHERTYPE and body[:len(LOOP_MAGIC)] == LOOP_MAGIC:
        found.kind = "Loop test"
        found.loop_token = body[len(LOOP_MAGIC):len(LOOP_MAGIC) + 8]
    return found


def _ipv4_kind(packet):
    protocol, target = packet[9], packet[16:20]
    if protocol == 2:
        return "IGMP"
    multicast = 224 <= target[0] <= 239
    if protocol == 17:
        udp = packet[(packet[0] & 0x0F) * 4:]
        if len(udp) >= 4:
            ports = int.from_bytes(udp[0:2], "big"), int.from_bytes(udp[2:4], "big")
            for port in (ports[1], ports[0]):
                if port in _UDP_KINDS:
                    return _UDP_KINDS[port]
            total = int.from_bytes(packet[2:4], "big")
            if multicast and total >= STREAM_BYTES:
                return "Multicast video"
        return "Multicast UDP" if multicast else "Broadcast UDP"
    return "Multicast IP" if multicast else "Broadcast IP"


def loop_frame(mac, token):
    payload = (LOOP_MAGIC + token).ljust(46, b"\x00")
    return npcap.BROADCAST + mac + LOOP_ETHERTYPE.to_bytes(2, "big") + payload


# ------------------------------------------------------------------- counting

@dataclass
class Sender:
    mac: str
    ip: str = ""
    frames: int = 0
    broadcast: int = 0
    kinds: Counter = field(default_factory=Counter)
    interval: int = 0  # frames since the last snapshot
    interval_broadcast: int = 0
    peak: float = 0.0  # frames per second
    rate: float = 0.0  # frames per second in the last snapshot
    broadcast_rate: float = 0.0


@dataclass
class Finding:
    color: str  # theme colour: error, warning, online or muted
    text: str


@dataclass
class Snapshot:
    seconds: float  # watched for
    broadcast_rate: float
    multicast_rate: float
    peak_broadcast: float
    peak_multicast: float
    frames: int
    senders: list  # of Sender copies, busiest first
    bridges: dict  # (bridge MAC, port, vlan) -> latest Bpdu
    roots: set
    topology_changes: int
    vlans: dict  # id -> frames
    findings: list
    loops: int  # test frames that came back
    duplicates: int  # most copies of one broadcast frame in one second
    insight: object = None  # network_insight.InsightSnapshot
    dropped: int = 0  # frames Npcap had to drop because they came faster than they were read


class Watch:
    def __init__(self, own_mac, clock=time.monotonic, gateways=(), vendor_of=None):
        """own_mac: this PC's, as bytes. Frames it sends itself are not counted."""
        self._own = mac_text(own_mac)
        self._clock = clock
        self.insight = network_insight.Insight(self._own, gateways, vendor_of, clock)
        self.started = self._last = clock()
        self.senders = {}
        self.frames = 0
        self._interval = Counter()  # "broadcast" / "multicast" since the last snapshot
        self.peaks = Counter()
        self._storm = Counter()  # seconds in a row above a limit
        self.bridges = {}
        self.roots = set()
        self.topology_changes = 0
        self._changing = set()  # bridge ports whose last BPDU had the topology change flag
        self.vlans = Counter()
        self._tokens = {}  # token -> [sent at, copies seen]
        self.loops = 0
        self._repeats = Counter()  # frame -> copies this second
        self.duplicates = 0
        self._worst_duplicate = 0

    # -- loop test ---------------------------------------------------------------

    def new_token(self):
        token = os.urandom(8)
        now = self._clock()
        self._tokens = {old: seen for old, seen in self._tokens.items() if now - seen[0] < LOOP_KEEP}
        self._tokens[token] = [now, 0]
        return token

    # -- frames ------------------------------------------------------------------

    def feed(self, raw):
        if len(raw) >= 14 and not raw[0] & 1:  # unicast between two other devices
            self.insight.passing(raw)
            return
        frame = read_frame(raw)
        if frame is None:
            return
        if frame.loop_token:
            seen = self._tokens.get(frame.loop_token)
            if seen is not None:
                seen[1] += 1
                if seen[1] == LOOP_COPIES:
                    self.loops += 1
            return
        if frame.source == self._own:
            return
        self.frames += 1
        self._interval["broadcast" if frame.broadcast else "multicast"] += 1
        if frame.broadcast and (raw in self._repeats or len(self._repeats) < 5000):
            self._repeats[raw] += 1
        if frame.vlan is not None:
            self.vlans[frame.vlan] += 1
        sender = self.senders.get(frame.source)
        if sender is None:
            sender = self.senders[frame.source] = Sender(frame.source)
        if frame.ip and frame.ip != "0.0.0.0":
            sender.ip = frame.ip
        sender.frames += 1
        sender.interval += 1
        sender.kinds[frame.kind] += 1
        if frame.broadcast:
            sender.broadcast += 1
            sender.interval_broadcast += 1
        if frame.bpdu:
            self._bpdu(frame.bpdu)
        self.insight.heard(raw)

    def _bpdu(self, bpdu):
        key = (bpdu.bridge_mac, bpdu.port, bpdu.vlan)
        self.bridges[key] = bpdu
        self.roots.add(bpdu.root)
        if bpdu.topology_change and key not in self._changing:
            self.topology_changes += 1
            self._changing.add(key)
        elif not bpdu.topology_change:
            self._changing.discard(key)

    # -- each second -------------------------------------------------------------

    def snapshot(self):
        now = self._clock()
        elapsed = max(now - self._last, 1e-3)
        self._last = now
        rates = {kind: self._interval[kind] / elapsed for kind in ("broadcast", "multicast")}
        self._interval.clear()
        for kind, rate in rates.items():
            self.peaks[kind] = max(self.peaks[kind], rate)
        self._storm["broadcast"] = self._storm["broadcast"] + 1 if rates["broadcast"] > BROADCAST_STORM else 0
        self._storm["high"] = self._storm["high"] + 1 if rates["broadcast"] > BROADCAST_HIGH else 0
        self._storm["multicast"] = self._storm["multicast"] + 1 if rates["multicast"] > MULTICAST_FLOOD else 0
        worst = max(self._repeats.values(), default=0)
        self._worst_duplicate = worst
        if worst >= DUPLICATE_FRAMES:
            self.duplicates = max(self.duplicates, worst)
        self._repeats.clear()

        senders = []
        for sender in self.senders.values():
            copy = Sender(sender.mac, sender.ip, sender.frames, sender.broadcast, Counter(sender.kinds),
                          sender.interval, sender.interval_broadcast)
            sender.peak = max(sender.peak, sender.interval / elapsed)
            copy.peak = sender.peak
            copy.rate = sender.interval / elapsed
            copy.broadcast_rate = sender.interval_broadcast / elapsed
            sender.interval = sender.interval_broadcast = 0
            senders.append(copy)
        senders.sort(key=lambda sender: (sender.rate, sender.frames), reverse=True)

        snapshot = Snapshot(
            now - self.started, rates["broadcast"], rates["multicast"], self.peaks["broadcast"],
            self.peaks["multicast"], self.frames, senders, dict(self.bridges), set(self.roots),
            self.topology_changes, dict(self.vlans), [], self.loops, self.duplicates,
        )
        video = any(sender.kinds.get("Multicast video") for sender in senders)
        snapshot.insight = self.insight.tick(video)
        snapshot.findings = self._findings(snapshot, rates)
        return snapshot

    def _findings(self, snapshot, rates):
        found = []
        if snapshot.loops:
            found.append(Finding("error", "Network loop: this PC's test frame came back again and again. Somewhere "
                                          "two switch ports are joined by a cable, or two links join the same "
                                          "switches without Spanning Tree."))
        elif self._worst_duplicate >= DUPLICATE_FRAMES:
            found.append(Finding("error", f"The same broadcast frame arrived {self._worst_duplicate} times in one "
                                          "second: probably a network loop."))
        elif snapshot.duplicates:
            found.append(Finding("warning", f"Earlier, the same broadcast frame arrived {snapshot.duplicates} times "
                                            "in one second: possibly a loop that has since been broken."))
        if self._storm["broadcast"] >= STORM_SECONDS:
            found.append(Finding("error", f"Broadcast storm: {rates['broadcast']:.0f} broadcasts a second."))
        elif self._storm["high"] >= STORM_SECONDS:
            found.append(Finding("warning", f"A lot of broadcast traffic: {rates['broadcast']:.0f} a second."))
        elif snapshot.peak_broadcast > BROADCAST_STORM:
            found.append(Finding("warning", f"Broadcasts peaked at {snapshot.peak_broadcast:.0f} a second."))
        if self._storm["multicast"] >= STORM_SECONDS:
            found.append(Finding("warning", f"Multicast flood: {rates['multicast']:.0f} frames a second reach "
                                            "this PC."))
        for sender in snapshot.senders:
            if sender.broadcast_rate >= CHATTY_RATE:
                found.append(Finding("warning", f"{sender.ip or sender.mac} sends {sender.broadcast_rate:.0f} "
                                                "broadcasts a second."))
        video = [sender for sender in snapshot.senders if sender.kinds.get("Multicast video")]
        if video:
            names = ", ".join(sender.ip or sender.mac for sender in video[:5])
            found.append(Finding("warning", f"Multicast video from {names} reaches this PC. The switch sends it to "
                                            "every port: turn on IGMP snooping, with a querier."))
        if len(snapshot.roots) > 1:
            found.append(Finding("warning", f"{len(snapshot.roots)} different Spanning Tree roots are announced: the "
                                            "switches don't agree, or this port sees separate networks or VLANs."))
        if snapshot.topology_changes >= 3:
            found.append(Finding("warning", f"Spanning Tree changed {snapshot.topology_changes} times: a link or "
                                            "device keeps going up and down."))
        if not found:
            found.append(Finding("online", "No loop or storm seen."))
        if snapshot.insight is not None:
            found += snapshot.insight.findings
        order = {"error": 0, "warning": 1, "online": 2, "muted": 3}
        found.sort(key=lambda finding: order.get(finding.color, 4))  # problems first
        if not snapshot.bridges and snapshot.seconds >= STP_WAIT:
            found.append(Finding("muted", "No Spanning Tree messages: the switch doesn't run it, or doesn't send it "
                                          "to this port. An unmanaged switch can't stop a loop."))
        return found


def watch(adapter, on_snapshot, stopped, loop_test=True, gateways=(), vendor_of=None, buffer=None):
    """Listens on `adapter` until stopped(), calling on_snapshot(Snapshot) every second.
    buffer: a network_insight.CaptureBuffer to keep the frames in, for saving as .pcap."""
    state = Watch(adapter.mac, gateways=gateways, vendor_of=vendor_of)
    with npcap.Capture(adapter, capture_filter(adapter.mac), CAPTURE_BUFFER) as capture:
        next_test = last_snapshot = time.monotonic()
        while not stopped():
            now = time.monotonic()
            if loop_test and now >= next_test:
                capture.send(loop_frame(adapter.mac, state.new_token()))
                next_test = now + LOOP_EVERY
            if now >= last_snapshot + 1:
                last_snapshot = now
                snapshot = state.snapshot()
                try:
                    snapshot.dropped = int(capture.stats()[1])
                except (npcap.NpcapError, TypeError, ValueError, IndexError):
                    pass
                on_snapshot(snapshot)
            # In a storm frames come faster than they can be read: look at the clock every 500.
            for _ in range(500):
                frame = capture.read()
                if not frame:
                    break
                if buffer is not None:
                    buffer.add(frame)
                state.feed(frame)
