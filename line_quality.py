"""Link & Line Quality: this PC's own link (speed, duplex, errors), the largest packet that gets through
(path MTU), and how steady a connection is over a few minutes (latency, jitter, loss and a call score)."""

import ctypes
import re
import threading
import time
from dataclasses import dataclass, field

import adapter_status
import windows_net

INTERNET_TARGET = "1.1.1.1"
PING_EVERY = 0.2  # seconds
PING_TIMEOUT_MS = 1000
MTU_LOW, MTU_HIGH = 548, 1472  # ping data sizes: 576 and 1500 byte packets
IP_ICMP_HEADERS = 28
LINK_WATCH_SECONDS = 10


# ------------------------------------------------------------------ link health

@dataclass
class LinkCounters:
    packets_in: int
    packets_out: int
    errors_in: int
    errors_out: int
    discards_in: int
    discards_out: int
    unknown_in: int
    receive_speed: int  # bits per second
    transmit_speed: int


def read_link_counters(index):
    """LinkCounters for the adapter, or None if it has gone."""
    row = adapter_status._IfRow(index=index)
    if adapter_status._iphlpapi.GetIfEntry2(ctypes.byref(row)):
        return None
    return LinkCounters(
        row.in_ucast_pkts + row.in_nucast_pkts, row.out_ucast_pkts + row.out_nucast_pkts, row.in_errors,
        row.out_errors, row.in_discards, row.out_discards, row.in_unknown_protos, row.receive_link_speed,
        row.transmit_link_speed,
    )


def read_link_settings(index):
    """{"FullDuplex", "Setting", "Options", "Media", "LinkSpeed"} from Windows, or {} if it gave none."""
    script = f"""
$a = Get-NetAdapter -InterfaceIndex {int(index)} -ErrorAction Stop
$sd = Get-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '*SpeedDuplex' -ErrorAction SilentlyContinue
[pscustomobject]@{{ LinkSpeed = $a.LinkSpeed; FullDuplex = $a.FullDuplex; Media = $a.PhysicalMediaType;
  Setting = $sd.DisplayValue; Options = @($sd.ValidDisplayValues) }} | ConvertTo-Json -Compress
"""
    try:
        return windows_net.run_powershell_json(script) or {}
    except (OSError, ValueError, TimeoutError):
        return {}


_SPEED = re.compile(r"(\d+(?:\.\d+)?)\s*([MG])bps", re.IGNORECASE)


def _option_speed(text):
    """Bits per second in a "1.0 Gbps Full Duplex" setting, or 0."""
    found = _SPEED.search(text or "")
    if not found:
        return 0
    return int(float(found.group(1)) * (1e9 if found.group(2).upper() == "G" else 1e6))


def speed_text(bits):
    return adapter_status.link_speed_text(bits) if bits else "unknown"


@dataclass
class LinkReport:
    rows: list  # (name, value) or (name, (value, colour))
    findings: list  # (colour, text)


def link_report(wireless, settings, before, after, seconds):
    """What to show about the link. before/after: LinkCounters `seconds` apart."""
    rows, findings = [], []
    speed = after.receive_speed if after.receive_speed < 1 << 62 else 0
    rows.append(("Link speed", speed_text(speed) if after.transmit_speed == after.receive_speed or wireless
                 else f"{speed_text(speed)} in, {speed_text(after.transmit_speed)} out"))
    best = max((_option_speed(option) for option in settings.get("Options") or []), default=0)
    if not wireless:
        duplex = settings.get("FullDuplex")
        if duplex is False:
            rows.append(("Duplex", ("Half", "error")))
            findings.append(("error", "Half duplex: usually a speed/duplex mismatch with the switch, or a bad cable. "
                                      "Expect slow transfers and errors."))
        elif duplex is True:
            rows.append(("Duplex", "Full"))
        setting = settings.get("Setting") or ""
        if setting:
            forced = "auto" not in setting.lower()
            rows.append(("Speed & Duplex setting", (setting, "warning") if forced else setting))
            if forced:
                findings.append(("warning", f"Speed & Duplex is set by hand to {setting}. Both ends must match: "
                                            "Auto Negotiation is usually right."))
        if best and speed and speed < best:
            findings.append(("warning", f"Linked at {speed_text(speed)}, but the adapter can do {speed_text(best)}. "
                                        "Check the cable (all 8 wires), the switch port, or a forced setting."))
    counters = (
        ("Received errors", "errors_in"), ("Sent errors", "errors_out"), ("Received discarded", "discards_in"),
        ("Sent discarded", "discards_out"),
    )
    packets = max(1, after.packets_in + after.packets_out)
    rising = []
    for label, name in counters:
        total, new = getattr(after, name), getattr(after, name) - getattr(before, name)
        text = f"{total:,}" + (f" (+{new:,} in {seconds:.0f} s)" if new > 0 else "")
        # Windows counts traffic nothing here listens for as discarded, so only errors are marked.
        is_error = name.startswith("errors")
        color = ("error" if new > 0 else "warning" if total * 1000 > packets else None) if is_error else None
        rows.append((label, (text, color) if color else text))
        if new > 0 and is_error:
            rising.append(label.lower())
    rows.append(("Packets since Windows started", f"{after.packets_in:,} in, {after.packets_out:,} out"))
    if rising:
        findings.append(("error", f"{rising[0].capitalize()} rose while watching: a bad cable, connector or switch "
                                  "port is likely."))
    elif (after.errors_in + after.errors_out) * 1000 > packets:
        findings.append(("warning", "More than 1 packet in 1,000 has had an error since Windows started."))
    if not findings:
        findings.append(("online", "The link looks healthy."))
    return LinkReport(rows, findings)


# ------------------------------------------------------------------- path MTU

def find_mtu(target, stopped=lambda: False, ping=windows_net.ping, tries=2):
    """(largest ping data size that gets through unfragmented, or None if even the smallest doesn't).

    Raises OSError if the target doesn't answer at all."""
    def fits(size):
        for _ in range(tries):
            echo = ping(target, PING_TIMEOUT_MS, size=size, dont_fragment=True)
            if echo and echo.status == windows_net.ICMP_OK:
                return True
            if echo and echo.status == windows_net.ICMP_PACKET_TOO_BIG:
                return False
        return False

    if not any(ping(target, PING_TIMEOUT_MS) for _ in range(3)):
        raise OSError(f"{target} doesn't answer ping")
    if fits(MTU_HIGH):
        return MTU_HIGH
    low, high = MTU_LOW, MTU_HIGH - 1
    if not fits(low):
        return None
    while low < high and not stopped():
        middle = (low + high + 1) // 2
        if fits(middle):
            low = middle
        else:
            high = middle - 1
    return low


def mtu_findings(size, target):
    if size is None:
        return [("error", f"Even a {MTU_LOW + IP_ICMP_HEADERS}-byte packet can't reach {target} unfragmented.")]
    mtu = size + IP_ICMP_HEADERS
    if mtu >= 1500:
        return [("online", f"Full-size 1500-byte packets reach {target}.")]
    known = {1492: " (PPPoE, used by many DSL and fibre lines)", 1480: " (often a tunnel)"}.get(mtu, "")
    return [("warning", f"The largest packet that reaches {target} is {mtu} bytes{known}. Something on the way, "
                        "such as PPPoE, a VPN or a tunnel, takes room. Fine for browsing; if large transfers or VPNs "
                        f"stall, set the MTU on the device or VPN to {mtu} or less.")]


# --------------------------------------------------------------- line quality

@dataclass
class Series:
    target: str
    times: list = field(default_factory=list)  # milliseconds, None for a lost ping

    def stats(self):
        return line_stats(self.times)


@dataclass
class Stats:
    sent: int
    loss: float  # percent
    average: float | None
    best: float | None
    worst: float | None
    jitter: float | None
    longest_gap: float  # seconds of pings lost in a row
    mos: float | None


def line_stats(times):
    answered = [value for value in times if value is not None]
    sent = len(times)
    loss = 100 * (sent - len(answered)) / sent if sent else 0.0
    gap = longest = 0
    for value in times:
        gap = gap + 1 if value is None else 0
        longest = max(longest, gap)
    if not answered:
        return Stats(sent, loss, None, None, None, None, longest * PING_EVERY, None)
    average = sum(answered) / len(answered)
    differences = [abs(b - a) for a, b in zip(answered, answered[1:])]
    jitter = sum(differences) / len(differences) if differences else 0.0
    return Stats(sent, loss, average, min(answered), max(answered), jitter, longest * PING_EVERY,
                 mos(average, jitter, loss))


def mos(latency, jitter, loss):
    """Mean Opinion Score (1 to 4.5) for a voice call, from the simplified E-model."""
    effective = latency + 2 * jitter + 10
    r = 93.2 - effective / 40 if effective < 160 else 93.2 - (effective - 120) / 10
    r = max(0.0, min(100.0, r - 2.5 * loss))
    return 1 + 0.035 * r + 0.000007 * r * (r - 60) * (100 - r)


def score_label(score):
    """(text, colour) for a MOS."""
    if score is None:
        return "No answers", "error"
    if score >= 4.0:
        return "Good for calls and video", "online"
    if score >= 3.6:
        return "Fair: calls may break up now and then", "warning"
    return "Poor: calls and video will suffer", "error"


def verdict(local, internet):
    """(colour, text) comparing the router with the internet. Either may be None."""
    def bad(stats):
        return stats.sent and (stats.loss >= 1 or stats.mos is None or stats.mos < 4.0)

    if local and bad(local):
        return "error", "The problem is between this PC and the router: check Wi-Fi, cables and switches."
    if internet and bad(internet):
        if local:
            return "warning", "The local network is fine; the problem is past the router (the internet line or ISP)."
        return "warning", "The connection to the internet isn't steady."
    return "online", "Steady: no loss and little jitter."


def measure(targets, seconds, on_update, stopped, ping=windows_net.ping, clock=time.monotonic,
            sleep=time.sleep):
    """Pings every target every PING_EVERY seconds for `seconds`, each on its own thread.

    Calls on_update([Series]) about twice a second. Times are measured here, to the tenth of a
    millisecond, as Windows rounds its own to whole milliseconds."""
    series = [Series(target) for target in targets]
    lock = threading.Lock()
    end = clock() + seconds

    def run(one):
        next_ping = clock()
        while not stopped() and clock() < end:
            started = time.perf_counter()
            echo = ping(one.target, PING_TIMEOUT_MS)
            elapsed = (time.perf_counter() - started) * 1000
            value = max(elapsed, float(echo.milliseconds)) if echo and echo.status == windows_net.ICMP_OK else None
            with lock:
                one.times.append(round(value, 1) if value is not None else None)
            next_ping += PING_EVERY
            wait = next_ping - clock()
            if wait > 0:
                sleep(wait)
            else:
                next_ping = clock()  # a timeout took longer: don't catch up in a burst

    threads = [threading.Thread(target=run, args=(one,), daemon=True) for one in series]
    for thread in threads:
        thread.start()
    while any(thread.is_alive() for thread in threads):
        for thread in threads:
            thread.join(0.5 / len(threads))
        with lock:
            on_update([Series(one.target, list(one.times)) for one in series])
    with lock:
        on_update([Series(one.target, list(one.times)) for one in series])
