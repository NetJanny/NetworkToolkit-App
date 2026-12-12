"""Follows the route to a target and keeps measuring every hop, like the tool MTR."""

import concurrent.futures
import ipaddress
import socket
import time
from dataclasses import dataclass, replace

import windows_net

MAX_HOPS = 30
ROUND_SECONDS = 1.0
TIMEOUT_MS = 1000
ENOUGH_PINGS = 10  # before loss says anything


@dataclass
class Hop:
    number: int
    address: str = ""  # '' until something answers
    name: str = ""
    sent: int = 0
    received: int = 0
    last: int = 0
    total: int = 0
    worst: int = 0
    unreachable: bool = False  # this router says it can't get any further

    @property
    def loss(self):
        return 100 * (self.sent - self.received) / self.sent if self.sent else 0

    @property
    def average(self):
        return self.total / self.received if self.received else 0

    def add(self, echo):
        self.sent += 1
        if echo is None:
            return
        self.address = echo.address
        self.received += 1
        self.last = echo.milliseconds
        self.total += echo.milliseconds
        self.worst = max(self.worst, echo.milliseconds)
        self.unreachable = echo.status not in (windows_net.ICMP_OK, windows_net.ICMP_TTL_EXPIRED)


def resolve(target):
    """IPv4 address of a name or address."""
    target = target.strip()
    try:
        return str(ipaddress.IPv4Address(target))
    except ValueError:
        pass
    try:
        return socket.getaddrinfo(target, None, socket.AF_INET)[0][4][0]
    except (OSError, UnicodeError, IndexError) as exc:
        raise RuntimeError(f"'{target}' could not be found") from exc


def _name_of(address):
    try:
        return socket.gethostbyaddr(address)[0]
    except OSError:
        return ""


def trace(address, on_update, stopped):
    """Calls on_update(hops, reached) after each round until stopped() is true."""
    hops = [Hop(number) for number in range(1, MAX_HOPS + 1)]
    end = MAX_HOPS  # number of the last hop worth asking
    reached = False
    rounds = 0
    names = {}  # address -> Future
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_HOPS)
    name_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    try:
        while not stopped():
            started = time.monotonic()
            echoes = list(pool.map(lambda hop: windows_net.ping(address, TIMEOUT_MS, ttl=hop.number), hops[:end]))
            rounds += 1
            for hop, echo in zip(hops, echoes):
                hop.add(echo)
                if echo and echo.status != windows_net.ICMP_TTL_EXPIRED:
                    reached = reached or echo.status == windows_net.ICMP_OK
                    end = hop.number
                    break
            answering = max((hop.number for hop in hops[:end] if hop.received), default=0)
            if not reached and rounds == 3:
                end = min(end, answering + 4)  # nothing further is going to answer
            for hop in hops[:end]:
                if hop.address and hop.address not in names:
                    names[hop.address] = name_pool.submit(_name_of, hop.address)
                future = names.get(hop.address)
                hop.name = future.result() if future and future.done() else ""
            on_update([replace(hop) for hop in hops[:end if reached else answering]], reached)
            while not stopped() and time.monotonic() - started < ROUND_SECONDS:
                time.sleep(0.05)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
        name_pool.shutdown(wait=False, cancel_futures=True)


def verdict(hops, reached):
    """(theme colour or None, what the trace shows)."""
    answering = [hop for hop in hops if hop.received]
    if not answering:
        return "error", "Nothing answers, not even the first router."
    last = answering[-1]
    if not reached:
        if last.unreachable:
            return "error", f"{last.address} (hop {last.number}) says the target can't be reached."
        return "warning", (f"The target doesn't answer. The last answer is from {last.address} (hop {last.number}): "
                           "the fault, or a firewall that ignores ping, is after it.")
    text = f"Reached in {last.number} hop{'s' if last.number != 1 else ''}, {last.average:.0f} ms on average."
    if last.sent < ENOUGH_PINGS:
        return None, text
    if last.loss < 2:
        return None, text + " No loss that matters."
    # Loss counts from the hop after which every one that answers is losing too.
    start = last
    for hop in reversed(answering):
        if hop.loss < 2:
            break
        start = hop
    return "warning", f"{last.loss:.0f}% loss to the target, starting at hop {start.number} ({start.address})."
