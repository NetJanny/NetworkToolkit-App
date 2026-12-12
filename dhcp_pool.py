"""Guesses a DHCP server's address pool from the address it offers and where the devices on the network sit.

DHCP has no way to ask a server for its pool, so this is only ever a suggestion."""

import ipaddress
import math
from dataclasses import dataclass

import npcap

MAX_ADDRESSES = 1024  # a /22: larger networks take too long to scan
MIN_DEVICES = 5  # fewer say nothing about a pattern
MAX_GAP = 30  # more unused addresses than this in a row end the pool
MAX_EMPTY = 60  # and this many below it separate it from fixed addresses
# Only so many devices count per ten addresses. Otherwise one busy stretch looks like the whole pool.
BLOCK_LIMIT = 3
# How much likelier these last numbers are as the start of a pool than other multiples of ten.
COMMON_STARTS = {1: 1, 10: 1, 20: 1, 50: 1, 64: 1, 100: 2, 128: 1, 150: 1, 200: 1}
SPLIT_COST = 2  # devices below the start need a clear difference to be called "outside the pool"


@dataclass
class Pool:
    start: ipaddress.IPv4Address
    end: ipaddress.IPv4Address  # the highest address seen in it: the real end may be higher
    inside: int
    devices: int


def _fit(count, length):
    """Log-likelihood of `count` devices spread evenly over `length` addresses."""
    return count * math.log(count / length) if count else 0.0


def _range_around(anchor, used, base):
    """(start, end) of the likely pool that `anchor` is in. Numbers count from the network address `base`."""
    end = floor = anchor
    for number in sorted(used):
        if end < number <= end + MAX_GAP:
            end = number
    for number in sorted(used, reverse=True):
        if floor - MAX_EMPTY <= number < floor:
            floor = number
    # Whatever is below a long empty stretch isn't part of this, so start looking above it.
    lowest = max((number for number in used if number < floor), default=0) + 1

    counted, blocks = [], {}
    for number in sorted(used | {anchor}):
        block = (base + number) // 10
        blocks[block] = blocks.get(block, 0) + 1
        if lowest <= number <= end and blocks[block] <= BLOCK_LIMIT:
            counted.append(number)

    best, start = -math.inf, lowest
    for candidate in range(lowest, anchor + 1):
        octet = (base + candidate) % 256
        if candidate != lowest and octet not in COMMON_STARTS and (octet % 10 or not octet):
            continue
        below = sum(number < candidate for number in counted)
        score = (_fit(below, candidate - lowest) + _fit(len(counted) - below, end - candidate + 1)
                 + COMMON_STARTS.get(octet, 0) - (SPLIT_COST if below else 0))
        if score > best:
            best, start = score, candidate
    return start, end


def estimate(network, offered, devices, fixed=()):
    """The likely Pool, or None if there are too few devices to tell.

    offered: the address the server offered. devices: addresses in use. fixed: those of the
    router and servers, which are set by hand and so never count."""
    base = int(network.network_address)
    last = network.num_addresses - 2
    fixed = {int(ipaddress.IPv4Address(ip)) - base for ip in fixed}
    offer = int(ipaddress.IPv4Address(offered)) - base
    used = {int(ipaddress.IPv4Address(ip)) - base for ip in devices} - fixed
    used = {number for number in used if 1 <= number <= last}
    if len(used) < MIN_DEVICES or not 1 <= offer <= last:
        return None

    def inside(start, end):
        return sum(start <= number <= end for number in used)

    start, end = _range_around(offer, used, base)
    if inside(start, end) * 2 < len(used):
        # The offer is normally in the pool, but a server can reserve an address outside it for this PC.
        other = _range_around(sorted(used)[len(used) // 2], used, base)
        if inside(*other) * 2 > len(used):
            start, end = other
    while start in fixed and start < end:
        start += 1
    return Pool(network[start], network[end], inside(start, end), len(used))


def scan(adapter_name, network, stopped=lambda: False):
    """Addresses in use on the adapter's network, by one quick ARP sweep."""
    adapter = npcap.find_adapter(adapter_name)
    source_ip = adapter.source_ip(network)
    if not adapter.mac or not source_ip:
        raise npcap.NpcapError(f"{adapter.name} has no MAC or IPv4 address")
    answers = npcap.arp_answers(adapter, source_ip, [str(ip) for ip in network.hosts()], stopped=stopped)
    return [ip for ip, macs in npcap.direct_answers(answers).items() if macs]


def describe(offer, devices):
    """Rows to show for an Offer, given the addresses in use on its network."""
    pool = estimate(offer.network, offer.address, devices, offer.fixed)
    if not pool:
        return [("Suggested pool", "Too few devices answered to guess")]
    highest = "" if pool.end == offer.network[-2] else " or higher"
    rows = [
        ("Suggested pool", f"{pool.start} to {pool.end}{highest}"),
        ("Based on", f"{pool.inside} of {pool.devices} devices found are in this range"),
    ]
    if not pool.start <= ipaddress.IPv4Address(offer.address) <= pool.end:
        rows.append(("Note", f"{offer.address} is outside it, so probably reserved for this PC"))
    return rows


def suggest(offers, on_rows, stopped=lambda: False):
    """Calls on_rows(adapter name, Offer, rows) for each (adapter name, Offer). Scans each network once."""
    scanned = {}
    for name, offer in offers:
        if offer.network is None:
            continue
        if offer.network.num_addresses > MAX_ADDRESSES:
            on_rows(name, offer, [("Suggested pool", "Not guessed: the network is too large to scan quickly")])
            continue
        key = (name, offer.network)
        try:
            if key not in scanned:
                scanned[key] = scan(name, offer.network, stopped)
            rows = describe(offer, scanned[key])
        except npcap.NpcapError as exc:
            rows = [("Suggested pool", f"Not guessed: {exc}")]
        if stopped():  # half a scan would give a wrong guess
            return
        on_rows(name, offer, rows)
