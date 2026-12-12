"""Builds and reads DNS packets, and asks one particular DNS server a question.

Windows' own lookup can't be told which server to use, and hides who answered.
"""

import ipaddress
import os
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33}
_TYPE_NAMES = {number: name for name, number in TYPES.items()}
RCODES = {0: "", 1: "The server did not understand the question", 2: "The server could not complete the lookup",
          3: "No such name", 4: "Not supported by the server", 5: "The server refused to answer"}
_LOCAL_SUFFIXES = ("local", "lan", "home", "internal", "localdomain", "corp", "intranet", "private", "home.arpa")


class DnsError(RuntimeError):
    pass


@dataclass
class Record:
    name: str
    kind: str
    ttl: int
    value: str
    texts: tuple = ()  # the separate strings of a TXT record


@dataclass
class Message:
    identifier: int
    response: bool
    truncated: bool
    rcode: int
    questions: list = field(default_factory=list)  # (name, type number)
    answers: list = field(default_factory=list)
    records: list = field(default_factory=list)  # the answers, then authority and additional records


def encode_name(name):
    result = b""
    for label in name.rstrip(".").split("."):
        try:
            raw = label.encode("ascii") if label.isascii() else label.encode("idna")
        except UnicodeError as exc:
            raise DnsError(f"'{name}' is not a valid name") from exc
        if not 0 < len(raw) < 64:
            raise DnsError(f"'{name}' is not a valid name")
        result += bytes([len(raw)]) + raw
    if len(result) > 254:
        raise DnsError("The name is too long")
    return result + b"\x00"


def build_query(name, kind="A", identifier=0, recursive=True, question_class=1):
    flags = 0x0100 if recursive else 0
    return (struct.pack("!6H", identifier, flags, 1, 0, 0, 0) + encode_name(name)
            + struct.pack("!HH", TYPES[kind], question_class))


def _read_name(data, offset):
    """(name, offset after it). Pointers may only lead backwards, so they can't loop."""
    labels, end, limit, total = [], None, offset, 0
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            target = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if end is None:
                end = offset + 2
            if target >= limit:
                raise ValueError("name pointer does not lead backwards")
            offset = limit = target
            continue
        if length & 0xC0:
            raise ValueError("unknown label type")
        offset += 1
        if not length:
            return ".".join(labels), offset if end is None else end
        raw = data[offset:offset + length]
        total += length + 1
        if len(raw) != length or total > 255:
            raise ValueError("damaged name")
        labels.append(raw.decode("utf-8", "replace"))
        offset += length


def _read_value(data, start, length, kind):
    raw = data[start:start + length]
    if kind == 1:
        return str(ipaddress.IPv4Address(raw)), ()
    if kind == 28:
        return str(ipaddress.IPv6Address(raw)), ()
    if kind in (2, 5, 12):
        return _read_name(data, start)[0], ()
    if kind == 15:
        return f"{struct.unpack('!H', raw[:2])[0]} {_read_name(data, start + 2)[0]}", ()
    if kind == 33:
        priority, weight, port = struct.unpack("!3H", raw[:6])
        return f"{priority} {weight} {port} {_read_name(data, start + 6)[0]}", ()
    if kind == 16:
        texts, offset = [], 0
        while offset < length:
            size = raw[offset]
            texts.append(raw[offset + 1:offset + 1 + size].decode("utf-8", "replace"))
            offset += 1 + size
        return "".join(texts), tuple(texts)
    return raw.hex(), ()


def parse_message(data):
    """DNS packet -> Message, or None if it is damaged."""
    try:
        identifier, flags, questions, *counts = struct.unpack("!6H", data[:12])
        message = Message(identifier, bool(flags & 0x8000), bool(flags & 0x0200), flags & 0x0F)
        offset = 12
        for _ in range(questions):
            name, offset = _read_name(data, offset)
            message.questions.append((name, struct.unpack("!H", data[offset:offset + 2])[0]))
            offset += 4
        for section, count in enumerate(counts):
            for _ in range(count):
                name, offset = _read_name(data, offset)
                kind, _, ttl, length = struct.unpack("!HHIH", data[offset:offset + 10])
                offset += 10
                if offset + length > len(data):
                    raise ValueError("record is cut off")
                value, texts = _read_value(data, offset, length, kind)
                offset += length
                record = Record(name, _TYPE_NAMES.get(kind, str(kind)), ttl, value, texts)
                message.records.append(record)
                if section == 0:
                    message.answers.append(record)
        return message
    except (ValueError, IndexError, struct.error):
        return None


def _matches(message, identifier, name, kind):
    return (message is not None and message.response and message.identifier == identifier
            and [(asked.lower(), number) for asked, number in message.questions] == [(name.lower(), TYPES[kind])])


def _receive_exactly(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise OSError("connection closed")
        data += part
    return data


def query(server, name, kind="A", timeout=2.0):
    """(Message, milliseconds) from one server. DnsError if it doesn't answer."""
    identifier = secrets.randbelow(65536)
    packet = build_query(name.strip(), kind, identifier)
    asked = parse_message(packet).questions[0][0]  # as sent, so in ASCII form
    started = time.perf_counter()
    message = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((server, 53))  # replies from anyone else are dropped
            sock.send(packet)
            while message is None:
                remaining = started + timeout - time.perf_counter()
                if remaining <= 0:
                    raise TimeoutError
                sock.settimeout(remaining)
                candidate = parse_message(sock.recv(65535))
                if _matches(candidate, identifier, asked, kind):
                    message = candidate
        milliseconds = (time.perf_counter() - started) * 1000
        if message.truncated:  # too long for UDP: ask again over TCP
            with socket.create_connection((server, 53), timeout=timeout) as sock:
                sock.sendall(struct.pack("!H", len(packet)) + packet)
                size = struct.unpack("!H", _receive_exactly(sock, 2))[0]
                candidate = parse_message(_receive_exactly(sock, size))
            if _matches(candidate, identifier, asked, kind):
                message = candidate
        return message, milliseconds
    except TimeoutError as exc:
        raise DnsError("No answer") from exc
    except OSError as exc:
        raise DnsError(f"Could not be reached ({exc.strerror or exc})") from exc


def is_local_name(name):
    """True for names that only mean something on a private network, which should stay there."""
    name = name.strip().rstrip(".").lower()
    try:
        return not ipaddress.ip_address(name).is_global
    except ValueError:
        pass
    own_domain = os.environ.get("USERDNSDOMAIN", "").lower()
    suffixes = (*_LOCAL_SUFFIXES, own_domain) if own_domain else _LOCAL_SUFFIXES
    return "." not in name or any(name == suffix or name.endswith("." + suffix) for suffix in suffixes)
