"""A temporary syslog server: receives the log messages devices send, for the viewer to show.

Messages are captured through Npcap where it is installed, so there is no firewall rule to add, no
administrator prompt, and no clash with another program that already uses the port. Without Npcap a
normal UDP socket is used instead, which Windows Firewall may ask about. Only UDP syslog is received."""

import re
import socket
import time
from dataclasses import dataclass

import npcap
from cctv.models import clean_text

DEFAULT_PORT = 514
TEXT_LIMIT = 2000  # characters of one message kept
SEVERITIES = ("Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug")
FACILITIES = (
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp",
    "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
)

_PRI = re.compile(rb"^<(\d{1,3})>")
_BSD_TIME = re.compile(r"^([A-Z][a-z]{2} [ \d]\d (?:\d{4} )?\d\d:\d\d:\d\d)\s*")
_ISO_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s*")
_TAG = re.compile(r"^([^\s:\[\]]{1,48})(?:\[([^\]\s]{1,16})\])?:\s?")


@dataclass
class Message:
    received: float  # time.time()
    ip: str
    mac: str  # "" when not known (socket fallback)
    facility: int | None  # None when the message had no <PRI>
    severity: int | None
    timestamp: str  # as the device wrote it
    host: str
    app: str
    text: str
    raw: str  # the whole message, one line

    @property
    def severity_name(self):
        return "" if self.severity is None else SEVERITIES[self.severity]

    @property
    def facility_name(self):
        return "" if self.facility is None else FACILITIES[self.facility]


def _decode(data):
    text = data.decode("utf-8", "replace")
    return text.lstrip("\ufeff")


def _one_line(text, limit=TEXT_LIMIT):
    return clean_text(text, limit)


def _structured_data(text):
    """(structured data, rest) of an RFC 5424 message after its header."""
    if text.startswith("-"):
        return "-", text[1:].lstrip(" ")
    end, inside, quoted, escaped = 0, False, False, False
    for end, char in enumerate(text):
        if escaped:
            escaped = False
        elif inside and quoted and char == "\\":
            escaped = True
        elif inside and char == '"':
            quoted = not quoted
        elif char == "[" and not inside:
            inside = True
        elif char == "]" and inside and not quoted:
            inside = False
        elif not inside:
            if char != " ":
                return text[:end].rstrip(), text[end:]
            return text[:end], text[end + 1:]
    return text, ""


def _rfc5424(rest):
    """(timestamp, host, app, text) or None if `rest` (after <PRI>) isn't RFC 5424."""
    if not rest.startswith("1 "):
        return None
    parts = rest[2:].split(" ", 5)
    if len(parts) < 5:
        return None
    timestamp, host, app, procid, msgid = parts[:5]
    data, text = _structured_data(parts[5] if len(parts) > 5 else "")
    text = text.lstrip("\ufeff")  # a BOM marks the message as UTF-8
    blank = lambda value: "" if value == "-" else value  # noqa: E731
    extras = [value for value in (blank(msgid), blank(data)) if value]
    if extras:
        text = f"{' '.join(extras)} {text}".strip()
    app = blank(app) + (f"[{procid}]" if blank(procid) and blank(app) else "")
    return blank(timestamp), blank(host), app, text


def _rfc3164(rest):
    """(timestamp, host, app, text) from a BSD-style message, as far as it follows the form."""
    timestamp = ""
    for pattern in (_BSD_TIME, _ISO_TIME):
        found = pattern.match(rest)
        if found:
            timestamp, rest = found.group(1), rest[found.end():]
            break
    host = ""
    if timestamp:
        # "HOST TAG: text" or just "TAG: text"
        first, _, after = rest.partition(" ")
        if first and not _TAG.match(rest) and (_TAG.match(after) or after):
            host, rest = first, after
    app = ""
    tag = _TAG.match(rest)
    if tag:
        app = tag.group(1) + (f"[{tag.group(2)}]" if tag.group(2) else "")
        rest = rest[tag.end():]
    return timestamp, host, app, rest


def parse(payload, ip, mac="", received=None):
    """A Message from what arrived. Never raises: anything that isn't syslog is kept as plain text."""
    received = time.time() if received is None else received
    facility = severity = None
    found = _PRI.match(payload)
    if found and int(found.group(1)) <= 191:
        value = int(found.group(1))
        facility, severity = value >> 3, value & 7
        payload = payload[found.end():]
    rest = _decode(payload).rstrip("\r\n\x00")
    parts = (_rfc5424(rest) if facility is not None else None) or _rfc3164(rest)
    timestamp, host, app = (_one_line(value, 120) for value in parts[:3])
    text = _one_line(parts[3])
    raw = _one_line(_decode(found.group(0) if found else b"") + rest)
    return Message(received, ip, mac, facility, severity, timestamp, host, app, text, raw)


# ------------------------------------------------------------------ receiving

def capture_filter(port):
    return f"(udp dst port {port}) or (vlan and udp dst port {port})"


def udp_payload(frame, port):
    """(sender IP, sender MAC, payload) of a UDP packet to `port`, or None.

    Fragments are skipped: syslog messages fit in one packet."""
    if len(frame) < 14:
        return None
    mac = frame[6:12].hex(":").upper()
    body = frame[12:]
    if body[:2] == b"\x81\x00":
        body = body[4:]
    packet = body[2:]
    if body[:2] != b"\x08\x00" or len(packet) < 20 or packet[0] >> 4 != 4 or packet[9] != 17:
        return None
    flags_offset = int.from_bytes(packet[6:8], "big")
    if flags_offset & 0x3FFF:  # more fragments, or not the first one
        return None
    header = (packet[0] & 0x0F) * 4
    total = int.from_bytes(packet[2:4], "big")
    udp = packet[header:total] if header <= total <= len(packet) else packet[header:]
    if len(udp) < 8 or int.from_bytes(udp[2:4], "big") != port:
        return None
    length = int.from_bytes(udp[4:6], "big")
    payload = udp[8:length] if 8 <= length <= len(udp) else udp[8:]
    return socket.inet_ntoa(packet[12:16]), mac, payload


def listen_npcap(adapter, port, on_message, stopped):
    """Captures until stopped(). Raises npcap.NpcapError if the adapter can't be used."""
    with npcap.Capture(adapter, capture_filter(port)) as capture:
        while not stopped():
            frame = capture.read()
            found = frame and udp_payload(frame, port)
            if found:
                on_message(parse(found[2], found[0], found[1]))


def listen_socket(port, on_message, stopped, address="0.0.0.0"):
    """Receives on a UDP socket until stopped(). Raises OSError if the port is taken."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((address, port))
        except OSError as exc:
            raise OSError(f"UDP port {port} is already in use by another program ({exc.strerror or exc}). "
                          "Installing Npcap avoids this.") from None
        sock.settimeout(0.2)
        while not stopped():
            try:
                payload, sender = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except ConnectionResetError:  # Windows reports ICMP errors from earlier sends
                continue
            on_message(parse(payload, sender[0]))
