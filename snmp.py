"""SNMP v1 / v2c: asks a device about itself (name, model, ports, neighbours, MAC table, PoE, health).

Plain Python over UDP, no library: BER encoding, GET / GETNEXT / GETBULK and walking a table.
collect() gathers what the SNMP tool shows; every part is optional, as devices support different MIBs.
"""

import socket
import time
from dataclasses import dataclass, field
from itertools import count

PORT = 161
V1, V2C = 0, 1
GET, GET_NEXT, RESPONSE, GET_BULK = 0xA0, 0xA1, 0xA2, 0xA5
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
WALK_LIMIT = 5000  # values from one table at most
ERRORS = {1: "response too big", 2: "no such name", 3: "bad value", 4: "read-only", 5: "general error",
          6: "no access", 16: "authorisation error"}


class SnmpError(RuntimeError):
    pass


class Timeout(SnmpError):
    pass


# ------------------------------------------------------------------------ BER

def oid(text):
    """"1.3.6.1.2.1.1.5.0" -> (1, 3, 6, ...)"""
    return tuple(int(part) for part in str(text).strip(".").split("."))


def oid_text(value):
    return ".".join(str(part) for part in value)


def _length(size):
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + _length(len(value)) + value


def encode_int(value, tag=0x02):
    size = max(1, (value.bit_length() + 8) // 8)
    return tlv(tag, value.to_bytes(size, "big", signed=True))


def encode_oid(value):
    parts = list(value)
    body = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def decode(data, offset=0):
    """(tag, value bytes, next offset) of the TLV at `offset`."""
    if offset + 2 > len(data):
        raise SnmpError("truncated answer")
    tag, size = data[offset], data[offset + 1]
    offset += 2
    if size & 0x80:
        count_ = size & 0x7F
        size = int.from_bytes(data[offset:offset + count_], "big")
        offset += count_
    if offset + size > len(data):
        raise SnmpError("truncated answer")
    return tag, data[offset:offset + size], offset + size


def children(data):
    """The TLVs inside a constructed value, as (tag, value)."""
    found, offset = [], 0
    while offset < len(data):
        tag, value, offset = decode(data, offset)
        found.append((tag, value))
    return found


def decode_oid(raw):
    if not raw:
        return ()
    parts = [raw[0] // 40, raw[0] % 40] if raw[0] < 80 else [2, raw[0] - 80]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return tuple(parts)


@dataclass(frozen=True)
class Value:
    tag: int
    raw: bytes

    @property
    def missing(self):
        return self.tag in (0x05, NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB)

    def number(self):
        if self.tag == 0x02:
            return int.from_bytes(self.raw, "big", signed=True)
        if self.tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
            return int.from_bytes(self.raw, "big")
        return None

    def text(self):
        if self.missing:
            return ""
        if self.tag == 0x04:
            try:
                text = self.raw.decode("utf-8")
            except UnicodeDecodeError:
                text = ""
            if text and all(char.isprintable() or char in "\r\n\t" for char in text.rstrip("\x00")):
                return " ".join(text.rstrip("\x00").split())
            return self.raw.hex(":").upper()
        if self.tag == 0x06:
            return oid_text(decode_oid(self.raw))
        if self.tag == 0x40 and len(self.raw) == 4:
            return socket.inet_ntoa(self.raw)
        number = self.number()
        return "" if number is None else str(number)

    def mac(self):
        return self.raw.hex(":").upper() if self.tag == 0x04 and len(self.raw) == 6 else ""


def message(version, community, pdu_tag, request_id, varbinds, non_repeaters=0, max_repetitions=0):
    binds = b"".join(tlv(0x30, encode_oid(name) + (encode_value if encode_value else tlv(0x05, b"")))
                     for name, encode_value in varbinds)
    pdu = tlv(pdu_tag, encode_int(request_id) + encode_int(non_repeaters) + encode_int(max_repetitions)
              + tlv(0x30, binds))
    return tlv(0x30, encode_int(version) + tlv(0x04, community.encode()) + pdu)


def parse_message(data):
    """(version, community, pdu tag, request id, error status, error index, [(oid, Value)])"""
    tag, body, _ = decode(data)
    if tag != 0x30:
        raise SnmpError("not an SNMP message")
    parts = children(body)
    if len(parts) < 3:
        raise SnmpError("not an SNMP message")
    version = int.from_bytes(parts[0][1], "big")
    community = parts[1][1].decode("utf-8", "replace")
    pdu_tag, pdu = parts[2]
    fields = children(pdu)
    if len(fields) < 4:
        raise SnmpError("not an SNMP message")
    request_id, status, index = (int.from_bytes(fields[n][1], "big", signed=True) for n in range(3))
    binds = []
    for _tag, bind in children(fields[3][1]):
        items = children(bind)
        if len(items) == 2:
            binds.append((decode_oid(items[0][1]), Value(*items[1])))
    return version, community, pdu_tag, request_id, status, index, binds


# ------------------------------------------------------------------------ client

class Client:
    def __init__(self, host, community="public", version=V2C, timeout=2.0, retries=1, port=PORT):
        self.host, self.community, self.version = host, community, version
        self.timeout, self.retries, self.port = timeout, retries, port
        self._ids = count(int(time.time()) & 0x3FFFFFFF)
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.settimeout(timeout)

    def close(self):
        self._socket.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def _ask(self, pdu_tag, names, non_repeaters=0, max_repetitions=0):
        request_id = next(self._ids)
        packet = message(self.version, self.community, pdu_tag, request_id, [(name, None) for name in names],
                         non_repeaters, max_repetitions)
        for _attempt in range(self.retries + 1):
            self._socket.sendto(packet, (self.host, self.port))
            deadline = time.monotonic() + self.timeout
            while time.monotonic() < deadline:
                try:
                    data, _ = self._socket.recvfrom(65535)
                except (socket.timeout, ConnectionResetError):  # Windows reports a closed port as a reset
                    break
                try:
                    _v, _c, tag, answer_id, status, index, binds = parse_message(data)
                except SnmpError:
                    continue
                if tag != RESPONSE or answer_id != request_id:
                    continue  # a late answer to an earlier try
                if status:
                    if status == 2 and pdu_tag in (GET_NEXT, GET_BULK):
                        return []  # v1's way of saying "the end"
                    raise SnmpError(ERRORS.get(status, f"error {status}") + (f" (item {index})" if index else ""))
                return binds
        raise Timeout(f"no answer from {self.host}: SNMP may be off, or the community string is wrong")

    def get(self, names):
        """{oid: Value} for the names that exist."""
        names = [oid(name) if isinstance(name, str) else name for name in names]
        if self.version == V1:  # v1 fails the whole request if one name is missing: ask one by one
            found = {}
            for name in names:
                try:
                    found.update(self._get([name]))
                except SnmpError as exc:
                    if isinstance(exc, Timeout):
                        raise
            return found
        return self._get(names)

    def _get(self, names):
        return {name: value for name, value in self._ask(GET, names) if not value.missing}

    def walk(self, base, limit=WALK_LIMIT, stopped=lambda: False):
        """[(oid, Value)] of everything under `base`, in order."""
        base = oid(base) if isinstance(base, str) else base
        found, current = [], base
        while len(found) < limit and not stopped():
            if self.version == V1:
                binds = self._ask(GET_NEXT, [current])
            else:
                binds = self._ask(GET_BULK, [current], 0, 40)
            if not binds:
                break
            for name, value in binds:
                if name[:len(base)] != base or value.tag == END_OF_MIB or name <= current:
                    return found
                found.append((name, value))
                current = name
        return found


# ------------------------------------------------------------------------ what to ask

SYSTEM = {"Description": "1.3.6.1.2.1.1.1.0", "Object ID": "1.3.6.1.2.1.1.2.0", "Up for": "1.3.6.1.2.1.1.3.0",
          "Contact": "1.3.6.1.2.1.1.4.0", "Name": "1.3.6.1.2.1.1.5.0", "Location": "1.3.6.1.2.1.1.6.0"}
ENTITY = "1.3.6.1.2.1.47.1.1.1.1"  # entPhysicalTable
ENTITY_FIELDS = {2: "Description", 5: "Class", 8: "Hardware", 9: "Firmware", 10: "Software", 11: "Serial number",
                 12: "Maker", 13: "Model"}
IF_TABLE, IF_X_TABLE = "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.31.1.1.1"
IP_ADDRESSES = "1.3.6.1.2.1.4.20.1"
LLDP_REMOTE = "1.0.8802.1.1.2.1.4.1.1"
LLDP_LOCAL_PORTS = "1.0.8802.1.1.2.1.3.7.1"
BRIDGE_PORTS = "1.3.6.1.2.1.17.1.4.1.2"  # bridge port -> ifIndex
FDB = "1.3.6.1.2.1.17.4.3.1.2"  # MAC -> bridge port
Q_FDB = "1.3.6.1.2.1.17.7.1.2.2.1.2"  # VLAN.MAC -> bridge port
POE_PORTS = "1.3.6.1.2.1.105.1.1.1"
POE_MAIN = "1.3.6.1.2.1.105.1.3.1.1"
STORAGE = "1.3.6.1.2.1.25.2.3.1"
PROCESSORS = "1.3.6.1.2.1.25.3.3.1.2"
IF_STATUS = {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "not present", 7: "lower layer down"}
POE_DETECTION = {1: "off", 2: "searching", 3: "delivering power", 4: "fault", 5: "test", 6: "other fault"}
ENTITY_CLASSES = {3: "chassis", 9: "module", 10: "port", 11: "stack"}


@dataclass
class Port:
    index: int
    name: str = ""
    alias: str = ""  # the description someone gave it
    status: str = ""
    admin_down: bool = False
    speed: int = 0  # Mbps
    in_errors: int = 0
    out_errors: int = 0
    in_bytes: int = 0
    out_bytes: int = 0
    kind: int = 0  # ifType: 6 Ethernet, 24 loopback, 53 virtual, 71 Wi-Fi…
    mac: str = ""
    poe: str = ""
    macs: list = field(default_factory=list)  # devices learnt on it


@dataclass
class Neighbour:
    local_port: str
    name: str
    port: str
    description: str
    chassis: str


@dataclass
class Report:
    host: str
    version: str
    system: dict = field(default_factory=dict)  # name -> text
    hardware: dict = field(default_factory=dict)
    addresses: list = field(default_factory=list)  # (ip, mask)
    ports: list = field(default_factory=list)
    neighbours: list = field(default_factory=list)
    mac_table: list = field(default_factory=list)  # (port name, MAC, VLAN)
    poe: dict = field(default_factory=dict)  # name -> text
    storage: list = field(default_factory=list)  # (name, used bytes, size bytes)
    cpu: list = field(default_factory=list)  # % per processor
    missing: list = field(default_factory=list)  # parts the device didn't offer
    seconds: float = 0.0


def uptime_text(ticks):
    seconds = ticks // 100
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    return f"{days} d {hours} h {seconds // 60} min" if days else f"{hours} h {seconds // 60} min"


def _by_column(rows, base):
    """{column: {index tuple: Value}} from a table walk."""
    base = oid(base)
    table = {}
    for name, value in rows:
        if len(name) > len(base):
            table.setdefault(name[len(base)], {})[name[len(base) + 1:]] = value
    return table


def collect(host, community="public", version=V2C, progress=lambda text: None, stopped=lambda: False):
    """Asks `host` everything the tool shows. Raises Timeout if it doesn't answer at all."""
    started = time.monotonic()
    report = Report(host, "v1" if version == V1 else "v2c")
    with Client(host, community, version) as client:
        progress("Asking for the system details…")
        system = client.get(list(SYSTEM.values()))
        for label, name in SYSTEM.items():
            value = system.get(oid(name))
            if value is not None and value.text():
                report.system[label] = uptime_text(value.number()) if label == "Up for" else value.text()

        def walk(base, what):
            if stopped():
                return []
            progress(f"Reading {what}…")
            try:
                rows = client.walk(base, stopped=stopped)
            except Timeout:
                rows = []
            if not rows:
                report.missing.append(what)
            return rows

        entity = _by_column(walk(ENTITY, "the hardware (Entity MIB)"), ENTITY)
        _hardware(report, entity)
        _ports(report, walk(IF_TABLE, "the ports"), walk(IF_X_TABLE, "port names and speeds"))
        addresses = _by_column(walk(IP_ADDRESSES, "IP addresses"), IP_ADDRESSES)
        for index, value in sorted(addresses.get(1, {}).items()):
            mask = addresses.get(3, {}).get(index)
            report.addresses.append((value.text(), mask.text() if mask else ""))
        _neighbours(report, walk(LLDP_REMOTE, "LLDP neighbours"), walk(LLDP_LOCAL_PORTS, "LLDP port names"))
        bridge = walk(BRIDGE_PORTS, "the bridge ports")
        macs = walk(Q_FDB, "the MAC address table (per VLAN)") or walk(FDB, "the MAC address table")
        _mac_table(report, bridge, macs)
        _poe(report, walk(POE_PORTS, "PoE ports"), walk(POE_MAIN, "PoE power"), bridge)
        _health(report, walk(STORAGE, "storage"), walk(PROCESSORS, "processor load"))
    report.missing = [what for what in report.missing if "per VLAN" not in what or not report.mac_table]
    report.seconds = time.monotonic() - started
    return report


def _hardware(report, entity):
    """The chassis (or else the first entry with a model) from the Entity MIB."""
    classes = entity.get(5, {})
    indexes = sorted(set().union(*(column.keys() for column in entity.values()))) if entity else []
    chosen = next((i for i in indexes if classes.get(i) and classes[i].number() == 3), None)
    chosen = chosen or next((i for i in indexes if entity.get(13, {}).get(i) and entity[13][i].text()), None)
    if chosen is None:
        return
    for column, label in ENTITY_FIELDS.items():
        value = entity.get(column, {}).get(chosen)
        if value is not None and value.text() and column != 5:
            report.hardware[label] = value.text()


def _ports(report, if_rows, x_rows):
    table, extra = _by_column(if_rows, IF_TABLE), _by_column(x_rows, IF_X_TABLE)
    ports = {}
    for index, value in table.get(1, {}).items():
        number = value.number()
        port = ports[index] = Port(number if number is not None else index[0])

        def get(columns, column):
            return columns.get(column, {}).get(index)

        for column, apply in ((2, lambda v: setattr(port, "name", v.text())),
                              (3, lambda v: setattr(port, "kind", v.number() or 0)),
                              (5, lambda v: setattr(port, "speed", (v.number() or 0) // 1_000_000)),
                              (6, lambda v: setattr(port, "mac", v.mac())),
                              (7, lambda v: setattr(port, "admin_down", v.number() == 2)),
                              (8, lambda v: setattr(port, "status", IF_STATUS.get(v.number(), str(v.number())))),
                              (10, lambda v: setattr(port, "in_bytes", v.number() or 0)),
                              (14, lambda v: setattr(port, "in_errors", v.number() or 0)),
                              (16, lambda v: setattr(port, "out_bytes", v.number() or 0)),
                              (20, lambda v: setattr(port, "out_errors", v.number() or 0))):
            value = get(table, column)
            if value is not None:
                apply(value)
        name, high_speed, alias = get(extra, 1), get(extra, 15), get(extra, 18)
        port.name = (name.text() if name is not None and name.text() else "") or port.name
        if high_speed is not None and high_speed.number():
            port.speed = high_speed.number()
        port.alias = alias.text() if alias is not None else ""
        for column, attribute in ((6, "in_bytes"), (10, "out_bytes")):  # 64-bit counters
            value = get(extra, column)
            if value is not None and value.number():
                setattr(port, attribute, value.number())
    report.ports = [ports[key] for key in sorted(ports)]


def _neighbours(report, remote_rows, local_rows):
    remote, local = _by_column(remote_rows, LLDP_REMOTE), _by_column(local_rows, LLDP_LOCAL_PORTS)
    local_names = {index[0]: (local.get(4, {}).get(index) or local.get(3, {}).get(index)).text()
                   for index in set(local.get(3, {})) | set(local.get(4, {}))}
    for index in sorted(set(remote.get(9, {})) | set(remote.get(7, {}))):
        def text(column):
            value = remote.get(column, {}).get(index)
            return value.text() if value is not None else ""

        local_port = local_names.get(index[1], str(index[1])) if len(index) >= 2 else ""
        report.neighbours.append(Neighbour(local_port, text(9), text(8) or text(7), text(10), text(5)))


def _mac_table(report, bridge_rows, mac_rows):
    to_ifindex = {name[-1]: value.number() for name, value in bridge_rows}
    names = {port.index: port.name for port in report.ports}
    by_index = {port.index: port for port in report.ports}
    q = bool(mac_rows) and len(mac_rows[0][0]) == len(oid(Q_FDB)) + 7
    for name, value in mac_rows:
        tail = name[len(oid(Q_FDB if q else FDB)):]
        vlan, mac_parts = (tail[0], tail[1:]) if q else ("", tail)
        if len(mac_parts) != 6:
            continue
        mac = ":".join(f"{part:02X}" for part in mac_parts)
        ifindex = to_ifindex.get(value.number())
        port_name = names.get(ifindex, f"port {value.number()}")
        report.mac_table.append((port_name, mac, str(vlan)))
        if ifindex in by_index:
            by_index[ifindex].macs.append(mac)


def _poe(report, port_rows, main_rows, bridge_rows):
    ports, main = _by_column(port_rows, POE_PORTS), _by_column(main_rows, POE_MAIN)
    for index, value in main.get(2, {}).items():
        used = main.get(4, {}).get(index)
        report.poe["Power budget" if len(main.get(2, {})) == 1 else f"Power budget {index[0]}"] = (
            f"{used.number() if used is not None else '?'} W used of {value.number()} W")
    # pethPsePortTable is indexed by group.port; the port number usually matches the bridge port.
    to_ifindex = {name[-1]: value.number() for name, value in bridge_rows}
    by_index = {port.index: port for port in report.ports}
    for index, value in ports.get(6, {}).items():
        state = POE_DETECTION.get(value.number(), str(value.number()))
        port = by_index.get(to_ifindex.get(index[-1], index[-1]))
        if port is not None:
            port.poe = state


def _health(report, storage_rows, cpu_rows):
    storage = _by_column(storage_rows, STORAGE)
    for index, descr in sorted(storage.get(3, {}).items()):
        units, size, used = (storage.get(column, {}).get(index) for column in (4, 5, 6))
        if units is None or size is None or used is None or not size.number():
            continue
        report.storage.append((descr.text(), used.number() * units.number(), size.number() * units.number()))
    report.cpu = [value.number() for _name, value in cpu_rows if value.number() is not None]


def sweep(hosts, community="public", version=V2C, timeout=1.0, workers=32, stopped=lambda: False):
    """[(ip, name, description)] of the hosts that answer, for finding SNMP devices on a network."""
    import concurrent.futures

    def ask(host):
        if stopped():
            return None
        try:
            with Client(host, community, version, timeout=timeout, retries=0) as client:
                found = client.get([SYSTEM["Name"], SYSTEM["Description"]])
        except (SnmpError, OSError):
            return None
        return (host, found.get(oid(SYSTEM["Name"]), Value(5, b"")).text(),
                found.get(oid(SYSTEM["Description"]), Value(5, b"")).text())

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return [found for found in pool.map(ask, hosts) if found]


def encode_value_for_tests(value):
    """BER for a Python value, as an agent would send it (the tests' fake device uses it)."""
    if isinstance(value, tuple):
        kind, number = value
        tags = {"counter": 0x41, "gauge": 0x42, "ticks": 0x43, "counter64": 0x46, "ip": 0x40}
        if kind == "ip":
            return tlv(0x40, socket.inet_aton(number))
        if kind == "oid":
            return encode_oid(oid(number))
        raw = number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")
        return tlv(tags[kind], (b"\x00" + raw) if raw[0] & 0x80 else raw)
    if isinstance(value, int):
        return encode_int(value)
    if isinstance(value, bytes):
        return tlv(0x04, value)
    return tlv(0x04, str(value).encode())

