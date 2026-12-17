"""Run from the project folder: python -m unittest discover -s tests -t ."""

import socket
import threading
import unittest

import snmp
from snmp import encode_value_for_tests as ber, oid

PHONE = (0x00, 0x11, 0x22, 0x33, 0x44, 0x55)
AP = (0xF4, 0xE2, 0xC6, 0x00, 0x00, 0x01)

# A small UniFi-like switch: two ports, an access point on port 2, PoE, LLDP and a MAC table.
SWITCH = {
    "1.3.6.1.2.1.1.1.0": "USW-Lite-8-PoE, 7.0.50.15613, Linux 3.6.5",
    "1.3.6.1.2.1.1.2.0": ("oid", "1.3.6.1.4.1.4413"),
    "1.3.6.1.2.1.1.3.0": ("ticks", 9_000_000),  # 1 day 1 hour
    "1.3.6.1.2.1.1.5.0": "Core Switch",
    "1.3.6.1.2.1.1.6.0": "Comms room",
    "1.3.6.1.2.1.47.1.1.1.1.5.1": 3,  # chassis
    "1.3.6.1.2.1.47.1.1.1.1.11.1": "F4E2C6000009",
    "1.3.6.1.2.1.47.1.1.1.1.13.1": "USW-Lite-8-PoE",
    "1.3.6.1.2.1.2.2.1.1.1": 1, "1.3.6.1.2.1.2.2.1.1.2": 2,
    "1.3.6.1.2.1.2.2.1.2.1": "Port 1", "1.3.6.1.2.1.2.2.1.2.2": "Port 2",
    "1.3.6.1.2.1.2.2.1.3.1": 6, "1.3.6.1.2.1.2.2.1.3.2": 6,
    "1.3.6.1.2.1.2.2.1.8.1": 1, "1.3.6.1.2.1.2.2.1.8.2": 1,
    "1.3.6.1.2.1.2.2.1.14.2": ("counter", 42),
    "1.3.6.1.2.1.31.1.1.1.6.1": ("counter64", 5_000_000_000),
    "1.3.6.1.2.1.31.1.1.1.15.1": ("gauge", 1000), "1.3.6.1.2.1.31.1.1.1.15.2": ("gauge", 100),
    "1.3.6.1.2.1.31.1.1.1.18.2": "Office AP",
    "1.3.6.1.2.1.4.20.1.1.192.168.1.2": ("ip", "192.168.1.2"),
    "1.3.6.1.2.1.4.20.1.3.192.168.1.2": ("ip", "255.255.255.0"),
    "1.0.8802.1.1.2.1.3.7.1.4.2": "Port 2",
    "1.0.8802.1.1.2.1.4.1.1.5.0.2.1": bytes(AP),
    "1.0.8802.1.1.2.1.4.1.1.7.0.2.1": "eth0",
    "1.0.8802.1.1.2.1.4.1.1.9.0.2.1": "Office AP",
    "1.0.8802.1.1.2.1.4.1.1.10.0.2.1": "U6-Lite, 6.6.55",
    "1.3.6.1.2.1.17.1.4.1.2.1": 1, "1.3.6.1.2.1.17.1.4.1.2.2": 2,
    "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + ".".join(map(str, PHONE)): 1,
    "1.3.6.1.2.1.17.7.1.2.2.1.2.1." + ".".join(map(str, AP)): 2,
    "1.3.6.1.2.1.105.1.1.1.6.1.2": 3,  # port 2 delivering power
    "1.3.6.1.2.1.105.1.3.1.1.2.1": ("gauge", 52), "1.3.6.1.2.1.105.1.3.1.1.4.1": ("gauge", 7),
}


class FakeAgent:
    """Answers SNMP on localhost from a {oid text: value} table, like a device would."""

    def __init__(self, values, community="public", v1_only=False):
        self.values = sorted((oid(name), ber(value)) for name, value in values.items())
        self.community, self.v1_only = community, v1_only
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.port = self.socket.getsockname()[1]
        self.requests = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def _next(self, name):
        return next(((key, value) for key, value in self.values if key > name), (name, snmp.tlv(snmp.END_OF_MIB, b"")))

    def _serve(self):
        while True:
            try:
                data, sender = self.socket.recvfrom(65535)
            except OSError:
                return
            version, community, tag, request_id, non_rep, max_rep, binds = snmp.parse_message(data)
            self.requests += 1
            if community != self.community or (self.v1_only and version != snmp.V1):
                continue  # devices stay silent
            answers, status = [], 0
            for name, _value in binds:
                if tag == snmp.GET:
                    found = dict(self.values).get(name)
                    if found is None and version == snmp.V1:
                        status = 2
                    answers.append((name, found or snmp.tlv(snmp.NO_SUCH_OBJECT, b"")))
                elif tag == snmp.GET_NEXT:
                    key, value = self._next(name)
                    if version == snmp.V1 and key == name:
                        status = 2
                    answers.append((key, value))
                elif tag == snmp.GET_BULK:
                    current = name
                    for _ in range(max_rep):
                        current, value = self._next(current)
                        answers.append((current, value))
                        if value[0] == snmp.END_OF_MIB:
                            break
            reply = snmp.message(version, community, snmp.RESPONSE, request_id, answers, status, 0)
            self.socket.sendto(reply, sender)

    def close(self):
        self.socket.close()


class BerTests(unittest.TestCase):
    def test_round_trip(self):
        for value in ((1, 3, 6, 1, 2, 1, 1, 5, 0), (1, 0, 8802, 1, 1, 2), (1, 3, 6, 1, 4, 1, 41112, 1, 6, 3, 3, 0)):
            self.assertEqual(snmp.decode_oid(snmp.encode_oid(value)[2:]), value)
        packet = snmp.message(snmp.V2C, "secret", snmp.GET, 1234, [(oid("1.3.6.1.2.1.1.5.0"), None)])
        version, community, tag, request_id, _s, _i, binds = snmp.parse_message(packet)
        self.assertEqual((version, community, tag, request_id, binds[0][0]), (1, "secret", snmp.GET, 1234,
                                                                              oid("1.3.6.1.2.1.1.5.0")))
        long_value = snmp.tlv(0x04, b"x" * 300)
        self.assertEqual(snmp.decode(long_value)[1], b"x" * 300)
        self.assertEqual(snmp.Value(0x04, b"\xf4\xe2\xc6\x00\x00\x01").text(), "F4:E2:C6:00:00:01")
        self.assertEqual(snmp.Value(0x46, b"\x00\xff\xff\xff\xff\xff").number(), 0xFFFFFFFFFF)
        self.assertEqual(snmp.uptime_text(9_000_000), "1 d 1 h 0 min")


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.agent = FakeAgent(SWITCH)

    def tearDown(self):
        self.agent.close()

    def client(self, **options):
        return snmp.Client("127.0.0.1", port=self.agent.port, timeout=0.5, **options)

    def test_get_and_walk(self):
        with self.client() as client:
            found = client.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.99.0"])
            self.assertEqual([value.text() for value in found.values()], ["Core Switch"])
            names = [value.text() for _name, value in client.walk("1.3.6.1.2.1.2.2.1.2")]
            self.assertEqual(names, ["Port 1", "Port 2"])

    def test_v1_walks_one_at_a_time(self):
        with self.client(version=snmp.V1) as client:
            self.assertEqual(len(client.walk("1.3.6.1.2.1.2.2.1.2")), 2)
            self.assertEqual(len(client.get(["1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.99.0"])), 1)

    def test_wrong_community_times_out(self):
        with self.client(community="wrong", retries=0) as client:
            with self.assertRaises(snmp.Timeout):
                client.get(["1.3.6.1.2.1.1.5.0"])

    def test_collect_everything(self):
        original = snmp.Client.__init__

        def to_agent(client, host, *args, **kwargs):
            original(client, host, *args, **{**kwargs, "port": self.agent.port, "timeout": 0.5})

        snmp.Client.__init__ = to_agent
        try:
            report = snmp.collect("127.0.0.1")
        finally:
            snmp.Client.__init__ = original
        self.assertEqual(report.system["Name"], "Core Switch")
        self.assertEqual(report.system["Up for"], "1 d 1 h 0 min")
        self.assertEqual(report.hardware, {"Serial number": "F4E2C6000009", "Model": "USW-Lite-8-PoE"})
        self.assertEqual(report.addresses, [("192.168.1.2", "255.255.255.0")])
        port1, port2 = report.ports
        self.assertEqual((port1.name, port1.speed, port1.status, port1.in_bytes), ("Port 1", 1000, "up", 5_000_000_000))
        self.assertEqual((port2.alias, port2.in_errors, port2.poe, port2.macs), ("Office AP", 42, "delivering power",
                                                                                ["F4:E2:C6:00:00:01"]))
        neighbour = report.neighbours[0]
        self.assertEqual((neighbour.local_port, neighbour.name, neighbour.port, neighbour.description,
                          neighbour.chassis), ("Port 2", "Office AP", "eth0", "U6-Lite, 6.6.55", "F4:E2:C6:00:00:01"))
        self.assertEqual(report.mac_table, [("Port 1", "00:11:22:33:44:55", "1"), ("Port 2", "F4:E2:C6:00:00:01", "1")])
        self.assertEqual(report.poe, {"Power budget": "7 W used of 52 W"})
        self.assertIn("storage", report.missing)

    def test_sweep(self):
        original = snmp.Client.__init__

        def to_agent(client, host, *args, **kwargs):
            original(client, "127.0.0.1", *args, **{**kwargs, "port": self.agent.port})

        snmp.Client.__init__ = to_agent
        try:
            found = snmp.sweep(["10.0.0.1"], timeout=0.5)
        finally:
            snmp.Client.__init__ = original
        self.assertEqual(found, [("10.0.0.1", "Core Switch", "USW-Lite-8-PoE, 7.0.50.15613, Linux 3.6.5")])


class CardTests(unittest.TestCase):
    def test_summary_and_tables(self):
        from PyQt6.QtCore import QSettings
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtGui import QFont
        from ui.snmp_tool import SnmpTool, summary_rows

        QApplication.instance() or QApplication([])
        agent = FakeAgent(SWITCH)
        original = snmp.Client.__init__

        def to_agent(client, host, *args, **kwargs):
            original(client, host, *args, **{**kwargs, "port": agent.port, "timeout": 0.5})

        snmp.Client.__init__ = to_agent
        try:
            report = snmp.collect("127.0.0.1")
        finally:
            snmp.Client.__init__ = original
            agent.close()
        rows = summary_rows(report)
        self.assertIn(("Model", "USW-Lite-8-PoE"), rows)
        self.assertIn(("Below 1 Gbps", "Port 2", "warning"), rows)
        self.assertIn(("Powering", "1 ports: Port 2"), rows)
        settings = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "NetworkToolkitTests", "snmp")
        card = SnmpTool(QFont(), lambda text: None, settings, lambda mac: "Ubiquiti" if mac.startswith("F4") else "",
                        dict, lambda: {"F4:E2:C6:00:00:01": "192.168.1.20  Office AP"})
        card.on_item(report)
        self.assertEqual(card.mac_table.rows()[1], ("Port 2", "F4:E2:C6:00:00:01", "Ubiquiti", "1",
                                                     "192.168.1.20  Office AP"))
        self.assertEqual(card.ports.rows()[1][:6], ("Port 2", "up", "100 Mbps", "Office AP", "delivering power", "42"))
        self.assertEqual(card.tabs.tabText(2), "Neighbours (1)")
        card.on_item(("sweep", [("10.0.0.1", "Core Switch", "USW")], {}, 5))
        self.assertEqual(card.summary.message_label.text()[:6], "1 of 5")


if __name__ == "__main__":
    unittest.main()
