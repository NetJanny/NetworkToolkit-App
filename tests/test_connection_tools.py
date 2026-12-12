"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ipaddress
import socket
import struct
import unittest
from unittest import mock

import connection_check as check
import dhcp_discovery as dhcp
import dhcp_pool
import dns_client as dns
import npcap
from connection_check import FAILED, OK, SKIPPED, WARNING, Step

PC_MAC = bytes.fromhex("020000000001")
TRANSACTION = b"\x01\x02\x03\x04"


def record(name, kind, value, ttl=60, record_class=1):
    return name + struct.pack("!HHIH", dns.TYPES[kind], record_class, ttl, len(value)) + value


def reply(question, *records, flags=0x8180, identifier=7, kind="A"):
    return (struct.pack("!6H", identifier, flags, 1, len(records), 0, 0) + dns.encode_name(question)
            + struct.pack("!HH", dns.TYPES[kind], 1) + b"".join(records))


class DnsTests(unittest.TestCase):
    def test_records(self):
        pointer = b"\xc0\x0c"
        message = dns.parse_message(reply(
            "example.com",
            record(pointer, "A", bytes([192, 0, 2, 1])),
            record(pointer, "AAAA", socket.inet_pton(socket.AF_INET6, "2001:db8::1")),
            record(pointer, "MX", b"\x00\x0a\x04mail" + pointer),
            record(pointer, "TXT", b"\x02ab\x02cd"),
            record(pointer, "SRV", struct.pack("!3H", 0, 5, 5060) + b"\x03sip" + pointer),
            record(pointer, "CNAME", b"\x01x" + pointer),
        ))
        self.assertEqual([r.value for r in message.answers], [
            "192.0.2.1", "2001:db8::1", "10 mail.example.com", "abcd", "0 5 5060 sip.example.com", "x.example.com",
        ])
        self.assertEqual({r.name for r in message.answers}, {"example.com"})
        self.assertEqual(message.answers[3].texts, ("ab", "cd"))

    def test_looping_pointer(self):
        for target in (b"\xc0\x0c", b"\xc0\x0e", b"\xc0\xff"):
            self.assertIsNone(dns.parse_message(struct.pack("!6H", 7, 0x8180, 1, 0, 0, 0) + target + b"\x00\x01\x00\x01"))

    def test_damaged(self):
        whole = reply("example.com", record(b"\xc0\x0c", "A", bytes(4)))
        for length in range(len(whole)):
            self.assertIsNone(dns.parse_message(whole[:length]))
        self.assertIsNone(dns.parse_message(reply("example.com", record(b"\xc0\x0c", "A", bytes(3)))))

    def test_names(self):
        self.assertEqual(dns.encode_name("bücher.example."), b"\x0dxn--bcher-kva\x07example\x00")
        for name in ("", "a..b", "x" * 64 + ".com", ".".join(["x" * 60] * 5)):
            with self.assertRaises(dns.DnsError):
                dns.encode_name(name)

    def test_only_the_matching_reply_is_accepted(self):
        good = dns.parse_message(reply("example.com"))
        self.assertTrue(dns._matches(good, 7, "EXAMPLE.com", "A"))
        self.assertFalse(dns._matches(good, 8, "example.com", "A"))
        self.assertFalse(dns._matches(good, 7, "other.com", "A"))
        self.assertFalse(dns._matches(good, 7, "example.com", "MX"))
        self.assertFalse(dns._matches(dns.parse_message(reply("example.com", flags=0x0100)), 7, "example.com", "A"))

    def test_local_names_stay_local(self):
        with mock.patch.dict("os.environ", {"USERDNSDOMAIN": "AD.EXAMPLE.COM"}):
            for name in ("printer", "nas.local", "PC.lan.", "192.168.1.1", "10.0.0.1", "dc1.ad.example.com"):
                self.assertTrue(dns.is_local_name(name), name)
            for name in ("example.com", "8.8.8.8", "local.example.org", "notlocal.net"):
                self.assertFalse(dns.is_local_name(name), name)


def offer_frame(options, transaction=TRANSACTION, operation=2, tag=b""):
    bootp = struct.pack("!BBBB4sHH", operation, 1, 6, 0, transaction, 0, 0x8000) + bytes(4) + bytes([192, 168, 1, 50])
    bootp += bytes(8) + PC_MAC.ljust(16, b"\x00") + bytes(192) + b"\x63\x82\x53\x63"
    bootp += b"".join(bytes([code, len(value)]) + value for code, value in options) + b"\xff"
    udp = struct.pack("!4H", 67, 68, 8 + len(bootp), 0) + bootp
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes([192, 168, 1, 1]), b"\xff" * 4)
    return npcap.BROADCAST + bytes.fromhex("020000000002") + tag + b"\x08\x00" + ip + udp


OPTIONS = [
    (53, b"\x02"), (54, bytes([192, 168, 1, 1])), (1, bytes([255, 255, 255, 0])), (3, bytes([192, 168, 1, 1])),
    (6, bytes([192, 168, 1, 1, 8, 8, 8, 8])), (51, struct.pack("!I", 86400)), (15, b"office\nlan\x00"),
]


class DhcpTests(unittest.TestCase):
    def test_discover(self):
        frame = dhcp.build_discover(PC_MAC, TRANSACTION)
        ip, udp = frame[14:34], frame[34:]
        self.assertEqual(dhcp._checksum(ip), 0)
        pseudo = ip[12:20] + struct.pack("!BBH", 0, 17, len(udp))
        self.assertEqual(dhcp._checksum(pseudo + udp), 0)
        self.assertEqual(struct.unpack("!HH", udp[:4]), (68, 67))
        self.assertEqual(dhcp._options(udp[8 + 240:])[53], b"\x01")  # a Discover, never a Request
        self.assertIsNone(dhcp.parse_offer(frame, TRANSACTION))

    def test_offer(self):
        for tag in (b"", b"\x81\x00\x00\x05"):
            offer = dhcp.parse_offer(offer_frame(OPTIONS, tag=tag), TRANSACTION)
            self.assertEqual((offer.server, offer.mac), ("192.168.1.1", "02:00:00:00:00:02"))
            self.assertEqual(dict(offer.fields), {
                "Offered address": "192.168.1.50", "Subnet mask": "255.255.255.0 (/24)", "Gateway": "192.168.1.1",
                "DNS servers": "192.168.1.1, 8.8.8.8", "Lease time": "1 day", "Domain": "office lan",
            })
            self.assertEqual((offer.address, str(offer.network)), ("192.168.1.50", "192.168.1.0/24"))
            self.assertEqual(offer.fixed, ("192.168.1.1", "8.8.8.8"))

    def test_offer_without_a_usable_mask(self):
        for options in (OPTIONS[:2], [*OPTIONS[:2], (1, bytes([255, 0, 255, 0]))]):
            self.assertIsNone(dhcp.parse_offer(offer_frame(options), TRANSACTION).network)

    def test_other_and_damaged_frames(self):
        whole = offer_frame(OPTIONS)
        for length in range(len(whole)):
            dhcp.parse_offer(whole[:length], TRANSACTION)  # must not raise
        self.assertIsNone(dhcp.parse_offer(whole, b"\x00" * 4))
        self.assertIsNone(dhcp.parse_offer(offer_frame([(53, b"\x05")]), TRANSACTION))
        self.assertIsNone(dhcp.parse_offer(offer_frame(OPTIONS, operation=1), TRANSACTION))

    def test_each_server_once_and_captures_closed(self):
        adapter = npcap.Adapter("{A}", "Ethernet", 1, PC_MAC)
        capture = mock.Mock()
        capture.frames.side_effect = lambda _seconds: [offer_frame(OPTIONS), offer_frame(OPTIONS), None]
        found = []
        with mock.patch.object(npcap, "adapters", return_value=[adapter]), \
                mock.patch.object(npcap, "Capture", return_value=capture), \
                mock.patch.object(dhcp.secrets, "token_bytes", return_value=TRANSACTION), \
                mock.patch.object(dhcp, "LISTEN_SECONDS", 0.05):
            errors = dhcp.find_servers(["Ethernet", "Gone"], lambda name, offer: found.append((name, offer.server)))
        self.assertEqual(found, [("Ethernet", "192.168.1.1")])
        self.assertEqual(len(errors), 1)
        capture.close.assert_called_once()


class PoolTests(unittest.TestCase):
    def guess(self, offered, numbers, network="192.168.1.0/24"):
        network = ipaddress.IPv4Network(network)
        pool = dhcp_pool.estimate(network, str(network[offered]), [str(network[n]) for n in numbers], [str(network[1])])
        base = int(network.network_address)
        return pool and (int(pool.start) - base, int(pool.end) - base, pool.inside, pool.devices)

    def test_start(self):
        for expected, offered, numbers in (
            # mostly above 100, with a few fixed addresses below and a printer near the top
            (100, 136, [1, 5, 10, 20, *range(101, 136, 2), 250]),
            (100, 136, [5, 60, 70, 88, *range(100, 136, 2)]),  # fixed addresses right up to the pool
            (100, 155, [100, 105, 120, *range(150, 161)]),  # one busy stretch inside the pool
            (150, 162, [20, 30, 40, *range(150, 162)]),
            (50, 80, [3, 4, *range(50, 80, 3)]),
            (200, 215, [10, 11, 12, 30, *range(200, 215)]),
            (2, 30, [1, *range(2, 30)]),  # everything after the router
            (2, 120, range(2, 250, 8)),  # spread over the whole network
        ):
            self.assertEqual(self.guess(offered, numbers)[0], expected, (offered, list(numbers)))

    def test_end_and_count(self):
        self.assertEqual(self.guess(112, [1, 5, *range(100, 112), 240]), (100, 112, 12, 14))

    def test_address_reserved_outside_the_pool(self):
        numbers = [1, 2, 3, 5, 10, 11, 12, 103, 110, 112, 139, 154, 162, 166, 170, 179, 191, 195, 197, 200]
        self.assertEqual(self.guess(5, numbers), (100, 200, 13, 19))
        # Without a clear majority elsewhere, the offer decides.
        self.assertEqual(self.guess(5, [2, 3, 5, 6, 7, 8, 103, 110, 112])[0], 2)

    def test_reserved_address_is_mentioned(self):
        offer = self.offer()
        offer.address = "192.168.1.5"
        rows = dict(dhcp_pool.describe(offer, [f"192.168.1.{n}" for n in (5, *range(100, 112))]))
        self.assertEqual(rows["Suggested pool"], "192.168.1.100 to 192.168.1.111 or higher")
        self.assertIn("192.168.1.5", rows["Note"])

    def test_larger_network(self):
        self.assertEqual(self.guess(256 + 130, [5, 10, *range(356, 386, 2)], "10.0.0.0/23")[0], 256 + 100)

    def test_too_few_devices(self):
        self.assertIsNone(self.guess(100, [1, 100, 101, 102, 103]))

    def offer(self, network="192.168.1.0/24", server="192.168.1.1"):
        return dhcp.Offer(server, "", [], "192.168.1.112", ipaddress.IPv4Network(network, strict=False), (server,))

    def test_rows_and_one_scan_per_network(self):
        offers = [("Ethernet", self.offer()), ("Ethernet", self.offer(server="192.168.1.2"))]
        rows = []
        with mock.patch.object(dhcp_pool, "scan", return_value=[f"192.168.1.{n}" for n in range(100, 112)]) as scan:
            dhcp_pool.suggest(offers, lambda _name, _offer, found: rows.append(dict(found)))
        scan.assert_called_once()
        self.assertEqual(rows, [{"Suggested pool": "192.168.1.100 to 192.168.1.112 or higher",
                                 "Based on": "12 of 12 devices found are in this range"}] * 2)

    def test_no_guess(self):
        rows = []
        add = lambda _name, _offer, found: rows.append(found[0][1])
        with mock.patch.object(dhcp_pool, "scan", side_effect=npcap.NpcapError("gone")) as scan:
            dhcp_pool.suggest([("Ethernet", self.offer("192.168.0.0/16"))], add)
            scan.assert_not_called()
            dhcp_pool.suggest([("Ethernet", self.offer())], add)
        self.assertIn("too large", rows[0])
        self.assertIn("gone", rows[1])
        with mock.patch.object(dhcp_pool, "scan", return_value=[]):
            dhcp_pool.suggest([("Ethernet", self.offer())], add, stopped=lambda: True)
        self.assertEqual(len(rows), 2)


def adapter(name="Ethernet", **changes):
    return {"index": 1, "name": name, "description": "Intel Ethernet", "up": True, "hardware": True, "medium": 14,
            "speed": 1e9, "addresses": ["192.168.1.5"], "gateway": "192.168.1.1", "dns": ["192.168.1.1"], "dhcp": True,
            **changes}


VPN = adapter("Office", index=9, description="WireGuard Tunnel", hardware=False, medium=0, gateway="", dns=["10.0.0.1"])


class AdapterChoiceTests(unittest.TestCase):
    def test_choice(self):
        lan, wifi = adapter(), adapter("Wi-Fi", index=2, medium=9, gateway="")
        self.assertEqual(check.choose_adapters([wifi, lan, VPN], 1), (lan, None))
        self.assertEqual(check.choose_adapters([wifi, lan, VPN], 9), (lan, VPN))
        self.assertEqual(check.choose_adapters([wifi, lan], None), (lan, None))
        self.assertEqual(check.choose_adapters([adapter(up=False)], None), (None, None))
        switch = adapter("vEthernet", index=3, description="Hyper-V Virtual Ethernet Adapter", hardware=False)
        self.assertEqual(check.choose_adapters([switch], 3), (switch, None))

    def test_slow_link_only_matters_on_a_cable(self):
        self.assertEqual(check.check_adapter(adapter(speed=100e6)).state, WARNING)
        self.assertEqual(check.check_adapter(adapter(speed=72e6, medium=9)).state, OK)

    def test_no_dhcp_answer(self):
        step = check.check_address(adapter(addresses=["169.254.3.4"]))
        self.assertEqual(step.state, FAILED)
        self.assertIn("DHCP", step.detail)


class ConclusionTests(unittest.TestCase):
    def conclude(self, address_detail="", **states):
        names = {"adapter": "Adapter", "address": "IP address", "gateway": "Gateway", "dns": "DNS",
                 "internet": "Internet", "web": "Web access", "vpn": "VPN"}
        return check.conclusion([Step(name, states.get(key, OK), address_detail) for key, name in names.items()])

    def test_faults(self):
        offline = {"internet": FAILED, "web": FAILED}
        for expected, states in (
            ("Everything works.", {}),
            ("isn't connected", {"adapter": FAILED, "internet": SKIPPED, "web": SKIPPED}),
            ("sign in", {"web": WARNING, "internet": FAILED}),
            ("no usable IP", {"address": FAILED, "gateway": SKIPPED, **offline}),
            ("between this PC and the router", {"gateway": FAILED, **offline}),
            ("router's internet connection", offline),
            ("through the VPN", {"vpn": WARNING, "gateway": FAILED, **offline}),
            ("DNS doesn't", {"dns": FAILED, "web": FAILED}),
            ("one of the DNS servers", {"dns": WARNING}),
            ("wired link is slow", {"adapter": WARNING}),
            ("firewall or proxy", {"internet": FAILED}),
            ("usually harmless", {"gateway": FAILED}),
            ("through a VPN", {"vpn": WARNING}),
        ):
            self.assertIn(expected, self.conclude(**states)[1])
        self.assertIn("from DHCP", self.conclude("No DHCP server", address=FAILED, **offline)[1])

    def test_nothing_connected(self):
        with mock.patch.object(check, "read_adapters", return_value=[]), \
                mock.patch.object(check.windows_net, "route_index", return_value=None):
            steps = check.run_checks(lambda _step: None)
        self.assertEqual([s.state for s in steps], [FAILED] + [SKIPPED] * 6)


if __name__ == "__main__":
    unittest.main()
