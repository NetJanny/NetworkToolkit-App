"""Run from the project folder: python -m unittest discover -s tests -t ."""

import socket
import struct
import unittest
from unittest import mock

import connection_check as check
import dhcp_discovery as dhcp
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
