"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ipaddress
import struct
import unittest
from unittest import mock

import lldp_discovery
import npcap
from scanner_workers import ArpScanWorker

PC_MAC = bytes.fromhex("020000000001")
PC = npcap.Adapter("{ABC-1}", "Ethernet", 7, PC_MAC, [
    ipaddress.IPv4Interface("10.0.0.5/24"), ipaddress.IPv4Interface("192.168.1.5/24"),
])


def arp_reply(ip, mac="020000000002", operation=2, tag=b""):
    sender = bytes.fromhex(mac)
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation) + sender + ipaddress.IPv4Address(ip).packed
    return PC_MAC + sender + tag + b"\x08\x06" + arp + PC_MAC + bytes([192, 168, 1, 5]) + b"\x00" * 18


class FakeCapture:
    def __init__(self, replies=(), error=None):
        self.replies, self.error, self.sent, self.closed = list(replies), error, [], False

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    def close(self):
        self.closed = True

    def send(self, frame):
        self.sent.append(frame)

    def frames(self, _seconds):
        if self.error:
            raise self.error
        replies, self.replies = self.replies, []
        yield from [*replies, None]


class ArpTests(unittest.TestCase):
    def test_request(self):
        frame = npcap.build_arp_request(PC_MAC, "192.168.1.5", "192.168.1.9")
        self.assertEqual(len(frame), 60)
        self.assertEqual(frame[:42].hex(), (
            "ffffffffffff" "020000000001" "0806" "0001" "0800" "06" "04" "0001"
            "020000000001" "c0a80105" "000000000000" "c0a80109"
        ))
        self.assertEqual(npcap.parse_arp(frame), (1, "192.168.1.5", "02:00:00:00:00:01"))

    def test_reply_with_and_without_vlan_tag(self):
        for tag in (b"", b"\x81\x00\x00\x05"):
            self.assertEqual(npcap.parse_arp(arp_reply("192.168.1.9", tag=tag)), (2, "192.168.1.9", "02:00:00:00:00:02"))

    def test_damaged_and_other_frames(self):
        for length in range(42):
            self.assertIsNone(npcap.parse_arp(arp_reply("192.168.1.9")[:length]))
        self.assertIsNone(npcap.parse_arp(PC_MAC * 2 + b"\x08\x00" + b"\x45" * 60))


class AdapterTests(unittest.TestCase):
    def test_found_by_name_or_id(self):
        for identifier in ("ethernet", "{abc-1}", "ABC-1"):
            self.assertIs(npcap.find_adapter(identifier, [PC]), PC)
        for identifier in ("", "Ethernet 2"):
            with self.assertRaises(npcap.NpcapError):
                npcap.find_adapter(identifier, [PC, npcap.Adapter("{X}", "")])

    def test_source_address_is_on_the_scanned_network(self):
        self.assertEqual(PC.source_ip(ipaddress.IPv4Network("192.168.1.0/25")), "192.168.1.5")
        self.assertEqual(PC.source_ip(ipaddress.IPv4Network("172.16.0.0/24")), "10.0.0.5")

    def test_windows_list(self):
        for adapter in npcap.adapters():
            self.assertRegex(adapter.guid, r"^\{[0-9A-F-]{36}\}$")
            self.assertIn(len(adapter.mac), (0, 6))

    def test_without_npcap(self):
        with mock.patch.object(npcap, "_dll_paths", return_value=[]), mock.patch.object(npcap, "_library", None):
            self.assertFalse(npcap.npcap_ready())
            with self.assertRaisesRegex(npcap.NpcapError, "not installed"):
                npcap.Capture(PC, npcap.ARP_FILTER)


class ArpScanTests(unittest.TestCase):
    def scan(self, capture, iface="Ethernet"):
        worker = ArpScanWorker(["192.168.1.0/29"], iface=iface)
        worker.needs_backup_ping = lambda _network: False
        worker.compatibility_scan = mock.Mock()
        found, messages = [], []
        worker.device_found.connect(lambda device: found.append((device["ip"], device["mac"])))
        worker.status_update.connect(messages.append)
        with mock.patch.object(npcap, "adapters", return_value=[PC]), \
                mock.patch.object(npcap, "_best_route_index", return_value=7), \
                mock.patch.object(npcap, "Capture", side_effect=capture):
            worker.run()
        return worker, found, messages

    def test_replies(self):
        capture = FakeCapture([
            arp_reply("192.168.1.2"), arp_reply("192.168.1.2", "020000000003"),
            arp_reply("192.168.1.3", operation=1), arp_reply("192.168.1.200"), b"junk",
        ])
        _, found, _ = self.scan([capture])
        self.assertEqual(found, [("192.168.1.2", "02:00:00:00:00:02")])
        self.assertEqual(len(capture.sent), 6)
        self.assertEqual({npcap.parse_arp(frame)[1] for frame in capture.sent}, {"192.168.1.5"})
        self.assertTrue(capture.closed)

    def test_unknown_adapter_falls_back_to_the_routed_one(self):
        worker, found, messages = self.scan([FakeCapture([arp_reply("192.168.1.2")])], iface="Gone")
        self.assertEqual(len(found), 1)
        self.assertTrue(any("retrying with auto-selected adapter" in message for message in messages))
        worker.compatibility_scan.assert_not_called()

    def test_no_npcap_falls_back_to_ping(self):
        worker, _, _ = self.scan(npcap.NpcapError("Npcap is not installed"))
        worker.compatibility_scan.assert_called_once()


class LldpListenTests(unittest.TestCase):
    def listen(self, captures, names):
        worker = lldp_discovery.LldpDiscoveryWorker(names)
        worker.SETTLE_SECONDS = 0
        found, finished = [], []
        worker.neighbour_found.connect(lambda *values: found.append(values))
        worker.lldp_finished.connect(lambda *values: finished.append(values))
        available = [npcap.Adapter("{%s}" % name, name, mac=PC_MAC) for name in names]
        with mock.patch.object(npcap, "adapters", return_value=available), \
                mock.patch.object(npcap, "Capture", side_effect=captures):
            worker.run()
        return found, finished

    def test_answer_while_another_adapter_fails(self):
        own = lldp_discovery.build_announcement("020000000001", 120)
        switch = lldp_discovery.build_announcement("020000000002", 120)
        good, bad = FakeCapture([own, switch, switch]), FakeCapture(error=npcap.NpcapError("gone"))
        found, finished = self.listen([bad, good], ["A", "B"])
        self.assertEqual([(name, protocol, info["Chassis ID"]) for name, protocol, info in found],
                         [("B", "LLDP", "02:00:00:00:00:02")])
        self.assertEqual(finished, [(True, "Found 1 announcement.")])
        self.assertEqual(len(good.sent), 2)  # hello and goodbye
        self.assertTrue(good.closed and bad.closed)

    def test_no_adapter_opens(self):
        _, finished = self.listen(npcap.NpcapError("Npcap could not open A"), ["A"])
        self.assertEqual(finished, [(False, "LLDP scan failed: Npcap could not open A")])


if __name__ == "__main__":
    unittest.main()
