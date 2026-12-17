"""Run from the project folder: python -m unittest discover -s tests -t ."""

import os
import struct
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

import dhcp_discovery
import npcap
import traffic_watch as tw
from ui import live_network_tab

PC = bytes.fromhex("020000000001")
CAMERA = bytes.fromhex("020000000002")
SWITCH = bytes.fromhex("00112233aabb")
ROOT = bytes.fromhex("00112233cccc")
MDNS_MAC = bytes.fromhex("01005e0000fb")


def arp(source=CAMERA, ip="192.168.1.64", target="192.168.1.1"):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + source + bytes(map(int, ip.split("."))) + bytes(6)
    body += bytes(map(int, target.split(".")))
    return npcap.BROADCAST + source + b"\x08\x06" + body.ljust(46, b"\x00")


def udp(target_mac, target_ip, port, size=20, source=CAMERA, ip="192.168.1.64"):
    return dhcp_discovery.build_frame(source, target_mac, ip, target_ip, port, port, b"x" * size)


def bpdu(version=2, topology_change=False, priority=32768, cost=4, port=0x8001):
    flags = 0x01 if topology_change else 0x00
    root = struct.pack("!H", priority) + ROOT
    bridge = struct.pack("!H", 32768) + SWITCH
    data = struct.pack("!HBBB", 0, version, 2 if version else 0, flags) + root + struct.pack("!I", cost) + bridge
    data += struct.pack("!H", port) + bytes(8) + (b"\x00" if version else b"")
    return data


def stp_frame(**details):
    payload = b"\x42\x42\x03" + bpdu(**details)
    return tw.STP_ADDRESS + SWITCH + len(payload).to_bytes(2, "big") + payload.ljust(43, b"\x00")


def pvst_frame(vlan=20, **details):
    payload = b"\xaa\xaa\x03\x00\x00\x0c\x01\x0b" + bpdu(**details)
    return tw.PVST_ADDRESS + SWITCH + b"\x81\x00" + vlan.to_bytes(2, "big") + len(payload).to_bytes(2, "big") + payload


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class FrameTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual((tw.read_frame(arp()).kind, tw.read_frame(arp()).ip), ("ARP", "192.168.1.64"))
        self.assertTrue(tw.read_frame(arp()).broadcast)
        self.assertEqual(tw.read_frame(udp(MDNS_MAC, "224.0.0.251", 5353)).kind, "mDNS")
        self.assertEqual(tw.read_frame(udp(MDNS_MAC, "239.255.255.250", 3702)).kind, "ONVIF discovery")
        self.assertEqual(tw.read_frame(udp(bytes.fromhex("01005e010101"), "239.1.1.1", 5000, 1200)).kind,
                         "Multicast video")
        self.assertEqual(tw.read_frame(udp(bytes.fromhex("01005e010101"), "239.1.1.1", 5000)).kind, "Multicast UDP")
        self.assertEqual(tw.read_frame(udp(npcap.BROADCAST, "255.255.255.255", 9999)).kind, "Broadcast UDP")
        self.assertIsNone(tw.read_frame(b"\x00" * 10))

    def test_rstp_bpdu(self):
        frame = tw.read_frame(stp_frame(topology_change=True))
        self.assertEqual(frame.kind, "Spanning Tree")
        found = frame.bpdu
        self.assertEqual((found.protocol, found.root, found.root_cost, found.port, found.topology_change),
                         ("RSTP", "32768 / 00:11:22:33:CC:CC", 4, 1, True))
        self.assertEqual(found.bridge_mac, "00:11:22:33:AA:BB")

    def test_classic_stp_and_pvst(self):
        self.assertEqual(tw.read_frame(stp_frame(version=0)).bpdu.protocol, "STP")
        frame = tw.read_frame(pvst_frame(vlan=20))
        self.assertEqual((frame.vlan, frame.bpdu.vlan, frame.bpdu.protocol), (20, 20, "RSTP"))

    def test_bad_bpdu(self):
        self.assertIsNone(tw.parse_bpdu(b"\x00\x00\x02\x02"))
        self.assertIsNone(tw.parse_bpdu(b"\x01" * 40))


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.watch = tw.Watch(PC, self.clock)

    def second(self, frames=()):
        for frame in frames:
            self.watch.feed(frame)
        self.clock.now += 1
        return self.watch.snapshot()

    def colors(self, snapshot):
        return [finding.color for finding in snapshot.findings]

    def test_quiet_network(self):
        snapshot = self.second([arp(), udp(MDNS_MAC, "224.0.0.251", 5353)])
        self.assertEqual((snapshot.broadcast_rate, snapshot.multicast_rate), (1, 1))
        self.assertEqual(self.colors(snapshot), ["online"])
        self.assertEqual(snapshot.senders[0].ip, "192.168.1.64")
        self.assertEqual(snapshot.senders[0].kinds, {"ARP": 1, "mDNS": 1})

    def test_own_frames_are_not_counted(self):
        self.assertEqual(self.second([arp(source=PC)]).frames, 0)

    def test_loop_test_frame(self):
        token = self.watch.new_token()
        frame = tw.loop_frame(PC, token)
        self.assertEqual(self.second([frame, frame]).loops, 0)  # our own copy, and one Wi-Fi echo
        snapshot = self.second([frame])
        self.assertEqual(snapshot.loops, 1)
        self.assertEqual(self.colors(snapshot)[0], "error")
        self.assertIn("Network loop", snapshot.findings[0].text)
        self.assertEqual(self.second([tw.loop_frame(PC, b"unknown!")] * 5).loops, 1)  # not one of ours

    def test_repeated_broadcast_means_a_loop(self):
        snapshot = self.second([arp()] * tw.DUPLICATE_FRAMES)
        self.assertIn("same broadcast frame", snapshot.findings[0].text)
        self.assertEqual(snapshot.findings[0].color, "error")
        later = self.second()
        self.assertEqual(later.findings[0].color, "warning")  # it happened earlier

    def test_storm_after_three_seconds(self):
        frames = [arp(target=f"10.0.{n // 250}.{n % 250}") for n in range(tw.BROADCAST_STORM + 50)]
        self.second(frames)
        two = self.second(frames)
        self.assertNotIn("Broadcast storm", " ".join(finding.text for finding in two.findings))
        snapshot = self.second(frames)
        texts = " ".join(finding.text for finding in snapshot.findings)
        self.assertIn("Broadcast storm", texts)
        self.assertIn("192.168.1.64 sends", texts)  # the chatty device

    def test_multicast_video(self):
        frame = udp(bytes.fromhex("01005e010101"), "239.1.1.1", 5000, 1200)
        snapshot = self.second([frame])
        self.assertIn("Multicast video from 192.168.1.64", snapshot.findings[0].text)

    def test_spanning_tree(self):
        snapshot = self.second([stp_frame()])
        self.assertEqual(len(snapshot.bridges), 1)
        self.assertEqual(snapshot.roots, {"32768 / 00:11:22:33:CC:CC"})
        for _ in range(3):
            self.second([stp_frame(topology_change=True)])  # one change, however many BPDUs say so
            snapshot = self.second([stp_frame()])
        self.assertEqual(snapshot.topology_changes, 3)
        self.assertIn("changed 3 times", " ".join(finding.text for finding in snapshot.findings))
        snapshot = self.second([stp_frame(priority=4096)])
        self.assertIn("2 different Spanning Tree roots", " ".join(finding.text for finding in snapshot.findings))

    def test_no_spanning_tree(self):
        for _ in range(tw.STP_WAIT):
            snapshot = self.second()
        self.assertEqual(snapshot.findings[-1].color, "muted")
        self.assertIn("No Spanning Tree", snapshot.findings[-1].text)

    def test_vlans(self):
        self.assertEqual(self.second([pvst_frame(vlan=20), pvst_frame(vlan=30)]).vlans, {20: 1, 30: 1})


class ListenTests(unittest.TestCase):
    def test_watch_sends_loop_tests_and_reports(self):
        frames = iter([arp(), None, arp()])
        capture = mock.MagicMock()
        capture.__enter__.return_value = capture
        capture.read.side_effect = lambda: next(frames, None)
        adapter = npcap.Adapter("{X}", "Ethernet", mac=PC)
        snapshots = []
        times = iter([0.0, 0.0, 0.0, 0.5, 1.2, 1.2, 2.5, 2.5, 2.6, 3.0, 3.0] + [9.0] * 50)
        with mock.patch("npcap.Capture", return_value=capture), mock.patch("time.monotonic", lambda: next(times)):
            tw.watch(adapter, snapshots.append, lambda: len(snapshots) >= 2)
        sent = [call.args[0] for call in capture.send.call_args_list]
        self.assertGreaterEqual(len(sent), 2)
        self.assertTrue(all(frame[12:14] == b"\x88\xb5" and frame[6:12] == PC for frame in sent))
        self.assertEqual(sum(snapshot.frames for snapshot in snapshots[-1:]), 2)


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_shows_a_snapshot(self):
        tool = live_network_tab.LiveNetworkTab(QFont(), print, list, lambda mac: "Acme", dict, lambda name: [])
        clock = Clock()
        watch = tw.Watch(PC, clock)
        for frame in (arp(), stp_frame(), pvst_frame(vlan=20)):
            watch.feed(frame)
        clock.now += 1
        tool.on_item(watch.snapshot())
        self.assertIn("No loop", tool.findings.text())
        self.assertIn("Root bridge 32768 / 00:11:22:33:CC:CC (Acme)", tool.network.text())
        self.assertIn("VLAN 20", tool.network.text())
        self.assertEqual([tile.title.text() for tile in tool.tiles][:4], ["Port", "Loops", "Broadcasts", "Spanning Tree"])
        self.assertIn("1 a second", tool.tiles[2].value.text())
        rows = {row[2]: row for row in tool.devices.rows()}
        self.assertEqual(rows["02:00:00:00:00:02"][1], "192.168.1.64")
        self.assertEqual(rows["00:11:22:33:AA:BB"][3], "Acme")
        self.assertEqual(live_network_tab._short("Zhejiang Dahua Technology Co., Ltd."), "Zhejiang Dahua Technology…")
        rows = dict(row for row in tool.report_rows() if row[0] != "Finding")
        self.assertEqual(rows["VLANs seen"], "20")
        self.assertEqual(rows["Devices heard"], "2")

    def test_can_be_shown(self):
        # Painting it once caught a style sheet that set itself again for ever.
        tool = live_network_tab.LiveNetworkTab(QFont(), print, list, lambda mac: "", dict, lambda name: [])
        tool.resize(1100, 550)
        tool.show()
        self.app.processEvents()
        self.assertFalse(tool.grab().isNull())
        tool.close()

    def test_needs_npcap(self):
        tool = live_network_tab.LiveNetworkTab(QFont(), print, list, lambda mac: "", dict, lambda name: [])
        with mock.patch("npcap.npcap_ready", return_value=False):
            tool.start()
        self.assertFalse(tool.busy())
        self.assertIn("Npcap", tool.findings.text())
        self.assertEqual(tool.report_rows(), [])


if __name__ == "__main__":
    unittest.main()
