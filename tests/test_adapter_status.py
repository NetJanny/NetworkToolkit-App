"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ctypes
import unittest

import adapter_status as status
from adapter_status import RawAdapter


def adapter(if_type, name="Ethernet", description="Intel(R) Ethernet"):
    return RawAdapter(1, "{X}", name, description, if_type, True, [("192.168.1.2", 24)], "192.168.1.1", [], True, 0)


class AdapterStatusTests(unittest.TestCase):
    def test_structure_size_matches_windows(self):
        self.assertEqual(ctypes.sizeof(status._IfRow), 1352)

    def test_kinds(self):
        self.assertEqual(status.kind_of(adapter(6), True), status.ETHERNET)
        self.assertEqual(status.kind_of(adapter(71, "Wi-Fi"), True), status.WIFI)
        self.assertEqual(status.kind_of(adapter(23, "Work VPN", "WAN Miniport (IKEv2)"), False), status.VPN)
        self.assertEqual(status.kind_of(adapter(53, "Office", "WireGuard Tunnel"), False), status.VPN)
        self.assertEqual(status.kind_of(adapter(6, "Ethernet 3", "TAP-Windows Adapter V9"), False), status.VPN)
        self.assertIsNone(status.kind_of(adapter(6, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"), False))
        self.assertIsNone(status.kind_of(adapter(24, "Loopback", "Software Loopback Interface 1"), False))

    def test_access_point_name(self):
        cisco = bytes(10) + b"AP-Reception\x00\x00\x00\x00" + bytes(4)
        self.assertEqual(status.access_point_name([(133, cisco)]), "AP-Reception")
        aruba = b"\x00\x0b\x86\x03\x00AP-Office"
        self.assertEqual(status.access_point_name([(221, aruba)]), "AP-Office")
        self.assertEqual(status.access_point_name([(221, b"\x00\x50\xf2\x01\x01\x00"), (133, b"short")]), "")

    def test_texts(self):
        self.assertEqual(status.rate_text(0), "0 b/s")
        self.assertEqual(status.rate_text(2500), "20.0 kb/s")
        self.assertEqual(status.rate_text(125_000_000), "1.0 Gb/s")
        self.assertEqual(status.duration_text(59), "59s")
        self.assertEqual(status.duration_text(3725), "1h 02m")
        self.assertEqual(status.duration_text(90000), "1d 1h")
        self.assertEqual(status.ping_summary([2.0, None, 4.0, 6.0]), (6.0, 4.0, 25))
        self.assertEqual(status.ping_summary([]), (None, None, 0))

    def test_internet_is_checked_again_soon_after_a_change(self):
        clock = [100.0]
        monitor = status.Monitor(clock=lambda: clock[0])
        try:
            due = monitor._due
            due[("internet", 3)] = due[("internet", "all")] = 105.0
            monitor._store(("ping", 3), 1.0)
            monitor._store(("ping", 3), 2.0)
            self.assertEqual(due[("internet", 3)], 105.0)  # nothing changed
            monitor._store(("ping", 3), None)  # the router stopped answering
            self.assertEqual((due[("internet", 3)], due[("internet", "all")]), (100.0, 100.0))
            due[("internet", "all")] = 105.0
            monitor._store(("internet", "all"), None)  # lost: look again in 2 s, not 5
            self.assertEqual(due[("internet", "all")], 100.0 + status.LOST_SECONDS)
            self.assertIs(monitor._internet["all"], False)
            due[("internet", "all")] = 105.0
            monitor._store(("internet", "all"), 12.0)
            self.assertEqual(due[("internet", "all")], 105.0)  # back: the usual pace again
        finally:
            monitor.close()

    def test_rates_come_from_counter_changes(self):
        monitor = status.Monitor(clock=lambda: 0.0)
        raw = adapter(6)
        raw.gateway = ""  # nothing to ping or check
        try:
            first = monitor._status(raw, status.ETHERNET, (1000, 500, True), 10.0, None, None)
            second = monitor._status(raw, status.ETHERNET, (5000, 900, True), 12.0, None, None)
        finally:
            monitor.close()
        self.assertEqual((first.receive_rate, first.send_rate), (0.0, 0.0))
        self.assertEqual((second.receive_rate, second.send_rate), (2000.0, 200.0))


if __name__ == "__main__":
    unittest.main()
