"""Run from the project folder: python -m unittest discover -s tests -t ."""

import os
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QSettings
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

import line_quality as lq
import windows_net
from ui import line_quality_tool

GIGABIT = ["Auto Negotiation", "10 Mbps Half Duplex", "100 Mbps Full Duplex", "1.0 Gbps Full Duplex"]


def counters(errors_in=0, discards_in=0, speed=1_000_000_000, packets=100_000):
    return lq.LinkCounters(packets, packets, errors_in, 0, discards_in, 0, 0, speed, speed)


def settings(duplex=True, setting="Auto Negotiation", options=GIGABIT):
    return {"FullDuplex": duplex, "Setting": setting, "Options": options}


class LinkTests(unittest.TestCase):
    def colors(self, report):
        return [color for color, _ in report.findings]

    def test_healthy(self):
        report = lq.link_report(False, settings(), counters(), counters(), 10)
        self.assertEqual(self.colors(report), ["online"])
        self.assertEqual(dict(report.rows)["Link speed"], "1 Gbps")
        self.assertEqual(dict(report.rows)["Duplex"], "Full")

    def test_half_duplex_slow_link_and_forced_setting(self):
        report = lq.link_report(False, settings(False, "100 Mbps Half Duplex"), counters(speed=100_000_000),
                                counters(speed=100_000_000), 10)
        texts = " ".join(text for _, text in report.findings)
        self.assertEqual(self.colors(report)[0], "error")
        self.assertIn("Half duplex", texts)
        self.assertIn("set by hand to 100 Mbps Half Duplex", texts)
        self.assertIn("Linked at 100 Mbps, but the adapter can do 1 Gbps", texts)

    def test_rising_errors(self):
        report = lq.link_report(False, settings(), counters(errors_in=5), counters(errors_in=9), 10)
        self.assertEqual(report.findings[0][0], "error")
        self.assertIn("Received errors rose", report.findings[0][1])
        self.assertEqual(dict(report.rows)["Received errors"], ("9 (+4 in 10 s)", "error"))

    def test_old_errors_and_discards(self):
        report = lq.link_report(False, settings(), counters(errors_in=500, discards_in=9000),
                                counters(errors_in=500, discards_in=9001), 10)
        self.assertEqual(report.findings, [("warning", "More than 1 packet in 1,000 has had an error since Windows "
                                                       "started.")])
        self.assertEqual(dict(report.rows)["Received discarded"], "9,001 (+1 in 10 s)")  # normal: not marked

    def test_wifi_has_no_duplex(self):
        report = lq.link_report(True, settings(False, "100 Mbps Half Duplex"), counters(speed=300_000_000),
                                counters(speed=300_000_000), 10)
        self.assertNotIn("Duplex", dict(report.rows))
        self.assertEqual(self.colors(report), ["online"])

    def test_option_speed(self):
        self.assertEqual([lq._option_speed(text) for text in GIGABIT + ["2.5 Gbps Full Duplex", ""]],
                         [0, 10_000_000, 100_000_000, 1_000_000_000, 2_500_000_000, 0])


def fake_ping(largest, answers=True):
    """A ping that gets through with up to `largest` bytes of data."""
    sizes = []

    def ping(ip, timeout_ms=1000, ttl=128, size=32, dont_fragment=False):
        sizes.append(size)
        if not answers:
            return None
        status = windows_net.ICMP_OK if size <= largest else windows_net.ICMP_PACKET_TOO_BIG
        return windows_net.Echo(ip, status, 5)
    ping.sizes = sizes
    return ping


class MtuTests(unittest.TestCase):
    def test_full_size(self):
        self.assertEqual(lq.find_mtu("1.1.1.1", ping=fake_ping(1472)), 1472)

    def test_pppoe(self):
        ping = fake_ping(1464)
        self.assertEqual(lq.find_mtu("1.1.1.1", ping=ping), 1464)
        self.assertLess(len(ping.sizes), 30)
        color, text = lq.mtu_findings(1464, "1.1.1.1")[0]
        self.assertEqual(color, "warning")
        self.assertIn("1492 bytes (PPPoE", text)

    def test_lost_big_packets_count_as_too_big(self):
        def ping(ip, timeout_ms=1000, ttl=128, size=32, dont_fragment=False):
            return windows_net.Echo(ip, 0, 5) if size <= 1400 else None
        self.assertEqual(lq.find_mtu("1.1.1.1", ping=ping), 1400)

    def test_no_answer_and_tiny_path(self):
        with self.assertRaisesRegex(OSError, "doesn't answer"):
            lq.find_mtu("1.1.1.1", ping=fake_ping(1472, answers=False))
        self.assertIsNone(lq.find_mtu("1.1.1.1", ping=fake_ping(100)))
        self.assertEqual(lq.mtu_findings(None, "x")[0][0], "error")
        self.assertEqual(lq.mtu_findings(1472, "x")[0][0], "online")


class StatsTests(unittest.TestCase):
    def test_steady_line(self):
        stats = lq.line_stats([10.0, 12.0, 10.0, 12.0])
        self.assertEqual((stats.sent, stats.loss, stats.average, stats.best, stats.worst, stats.jitter),
                         (4, 0, 11.0, 10.0, 12.0, 2.0))
        self.assertGreater(stats.mos, 4.3)
        self.assertEqual(lq.score_label(stats.mos)[1], "online")

    def test_loss_and_gap(self):
        stats = lq.line_stats([10.0, None, None, None, 10.0, None, 10.0, 10.0, 10.0, 10.0])
        self.assertAlmostEqual(stats.loss, 40.0)
        self.assertAlmostEqual(stats.longest_gap, 3 * lq.PING_EVERY)
        self.assertEqual(lq.score_label(stats.mos)[1], "error")

    def test_nothing_answered(self):
        stats = lq.line_stats([None, None])
        self.assertEqual((stats.loss, stats.mos), (100, None))
        self.assertEqual(lq.score_label(None), ("No answers", "error"))
        self.assertEqual(lq.line_stats([]).sent, 0)

    def test_mos_falls_with_delay_jitter_and_loss(self):
        self.assertGreater(lq.mos(20, 2, 0), lq.mos(200, 2, 0))
        self.assertGreater(lq.mos(20, 2, 0), lq.mos(20, 60, 0))
        self.assertGreater(lq.mos(20, 2, 0), lq.mos(20, 2, 5))
        self.assertGreaterEqual(lq.mos(5000, 500, 100), 1)

    def test_verdict(self):
        good, lossy = lq.line_stats([5.0] * 10), lq.line_stats([5.0] * 9 + [None])
        self.assertEqual(lq.verdict(good, good)[0], "online")
        self.assertIn("between this PC and the router", lq.verdict(lossy, lossy)[1])
        self.assertIn("past the router", lq.verdict(good, lossy)[1])
        self.assertIn("internet isn't steady", lq.verdict(None, lossy)[1])


class MeasureTests(unittest.TestCase):
    def test_pings_each_target(self):
        def ping(ip, timeout_ms=1000, **_):
            return None if ip == "8.8.8.8" else windows_net.Echo(ip, 0, 1)
        updates = []
        with mock.patch.object(lq, "PING_EVERY", 0.01):
            lq.measure(["192.168.1.1", "8.8.8.8"], 0.2, updates.append, lambda: False, ping=ping)
        router, internet = updates[-1]
        self.assertEqual((router.target, internet.target), ("192.168.1.1", "8.8.8.8"))
        self.assertGreater(len(router.times), 5)
        self.assertTrue(all(value is not None for value in router.times))
        self.assertTrue(all(value is None for value in internet.times))

    def test_stops(self):
        updates = []
        started = time.monotonic()
        lq.measure(["192.168.1.1"], 30, updates.append, lambda: True, ping=lambda *a, **k: None)
        self.assertLess(time.monotonic() - started, 2)


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.tool = line_quality_tool.LineQualityTool(
            QFont(), print, QSettings(os.path.join(self.folder, "s.ini"), QSettings.Format.IniFormat))
        self.tool._adapters = {7: mock.Mock(index=7, gateway="192.168.1.1", if_type=6, addresses=[("192.168.1.5", 24)])}
        self.tool.adapter_combo.addItem("Ethernet", 7)

    def wait(self):
        deadline = time.monotonic() + 10
        while self.tool.busy() and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.02)
        self.app.processEvents()

    def test_line_test(self):
        def measure(targets, seconds, on_update, stopped):
            on_update([lq.Series(targets[0], [1.0, 1.2]), lq.Series(targets[1], [20.0, None])])
        with mock.patch.object(lq, "measure", measure):
            self.tool.start()
            self.wait()
        text = self.tool.result.as_text()
        self.assertIn("Router (192.168.1.1)", text)
        self.assertIn("Internet (1.1.1.1)", text)
        self.assertIn("50.0% of 2", text)
        self.assertIn("past the router", self.tool.result.message_label.text())
        self.assertEqual(len(self.tool.graph.series), 2)
        titles = [name for name, value, *_ in self.tool.report_rows() if value is None]
        self.assertEqual(titles[0], "Line quality")

    def test_mtu_and_link(self):
        with mock.patch.object(lq, "find_mtu", return_value=1464):
            self.tool.find_mtu()
            self.wait()
        self.assertIn("1492 bytes", self.tool.result.as_text())
        report = lq.LinkReport([("Link speed", "1 Gbps")], [("online", "The link looks healthy.")])
        with mock.patch.object(lq, "read_link_counters", return_value=counters()), \
                mock.patch.object(lq, "read_link_settings", return_value={}), \
                mock.patch.object(lq, "LINK_WATCH_SECONDS", 0.5), \
                mock.patch.object(lq, "link_report", return_value=report):
            self.tool.check_link()
            self.wait()
        self.assertEqual(self.tool.result.message_label.text(), "The link looks healthy.")
        titles = [name for name, value, *_ in self.tool.report_rows() if value is None]
        self.assertEqual(titles, ["This PC's link", "Largest packet (MTU)"])

    def test_graph_paints(self):
        graph = line_quality_tool.LatencyGraph()
        graph.resize(400, 100)
        graph.set_series([lq.Series("192.168.1.1", [1.0, None, 3.0]), lq.Series("1.1.1.1", [])])
        self.assertFalse(graph.grab().isNull())


if __name__ == "__main__":
    unittest.main()
