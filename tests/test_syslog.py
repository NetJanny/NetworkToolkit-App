"""Run from the project folder: python -m unittest discover -s tests -t ."""

import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

import dhcp_discovery
import syslog_server as syslog
from ui import syslog_tool

CAMERA = bytes.fromhex("020000000002")
PC = bytes.fromhex("020000000001")


def frame(payload, port=514, vlan=False, fragment=False, protocol=17):
    built = dhcp_discovery.build_frame(CAMERA, PC, "192.168.1.64", "192.168.1.20", 40000, port, payload)
    if fragment:
        built = built[:20] + b"\x20\x00" + built[22:]  # "more fragments"
    if protocol != 17:
        built = built[:23] + bytes([protocol]) + built[24:]
    if vlan:
        built = built[:12] + b"\x81\x00\x00\x0a" + built[12:]
    return built


class ParseTests(unittest.TestCase):
    def test_bsd(self):
        message = syslog.parse(b"<11>Dec 16 10:00:00 cam1 test: hello", "192.168.1.64")
        self.assertEqual((message.facility_name, message.severity_name), ("user", "Error"))
        self.assertEqual((message.timestamp, message.host, message.app, message.text),
                         ("Dec 16 10:00:00", "cam1", "test", "hello"))

    def test_bsd_without_host_and_with_pid(self):
        message = syslog.parse(b"<30>Dec  6 10:00:00 dhcpd[123]: lease given", "1.2.3.4")
        self.assertEqual((message.host, message.app, message.text), ("", "dhcpd[123]", "lease given"))
        self.assertEqual(message.facility_name, "daemon")

    def test_bsd_without_time(self):
        message = syslog.parse(b"<14>kernel: link down", "1.2.3.4")
        self.assertEqual((message.timestamp, message.host, message.app, message.text), ("", "", "kernel", "link down"))

    def test_rfc5424(self):
        payload = (b'<34>1 2026-12-16T10:00:00.003Z sw1 su 77 ID47 [id@32473 a="3" b="x\\]y"] '
                   b"\xef\xbb\xbfsu failed")
        message = syslog.parse(payload, "1.2.3.4")
        self.assertEqual((message.facility_name, message.severity_name), ("auth", "Critical"))
        self.assertEqual((message.timestamp, message.host, message.app), ("2026-12-16T10:00:00.003Z", "sw1", "su[77]"))
        self.assertEqual(message.text, 'ID47 [id@32473 a="3" b="x\\]y"] su failed')

    def test_rfc5424_with_nil_fields(self):
        message = syslog.parse(b"<13>1 - - - - - - only text", "1.2.3.4")
        self.assertEqual((message.timestamp, message.host, message.app, message.text), ("", "", "", "only text"))

    def test_plain_text_and_bad_priority(self):
        for payload in (b"hello plain", b"<999>bad"):
            message = syslog.parse(payload, "1.2.3.4")
            self.assertIsNone(message.severity)
            self.assertEqual(message.severity_name, "")
            self.assertIn(payload.decode()[-5:], message.text)

    def test_bytes_that_are_not_utf8_and_control_characters(self):
        message = syslog.parse(b"<14>\xff\xfe bad\x07 bytes\r\n", "1.2.3.4")
        self.assertIn("bad bytes", message.text)
        self.assertNotIn("\x07", message.raw)

    def test_bom_is_dropped(self):
        self.assertEqual(syslog.parse(b"\xef\xbb\xbfhello", "1.2.3.4").text, "hello")

    def test_long_text_is_bounded(self):
        self.assertEqual(len(syslog.parse(b"<14>" + b"x" * 10_000, "1.2.3.4").text), syslog.TEXT_LIMIT)


class PayloadTests(unittest.TestCase):
    def test_plain_and_vlan(self):
        for vlan in (False, True):
            self.assertEqual(syslog.udp_payload(frame(b"<14>hi", vlan=vlan), 514),
                             ("192.168.1.64", "02:00:00:00:00:02", b"<14>hi"))

    def test_other_port_protocol_or_fragment(self):
        self.assertIsNone(syslog.udp_payload(frame(b"x", port=515), 514))
        self.assertIsNone(syslog.udp_payload(frame(b"x", protocol=6), 514))
        self.assertIsNone(syslog.udp_payload(frame(b"x", fragment=True), 514))
        self.assertIsNone(syslog.udp_payload(b"\x00" * 10, 514))

    def test_npcap_listener(self):
        frames = iter([None, frame(b"<11>one"), frame(b"x", port=1), frame(b"<14>two")])
        capture = mock.MagicMock()
        capture.__enter__.return_value = capture
        capture.read.side_effect = lambda: next(frames, None)
        received = []
        with mock.patch("npcap.Capture", return_value=capture):
            syslog.listen_npcap(object(), 514, received.append, lambda: len(received) >= 2)
        self.assertEqual([message.text for message in received], ["one", "two"])
        self.assertEqual(received[0].mac, "02:00:00:00:00:02")


class SocketTests(unittest.TestCase):
    def test_receives_on_loopback(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        received, done = [], threading.Event()
        thread = threading.Thread(target=syslog.listen_socket, args=(
            port, received.append, lambda: done.is_set() or bool(received), "127.0.0.1"))
        thread.start()
        deadline = time.monotonic() + 5
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            while not received and time.monotonic() < deadline:
                sender.sendto(b"<11>Dec 16 10:00:00 cam1 test: hello", ("127.0.0.1", port))
                time.sleep(0.05)
        done.set()
        thread.join(5)
        self.assertEqual((received[0].ip, received[0].host, received[0].text), ("127.0.0.1", "cam1", "hello"))

    def test_port_in_use(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
            holder.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            holder.bind(("127.0.0.1", 0))
            with self.assertRaisesRegex(OSError, "already in use"):
                syslog.listen_socket(holder.getsockname()[1], print, lambda: True, "127.0.0.1")


def message(text, ip="192.168.1.64", severity=6):
    payload = (f"<{8 + severity}>" if severity is not None else "") + text
    return syslog.parse(payload.encode(), ip, received=1_700_000_000)


class ViewerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = syslog_tool.LogWindow(QFont(), lambda ip, mac: {"192.168.1.64": "Camera"}.get(ip, ""))

    def tearDown(self):
        self.window.set_state("")
        self.window.close()

    def test_filters(self):
        self.window.add([message("link up"), message("disk failed", severity=3), message("other", ip="10.0.0.9"),
                         message("no priority", severity=None)])
        model = self.window.model
        self.assertEqual(model.rowCount(), 4)
        model.set_filter(text="camera")  # the device's name counts
        self.assertEqual(len(model.shown), 3)
        model.set_filter(text="", severity=3)
        self.assertEqual([m.text for m in model.shown], ["disk failed", "no priority"])
        model.set_filter(severity=7, sender="10.0.0.9")
        self.assertEqual([m.text for m in model.shown], ["other"])
        self.assertEqual(self.window.sender.count(), 3)  # All devices + two senders
        self.assertEqual(model.cell_text(model.shown[0], 1), "10.0.0.9")

    def test_pause_holds_new_messages(self):
        self.window.pause_button.setChecked(True)
        self.window.add([message("one")])
        self.assertEqual(self.window.model.rowCount(), 0)
        self.assertIn("Paused: 1 new", self.window.count.text())
        self.window.pause_button.setChecked(False)
        self.assertEqual(self.window.model.rowCount(), 1)

    def test_oldest_go_past_the_limit(self):
        with mock.patch.object(syslog_tool, "LIMIT", 3):
            model = syslog_tool.LogModel(lambda ip, mac: "")
            model.add([message(str(n)) for n in range(2)])
            model.add([message(str(n)) for n in range(2, 5)])
        self.assertEqual([m.text for m in model.shown], ["2", "3", "4"])

    def test_clear_and_save(self):
        self.window.add([message("hello, world", severity=4)])
        with tempfile.TemporaryDirectory() as folder:
            for csv_file, name in ((True, "out.csv"), (False, "out.log")):
                path = os.path.join(folder, name)
                syslog_tool.write_messages(path, self.window.model.shown, lambda ip, mac: "Camera", csv_file)
                with open(path, encoding="utf-8") as file:
                    written = file.read()
                self.assertIn('"hello, world"' if csv_file else "<12>hello, world", written)
        self.window.clear()
        self.assertEqual((self.window.model.rowCount(), self.window.sender.count()), (0, 1))

    def test_severity_colours(self):
        self.assertEqual([syslog_tool.severity_color(value) for value in (None, 0, 3, 4, 6, 7)],
                         [None, "error", "error", "warning", None, "muted"])


class ToolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_runs_without_npcap_and_stops(self):
        from PyQt6.QtCore import QSettings

        folder = tempfile.mkdtemp()
        settings = QSettings(os.path.join(folder, "s.ini"), QSettings.Format.IniFormat)

        def listen(port, on_message, stopped, address="0.0.0.0"):
            on_message(message("from the fake socket"))
            while not stopped():
                time.sleep(0.01)

        tool = syslog_tool.SyslogTool(QFont(), print, settings, list, lambda mac: "Unknown", dict)
        with mock.patch("npcap.npcap_ready", return_value=False), mock.patch.object(syslog, "listen_socket", listen):
            tool.start()
            self.assertTrue(tool.busy())
            self.assertIn("every adapter", tool.log_window.state.text())
            deadline = time.monotonic() + 5
            while not tool.log_window.model.messages and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.02)
            tool.stop()
            while tool.busy() and time.monotonic() < deadline:
                self.app.processEvents()
                time.sleep(0.02)
        self.assertFalse(tool.busy())
        self.assertEqual(tool.log_window.model.shown[0].text, "from the fake socket")
        self.assertEqual(tool.log_window.state.text(), "Stopped.")
        self.assertEqual(settings.value("syslog_port", type=int), 514)
        tool.shutdown()


if __name__ == "__main__":
    unittest.main()
