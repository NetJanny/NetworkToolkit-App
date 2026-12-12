"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ipaddress
import os
import socket
import struct
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QSettings
from PyQt6.QtWidgets import QApplication, QMessageBox

import dhcp_discovery
import dhcp_server as dhcp
import npcap
from ui import dhcp_server_tool as tool

PC, CAMERA, PHONE = (bytes.fromhex(f"02000000000{n}") for n in (1, 2, 3))
TRANSACTION = b"\x01\x02\x03\x04"
OTHER_SERVER = "192.168.1.1"


def config(first="192.168.1.100", last="192.168.1.102", server="192.168.1.250", minutes=30):
    return dhcp.make_config(server, "255.255.255.0", first, last, minutes)


def request(kind, mac=CAMERA, wanted="", server="", client="0.0.0.0", name="", relay="0.0.0.0"):
    options = bytes([53, 1, kind])
    for code, value in ((50, wanted), (54, server)):
        if value:
            options += bytes([code, 4]) + socket.inet_aton(value)
    if name:
        options += bytes([12, len(name)]) + name.encode()
    bootp = struct.pack("!BBBB4sHH", 1, 1, 6, 0, TRANSACTION, 0, 0) + socket.inet_aton(client) + bytes(8)
    bootp += socket.inet_aton(relay) + mac.ljust(16, b"\x00") + bytes(192) + b"\x63\x82\x53\x63" + options + b"\xff"
    return dhcp_discovery.build_frame(mac, npcap.BROADCAST, client, "255.255.255.255", 68, 67, bootp)


def answer(frame):
    """(message type, address given, options) of a frame from the server."""
    bootp = frame[42:]
    options = dhcp_discovery._options(bootp[240:])
    return options[53][0], socket.inet_ntoa(bootp[16:20]), options


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.server = dhcp.Server(config(), PC)

    def join(self, mac, now=1000.0, **details):
        kind, ip, _ = answer(self.server.handle(request(dhcp.DISCOVER, mac, **details), now))
        self.assertEqual(kind, dhcp.OFFER)
        kind, given, _ = answer(self.server.handle(
            request(dhcp.REQUEST, mac, wanted=ip, server="192.168.1.250", **details), now))
        self.assertEqual((kind, given), (dhcp.ACK, ip))
        return ip

    def test_hands_out_addresses_and_nothing_else(self):
        frame = self.server.handle(request(dhcp.DISCOVER))
        # The app's own finder understands it.
        offer = dhcp_discovery.parse_offer(frame, TRANSACTION)
        self.assertEqual((offer.server, offer.address, str(offer.network)),
                         ("192.168.1.250", "192.168.1.100", "192.168.1.0/24"))
        self.assertEqual(set(answer(frame)[2]), {1, 51, 53, 54})  # no gateway (3) and no DNS (6)
        self.assertEqual(dhcp_discovery._checksum(frame[14:34]), 0)
        self.assertEqual(self.server.leases(), [])  # only offered so far

    def test_devices_get_their_own_address_and_keep_it(self):
        self.assertEqual(self.join(CAMERA, name="cam"), "192.168.1.100")
        self.assertEqual(self.join(PHONE, now=1001.0), "192.168.1.101")
        self.assertEqual(self.join(CAMERA, now=1002.0), "192.168.1.100")
        self.assertEqual([(lease.ip, lease.name) for lease in self.server.leases()],
                         [("192.168.1.101", ""), ("192.168.1.100", "cam")])

    def test_addresses_in_use_are_skipped(self):
        self.server = dhcp.Server(config(), PC, {"192.168.1.100": {"02:00:00:00:00:09"},
                                                 "192.168.1.102": {"02:00:00:00:00:02"}})
        self.assertEqual(self.join(PHONE), "192.168.1.101")
        self.assertEqual(self.join(CAMERA), "192.168.1.102")  # it already had that one

    def test_own_address_is_never_given(self):
        self.server = dhcp.Server(config(server="192.168.1.100"), PC)
        ip = answer(self.server.handle(request(dhcp.DISCOVER, wanted="192.168.1.100")))[1]
        self.assertEqual(ip, "192.168.1.101")

    def test_full_pool(self):
        self.server = dhcp.Server(config(last="192.168.1.100"), PC)
        self.server.handle(request(dhcp.DISCOVER), 1000)
        self.assertIsNone(self.server.handle(request(dhcp.DISCOVER, PHONE), 1001))
        self.assertTrue(self.server.full)
        # An offer that wasn't taken runs out.
        self.assertEqual(self.join(PHONE, now=1000 + dhcp.OFFER_SECONDS), "192.168.1.100")
        self.assertEqual(answer(self.server.handle(
            request(dhcp.REQUEST, wanted="192.168.1.100", server="192.168.1.250"), 1070))[0], dhcp.NAK)

    def test_renewing_is_answered_directly(self):
        self.join(CAMERA)
        frame = self.server.handle(request(dhcp.REQUEST, client="192.168.1.100"))
        self.assertEqual(answer(frame)[:2], (dhcp.ACK, "192.168.1.100"))
        self.assertEqual((frame[:6], frame[30:34]), (CAMERA, socket.inet_aton("192.168.1.100")))

    def test_devices_of_another_server_are_left_alone(self):
        self.assertIsNone(self.server.handle(request(dhcp.REQUEST, wanted="192.168.1.100")))
        self.assertIsNone(self.server.handle(request(dhcp.REQUEST, client="192.168.1.100")))
        self.assertEqual(self.server.others, set())
        self.server.handle(request(dhcp.DISCOVER))
        self.assertIsNone(self.server.handle(request(dhcp.REQUEST, wanted="192.168.1.7", server=OTHER_SERVER)))
        self.assertEqual((self.server.others, self.server.leases()), ({OTHER_SERVER}, []))

    def test_notices_another_servers_answer(self):
        other = dhcp.Server(config(server=OTHER_SERVER), PHONE)
        self.assertIsNone(self.server.handle(other.handle(request(dhcp.DISCOVER))))
        self.assertEqual(self.server.others, {OTHER_SERVER})

    def test_declined_address_is_not_offered_again(self):
        self.join(CAMERA)
        self.server.handle(request(dhcp.DECLINE, wanted="192.168.1.100", server="192.168.1.250"))
        self.assertEqual(self.join(CAMERA), "192.168.1.101")

    def test_released_address_is_free(self):
        self.join(CAMERA)
        self.server.handle(request(dhcp.RELEASE, client="192.168.1.100", server="192.168.1.250"))
        self.assertEqual(self.join(PHONE), "192.168.1.100")

    def test_ignored_and_damaged(self):
        self.assertIsNone(self.server.handle(request(dhcp.DISCOVER, PC)))
        self.assertIsNone(self.server.handle(request(dhcp.DISCOVER, relay="10.0.0.1")))
        whole = request(dhcp.DISCOVER, name="camera")
        for length in range(len(whole)):
            self.server.handle(whole[:length])  # must not raise
        for length in range(len(whole)):
            self.server.handle(whole[:length] + bytes([whole[length] ^ 0xFF]) + whole[length + 1:])

    def test_stops_when_the_time_is_up(self):
        capture = mock.MagicMock()
        capture.__enter__.return_value = capture
        capture.read.side_effect = [request(dhcp.DISCOVER), None, None, None, None]
        changes = mock.Mock()
        with mock.patch.object(npcap, "Capture", return_value=capture), \
                mock.patch.object(dhcp.time, "monotonic", side_effect=[0, 1, 1799, 1800]):
            self.server.run(None, changes)
        self.assertEqual(capture.read.call_count, 2)
        capture.send.assert_called_once()
        capture.__exit__.assert_called_once()


class ConfigTests(unittest.TestCase):
    def test_limits(self):
        self.assertEqual(config(minutes=500).minutes, 30)
        self.assertEqual(config(minutes=0).minutes, 1)
        self.assertEqual(dhcp.make_config("10.0.0.1", "/24", "10.0.0.2", "10.0.0.9", 5).network.prefixlen, 24)

    def test_mistakes(self):
        for values in (
            {"first": "192.168.1.110"}, {"first": "192.168.1.0"}, {"last": "192.168.1.255"}, {"last": "192.168.2.5"},
            {"server": "192.168.2.1"}, {"server": "x"}, {"server": "192.168.1.100", "last": "192.168.1.100"},
        ):
            with self.assertRaises(ValueError, msg=values):
                config(**values)
        with self.assertRaises(ValueError):
            dhcp.make_config("10.0.0.1", "255.0.0.0", "10.0.0.2", "10.9.0.0", 5)


class ToolTests(unittest.TestCase):
    """The card's questions and how it changes this PC's address, without touching Windows."""

    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.settings = QSettings(os.path.join(folder.name, "s.ini"), QSettings.Format.IniFormat)
        self.elevated = mock.Mock()
        self.tool = tool.DhcpServerTool(self.app.font(), mock.Mock(), self.settings, lambda: [], lambda _mac: "Maker",
                                        self.elevated, mock.Mock())
        self.tool._fill_adapters = mock.Mock()
        self.tool._run = mock.Mock()
        self.tool._config = config()

    def check(self, *answers, dhcp_on=True, address="192.168.1.5/24", servers=(), in_use=None):
        addresses = [ipaddress.IPv4Interface(address)] if address else []
        adapter = npcap.Adapter("{A}", "Ethernet", 7, PC, addresses)
        self.tool._found = {"adapter": adapter, "dhcp": dhcp_on, "servers": set(servers), "in_use": in_use or {}}
        with mock.patch.object(self.tool, "_ask", side_effect=answers) as ask:
            self.tool._checked()
        return ask

    def stage(self):
        return self.tool._run.call_args[0][0] if self.tool._run.called else None

    def test_warns_and_can_be_cancelled(self):
        for servers, title in (((), "Start a DHCP server?"), ([OTHER_SERVER], "already has a DHCP server")):
            ask = self.check(1, servers=servers)
            self.assertIn(title, ask.call_args[0][0])
        self.assertIsNone(self.stage())
        self.elevated.assert_not_called()

    def test_change_and_put_back(self):
        self.check(0, 0)
        self.assertEqual(self.stage(), "address")
        self.assertEqual(self.elevated.call_args[0][0], [
            "netsh interface ipv4 set address name=7 source=static address=192.168.1.250 mask=255.255.255.0"])
        record = self.tool._record()
        self.assertEqual(tool.restore_command(7, record), "netsh interface ipv4 set address name=7 source=dhcp")
        self.tool._stage, self.tool._found = "restore", {"restored": True}
        self.tool.on_done("", False)
        self.assertIsNone(self.tool._record())

    def test_static_pc_keeps_its_own_address(self):
        self.check(0, 0, dhcp_on=False, address="10.0.0.5/24")
        self.assertIn(" add address name=7 address=192.168.1.250 ", self.elevated.call_args[0][0][0])
        self.assertEqual(tool.restore_command(7, self.tool._record()),
                         "netsh interface ipv4 delete address name=7 address=192.168.1.250")

    def test_refused_change_leaves_nothing_to_undo(self):
        self.check(0, 0)
        self.tool._stage = "address"
        self.tool._found.update(changed=False, refused=True)
        self.tool.on_done("", False)
        self.assertIsNone(self.tool._record())

    def test_keep_current_address(self):
        self.check(0, 1)
        self.assertEqual((self.stage(), str(self.tool._config.server)), ("serve", "192.168.1.5"))
        self.elevated.assert_not_called()

    def test_not_asked_when_already_right(self):
        self.assertEqual(self.check(0, dhcp_on=False, address="192.168.1.250/24").call_count, 1)
        self.assertEqual(self.stage(), "serve")

    def test_own_address_taken_by_another_device(self):
        self.check(in_use={"192.168.1.250": {"02:00:00:00:00:09"}}).assert_not_called()
        self.assertIsNone(self.stage())

    def test_window(self):
        window = self.tool.status
        self.assertTrue(window.windowFlags() & tool.Qt.WindowType.WindowStaysOnTopHint)
        window.show_running(config(), "Ethernet")
        window.set_leases([dhcp.Lease("192.168.1.100", "02:00:00:00:00:02", "cam", 1000.0)], {OTHER_SERVER}, True)
        self.assertEqual([window.table.item(0, n).text() for n in range(3)],
                         ["192.168.1.100", "cam", "02:00:00:00:00:02"])
        self.assertIn(OTHER_SERVER, window.warning.text())
        stopped = mock.Mock()
        window.stop_clicked.connect(stopped)
        for answer_, calls in ((QMessageBox.StandardButton.No, 0), (QMessageBox.StandardButton.Yes, 1)):
            with mock.patch.object(QMessageBox, "question", return_value=answer_):
                window.close()
            self.assertEqual((stopped.call_count, window.isVisible()), (calls, True))
        window.show_stopped("Stopped.")
        window.close()
        self.assertFalse(window.isVisible())


if __name__ == "__main__":
    unittest.main()
