"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ipaddress
import os
import struct
import tempfile
import unittest
from unittest import mock

import device_names as names
import dns_client as dns
import npcap
from scanner_workers import ArpScanWorker, HostnameWorker
from tests.test_npcap import PC, FakeCapture, arp_reply

IP = "192.168.1.50"


def record(name, kind, value):
    return dns.encode_name(name) + struct.pack("!HHIH", dns.TYPES[kind], 0x8001, 120, len(value)) + value


def mdns(*records):
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def txt(*texts):
    return b"".join(bytes([len(text)]) + text.encode() for text in texts)


class NameReplyTests(unittest.TestCase):
    def test_chromecast(self):
        srv = struct.pack("!3H", 0, 0, 8009) + dns.encode_name("a1b2c3d4-0000-1111-2222-333344445555.local")
        data = mdns(record("x._googlecast._tcp.local", "SRV", srv),
                    record("x._googlecast._tcp.local", "TXT", txt("md=Chromecast", "fn=Lounge TV", "novalue")))
        self.assertEqual(names.parse_mdns(data), {"name": "Lounge TV", "model": "Chromecast"})
        group = mdns(record("g._googlecast._tcp.local", "TXT", txt("md=Google Cast Group", "fn=All speakers")))
        self.assertEqual(names.parse_mdns(group), {})

    def test_printer_and_reverse_lookup(self):
        data = mdns(record("Office._ipp._tcp.local", "TXT", txt("ty=Example LaserJet 400", "note=")),
                    record("printer1.local", "A", bytes([192, 168, 1, 50])))
        self.assertEqual(names.parse_mdns(data), {"name": "printer1", "model": "Example LaserJet 400"})
        reverse = mdns(record("50.1.168.192.in-addr.arpa", "PTR", dns.encode_name("nas.local")))
        self.assertEqual(names.parse_mdns(reverse), {"name": "nas"})

    def test_generated_names_are_ignored(self):
        self.assertEqual(names._useful_name("02:00:00:00:00:01"), "")
        self.assertEqual(names._useful_name("a1b2c3d4-0000-1111-2222-333344445555"), "")
        self.assertEqual(names._useful_name("cafe"), "cafe")

    def test_damaged_mdns(self):
        data = mdns(record("printer1.local", "A", bytes(4)))
        for length in range(len(data)):
            self.assertEqual(names.parse_mdns(data[:length]), {})

    def test_netbios(self):
        def entry(name, suffix, flags):
            return name.ljust(15).encode() + bytes([suffix]) + struct.pack("!H", flags)

        entries = entry("WORKGROUP", 0, 0x8400) + entry("OFFICE-PC", 0, 0x0400) + entry("OFFICE-PC", 0x20, 0x0400)
        header = struct.pack("!6H", 1, 0x8400, 0, 1, 0, 0) + b"\x20CK" + b"A" * 30 + b"\x00"
        data = header + struct.pack("!HHIH", 33, 1, 0, 1 + len(entries)) + b"\x03" + entries
        self.assertEqual(names.parse_netbios(data), "OFFICE-PC")
        for length in range(len(data) - len(entry("", 0, 0)) * 2):
            self.assertEqual(names.parse_netbios(data[:length]), "")

    def test_description_only_from_the_device_itself(self):
        def location(url):
            return names.ssdp_location(f"HTTP/1.1 200 OK\r\nLocation: {url}\r\n\r\n".encode(), IP)

        self.assertEqual(location(f"http://{IP}:49152/d.xml?a=1"), (49152, "/d.xml?a=1"))
        self.assertEqual(location(f"http://{IP}"), (80, "/"))
        for url in ("http://192.168.1.1/reboot", "http://example.com/", f"https://{IP}/", f"file://{IP}/c",
                    f"http://{IP}@example.com/", f"http://{IP}:99999/"):
            self.assertIsNone(location(url), url)

    def test_description(self):
        data = (f'<root xmlns="urn:schemas-upnp-org:device-1-0"><device><friendlyName>{IP} - Player</friendlyName>'
                "<modelName>Play One</modelName><modelNumber>S12</modelNumber><deviceList><device>"
                "<friendlyName>Inner</friendlyName></device></deviceList></device></root>").encode()
        self.assertEqual(names.parse_description(data, IP), {"name": "Player", "model": "Play One S12"})
        self.assertEqual(names.parse_description(b"<!DOCTYPE x>" + data, IP), {})

    def test_public_addresses_are_not_asked(self):
        with mock.patch.object(names, "_open_sockets", side_effect=AssertionError):
            self.assertEqual(names.find_names(["8.8.8.8", "127.0.0.1"]), {})


class SharedAddressTests(unittest.TestCase):
    def find(self, replies, found, adapters=(PC,)):
        worker = ArpScanWorker(["192.168.1.0/24"])
        worker._emitted_ips = set(found)
        with mock.patch.object(npcap, "adapters", return_value=list(adapters)), \
                mock.patch.object(npcap, "Capture", return_value=FakeCapture(replies)):
            return worker.find_shared()

    def test_two_devices(self):
        replies = [arp_reply("192.168.1.2", "020000000012"), arp_reply("192.168.1.2", "020000000013", operation=1),
                   arp_reply("192.168.1.3", "020000000014"), arp_reply("192.168.1.3", "020000000014")]
        self.assertEqual(self.find(replies, ["192.168.1.2", "192.168.1.3"]),
                         {"192.168.1.2": ["02:00:00:00:00:12", "02:00:00:00:00:13"]})

    def test_this_pc(self):
        self.assertEqual(self.find([arp_reply("192.168.1.5", "020000000012")], ["192.168.1.5"]),
                         {"192.168.1.5": ["02:00:00:00:00:01", "02:00:00:00:00:12"]})

    def test_proxy_arp_router_and_own_adapters(self):
        router = "0200000000ff"
        replies = [arp_reply(ip, mac) for ip in ("192.168.1.2", "192.168.1.3")
                   for mac in (router, f"02000000001{ip[-1]}", "020000000001")]
        self.assertEqual(self.find(replies, ["192.168.1.2", "192.168.1.3"]), {})

    def test_unplugged_adapter_is_not_used(self):
        unplugged = npcap.Adapter("{X}", "Old", 1, PC.mac, PC.addresses, connected=False)
        with mock.patch.object(npcap, "arp_answers", side_effect=AssertionError):
            self.assertEqual(self.find([], ["192.168.1.2"], [unplugged]), {})

    def test_name_lookup_goes_by_mac(self):
        worker = HostnameWorker([], {IP: {"hostname": "old"}, "02:00:00:00:00:01": {"hostname": "mine"}})
        with mock.patch.object(worker, "_hostname_from_ping", side_effect=AssertionError):
            self.assertEqual(worker.get_hostname(IP, "02:00:00:00:00:01", shared=True), "mine")
            self.assertEqual(worker.get_hostname(IP, "02:00:00:00:00:02", shared=True), "Unknown")


class TableTests(unittest.TestCase):
    """The scan table itself, in a window that is never shown."""

    @classmethod
    def setUpClass(cls):
        from PyQt6.QtCore import QSettings
        from PyQt6.QtGui import QFont
        from PyQt6.QtWidgets import QApplication, QMainWindow, QWidget

        from ui.net_scan_tab import NetScanTabMixin

        cls.app = QApplication.instance() or QApplication([])

        class Window(NetScanTabMixin, QMainWindow):
            def __init__(self, folder):
                super().__init__()
                self.settings = QSettings(os.path.join(folder, "s.ini"), QSettings.Format.IniFormat)
                self.mono_font = QFont()
                self.devices, self.hostname_cache, self.oui_dict = [], {}, {"020000": "Maker"}
                self._interface_id_to_name, self._interface_id_to_ip = {}, {}
                self.net_scan_tab = QWidget(self)
                self.strip_localdomain = True
                self._build_net_scan_tab()
                self.persistent_checkbox.setChecked(True)
                self.new_scan()

            def new_scan(self):
                self._scan_seen, self._shared_ips = set(), {}

            def _make_tab_inner_box(self, parent_layout):
                box = QWidget()
                parent_layout.addWidget(box)
                return box

            def refresh_cached_mac_list(self):
                pass

        cls.Window = Window

    def setUp(self):
        folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(folder.cleanup)
        self.window = self.Window(folder.name)
        self.window.status_bar = self.window.statusBar()

    def found(self, mac, ip=IP):
        self.window.add_device({"ip": ip, "mac": mac, "ports": []})

    def rows(self):
        table = self.window.device_table
        return sorted((table.item(row, 3).text(), table.item(row, 4).text()) for row in range(table.rowCount()))

    A, B = "02:00:00:00:00:0A", "02:00:00:00:00:0B"

    def test_conflict_gets_two_rows_and_later_goes_away(self):
        self.found(self.A)
        self.window._on_shared_found({IP: [self.A, self.B]})
        self.assertEqual(self.rows(), [(IP, self.A), (IP, self.B)])
        self.assertEqual([d["shared_with"] for d in self.window.devices], [[self.B], [self.A]])
        self.assertIn(self.B, self.window.device_table.item(0, 3).toolTip() + self.window.device_table.item(1, 3).toolTip())

        self.window.new_scan()
        self.found(self.B)  # fixed: only one is left on this address
        self.assertEqual(self.rows(), [(IP, self.A), (IP, self.B)])
        self.window._mark_missing_devices(["192.168.1.0/24"])
        states = {self.window.devices[self.window._get_row_device_index(row)]["mac"]:
                  self.window.device_table.item(row, 7).data(0x0100) for row in range(2)}
        self.assertEqual(states, {self.A: "offline", self.B: "unknown"})

    def test_new_owner_of_an_address_replaces_the_old_one(self):
        self.found(self.A)
        self.window.device_table.item(0, 9).setText("old note")
        self.window.new_scan()
        self.found(self.B)
        self.assertEqual(self.rows(), [(IP, self.B)])
        self.assertEqual(self.window.device_table.item(0, 9).text(), "")
        self.assertEqual(self.window.hostname_cache[self.A]["note"], "old note")

    def test_name_and_model(self):
        self.found(self.A)
        self.window._on_device_name((0, "Lounge TV", "Model X"))
        table = self.window.device_table
        self.assertEqual((table.item(0, 2).text(), table.item(0, 5).text()), ("Lounge TV", "Maker · Model X"))
        self.window.oui_dict["020000"] = "Zhejiang Maker Technology Co., Ltd."
        self.assertEqual(self.window._vendor_text(self.window.devices[0]), "Zhejiang Maker · Model X")
        self.window.oui_dict["020000"] = "Model, Inc."
        self.assertEqual(self.window._vendor_text(self.window.devices[0]), "Model X")
        self.window.oui_dict["020000"] = "Maker"
        self.window._on_device_name((0, "Other", ""))  # a known name stays
        self.assertEqual(table.item(0, 2).text(), "Lounge TV")
        self.window.new_scan()
        self.found(self.A)
        self.assertEqual(table.item(0, 5).text(), "Maker · Model X")

    def test_report_device_options(self):
        from datetime import datetime

        from ui import report_data

        self.found("02:00:00:00:00:01", "192.168.1.10")
        self.found("02:00:00:00:00:02", "192.168.1.11")
        self.window._set_online_indicator(1, "offline")
        self.window.device_table.item(1, 7).setData(0x0100, "offline")
        self.window._cctv_devices, self.window._scan_finished_at = {}, datetime.now()

        section = report_data._devices(self.window, False, False)
        self.assertEqual(section.headers, ["IP address", "Name", "Maker and model", "MAC address", "Status", "Open ports"])
        self.assertEqual(len(section.rows), 2)

        self.window.settings.setValue("report_device_columns", "name,status")
        self.window.settings.setValue("report_skip_offline", True)
        section = report_data._devices(self.window, False, True)
        self.assertEqual(section.headers, ["IP address", "Name", "Status", "Notes"])
        self.assertEqual([row[0] for row in section.rows], ["192.168.1.10"])
        self.assertEqual(len(section.rows[0]), 4)
        self.assertIn("not counting 1 offline", section.intro)


if __name__ == "__main__":
    unittest.main()
