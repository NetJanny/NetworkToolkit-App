"""Run from the project folder: python -m unittest discover -s tests -t ."""

import os
import struct
import tempfile
import unittest
from unittest import mock

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

import network_insight
import wifi_air
import wifi_info
import wifi_watch
from ui import wifi_tab
from wifi_info import Connection, Network

AP1, AP2, ROGUE = "02:00:00:00:00:01", "02:00:00:00:00:02", "0E:00:00:00:00:09"
PHONE, LAPTOP = "00:11:22:33:44:55", "00:11:22:33:44:66"
SUITE = b"\x00\x0f\xac"
RSN = (48, b"\x01\x00" + SUITE + b"\x04" + b"\x01\x00" + SUITE + b"\x04" + b"\x01\x00" + SUITE + b"\x02"
       + b"\xc0\x00")  # PSK, PMF required


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def network(bssid, ssid="Office", rssi=-55, channel=6, band="2.4 GHz", security="WPA2 Personal", elements=()):
    return Network(ssid, bssid, rssi, band, channel, 20, "802.11ax", security, tuple(elements))


def connection(bssid=AP1, rssi=-55, ssid="Office"):
    return Connection("Wi-Fi", ssid, bssid, 90, rssi, "802.11ax", "WPA2 Personal", 573.5, 480.0)


def mac(text):
    return bytes.fromhex(text.replace(":", ""))


def radiotap(frame, frequency=2437, signal=-50, rate=24.0, flags=0):
    """Radiotap header with flags, rate, channel and signal, before an 802.11 frame."""
    present = (1 << 1) | (1 << 2) | (1 << 3) | (1 << 5)
    fields = bytes([flags, int(rate * 2)]) + struct.pack("<HH", frequency, 0x00a0) + struct.pack("<b", signal)
    return struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields + frame


def element(identifier, value):
    return bytes([identifier, len(value)]) + value


def beacon(bssid, ssid="Office", channel=6, privacy=True, extra=b"", subtype=wifi_air.BEACON, to="FF:FF:FF:FF:FF:FF"):
    capability = 0x0411 if privacy else 0x0401
    body = (b"\x00" * 8 + struct.pack("<HH", 100, capability) + element(0, ssid.encode()) + element(3, bytes([channel]))
            + (element(*RSN) if privacy else b"") + extra)
    return bytes([subtype << 4, 0]) + b"\x00\x00" + mac(to) + mac(bssid) + mac(bssid) + b"\x00\x00" + body


def data(sender, receiver, bssid, to_ds=True, retry=False, body=b"\x00" * 100, protected=True):
    flags = (1 if to_ds else 2) | (0x08 if retry else 0) | (0x40 if protected else 0)
    return bytes([0x88, flags]) + b"\x00\x00" + mac(receiver) + mac(sender) + mac(bssid) + b"\x00\x00" + b"\x00\x00" + body


def deauth(sender, to, bssid, reason=7):
    return bytes([wifi_air.DEAUTH << 4, 0]) + b"\x00\x00" + mac(to) + mac(sender) + mac(bssid) + b"\x00\x00" + \
        struct.pack("<H", reason)


def eapol(message):
    info = {1: 0x008a, 2: 0x010a, 3: 0x13ca, 4: 0x030a}[message]
    return wifi_air.EAPOL_LLC + b"\x02\x03\x00\x5f\x02" + struct.pack(">H", info) + b"\x00" * 90


class BeaconTests(unittest.TestCase):
    def test_bss_load_and_features(self):
        elements = [(11, bytes([7, 0, 191, 0, 0])), (54, b"\x00\x00\x00"), (70, b"\x00" * 5),
                    (127, b"\x00\x00\x08"), (255, b"\x23\x00"), RSN, (221, b"\x00\x50\xf2\x04\x10")]
        self.assertEqual(wifi_info.bss_load(elements), (7, 75))
        self.assertIsNone(wifi_info.bss_load([]))
        names = [name for name, _ in wifi_info.features_of(elements)]
        self.assertEqual(names, ["11r", "11k", "11v", "Wi-Fi 6", "PMF required", "WPS"])
        self.assertEqual(wifi_info.country_of([(7, b"GB ")]), "GB")
        self.assertTrue(wifi_info.is_hidden("\x00\x00", []))


class WifiWatchTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.watch = wifi_watch.WifiWatch(lambda bssid: "Ubiquiti" if bssid != ROGUE else "", clock=self.clock)

    def test_connection_and_tiles(self):
        load = [(11, bytes([12, 0, 204, 0, 0]))]
        snapshot = self.watch.update(connection(), [network(AP1, elements=load), network(AP2, rssi=-70, channel=11)])
        tiles = {tile.title: tile for tile in snapshot.tiles}
        self.assertEqual(tiles["Signal"].text, "-55 dBm")
        self.assertEqual(tiles["Channel load"].text, "80% busy")
        self.assertEqual(tiles["Channel load"].color, "warning")
        self.assertEqual(tiles["Access points"].text, "2")
        self.assertEqual(snapshot.connected_ap.clients, 12)
        self.assertIn("Connected to Office", snapshot.events[0].text)
        self.assertTrue(any("80% busy" in finding.text for finding in snapshot.findings))
        self.assertEqual(len(snapshot.ssids), 1)
        self.assertEqual(snapshot.ssids[0].access_points, 2)
        self.assertEqual([(c.channel, c.overlapping) for c in snapshot.channels], [(6, 0), (11, 0)])

    def test_roaming_weak_signal_and_disconnects(self):
        networks = [network(AP1), network(AP2, channel=1)]
        self.watch.update(connection(), networks)
        snapshot = self.watch.update(connection(AP2, rssi=-75), networks)
        texts = [event.text for event in snapshot.events]
        self.assertTrue(any(text.startswith(f"Roamed from {AP1}") and "channel 1" in text for text in texts))
        self.assertTrue(any("Signal dropped to -75 dBm" in text for text in texts))
        self.assertEqual(snapshot.roams, 1)
        self.assertTrue(any("Weak signal" in finding.text for finding in snapshot.findings))
        self.clock.now += 5
        snapshot = self.watch.update(None, networks)
        self.assertEqual(snapshot.events[-1].text, "Disconnected from Office.")
        self.assertEqual(snapshot.tiles[0].text, "Not connected")

    def test_new_access_points_and_a_fake_copy(self):
        self.watch.update(connection(), [network(AP1)])
        self.clock.now += wifi_watch.WARM_UP + 1
        snapshot = self.watch.update(connection(), [network(AP1), network(ROGUE, security="Open")])
        texts = [event.text for event in snapshot.events]
        self.assertTrue(any("possibly a fake copy" in text for text in texts))
        self.assertTrue(any(text.startswith("New access point: Office") for text in texts))
        self.assertEqual(snapshot.findings[0].color, "error")

    def test_slower_band_and_overlapping_channels(self):
        snapshot = self.watch.update(connection(), [
            network(AP1), network(AP2, band="5 GHz", channel=36, rssi=-60), network(ROGUE, "Cafe", channel=3)])
        texts = " ".join(finding.text for finding in snapshot.findings)
        self.assertIn("Connected on 2.4 GHz although Office is also on 5 GHz", texts)
        self.assertIn("channels other than 1, 6 and 11", texts)

    def test_gone_access_points(self):
        self.watch.update(connection(), [network(AP1), network(AP2)])
        self.clock.now += wifi_watch.GONE_SECONDS + 1
        snapshot = self.watch.update(connection(), [network(AP1)])
        self.assertEqual([ap.bssid for ap in snapshot.access_points], [AP1])
        self.assertIn("no longer heard", snapshot.events[-1].text)


class AirTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.air = wifi_air.Air(lambda mac: "Apple" if mac == PHONE else "", clock=self.clock)

    def hear(self, frame, **radio):
        self.air.heard(wifi_air.dissect(radiotap(frame, **radio)))

    def test_reads_radiotap_and_beacons(self):
        frame = wifi_air.dissect(radiotap(beacon(AP1), frequency=2437, signal=-48, rate=1.0))
        self.assertEqual((frame.kind, frame.subtype, frame.bssid, frame.rssi, frame.rate, frame.frequency),
                         (wifi_air.MANAGEMENT, wifi_air.BEACON, AP1, -48, 1.0, 2437))
        self.assertIsNone(wifi_air.dissect(b"\x00\x00\x08"))
        raw = beacon(AP1)
        self.assertEqual(wifi_air.dissect(raw, link_type=105).bssid, AP1)  # no radio header
        self.hear(beacon(AP1), signal=-48)
        snapshot = self.air.snapshot()
        radio = snapshot.radios[0]
        self.assertEqual((radio.ssid, radio.channel, radio.band, radio.rssi, radio.security),
                         ("Office", 6, "2.4 GHz", -48, "WPA2 Personal"))
        self.assertIn("PMF required", radio.features)
        self.assertEqual(snapshot.channel, "6 (2.4 GHz)")

    def test_modern_rates(self):
        present = (1 << 3) | (1 << 19)
        fields = struct.pack("<HH", 5180, 0x0140) + bytes([0x07, 0x05, 15])  # MCS 15, 40 MHz, short guard
        frame = wifi_air.dissect(struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields + data(PHONE, AP1, AP1))
        self.assertEqual(frame.rate, 300.0)
        present = (1 << 3) | (1 << 21)
        vht = struct.pack("<HBB", 0x44, 0, 4) + bytes([0x92, 0, 0, 0]) + b"\x00" * 4  # 80 MHz, MCS 9, 2 streams
        fields = struct.pack("<HH", 5180, 0x0140) + vht
        frame = wifi_air.dissect(struct.pack("<BBHI", 0, 0, 8 + len(fields), present) + fields + data(PHONE, AP1, AP1))
        self.assertEqual(frame.rate, 780.3)
        frame.rate = None
        self.assertLess(wifi_air.airtime(frame), 50)  # not timed at 6 Mbps

    def test_clients_retries_and_rates(self):
        self.hear(beacon(AP1))
        for index in range(20):
            self.hear(data(PHONE, AP1, AP1, retry=index % 2 == 0), rate=6.0)
            self.hear(data(AP1, PHONE, AP1, to_ds=False))
        snapshot = self.air.snapshot()
        self.assertEqual(snapshot.radios[0].clients, {PHONE})
        station = snapshot.stations[0]
        self.assertEqual((station.mac, station.vendor, station.bssid, station.frames, station.retries),
                         (PHONE, "Apple", AP1, 20, 10))
        self.assertEqual(station.rates.most_common(1)[0][0], 6.0)
        self.assertGreater(snapshot.retry_percent, 20)
        self.assertGreater(snapshot.slow_percent, 30)
        texts = " ".join(finding.text for finding in snapshot.findings)
        self.assertIn("sent again", texts)
        self.assertIn("12 Mbps or less", texts)
        self.assertEqual({tile.title: tile.text for tile in snapshot.tiles}["Clients"], "1 joined")

    def test_probes_hidden_names_and_private_addresses(self):
        probe = bytes([wifi_air.PROBE_REQUEST << 4, 0]) + b"\x00\x00" + b"\xff" * 6 + mac("06:11:22:33:44:55") + \
            b"\xff" * 6 + b"\x00\x00" + element(0, b"HomeNet")
        self.hear(probe)
        self.hear(beacon(AP2, ssid=""))
        self.hear(beacon(AP2, ssid="Secret", subtype=wifi_air.PROBE_RESPONSE, to=PHONE))
        snapshot = self.air.snapshot()
        station = snapshot.stations[0]
        self.assertEqual(station.probes, {"HomeNet"})
        self.assertTrue(station.randomised)
        self.assertEqual(snapshot.radios[0].ssid, "Secret")
        self.assertIn("is called 'Secret'", snapshot.events[-1].text)

    def test_deauthentication_flood(self):
        for _ in range(wifi_air.DEAUTH_FLOOD + 5):
            self.hear(deauth(AP1, wifi_air.BROADCAST, AP1))
        snapshot = self.air.snapshot()
        self.assertIn("looks like a deauthentication attack", snapshot.events[-1].text)
        self.assertEqual(snapshot.findings[0].color, "error")
        self.assertEqual({tile.title: tile.text for tile in snapshot.tiles}["Deauth attacks"], "Flood")
        self.clock.now += wifi_air.WINDOW + 1
        self.assertEqual(self.air.snapshot().deauths, 0)

    def test_failed_and_good_joins(self):
        for _ in range(wifi_air.EAPOL_TRIES):
            self.hear(data(AP1, LAPTOP, AP1, to_ds=False, body=eapol(1), protected=False))
            self.hear(data(LAPTOP, AP1, AP1, body=eapol(2), protected=False))
        self.assertIn("password is probably wrong", self.air.snapshot().events[-1].text)
        for message in (1, 2, 3, 4):
            self.assertEqual(wifi_air.eapol_message(eapol(message)), message)
        self.hear(data(LAPTOP, AP1, AP1, body=eapol(4), protected=False))
        laptop = next(station for station in self.air.snapshot().stations if station.mac == LAPTOP)
        self.assertEqual((laptop.handshakes, laptop.tries), (1, 0))
        self.hear(deauth(AP1, LAPTOP, AP1, reason=15))
        self.assertIn("4-way handshake timeout", self.air.snapshot().events[-1].text)

    def test_damaged_frames(self):
        for _ in range(5):
            self.hear(beacon(AP1), flags=0x40)
        self.hear(beacon(AP1))
        snapshot = self.air.snapshot()
        self.assertGreater(snapshot.bad_fcs_percent, 50)
        self.assertEqual(snapshot.radios[0].beacons, 1)  # damaged ones aren't trusted
        self.assertTrue(any("damaged" in finding.text for finding in snapshot.findings))

    def test_capture_file_says_it_holds_wifi(self):
        buffer = network_insight.CaptureBuffer(link_type=127)
        buffer.add(radiotap(beacon(AP1)))
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "air.pcap")
            self.assertEqual(buffer.save(path), 1)
            with open(path, "rb") as handle:
                self.assertEqual(struct.unpack("<I", handle.read(24)[20:24])[0], 127)


class TabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def tab(self):
        with mock.patch.object(wifi_tab.WifiTab, "refill_adapters"):
            return wifi_tab.WifiTab(QFont(), print, lambda mac: "Ubiquiti")

    def test_normal_mode(self):
        tab = self.tab()
        tab._engine = wifi_watch.WifiWatch(lambda mac: "Ubiquiti")
        tab.on_item({"connection": connection(), "networks": [
            network(AP1, elements=[(11, bytes([3, 0, 51, 0, 0]))]), network(AP2, "Guest", rssi=-72)]})
        self.assertEqual(tab.tiles[1].title.text(), "Signal")
        self.assertIn("-55 dBm", tab.tiles[1].value.text())
        rows = tab.access_points.rows()
        self.assertEqual(rows[0][0], "▸ Office")
        self.assertEqual(rows[0][5:7], ("3", "20%"))
        self.assertIn("Channel load:</b> 20% busy", tab.details.text())
        report = dict(row for row in tab.report_rows() if row[0] != "Finding")
        self.assertEqual(report["Network"], "Office")
        self.assertEqual(report["Channel load"], "20% busy, 3 clients on this access point")
        tab.inner_tabs.setCurrentWidget(tab.clients)
        self.assertIn("monitor mode", tab.clients.message_label.text())

    def test_signal_filter(self):
        tab = self.tab()
        tab._engine = wifi_watch.WifiWatch(lambda mac: "")
        tab.on_item({"connection": connection(AP2, rssi=-75), "networks": [
            network(AP1, rssi=-50), network(AP2, rssi=-75), network(ROGUE, "Cafe", rssi=-82)]})
        self.assertEqual(len(tab.access_points.rows()), 3)
        tab.signal_filter.setValue(-70)
        names = [row[0] for row in tab.access_points.rows()]
        self.assertEqual(names, ["Office", "▸ Office"])  # the one joined stays, however weak
        self.assertIn("2 of 3 access points", tab.access_points.message_label.text())
        tab.signal_filter.setValue(-100)
        self.assertEqual(tab.signal_filter.text(), "All signals")
        self.assertEqual(len(tab.access_points.rows()), 3)

    def test_monitor_mode(self):
        tab = self.tab()
        tab.mode_combo.setCurrentIndex(wifi_tab.MONITOR)
        self.assertEqual(tab.tiles[1].title.text(), "Airtime used")
        self.assertEqual(len(tab.access_points.headers), tab.access_points.table.columnCount())
        air = wifi_air.Air(lambda mac: "Apple")
        air.heard(wifi_air.dissect(radiotap(beacon(AP1))))
        air.heard(wifi_air.dissect(radiotap(data(PHONE, AP1, AP1))))
        tab._adapter_name = "Wi-Fi"
        tab.on_item(air.snapshot())
        self.assertEqual(tab.access_points.rows()[0][0], "Office")
        self.assertIn("channel 6 (2.4 GHz)", tab.status.text())
        tab.inner_tabs.setCurrentWidget(tab.clients)
        self.assertEqual(tab.clients.rows()[0][:3], (PHONE, "Ubiquiti", "Office"))

    def test_guid_and_can_be_shown(self):
        raw = bytes.fromhex("78563412341278569abc def012345678".replace(" ", ""))
        self.assertEqual(wifi_tab.guid_text(raw), "{12345678-1234-5678-9ABC-DEF012345678}")
        tab = self.tab()
        tab.resize(1100, 550)
        tab.show()
        self.app.processEvents()
        self.assertFalse(tab.grab().isNull())
        tab.close()


if __name__ == "__main__":
    unittest.main()
