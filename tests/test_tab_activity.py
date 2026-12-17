"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from unittest import mock

from PyQt6.QtWidgets import QApplication, QTabWidget, QWidget

from ui import tab_activity, unifi_tab
from unifi.models import DeviceMemory


class TabActivityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_spinner_on_busy_tabs_not_shown(self):
        tabs = QTabWidget()
        pages = [QWidget(), QWidget(), QWidget()]
        for number, page in enumerate(pages):
            tabs.addTab(page, f"Tab {number}")
        busy = {pages[0]: ["scan"], pages[1]: ["watching", "ping"]}
        activity = tab_activity.TabActivity(tabs, lambda: busy, {0: "F1", 1: "F2", 2: "F3"})
        activity._timer.stop()
        activity._tick()
        self.assertTrue(tabs.tabIcon(0).isNull())  # the tab being shown has its own progress
        self.assertFalse(tabs.tabIcon(1).isNull())
        self.assertTrue(tabs.tabIcon(2).isNull())
        self.assertEqual(tabs.tabToolTip(1), "F2\nRunning: watching, ping")
        self.assertEqual(tabs.tabToolTip(2), "F3")
        tabs.setCurrentIndex(1)
        self.assertFalse(tabs.tabIcon(0).isNull())
        self.assertTrue(tabs.tabIcon(1).isNull())
        busy.clear()
        for _ in range(tab_activity.CHECK_EVERY):
            activity._tick()
        self.assertTrue(all(tabs.tabIcon(index).isNull() for index in range(3)))
        self.assertEqual(tabs.tabToolTip(1), "F2")


class Device:
    def __init__(self, mac, name="", model=""):
        self.mac, self.name, self.model, self.remembered = mac, name, model, ""


class UnifiLearningTests(unittest.TestCase):
    def window(self):
        window = mock.Mock()
        window._unifi_memory = DeviceMemory({})
        window._vendor_of = lambda mac: "Ubiquiti Inc" if mac.startswith("F4:E2") else "Intel"
        window._unifi_devices = {"a": Device("F4:E2:C6:00:00:01")}
        return window

    def test_remembers_unifi_devices_only(self):
        window = self.window()
        with mock.patch.object(unifi_tab, "save_json") as save:
            unifi_tab.UnifiTabMixin._learn_unifi_device(window, "f4-e2-c6-00-00-01", "Office AP", "U6-Lite",
                                                        "Access point")
            unifi_tab.UnifiTabMixin._learn_unifi_device(window, "00:11:22:33:44:55", "laptop", "", "")
            unifi_tab.UnifiTabMixin._learn_unifi_device(window, "F4:E2:C6:00:00:01", "Office AP", "U6-Lite", "")
        entry = window._unifi_memory.entries["F4:E2:C6:00:00:01"]
        self.assertEqual((entry["name"], entry["model"]), ("Office AP", "U6-Lite"))
        self.assertIn("announced", entry["date"])
        self.assertEqual(list(window._unifi_memory.entries), ["F4:E2:C6:00:00:01"])
        self.assertEqual(save.call_count, 1)  # the repeat changed nothing
        window._on_unifi_device.assert_called_once()  # its row is filled in


class UnifiLldpTests(unittest.TestCase):
    def window(self):
        window = mock.Mock()
        adopted = Device("F4:E2:C6:00:00:01")
        adopted.ip = "192.168.1.20"
        switch = Device("F4:E2:C6:00:00:09")
        switch.ip = "192.168.1.2"
        window._unifi_devices = {"a": adopted, "s": switch}
        window._unifi_lldp_filled = 0
        return window

    def test_announcements_are_matched_by_mac_then_ip(self):
        window = self.window()
        learn = unifi_tab.UnifiTabMixin._on_unifi_lldp
        learn(window, {"Chassis ID": "f4:e2:c6:00:00:01", "Device name": "Office AP", "Description": "U6-Lite, 6.6.55"})
        learn(window, {"Chassis ID": "F4:E2:C6:AA:AA:AA", "Device name": "Core", "Description": "USW-24-PoE, 7.0",
                       "Management IP": "192.168.1.2"})  # a switch's chassis MAC isn't always the one found
        learn(window, {"Chassis ID": "00:11:22:33:44:55", "Device name": "printer"})  # not in the list
        self.assertEqual([call.args for call in window._learn_unifi_device.call_args_list], [
            ("F4:E2:C6:00:00:01", "Office AP", "U6-Lite", "UniFi"),
            ("F4:E2:C6:00:00:09", "Core", "USW-24-PoE", "UniFi")])
        self.assertEqual(window._unifi_lldp_filled, 2)

    def test_only_listens_when_something_is_missing(self):
        window = self.window()
        window._unifi_missing_details = lambda: []
        window._unifi_lldp_worker = None
        with mock.patch("lldp_discovery.LldpDiscoveryWorker") as worker:
            unifi_tab.UnifiTabMixin._start_unifi_lldp(window)
        worker.assert_not_called()

    def test_missing_either_detail_counts(self):
        window = self.window()
        window._unifi_devices["a"].model = "U6-Lite"  # still no name
        window._unifi_devices["s"].name, window._unifi_devices["s"].model = "Core", "USW-24"
        self.assertEqual([d.mac for d in unifi_tab.UnifiTabMixin._unifi_missing_details(window)],
                         ["F4:E2:C6:00:00:01"])


if __name__ == "__main__":
    unittest.main()
