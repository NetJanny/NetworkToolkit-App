"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest

from PyQt6.QtCore import QRect, QSettings, QSize
from PyQt6.QtWidgets import QApplication

import adapter_status as data
from ui import ip_changer, ip_tab, status_window


def status(kind=data.ETHERNET, name="Ethernet", dhcp=True, index=4, internet=False):
    return data.Status(index, kind, name, "Intel", [("192.168.1.20", 24)], "192.168.1.1", ["192.168.1.1", "8.8.8.8"],
                       dhcp, 1_000_000_000, carries_internet=internet)


class Changer:
    def __init__(self):
        self.calls = []

    def show_ip_changer(self, name, beside):
        self.calls.append(("show", name, beside))

    def quick_set_dhcp(self, name):
        self.calls.append(("dhcp", name))
        return True


class CommandTests(unittest.TestCase):
    def test_values_are_checked(self):
        values = ip_tab.clean_ip_values({"ip": " 10.0.0.5 ", "mask": "/16", "gateway": ""})
        self.assertEqual(values, {"ip": "10.0.0.5", "mask": "255.255.0.0", "gateway": "", "dns1": "", "dns2": ""})
        for bad in ({"ip": "10.0.0.5"}, {"ip": "10.0.0.300", "mask": "24"}, {"ip": "1.2.3.4; calc", "mask": "24"}):
            with self.assertRaises(ValueError):
                ip_tab.clean_ip_values(bad)

    def test_commands(self):
        values = ip_tab.clean_ip_values({"ip": "10.0.0.5", "mask": "24", "dns1": "1.1.1.1", "dns2": "8.8.8.8"})
        commands = ip_tab.static_commands('Ether"net', values)
        self.assertEqual(commands[0], 'netsh interface ipv4 set address name="Ethernet" source=static '
                                      "address=10.0.0.5 mask=255.255.255.0 gateway=none gwmetric=1")
        self.assertEqual(len(commands), 3)
        self.assertEqual(ip_tab.dhcp_commands("Ethernet")[0], 'netsh interface ipv4 set address name="Ethernet" '
                                                             "source=dhcp")


class WindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_target(self):
        wifi, lan, vpn = status(data.WIFI, "Wi-Fi", internet=True), status(index=5), status(data.VPN, "VPN", index=9)
        self.assertIs(status_window.change_target([vpn, wifi, lan]), lan)
        self.assertIs(status_window.change_target([vpn, wifi]), wifi)
        self.assertIsNone(status_window.change_target([vpn]))

    def window(self, changer):
        settings = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "test", "quick_ip")
        return status_window.NetworkStatusWindow(settings, ip_changer=changer)

    def test_buttons_show_the_mode(self):
        changer = Changer()
        window = self.window(changer)
        self.assertFalse(window.static_button.isEnabled())
        window._show_snapshot(data.Snapshot([status(dhcp=False)]))
        self.assertEqual(window.static_button.objectName(), "ipModeOn")
        self.assertEqual(window.dhcp_button.objectName(), "ipModeOff")
        window._dhcp_clicked()
        self.assertEqual(changer.calls, [("dhcp", "Ethernet")])
        window._show_snapshot(data.Snapshot([status(dhcp=True)]))
        self.assertEqual(window.static_button.objectName(), "ipModeOff")
        self.assertEqual(window.dhcp_button.objectName(), "ipModeOn")
        window._dhcp_clicked()  # already DHCP: nothing to do
        self.assertEqual(len(changer.calls), 1)
        self.assertIn("already", window.note.text())

    def test_static_opens_the_ip_window_beside_it(self):
        changer = Changer()
        window = self.window(changer)
        window._show_snapshot(data.Snapshot([status(data.WIFI, "Wi-Fi", index=7), status(dhcp=False)]))
        window._static_clicked()
        self.assertEqual(changer.calls, [("show", "Ethernet", window)])


class PlacingTests(unittest.TestCase):
    def test_beside_never_covers_the_window(self):
        screen, size = QRect(0, 0, 1920, 1040), QSize(400, 420)
        for x in (1920 - 340, 10, 700):  # right edge, left edge, middle
            frame = QRect(x, 20, 330, 300)
            spot = QRect(ip_changer.place_beside(frame, size, screen), size)
            self.assertFalse(spot.intersects(frame), x)
            self.assertTrue(screen.contains(spot), x)

    def test_below_the_icon(self):
        screen, size = QRect(0, 0, 1920, 1040), QSize(400, 420)
        icon = QRect(1850, 40, 24, 22)
        spot = ip_changer.place_below(icon, size, screen)
        self.assertEqual((spot.x() + size.width() - 1, spot.y()), (icon.right(), icon.bottom() + 4))
        self.assertTrue(screen.contains(QRect(ip_changer.place_below(QRect(5, 40, 24, 22), size, screen), size)))


if __name__ == "__main__":
    unittest.main()
