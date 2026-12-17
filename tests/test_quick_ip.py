"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest

from PyQt6.QtCore import QRect, QSettings, QSize
from PyQt6.QtWidgets import QApplication

import adapter_status as data
from ui import ip_tab, status_window


def status(kind=data.ETHERNET, name="Ethernet", dhcp=True, index=4, internet=False):
    return data.Status(index, kind, name, "Intel", [("192.168.1.20", 24)], "192.168.1.1", ["192.168.1.1", "8.8.8.8"],
                       dhcp, 1_000_000_000, carries_internet=internet)


class Changer:
    def __init__(self):
        self.calls = []

    def quick_set_static(self, name, values):
        self.calls.append(("static", name, values))
        return True

    def quick_set_dhcp(self, name):
        self.calls.append(("dhcp", name))
        return True

    def ip_presets(self):
        return [{"name": "Cameras", "ip": "10.1.1.250", "mask": "255.255.0.0", "gateway": "", "dns1": "", "dns2": ""}]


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
        self.assertEqual(status_window.current_values(lan)["mask"], "255.255.255.0")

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

    def test_dialog_goes_beside_the_window(self):
        window = self.window(Changer())
        screen = window.screen().availableGeometry()
        size = QSize(340, 300)
        for x in (screen.right() - 340, screen.left() + 10, screen.left() + 400):  # right edge, left edge, middle
            window.move(x, screen.top() + 20)
            window.show()
            spot = QRect(window.beside(size), size)
            self.assertFalse(spot.intersects(window.frameGeometry()), x)
            self.assertTrue(screen.contains(spot), x)
        window.stop()
        window.hide()

    def test_dialog(self):
        lan = status(dhcp=False)
        dialog = status_window.StaticIpDialog(None, [lan, status(data.WIFI, "Wi-Fi", index=7)], lan,
                                              Changer().ip_presets())
        self.assertEqual(dialog.edits["ip"].text(), "192.168.1.20")  # static: starts from what it has
        dialog.adapter_combo.setCurrentIndex(1)
        self.assertEqual(dialog.edits["ip"].text(), "")  # on DHCP: starts empty
        dialog._preset_chosen(1)
        self.assertEqual(dialog.edits["mask"].text(), "255.255.0.0")
        dialog.edits["ip"].setText("10.1.1.999")
        dialog.accept()
        self.assertIsNone(dialog.values)
        self.assertTrue(dialog.error.isVisibleTo(dialog))
        dialog.edits["ip"].setText("10.1.1.250")
        dialog.accept()
        self.assertEqual((dialog.adapter().name, dialog.values["ip"]), ("Wi-Fi", "10.1.1.250"))


if __name__ == "__main__":
    unittest.main()
