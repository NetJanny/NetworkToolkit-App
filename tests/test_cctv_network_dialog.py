"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from unittest import mock

from PyQt6.QtWidgets import QApplication

from cctv import actions
from cctv.errors import CameraError
from cctv.models import CctvDevice
from ui.cctv_dialogs import NetworkDialog

OTHER = "02:00:00:00:00:99"


class NetworkDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def dialog(self, count, first, used):
        devices = [CctvDevice(brand="Dahua", ip=f"192.168.1.{200 + n}", mac=f"02:00:00:00:00:0{n}", uid=n)
                   for n in range(1, count + 1)]
        dialog = NetworkDialog(None, devices, ("admin", "password1"), "192.168.1.5", "192.168.1.0/24")
        dialog.gateway_edit.setText("192.168.1.1")
        dialog.ip_edit.setText(first)
        dialog._timer.stop()
        candidates = dialog._candidates()
        self.finish = lambda: dialog._on_checked(dialog._generation, candidates, set(candidates), used)
        return dialog

    def addresses(self, dialog):
        return [new["ip"] for new in dialog.plan().values()]

    def test_one_camera(self):
        dialog = self.dialog(1, "192.168.1.50", {"192.168.1.50": OTHER})
        self.finish()
        self.assertFalse(dialog.action_button.isEnabled())
        dialog.duplicates_check.setChecked(True)
        self.assertEqual(self.addresses(dialog), ["192.168.1.50"])
        self.assertTrue(dialog.action_button.isEnabled())
        self.assertEqual(dialog.preview.item(0, 3).text(), f"In use by {OTHER}")
        dialog.duplicates_check.setChecked(False)
        self.assertFalse(dialog.action_button.isEnabled())

    def test_several_cameras(self):
        dialog = self.dialog(2, "192.168.1.50", {"192.168.1.50": OTHER})
        self.finish()
        self.assertEqual(self.addresses(dialog), ["192.168.1.51", "192.168.1.52"])
        dialog.duplicates_check.setChecked(True)
        self.assertEqual(self.addresses(dialog), ["192.168.1.50", "192.168.1.51"])

    def test_ticked_during_the_check(self):
        dialog = self.dialog(1, "192.168.1.50", {"192.168.1.50": OTHER})
        dialog.duplicates_check.setChecked(True)
        self.assertFalse(dialog.action_button.isEnabled())
        self.finish()
        self.assertTrue(dialog.action_button.isEnabled())

    def test_gateway_and_this_pc_stay_blocked(self):
        for ip in ("192.168.1.1", "192.168.1.5"):
            dialog = self.dialog(1, ip, {})
            dialog.duplicates_check.setChecked(True)
            self.finish()
            self.assertFalse(dialog.action_button.isEnabled())
            self.assertIn("gateway or to this PC", dialog.message.text())

    def test_job(self):
        device = CctvDevice(ip="192.168.1.201", mac="02:00:00:00:00:01", uid=1)
        plan = {1: {"ip": "192.168.1.50", "mask": "255.255.255.0", "gateway": "192.168.1.1", "dhcp": False}}
        with mock.patch.object(actions, "mac_using_ip", return_value=OTHER), \
                mock.patch.object(actions, "DhipClient") as client:
            with self.assertRaises(CameraError):
                actions.network_job("admin", "x", plan)(device, "192.168.1.5")
            client.assert_not_called()
            actions.network_job("admin", "x", plan, True)(device, "192.168.1.5")
            client.return_value.__enter__.return_value.set_network.assert_called_once()


if __name__ == "__main__":
    unittest.main()
