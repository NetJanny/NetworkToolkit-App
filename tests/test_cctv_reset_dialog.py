"""A factory reset can't be undone, so it must always be confirmed for the level chosen."""

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtWidgets import QApplication

from cctv.models import UNIVIEW, CctvDevice
from ui.cctv_dialogs import ResetDialog

app = QApplication.instance() or QApplication([])


class ResetDialogTests(unittest.TestCase):
    def setUp(self):
        self.dialog = ResetDialog(None, [CctvDevice(brand=UNIVIEW, ip="192.168.1.13")], ("admin", "Toolkit-2026"))

    def test_settings_only_is_the_default(self):
        self.assertFalse(self.dialog.everything())

    def test_needs_confirming_again_after_choosing_everything(self):
        self.assertFalse(self.dialog.action_button.isEnabled())
        self.dialog.confirm_check.setChecked(True)
        self.assertTrue(self.dialog.action_button.isEnabled())
        self.dialog.scope_combo.setCurrentIndex(1)
        self.assertFalse(self.dialog.action_button.isEnabled())
        self.assertTrue(self.dialog.everything())

    def test_needs_a_login(self):
        self.dialog.confirm_check.setChecked(True)
        self.dialog.password_edit.clear()
        self.assertFalse(self.dialog.action_button.isEnabled())


if __name__ == "__main__":
    unittest.main()
