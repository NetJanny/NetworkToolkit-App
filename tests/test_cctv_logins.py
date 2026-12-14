"""Which login the CCTV tab tries without asking. A refused one must never be repeated."""

import unittest
from types import SimpleNamespace

from cctv.models import CctvDevice
from ui.cctv_tab import CctvTabMixin


class LoginChoiceTests(unittest.TestCase):
    def setUp(self):
        self.default = ""
        self.tab = CctvTabMixin()
        self.tab._cctv_logins, self.tab._cctv_refused = {}, set()
        self.tab.cctv_password_edit = SimpleNamespace(text=lambda: self.default)
        self.a, self.b = CctvDevice(mac="A"), CctvDevice(mac="B")

    def test_nothing_known(self):
        self.assertIsNone(self.tab._cctv_candidate(self.a))
        self.assertEqual(self.tab._cctv_login([self.a]), ("admin", ""))

    def test_default_password_then_the_one_that_worked(self):
        self.default = "Default-1"
        self.assertEqual(self.tab._cctv_candidate(self.a), ("admin", "Default-1"))
        self.tab._cctv_login_worked(self.a, ("user", "Own-1"))
        self.assertEqual(self.tab._cctv_candidate(self.a), ("user", "Own-1"))
        self.assertEqual(self.tab._cctv_candidate(self.b), ("admin", "Default-1"))

    def test_a_full_reset_forgets_everything_about_that_camera(self):
        self.default = "Default-1"
        self.tab._cctv_pictures = {"A": (b"", 0)}
        self.tab._cctv_login_refused(self.a, ("admin", "Default-1"))
        self.tab._cctv_logins["A"] = ("admin", "Old-1")
        self.tab._cctv_forget(self.a)
        self.assertEqual((self.tab._cctv_logins, self.tab._cctv_refused, self.tab._cctv_pictures), ({}, set(), {}))

    def test_refused_default_is_not_repeated(self):
        self.default = "Default-1"
        self.tab._cctv_login_refused(self.a, ("admin", "Default-1"))
        self.assertIsNone(self.tab._cctv_candidate(self.a))
        self.assertIsNotNone(self.tab._cctv_candidate(self.b))
        self.default = "Default-2"
        self.assertEqual(self.tab._cctv_candidate(self.a), ("admin", "Default-2"))

    def test_known_login_that_stops_working_is_forgotten(self):
        self.tab._cctv_login_worked(self.a, ("admin", "Old-1"))
        self.tab._cctv_login_refused(self.a, ("admin", "Old-1"))
        self.assertIsNone(self.tab._cctv_candidate(self.a))


if __name__ == "__main__":
    unittest.main()
