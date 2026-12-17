"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from unittest import mock

from ui import notice

NOTES = (
    ("1.7.0", ()),
    ("1.8.0", (("Tool A", "Network Tools > Advanced"),)),
    ("1.9.0", (("Tool B", "Live Network tab"),)),
)


class NoticeTests(unittest.TestCase):
    def test_new_install_and_damaged_value(self):
        self.assertEqual(notice.pending("", "1.7.0"), (True, []))
        self.assertEqual(notice.pending("junk", "1.7.0"), (True, []))

    def test_same_version(self):
        self.assertEqual(notice.pending("1.7.0", "1.7.0"), (False, []))

    def test_updates(self):
        with mock.patch.object(notice, "RELEASE_NOTES", NOTES):
            self.assertEqual(notice.pending("1.6.3", "1.7.0"), (False, []))  # no new tools
            self.assertEqual(notice.pending("1.7.0", "1.8.0"), (True, [("Tool A", "Network Tools > Advanced")]))
            self.assertEqual([name for name, _ in notice.pending("1.7.0", "1.9.0")[1]], ["Tool A", "Tool B"])
            self.assertEqual(notice.pending("1.8.0", "1.8.2"), (False, []))

    def test_text_is_escaped(self):
        html = notice.notice_html([("<b>x</b>", "a & b")])
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", html)
        self.assertIn("New in this version", html)
        self.assertNotIn("New in this version", notice.notice_html())


if __name__ == "__main__":
    unittest.main()
