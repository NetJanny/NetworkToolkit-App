"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from datetime import datetime

import site_report
from site_report import Section

NOW = datetime(2030, 1, 2, 15, 30)


class SiteReportTests(unittest.TestCase):
    def test_everything_is_escaped(self):
        bad = '<script>alert("x")</script>'
        sections = [
            Section("a", bad, NOW, bad, [bad, "b"], [[bad, (bad, "error")]]),
            Section("b", "List", NOW, rows=[(bad, None), (bad, bad)]),
        ]
        html = site_report.build_html(bad, bad, bad, sections, bad, NOW)
        self.assertNotIn("<script", html)
        self.assertEqual(html.count("&lt;script"), 13)

    def test_dates(self):
        html = site_report.build_html("", "", "", [
            Section("a", "Today", NOW), Section("b", "Earlier", datetime(2030, 1, 1, 9, 5)),
        ], "1", NOW)
        self.assertIn("Checked: 15:30", html)
        self.assertIn("Checked: 01 January 2030, 09:05", html)

    def test_file_name(self):
        self.assertEqual(site_report.file_name('A/B: "Main" ..', "pdf", NOW), "Network report - A B Main 2030-01-02.pdf")
        self.assertEqual(site_report.file_name("", "html", NOW), "Network report 2030-01-02.html")

    def test_pdf(self):
        from PyQt6.QtWidgets import QApplication

        self.app = QApplication.instance() or QApplication([])
        rows = [[f"192.0.2.{n}", "Example"] for n in range(1, 120)]
        html = site_report.build_html("Site", "", "", [Section("a", "Devices", NOW, "", ["IP", "Name"], rows)], "1", NOW)
        data = site_report.to_pdf(html, "Site")
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertIn(b"%%EOF", data[-10:])
        self.assertGreater(data.count(b"/Type /Page\n"), 1)


if __name__ == "__main__":
    unittest.main()
