"""Run from the project folder: python -m unittest discover -s tests -t ."""

import logging
import os
import tempfile
import unittest
import zipfile
from datetime import datetime

from PyQt6.QtCore import QSettings

import app_settings
import diagnostics
import site_report
from site_report import Section

NOW = datetime(2030, 1, 2, 15, 30)


class SettingsCase(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "s.ini")
        self.settings = QSettings(self.path, QSettings.Format.IniFormat)

    def tearDown(self):
        app_settings.apply(QSettings(os.path.join(self.folder.name, "empty.ini"), QSettings.Format.IniFormat))
        del self.settings
        self.folder.cleanup()


class AppSettingsTests(SettingsCase):
    def test_defaults_and_damage(self):
        self.assertEqual(app_settings.get(self.settings, "port_timeout"), 1.0)
        self.settings.setValue("port_timeout", 99)  # out of range
        self.settings.setValue("max_threads", "lots")
        self.settings.setValue("report_page_size", "A0")
        self.assertEqual(app_settings.get(self.settings, "port_timeout"), 1.0)
        self.assertEqual(app_settings.get(self.settings, "max_threads"), 20)
        self.assertEqual(app_settings.get(self.settings, "report_page_size"), "A4")
        self.settings.setValue("port_timeout", "2.5")
        self.assertEqual(app_settings.get(self.settings, "port_timeout"), 2.5)

    def test_targets(self):
        self.assertEqual(app_settings.parse_targets("1.1.1.1, 9.9.9.9:53; 1.1.1.1"), [("1.1.1.1", 443), ("9.9.9.9", 53)])
        self.assertEqual(app_settings.parse_targets("example.com, 1.2.3.4:99999"), [])
        self.assertTrue(app_settings.targets_valid("8.8.4.4"))
        self.assertFalse(app_settings.targets_valid("8.8.4.4, nope"))
        self.assertFalse(app_settings.targets_valid(""))

    def test_port_names(self):
        self.assertEqual(app_settings.parse_port_names("554=rtsp, 37777 = dahua"), {554: "rtsp", 37777: "dahua"})
        self.assertFalse(app_settings.port_names_valid("554"))
        self.assertTrue(app_settings.port_names_valid(""))

    def test_apply_reaches_the_tools(self):
        import adapter_status
        import connection_check
        import line_quality
        import scanner_workers
        import traffic_watch
        from ui import cctv_views

        for key, value in (("port_timeout", 3.0), ("arp_listen", 4.0), ("use_npcap", False),
                           ("internet_targets", "9.9.9.9"), ("status_ping_seconds", 5.0),
                           ("cctv_snapshot_seconds", 6.0), ("tw_broadcast_storm", 800)):
            self.settings.setValue(key, value)
        app_settings.apply(self.settings)
        self.assertEqual(scanner_workers.PortScanWorker.PORT_TIMEOUT, 3.0)
        self.assertEqual(scanner_workers.ArpScanWorker.RAW_ARP_TIMEOUT, 4.0)
        self.assertFalse(scanner_workers.ArpScanWorker.USE_NPCAP)
        self.assertEqual(connection_check.INTERNET_HOSTS, (("9.9.9.9", 443),))
        self.assertEqual(adapter_status.INTERNET_HOSTS, (("9.9.9.9", 443),))
        self.assertEqual(line_quality.INTERNET_TARGET, "9.9.9.9")
        self.assertEqual(adapter_status.PING_SECONDS, 5.0)
        self.assertEqual(cctv_views.SnapshotPoller.INTERVAL, 6.0)
        self.assertEqual(traffic_watch.BROADCAST_STORM, 800)

        app_settings.restore_defaults(self.settings, app_settings.ADVANCED_KEYS)
        self.settings.setValue("internet_targets", "not an address")  # falls back to the defaults
        app_settings.apply(self.settings)
        self.assertEqual(scanner_workers.PortScanWorker.PORT_TIMEOUT, 1.0)
        self.assertEqual(connection_check.INTERNET_HOSTS, (("1.1.1.1", 443), ("8.8.8.8", 443)))
        self.assertEqual(traffic_watch.BROADCAST_STORM, 500)

    def test_resets(self):
        for key, value in (("theme", "dark"), ("dhcp_server_restore", "{}"), ("tutorial_shown", True),
                           ("geometry", b"x"), ("column_width_3", 80), ("report_company", "Acme")):
            self.settings.setValue(key, value)
        app_settings.reset_layout(self.settings)
        self.assertFalse(self.settings.contains("geometry"))
        self.assertFalse(self.settings.contains("column_width_3"))
        self.assertTrue(self.settings.contains("theme"))
        app_settings.reset_all(self.settings)
        self.assertEqual(sorted(self.settings.allKeys()), ["dhcp_server_restore", "tutorial_shown"])


class DiagnosticsTests(SettingsCase):
    def tearDown(self):
        diagnostics.stop()
        diagnostics.set_level("errors")
        super().tearDown()

    def test_log_levels_and_bundle(self):
        logs = os.path.join(self.folder.name, "logs")
        self.assertTrue(diagnostics.start("errors", folder=logs))
        log = diagnostics.logger("test")
        log.info("hidden at errors only")
        diagnostics.set_level("detailed")
        log.debug("shown when detailed")
        log.error("an error")
        diagnostics.stop()
        with open(diagnostics.log_path(logs), encoding="utf-8") as handle:
            text = handle.read()
        self.assertNotIn("hidden", text)
        self.assertIn("shown when detailed", text)
        self.assertIn("ERROR", text)

        self.settings.setValue("unifi_password", "hunter2")
        self.settings.setValue("geometry", b"\x01\x02")
        self.settings.setValue("max_threads", 12)
        self.settings.sync()
        bundle = diagnostics.write_support_bundle(
            os.path.join(self.folder.name, "b.zip"), self.settings, self.path, logs)
        with zipfile.ZipFile(bundle) as archive:
            self.assertIn("logs/networktoolkit.log", archive.namelist())
            ini = archive.read("settings.ini").decode()
            info = archive.read("system.txt").decode()
        self.assertNotIn("hunter2", ini)
        self.assertIn("unifi_password=<removed>", ini)
        self.assertNotIn("geometry", ini)
        self.assertIn("max_threads=12", ini)
        self.assertIn("Setting max_threads: 12", info)

    def test_logger_names(self):
        self.assertEqual(diagnostics.logger("scanner_workers").name, "toolkit.scanner_workers")
        self.assertIs(logging.getLogger("toolkit.app_paths").parent, logging.getLogger("toolkit"))


class ReportStyleTests(unittest.TestCase):
    def test_style(self):
        style = site_report.Style(company="Acme <Ltd>", footer="Call us\n0123", heading_color="#112233",
                                  date_format="%Y-%m-%d", logo_png=b"\x89PNG")
        html = site_report.build_html("Site", "", "", [Section("a", "Earlier", datetime(2030, 1, 1, 9, 5))], "1",
                                      NOW, style)
        self.assertIn("Acme &lt;Ltd&gt;", html)
        self.assertIn("Call us<br>0123", html)
        self.assertIn("color: #112233", html)
        self.assertIn("Date: 2030-01-02", html)
        self.assertIn("Checked: 2030-01-01, 09:05", html)
        self.assertIn('src="data:image/png;base64,', html)

    def test_bad_colour_is_ignored(self):
        html = site_report.build_html("", "", "", [], "1", NOW, site_report.Style(heading_color="red; x: y"))
        self.assertNotIn("red; x", html)

    def test_file_pattern(self):
        name = site_report.file_name
        self.assertEqual(name("Acme", "pdf", NOW, "{date} {site} - {engineer}", "Sam"), "2030-01-02 Acme - Sam.pdf")
        self.assertEqual(name("Acme", "pdf", NOW, "{date} {site} - {engineer}"), "2030-01-02 Acme.pdf")
        self.assertEqual(name("", "pdf", NOW, "Report - {site}"), "Report.pdf")
        self.assertEqual(name("", "pdf", NOW, "{site}"), "Network report.pdf")
        self.assertEqual(name("x", "html", NOW, 'a<b>:c'), "a b c.html")

    def test_pdf_with_logo_and_page(self):
        from PyQt6.QtCore import QBuffer, QIODevice
        from PyQt6.QtGui import QColor, QImage
        from PyQt6.QtWidgets import QApplication

        self.app = QApplication.instance() or QApplication([])
        image = QImage(40, 20, QImage.Format.Format_RGB32)
        image.fill(QColor("#336699"))
        buffer = QBuffer()
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        image.save(buffer, "PNG")
        html = site_report.build_html("Site", "", "", [], "1", NOW, site_report.Style(logo_png=bytes(buffer.data())))
        data = site_report.to_pdf(html, "Site", "Letter", "portrait")
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertIn(b"/Image", data)
        self.assertIn(b"612", data)  # Letter is 612 points wide


if __name__ == "__main__":
    unittest.main()
