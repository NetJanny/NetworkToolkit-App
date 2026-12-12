"""Site Report card: saves what the app has found as one HTML or PDF file."""

import os

from PyQt6.QtCore import QStandardPaths, QTimer, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

import site_report
from ui import theme
from version import APP_VERSION


class SiteReportTool(QWidget):
    def __init__(self, settings, show_message, collect):
        """collect(with_serials, with_notes) -> list of site_report.Section"""
        super().__init__()
        self._settings = settings
        self._show_message = show_message
        self._collect = collect
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.site = QLineEdit()
        self.site.setPlaceholderText("Site or customer")
        self.engineer = QLineEdit(settings.value("report_engineer", "", type=str))
        self.engineer.setPlaceholderText("Engineer")
        names = QHBoxLayout()
        names.setSpacing(8)
        for box, stretch in ((self.site, 3), (self.engineer, 2)):
            box.setMinimumHeight(30)
            names.addWidget(box, stretch)
        layout.addLayout(names)
        self.notes = QPlainTextEdit()
        self.notes.setPlaceholderText("Notes: what was done, and anything left to do")
        self.notes.setMinimumHeight(48)
        layout.addWidget(self.notes, 1)

        hint = QLabel("Tick what to include. Grey items haven't been checked since the app was opened.")
        hint.setObjectName("mutedLabel")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self._grid = QGridLayout()
        self._grid.setHorizontalSpacing(12)
        self._grid.setVerticalSpacing(4)
        layout.addLayout(self._grid)
        self._checks = {}  # section key -> QCheckBox
        self.serials = QCheckBox("Serial numbers")
        self.serials.setToolTip("Add the cameras' serial numbers to the camera list")
        self.device_notes = QCheckBox("Net Scan notes")
        self.device_notes.setToolTip("Add your own notes from the Net Scan list. Read them through first.")

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.pdf_button = QPushButton("Save PDF…")
        self.html_button = QPushButton("Save HTML…")
        theme.mark_primary(self.pdf_button)
        for button, extension in ((self.pdf_button, "pdf"), (self.html_button, "html")):
            button.setMinimumHeight(30)
            button.clicked.connect(lambda _=False, kind=extension: self.save(kind))
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        # What is available changes as the other tools are used.
        self._timer = QTimer(self)
        self._timer.setInterval(2000)
        self._timer.timeout.connect(self.refresh)

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self._timer.start()

    def hideEvent(self, event):
        super().hideEvent(event)
        self._timer.stop()

    def refresh(self):
        sections = self._collect(False, False)
        for position, section in enumerate(sections):
            check = self._checks.get(section.key)
            if check is None:
                check = self._checks[section.key] = QCheckBox()
                self._grid.addWidget(check, position // 3, position % 3)
            available = section.collected_at is not None
            if available and not check.isEnabled() or not check.text():
                check.setChecked(available)  # ticked once, when it first has something
            check.setEnabled(available)
            check.setText(section.title)
            check.setToolTip(f"Checked at {section.collected_at:%H:%M}" if available else "Nothing to include yet")
        if self._grid.indexOf(self.serials) < 0:
            for offset, check in enumerate((self.serials, self.device_notes)):
                position = len(sections) + offset
                self._grid.addWidget(check, position // 3, position % 3)

    def build(self):
        """(title, HTML) of the report as ticked."""
        chosen = [
            section for section in self._collect(self.serials.isChecked(), self.device_notes.isChecked())
            if section.collected_at is not None and self._checks[section.key].isChecked()
        ]
        site, engineer = self.site.text().strip(), self.engineer.text().strip()
        html = site_report.build_html(site, engineer, self.notes.toPlainText(), chosen, APP_VERSION)
        return f"Network report: {site}" if site else "Network report", html

    def save(self, kind):
        self.refresh()
        folder = self._settings.value("report_folder", "", type=str)
        if not os.path.isdir(folder):
            folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Site Report", os.path.join(folder, site_report.file_name(self.site.text(), kind)),
            "PDF (*.pdf)" if kind == "pdf" else "HTML page (*.html)",
        )
        if not path:
            return
        self._settings.setValue("report_folder", os.path.dirname(path))
        self._settings.setValue("report_engineer", self.engineer.text().strip())
        try:
            title, html = self.build()
            data = site_report.to_pdf(html, title) if kind == "pdf" else html.encode("utf-8")
            with open(path, "wb") as handle:
                handle.write(data)
        except OSError as exc:
            QMessageBox.critical(self, "Save Failed", f"Could not save the report:\n{exc}")
            return
        self._show_message(f"Report saved to {path}", 6000)
        reply = QMessageBox.question(self, "Report Saved", "The report has been saved.\n\nOpen it now?")
        if reply == QMessageBox.StandardButton.Yes:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
