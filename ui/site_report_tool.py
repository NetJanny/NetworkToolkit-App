"""The Site Report tab's controls: what goes in the report, and saving it as one HTML or PDF file."""

import os

from PyQt6.QtCore import QStandardPaths, QTimer, QUrl, pyqtSignal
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

import app_paths
import app_settings
import diagnostics
import site_report
from ui import theme
from version import APP_VERSION

log = diagnostics.logger(__name__)


def report_style(settings):
    """The look chosen in Settings > Site Report."""
    try:
        with open(app_paths.REPORT_LOGO_PATH, "rb") as handle:
            logo = handle.read()
    except OSError:
        logo = b""
    get = lambda key: app_settings.get(settings, key)  # noqa: E731
    return site_report.Style(
        company=get("report_company"),
        footer=get("report_footer"),
        heading_color=get("report_heading_color"),
        date_format=app_settings.DATE_FORMATS[get("report_date_format")][1],
        logo_png=logo,
    )


class SiteReportTool(QWidget):
    changed = pyqtSignal()  # something that could change the report: for the preview
    COLUMNS = 2  # of tick boxes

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
        self.notes.setMinimumHeight(90)
        layout.addWidget(self.notes, 1)
        for edit in (self.site, self.engineer):
            edit.textChanged.connect(self.changed)
        self.notes.textChanged.connect(self.changed)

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
        self.serials.setChecked(app_settings.get(settings, "report_serials"))
        self.device_notes = QCheckBox("Net Scan notes")
        self.device_notes.setToolTip("Add your own notes from the Net Scan list. Read them through first.")
        self.device_notes.setChecked(app_settings.get(settings, "report_notes"))
        for check in (self.serials, self.device_notes):
            check.toggled.connect(self.changed)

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

    def _ticked_by_default(self, key):
        from ui.report_data import NOT_TICKED_BY_DEFAULT

        chosen = app_settings.get(self._settings, "report_sections")
        if chosen == "*":
            return key not in NOT_TICKED_BY_DEFAULT
        return key in chosen.split(",")

    def refresh(self):
        sections = self._collect(False, False)
        for position, section in enumerate(sections):
            check = self._checks.get(section.key)
            if check is None:
                check = self._checks[section.key] = QCheckBox()
                check.toggled.connect(self.changed)
                self._grid.addWidget(check, position // self.COLUMNS, position % self.COLUMNS)
            available = section.collected_at is not None
            if available and not check.isEnabled() or not check.text():
                # Ticked once, when it first has something, if Settings says so.
                check.setChecked(available and self._ticked_by_default(section.key))
            check.setEnabled(available)
            check.setText(section.title)
            check.setToolTip(f"Checked at {section.collected_at:%H:%M}" if available else "Nothing to include yet")
        if self._grid.indexOf(self.serials) < 0:
            for offset, check in enumerate((self.serials, self.device_notes)):
                position = len(sections) + offset
                self._grid.addWidget(check, position // self.COLUMNS, position % self.COLUMNS)
        self.changed.emit()  # new results may have come in

    def page_settings(self):
        """(page size, orientation) chosen for the PDF."""
        get = lambda key: app_settings.get(self._settings, key)  # noqa: E731
        return get("report_page_size"), get("report_orientation")

    def build(self):
        """(title, HTML) of the report as ticked."""
        chosen = [
            section for section in self._collect(self.serials.isChecked(), self.device_notes.isChecked())
            if section.collected_at is not None and self._checks[section.key].isChecked()
        ]
        site, engineer = self.site.text().strip(), self.engineer.text().strip()
        html = site_report.build_html(site, engineer, self.notes.toPlainText(), chosen, APP_VERSION,
                                      style=report_style(self._settings))
        return f"Network report: {site}" if site else "Network report", html

    def _start_folder(self):
        for folder in (app_settings.get(self._settings, "report_default_folder"),
                       self._settings.value("report_folder", "", type=str)):
            if folder and os.path.isdir(folder):
                return folder
        return QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)

    def _encode(self, kind, title, html):
        if kind == "html":
            return html.encode("utf-8")
        return site_report.to_pdf(html, title, *self.page_settings())

    def save(self, kind):
        self.refresh()
        pattern = app_settings.get(self._settings, "report_file_pattern")
        name = site_report.file_name(self.site.text(), kind, pattern=pattern, engineer=self.engineer.text())
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Site Report", os.path.join(self._start_folder(), name),
            "PDF (*.pdf)" if kind == "pdf" else "HTML page (*.html)",
        )
        if not path:
            return
        self._settings.setValue("report_folder", os.path.dirname(path))
        self._settings.setValue("report_engineer", self.engineer.text().strip())
        files = [(path, kind)]
        if app_settings.get(self._settings, "report_save_both"):
            other = "html" if kind == "pdf" else "pdf"
            files.append((os.path.splitext(path)[0] + "." + other, other))
        paths = [target for target, _ in files]
        try:
            title, html = self.build()
            for target, target_kind in files:
                data = self._encode(target_kind, title, html)
                with open(target, "wb") as handle:
                    handle.write(data)
        except OSError as exc:
            log.error("Could not save the site report to %s: %s", path, exc)
            QMessageBox.critical(self, "Save Failed", f"Could not save the report:\n{exc}")
            return
        self._show_message(f"Report saved to {' and '.join(paths)}", 6000)
        after = app_settings.get(self._settings, "report_after_save")
        if after == "ask":
            reply = QMessageBox.question(self, "Report Saved", "The report has been saved.\n\nOpen it now?")
            after = "open" if reply == QMessageBox.StandardButton.Yes else "nothing"
        if after == "open":
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))
