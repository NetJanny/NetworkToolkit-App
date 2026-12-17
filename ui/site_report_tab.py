"""The Site Report tab: what goes in the report and how it looks on the left, its pages as they will print on the right.

The preview prints the same QTextDocument onto the same page layout as the PDF (see site_report.to_pdf),
so what is shown is what is saved.
"""

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtPrintSupport import QPrinter, QPrintPreviewWidget
from PyQt6.QtWidgets import (
    QGraphicsView,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

import diagnostics
import site_report
from ui import help_text, report_data, theme
from ui.site_report_tool import SiteReportTool
from ui.widgets import add_card_help

log = diagnostics.logger(__name__)


class SiteReportTabMixin:
    def _build_site_report_tab(self):
        """Fills self.site_report_page. Needs the other tabs' tools, which the report reads from."""
        outer = QHBoxLayout(self.site_report_page)
        outer.setContentsMargins(14, 14, 14, 14)
        outer.setSpacing(14)

        # ---- Left: the report's details, then its look ----
        scroll = self.report_scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        column = QWidget()
        scroll.setWidget(column)
        column_layout = QVBoxLayout(column)
        column_layout.setContentsMargins(0, 0, 4, 0)
        column_layout.setSpacing(10)

        details = QGroupBox("This Report")
        add_card_help(details, help_text.REPORT_DETAILS)
        details_layout = QVBoxLayout(details)
        details_layout.setContentsMargins(8, 8, 8, 8)
        self.site_report_tool = SiteReportTool(
            self.settings, self._set_tools_message,
            lambda serials, notes: report_data.collect(self, serials, notes),
        )
        details_layout.addWidget(self.site_report_tool)
        column_layout.addWidget(details)
        column_layout.addWidget(self._build_report_look_card(self._make_settings_section_card))
        column_layout.addStretch(1)
        scroll.setMinimumWidth(column.minimumSizeHint().width() + scroll.verticalScrollBar().sizeHint().width() + 8)
        outer.addWidget(scroll, 2)

        # ---- Right: the pages ----
        preview_box = QGroupBox("Preview")
        add_card_help(preview_box, help_text.REPORT_PREVIEW)
        preview_layout = QVBoxLayout(preview_box)
        preview_layout.setContentsMargins(8, 8, 8, 8)
        preview_layout.setSpacing(8)

        bar = QHBoxLayout()
        bar.setSpacing(8)
        self.report_page_label = QLabel()
        self.report_page_label.setObjectName("mutedLabel")
        bar.addWidget(self.report_page_label)
        bar.addStretch(1)
        self.report_zoom_buttons = {}
        for key, text, tip in (("width", "Fit Width", "Pages as wide as the preview"),
                               ("page", "Whole Page", "One whole page at a time")):
            button = QPushButton(text)
            button.setMinimumHeight(28)
            theme.mark_toggle(button)
            button.setToolTip(tip)
            button.clicked.connect(lambda _=False, mode=key: self._set_report_zoom(mode))
            self.report_zoom_buttons[key] = button
            bar.addWidget(button)
        preview_layout.addLayout(bar)

        # PDF output: identical to QPdfWriter, and needs no printer installed.
        self._report_printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        self._report_printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
        self.report_preview = QPrintPreviewWidget(self._report_printer)
        self.report_preview.paintRequested.connect(self._paint_report_preview)
        self.report_preview.previewChanged.connect(self._show_report_page_count)
        # Fit Width and Whole Page never need sideways scrolling, but Qt's fit leaves the pages a pixel wider than
        # the view: without this, a needless horizontal scroll bar appears once there is a vertical one.
        self.report_preview.findChild(QGraphicsView).setHorizontalScrollBarPolicy(
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        preview_layout.addWidget(self.report_preview, 1)
        outer.addWidget(preview_box, 3)

        self._report_html = None  # what the preview shows: (page size, orientation, HTML)
        self._report_document = None
        self._report_preview_timer = QTimer(self)
        self._report_preview_timer.setSingleShot(True)
        self._report_preview_timer.setInterval(400)  # let typing settle
        self._report_preview_timer.timeout.connect(self._update_report_preview)
        self.site_report_tool.changed.connect(self.schedule_report_preview)
        self._set_report_zoom(self.settings.value("report_preview_zoom", "width", type=str))

    def schedule_report_preview(self):
        """Called when anything the report shows may have changed (also from the Look And Saving settings)."""
        if hasattr(self, "_report_preview_timer"):
            self._report_preview_timer.start()

    def _update_report_preview(self):
        if not self.site_report_page.isVisible():
            return  # brought up to date when the tab is shown (SiteReportTool.showEvent)
        try:
            _title, html = self.site_report_tool.build()
        except Exception:  # never let a preview problem take the tab down
            log.exception("Could not build the site report preview")
            return
        key = (*self.site_report_tool.page_settings(), html)
        if key == self._report_html:
            return
        self._report_html = key
        self._report_document = site_report.text_document(html)
        self._report_printer.setPageLayout(site_report.page_layout(*key[:2]))
        # Stay where the reader was: QPrintPreviewWidget re-centres its pages after an update.
        bar = self.report_preview.findChild(QGraphicsView).verticalScrollBar()
        position = bar.value()
        self.report_preview.updatePreview()
        bar.setValue(min(position, bar.maximum()))

    def _paint_report_preview(self, printer):
        if self._report_document is not None:
            self._report_document.print(printer)

    def _show_report_page_count(self):
        count = self.report_preview.pageCount()
        self.report_page_label.setText(f"{count} page{'s' if count != 1 else ''}"
                                       f", {self._report_html[0]} {self._report_html[1]}" if self._report_html else "")

    def _set_report_zoom(self, mode):
        mode = mode if mode in self.report_zoom_buttons else "width"
        self.settings.setValue("report_preview_zoom", mode)
        for key, button in self.report_zoom_buttons.items():
            button.setChecked(key == mode)
        if mode == "page":
            self.report_preview.setZoomMode(QPrintPreviewWidget.ZoomMode.FitInView)
        else:
            self.report_preview.setZoomMode(QPrintPreviewWidget.ZoomMode.FitToWidth)
