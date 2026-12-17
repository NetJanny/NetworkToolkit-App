"""Link & Line Quality card: this PC's link, the path MTU, and a jitter / loss test with a live graph."""

from PyQt6.QtCore import QEvent, QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QGridLayout, QLabel, QLineEdit, QPushButton, QSizePolicy, QWidget

import adapter_status
import line_quality
import trace_route
from ui import theme
from ui.tool_base import RunTool
from ui.widgets import NoWheelComboBox, ResultTable

DURATIONS = ((30, "30 s"), (120, "2 min"), (300, "5 min"))
_IF_WIFI = 71


def _ms(value):
    if value is None:
        return "–"
    return f"{value:.1f} ms" if value < 10 else f"{value:.0f} ms"


def series_rows(name, series):
    """Rows of the result table for one target."""
    stats = series.stats()
    rows = [(f"{name} ({series.target})", None)]
    if not stats.sent:
        return rows + [("Pings", "none yet")]
    label, color = line_quality.score_label(stats.mos)
    score = f"{stats.mos:.1f} of 4.5, {label[0].lower()}{label[1:]}" if stats.mos is not None else label
    rows += [
        ("Score", (score, color)),
        ("Latency", f"{_ms(stats.average)} average, {_ms(stats.best)} to {_ms(stats.worst)}"
         if stats.average is not None else "–"),
        ("Jitter", (_ms(stats.jitter), "warning") if stats.jitter and stats.jitter >= 30 else _ms(stats.jitter)),
        ("Loss", (f"{stats.loss:.1f}% of {stats.sent}", "error" if stats.loss >= 1 else "warning")
         if stats.loss else f"0% of {stats.sent}"),
    ]
    if stats.longest_gap:
        rows.append(("Longest drop-out", (f"{stats.longest_gap:.1f} s", "warning")))
    return rows


def table_rows(rows):
    """Report rows, (name, (text, colour)), as the result table takes them: (name, text, colour)."""
    return [(name, value[0], value[1]) if isinstance(value, tuple) else (name, value) for name, value in rows]


class LatencyGraph(QWidget):
    """Each target's ping times as a line; lost pings as marks along the top."""

    def __init__(self):
        super().__init__()
        self.series = []
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._fit_to_font()

    def _label_height(self):
        """The strips above and below the plot hold a line of text: as tall as the font, at any Windows text size."""
        return self.fontMetrics().height() + 1

    def _fit_to_font(self):
        labels = 2 * self._label_height()
        self.setMinimumHeight(56 + labels)
        self.setMaximumHeight(84 + labels)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.FontChange:
            self._fit_to_font()

    def set_series(self, series):
        self.series = series
        self.update()

    def paintEvent(self, _event):
        colors = theme.colors()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        line = self._label_height()
        area = QRectF(self.rect()).adjusted(1, line, -1, -line - 1)
        painter.setPen(QPen(QColor(colors["muted"]), 1))
        painter.drawRect(area)
        count = max((len(one.times) for one in self.series), default=0)
        answered = [value for one in self.series for value in one.times if value is not None]
        top = max(max(answered, default=1.0) * 1.15, 1.0)
        painter.drawText(QRectF(area.left() + 4, 0, 200, line), Qt.AlignmentFlag.AlignLeft, f"{top:.0f} ms")
        painter.drawText(QRectF(area.left() + 4, area.bottom() + 1, 200, line), Qt.AlignmentFlag.AlignLeft, "0 ms")
        line_colors = theme.series_colors(len(self.series))
        x_step = area.width() / max(1, count - 1)
        for one, color in zip(self.series, line_colors):
            path, drawing = QPainterPath(), False
            for index, value in enumerate(one.times):
                x = area.left() + index * x_step
                if value is None:
                    painter.setPen(QPen(QColor(colors["error"]), 2))
                    painter.drawLine(QPointF(x, area.top()), QPointF(x, area.top() + 6))
                    drawing = False
                    continue
                point = QPointF(x, area.bottom() - value / top * area.height())
                if drawing:
                    path.lineTo(point)
                else:
                    path.moveTo(point)
                    drawing = True
            painter.setPen(QPen(QColor(color), 1.5))
            painter.drawPath(path)
        x = area.right()
        for one, color in reversed(list(zip(self.series, line_colors))):
            width = painter.fontMetrics().horizontalAdvance(one.target) + 8
            x -= width
            painter.setPen(QColor(color))
            painter.drawText(QRectF(x, area.bottom() + 1, width, line), Qt.AlignmentFlag.AlignLeft, one.target)
        painter.end()


class LineQualityTool(RunTool):
    def __init__(self, mono_font, show_message, settings):
        super().__init__("Test Line Quality", show_message)
        self._settings = settings
        self._stage = ""
        self._adapters = {}  # index -> adapter_status.RawAdapter
        self._results = {}  # "link" / "mtu" / "line" -> rows, for the site report
        self._latest = None
        self._names = []  # of the targets of the line test, as "Router" / "Internet"
        self._line_rows = []

        self.adapter_combo = NoWheelComboBox()
        self.adapter_combo.setMinimumHeight(30)
        self.target = QLineEdit(settings.value("line_quality_target", line_quality.INTERNET_TARGET, type=str))
        self.target.setMinimumHeight(30)
        self.target.setPlaceholderText("Internet host")
        self.target.setToolTip("Pinged along with the router, and used to find the MTU")
        self.duration = NoWheelComboBox()
        self.duration.setMinimumHeight(30)
        for seconds, text in DURATIONS:
            self.duration.addItem(text, seconds)
        self.duration.setCurrentIndex(max(0, self.duration.findData(settings.value("line_quality_seconds", 30,
                                                                                    type=int))))
        self.link_button = QPushButton("Check Link")
        self.mtu_button = QPushButton("Find MTU")
        for button, handler in ((self.link_button, self.check_link), (self.mtu_button, self.find_mtu)):
            button.setMinimumHeight(30)
            button.clicked.connect(handler)

        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.addWidget(QLabel("Adapter"), 0, 0)
        grid.addWidget(self.adapter_combo, 0, 1)
        grid.addWidget(QLabel("Internet host"), 0, 2)
        grid.addWidget(self.target, 0, 3)
        grid.setColumnStretch(1, 2)
        grid.setColumnStretch(3, 1)
        self.body.addLayout(grid)
        self.controls.insertWidget(1, self.duration)
        self.controls.insertWidget(2, self.link_button)
        self.controls.insertWidget(3, self.mtu_button)
        self.body.addLayout(self.controls)
        self.graph = LatencyGraph()
        self.graph.hide()
        self.body.addWidget(self.graph)
        self.result = ResultTable(mono_font, "Check Link looks at this PC's own connection. Find MTU finds the largest "
                                             "packet that gets through. Test Line Quality pings the router and the "
                                             "internet to measure delay, jitter and loss.", wrap=True)
        self.result.copied.connect(show_message)
        self.body.addWidget(self.result, 1)

    # -- adapters ----------------------------------------------------------------

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self._fill_adapters()

    def _fill_adapters(self):
        try:
            found = [adapter for adapter in adapter_status.read_adapters() if adapter.up and adapter.addresses]
        except OSError:
            found = []
        found.sort(key=lambda adapter: (not adapter.gateway, adapter.name))
        chosen = self.adapter_combo.currentData()
        self._adapters = {adapter.index: adapter for adapter in found}
        self.adapter_combo.clear()
        for adapter in found:
            self.adapter_combo.addItem(f"{adapter.name}  ({adapter.addresses[0][0]})", adapter.index)
        self.adapter_combo.setCurrentIndex(max(0, self.adapter_combo.findData(chosen)) if found else -1)

    def _adapter(self):
        adapter = self._adapters.get(self.adapter_combo.currentData())
        if adapter is None:
            self._fill_adapters()
            self.result.set_message("No connected network adapter found.", "error")
        return adapter

    # -- running -----------------------------------------------------------------

    def _run(self, stage, job, message):
        self._stage = stage
        for widget in (self.link_button, self.mtu_button, self.adapter_combo, self.target, self.duration):
            widget.setEnabled(False)
        self.result.set_message(message)
        self.run_job(job)

    def check_link(self):
        adapter = self._adapter()
        if adapter is None or self.busy():
            return
        wireless = adapter.if_type == _IF_WIFI

        def job(worker):
            before = line_quality.read_link_counters(adapter.index)
            settings = line_quality.read_link_settings(adapter.index)
            waited = 0.0
            while waited < line_quality.LINK_WATCH_SECONDS and not worker.stopped():
                worker.msleep(250)
                waited += 0.25
            after = line_quality.read_link_counters(adapter.index)
            if before is None or after is None:
                raise OSError(f"{adapter.name} has gone")
            worker.item.emit(line_quality.link_report(wireless, settings, before, after, waited))

        self.graph.hide()
        self.result.clear_rows()
        self._run("link", job, f"Watching {adapter.name}'s error counters for {line_quality.LINK_WATCH_SECONDS} "
                               "seconds…")

    def find_mtu(self):
        adapter = self._adapter()
        if adapter is None or self.busy():
            return
        target = self.target.text().strip() or adapter.gateway
        if not target:
            self.result.set_message("Enter an internet host to test.", "error")
            return
        self._settings.setValue("line_quality_target", self.target.text().strip())

        def job(worker):
            address = trace_route.resolve(target)
            size = line_quality.find_mtu(address, worker.stopped)
            worker.item.emit((target, size))

        self.graph.hide()
        self.result.clear_rows()
        self._run("mtu", job, f"Sending ever larger packets to {target}…")

    def start(self):
        adapter = self._adapter()
        if adapter is None:
            return
        host = self.target.text().strip()
        targets = [(name, address) for name, address in (("Router", adapter.gateway), ("Internet", host)) if address]
        if len({address for _, address in targets}) < len(targets):
            targets = targets[:1]
        if not targets:
            self.result.set_message("This adapter has no router: enter a host to test.", "error")
            return
        self._settings.setValue("line_quality_target", host)
        seconds = self.duration.currentData()
        self._settings.setValue("line_quality_seconds", seconds)
        self._names = [name for name, _ in targets]

        def job(worker):
            addresses = [trace_route.resolve(address) for _, address in targets]
            line_quality.measure(addresses, seconds, worker.item.emit, worker.stopped)

        self._latest = None
        self.graph.set_series([])
        self.graph.show()
        self.result.clear_rows()
        self._run("line", job, f"Pinging {' and '.join(address for _, address in targets)} for "
                               f"{self.duration.currentText()}…")

    def on_item(self, item):
        if self._stage == "link":
            rows = [*item.rows, *(("Finding", (text, color)) for color, text in item.findings)]
            self.result.set_rows(table_rows(rows))
            color, text = item.findings[0]
            self.result.set_message(text, color)
            self._results["link"] = rows
        elif self._stage == "mtu":
            target, size = item
            findings = line_quality.mtu_findings(size, target)
            rows = [("Target", target),
                    ("Largest packet", f"{size + line_quality.IP_ICMP_HEADERS} bytes" if size else "–"),
                    ("Largest ping data", f"{size} bytes" if size else "–")]
            self.result.set_rows(rows)
            self.result.set_message(findings[0][1], findings[0][0])
            self._results["mtu"] = rows + [("Finding", (findings[0][1], findings[0][0]))]
        else:
            self._latest = item
            self.graph.set_series(item)
            self._line_rows = [row for name, series in zip(self._names, item) for row in series_rows(name, series)]
            self.result.set_rows(table_rows(self._line_rows))

    def on_done(self, error, stopped):
        stage, self._stage = self._stage, ""
        for widget in (self.link_button, self.mtu_button, self.adapter_combo, self.target, self.duration):
            widget.setEnabled(True)
        if error:
            self.result.set_message(f"Stopped: {error}", "error")
            return
        if stage == "line" and self._latest:
            stats = dict(zip(self._names, (series.stats() for series in self._latest)))
            color, text = line_quality.verdict(stats.get("Router"), stats.get("Internet"))
            if stopped:
                text = f"Stopped early. {text}"
            self.result.set_message(text, color)
            self._results["line"] = self._line_rows + [("Finding", (text, color))]
        elif stopped:
            self.result.set_message("Stopped.")

    def report_rows(self):
        """(name, value) rows for the site report: whichever checks were run."""
        titles = {"link": "This PC's link", "mtu": "Largest packet (MTU)", "line": "Line quality"}
        rows = []
        for key, title in titles.items():
            if key in self._results:
                rows += [(title, None), *self._results[key]]
        return rows

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "graph"):
            self.graph.update()

    def shutdown(self):
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
