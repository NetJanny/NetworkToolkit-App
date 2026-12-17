"""A small live line graph: the last few minutes of one or more values, newest on the right."""

from collections import deque

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import QSizePolicy, QWidget

from ui import theme


class LiveGraph(QWidget):
    def __init__(self, title, series, unit="", points=300, fmt=None, floor=0.0, top=None):
        """series: [(name, theme colour name or "#rrggbb")]. fmt(value) -> text for the legend.
        floor: the value at the bottom (-100 for dBm); top: a fixed top (100 for %), else it grows to fit."""
        super().__init__()
        self._floor = floor
        self._top = top
        self._title = title
        self._series = series
        self._unit = unit
        self._fmt = fmt or (lambda value: f"{value:.0f}")
        self._values = [deque(maxlen=points) for _ in series]
        self._points = points
        self.setMinimumSize(220, 96)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def clear(self):
        for values in self._values:
            values.clear()
        self.update()

    def add(self, *values):
        for store, value in zip(self._values, values):
            store.append(None if value is None else max(0.0, float(value) - self._floor))
        self.update()

    def latest(self):
        return [values[-1] if values and values[-1] is not None else None for values in self._values]

    def _color(self, name):
        return QColor(name if name.startswith("#") else theme.colors().get(name, name))

    def paintEvent(self, _event):
        colors = theme.colors()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        painter.setPen(QPen(QColor(colors["border"])))
        painter.setBrush(QColor(colors["surface"]))
        painter.drawRoundedRect(rect, 6, 6)

        metrics = painter.fontMetrics()
        line = metrics.height()
        painter.setPen(QColor(colors["text"]))
        painter.drawText(QRectF(8, 4, self.width() - 16, line), Qt.AlignmentFlag.AlignLeft, self._title)
        # Legend: each series with its latest value, on the right of the title.
        x = self.width() - 8
        for (name, color), value in reversed(list(zip(self._series, self.latest()))):
            shown = "–" if value is None else self._fmt(value + self._floor)
            text = f"{name} {shown}{self._unit}"
            width = metrics.horizontalAdvance(text)
            x -= width
            painter.setPen(self._color(color))
            painter.drawText(QRectF(x, 4, width, line), Qt.AlignmentFlag.AlignLeft, text)
            x -= 14

        plot = QRectF(8, line + 10, self.width() - 16, self.height() - line - 18)
        if plot.height() < 10:
            return
        top = max((max((v for v in values if v is not None), default=0.0) for values in self._values), default=0.0)
        scale = (self._top - self._floor) if self._top is not None else _nice(top)
        painter.setPen(QPen(QColor(colors["border"]), 1, Qt.PenStyle.DashLine))
        painter.drawLine(QPointF(plot.left(), plot.top()), QPointF(plot.right(), plot.top()))
        painter.drawLine(QPointF(plot.left(), plot.bottom()), QPointF(plot.right(), plot.bottom()))
        painter.setPen(QColor(colors["muted"]))
        painter.drawText(QRectF(plot.left() + 2, plot.top() + 1, plot.width(), line), Qt.AlignmentFlag.AlignLeft,
                         f"{self._fmt(scale + self._floor)}{self._unit}")
        step = plot.width() / max(1, self._points - 1)
        for (name, color), values in zip(self._series, self._values):
            if len(values) < 2:
                continue
            path = QPainterPath()
            start = plot.right() - step * (len(values) - 1)
            gap = True  # None leaves a gap, e.g. while disconnected
            for index, value in enumerate(values):
                if value is None:
                    gap = True
                    continue
                point = QPointF(start + index * step, plot.bottom() - plot.height() * min(value / scale, 1.0))
                path.moveTo(point) if gap else path.lineTo(point)
                gap = False
            painter.setPen(QPen(self._color(color), 1.6))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)


def _nice(value):
    """A round number at or above value, for the top of the scale."""
    if value <= 1:
        return 1.0
    magnitude = 10 ** (len(str(int(value))) - 1)
    for step in (1, 2, 5, 10):
        if value <= step * magnitude:
            return float(step * magnitude)
    return float(10 * magnitude)


def bits_text(bits):
    """1234567 -> '1.2 Mb/s'."""
    for size, unit in ((1e9, "Gb/s"), (1e6, "Mb/s"), (1e3, "kb/s")):
        if bits >= size:
            return f"{bits / size:.1f} {unit}"
    return f"{bits:.0f} b/s"


def bytes_text(count):
    for size, unit in ((1 << 30, "GB"), (1 << 20, "MB"), (1 << 10, "KB")):
        if count >= size:
            return f"{count / size:.1f} {unit}"
    return f"{count:.0f} B"
