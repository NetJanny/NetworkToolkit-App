"""Small line-art icons drawn with QPainter (no image files to ship).

Each icon is drawn on a 16x16 logical grid at 2x resolution so it stays sharp on
high-DPI screens. `color` defaults to the current theme's text colour, so icons have
the same contrast as text; they must be rebuilt when the theme changes.
"""

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPalette, QPen, QPixmap
from PyQt6.QtWidgets import QApplication


def _canvas(color, width=1.5):
    pixmap = QPixmap(32, 32)
    pixmap.setDevicePixelRatio(2.0)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    pen = QPen(QColor(color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(Qt.BrushStyle.NoBrush)
    return pixmap, painter


def _globe(p):
    p.drawEllipse(QRectF(2, 2, 12, 12))
    p.drawEllipse(QRectF(5.2, 2, 5.6, 12))
    p.drawLine(QPointF(2.3, 8), QPointF(13.7, 8))


def _terminal(p):
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 11), 2, 2)
    p.drawPolyline([QPointF(4.5, 6), QPointF(6.8, 8), QPointF(4.5, 10)])
    p.drawLine(QPointF(8.5, 10.2), QPointF(11.5, 10.2))


def _pulse(p):
    p.drawPolyline([
        QPointF(1, 8.5), QPointF(4, 8.5), QPointF(6, 3.5), QPointF(9, 13),
        QPointF(11, 6.5), QPointF(12.5, 8.5), QPointF(15, 8.5),
    ])


def _export(p):
    p.drawPolyline([QPointF(2.5, 10), QPointF(2.5, 13.5), QPointF(13.5, 13.5), QPointF(13.5, 10)])
    p.drawLine(QPointF(8, 2), QPointF(8, 10))
    p.drawPolyline([QPointF(5, 7), QPointF(8, 10), QPointF(11, 7)])


def _pin(p):
    p.drawRoundedRect(QRectF(5, 1.5, 6, 3), 1, 1)
    p.drawPolyline([QPointF(6.2, 4.5), QPointF(5, 9), QPointF(11, 9), QPointF(9.8, 4.5)])
    p.drawLine(QPointF(8, 9), QPointF(8, 14.5))


def _desktop(p):
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 8.5), 1.5, 1.5)
    p.drawLine(QPointF(8, 11), QPointF(8, 13.5))
    p.drawLine(QPointF(5, 13.5), QPointF(11, 13.5))


def _folder(p):
    p.drawPolyline([
        QPointF(1.5, 4), QPointF(1.5, 13), QPointF(14.5, 13), QPointF(14.5, 5.5),
        QPointF(7.5, 5.5), QPointF(6, 3.5), QPointF(2, 3.5), QPointF(1.5, 4),
    ])


def _copy(p):
    p.drawRoundedRect(QRectF(5, 5, 9, 9.5), 1.5, 1.5)
    p.drawPolyline([QPointF(3.5, 11), QPointF(2, 11), QPointF(2, 1.8), QPointF(10.5, 1.8), QPointF(10.5, 3.5)])


def _ping(p):
    p.drawEllipse(QRectF(6.5, 6.5, 3, 3))
    p.drawArc(QRectF(3.5, 3.5, 9, 9), 30 * 16, 120 * 16)
    p.drawArc(QRectF(3.5, 3.5, 9, 9), 210 * 16, 120 * 16)
    p.drawArc(QRectF(0.8, 0.8, 14.4, 14.4), 35 * 16, 110 * 16)
    p.drawArc(QRectF(0.8, 0.8, 14.4, 14.4), 215 * 16, 110 * 16)


def _ports(p):
    p.drawRoundedRect(QRectF(1.5, 4, 13, 8), 1.5, 1.5)
    for x in (4.5, 8, 11.5):
        p.drawLine(QPointF(x, 7), QPointF(x, 9))


def _camera(p):
    """Bullet camera on a wall bracket."""
    p.drawRoundedRect(QRectF(4.5, 4, 10, 5.5), 1.5, 1.5)
    p.drawEllipse(QRectF(11, 5.7, 2, 2))
    p.drawPolyline([QPointF(8, 9.5), QPointF(6, 12.5), QPointF(1.5, 12.5)])
    p.drawLine(QPointF(1.5, 10), QPointF(1.5, 14.5))


def _ptz(p):
    """Speed dome with turn arrows."""
    p.drawLine(QPointF(4.5, 2), QPointF(11.5, 2))
    p.drawLine(QPointF(8, 2), QPointF(8, 4.2))
    p.drawEllipse(QRectF(4.2, 4.2, 7.6, 7.6))
    p.drawEllipse(QRectF(6.7, 7, 2.6, 2.6))
    p.drawPolyline([QPointF(2.5, 10.5), QPointF(1, 12.5), QPointF(3.4, 13.2)])
    p.drawPolyline([QPointF(13.5, 10.5), QPointF(15, 12.5), QPointF(12.6, 13.2)])


def _anpr(p):
    """Number plate."""
    p.drawRoundedRect(QRectF(1, 4, 14, 8), 1.5, 1.5)
    p.drawPolyline([QPointF(3.2, 10), QPointF(4.8, 6), QPointF(6.4, 10)])
    p.drawLine(QPointF(3.9, 8.7), QPointF(5.7, 8.7))
    p.drawLine(QPointF(8.8, 6), QPointF(8.8, 10))
    p.drawPolyline([QPointF(11, 6), QPointF(13, 6), QPointF(11.8, 10)])


def _recorder(p):
    """Recorder: a flat box with a disk light and slots."""
    p.drawRoundedRect(QRectF(1.5, 4.5, 13, 7), 1.2, 1.2)
    p.drawEllipse(QRectF(3.6, 7, 2, 2))
    p.drawLine(QPointF(8, 8), QPointF(12.3, 8))
    p.drawLine(QPointF(4, 11.5), QPointF(4, 13))
    p.drawLine(QPointF(12, 11.5), QPointF(12, 13))


def _switch(p):
    """Two arrows passing, as on network diagrams."""
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 11), 2, 2)
    p.drawLine(QPointF(4, 6.2), QPointF(12, 6.2))
    p.drawPolyline([QPointF(10.2, 4.6), QPointF(12, 6.2), QPointF(10.2, 7.8)])
    p.drawLine(QPointF(4, 10), QPointF(12, 10))
    p.drawPolyline([QPointF(5.8, 8.4), QPointF(4, 10), QPointF(5.8, 11.6)])


def _intercom(p):
    p.drawRoundedRect(QRectF(4, 1.5, 8, 13), 1.5, 1.5)
    p.drawEllipse(QRectF(6.4, 3.6, 3.2, 3.2))
    p.drawLine(QPointF(6.5, 9), QPointF(9.5, 9))
    p.drawEllipse(QRectF(7.3, 11, 1.4, 1.4))


def _access(p):
    """Padlock."""
    p.drawRoundedRect(QRectF(3, 7, 10, 7), 1.5, 1.5)
    p.drawArc(QRectF(5, 2, 6, 8), 0, 180 * 16)
    p.drawLine(QPointF(5, 6), QPointF(5, 7))
    p.drawLine(QPointF(11, 6), QPointF(11, 7))
    p.drawLine(QPointF(8, 9.6), QPointF(8, 11.4))


def _thermal(p):
    """Thermometer."""
    p.drawEllipse(QRectF(5.5, 9, 5, 5))
    p.drawPolyline([QPointF(6.5, 9.4), QPointF(6.5, 2.8), QPointF(9.5, 2.8), QPointF(9.5, 9.4)])
    p.drawLine(QPointF(8, 6), QPointF(8, 11))
    for y in (4, 6.5):
        p.drawLine(QPointF(11.5, y), QPointF(13, y))


def _hub(p):
    p.drawEllipse(QRectF(6, 6, 4, 4))
    for x, y in ((2.5, 3), (13.5, 3), (2.5, 13), (13.5, 13)):
        p.drawLine(QPointF(8 + (x - 8) * 0.36, 8 + (y - 8) * 0.36), QPointF(x, y))


def _unknown(p):
    p.drawEllipse(QRectF(2, 2, 12, 12))
    p.drawArc(QRectF(6, 4.4, 4, 4), -60 * 16, 240 * 16)
    p.drawLine(QPointF(8, 8.6), QPointF(8, 9.4))
    p.drawPoint(QPointF(8, 11.6))


def _key(p):
    p.drawEllipse(QRectF(1.5, 5, 6, 6))
    p.drawPolyline([QPointF(7.5, 8), QPointF(14.5, 8), QPointF(14.5, 11)])
    p.drawLine(QPointF(11.5, 8), QPointF(11.5, 10.3))


def _clock(p):
    p.drawEllipse(QRectF(2, 2, 12, 12))
    p.drawPolyline([QPointF(8, 4.8), QPointF(8, 8), QPointF(10.4, 9.6)])


def _restart(p):
    p.drawArc(QRectF(2.5, 2.5, 11, 11), 60 * 16, -300 * 16)
    p.drawPolyline([QPointF(7.2, 1), QPointF(5.2, 3.4), QPointF(8, 5)])


def _reset(p):
    _restart(p)
    p.drawLine(QPointF(6.2, 6.2), QPointF(9.8, 9.8))
    p.drawLine(QPointF(9.8, 6.2), QPointF(6.2, 9.8))


def _play(p):
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 11), 2, 2)
    p.drawPolygon([QPointF(6.5, 5.5), QPointF(6.5, 10.5), QPointF(10.5, 8)])


def _picture(p):
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 11), 2, 2)
    p.drawEllipse(QRectF(4, 5, 2, 2))
    p.drawPolyline([QPointF(2.5, 12), QPointF(6, 9), QPointF(8, 10.5), QPointF(11, 7), QPointF(14, 10)])


def _eye(p):
    p.drawArc(QRectF(1, 3.8, 14, 13), 35 * 16, 110 * 16)
    p.drawArc(QRectF(1, -0.8, 14, 13), 215 * 16, 110 * 16)
    p.drawEllipse(QRectF(6, 6, 4, 4))


def _status(p):
    """A small panel listing two connections, each with a status light."""
    p.drawRoundedRect(QRectF(1.5, 2.5, 13, 11), 2, 2)
    for y in (6, 10):
        p.drawEllipse(QRectF(4, y - 0.9, 1.8, 1.8))
        p.drawLine(QPointF(7.5, y), QPointF(12, y))


def _adapter(p):
    """A network socket (RJ45), for this PC's IP address."""
    p.drawPolygon([QPointF(2, 3.5), QPointF(14, 3.5), QPointF(14, 11), QPointF(10.5, 11), QPointF(10.5, 13.5),
                   QPointF(5.5, 13.5), QPointF(5.5, 11), QPointF(2, 11)])
    for x in (5, 7, 9, 11):
        p.drawLine(QPointF(x, 5.8), QPointF(x, 7.4))


_SHAPES = {
    "status": _status,
    "adapter": _adapter,
    "globe": _globe,
    "terminal": _terminal,
    "monitor": _pulse,
    "export": _export,
    "pin": _pin,
    "desktop": _desktop,
    "folder": _folder,
    "copy": _copy,
    "ping": _ping,
    "ports": _ports,
    "camera": _camera,
    "ptz": _ptz,
    "anpr": _anpr,
    "recorder": _recorder,
    "switch": _switch,
    "intercom": _intercom,
    "access": _access,
    "thermal": _thermal,
    "hub": _hub,
    "unknown": _unknown,
    "key": _key,
    "clock": _clock,
    "restart": _restart,
    "reset": _reset,
    "play": _play,
    "picture": _picture,
    "eye": _eye,
}


def pixmap(name, color=None):
    if color is None:
        color = QApplication.palette().color(QPalette.ColorRole.WindowText)
    pix, painter = _canvas(color)
    _SHAPES[name](painter)
    painter.end()
    return pix


def icon(name, color=None, checked_color=None):
    """QIcon for `name`; optionally a different colour for the checked (On) state."""
    result = QIcon(pixmap(name, color))
    if checked_color:
        result.addPixmap(pixmap(name, checked_color), QIcon.Mode.Normal, QIcon.State.On)
    return result


def badge(letter, color):
    """A white letter on a coloured tile."""
    pix, painter = _canvas("white")
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor(color))
    painter.drawRoundedRect(QRectF(1, 1, 14, 14), 3.5, 3.5)
    painter.setPen(QColor("white"))
    font = painter.font()
    font.setPixelSize(10)
    font.setBold(True)
    painter.setFont(font)
    painter.drawText(QRectF(1, 1, 14, 14), Qt.AlignmentFlag.AlignCenter, letter)
    painter.end()
    # The same picture for selected rows, which would otherwise be tinted.
    result = QIcon(pix)
    result.addPixmap(pix, QIcon.Mode.Selected)
    return result
