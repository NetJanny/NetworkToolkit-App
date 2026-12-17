"""A spinning mark on each tab where something is running, so it shows from any other tab.

The window says what is running where (activity()); this keeps the tab icons and tooltips in step:
a spinner on a busy tab that isn't the one shown, and the work named in the tab's tooltip.
"""

from PyQt6.QtCore import QObject, QRectF, Qt, QTimer
from PyQt6.QtGui import QColor, QIcon, QPainter, QPen, QPixmap

from ui import theme

FRAMES = 12
SPIN_MS = 90
CHECK_EVERY = 5  # frames between asking what is running (about every half second)


def spinner_frames(color, frames=FRAMES):
    """QIcons of a three-quarter ring, turned a little further in each."""
    icons = []
    for frame in range(frames):
        pixmap = QPixmap(32, 32)
        pixmap.setDevicePixelRatio(2.0)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        faint = QColor(color)
        faint.setAlpha(60)
        painter.setPen(QPen(faint, 2))
        painter.drawEllipse(QRectF(2.5, 2.5, 11, 11))
        pen = QPen(QColor(color), 2)
        pen.setCapStyle(Qt.PenCapStyle.RoundCap)
        painter.setPen(pen)
        painter.drawArc(QRectF(2.5, 2.5, 11, 11), int(-frame * 360 / frames * 16), 100 * 16)
        painter.end()
        icons.append(QIcon(pixmap))
    return icons


class TabActivity(QObject):
    def __init__(self, tabs, activity, base_tips):
        """activity() -> {tab page: [what is running there]}; base_tips: {index: tooltip when idle}."""
        super().__init__(tabs)
        self._tabs = tabs
        self._activity = activity
        self._base_tips = base_tips
        self._frames = []
        self._color = None
        self._frame = 0
        self._busy = {}  # page -> [what]
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(SPIN_MS)
        tabs.currentChanged.connect(lambda _index: self._paint())

    def busy(self):
        return dict(self._busy)

    def _tick(self):
        if self._frame % CHECK_EVERY == 0:
            try:
                found = {page: list(what) for page, what in self._activity().items() if what}
            except RuntimeError:  # a widget went away while closing
                found = {}
            if found != self._busy:
                self._busy = found
                self._tips()
        self._frame += 1
        self._paint()

    def _tips(self):
        for index in range(self._tabs.count()):
            what = self._busy.get(self._tabs.widget(index))
            tip = self._base_tips.get(index, "")
            self._tabs.setTabToolTip(index, f"{tip}\nRunning: {', '.join(what)}".strip() if what else tip)

    def _paint(self):
        color = theme.colors()["accent"]
        if color != self._color:
            self._color, self._frames = color, spinner_frames(color)
        icon = self._frames[self._frame % FRAMES]
        current = self._tabs.currentIndex()
        for index in range(self._tabs.count()):
            spinning = index != current and self._tabs.widget(index) in self._busy
            if spinning:
                self._tabs.setTabIcon(index, icon)
            elif not self._tabs.tabIcon(index).isNull():
                self._tabs.setTabIcon(index, QIcon())
