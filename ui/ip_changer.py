"""Change IP Address: a small window for this PC's IP settings, opened from the icon beside Network Status
(or from Network Status's Static button). The form and what it does are in ui/ip_tab.py."""

from PyQt6.QtCore import QEvent, QPoint, QRect, Qt, pyqtSignal
from PyQt6.QtGui import QGuiApplication
from PyQt6.QtWidgets import QFrame, QHBoxLayout, QLabel, QLayout, QToolButton, QVBoxLayout, QWidget

from ui import icons, theme

WIDTH = 400
GAP = 8


def place_beside(frame, size, screen):
    """Top-left QPoint for a window of `size` next to the QRect `frame` without covering it: to the left, else
    the right, else below or above; kept on `screen` (a QRect)."""
    top = min(max(frame.top(), screen.top()), screen.bottom() - size.height())
    left = min(max(frame.left(), screen.left()), screen.right() - size.width())
    for x, y in ((frame.left() - GAP - size.width(), top), (frame.right() + GAP, top),
                 (left, frame.bottom() + GAP), (left, frame.top() - GAP - size.height())):
        if screen.contains(QRect(QPoint(x, y), size)):
            return QPoint(x, y)
    return QPoint(frame.left() - GAP - size.width(), top)  # no room anywhere: at least not on top of it


def place_below(anchor, size, screen):
    """Top-left QPoint for a window of `size` hanging below the QRect `anchor`, right edges lined up."""
    x = min(max(anchor.right() + 1 - size.width(), screen.left()), screen.right() + 1 - size.width())
    y = anchor.bottom() + 4
    if y + size.height() > screen.bottom():
        y = max(screen.top(), anchor.top() - 4 - size.height())
    return QPoint(x, y)


class IpButton(QToolButton):
    """The icon beside Network Status that opens the window."""

    def __init__(self):
        super().__init__()
        self.setCheckable(True)
        self.setFixedSize(24, 22)
        self.setAccessibleName("Change IP Address")
        self.setToolTip("<b>Change IP Address</b><p>Give this PC a fixed (static) address, or set it back to "
                        "DHCP.</p>")
        self._draw()

    def _draw(self):
        colors = theme.colors()
        self.setIcon(icons.icon("adapter", colors["muted"], colors["accent"]))

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._draw()


class IpChangerWindow(QWidget):
    """A frameless panel, above other windows, that the form is put into (`body`)."""

    closed = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent, Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
                         | Qt.WindowType.WindowStaysOnTopHint)
        self.setWindowTitle("Change IP Address")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)  # for the rounded corners
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSizeConstraint(QLayout.SizeConstraint.SetFixedSize)
        panel = QFrame()
        panel.setObjectName("ipPanel")
        panel.setFixedWidth(WIDTH)
        outer.addWidget(panel)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(12, 6, 8, 12)
        layout.setSpacing(8)

        self.header = QWidget()
        self.header.setCursor(Qt.CursorShape.SizeAllCursor)
        self.header.setToolTip("Drag to move")
        header = QHBoxLayout(self.header)
        header.setContentsMargins(0, 0, 0, 0)
        title = QLabel("Change IP Address")
        title.setObjectName("ipTitle")
        title.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.close_button = QToolButton()
        self.close_button.setText("✕")
        self.close_button.setFixedSize(24, 24)
        self.close_button.setToolTip("Close (Esc)")
        self.close_button.clicked.connect(self.close)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.close_button)
        self.header.installEventFilter(self)
        layout.addWidget(self.header)

        self.body = QVBoxLayout()
        self.body.setContentsMargins(4, 0, 4, 0)
        self.body.setSpacing(8)
        layout.addLayout(self.body)
        self._restyle()

    def _restyle(self):
        c = theme.colors()
        style = (f"QFrame#ipPanel {{ background: {c['window']}; border: 1px solid {c['border_strong']}; "
                 f"border-radius: 10px; }} QLabel#ipTitle {{ font-weight: 600; }}")
        if style != self.styleSheet():  # setting it sends another palette change
            self.setStyleSheet(style)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._restyle()

    def eventFilter(self, watched, event):
        if (watched is self.header and event.type() == QEvent.Type.MouseButtonPress
                and event.button() == Qt.MouseButton.LeftButton and self.windowHandle() is not None):
            self.windowHandle().startSystemMove()
            return True
        return super().eventFilter(watched, event)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            self.close()
        else:
            super().keyPressEvent(event)

    def _screen(self, near):
        screen = QGuiApplication.screenAt(near) or QGuiApplication.primaryScreen()
        return screen.availableGeometry()

    def present_below(self, anchor):
        """Shows it hanging below a widget (the icon)."""
        self.adjustSize()
        rect = QRect(anchor.mapToGlobal(QPoint(0, 0)), anchor.size())
        self.move(place_below(rect, self.frameGeometry().size(), self._screen(rect.center())))
        self._show()

    def present_beside(self, window):
        """Shows it next to another window (Network Status) without covering it."""
        self.adjustSize()
        frame = window.frameGeometry()
        self.move(place_beside(frame, self.frameGeometry().size(), self._screen(frame.center())))
        self._show()

    def _show(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        super().closeEvent(event)
        self.closed.emit()
