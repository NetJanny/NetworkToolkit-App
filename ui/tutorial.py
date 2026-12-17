"""A short guided tour of the tabs, shown on first start and from Settings.

The tour lies over the main window: it dims everything except the heading of the tab
being described, switches to that tab, and shows a card about it. The card has dots
showing where you are, arrows to move between tabs, and a way to skip the rest.
"""

from PyQt6.QtCore import QEvent, QPoint, QRect, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QPainter, QPainterPath
from PyQt6.QtWidgets import (
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ui import theme

SETTING_KEY = "tutorial_shown"
CARD_WIDTH = 420


class StepDots(QWidget):
    """One dot per step, the current one filled with the accent. Click a dot to jump to it."""

    clicked = pyqtSignal(int)
    SIZE = 8
    GAP = 8

    def __init__(self, count):
        super().__init__()
        self.count = count
        self.current = 0
        self.setFixedSize(count * self.SIZE + (count - 1) * self.GAP, self.SIZE + 8)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_current(self, index):
        self.current = index
        self.update()

    def _dot_rect(self, index):
        return QRectF(index * (self.SIZE + self.GAP), 4, self.SIZE, self.SIZE)

    def paintEvent(self, _event):
        c = theme.colors()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        for index in range(self.count):
            painter.setBrush(QColor(c["accent"] if index == self.current else c["border_strong"]))
            painter.drawEllipse(self._dot_rect(index))

    def mousePressEvent(self, event):
        for index in range(self.count):
            if self._dot_rect(index).adjusted(-4, -4, 4, 4).contains(event.position()):
                self.clicked.emit(index)
                return


class TutorialOverlay(QWidget):
    """The tour itself. `steps` is a list of (tab page, title, HTML)."""

    finished = pyqtSignal()

    def __init__(self, window, tabs, steps):
        super().__init__(window)
        self.window_ = window
        self.tabs = tabs
        self.steps = steps
        self.index = 0
        self._start_tab = tabs.currentIndex()
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self._build()
        self._restyle()
        window.installEventFilter(self)
        tabs.currentChanged.connect(self._on_tab_changed)

    def _build(self):
        self.card = QFrame(self)
        self.card.setObjectName("tutorialCard")
        self.card.setFixedWidth(CARD_WIDTH)
        shadow = QGraphicsDropShadowEffect(self.card)
        shadow.setBlurRadius(28)
        shadow.setOffset(0, 6)
        shadow.setColor(QColor(0, 0, 0, 90))
        self.card.setGraphicsEffect(shadow)

        layout = QVBoxLayout(self.card)
        layout.setContentsMargins(20, 16, 20, 14)
        layout.setSpacing(10)

        header = QHBoxLayout()
        self.counter_label = QLabel()
        self.counter_label.setObjectName("tutorialCounter")
        header.addWidget(self.counter_label)
        header.addStretch(1)
        self.close_button = QToolButton()
        self.close_button.setText("✕")
        self.close_button.setToolTip("Skip the tutorial (Esc)")
        self.close_button.setAccessibleName("Skip the tutorial")
        self.close_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_button.clicked.connect(self.finish)
        header.addWidget(self.close_button)
        layout.addLayout(header)

        self.title_label = QLabel()
        self.title_label.setObjectName("tutorialTitle")
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.body_label = QLabel()
        self.body_label.setWordWrap(True)
        self.body_label.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(self.body_label)

        footer = QHBoxLayout()
        footer.setSpacing(6)
        self.skip_button = QPushButton("Skip tutorial")
        self.skip_button.setObjectName("tutorialSkip")
        self.skip_button.setFlat(True)
        self.skip_button.setCursor(Qt.CursorShape.PointingHandCursor)
        self.skip_button.clicked.connect(self.finish)
        footer.addWidget(self.skip_button)
        footer.addStretch(1)
        self.dots = StepDots(len(self.steps))
        self.dots.clicked.connect(self.go_to)
        footer.addWidget(self.dots)
        footer.addStretch(1)
        self.back_button = QPushButton("‹")
        self.back_button.setObjectName("tutorialArrow")
        self.back_button.setToolTip("Previous tab (Left arrow)")
        self.back_button.setAccessibleName("Previous")
        self.back_button.clicked.connect(lambda: self.go_to(self.index - 1))
        footer.addWidget(self.back_button)
        self.next_button = QPushButton()
        self.next_button.setDefault(True)
        self.next_button.clicked.connect(self._next_or_finish)
        theme.mark_primary(self.next_button)
        footer.addWidget(self.next_button)
        layout.addLayout(footer)
        for button in (self.close_button, self.skip_button, self.back_button, self.next_button):
            button.setFocusPolicy(Qt.FocusPolicy.NoFocus)

    # -- moving between steps -------------------------------------------------

    def start(self):
        self.setGeometry(self.window_.rect())
        self.show()
        self.raise_()
        self.go_to(0)
        self.setFocus()

    def go_to(self, index):
        if not 0 <= index < len(self.steps):
            return
        self.index = index
        page, title, html = self.steps[index]
        tab_index = self.tabs.indexOf(page)
        if self.tabs.currentIndex() != tab_index:
            self.tabs.setCurrentIndex(tab_index)  # comes back through _on_tab_changed
        last = index == len(self.steps) - 1
        self.counter_label.setText(f"{index + 1} of {len(self.steps)}")
        self.title_label.setText(title)
        self.body_label.setText(html)
        self.dots.set_current(index)
        self.back_button.setEnabled(index > 0)
        self.next_button.setText("Finish" if last else "›")
        self.next_button.setToolTip("" if last else "Next tab (Right arrow)")
        self.next_button.setAccessibleName("Finish" if last else "Next")
        self.next_button.setObjectName("" if last else "tutorialArrow")
        self.skip_button.setVisible(not last)
        self._restyle()
        self._place_card()
        self.update()

    def _next_or_finish(self):
        if self.index >= len(self.steps) - 1:
            self.finish()
        else:
            self.go_to(self.index + 1)

    def _on_tab_changed(self, tab_index):
        """F1-F7 still switch tabs during the tour: follow along."""
        page = self.tabs.widget(tab_index)
        for index, step in enumerate(self.steps):
            if step[0] is page and index != self.index:
                self.go_to(index)
                return

    def finish(self):
        try:
            self.tabs.currentChanged.disconnect(self._on_tab_changed)
        except TypeError:
            pass
        self.window_.removeEventFilter(self)
        self.tabs.setCurrentIndex(self._start_tab)
        self.hide()
        self.finished.emit()
        self.deleteLater()

    # -- layout and drawing ---------------------------------------------------

    def _tab_rect(self):
        """Where the current tab's heading is, in this overlay's coordinates."""
        bar = self.tabs.tabBar()
        rect = bar.tabRect(self.tabs.indexOf(self.steps[self.index][0]))
        top_left = bar.mapTo(self.window_, rect.topLeft())
        return QRect(top_left, rect.size()).adjusted(-3, -3, 3, 3)

    def _place_card(self):
        self.card.adjustSize()
        width = min(CARD_WIDTH, self.width() - 24)
        self.card.setFixedWidth(width)
        self.card.adjustSize()
        tab = self._tab_rect()
        # Under the highlighted tab when there is room, else centred; always inside the window.
        x = tab.center().x() - width // 2
        x = max(12, min(x, self.width() - width - 12))
        y = tab.bottom() + 40
        y = max(12, min(y, self.height() - self.card.height() - 12))
        self.card.move(QPoint(x, y))

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        dim = QPainterPath()
        dim.addRect(QRectF(self.rect()))
        hole = QPainterPath()
        tab = QRectF(self._tab_rect())
        hole.addRoundedRect(tab, 6, 6)
        painter.fillPath(dim.subtracted(hole), QColor(0, 0, 0, 120))
        pen_color = QColor(theme.colors()["accent"])
        painter.setPen(pen_color)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(tab.adjusted(0.5, 0.5, -0.5, -0.5), 6, 6)

    def _restyle(self):
        c = theme.colors()
        self.card.setStyleSheet(f"""
            QFrame#tutorialCard {{ background: {c["surface"]}; border: 1px solid {c["border_strong"]};
                                   border-radius: 10px; }}
            QLabel#tutorialCounter {{ color: {c["muted"]}; font-size: 8pt; }}
            QLabel#tutorialTitle {{ font-size: 13pt; font-weight: 600; }}
            QPushButton#tutorialSkip {{ color: {c["muted"]}; border: none; background: transparent; padding: 4px 2px; }}
            QPushButton#tutorialSkip:hover {{ color: {c["text"]}; text-decoration: underline; }}
            QPushButton#tutorialArrow {{ font-size: 14pt; min-width: 34px; max-width: 34px; padding: 0 0 3px 0; }}
            QToolButton {{ border: none; background: transparent; color: {c["muted"]}; padding: 2px 4px; }}
            QToolButton:hover {{ color: {c["text"]}; }}
        """)

    # -- events -----------------------------------------------------------------

    def eventFilter(self, watched, event):
        if watched is self.window_ and event.type() == QEvent.Type.Resize:
            self.setGeometry(self.window_.rect())
            self._place_card()
        return super().eventFilter(watched, event)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and not getattr(self, "_restyling", False):
            self._restyling = True  # setting the style sheet sends another palette change
            try:
                self._restyle()
                self.dots.update()
                self.update()
            finally:
                self._restyling = False

    def keyPressEvent(self, event):
        key = event.key()
        if key == Qt.Key.Key_Escape:
            self.finish()
        elif key == Qt.Key.Key_Left:
            self.go_to(self.index - 1)
        elif key in (Qt.Key.Key_Right, Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self._next_or_finish()
        else:
            super().keyPressEvent(event)

    def mousePressEvent(self, event):
        # Clicks outside the card do nothing: the app underneath is paused while the tour is shown.
        event.accept()
