"""Small widgets shared by several tabs and tools."""

from PyQt6.QtCore import QEvent, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QCursor, QStandardItem, QStandardItemModel
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QToolTip,
    QVBoxLayout,
    QWidget,
)

from ui import icons, theme

ROLE = Qt.ItemDataRole


class HelpIcon(QToolButton):
    """A "?" that explains a tool when pointed at, or straight away when clicked."""

    def __init__(self, text, parent=None):
        super().__init__(parent)
        self.setToolTip(text)
        self.setAccessibleName("Help")
        self.setCursor(Qt.CursorShape.WhatsThisCursor)
        self.setFixedSize(22, 22)
        self.setToolTipDuration(60_000)  # long enough to read
        self.clicked.connect(lambda: QToolTip.showText(QCursor.pos(), self.toolTip(), self, self.rect(), 60_000))
        self._draw()

    def _draw(self):
        self.setIcon(icons.icon("unknown", theme.colors()["muted"]))

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._draw()


def add_card_help(card, text):
    """Puts a HelpIcon just after the title of a card (QGroupBox)."""
    card.ensurePolished()  # the title's font comes from the style sheet
    icon = HelpIcon(text, card)
    icon.move(14 + card.fontMetrics().horizontalAdvance(card.title()) + 6, 9)


class NoWheelComboBox(QComboBox):
    """Scrolling the page must not change the value under the cursor."""

    def wheelEvent(self, event):
        event.ignore()


class AdapterCombo(NoWheelComboBox):
    """The connected adapters Npcap can use, the likely ones first. Its data is the adapter's GUID."""

    def __init__(self, get_likely):
        """get_likely() -> names of the adapters to list first."""
        super().__init__()
        self._get_likely = get_likely
        self.adapters = {}  # GUID -> npcap.Adapter, as last listed
        self.setMinimumHeight(30)

    def refill(self):
        import npcap

        try:
            found = [adapter for adapter in npcap.adapters() if adapter.connected and adapter.mac]
        except npcap.NpcapError:
            found = []
        likely = self._get_likely()
        found.sort(key=lambda adapter: (adapter.name not in likely, adapter.name))
        chosen = self.currentData()
        self.adapters = {adapter.guid: adapter for adapter in found}
        self.clear()
        for adapter in found:
            address = str(adapter.addresses[0].ip) if adapter.addresses else "no IP address"
            self.addItem(f"{adapter.name}  ({address})", adapter.guid)
        self.setCurrentIndex(max(0, self.findData(chosen)) if found else -1)

    def current(self):
        """The chosen npcap.Adapter, or None."""
        return self.adapters.get(self.currentData())


class RecentCombo(NoWheelComboBox):
    """Editable text box with a drop-down of recent values, kept in settings.ini."""

    enter_pressed = pyqtSignal()
    LIMIT = 10

    def __init__(self, settings, key, placeholder):
        super().__init__()
        self._settings = settings
        self._key = key
        self.setEditable(True)
        self.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.setCompleter(None)
        self.setMinimumHeight(30)
        self.setMinimumContentsLength(10)
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.lineEdit().setPlaceholderText(placeholder)
        self.lineEdit().returnPressed.connect(self.enter_pressed)
        self._reload()

    def entries(self):
        raw = self._settings.value(self._key, "", type=str)
        return [value for value in raw.split("||") if value]

    def _reload(self):
        text = self.currentText()
        self.blockSignals(True)
        self.clear()
        self.addItems(self.entries())
        self.setCurrentIndex(-1)
        self.setEditText(text)
        self.blockSignals(False)

    def remember(self, value):
        entries = [value] + [entry for entry in self.entries() if entry != value]
        self._settings.setValue(self._key, "||".join(entries[: self.LIMIT]))
        self._reload()


class _TargetItem(QStandardItem):
    """Shows "ip   hostname" in the list but puts only the IP in the text box."""

    def __init__(self, label, value):
        super().__init__(label)
        self.value = value

    def data(self, role=ROLE.UserRole):
        if role in (ROLE.EditRole, ROLE.UserRole):
            return self.value
        return super().data(role)


class TargetPicker(NoWheelComboBox):
    """Text box for ping targets whose drop-down ticks devices from the scan.

    `provider` returns [(ip, hostname), ...] and is called each time the list opens.
    """

    enter_pressed = pyqtSignal()

    def __init__(self, provider, parse):
        super().__init__()
        self._provider = provider
        self._parse = parse
        self._press_seen = False
        self.setEditable(True)
        self.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.setCompleter(None)
        self.setMinimumHeight(30)
        self.setMaxVisibleItems(16)
        self.setMinimumContentsLength(16)
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.setModel(QStandardItemModel(self))
        self.view().viewport().installEventFilter(self)
        self.lineEdit().returnPressed.connect(self.enter_pressed)

    def showPopup(self):
        self._rebuild()
        super().showPopup()

    def _rebuild(self):
        text = self.currentText()
        chosen = set(self._parse(text))
        devices = self._provider()
        self.blockSignals(True)
        model = self.model()
        model.clear()
        if devices:
            if len(devices) > 1:
                model.appendRow(self._item(f"All devices ({len(devices)})", ", ".join(ip for ip, _ in devices)))
            for ip, hostname in devices:
                model.appendRow(self._item(f"{ip:<17}{hostname}", ip))
        else:
            empty = _TargetItem("No devices yet: run a scan on the Net Scan tab", "")
            empty.setEnabled(False)
            model.appendRow(empty)
        self.setCurrentIndex(-1)
        self.setEditText(text)
        self.blockSignals(False)
        self._show_checks(chosen)

    @staticmethod
    def _item(label, value):
        item = _TargetItem(label, value)
        item.setCheckable(True)
        return item

    def _show_checks(self, chosen):
        model = self.model()
        for row in range(model.rowCount()):
            item = model.item(row)
            if item.isCheckable():
                ticked = set(self._parse(item.value)) <= chosen
                item.setCheckState(Qt.CheckState.Checked if ticked else Qt.CheckState.Unchecked)

    def eventFilter(self, source, event):
        # Clicking ticks/unticks and leaves the list open, so several can be picked.
        if source is self.view().viewport():
            if event.type() == QEvent.Type.MouseButtonPress:
                self._press_seen = True
            elif event.type() == QEvent.Type.MouseButtonRelease and self._press_seen:
                self._press_seen = False
                self._toggle(self.view().indexAt(event.position().toPoint()))
                return True
        return super().eventFilter(source, event)

    def _toggle(self, index):
        item = self.model().itemFromIndex(index) if index.isValid() else None
        if item is None or not item.isCheckable():
            return
        values = self._parse(item.value)
        targets = self._parse(self.currentText())
        if item.checkState() == Qt.CheckState.Checked:
            targets = [target for target in targets if target not in values]
        else:
            targets += [value for value in values if value not in targets]
        self.setEditText(", ".join(targets))
        self._show_checks(set(targets))


class ResultTable(QWidget):
    """Name/value results: click a row to copy its value, or copy everything as text."""

    copied = pyqtSignal(str)

    def __init__(self, mono_font, message="", wrap=False):
        """wrap: show long values on several lines."""
        super().__init__()
        self._rows = []
        self._message_color = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self.message_label = QLabel(message)
        self.message_label.setObjectName("mutedLabel")
        self.message_label.setWordWrap(True)
        self.copy_button = QPushButton("Copy All")
        self.copy_button.setToolTip("Copy every result as plain text")
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(self.copy_all)
        header = QHBoxLayout()
        header.addWidget(self.message_label, 1)
        header.addWidget(self.copy_button, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header)

        self._mono_font = mono_font
        self.table = QTableWidget(0, 2)
        self.table.horizontalHeader().setVisible(False)
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setDefaultSectionSize(26)
        if wrap:
            self.table.verticalHeader().setMinimumSectionSize(26)
            self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.table.setWordWrap(wrap)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.cellClicked.connect(self._copy_row)
        layout.addWidget(self.table, 1)

    def set_message(self, text, color=None):
        """color: name of a theme colour, to make it stand out."""
        self._message_color = color
        self.message_label.setText(text)
        self._paint_message()

    def _paint_message(self):
        color = self._message_color
        self.message_label.setStyleSheet(f"color: {theme.colors()[color]}; font-weight: 600;" if color else "")

    def changeEvent(self, event):
        super().changeEvent(event)
        # Colours picked for the old theme may not be readable on the new one.
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "table"):
            if self._message_color:
                self._paint_message()
            if any(len(row) > 2 for row in self._rows):
                self.set_rows(self._rows)

    def clear_rows(self):
        self.set_rows([])

    def set_rows(self, rows):
        """rows: [(name, value)]; a value of None makes the name a section heading.

        A third item names the theme colour for the name."""
        self._rows = rows
        scrolled = self.table.verticalScrollBar().value()
        self.table.clearSpans()
        self.table.setRowCount(0)
        for name, value, *color in rows:
            row = self.table.rowCount()
            self.table.insertRow(row)
            name_item = QTableWidgetItem(name)
            if color:
                name_item.setForeground(QColor(theme.colors()[color[0]]))
            self.table.setItem(row, 0, name_item)
            if value is None:
                font = name_item.font()
                font.setBold(True)
                name_item.setFont(font)
                self.table.setSpan(row, 0, 1, 2)
                continue
            value_item = QTableWidgetItem(str(value))
            value_item.setFont(self._mono_font)
            value_item.setToolTip(f"{value}\n\nClick to copy")
            self.table.setItem(row, 1, value_item)
        self.table.verticalScrollBar().setValue(scrolled)  # live results are refilled while being read
        self.copy_button.setEnabled(bool(rows))

    def _copy_row(self, row, _column):
        item = self.table.item(row, 1)
        if item is not None:
            QApplication.clipboard().setText(item.text())
            self.copied.emit(f"{self.table.item(row, 0).text()} copied: {item.text()}")

    def as_text(self):
        rows = []
        for row in range(self.table.rowCount()):
            value = self.table.item(row, 1)
            rows.append((self.table.item(row, 0).text(), value.text() if value else None))
        width = max((len(name) for name, value in rows if value is not None), default=0) + 1
        return "\n".join(name if value is None else f"{name + ':':<{width}} {value}" for name, value in rows)

    def copy_all(self):
        QApplication.clipboard().setText(self.as_text())
        self.copied.emit("Results copied.")


class GridTable(QWidget):
    """Results in several columns: click a cell to copy it, or copy everything as text."""

    copied = pyqtSignal(str)

    def __init__(self, mono_font, headers, message=""):
        super().__init__()
        self._mono_font = mono_font
        self._message_color = None
        self.headers = headers
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.message_label = QLabel(message)
        self.message_label.setObjectName("mutedLabel")
        self.message_label.setWordWrap(True)
        self.copy_button = QPushButton("Copy All")
        self.copy_button.setToolTip("Copy every result as plain text")
        self.copy_button.setEnabled(False)
        self.copy_button.clicked.connect(self.copy_all)
        top = self._top = QHBoxLayout()
        top.addWidget(self.message_label, 1)
        top.addWidget(self.copy_button, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(top)

        self.table = QTableWidget(0, len(headers))
        self.table.setHorizontalHeaderLabels(headers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(26)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        header.setMinimumSectionSize(30)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.cellClicked.connect(self._copy_cell)
        layout.addWidget(self.table, 1)

    def add_control(self, widget):
        """Puts a widget (a filter, say) beside Copy All."""
        self._top.insertWidget(self._top.indexOf(self.copy_button), widget, 0, Qt.AlignmentFlag.AlignTop)

    def set_message(self, text, color=None):
        self._message_color = color
        self.message_label.setText(text)
        self._paint_message()

    def _paint_message(self):
        color = self._message_color
        self.message_label.setStyleSheet(f"color: {theme.colors()[color]}; font-weight: 600;" if color else "")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and getattr(self, "_message_color", None):
            self._paint_message()

    def set_rows(self, rows):
        """rows: tuples of text. Cells are updated in place, so live results don't lose the scroll position."""
        self.table.setRowCount(len(rows))
        for row, values in enumerate(rows):
            for column, value in enumerate(values):
                item = self.table.item(row, column)
                if item is None:
                    item = QTableWidgetItem()
                    item.setFont(self._mono_font)
                    self.table.setItem(row, column, item)
                if item.text() != value:
                    item.setText(value)
                    item.setToolTip(value)
        self.copy_button.setEnabled(bool(rows))

    def rows(self):
        return [tuple(self.table.item(row, column).text() for column in range(len(self.headers)))
                for row in range(self.table.rowCount())]

    def _copy_cell(self, row, column):
        text = self.table.item(row, column).text()
        if text:
            QApplication.clipboard().setText(text)
            self.copied.emit(f"{self.headers[column]} copied: {text}")

    def as_text(self):
        rows = [tuple(self.headers), *self.rows()]
        widths = [max(len(row[column]) for row in rows) for column in range(len(self.headers))]
        return "\n".join("  ".join(text.ljust(width) for text, width in zip(row, widths)).rstrip() for row in rows)

    def copy_all(self):
        QApplication.clipboard().setText(self.as_text())
        self.copied.emit("Results copied.")
