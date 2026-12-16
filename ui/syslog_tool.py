"""Syslog Server card, and the window that shows the messages as they arrive."""

import csv
from collections import deque
from datetime import datetime

from PyQt6.QtCore import QAbstractTableModel, QEvent, QModelIndex, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableView,
    QVBoxLayout,
    QWidget,
)

import npcap
import syslog_server
from ui import theme
from ui.tool_base import RunTool
from ui.widgets import AdapterCombo, NoWheelComboBox

LIMIT = 20_000  # messages kept; the oldest go first
COLUMNS = ("Time", "From", "Severity", "Host", "App", "Message")
ALL_DEVICES = ""


def severity_color(severity):
    """Theme colour name for a severity, or None for the normal text colour."""
    if severity is None:
        return None
    if severity <= 3:
        return "error"
    if severity == 4:
        return "warning"
    return "muted" if severity == 7 else None


class LogModel(QAbstractTableModel):
    """Every message received (up to LIMIT), and the ones that pass the filter."""

    def __init__(self, describe_sender):
        """describe_sender(ip, mac) -> text for the From column."""
        super().__init__()
        self._describe = describe_sender
        self.messages = deque(maxlen=LIMIT)
        self.shown = []
        self._text = ""
        self._severity = 7
        self._sender = ALL_DEVICES

    # -- filtering ---------------------------------------------------------------

    def set_filter(self, text=None, severity=None, sender=None):
        """severity: the least severe shown (0 Emergency … 7 Debug); sender: an IP or ALL_DEVICES."""
        if text is not None:
            self._text = text.strip().lower()
        if severity is not None:
            self._severity = severity
        if sender is not None:
            self._sender = sender
        self.beginResetModel()
        self.shown = [message for message in self.messages if self._passes(message)]
        self.endResetModel()

    def _passes(self, message):
        if self._sender and message.ip != self._sender:
            return False
        if message.severity is not None and message.severity > self._severity:
            return False
        if self._text:
            haystack = " ".join((message.raw, message.ip, self._describe(message.ip, message.mac))).lower()
            return self._text in haystack
        return True

    def add(self, messages):
        overflow = len(self.messages) + len(messages) > LIMIT
        self.messages.extend(messages)
        if overflow:  # some of those shown are gone
            self.set_filter()
            return
        passing = [message for message in messages if self._passes(message)]
        if passing:
            first = len(self.shown)
            self.beginInsertRows(QModelIndex(), first, first + len(passing) - 1)
            self.shown.extend(passing)
            self.endInsertRows()

    def clear(self):
        self.beginResetModel()
        self.messages.clear()
        self.shown = []
        self.endResetModel()

    # -- the model ---------------------------------------------------------------

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.shown)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def cell_text(self, message, column):
        if column == 0:
            return datetime.fromtimestamp(message.received).strftime("%H:%M:%S")
        if column == 1:
            name = self._describe(message.ip, message.mac)
            return f"{message.ip}  {name}" if name else message.ip
        return (message.severity_name, message.host, message.app, message.text)[column - 2]

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        message = self.shown[index.row()]
        if role == Qt.ItemDataRole.DisplayRole:
            return self.cell_text(message, index.column())
        if role == Qt.ItemDataRole.ToolTipRole:
            stamp = f"Device's time: {message.timestamp}\n" if message.timestamp else ""
            facility = f"Facility: {message.facility_name}\n" if message.facility is not None else ""
            return f"{stamp}{facility}{message.raw}"
        if role == Qt.ItemDataRole.ForegroundRole:
            color = severity_color(message.severity)
            if color and (index.column() == 2 or color == "error"):
                return QColor(theme.colors()[color])
        return None


class LogWindow(QWidget):
    """Closing it while the server runs asks to stop it, so that it never runs unseen."""

    stop_clicked = pyqtSignal()

    def __init__(self, mono_font, describe_sender):
        super().__init__(None, Qt.WindowType.Window)
        self.setWindowTitle("Syslog Server")
        self._running = False
        self._describe = describe_sender
        self._held = []  # arrived while paused
        self._senders = {}  # ip -> number of messages
        self.model = LogModel(describe_sender)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        self.state = QLabel()
        self.state.setWordWrap(True)
        layout.addWidget(self.state)

        filters = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter: any text, IP address or device")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda text: self.model.set_filter(text=text))
        self.severity = NoWheelComboBox()
        for value, name in enumerate(syslog_server.SEVERITIES):
            self.severity.addItem(f"{name} and worse" if value < 7 else "All severities", value)
        self.severity.setCurrentIndex(7)
        self.severity.setToolTip("Messages without a severity are always shown")
        self.severity.currentIndexChanged.connect(lambda: self.model.set_filter(severity=self.severity.currentData()))
        self.sender = NoWheelComboBox()
        self.sender.addItem("All devices", ALL_DEVICES)
        self.sender.setMinimumContentsLength(18)
        self.sender.currentIndexChanged.connect(lambda: self.model.set_filter(sender=self.sender.currentData()))
        filters.addWidget(self.search, 1)
        filters.addWidget(self.severity)
        filters.addWidget(self.sender)
        layout.addLayout(filters)

        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.setFont(mono_font)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(24)
        self.table.setWordWrap(False)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setStretchLastSection(True)
        for column, width in enumerate((70, 220, 80, 120, 120)):
            header.resizeSection(column, width)
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Interactive)
        layout.addWidget(self.table, 1)

        buttons = QHBoxLayout()
        self.count = QLabel()
        self.count.setObjectName("mutedLabel")
        self.pause_button = QPushButton("Pause")
        self.pause_button.setCheckable(True)
        self.pause_button.setToolTip("Hold the list still. Messages are still received, and shown on Resume")
        self.pause_button.toggled.connect(self._pause_toggled)
        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(self.clear)
        self.save_button = QPushButton("Save…")
        self.save_button.setToolTip("Save the messages shown, as a log or CSV file")
        self.save_button.clicked.connect(self.save)
        self.stop_button = QPushButton("Stop Server")
        self.stop_button.clicked.connect(self.stop_clicked)
        theme.mark_primary(self.stop_button)
        buttons.addWidget(self.count, 1)
        for button in (self.pause_button, self.clear_button, self.save_button, self.stop_button):
            buttons.addWidget(button)
        layout.addLayout(buttons)
        self._state_color = "muted"
        self._update_count()
        self.resize(980, 520)

    # -- state -------------------------------------------------------------------

    def set_state(self, text, color="muted", running=False):
        self._state_color = color
        self._running = running
        self.state.setText(text)
        self.stop_button.setVisible(running)
        self._paint()

    def _paint(self):
        self.state.setStyleSheet(f"color: {theme.colors()[self._state_color]}; font-weight: 600;")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "model"):
            self._paint()
            self.model.set_filter()  # severity colours

    def _update_count(self):
        total, shown = len(self.model.messages), len(self.model.shown)
        devices = len(self._senders)
        text = (f"{total} message{'' if total == 1 else 's'} from {devices} device{'' if devices == 1 else 's'}"
                if total else "No messages yet")
        if shown != total:
            text += f", {shown} shown"
        if self._held:
            text += f". Paused: {len(self._held)} new"
        self.count.setText(text)

    # -- messages ----------------------------------------------------------------

    def add(self, messages):
        for message in messages:
            if message.ip not in self._senders:
                self._senders[message.ip] = 0
                name = self._describe(message.ip, message.mac)
                self.sender.addItem(f"{message.ip}  {name}" if name else message.ip, message.ip)
            self._senders[message.ip] += 1
        if self.pause_button.isChecked():
            self._held.extend(messages)
        else:
            bar = self.table.verticalScrollBar()
            at_end = bar.value() >= bar.maximum() - 2
            self.model.add(messages)
            if at_end:
                self.table.scrollToBottom()
        self._update_count()

    def _pause_toggled(self, paused):
        self.pause_button.setText("Resume" if paused else "Pause")
        if not paused and self._held:
            held, self._held = self._held, []
            self.model.add(held[-LIMIT:])
            self.table.scrollToBottom()
        self._update_count()

    def clear(self):
        self._held = []
        self._senders = {}
        self.model.clear()
        self.sender.blockSignals(True)
        while self.sender.count() > 1:
            self.sender.removeItem(1)
        self.sender.blockSignals(False)
        self.model.set_filter(sender=ALL_DEVICES)
        self._update_count()

    def save(self):
        if not self.model.shown:
            QMessageBox.information(self, "Syslog Server", "There are no messages to save.")
            return
        name = f"syslog {datetime.now():%Y-%m-%d %H%M}"
        path, chosen = QFileDialog.getSaveFileName(
            self, "Save messages", name, "Log file (*.log);;CSV file (*.csv)",
        )
        if not path:
            return
        try:
            write_messages(path, self.model.shown, self._describe, csv_file="CSV" in chosen or path.endswith(".csv"))
        except OSError as exc:
            QMessageBox.warning(self, "Syslog Server", f"The file couldn't be saved: {exc.strerror or exc}")

    def closeEvent(self, event):
        if not self._running:
            super().closeEvent(event)
            return
        event.ignore()
        if QMessageBox.question(self, "Syslog Server", "Stop the syslog server?") == QMessageBox.StandardButton.Yes:
            self.stop_clicked.emit()
            self.hide()


def write_messages(path, messages, describe_sender, csv_file):
    with open(path, "w", encoding="utf-8", newline="") as file:
        if csv_file:
            writer = csv.writer(file)
            writer.writerow(["Received", "IP address", "Device", "Severity", "Facility", "Device time", "Host", "App",
                             "Message"])
            for message in messages:
                writer.writerow([
                    datetime.fromtimestamp(message.received).strftime("%Y-%m-%d %H:%M:%S"), message.ip,
                    describe_sender(message.ip, message.mac), message.severity_name, message.facility_name,
                    message.timestamp, message.host, message.app, message.text,
                ])
        else:
            for message in messages:
                received = datetime.fromtimestamp(message.received).strftime("%Y-%m-%d %H:%M:%S")
                file.write(f"{received} {message.ip} {message.raw}\r\n")


class SyslogTool(RunTool):
    def __init__(self, mono_font, show_message, settings, get_adapters, get_vendor, get_names):
        """get_adapters() -> names of the likely adapters; get_names() -> {ip: name} from the last scan."""
        super().__init__("Start Syslog Server", show_message)
        self._settings = settings
        self._get_vendor = get_vendor
        self._get_names = get_names
        self._names = {}
        self._pending = []
        self._message_color = None
        self._target = ""

        self.adapter_combo = AdapterCombo(get_adapters)
        self.adapter_combo.currentIndexChanged.connect(self._show_target)
        self.port = QSpinBox()
        self.port.setMinimumHeight(30)
        self.port.setRange(1, 65535)
        self.port.setValue(settings.value("syslog_port", syslog_server.DEFAULT_PORT, type=int))
        self.port.setToolTip("Devices send syslog to UDP port 514 unless set otherwise")
        self.port.valueChanged.connect(self._show_target)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.addWidget(QLabel("Adapter"), 0, 0)
        grid.addWidget(self.adapter_combo, 0, 1)
        grid.addWidget(QLabel("UDP port"), 0, 2)
        grid.addWidget(self.port, 0, 3)
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)
        self.body.addLayout(self.controls)
        self.viewer_button = QPushButton("Show Messages")
        self.viewer_button.setMinimumHeight(30)
        self.viewer_button.clicked.connect(self._show_window)
        self.controls.insertWidget(1, self.viewer_button)

        self.target = QLabel()
        self.target.setWordWrap(True)
        self.target.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.message = QLabel("Receives the log messages that cameras, recorders, switches and routers send, and "
                              "shows them as they arrive. Nothing is sent anywhere.")
        self.message.setObjectName("mutedLabel")
        self.message.setWordWrap(True)
        self.body.addWidget(self.target)
        self.body.addWidget(self.message)
        self.body.addStretch(1)

        self.log_window = LogWindow(mono_font, self._describe)
        self.log_window.stop_clicked.connect(self.stop)
        self.log_window.set_state("Not running.")
        self._flush_timer = QTimer(self)
        self._flush_timer.setInterval(250)
        self._flush_timer.timeout.connect(self._flush)
        self._paint()

    # -- display -----------------------------------------------------------------

    def set_message(self, text, color=None):
        self._message_color = color
        self.message.setText(text)
        self._paint()

    def _paint(self):
        color = self._message_color
        self.message.setStyleSheet(f"color: {theme.colors()[color]}; font-weight: 600;" if color else "")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "message"):
            self._paint()

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self.adapter_combo.refill()
            self._show_target()

    def _show_target(self):
        if self.busy():
            return
        adapter = self.adapter_combo.current()
        address = str(adapter.addresses[0].ip) if adapter and adapter.addresses else "this PC's IP address"
        self._target = f"Set devices to send syslog to <b>{address}</b>, UDP port <b>{self.port.value()}</b>."
        self.target.setText(self._target)

    def _describe(self, ip, mac):
        name = self._names.get(ip, "")
        if name:
            return name
        vendor = self._get_vendor(mac) if mac else ""
        return "" if vendor == "Unknown" else vendor

    def _show_window(self):
        self.log_window.showNormal()
        self.log_window.raise_()
        self.log_window.activateWindow()

    # -- running -----------------------------------------------------------------

    def stop(self):
        if self.busy():
            self.run_button.setEnabled(False)
            self.log_window.stop_button.setEnabled(False)
            self._worker.request_stop()

    def start(self):
        port = self.port.value()
        self._settings.setValue("syslog_port", port)
        self._names = dict(self._get_names())
        adapter = self.adapter_combo.current() if npcap.npcap_ready() else None
        if npcap.npcap_ready() and adapter is None:
            self.adapter_combo.refill()
            self.set_message("No connected network adapter found.", "error")
            return
        if adapter:
            where = f"{adapter.name}, UDP port {port}"

            def job(worker):
                syslog_server.listen_npcap(adapter, port, worker.item.emit, worker.stopped)
        else:
            where = f"every adapter, UDP port {port}"

            def job(worker):
                syslog_server.listen_socket(port, worker.item.emit, worker.stopped)

        self.adapter_combo.setEnabled(False)
        self.port.setEnabled(False)
        self.log_window.stop_button.setEnabled(True)
        text = f"● Listening on {where}."
        if not adapter:
            text += " Without Npcap, Windows Firewall may ask whether to allow the app: allow it on private networks."
        self.log_window.set_state(text, "online", running=True)
        self.set_message(f"Listening on {where}. The messages window shows what arrives.", "online")
        self.run_job(job)
        self._flush_timer.start()
        self._show_window()

    def on_item(self, item):
        self._pending.append(item)

    def _flush(self):
        if self._pending:
            pending, self._pending = self._pending, []
            self.log_window.add(pending)

    def on_done(self, error, stopped):
        self._flush_timer.stop()
        self._flush()
        self.adapter_combo.setEnabled(True)
        self.port.setEnabled(True)
        text, color = ("Stopped.", "muted") if stopped or not error else (f"Stopped: {error}", "error")
        self.log_window.set_state(text, color)
        self.set_message(text, None if color == "muted" else color)
        self.adapter_combo.refill()
        self._show_target()

    def shutdown(self):
        """The app is closing."""
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
        self._flush_timer.stop()
        self.log_window.set_state("")
        self.log_window.close()
