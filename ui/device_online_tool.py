import csv
import datetime
import os
import socket
import time

from PyQt6 import sip
from PyQt6.QtCore import QRectF, QSettings, QSize, Qt, pyqtSlot
from PyQt6.QtGui import QColor, QFont, QIcon, QPainter, QPixmap
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

try:
    # backend_qtagg is the Qt6-aware backend; backend_qt5agg forces a Qt5 binding
    # and only works here because PyQt6 happens to be imported first.
    from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg as FigureCanvas
    from matplotlib.figure import Figure
    MATPLOTLIB_AVAILABLE = True
except ImportError:
    MATPLOTLIB_AVAILABLE = False

from continuous_ping_worker import ContinuousPingStatsWorker
from scanner_workers import HostnameWorker, retain_thread
from ui import help_text, theme
from ui.net_scan_tab import KeepForegroundDelegate
from ui.widgets import HelpIcon

ROW_HEIGHT = 30


class DeviceOnlineToolWindow(QMainWindow):
    """Live monitor: per-device ping statistics plus a 5-minute average graph.

    Limited to MAX_DEVICES so every device can be pinged every second and the
    table always fits without scrolling (the graph gets the remaining space).
    """

    MAX_DEVICES = 10

    _instance = None  # Singleton instance
    _is_initialized = False

    COLUMNS = {
        "Device": 0,
        "IP": 1,
        "MAC": 2,
        "Status": 3,
        "Now": 4,
        "Avg 1m": 5,
        "Loss 1m": 6,
        "Avg 5m": 7,
        "Loss 5m": 8,
    }

    @classmethod
    def open_or_reuse(cls, devices, mono_font=None, parent=None):
        """Create the monitor window or reuse the existing instance."""
        window = cls(devices, mono_font, parent)
        window._present_window()
        return window

    def __new__(cls, devices, mono_font=None, parent=None):
        """Enforce singleton pattern - only one window instance."""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self, devices, mono_font=None, parent=None):
        """Initialize or update the singleton window."""
        if type(self)._is_initialized:
            # Already initialized, just add new devices and refocus the window.
            self._add_new_devices(devices)
            self._present_window()
            return

        # No Qt parent: an owned window is always kept above its owner, which kept the
        # main app permanently behind the monitor. As an independent window it gets
        # its own taskbar button and normal z-order. `parent` is only used for its
        # settings and hostname cache.
        super().__init__(None)
        # Hand ownership to Qt so WA_DeleteOnClose (not Python's garbage collector,
        # mid-close) decides when the C++ window is destroyed.
        sip.transferto(self, None)
        type(self)._is_initialized = True
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self._settings = getattr(parent, "settings", None)
        self.mono_font = mono_font or QFont("Consolas")
        self.ping_worker = None
        self._is_paused = False
        # Start from the scan tab's cache so known names appear immediately.
        self.hostname_cache = dict(getattr(parent, "hostname_cache", {}) or {})
        self._hostname_workers = []
        self.devices = []
        self.monitored_ips = set()
        self._color_slots = {}  # ip -> index into the series colours (stable per device)
        self.graph_data = {}  # {ip: {"times": [...], "responses": [...]}}
        self.last_graph_update = 0
        self.last_skipped_count = 0

        self.resize(1100, 620)
        self.setMinimumSize(860, 480)
        self._load_settings()
        self._build_ui()
        self._start_ping_worker()
        self._add_new_devices(devices)

    # ------------------------------------------------------------------ UI

    def _present_window(self):
        """Restore and focus the monitor window."""
        if self.windowState() & Qt.WindowState.WindowMinimized:
            self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def _build_ui(self):
        central_widget = QWidget()
        central_widget.setObjectName("tabPage")
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        main_layout.setContentsMargins(14, 12, 14, 14)
        main_layout.setSpacing(10)

        top_bar = QHBoxLayout()
        self.count_label = QLabel()
        self.count_label.setObjectName("mutedLabel")
        self.start_stop_button = QPushButton("Pause")
        self.start_stop_button.clicked.connect(self._toggle_pause)
        self.delete_button = QPushButton("Remove Selected")
        self.delete_button.clicked.connect(self._delete_selected_rows)
        self.export_button = QPushButton("Export CSV")
        self.export_button.clicked.connect(self._export_to_csv)
        top_bar.addWidget(self.count_label)
        top_bar.addStretch(1)
        for button in (self.start_stop_button, self.delete_button, self.export_button):
            button.setMinimumHeight(30)
            top_bar.addWidget(button)
        top_bar.addWidget(HelpIcon(help_text.MONITOR))
        main_layout.addLayout(top_bar)

        self.table = QTableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels(list(self.COLUMNS.keys()))
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.MultiSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setIconSize(QSize(10, 10))
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(ROW_HEIGHT)
        self.table.setItemDelegateForColumn(self.COLUMNS["Status"], KeepForegroundDelegate(self.table))

        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for column, width in enumerate([190, 120, 150, 100, 80, 85, 80, 85, 80]):
            self.table.setColumnWidth(column, width)
        main_layout.addWidget(self.table)

        if MATPLOTLIB_AVAILABLE:
            graph_card = QFrame()
            graph_card.setObjectName("graphCard")
            graph_layout = QVBoxLayout(graph_card)
            graph_layout.setContentsMargins(6, 6, 6, 6)
            # Constrained layout keeps axis labels inside the canvas at any size.
            self.figure = Figure(figsize=(11, 3.5), dpi=100, layout="constrained")
            self.ax = self.figure.add_subplot(111)
            self.canvas = FigureCanvas(self.figure)
            graph_layout.addWidget(self.canvas)
            main_layout.addWidget(graph_card, 1)
        else:
            self.figure = None
            self.canvas = None
            main_layout.addStretch(1)

        self.apply_theme_colors()

    def _fit_table_height(self):
        """Size the table to its rows (max 10) so no space is wasted above the graph."""
        rows = max(1, self.table.rowCount())
        header_height = self.table.horizontalHeader().sizeHint().height()
        frame = self.table.frameWidth() * 2
        self.table.setFixedHeight(header_height + rows * ROW_HEIGHT + frame + 2)

    def _update_title_and_count(self):
        count = len(self.devices)
        self.setWindowTitle(f"Device Online Monitor ({count} device{'s' if count != 1 else ''})")
        text = f"Monitoring {count} of {self.MAX_DEVICES} devices"
        if count == 0:
            text = "No devices yet: check devices in Net Scan and choose Add to monitor"
        elif count >= self.MAX_DEVICES:
            text += "  (limit reached)"
        self.count_label.setText(text)

    def apply_theme_colors(self):
        """(Re)apply theme-dependent colours: swatches, status text and the graph."""
        self._series = theme.series_colors(self.MAX_DEVICES)
        for row in range(self.table.rowCount()):
            ip_item = self.table.item(row, self.COLUMNS["IP"])
            name_item = self.table.item(row, self.COLUMNS["Device"])
            if ip_item and name_item:
                name_item.setIcon(self._swatch_icon(self._device_color(ip_item.text())))
            status_item = self.table.item(row, self.COLUMNS["Status"])
            if status_item and status_item.data(Qt.ItemDataRole.UserRole) is not None:
                self._set_status(status_item, bool(status_item.data(Qt.ItemDataRole.UserRole)))
        if self.figure is not None:
            self._style_axes()
            c = self._graph_colors
            self.canvas.parentWidget().setStyleSheet(
                f"QFrame#graphCard {{ background: {c['surface']}; border: 1px solid {c['border']}; border-radius: 8px; }}"
            )
            self._update_graph()

    def _device_color(self, ip):
        slot = self._color_slots.get(ip, 0)
        return self._series[slot % len(self._series)]

    @staticmethod
    def _swatch_icon(color):
        pixmap = QPixmap(20, 20)
        pixmap.setDevicePixelRatio(2.0)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(QRectF(0.5, 0.5, 9, 9), 2.5, 2.5)
        painter.end()
        return QIcon(pixmap)

    def _set_status(self, item, is_online):
        c = theme.colors()
        item.setText("●  Online" if is_online else "●  Offline")
        item.setForeground(QColor(c["online"] if is_online else c["error"]))
        item.setData(Qt.ItemDataRole.UserRole, bool(is_online))

    # ------------------------------------------------------------- devices

    def _make_item(self, text, mono=False):
        item = QTableWidgetItem(text)
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        if mono:
            item.setFont(self.mono_font)
        return item

    def _add_device_row(self, device):
        row = self.table.rowCount()
        self.table.insertRow(row)
        ip = device.get("ip", "")
        name_item = self._make_item(self._display_hostname(device.get("hostname"), ip))
        name_item.setIcon(self._swatch_icon(self._device_color(ip)))
        self.table.setItem(row, self.COLUMNS["Device"], name_item)
        self.table.setItem(row, self.COLUMNS["IP"], self._make_item(ip, mono=True))
        self.table.setItem(row, self.COLUMNS["MAC"], self._make_item(device.get("mac", ""), mono=True))
        self.table.setItem(row, self.COLUMNS["Status"], self._make_item("…"))
        for col_name in ("Now", "Avg 1m", "Loss 1m", "Avg 5m", "Loss 5m"):
            self.table.setItem(row, self.COLUMNS[col_name], self._make_item("--", mono=True))

    def _add_new_devices(self, new_devices):
        """Add devices up to MAX_DEVICES; remembers how many were turned away."""
        added_devices = []
        skipped = 0
        for device in new_devices:
            ip = device.get("ip", "")
            if not ip or ip in self.monitored_ips:
                continue
            if len(self.devices) >= self.MAX_DEVICES:
                skipped += 1
                continue
            device = dict(device)
            used = set(self._color_slots.values())
            self._color_slots[ip] = next(i for i in range(self.MAX_DEVICES) if i not in used)
            self.devices.append(device)
            self.monitored_ips.add(ip)
            self._add_device_row(device)
            self.graph_data[ip] = {"times": [], "responses": []}
            added_devices.append(device)

        if added_devices:
            if self.ping_worker:
                self.ping_worker.add_devices(added_devices)
            self._start_hostname_resolution(added_devices)
        self.last_skipped_count = skipped
        if skipped:
            QMessageBox.information(
                self,
                "Monitor Limit",
                f"The monitor tracks up to {self.MAX_DEVICES} devices at once.\n"
                f"{skipped} device(s) were not added. Remove some first to make room.",
            )
        self._fit_table_height()
        self._update_title_and_count()

    def _start_ping_worker(self):
        """Start the continuous ping worker (it accepts devices added later)."""
        if self.ping_worker:
            self.ping_worker.stop()
            self.ping_worker.wait()

        self.ping_worker = ContinuousPingStatsWorker([], ping_interval_sec=1)
        self.ping_worker.stats_updated.connect(self._on_stats_updated)
        self.ping_worker.status_update.connect(self._on_worker_status)
        self.ping_worker.worker_finished.connect(self._on_worker_finished)
        retain_thread(self.ping_worker).start()

    @pyqtSlot(str, dict)
    def _on_stats_updated(self, device_ip, stats):
        """Update table row with new ping stats."""
        if device_ip not in self.monitored_ips:
            return
        row = self._find_row_by_ip(device_ip)
        if row is None:
            return

        def set_text(column, text):
            item = self.table.item(row, self.COLUMNS[column])
            if item:
                item.setText(text)

        current_ms = stats.get("current_response_time")
        set_text("Now", f"{current_ms} ms" if current_ms is not None else "--")
        status_item = self.table.item(row, self.COLUMNS["Status"])
        if status_item:
            self._set_status(status_item, current_ms is not None)

        avg_1m = stats.get("avg_response_time_1min")
        set_text("Avg 1m", f"{avg_1m:.1f} ms" if avg_1m is not None else "--")
        loss_1m = stats.get("packet_loss_1min", 0)
        set_text("Loss 1m", f"{loss_1m:.1f}%" if loss_1m > 0 else "0%")
        avg_5m = stats.get("avg_response_time_5min")
        set_text("Avg 5m", f"{avg_5m:.1f} ms" if avg_5m is not None else "--")
        loss_5m = stats.get("packet_loss_5min", 0)
        set_text("Loss 5m", f"{loss_5m:.1f}%" if loss_5m > 0 else "0%")

        if self.figure is not None and device_ip in self.graph_data:
            # Plot the rolling 5-minute average (per the spec and the graph title),
            # not the raw, noisy per-ping latency.
            if avg_5m is not None:
                now = time.time()
                data = self.graph_data[device_ip]
                data["times"].append(now)
                data["responses"].append(avg_5m)
                cutoff = now - 300
                while data["times"] and data["times"][0] <= cutoff:
                    data["times"].pop(0)
                    data["responses"].pop(0)

            # Redraw every ~5 seconds to avoid excessive repaints.
            if time.time() - self.last_graph_update >= 5:
                self._update_graph()
                self.last_graph_update = time.time()

    @pyqtSlot(str)
    def _on_worker_status(self, message):
        pass

    @pyqtSlot()
    def _on_worker_finished(self):
        pass

    def _toggle_pause(self):
        """Toggle pause/resume of ping tests."""
        if not self.ping_worker:
            return
        if self._is_paused:
            self.ping_worker.resume()
            self.start_stop_button.setText("Pause")
        else:
            self.ping_worker.pause()
            self.start_stop_button.setText("Resume")
        self._is_paused = not self._is_paused

    def _delete_selected_rows(self):
        """Delete selected rows from the monitor."""
        selected_rows = sorted({idx.row() for idx in self.table.selectedIndexes()}, reverse=True)
        if not selected_rows:
            QMessageBox.information(self, "No Selection", "Click rows to select them, then remove.")
            return

        ips_to_remove = []
        for row in selected_rows:
            item = self.table.item(row, self.COLUMNS["IP"])
            if item:
                ips_to_remove.append(item.text())
            self.table.removeRow(row)

        self.devices = [d for d in self.devices if d.get("ip") not in ips_to_remove]
        self.monitored_ips = {device.get("ip") for device in self.devices if device.get("ip")}
        if self.ping_worker:
            self.ping_worker.remove_devices(ips_to_remove)
        for ip in ips_to_remove:
            self.graph_data.pop(ip, None)
            self._color_slots.pop(ip, None)  # frees the colour for the next device
        self._update_graph()
        self._fit_table_height()
        self._update_title_and_count()

    def _export_to_csv(self):
        """Export current stats to CSV file."""
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filepath = os.path.join(os.path.expanduser("~"), "Desktop", f"NetT-PingMonitor_{timestamp}.csv")
        try:
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                header = list(self.COLUMNS.keys())
                writer.writerow(["Ping Monitor Export - " + datetime.datetime.now().isoformat()])
                writer.writerow(header)
                for row in range(self.table.rowCount()):
                    row_data = []
                    for col_name in header:
                        item = self.table.item(row, self.COLUMNS[col_name])
                        text = item.text() if item else ""
                        row_data.append(text.replace("●", "").strip())
                    writer.writerow(row_data)
            QMessageBox.information(self, "Export Successful", f"Data exported to:\n{filepath}")
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Error: {e}")

    # --------------------------------------------------------------- graph

    def _update_graph(self):
        """Redraw the graph; each line uses the same colour as its table swatch."""
        if self.figure is None:
            return

        self.ax.clear()
        self._style_axes()

        series = [(ip, data) for ip, data in self.graph_data.items() if data["responses"]]
        if not series:
            self.ax.text(0.5, 0.5, "Waiting for data…", ha="center", va="center",
                         transform=self.ax.transAxes, fontsize=10, color=self._graph_colors["muted"])
            self.canvas.draw_idle()
            return

        min_time = min(data["times"][0] for _, data in series)
        for ip, data in series:
            rel_times = [(t - min_time) / 60.0 for t in data["times"]]
            line, = self.ax.plot(rel_times, data["responses"], linewidth=1.8, color=self._device_color(ip),
                                 solid_capstyle="round", solid_joinstyle="round")
            line.set_label(self._get_device_hostname(ip))
        self.ax.set_ylim(bottom=0)
        self.canvas.draw_idle()

    def _style_axes(self):
        """Match the graph to the app theme (light or dark)."""
        c = theme.colors()
        self._graph_colors = c
        self.figure.set_facecolor(c["surface"])
        self.ax.set_facecolor(c["surface"])
        self.ax.set_xlabel("Minutes", fontsize=8.5, color=c["muted"])
        self.ax.set_ylabel("ms", fontsize=8.5, color=c["muted"])
        self.ax.set_title("5-minute average response time", fontsize=10, fontweight="bold", color=c["text"], loc="left")
        self.ax.tick_params(colors=c["muted"], labelsize=8, length=0)
        for spine in self.ax.spines.values():
            spine.set_visible(False)
        self.ax.grid(True, axis="y", color=c["border"], linewidth=0.8)
        self.ax.set_axisbelow(True)

    # ----------------------------------------------------------- hostnames

    def _get_device_hostname(self, ip):
        row = self._find_row_by_ip(ip)
        if row is not None:
            item = self.table.item(row, self.COLUMNS["Device"])
            if item:
                text = item.text().strip()
                if text and not self._is_placeholder_hostname(text, ip):
                    return text
        return ip

    def _find_row_by_ip(self, ip):
        """Locate current table row for an IP (works even after sorting/removal)."""
        ip_col = self.COLUMNS["IP"]
        for row in range(self.table.rowCount()):
            item = self.table.item(row, ip_col)
            if item and item.text() == ip:
                return row
        return None

    def _is_placeholder_hostname(self, hostname, ip):
        value = (hostname or "").strip()
        if not value:
            return True
        return value.lower() in {"unknown", "(resolving...)", "---"} or value == ip

    def _display_hostname(self, hostname, ip):
        if self._is_placeholder_hostname(hostname, ip):
            return "(resolving...)"
        return hostname

    def _start_hostname_resolution(self, devices):
        """Resolve missing hostnames asynchronously for monitor rows."""
        unresolved = [
            {"ip": d.get("ip", ""), "mac": d.get("mac", "")}
            for d in devices
            if d.get("ip") and self._is_placeholder_hostname(d.get("hostname"), d.get("ip"))
        ]
        if not unresolved:
            return

        worker = HostnameWorker(unresolved, self.hostname_cache)
        worker.hostname_updated.connect(
            lambda idx, hostname, device_list=unresolved: self._on_hostname_resolved(
                device_list[idx].get("ip", ""), hostname
            )
        )
        worker.finished.connect(lambda w=worker: self._cleanup_hostname_worker(w))
        self._hostname_workers.append(worker)
        retain_thread(worker).start()

    def _cleanup_hostname_worker(self, worker):
        if worker in self._hostname_workers:
            self._hostname_workers.remove(worker)

    def _on_hostname_resolved(self, ip, hostname):
        if not ip:
            return
        resolved = (hostname or "").strip()
        if self._is_placeholder_hostname(resolved, ip):
            resolved = ip  # show the IP rather than "(resolving...)" forever

        for device in self.devices:
            if device.get("ip") == ip:
                device["hostname"] = resolved
                break
        row = self._find_row_by_ip(ip)
        if row is not None:
            item = self.table.item(row, self.COLUMNS["Device"])
            if item:
                item.setText(resolved)

    # ------------------------------------------------------------ lifecycle

    def _load_settings(self):
        # Use the app's settings.ini; a bare QSettings() (no org/app name set) writes
        # to an "Unknown Organization" registry key instead.
        settings = self._settings or QSettings()
        geometry = settings.value("device_online_tool/geometry")
        if geometry:
            self.restoreGeometry(geometry)

    def _save_settings(self):
        settings = self._settings or QSettings()
        settings.setValue("device_online_tool/geometry", self.saveGeometry())

    def closeEvent(self, event):
        """Clean up when window closes."""
        if self.ping_worker:
            # Stop without blocking the UI: the worker is retained until it exits.
            self.ping_worker.stop()
            self.ping_worker = None
        for worker in list(self._hostname_workers):
            worker.request_stop()
        self._save_settings()
        type(self)._instance = None
        type(self)._is_initialized = False
        event.accept()
