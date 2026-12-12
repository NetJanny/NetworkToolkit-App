import ipaddress
import re
import subprocess
from datetime import datetime

from PyQt6.QtCore import QItemSelectionModel, QPointF, QRectF, QSize, Qt, QUrl
from PyQt6.QtGui import QBrush, QColor, QDesktopServices, QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QStyledItemDelegate,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ui import icons, theme
from scanner_workers import (
    ArpScanWorker, HostnameWorker, PingWorker, PortScanWorker, TaskWorker, host_count, is_real_mac, retain_thread,
)

# Scans larger than this ask for confirmation (a /20 is 4094 hosts).
LARGE_SCAN_HOST_THRESHOLD = 4096


class CheckBoxHeader(QHeaderView):
    def __init__(self, orientation, parent=None):
        super().__init__(orientation, parent)
        self._checked = False
        self.setSectionsClickable(True)

    def setChecked(self, checked):
        self._checked = bool(checked)
        self.viewport().update()

    def paintSection(self, painter, rect, logical_index):
        painter.save()
        super().paintSection(painter, rect, logical_index)
        painter.restore()
        if logical_index == 0:
            self._paint_themed_checkbox(painter, rect)

    def _paint_themed_checkbox(self, painter, rect):
        # Style sheets don't reach a checkbox painted inside a header, so draw it
        # to match the themed QCheckBox look (rounded box, accent fill, white tick).
        c = theme.colors()
        size = 16
        box = QRectF(rect.x() + (rect.width() - size) / 2, rect.y() + (rect.height() - size) / 2, size, size)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._checked:
            painter.setPen(QPen(QColor(c["accent"]), 1))
            painter.setBrush(QColor(c["accent"]))
        else:
            painter.setPen(QPen(QColor(c["border_strong"]), 1))
            painter.setBrush(QColor(c["input"]))
        painter.drawRoundedRect(box.adjusted(0.5, 0.5, -0.5, -0.5), 4, 4)
        if self._checked:
            tick = QPainterPath(QPointF(box.x() + 3.5, box.y() + 8.5))
            tick.lineTo(box.x() + 6.5, box.y() + 11.5)
            tick.lineTo(box.x() + 12.5, box.y() + 4.5)
            pen = QPen(QColor(c["accent_text"]), 2)
            pen.setCapStyle(Qt.PenCapStyle.RoundCap)
            pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
            painter.setPen(pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(tick)
        painter.restore()


class KeepForegroundDelegate(QStyledItemDelegate):
    """Selected rows normally repaint text in the selection colour, which turned the
    green/amber status dots black or white on checked rows. Keep the item's colour."""

    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        brush = index.data(Qt.ItemDataRole.ForegroundRole)
        if brush is not None:
            color = brush.color() if isinstance(brush, QBrush) else QColor(brush)
            option.palette.setColor(QPalette.ColorRole.HighlightedText, color)


# Online column: state -> (symbol, theme colour, description). Shape and colour both
# differ, so the states can be told apart without relying on colour.
ONLINE_STATES = {
    "online": ("●", "online", "Online: replying to ping"),
    "no_ping": ("○", "warning", "Up, but not replying to ping (found by ARP or an open port)"),
    "offline": ("●", "error", "Offline: seen in an earlier scan, no response in the latest one"),
    "unknown": ("–", "muted", "Not checked yet"),
}


# Where the telling part of a company name ends.
_COMPANY_WORDS_RE = re.compile(
    r"[\s,]+(?:\(|(?:co|inc|ltd|llc|gmbh|bv|ag|corp|corporation|corporate|company|technology|technologies|systems|"
    r"electronics|lighting|limited|international)\b)", re.IGNORECASE,
)


class IPTableWidgetItem(QTableWidgetItem):
    def __lt__(self, other):
        try:
            left = tuple(int(part) for part in self.text().split("."))
            right = tuple(int(part) for part in other.text().split("."))
            return left < right
        except Exception:
            return super().__lt__(other)


class NetScanTabMixin:
    # Ports offered in the right-click "Open in browser" / "Connect via SSH" menus.
    HTTP_PORTS = {80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9080}
    HTTPS_PORTS = {443, 4443, 5001, 8006, 8443, 9443, 10443}
    # Open ports that are certainly not SSH, so they aren't offered as SSH targets.
    NOT_SSH_PORTS = {21, 23, 25, 53, 110, 123, 135, 137, 138, 139, 143, 445, 993, 995, 3389} | HTTP_PORTS | HTTPS_PORTS

    # Used until the user resizes a column (then the saved width wins).
    DEFAULT_SCAN_COLUMN_WIDTHS = {2: 170, 3: 120, 4: 150, 5: 170, 6: 105, 8: 220}

    class ScanNoWheelComboBox(QComboBox):
        def wheelEvent(self, event):
            event.ignore()

    def _set_net_scan_message(self, message, timeout=3500):
        if hasattr(self, "status_bar"):
            self.status_bar.showMessage(message, timeout)

    def _set_net_scan_interaction_enabled(self, enabled):
        """Enable/disable scan tab controls based on NIC readiness."""
        controls = [
            "arp_scan_button",
            "cancel_scan_button",
            "open_device_online_tool_button",
            "export_data_button",
            "persistent_checkbox",
            "scan_interface_combo",
            "scan_target_combo",
            "device_table",
        ]
        for name in controls:
            widget = getattr(self, name, None)
            if widget is not None:
                widget.setEnabled(bool(enabled))

        if enabled:
            self.cancel_scan_button.setEnabled(False)
            if hasattr(self, "_update_selection_action_buttons"):
                self._update_selection_action_buttons()

    def _refresh_scan_interface_list(self):
        if not hasattr(self, "scan_interface_combo"):
            return

        selected_iface = self.scan_interface_combo.currentData()
        active_iface = getattr(self, "_default_interface_id", None)
        self.scan_interface_combo.blockSignals(True)
        self.scan_interface_combo.clear()

        has_interface_data = bool(self._interface_id_to_name)
        if not has_interface_data:
            self.scan_interface_combo.addItem("Waiting for NIC information...", "")
            self.scan_interface_combo.blockSignals(False)
            if hasattr(self, "_set_net_scan_interaction_enabled"):
                self._set_net_scan_interaction_enabled(False)
            return

        self.scan_interface_combo.addItem("Auto-select active interface", active_iface or "")

        for iface_id, iface_name in sorted(self._interface_id_to_name.items(), key=lambda row: row[1].lower()):
            iface_ip = self._interface_id_to_ip.get(iface_id, "") if hasattr(self, "_interface_id_to_ip") else ""
            apipa_label = " (APIPA)" if (iface_ip and iface_ip.startswith("169.254.")) else ""
            display_name = f"{iface_name} ({iface_ip})" if iface_ip else iface_name
            self.scan_interface_combo.addItem(display_name + apipa_label, iface_id)

        preferred_iface = selected_iface or active_iface
        restore_index = self.scan_interface_combo.findData(preferred_iface)
        if restore_index >= 0:
            self.scan_interface_combo.setCurrentIndex(restore_index)
        elif self.scan_interface_combo.count() > 0:
            self.scan_interface_combo.setCurrentIndex(0)
        self.scan_interface_combo.blockSignals(False)

        if hasattr(self, "_set_net_scan_interaction_enabled"):
            self._set_net_scan_interaction_enabled(True)

    def _scan_history_entries(self):
        values = self.settings.value("scan_target_history", "")
        if isinstance(values, str):
            return [item.strip() for item in values.split("||") if item.strip()]
        if isinstance(values, list):
            return [str(item).strip() for item in values if str(item).strip()]
        return []

    def _update_scan_target_suggestions(self):
        if not hasattr(self, "scan_target_combo"):
            return

        current_text = self.scan_target_combo.currentText().strip()
        self.scan_target_combo.blockSignals(True)
        self.scan_target_combo.clear()
        defaults = ["192.168.1.1/24", "10.1.1.1/24", "192.168.0.1/24", "10.0.0.1/24"]
        history = self._scan_history_entries()
        merged = []
        for value in history + defaults:
            if value and value not in merged:
                merged.append(value)
        for value in merged[:14]:
            self.scan_target_combo.addItem(value)
        self.scan_target_combo.setCurrentText(current_text)
        self.scan_target_combo.blockSignals(False)

    def _remember_scan_target(self, value):
        text = (value or "").strip()
        if not text:
            return

        history = self._scan_history_entries()
        history = [item for item in history if item != text]
        history.insert(0, text)
        history = history[:10]
        self.settings.setValue("scan_target_history", "||".join(history))
        self._update_scan_target_suggestions()

    def _expand_scan_token(self, token):
        value = token.strip()
        if not value:
            return []

        if "-" in value:
            left, right = [part.strip() for part in value.split("-", 1)]
            start_ip = ipaddress.IPv4Address(left)
            if "." in right:
                end_ip = ipaddress.IPv4Address(right)
            else:
                octets = left.split(".")
                if len(octets) != 4:
                    raise ValueError(f"Invalid IP range start: {left}")
                end_ip = ipaddress.IPv4Address(".".join(octets[:3] + [right]))
            if int(end_ip) < int(start_ip):
                raise ValueError(f"Range end must be >= range start: {value}")
            return [str(net) for net in ipaddress.summarize_address_range(start_ip, end_ip)]

        if "/" in value:
            return [str(ipaddress.IPv4Network(value, strict=False))]

        single_ip = ipaddress.IPv4Address(value)
        return [f"{single_ip}/32"]

    def _build_net_scan_tab(self):
        outer_layout = QVBoxLayout()
        outer_layout.setContentsMargins(12, 12, 12, 12)
        self.net_scan_tab.setLayout(outer_layout)

        inner_box = self._make_tab_inner_box(outer_layout)
        layout = QVBoxLayout(inner_box)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        button_layout = QHBoxLayout()
        self.arp_scan_button = QPushButton("ARP Scan Network")
        self.arp_scan_button.clicked.connect(self.start_arp_scan)
        self.cancel_scan_button = QPushButton("Cancel Scan")
        self.cancel_scan_button.setEnabled(False)
        self.cancel_scan_button.clicked.connect(self.cancel_active_scan)
        theme.mark_primary(self.arp_scan_button)
        self.arp_scan_button.setMinimumHeight(30)
        self.cancel_scan_button.setMinimumHeight(30)

        # Device actions live in the table's right-click menu; this hint keeps them discoverable.
        self.scan_actions_hint = QLabel("Right-click a device for more actions")
        self.scan_actions_hint.setObjectName("mutedLabel")

        self.open_device_online_tool_button = self._make_toolbar_icon_button(
            "monitor", "Open the Device Online monitor (adds any checked devices)"
        )
        self.open_device_online_tool_button.clicked.connect(self.open_device_online_tool)
        self.export_data_button = self._make_toolbar_icon_button("export", "Export the scan table to CSV")
        self.export_data_button.clicked.connect(self.export_table_to_csv)
        # Keep the attribute name: other code calls persistent_checkbox.isChecked()/setChecked().
        self.persistent_checkbox = self._make_toolbar_icon_button(
            "pin", "Persistent results: keep devices between scans and update their values", checkable=True
        )
        self.persistent_checkbox.setChecked(self.settings.value("persistent_results", False, type=bool))
        self.persistent_checkbox.toggled.connect(self._on_persistent_toggled)

        button_layout.addWidget(self.arp_scan_button)
        button_layout.addWidget(self.cancel_scan_button)
        button_layout.addSpacing(8)
        button_layout.addWidget(self.scan_actions_hint)
        button_layout.addStretch(1)
        button_layout.addWidget(self.open_device_online_tool_button)
        button_layout.addWidget(self.export_data_button)
        button_layout.addWidget(self.persistent_checkbox)
        layout.addLayout(button_layout)

        subnet_layout = QHBoxLayout()
        self.scan_interface_combo = self.ScanNoWheelComboBox()
        self.scan_interface_combo.setMinimumHeight(30)
        self.scan_interface_combo.setMinimumWidth(250)
        subnet_layout.addWidget(self.scan_interface_combo)

        subnet_layout.addWidget(QLabel("Targets (CIDR/IP/range):"))
        self.scan_target_combo = self.ScanNoWheelComboBox()
        self.scan_target_combo.setEditable(True)
        self.scan_target_combo.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.scan_target_combo.setMinimumHeight(30)
        self.scan_target_combo.setMinimumWidth(360)
        if self.scan_target_combo.lineEdit():
            self.scan_target_combo.lineEdit().setPlaceholderText("e.g., 192.168.1.0/24, 10.1.1.1/24, 192.168.1.20-140")
        self.scan_target_combo.setToolTip(
            "Examples: 192.168.1.0/24, 10.1.1.1/24, 192.168.1.20-140, 192.168.1.20-192.168.1.140"
        )
        self.subnet_edit = self.scan_target_combo
        subnet_layout.addWidget(self.scan_target_combo, 1)
        layout.addLayout(subnet_layout)

        self._refresh_scan_interface_list()
        self._update_scan_target_suggestions()

        self._set_net_scan_interaction_enabled(False)

        self.device_table = QTableWidget()
        self.device_table.setColumnCount(10)
        self.device_table.setHorizontalHeaderLabels(
            ["", "", "Hostname", "IP", "MAC", "Vendor", "Ping (ms)", "Online", "Open Ports", "Notes"]
        )
        self.device_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.device_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.device_table.setEditTriggers(
            QAbstractItemView.EditTrigger.DoubleClicked |
            QAbstractItemView.EditTrigger.EditKeyPressed |
            QAbstractItemView.EditTrigger.SelectedClicked
        )
        self.device_table.setAlternatingRowColors(True)
        self.device_table.setSortingEnabled(True)

        check_header = CheckBoxHeader(Qt.Orientation.Horizontal, self.device_table)
        self.device_table.setHorizontalHeader(check_header)

        header = self.device_table.horizontalHeader()
        header.setSectionsMovable(True)
        header.setFirstSectionMovable(False)
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(7, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(8, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(9, QHeaderView.ResizeMode.Interactive)
        self.device_table.setColumnWidth(0, 30)
        self.device_table.setColumnWidth(1, 52)
        self.device_table.setColumnWidth(7, 58)
        for column, width in self.DEFAULT_SCAN_COLUMN_WIDTHS.items():
            self.device_table.setColumnWidth(column, width)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.device_table.setShowGrid(False)
        self.device_table.setWordWrap(False)
        self.device_table.verticalHeader().setVisible(False)
        self.device_table.verticalHeader().setDefaultSectionSize(28)
        self.device_table.setItemDelegateForColumn(7, KeepForegroundDelegate(self.device_table))

        check_header.sectionClicked.connect(self.on_header_section_clicked)
        self.device_table.cellClicked.connect(self.on_table_cell_clicked)
        self.device_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.device_table.customContextMenuRequested.connect(self._show_device_context_menu)
        self.device_table.itemChanged.connect(self.on_device_table_item_changed)
        header.sectionMoved.connect(self.on_table_section_moved)
        self.scan_notice = QLabel("")
        self.scan_notice.setWordWrap(True)
        self.scan_notice.setVisible(False)
        layout.addWidget(self.scan_notice)
        layout.addWidget(self.device_table)

    def on_table_cell_clicked(self, row, column):
        if column == 0:
            checkbox = self._get_row_checkbox(row)
            if not checkbox:
                return
            checkbox.setChecked(not checkbox.isChecked())
            return

        if column in (3, 4):
            item = self.device_table.item(row, column)
            if item:
                copied_text = item.text().strip()
                QApplication.clipboard().setText(copied_text)
                label = "IP" if column == 3 else "MAC"
                self.status_bar.showMessage(f"{label} copied: {copied_text}", 2500)
            return

        if column == 7:
            name = self.device_table.item(row, 2).text().strip()
            ip = self.device_table.item(row, 3).text().strip()
            state = self.device_table.item(row, 7).data(Qt.ItemDataRole.UserRole)
            label = f"{name} ({ip})" if name and name != "---" else ip
            self.status_bar.showMessage(f"{label}  |  {ONLINE_STATES[state][2]}", 8000)

    def _build_action_cell(self, ip):
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        browser_button = QToolButton()
        browser_button.setAutoRaise(True)
        if getattr(self, "_globe_icon_cache", None) is None:
            self._globe_icon_cache = icons.icon("globe")
        browser_button.setIcon(self._globe_icon_cache)
        browser_button.setProperty("iconName", "globe")
        browser_button.setIconSize(QSize(16, 16))
        browser_button.setFixedSize(QSize(18, 18))
        browser_button.setToolTip(f"Open http://{ip} in browser")
        browser_button.clicked.connect(lambda _checked=False, target_ip=ip: self.open_ip_in_browser(target_ip))
        layout.addWidget(browser_button)

        ssh_button = QToolButton()
        ssh_button.setAutoRaise(True)
        if getattr(self, "_lock_icon_cache", None) is None:
            self._lock_icon_cache = icons.icon("terminal")
        ssh_button.setIcon(self._lock_icon_cache)
        ssh_button.setProperty("iconName", "terminal")
        ssh_button.setIconSize(QSize(16, 16))
        ssh_button.setFixedSize(QSize(18, 18))
        ssh_button.setToolTip(f"Open an SSH session to {ip}")
        ssh_button.clicked.connect(lambda _checked=False, target_ip=ip: self.open_ssh_prompt(target_ip))
        layout.addWidget(ssh_button)

        return container

    def _refresh_icon_colors(self):
        """Redraw the toolbar and row icons in the current theme's colours."""
        self._globe_icon_cache = icons.icon("globe")
        self._lock_icon_cache = icons.icon("terminal")
        row_icons = {"globe": self._globe_icon_cache, "terminal": self._lock_icon_cache}
        for button in self.device_table.findChildren(QToolButton):
            row_icon = row_icons.get(button.property("iconName"))
            if row_icon is not None:
                button.setIcon(row_icon)
        accent = theme.colors()["accent"]
        for button, name, checked_color in (
            (self.open_device_online_tool_button, "monitor", None),
            (self.export_data_button, "export", None),
            (self.persistent_checkbox, "pin", accent),
        ):
            button.setIcon(icons.icon(name, checked_color=checked_color))

    def _make_toolbar_icon_button(self, icon_name, tooltip, checkable=False):
        button = QToolButton()
        button.setProperty("toolbar", True)
        accent = theme.colors()["accent"]
        button.setIcon(icons.icon(icon_name, checked_color=accent if checkable else None))
        button.setIconSize(QSize(18, 18))
        button.setFixedSize(QSize(34, 32))
        button.setToolTip(tooltip)
        button.setCheckable(checkable)
        return button

    def _on_persistent_toggled(self, checked):
        self.settings.setValue("persistent_results", bool(checked))
        self._set_net_scan_message(
            "Persistent results on: devices are kept between scans." if checked
            else "Persistent results off: each scan starts with an empty table.",
            3000,
        )

    def open_ip_in_browser(self, ip):
        QDesktopServices.openUrl(QUrl(f"http://{ip}"))

    def open_url(self, url):
        QDesktopServices.openUrl(QUrl(url))

    def open_custom_url(self, ip):
        url, ok = QInputDialog.getText(self, "Open in Browser", "URL:", QLineEdit.EchoMode.Normal, f"http://{ip}:8080")
        url = (url or "").strip()
        if ok and url:
            if not url.lower().startswith(("http://", "https://")):
                url = "http://" + url
            self.open_url(url)

    def open_ssh_custom_port(self, ip):
        port, ok = QInputDialog.getInt(self, "SSH Port", f"Port for SSH to {ip}:", 22, 1, 65535)
        if ok:
            self.open_ssh_prompt(ip, port)

    def open_remote_desktop(self, ip, port=3389):
        target = ip if port == 3389 else f"{ip}:{port}"
        subprocess.Popen(["mstsc", f"/v:{target}"])

    def open_file_share(self, ip):
        subprocess.Popen(["explorer", f"\\\\{ip}"])

    def open_ssh_prompt(self, ip, port=22):
        username, ok = QInputDialog.getText(self, "SSH Username", f"Username for {ip}" + (f" (port {port})" if port != 22 else "") + ":")
        if not ok:
            return

        username = username.strip()
        if not username:
            QMessageBox.information(self, "SSH", "No username entered.")
            return
        # The value ends up on a cmd.exe command line; reject shell metacharacters.
        if not re.fullmatch(r"[\w.\-\\@]+", username):
            QMessageBox.warning(self, "SSH", "Username contains unsupported characters.")
            return

        ssh_target = f"{username}@{ip}"
        command = ["cmd", "/k", "ssh"]
        if int(port) != 22:
            command += ["-p", str(int(port))]
        # Always open a separate console window, even when launched from a terminal.
        subprocess.Popen(command + [ssh_target], creationflags=subprocess.CREATE_NEW_CONSOLE)

    def _get_row_checkbox(self, row):
        container = self.device_table.cellWidget(row, 0)
        if not container:
            return None
        return container.findChild(QCheckBox)

    def _is_row_checked(self, row):
        checkbox = self._get_row_checkbox(row)
        return bool(checkbox and checkbox.isChecked())

    def _set_row_checked(self, row, checked):
        checkbox = self._get_row_checkbox(row)
        if checkbox:
            checkbox.setChecked(bool(checked))

    def _set_header_select_all_state(self, checked):
        self._header_select_all_checked = bool(checked)
        self.device_table.horizontalHeader().setChecked(checked)

    def _all_rows_checked(self):
        if self.device_table.rowCount() == 0:
            return False
        for row in range(self.device_table.rowCount()):
            if not self._is_row_checked(row):
                return False
        return True

    def _any_rows_checked(self):
        for row in range(self.device_table.rowCount()):
            if self._is_row_checked(row):
                return True
        return False

    def _update_selection_action_buttons(self):
        hint = getattr(self, "scan_actions_hint", None)
        if hint is None:
            return
        checked = sum(1 for row in range(self.device_table.rowCount()) if self._is_row_checked(row))
        if checked:
            hint.setText(f"{checked} device{'s' if checked != 1 else ''} checked: right-click for actions")
        else:
            hint.setText("Right-click a device for more actions")

    def _checked_device_indexes(self):
        indexes = []
        for row in range(self.device_table.rowCount()):
            if self._is_row_checked(row):
                device_index = self._get_row_device_index(row)
                if device_index is not None:
                    indexes.append(device_index)
        return indexes

    def _scan_busy(self):
        if self.progress_bar.isVisible():
            self._set_net_scan_message("A scan is already running. Wait for it to finish or cancel it.")
            return True
        return False

    def _device_ports(self, device_index):
        try:
            return [int(p) for p in self.devices[device_index].get("ports") or []]
        except (IndexError, TypeError, ValueError):
            return []

    def _show_device_context_menu(self, pos):
        row = self.device_table.rowAt(pos.y())
        if row < 0:
            return
        device_index = self._get_row_device_index(row)
        if device_index is None:
            return
        device = self.devices[device_index]
        ip = device.get("ip", "")
        hostname_item = self.device_table.item(row, 2)
        hostname = hostname_item.text().strip() if hostname_item else ""
        mac = device.get("mac", "")
        open_ports = self._device_ports(device_index)

        # Group actions apply to all checked rows if the clicked row is one of them,
        # otherwise just to the clicked row (the usual file-explorer convention).
        targets = self._checked_device_indexes() if self._is_row_checked(row) else [device_index]
        count_label = f" ({len(targets)} devices)" if len(targets) > 1 else ""

        menu = QMenu(self)
        title = menu.addAction(f"{hostname}  ·  {ip}" if hostname and hostname != "---" else ip)
        title.setEnabled(False)
        menu.addSeparator()

        # Open in browser: discovered web ports first, then the defaults.
        web_menu = menu.addMenu(icons.icon("globe"), "Open in browser")
        urls = []
        for port in open_ports:
            if port in self.HTTPS_PORTS:
                urls.append((f"https://{ip}" + ("" if port == 443 else f":{port}"), True))
            elif port in self.HTTP_PORTS:
                urls.append((f"http://{ip}" + ("" if port == 80 else f":{port}"), True))
        for default in (f"http://{ip}", f"https://{ip}"):
            if default not in [u for u, _ in urls]:
                urls.append((default, False))
        for url, found in urls:
            action = web_menu.addAction(f"{url}    (open)" if found else url)
            action.triggered.connect(lambda _=False, u=url: self.open_url(u))
        web_menu.addSeparator()
        web_menu.addAction("Custom URL…").triggered.connect(lambda _=False: self.open_custom_url(ip))

        # Connect via SSH: 22 plus any open port that could plausibly be SSH.
        ssh_menu = menu.addMenu(icons.icon("terminal"), "Connect via SSH")
        ssh_ports = [22] + [p for p in open_ports if p != 22 and p not in self.NOT_SSH_PORTS]
        for port in ssh_ports:
            label = f"Port {port}" + ("  (default)" if port == 22 else "")
            if port in open_ports:
                label += "    (open)"
            ssh_menu.addAction(label).triggered.connect(lambda _=False, pt=port: self.open_ssh_prompt(ip, pt))
        ssh_menu.addSeparator()
        ssh_menu.addAction("Custom port…").triggered.connect(lambda _=False: self.open_ssh_custom_port(ip))

        if 3389 in open_ports:
            menu.addAction(icons.icon("desktop"), "Remote Desktop (3389)").triggered.connect(
                lambda _=False: self.open_remote_desktop(ip)
            )
        if 445 in open_ports or 139 in open_ports:
            menu.addAction(icons.icon("folder"), f"Open file share  \\\\{ip}").triggered.connect(
                lambda _=False: self.open_file_share(ip)
            )

        menu.addSeparator()
        copy_menu = menu.addMenu(icons.icon("copy"), "Copy")
        for label, value in (("IP address", ip), ("MAC address", mac), ("Hostname", hostname)):
            action = copy_menu.addAction(f"{label}:  {value}")
            action.setEnabled(bool(value) and value not in ("---", "UNKNOWN"))
            action.triggered.connect(lambda _=False, v=value, l=label: self._copy_to_clipboard(v, l))

        menu.addSeparator()
        busy = self.progress_bar.isVisible()
        ping_action = menu.addAction(icons.icon("ping"), f"Quick ping test{count_label}")
        ping_action.setEnabled(not busy)
        ping_action.triggered.connect(lambda _=False: self.start_ping(targets))
        ports_action = menu.addAction(icons.icon("ports"), f"Scan open ports{count_label}")
        ports_action.setEnabled(not busy)
        ports_action.triggered.connect(lambda _=False: self.start_port_scan(targets))
        menu.addAction(icons.icon("switch"), "Trace route").triggered.connect(lambda _=False: self._trace_route_to(ip))
        menu.addAction(icons.icon("monitor"), f"Add to monitor{count_label}").triggered.connect(
            lambda _=False: self.add_devices_to_monitor(targets)
        )

        menu.exec(self.device_table.viewport().mapToGlobal(pos))

    def _trace_route_to(self, ip):
        self.tabs.setCurrentWidget(self.network_tools_tab)
        self.tools_scroll.ensureWidgetVisible(self.tools_cards["trace"])
        self.trace_tool.trace_to(ip)

    def _copy_to_clipboard(self, value, label):
        QApplication.clipboard().setText(value)
        self._set_net_scan_message(f"{label} copied: {value}", 2500)

    def on_header_section_clicked(self, logical_index):
        if logical_index != 0:
            return
        self.toggle_select_all(not self._all_rows_checked())

    def _get_row_device_index(self, row):
        ip_item = self.device_table.item(row, 3)
        if not ip_item:
            return None
        return ip_item.data(Qt.ItemDataRole.UserRole)

    def _row_for_device_index(self, device_index):
        for row in range(self.device_table.rowCount()):
            if self._get_row_device_index(row) == device_index:
                return row
        return None

    def on_checkbox_state_changed(self, _state):
        self.sync_checked_row_selection()

    def sync_checked_row_selection(self):
        selection_model = self.device_table.selectionModel()
        if not selection_model:
            return

        for row in range(self.device_table.rowCount()):
            if self._get_row_device_index(row) is None:
                continue

            index = self.device_table.model().index(row, 0)
            if self._is_row_checked(row):
                selection_model.select(
                    index,
                    QItemSelectionModel.SelectionFlag.Select | QItemSelectionModel.SelectionFlag.Rows,
                )
            else:
                selection_model.select(
                    index,
                    QItemSelectionModel.SelectionFlag.Deselect | QItemSelectionModel.SelectionFlag.Rows,
                )

        self._set_header_select_all_state(self._all_rows_checked())
        self._update_selection_action_buttons()

    def start_arp_scan(self):
        if self.progress_bar.isVisible():
            return
        self._arp_cancel_requested = False
        self._scan_seen = set()  # (ip, mac)
        self._shared_ips = {}
        self.scan_notice.setVisible(False)
        if not self.persistent_checkbox.isChecked():
            self.device_table.setRowCount(0)
            self.devices = []
            self._set_header_select_all_state(False)

        selected_iface = self.scan_interface_combo.currentData() if hasattr(self, "scan_interface_combo") else None
        selected_iface = selected_iface or None
        selected_iface_label = self.scan_interface_combo.currentText() if selected_iface else ""
        subnets_text = self.scan_target_combo.currentText().strip() if hasattr(self, "scan_target_combo") else ""
        if subnets_text:
            try:
                networks = []
                for token in [s.strip() for s in subnets_text.split(",") if s.strip()]:
                    networks.extend(self._expand_scan_token(token))
                networks = [n for n in networks if n]
            except ValueError as exc:
                self._set_net_scan_message(f"Invalid scan target: {exc}", 5500)
                return
            if not networks:
                self._set_net_scan_message("No valid scan targets found.", 3500)
                return
            self._remember_scan_target(subnets_text)
        else:
            network = self.get_local_network(selected_iface)
            if not network:
                self._set_net_scan_message("Could not determine local network for selected interface.", 5000)
                return
            networks = [network]

        try:
            total_hosts = sum(host_count(n) for n in networks)
        except ValueError as exc:
            self._set_net_scan_message(f"Invalid scan target: {exc}", 5500)
            return
        if total_hosts > LARGE_SCAN_HOST_THRESHOLD:
            reply = QMessageBox.question(
                self,
                "Large Scan",
                f"This will scan {total_hosts:,} addresses and may take a long time.\n\nContinue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        # A hostname lookup from the previous scan reports results by list index; if
        # the table is being rebuilt those indices would land on the wrong rows.
        old_hostname_worker = getattr(self, "hostname_worker", None)
        if old_hostname_worker is not None:
            try:
                old_hostname_worker.hostname_updated.disconnect()
            except (TypeError, RuntimeError):
                pass
            old_hostname_worker.request_stop()
            self.hostname_worker = None
        old_names_worker = getattr(self, "names_worker", None)
        if old_names_worker is not None:
            old_names_worker.item.disconnect()
            old_names_worker.request_stop()
            self.names_worker = None

        # Re-sorting the table after every inserted row is O(n^2); sort once at the end.
        self._sorting_before_scan = self.device_table.isSortingEnabled()
        self.device_table.setSortingEnabled(False)

        self.progress_bar.setVisible(True)
        self.status_bar.showMessage("Starting ARP scan...")
        self.arp_scan_button.setEnabled(False)
        self.cancel_scan_button.setEnabled(True)

        self.arp_worker = ArpScanWorker(networks, self.chunk_size, iface=selected_iface, iface_label=selected_iface_label)
        self.progress_bar.setRange(0, self.arp_worker.total_ips)
        self.arp_worker.device_found.connect(self.add_device)
        self.arp_worker.shared_found.connect(self._on_shared_found)
        self.arp_worker.scan_finished.connect(self.finish_arp_scan)
        self.arp_worker.status_update.connect(self.status_bar.showMessage)
        self.arp_worker.progress_update.connect(self.progress_bar.setValue)
        self.arp_worker.current_ip_update.connect(lambda ip: self.status_bar.showMessage(f"Scanning: {ip}"))
        retain_thread(self.arp_worker).start()

    def cancel_active_scan(self):
        cancelled = False

        arp_worker = getattr(self, "arp_worker", None)
        if arp_worker and arp_worker.isRunning():
            self._arp_cancel_requested = True
            arp_worker.request_stop()
            cancelled = True

        ping_worker = getattr(self, "ping_worker", None)
        if ping_worker and ping_worker.isRunning():
            ping_worker.request_stop()
            cancelled = True

        port_worker = getattr(self, "port_worker", None)
        if port_worker and port_worker.isRunning():
            port_worker.request_stop()
            cancelled = True

        if cancelled:
            self.status_bar.showMessage("Cancelling active scan...")
            self.cancel_scan_button.setEnabled(False)
        else:
            self.cancel_scan_button.setEnabled(False)

    def _find_row_for(self, ip, mac):
        """Row of this device from an earlier scan, or -1. A row with another MAC is reused
        (the address has a new owner) unless that device answered this scan as well."""
        reusable = -1
        for row in range(self.device_table.rowCount()):
            item = self.device_table.item(row, 3)
            if item is None or item.text().strip() != ip:
                continue
            known = self.device_table.item(row, 4).text()
            if known == mac:
                return row
            if reusable < 0 and (ip, known) not in self._scan_seen:
                reusable = row
        return reusable

    def _on_shared_found(self, shared):
        """Several devices use one address: give each its own row and mark them."""
        self._shared_ips = shared
        for ip, macs in shared.items():
            for mac in macs:
                if (ip, mac) not in self._scan_seen:
                    self.add_device({"ip": ip, "mac": mac, "ports": []})
        for device in self.devices:
            macs = shared.get(device["ip"], [])
            device["shared_with"] = [mac for mac in macs if mac != device["mac"]] if device["mac"] in macs else []
        self._paint_shared_addresses()

    def _paint_shared_addresses(self):
        for row in range(self.device_table.rowCount()):
            index = self._get_row_device_index(row)
            others = self.devices[index].get("shared_with") if index is not None else None
            item = self.device_table.item(row, 3)
            if others:
                item.setForeground(QColor(theme.colors()["warning"]))
                item.setToolTip(f"Also using {item.text()}: {', '.join(others)}.\nPing and open ports can come from "
                                "either device. Give one of them a different address.")
            else:
                item.setData(Qt.ItemDataRole.ForegroundRole, None)
                item.setToolTip("")

    def _vendor_text(self, device):
        """Maker of the network adapter, and the device's own model if it told us."""
        vendor = self.oui_dict.get(device["mac"].upper().replace(":", "")[:6], "Unknown")
        model = str(self._cache_record_for_device(device["ip"], device["mac"]).get("model", ""))
        if not model:
            return vendor
        # "Zhejiang Dahua Technology Co., Ltd." would leave no room for the model.
        short = _COMPANY_WORDS_RE.split(vendor, maxsplit=1)[0].strip(" ,") or vendor
        if vendor == "Unknown" or model.lower().startswith(short.lower()):
            return model
        return f"{short} · {model}"

    def _start_names_lookup(self):
        """After the normal lookup: ask devices without a name or model themselves."""
        missing = {}
        for index, device in enumerate(self.devices):
            row = self._row_for_device_index(index)
            if row is None or not device.get("seen") or device.get("shared_with"):
                continue
            record = self._cache_record_for_device(device["ip"], device["mac"])
            if self.device_table.item(row, 2).text() in ("", "---") or not record.get("model"):
                missing[device["ip"]] = index
        if not missing:
            return

        def job(worker):
            from device_names import find_names

            for ip, (name, model) in find_names(list(missing), worker.stopped).items():
                worker.item.emit((missing[ip], name, model))

        self.names_worker = TaskWorker(job)
        self.names_worker.item.connect(self._on_device_name)
        self.names_worker.done.connect(lambda _error: self.save_hostname_cache())
        retain_thread(self.names_worker).start()

    def _on_device_name(self, item):
        index, name, model = item
        row = self._row_for_device_index(index)
        if row is None:
            return
        if name and self.device_table.item(row, 2).text() in ("", "---"):
            self.update_hostname(index, name)
            row = self._row_for_device_index(index)
        if model:
            self._update_hostname_cache_from_row(row)  # makes sure there is a record
            device = self.devices[index]
            self._cache_record_for_device(device["ip"], device["mac"])["model"] = model
            vendor_item = self.device_table.item(row, 5)
            vendor_item.setText(self._vendor_text(device))
            vendor_item.setToolTip(vendor_item.text())

    def _normalize_mac(self, mac):
        return (mac or "").strip().upper().replace("-", ":")

    def _cache_record_for_device(self, ip, mac):
        mac_key = self._normalize_mac(mac)
        record = self.hostname_cache.get(mac_key) if is_real_mac(mac_key) else None
        if isinstance(record, dict):
            return record
        ip_record = self.hostname_cache.get(ip)
        if isinstance(ip_record, dict):
            return ip_record
        return {}

    def _cached_note_for_device(self, ip, mac):
        note = self._cache_record_for_device(ip, mac).get("note", "")
        return str(note)[:200]

    def _update_hostname_cache_from_row(self, row):
        ip_item = self.device_table.item(row, 3)
        mac_item = self.device_table.item(row, 4)
        hostname_item = self.device_table.item(row, 2)
        note_item = self.device_table.item(row, 9)

        if not ip_item or not mac_item:
            return

        ip = ip_item.text().strip()
        mac = self._normalize_mac(mac_item.text())
        hostname = (hostname_item.text().strip() if hostname_item else "") or "---"
        note = (note_item.text() if note_item else "").strip()[:200]
        if note_item and note_item.text() != note:
            self.device_table.blockSignals(True)
            note_item.setText(note)
            self.device_table.blockSignals(False)

        existing = self._cache_record_for_device(ip, mac)
        record = dict(existing) if isinstance(existing, dict) else {}
        record["hostname"] = hostname
        record["ip"] = ip
        record["note"] = note
        # Key by MAC when we have one; ping-only devices (routed subnets) have no MAC
        # and would otherwise all collide on a single "UNKNOWN" entry.
        self.hostname_cache[mac if is_real_mac(mac) else ip] = record

    def on_device_table_item_changed(self, item):
        if not item or item.column() != 9:
            return
        row = item.row()
        if row < 0 or row >= self.device_table.rowCount():
            return
        self._update_hostname_cache_from_row(row)
        self.refresh_cached_mac_list()

    def export_table_to_csv(self):
        """Export all table data to a user-selected CSV file."""
        default_name = f"NetT-ScanTable_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export Table Data",
            default_name,
            "CSV Files (*.csv);;All Files (*)",
        )
        if not file_path:
            return

        if not file_path.lower().endswith(".csv"):
            file_path += ".csv"

        try:
            headers = []
            for col in range(self.device_table.columnCount()):
                header_item = self.device_table.horizontalHeaderItem(col)
                header_text = header_item.text() if header_item else ""
                if not header_text and col == 0:
                    header_text = "Selected"
                elif not header_text and col == 1:
                    header_text = "Actions"
                headers.append(header_text)
            headers += ["Model", "IP shared with"]

            with open(file_path, "w", newline="", encoding="utf-8") as f:
                import csv

                writer = csv.writer(f)
                writer.writerow(headers)

                for row in range(self.device_table.rowCount()):
                    row_data = []
                    for col in range(self.device_table.columnCount()):
                        if col == 0:
                            row_data.append("Yes" if self._is_row_checked(row) else "No")
                            continue
                        if col == 1:
                            row_data.append("")
                            continue
                        item = self.device_table.item(row, col)
                        if col == 7 and item:
                            # Words, not the symbol: two states share a shape.
                            row_data.append(item.toolTip())
                            continue
                        row_data.append(item.text() if item else "")
                    device = self.devices[self._get_row_device_index(row)]
                    row_data.append(self._cache_record_for_device(device["ip"], device["mac"]).get("model", ""))
                    row_data.append(", ".join(device.get("shared_with", [])))
                    writer.writerow(row_data)
            self._set_net_scan_message(f"Exported table data to {file_path}", 4000)
        except Exception as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not export data:\n{exc}")

    def on_table_section_moved(self, logical_index, _old_visual_index, new_visual_index):
        """Allow drag-reorder while keeping first two columns locked in place."""
        if getattr(self, "_enforcing_column_lock", False):
            return
        if logical_index >= 2 and new_visual_index >= 2:
            return
        self._enforce_locked_scan_columns()

    def _enforce_locked_scan_columns(self):
        header = self.device_table.horizontalHeader()
        self._enforcing_column_lock = True
        header.blockSignals(True)
        try:
            for logical, target_visual in ((0, 0), (1, 1)):
                current_visual = header.visualIndex(logical)
                if current_visual != target_visual:
                    header.moveSection(current_visual, target_visual)
        finally:
            header.blockSignals(False)
            self._enforcing_column_lock = False

    def add_device(self, device):
        device["seen"] = True  # answered the latest scan
        self._scan_seen.add((device["ip"], device["mac"]))
        if self.persistent_checkbox.isChecked():
            existing_row = self._find_row_for(device["ip"], device["mac"])
            if existing_row >= 0:
                device_index = self._get_row_device_index(existing_row)
                if device_index is not None:
                    self.devices[device_index] = device
                mac_item = self.device_table.item(existing_row, 4)
                if mac_item:
                    if is_real_mac(mac_item.text()) and is_real_mac(device["mac"]) and mac_item.text() != device["mac"]:
                        # Another device has this address now: the old name and note aren't its own.
                        self.device_table.blockSignals(True)
                        self.device_table.item(existing_row, 2).setText("")
                        self.device_table.item(existing_row, 9).setText("")
                        self.device_table.blockSignals(False)
                    mac_item.setText(device["mac"])
                self.device_table.item(existing_row, 3).setData(Qt.ItemDataRole.ForegroundRole, None)
                self.device_table.item(existing_row, 3).setToolTip("")
                vendor_item = self.device_table.item(existing_row, 5)
                if vendor_item:
                    vendor_item.setText(self._vendor_text(device))
                    vendor_item.setToolTip(vendor_item.text())
                ping_item = self.device_table.item(existing_row, 6)
                if ping_item:
                    ping_item.setText("")
                self._set_online_indicator(existing_row, "unknown")
                ports_item = self.device_table.item(existing_row, 8)
                if ports_item:
                    ports_item.setText("")
                notes_item = self.device_table.item(existing_row, 9)
                if notes_item and not notes_item.text().strip():
                    notes_item.setText(self._cached_note_for_device(device["ip"], device["mac"]))
                return

        self.devices.append(device)
        device_index = len(self.devices) - 1

        sorting_enabled = self.device_table.isSortingEnabled()
        self.device_table.setSortingEnabled(False)
        # Right under the other device, if two share an address.
        row = next((row + 1 for row in range(self.device_table.rowCount())
                    if self.device_table.item(row, 3).text() == device["ip"]), self.device_table.rowCount())
        self.device_table.insertRow(row)

        checkbox_container = QWidget()
        checkbox_layout = QHBoxLayout(checkbox_container)
        checkbox_layout.setContentsMargins(0, 0, 0, 0)
        checkbox_layout.setSpacing(0)
        checkbox_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        checkbox = QCheckBox()
        checkbox.setTristate(False)
        checkbox.stateChanged.connect(self.on_checkbox_state_changed)
        checkbox_layout.addWidget(checkbox)
        self.device_table.setCellWidget(row, 0, checkbox_container)

        self.device_table.setCellWidget(row, 1, self._build_action_cell(device["ip"]))

        hostname_item = QTableWidgetItem("")
        hostname_item.setFlags(hostname_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 2, hostname_item)

        ip_item = IPTableWidgetItem(device["ip"])
        ip_item.setData(Qt.ItemDataRole.UserRole, device_index)
        ip_item.setFont(self.mono_font)
        ip_item.setFlags(ip_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 3, ip_item)

        mac_item = QTableWidgetItem(device["mac"])
        mac_item.setFont(self.mono_font)
        mac_item.setFlags(mac_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 4, mac_item)

        vendor_item = QTableWidgetItem(self._vendor_text(device))
        vendor_item.setToolTip(vendor_item.text())
        vendor_item.setFlags(vendor_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 5, vendor_item)

        ping_item = QTableWidgetItem("")
        ping_item.setFlags(ping_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 6, ping_item)

        online_item = QTableWidgetItem("")
        online_item.setFlags(online_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 7, online_item)
        self._set_online_indicator(row, "unknown")

        ports_item = QTableWidgetItem("")
        ports_item.setFlags(ports_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        self.device_table.setItem(row, 8, ports_item)

        notes_item = QTableWidgetItem(self._cached_note_for_device(device["ip"], device["mac"]))
        notes_item.setToolTip("Add notes (max 200 characters)")
        self.device_table.setItem(row, 9, notes_item)

        self.device_table.setSortingEnabled(sorting_enabled)

    def finish_arp_scan(self):
        self.device_table.setSortingEnabled(getattr(self, "_sorting_before_scan", True))
        self.progress_bar.setVisible(False)
        self._scan_finished_at = datetime.now()
        if getattr(self, "_arp_cancel_requested", False):
            self.status_bar.showMessage("ARP scan cancelled.", 5000)
        else:
            self.status_bar.showMessage("ARP scan complete. Select devices for port scan or ping.", 5000)
            if self._shared_ips:
                self._warn_about_shared_addresses()
        self.arp_scan_button.setEnabled(True)
        self.cancel_scan_button.setEnabled(False)
        if not self._arp_cancel_requested:
            self._mark_missing_devices(self.arp_worker.networks)
        self.arp_worker = None
        self._update_selection_action_buttons()
        self._set_header_select_all_state(False)

        self.hostname_worker = HostnameWorker(self.devices, self.hostname_cache)
        self.hostname_worker.hostname_updated.connect(self.update_hostname)
        # Persist newly resolved names now rather than only on a clean exit.
        self.hostname_worker.finished.connect(self.save_hostname_cache)
        if not self._arp_cancel_requested:
            worker = self.hostname_worker
            # Only if no newer scan has replaced this one in the meantime.
            worker.finished.connect(lambda: self._start_names_lookup() if self.hostname_worker is worker else None)
        retain_thread(self.hostname_worker).start()

        if self.devices and not self._arp_cancel_requested:
            # Either way every device gets pinged, so the Online column is filled in.
            indexes = list(range(len(self.devices)))
            if self.auto_port_scan:
                self.start_port_scan(indexes)
            else:
                self.start_ping(indexes, ping_count=2)

        self._arp_cancel_requested = False

    def _warn_about_shared_addresses(self):
        addresses = ", ".join(sorted(self._shared_ips, key=ipaddress.IPv4Address))
        self.scan_notice.setText(f"▲  IP conflict: more than one device is using {addresses}.")
        self.scan_notice.setStyleSheet(f"color: {theme.colors()['warning']}; font-weight: 600;")
        self.scan_notice.setVisible(True)

    def _mark_missing_devices(self, networks):
        """Persistent results: devices in the scanned range that didn't answer are offline."""
        scanned = [ipaddress.IPv4Network(network, strict=False) for network in networks]
        for row in range(self.device_table.rowCount()):
            ip = self.device_table.item(row, 3).text().strip()
            if (ip, self.device_table.item(row, 4).text()) in self._scan_seen or not any(ipaddress.IPv4Address(ip) in net for net in scanned):
                continue
            device_index = self._get_row_device_index(row)
            self.devices[device_index]["seen"] = False
            self.device_table.item(row, 6).setText("")
            self._set_online_indicator(row, "offline")

    def start_port_scan(self, indexes=None):
        if self._scan_busy():
            return
        selected_indexes = list(indexes) if isinstance(indexes, list) else self._checked_device_indexes()
        if not selected_indexes:
            self._set_net_scan_message("Select one or more devices first.")
            return

        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setValue(0)
        self._port_progress_total = 0
        self._port_progress_done = 0
        self.status_bar.showMessage("Running quick ping check before port scan...")
        self.arp_scan_button.setEnabled(False)
        self.cancel_scan_button.setEnabled(True)

        self.port_worker = PortScanWorker(self.devices, selected_indexes, self.max_threads, self.ports_list)
        self.port_worker.online_checked.connect(self.update_device_online)
        self.port_worker.scan_target_count.connect(self.on_port_scan_target_count)
        self.port_worker.device_updated.connect(self.update_device_ports)
        self.port_worker.scan_finished.connect(self.finish_port_scan)
        self.port_worker.status_update.connect(self.status_bar.showMessage)
        self.port_worker.current_ip_update.connect(lambda msg: self.status_bar.showMessage(msg))
        retain_thread(self.port_worker).start()

    def start_ping(self, indexes=None, ping_count=4):
        if self._scan_busy():
            return
        selected_indexes = list(indexes) if isinstance(indexes, list) else self._checked_device_indexes()
        if not selected_indexes:
            self._set_net_scan_message("Select one or more devices first.")
            return

        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, len(selected_indexes))
        self.progress_bar.setValue(0)
        self._ping_progress_total = len(selected_indexes)
        self._ping_progress_done = 0
        self.status_bar.showMessage("Starting ping...")
        self.arp_scan_button.setEnabled(False)
        self.cancel_scan_button.setEnabled(True)

        self.ping_worker = PingWorker([self.devices[i] for i in selected_indexes], self.max_threads, ping_count)
        self.ping_worker.ping_updated.connect(lambda idx, time: self.update_ping(selected_indexes[idx], time))
        self.ping_worker.scan_finished.connect(self.finish_ping)
        self.ping_worker.current_ip_update.connect(lambda msg: self.status_bar.showMessage(msg))
        retain_thread(self.ping_worker).start()

    def open_device_online_tool(self):
        """Toolbar monitor button: open (or focus) the monitor, adding any checked devices."""
        from ui.device_online_tool import DeviceOnlineToolWindow

        selected_devices = [self.devices[idx] for idx in self._checked_device_indexes()]
        window = DeviceOnlineToolWindow.open_or_reuse(selected_devices, self.mono_font, self)
        self._report_monitor_result(window)

    def add_devices_to_monitor(self, indexes=None):
        """Add devices (explicit indexes, or the checked rows) to the monitor window."""
        from ui.device_online_tool import DeviceOnlineToolWindow

        selected_indexes = list(indexes) if isinstance(indexes, list) else self._checked_device_indexes()
        if not selected_indexes:
            self._set_net_scan_message("Select one or more devices first.")
            return
        selected_devices = [self.devices[idx] for idx in selected_indexes]
        window = DeviceOnlineToolWindow.open_or_reuse(selected_devices, self.mono_font, self)
        self._report_monitor_result(window)

    def _report_monitor_result(self, window):
        skipped = getattr(window, "last_skipped_count", 0)
        if skipped:
            self._set_net_scan_message(
                f"Monitor is limited to {window.MAX_DEVICES} devices; {skipped} device(s) were not added.", 6000
            )

    def finish_ping(self):
        self.progress_bar.setVisible(False)
        worker = getattr(self, "ping_worker", None)
        if worker and getattr(worker, "_stop_requested", False):
            self.status_bar.showMessage("Ping cancelled.", 5000)
        else:
            self.status_bar.showMessage("Ping complete.", 5000)
        self._ping_progress_total = 0
        self._ping_progress_done = 0
        self.arp_scan_button.setEnabled(True)
        self.cancel_scan_button.setEnabled(False)
        self.ping_worker = None
        self._update_selection_action_buttons()

    def update_hostname(self, index, hostname):
        row = self._row_for_device_index(index)
        if row is None:
            return

        if self.strip_localdomain and hostname.endswith(".localdomain"):
            hostname = hostname[: -len(".localdomain")]

        display = "---" if hostname in ("Unknown", "") else hostname
        hostname_item = self.device_table.item(row, 2)
        if hostname_item:
            hostname_item.setText(display)
            # A missing name is centred so it reads as "none", not as a short name.
            horizontal = Qt.AlignmentFlag.AlignHCenter if display == "---" else Qt.AlignmentFlag.AlignLeft
            hostname_item.setTextAlignment(horizontal | Qt.AlignmentFlag.AlignVCenter)
        # The new name can have moved the row, if the table is sorted by name.
        self._update_hostname_cache_from_row(self._row_for_device_index(index))
        self.refresh_cached_mac_list()

    def update_ping(self, index, ping_time):
        row = self._row_for_device_index(index)
        if row is None:
            return

        ping_item = self.device_table.item(row, 6)
        if ping_item:
            ping_item.setText(ping_time)
        if ping_time.endswith("ms"):
            self._set_online_indicator(row, "online")
        elif ping_time == "No response":
            self._set_online_indicator(row, self._no_ping_state(index))

        if self._ping_progress_total > 0 and self._ping_progress_done < self._ping_progress_total:
            self._ping_progress_done += 1
            self.progress_bar.setValue(self._ping_progress_done)

    def update_device_ports(self, index, open_ports):
        if 0 <= index < len(self.devices):
            self.devices[index]["ports"] = list(open_ports)
        row = self._row_for_device_index(index)
        if row is None:
            return

        if open_ports and self.device_table.item(row, 7).data(Qt.ItemDataRole.UserRole) != "online":
            self._set_online_indicator(row, "no_ping")

        ports_item = self.device_table.item(row, 8)
        if ports_item:
            if open_ports:
                labeled_ports = []
                for port in open_ports:
                    service = self.common_port_names.get(port)
                    labeled_ports.append(f"{port} ({service})" if service else str(port))
                ports_str = ", ".join(labeled_ports)
            else:
                ports_str = "---"
            ports_item.setText(ports_str)

        if self._port_progress_total > 0 and self._port_progress_done < self._port_progress_total:
            self._port_progress_done += 1
            self.progress_bar.setValue(self._port_progress_done)

    def _no_ping_state(self, index):
        """No ping reply: still "up" if the latest scan found the device another way."""
        return "no_ping" if self.devices[index].get("seen") else "offline"

    def update_device_online(self, index, online):
        row = self._row_for_device_index(index)
        if row is None:
            return

        self._set_online_indicator(row, "online" if online else self._no_ping_state(index))
        if not online:
            ports_item = self.device_table.item(row, 8)
            if ports_item:
                ports_item.setText("---")

    def on_port_scan_target_count(self, count):
        self._port_progress_total = int(count)
        self._port_progress_done = 0
        if count > 0:
            self.progress_bar.setRange(0, count)
            self.progress_bar.setValue(0)
        else:
            self.progress_bar.setRange(0, 1)
            self.progress_bar.setValue(0)

    def _set_online_indicator(self, row, state):
        item = self.device_table.item(row, 7)
        symbol, color, description = ONLINE_STATES[state]
        item.setText(symbol)
        item.setForeground(QColor(theme.colors()[color]))
        item.setToolTip(description)
        item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        # Remember the state so the symbol can be re-coloured when the theme changes.
        item.setData(Qt.ItemDataRole.UserRole, state)

    def finish_port_scan(self):
        self.progress_bar.setVisible(False)
        worker = getattr(self, "port_worker", None)
        if worker and getattr(worker, "_stop_requested", False):
            self.status_bar.showMessage("Port scan cancelled.", 5000)
        else:
            self.status_bar.showMessage("Port scan complete.", 5000)
        self._port_progress_total = 0
        self._port_progress_done = 0
        self.arp_scan_button.setEnabled(True)
        self.cancel_scan_button.setEnabled(False)
        self.port_worker = None
        self._update_selection_action_buttons()

    def toggle_select_all(self, state=None):
        if state is None:
            state = not self._header_select_all_checked
        # Block per-checkbox signals: otherwise every row re-scans the whole table
        # (O(n^2) widget lookups -> a multi-second freeze on a /24).
        for row in range(self.device_table.rowCount()):
            checkbox = self._get_row_checkbox(row)
            if checkbox:
                checkbox.blockSignals(True)
                checkbox.setChecked(bool(state))
                checkbox.blockSignals(False)

        self.sync_checked_row_selection()
