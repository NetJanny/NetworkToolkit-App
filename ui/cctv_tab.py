"""CCTV tab: lists cameras and recorders, grouped as Dahua, Hikvision, Uniview, Ajax and Other."""

import csv
import ipaddress
import os
import sys
import time
from datetime import datetime

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
)

from cctv import device_types, vendor_tools
from cctv.brand_setup import SETUP_BRANDS
from cctv.models import AJAX, DAHUA, GROUPS, HIKVISION, NEEDS_SETUP, OTHER, READY, UNIVIEW
from scanner_workers import host_count, retain_thread
from ui import icons, theme
from ui.net_scan_tab import LARGE_SCAN_HOST_THRESHOLD, CheckBoxHeader, IPTableWidgetItem, KeepForegroundDelegate
from ui.widgets import NoWheelComboBox, RecentCombo

ROLE = Qt.ItemDataRole.UserRole

(COL_CHECK, COL_BRAND, COL_TYPE, COL_STATUS, COL_NAME, COL_MODEL, COL_IP, COL_MAC, COL_DHCP, COL_FIRMWARE,
 COL_SERIAL) = range(11)
HEADERS = ["", "Brand", "Type", "Status", "Name", "Model", "IP", "MAC", "IP mode", "Firmware", "Serial"]
WIDTHS = {
    COL_CHECK: 30, COL_BRAND: 105, COL_TYPE: 95, COL_STATUS: 115, COL_NAME: 120, COL_MODEL: 180,
    COL_IP: 130, COL_MAC: 145, COL_DHCP: 70, COL_FIRMWARE: 150,
}

# A letter each, not the makers' logos, which are their trademarks.
BRAND_COLORS = {DAHUA: "#c8102e", HIKVISION: "#b45309", UNIVIEW: "#1d6fd1", AJAX: "#2e7d40", OTHER: "#5f6b7a"}

TYPE_ICONS = {
    device_types.CAMERA: "camera", device_types.PTZ: "ptz", device_types.ANPR: "anpr",
    device_types.THERMAL: "thermal", device_types.NVR: "recorder", device_types.DVR: "recorder",
    device_types.SWITCH: "switch", device_types.INTERCOM: "intercom", device_types.ACCESS: "access",
    device_types.HUB: "hub", device_types.UNKNOWN_TYPE: "unknown",
}

# status -> (text, theme colour, explanation)
STATUSES = {
    "other_subnet": ("▲ Other subnet", "warning", "Already set up, but not on this network."),
    NEEDS_SETUP: ("◆ Needs setup", "warning", "Factory state: no admin password has been set."),
    "shared_ip": ("▲ Shared IP", "warning", "Another device is using the same IP address."),
    READY: ("● Ready", "online", "Already set up: needs its own username and password."),
    "app_managed": ("● Ajax app", "muted", "Ajax devices are added and configured only in the Ajax app."),
    "unknown": ("– Found", "muted", "On the network, but it didn't report whether it has been set up."),
}


class CctvTabMixin:
    def _build_cctv_tab(self):
        self._cctv_devices = {}  # uid -> CctvDevice
        self._cctv_worker = None
        self._cctv_networks = []
        self._cctv_local_ip = ""
        self._cctv_network = ""
        self._cctv_logins = {}  # MAC -> (user, password) that worked; never saved
        self._cctv_refused = set()  # (MAC, login) pairs not to try again by themselves
        self._cctv_pictures = {}  # MAC -> (JPEG, time) of the last snapshot; never saved
        self._cctv_hidden_brands = set()
        self._cctv_sort = (COL_IP, Qt.SortOrder.AscendingOrder)

        outer_layout = QVBoxLayout(self.cctv_tab)
        outer_layout.setContentsMargins(12, 12, 12, 12)
        layout = QVBoxLayout(self._make_tab_inner_box(outer_layout))
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        buttons = QHBoxLayout()
        self.cctv_find_button = QPushButton("Find Cameras")
        self.cctv_find_button.setMinimumHeight(30)
        self.cctv_find_button.clicked.connect(self.start_cctv_search)
        theme.mark_primary(self.cctv_find_button)
        self.cctv_cancel_button = QPushButton("Cancel")
        self.cctv_cancel_button.setMinimumHeight(30)
        self.cctv_cancel_button.setEnabled(False)
        self.cctv_cancel_button.clicked.connect(self.cancel_cctv_search)
        buttons.addWidget(self.cctv_find_button)
        buttons.addWidget(self.cctv_cancel_button)
        self.cctv_actions_button = QPushButton()
        self.cctv_actions_button.setMinimumHeight(30)
        self.cctv_actions_menu = QMenu(self)
        self.cctv_actions_menu.aboutToShow.connect(self._fill_cctv_actions_menu)
        self.cctv_actions_button.setMenu(self.cctv_actions_menu)
        buttons.addWidget(self.cctv_actions_button)
        buttons.addStretch(1)

        buttons.addWidget(QLabel("Default password:"))
        self.cctv_password_edit = QLineEdit()
        self.cctv_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.cctv_password_edit.setPlaceholderText("Optional")
        self.cctv_password_edit.setMinimumHeight(30)
        self.cctv_password_edit.setMaximumWidth(170)
        self.cctv_password_edit.setToolTip(
            "Tried first, for the user 'admin', on any camera whose password isn't known yet.\n"
            "It is tried once per camera, and forgotten when the app closes."
        )
        buttons.addWidget(self.cctv_password_edit, 1)
        self.cctv_show_password_button = self._make_toolbar_icon_button(
            "eye", "Show the default password", checkable=True
        )
        self.cctv_show_password_button.toggled.connect(lambda shown: self.cctv_password_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        ))
        buttons.addWidget(self.cctv_show_password_button)
        self.cctv_export_button = self._make_toolbar_icon_button("export", "Export the camera list to CSV")
        self.cctv_export_button.clicked.connect(self.export_cctv_to_csv)
        buttons.addWidget(self.cctv_export_button)
        layout.addLayout(buttons)

        brands = QHBoxLayout()
        self.cctv_brand_buttons = {}
        for brand in GROUPS:
            button = QToolButton()
            button.setProperty("toolbar", True)
            button.setCheckable(True)
            button.setChecked(True)
            button.setMinimumHeight(28)
            button.setIcon(icons.badge(brand[0], BRAND_COLORS[brand]))
            button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
            button.setToolTip(
                "Show or hide CCTV devices from every other maker" if brand == OTHER else f"Show or hide {brand} devices"
            )
            button.toggled.connect(lambda shown, b=brand: self._on_cctv_brand_toggled(b, shown))
            self.cctv_brand_buttons[brand] = button
            brands.addWidget(button)
        brands.addStretch(1)

        options = QHBoxLayout()
        self.cctv_interface_combo = NoWheelComboBox()
        self.cctv_interface_combo.setMinimumHeight(30)
        self.cctv_interface_combo.setMinimumWidth(250)
        options.addWidget(self.cctv_interface_combo)
        options.addWidget(QLabel("Also search:"))
        self.cctv_target_combo = RecentCombo(
            self.settings, "cctv_target_history", "Optional, for VPNs and other subnets: 10.1.1.0/24, 192.168.1.20-140"
        )
        self.cctv_target_combo.setToolTip(
            "The selected network is always searched. Add ranges here that are reached through a router or VPN."
        )
        self.cctv_target_combo.enter_pressed.connect(self.start_cctv_search)
        options.addWidget(self.cctv_target_combo, 1)
        layout.addLayout(options)
        layout.addLayout(brands)

        table = self.cctv_table = QTableWidget(0, len(HEADERS))
        table.setObjectName("cctvTable")  # gives the tick boxes the app's style (see theme.py)
        header = CheckBoxHeader(Qt.Orientation.Horizontal, table)
        table.setHorizontalHeader(header)
        table.setHorizontalHeaderLabels(HEADERS)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setAlternatingRowColors(True)
        table.setShowGrid(False)
        table.setWordWrap(False)
        table.verticalHeader().setVisible(False)
        table.verticalHeader().setDefaultSectionSize(28)
        table.setItemDelegateForColumn(COL_STATUS, KeepForegroundDelegate(table))
        table.setItemDelegateForColumn(COL_IP, KeepForegroundDelegate(table))
        for column, width in WIDTHS.items():
            table.setColumnWidth(column, width)
        header.setSectionResizeMode(COL_CHECK, QHeaderView.ResizeMode.Fixed)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        table.setSortingEnabled(True)
        table.sortByColumn(*self._cctv_sort)
        header.sortIndicatorChanged.connect(self._on_cctv_sort_changed)
        header.sectionClicked.connect(self._on_cctv_header_clicked)
        table.cellClicked.connect(self._on_cctv_cell_clicked)
        table.itemChanged.connect(self._on_cctv_item_changed)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._show_cctv_menu)
        layout.addWidget(table, 1)

        self.cctv_summary = QLabel("Searches for CCTV devices only: Dahua, Hikvision, Uniview, Ajax and other makers.")
        self.cctv_summary.setObjectName("mutedLabel")
        self.cctv_summary.setWordWrap(True)
        layout.addWidget(self.cctv_summary)

        self._update_cctv_counts()
        self._refresh_cctv_interface_list()

    # -- searching -------------------------------------------------------------

    def _fill_interface_combo(self, combo):
        """Returns False while the adapter list is still being loaded."""
        previous = combo.currentData()
        combo.clear()
        for iface_id, name in sorted(self._interface_id_to_name.items(), key=lambda row: row[1].lower()):
            combo.addItem(f"{name} ({self._interface_id_to_ip.get(iface_id, '')})", iface_id)
        ready = combo.count() > 0
        if ready:
            index = combo.findData(previous or getattr(self, "_default_interface_id", None))
            combo.setCurrentIndex(max(0, index))
        else:
            combo.addItem("Waiting for NIC information...", None)
        combo.setEnabled(ready)
        return ready

    def _refresh_cctv_interface_list(self):
        """Filled whenever the adapter list is (re)loaded; searching waits until then."""
        ready = self._fill_interface_combo(self.cctv_interface_combo)
        self.cctv_find_button.setEnabled(ready and self._cctv_worker is None)

    def _cctv_local_network(self, iface_id, local_ip):
        prefix = getattr(self, "_windows_interface_inventory", {}).get(iface_id, {}).get("prefix_length")
        if prefix:
            return str(ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False))
        return self.get_local_network(iface_id)

    def start_cctv_search(self):
        if self._cctv_worker is not None or self._scan_busy():
            return
        iface_id = self.cctv_interface_combo.currentData()
        local_ip = self._interface_id_to_ip.get(iface_id, "")
        if not local_ip:
            self._set_net_scan_message("Choose a network interface first.")
            return
        local_network = self._cctv_local_network(iface_id, local_ip)
        networks = [local_network] if local_network else []
        extra = self.cctv_target_combo.currentText().strip()
        try:
            for token in extra.split(","):
                networks.extend(self._expand_scan_token(token))
        except ValueError as exc:
            self._set_net_scan_message(f"Invalid search range: {exc}", 5500)
            return
        networks = list(dict.fromkeys(networks))
        total = sum(host_count(network) for network in networks)
        if total > LARGE_SCAN_HOST_THRESHOLD and QMessageBox.question(
            self, "Large Search", f"This will search {total:,} addresses and may take a long time.\n\nContinue?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No,
        ) != QMessageBox.StandardButton.Yes:
            return
        if extra:
            self.cctv_target_combo.remember(extra)

        from cctv.discovery import CctvDiscoveryWorker

        self._cctv_devices = {}
        self.cctv_table.setRowCount(0)
        self._cctv_networks = [ipaddress.IPv4Network(network) for network in networks]
        self._cctv_local_ip, self._cctv_network = local_ip, local_network
        self._update_cctv_counts()
        self.cctv_summary.setText("Searching...")
        self.cctv_find_button.setEnabled(False)
        self.cctv_cancel_button.setEnabled(True)
        self.arp_scan_button.setEnabled(False)  # one scan at a time: they share the adapter
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)

        worker = CctvDiscoveryWorker(
            local_ip, networks, local_network, self.oui_dict, iface=iface_id,
            iface_label=self.cctv_interface_combo.currentText(), chunk_size=self.chunk_size,
        )
        self._cctv_worker = worker
        worker.device_found.connect(self._on_cctv_device)
        worker.status_update.connect(self.status_bar.showMessage)
        worker.scan_finished.connect(self._on_cctv_finished)
        retain_thread(worker).start()

    def cancel_cctv_search(self):
        if self._cctv_worker is not None:
            self._cctv_worker.request_stop()
            self.cctv_cancel_button.setEnabled(False)
            self.status_bar.showMessage("Cancelling camera search...")

    def _on_cctv_finished(self, error):
        cancelled = self._cctv_worker is not None and self._cctv_worker._stop_requested
        self._cctv_worker = None
        self._cctv_finished_at = datetime.now()
        self.progress_bar.setVisible(False)
        self.arp_scan_button.setEnabled(True)
        self.cctv_find_button.setEnabled(True)
        self.cctv_cancel_button.setEnabled(False)

        found = len(self._cctv_devices)
        if found:
            text = f"{found} device{'s' if found != 1 else ''} found."
        else:
            text = "No CCTV devices found."
        outcome = "complete"
        if error:
            outcome = "failed"
            text = f"Search failed, so this list may be incomplete: {error}"
        elif cancelled:
            outcome = "cancelled"
            text = f"Search cancelled. {text}"
        silent = sum(device.sources == {"MAC address"} for device in self._cctv_devices.values())
        shared = sorted({device.ip for device in self._cctv_devices.values() if device.shared_with})
        if shared:
            text += f" More than one device is using {', '.join(shared)}."
        if silent:
            text += f" {silent} didn't answer the search: a VPN or firewall on this PC may be blocking local traffic."
        if found:
            text += " Right-click a device for actions, or click its status for a picture."
        self.cctv_summary.setText(text)
        self.status_bar.showMessage(f"Camera search {outcome}.", 5000)

    # -- table -----------------------------------------------------------------

    def _cctv_on_other_subnet(self, device):
        """Answered the search, but can't be opened from this PC at its current address."""
        if not device.ip:
            return True
        address = ipaddress.IPv4Address(device.ip)
        return not any(address in network for network in self._cctv_networks)

    def _cctv_status(self, device):
        if device.brand == AJAX:
            return "app_managed"
        # New cameras often arrive on a factory address: "needs setup" is the bigger news.
        if device.setup != NEEDS_SETUP and self._cctv_on_other_subnet(device):
            return "other_subnet"
        if device.setup != NEEDS_SETUP and device.shared_with:
            return "shared_ip"
        return device.setup if device.setup in STATUSES else "unknown"

    def _cctv_row(self, uid):
        for row in range(self.cctv_table.rowCount()):
            if self.cctv_table.item(row, COL_CHECK).data(ROLE) == uid:
                return row
        return -1

    def _cctv_device_at(self, row):
        return self._cctv_devices[self.cctv_table.item(row, COL_CHECK).data(ROLE)]

    def _on_cctv_device(self, device):
        table = self.cctv_table
        self._cctv_devices[device.uid] = device
        table.blockSignals(True)
        table.setSortingEnabled(False)  # or the row would move while it is being filled in
        row = self._cctv_row(device.uid)
        if row < 0:
            row = table.rowCount()
            table.insertRow(row)
            for column in range(len(HEADERS)):
                item = IPTableWidgetItem() if column == COL_IP else QTableWidgetItem()
                if column in (COL_IP, COL_MAC, COL_SERIAL):
                    item.setFont(self.mono_font)
                table.setItem(row, column, item)
            check = table.item(row, COL_CHECK)
            check.setData(ROLE, device.uid)
            check.setFlags(check.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            check.setCheckState(Qt.CheckState.Unchecked)

        ip_mode = {True: "DHCP", False: "Static"}.get(device.dhcp, "")
        for column, text in (
            (COL_BRAND, device.maker or device.brand), (COL_TYPE, device_types.device_kind(device)), (COL_NAME, device.name), (COL_MODEL, device.model), (COL_IP, device.ip),
            (COL_MAC, device.mac), (COL_DHCP, ip_mode), (COL_FIRMWARE, device.firmware), (COL_SERIAL, device.serial),
        ):
            item = table.item(row, column)
            item.setText(text or "---")
            item.setToolTip(text or "Not reported by the device")
        table.item(row, COL_BRAND).setIcon(icons.badge(device.brand[0], BRAND_COLORS[device.brand]))
        self._paint_cctv_row(row, device)
        table.setSortingEnabled(True)
        table.blockSignals(False)
        self._apply_cctv_filter()
        self._update_cctv_counts()

    def _paint_cctv_row(self, row, device):
        """The parts that depend on the theme."""
        self.cctv_table.item(row, COL_TYPE).setIcon(icons.icon(TYPE_ICONS[device_types.device_kind(device)]))
        text, color, explanation = STATUSES[self._cctv_status(device)]
        item = self.cctv_table.item(row, COL_STATUS)
        item.setText(text)
        item.setForeground(QColor(theme.colors()[color]))
        if self._cctv_on_other_subnet(device):
            explanation += "\nIts IP address is outside this network, so this PC can't open it yet."
        if not self._cctv_view_block(device):
            explanation += "\nClick to see its picture."
        shared = ""
        if device.shared_with:
            shared = f"Also using {device.ip}: {', '.join(device.shared_with)}.\nGive one of them a different address."
            explanation += f"\n{shared}"
        address = self.cctv_table.item(row, COL_IP)
        address.setData(Qt.ItemDataRole.ForegroundRole, QColor(theme.colors()["warning"]) if shared else None)
        address.setToolTip(shared or device.ip or "Not reported by the device")
        item.setToolTip(f"{explanation}\n\nFound by: {', '.join(sorted(device.sources))}")

    def _refresh_cctv_colors(self):
        self.cctv_export_button.setIcon(icons.icon("export"))
        self.cctv_show_password_button.setIcon(icons.icon("eye", checked_color=theme.colors()["accent"]))
        table = self.cctv_table
        table.setSortingEnabled(False)
        for row in range(table.rowCount()):
            self._paint_cctv_row(row, self._cctv_device_at(row))
        table.setSortingEnabled(True)
        self._apply_cctv_filter()
        table.horizontalHeader().viewport().update()

    def _on_cctv_brand_toggled(self, brand, shown):
        if shown:
            self._cctv_hidden_brands.discard(brand)
        else:
            self._cctv_hidden_brands.add(brand)
        self._apply_cctv_filter()

    def _apply_cctv_filter(self):
        # Sorting moves rows but not their "hidden" flags, so this also runs after a sort.
        for row in range(self.cctv_table.rowCount()):
            self.cctv_table.setRowHidden(row, self._cctv_device_at(row).brand in self._cctv_hidden_brands)
        self._sync_cctv_header()

    def _update_cctv_counts(self):
        for brand, button in self.cctv_brand_buttons.items():
            count = sum(1 for device in self._cctv_devices.values() if device.brand == brand)
            button.setText(f" {brand} ({count}) ")
        self.cctv_export_button.setEnabled(bool(self._cctv_devices))
        self._sync_cctv_header()

    def _visible_cctv_rows(self):
        return [row for row in range(self.cctv_table.rowCount()) if not self.cctv_table.isRowHidden(row)]

    def _cctv_row_checked(self, row):
        return self.cctv_table.item(row, COL_CHECK).checkState() == Qt.CheckState.Checked

    def _ticked_cctv_devices(self):
        return [self._cctv_device_at(row) for row in self._visible_cctv_rows() if self._cctv_row_checked(row)]

    def _sync_cctv_header(self):
        """Bring the "tick all" box and the Actions button into line with the ticked rows."""
        shown, ticked = len(self._visible_cctv_rows()), len(self._ticked_cctv_devices())
        self.cctv_table.horizontalHeader().setChecked(0 < shown == ticked)
        self.cctv_actions_button.setText(f"Actions ({ticked})" if ticked else "Actions")
        self.cctv_actions_button.setEnabled(ticked > 0)
        self.cctv_actions_button.setToolTip(
            "Change every ticked device" if ticked else "Tick one or more devices in the list first"
        )

    def _on_cctv_sort_changed(self, column, order):
        if column == COL_CHECK:  # that click means "tick all": keep the current sorting
            self.cctv_table.sortByColumn(*self._cctv_sort)
        else:
            self._cctv_sort = (column, order)
        self._apply_cctv_filter()

    def _on_cctv_header_clicked(self, column):
        if column != COL_CHECK:
            return
        rows = self._visible_cctv_rows()
        state = Qt.CheckState.Unchecked if all(map(self._cctv_row_checked, rows)) else Qt.CheckState.Checked
        for row in rows:
            self.cctv_table.item(row, COL_CHECK).setCheckState(state)

    def _on_cctv_item_changed(self, item):
        if item.column() == COL_CHECK:
            self._sync_cctv_header()

    def _on_cctv_cell_clicked(self, row, column):
        if column == COL_STATUS:
            self._show_cctv_popup(row)
        elif column in (COL_IP, COL_MAC, COL_SERIAL):
            text = self.cctv_table.item(row, column).text()
            if text != "---":
                self._copy_to_clipboard(text, HEADERS[column])

    # -- actions ---------------------------------------------------------------

    def _show_cctv_menu(self, pos):
        row = self.cctv_table.rowAt(pos.y())
        if row >= 0:
            self._build_cctv_menu(row).exec(self.cctv_table.viewport().mapToGlobal(pos))

    def _build_cctv_menu(self, row):
        device = self._cctv_device_at(row)
        # Same rule as Net Scan: act on every ticked row if this row is one of them.
        targets = [device]
        if self._cctv_row_checked(row):
            targets = self._ticked_cctv_devices()

        menu = QMenu(self)
        menu.addAction(f"{device.maker or device.brand}  ·  {device.name or device.model or device.ip}").setEnabled(False)
        menu.addSeparator()

        blocked = ""
        if device.brand == AJAX:
            blocked = " (Ajax devices have none)"
        elif self._cctv_on_other_subnet(device):
            blocked = " (device is on another subnet)"
        web = menu.addAction(icons.icon("globe"), f"Open web page{blocked}")
        web.setEnabled(not blocked)
        web.triggered.connect(lambda _=False: self._open_cctv_web_page(device))

        if device.brand != OTHER:
            tool = vendor_tools.find_tool(device.brand)
            tool_action = menu.addAction(
                icons.icon("desktop"), f"Open {tool[0]}" if tool else f"{device.brand} tool is not installed"
            )
            tool_action.setEnabled(tool is not None)
            if tool:
                tool_action.triggered.connect(lambda _=False: self._open_vendor_tool(*tool))

        menu.addSeparator()
        self._add_cctv_view_actions(menu, device)
        menu.addSeparator()
        self._add_cctv_setup_actions(menu, targets)
        menu.addSeparator()
        copy_menu = menu.addMenu(icons.icon("copy"), "Copy")
        for label, value in (
            ("IP", device.ip), ("MAC", device.mac), ("Serial", device.serial), ("Model", device.model),
        ):
            action = copy_menu.addAction(f"{label}:  {value or '---'}")
            action.setEnabled(bool(value))
            action.triggered.connect(lambda _=False, v=value, l=label: self._copy_to_clipboard(v, l))
        self._add_cctv_monitor_action(menu, targets)
        return menu

    def _fill_cctv_actions_menu(self):
        menu, targets = self.cctv_actions_menu, self._ticked_cctv_devices()
        menu.clear()
        if not targets:
            return
        if len(targets) == 1:
            self._add_cctv_view_actions(menu, targets[0])
            menu.addSeparator()
        self._add_cctv_setup_actions(menu, targets)
        menu.addSeparator()
        self._add_cctv_monitor_action(menu, targets)

    def _add_cctv_monitor_action(self, menu, targets):
        count = f" ({len(targets)} devices)" if len(targets) > 1 else ""
        menu.addAction(icons.icon("monitor"), f"Add to monitor{count}").triggered.connect(
            lambda _=False: self._add_cctv_to_monitor(targets)
        )

    def _open_cctv_web_page(self, device):
        port = device.http_port or next((p for p in (80, 443) if p in device.open_ports), 80)
        if port == 443:
            self.open_url(f"https://{device.ip}")
        else:
            self.open_url(f"http://{device.ip}" + ("" if port == 80 else f":{port}"))

    def _open_vendor_tool(self, name, path):
        try:
            os.startfile(path, cwd=os.path.dirname(path))
            self.status_bar.showMessage(f"Opening {name}...", 4000)
        except OSError as exc:
            QMessageBox.warning(self, name, f"Could not open {name}:\n{exc}")

    def _add_cctv_to_monitor(self, devices):
        from ui.device_online_tool import DeviceOnlineToolWindow

        rows = [
            {"ip": d.ip, "mac": d.mac or "UNKNOWN", "hostname": d.name or d.model, "ports": []}
            for d in devices if d.ip
        ]
        self._report_monitor_result(DeviceOnlineToolWindow.open_or_reuse(rows, self.mono_font, self))

    # -- set-up actions ----------------------------------------------------------

    def _cctv_setup_block(self, device, needs_login=True, needs_http=True):
        """Why a set-up action can't be used on this device, or ''."""
        if device.brand == AJAX:
            return "only in the Ajax app"
        if device.brand not in SETUP_BRANDS:
            return f"not available for {device.maker or 'this brand'} yet" if device.brand == OTHER else f"not available for {device.brand} yet"
        if self._cctv_worker is not None:
            return "wait for the search to finish"
        if not device.mac:
            return "MAC address not known"
        if needs_login and device.setup == NEEDS_SETUP:
            return "set it up first"
        if not needs_login and device.setup != NEEDS_SETUP:
            return "already set up"
        if device.brand == UNIVIEW:  # no multicast route: see uniview_setup
            if self._cctv_on_other_subnet(device):
                return "on another subnet: use EZTools"
            if device.shared_with:
                return "another device has the same IP: use EZTools"
        if needs_http and self._cctv_on_other_subnet(device):
            return "change its IP address first"
        if needs_http and device.shared_with:  # it could reach the wrong one
            return "another device has the same IP: change that first"
        return ""

    def _cctv_view_block(self, device):
        """Why this device can't be looked through, or ''. (Looking is fine during a search.)"""
        if device.brand == AJAX:
            return "only in the Ajax app"
        if device.brand not in SETUP_BRANDS:
            return f"not available for {device.maker or 'this brand'} yet" if device.brand == OTHER else f"not available for {device.brand} yet"
        if device.setup == NEEDS_SETUP:
            return "set it up first"
        if self._cctv_on_other_subnet(device):
            return "device is on another subnet"
        if device.shared_with:
            return "another device has the same IP address"
        return ""

    def _add_cctv_view_actions(self, menu, device):
        blocked = self._cctv_view_block(device)
        reason = f" ({blocked})" if blocked else ""
        for icon, label, handler in (
            ("play", "Live view", self._cctv_live_view),
            ("picture", "Snapshot", self._cctv_snapshot),
            ("copy", "Copy RTSP link", self._copy_cctv_rtsp),
        ):
            action = menu.addAction(icons.icon(icon), f"{label}{reason}")
            action.setEnabled(not blocked)
            action.triggered.connect(lambda _=False, run=handler: run(device))

    def _add_cctv_setup_actions(self, menu, targets):
        for icon, label, handler, needs_login, needs_http in (
            ("pin", "Set up (first password)…", self._cctv_initialise, False, False),
            ("ports", "Change IP address…", self._cctv_change_ip, True, False),
            ("key", "Change password…", self._cctv_change_password, True, True),
            ("clock", "Set time / NTP…", self._cctv_set_time, True, True),
            ("restart", "Restart…", self._cctv_reboot, True, True),
            ("reset", "Factory reset…", self._cctv_reset, True, True),
        ):
            reasons = [self._cctv_setup_block(device, needs_login, needs_http) for device in targets]
            usable = [device for device, reason in zip(targets, reasons) if not reason]
            text = label
            if not usable:
                text = f"{label.rstrip('…')} ({reasons[0]})"
            elif len(targets) > 1:
                text = f"{label} ({len(usable)} of {len(targets)} devices)"
            action = menu.addAction(icons.icon(icon), text)
            action.setEnabled(bool(usable))
            action.triggered.connect(lambda _=False, run=handler, chosen=usable: run(chosen))

    # -- logins: kept in memory only -----------------------------------------------

    def _cctv_candidate(self, device):
        """The login to try without asking: the one that worked before, else the default
        password. None if there is neither, or this camera has already refused it."""
        login = self._cctv_logins.get(device.mac)
        default = self.cctv_password_edit.text()
        if login is None and default:
            login = ("admin", default)
        return None if login is None or (device.mac, login) in self._cctv_refused else login

    def _cctv_login(self, devices):
        """What a dialog for these devices starts with."""
        return next(filter(None, map(self._cctv_candidate, devices)), ("admin", ""))

    def _cctv_login_worked(self, device, login):
        self._cctv_logins[device.mac] = login
        self._cctv_refused = {entry for entry in self._cctv_refused if entry[0] != device.mac}

    def _cctv_login_refused(self, device, login):
        self._cctv_refused.add((device.mac, login))
        if self._cctv_logins.get(device.mac) == login:
            del self._cctv_logins[device.mac]

    def _cctv_forget(self, device):
        """After a full reset: neither the old login nor a refused one means anything now."""
        self._cctv_logins.pop(device.mac, None)
        self._cctv_pictures.pop(device.mac, None)
        self._cctv_refused = {entry for entry in self._cctv_refused if entry[0] != device.mac}

    def _run_cctv_job(self, title, devices, job, login=None, new_login=None, search_after=False):
        """login: the one the job uses. new_login: the one that works afterwards, if different.
        Returns the devices it worked on."""
        from ui.cctv_dialogs import ProgressDialog

        done = []

        def worked(device):
            done.append(device)
            self._cctv_login_worked(device, new_login or login)

        dialog = ProgressDialog(self, title, devices, job, self._cctv_local_ip, worked)
        dialog.exec()
        for device in dialog.refused:
            self._cctv_login_refused(device, login)
        if search_after and dialog.any_success:
            self.start_cctv_search()
        return done

    def _cctv_initialise(self, devices):
        from cctv.actions import ADMIN, initialise_job
        from ui.cctv_dialogs import InitialiseDialog

        dialog = InitialiseDialog(self, devices, self.cctv_password_edit.text())
        if dialog.exec():
            password = dialog.new_edit.text()
            self._run_cctv_job(
                "Setting Up", devices, initialise_job(password), new_login=(ADMIN, password), search_after=True
            )

    def _cctv_change_ip(self, devices):
        from cctv.actions import network_job
        from ui.cctv_dialogs import NetworkDialog

        dialog = NetworkDialog(self, devices, self._cctv_login(devices), self._cctv_local_ip, self._cctv_network)
        inventory = getattr(self, "_windows_interface_inventory", {})
        dialog.set_gateway_default(next(
            (row.get("gateway", "") for row in inventory.values() if row.get("ip") == self._cctv_local_ip), ""
        ))
        if dialog.exec():
            login = dialog.login()
            self._run_cctv_job(
                "Changing IP Address", devices, network_job(*login, dialog.plan(), dialog.allow_duplicates()),
                login=login, search_after=True,
            )

    def _cctv_change_password(self, devices):
        from cctv.actions import password_job
        from ui.cctv_dialogs import PasswordDialog

        dialog = PasswordDialog(self, devices, self._cctv_login(devices))
        if dialog.exec():
            user, password = dialog.login()
            new = dialog.new_edit.text()
            self._run_cctv_job(
                "Changing Password", devices, password_job(user, password, new), (user, password), (user, new)
            )

    def _cctv_set_time(self, devices):
        from cctv.actions import time_job
        from ui.cctv_dialogs import TimeDialog

        dialog = TimeDialog(self, devices, self._cctv_login(devices))
        if dialog.exec():
            login = dialog.login()
            self._run_cctv_job("Setting Time", devices, time_job(*login, dialog.ntp_server()), login=login)

    def _cctv_reboot(self, devices):
        from cctv.actions import reboot_job
        from ui.cctv_dialogs import LoginDialog

        note = "Live view and recording stop for about a minute while a camera restarts."
        dialog = LoginDialog(self, "Restart", devices, "Restart", self._cctv_login(devices), note)
        if dialog.exec():
            login = dialog.login()
            self._run_cctv_job("Restarting", devices, reboot_job(*login), login=login)

    def _cctv_reset(self, devices):
        from cctv.actions import reset_job
        from ui.cctv_dialogs import ResetDialog

        dialog = ResetDialog(self, devices, self._cctv_login(devices))
        if dialog.exec():
            login, everything = dialog.login(), dialog.everything()
            wiped = self._run_cctv_job("Factory Reset", devices, reset_job(*login, everything), login=login)
            if everything:
                for device in wiped:
                    self._cctv_forget(device)

    # -- pictures and video -----------------------------------------------------------

    def _cctv_view(self, window_class, device):
        """Open one of the cctv_views windows with what is already known about this camera."""
        window = window_class(self, device, self._cctv_candidate(device), self._cctv_pictures.get(device.mac))
        window.view.picture_taken.connect(
            lambda jpeg: self._cctv_pictures.__setitem__(device.mac, (jpeg, time.time()))
        )
        window.view.login_worked.connect(lambda login: self._cctv_login_worked(device, login))
        window.view.login_refused.connect(lambda login: self._cctv_login_refused(device, login))
        return window

    def _cctv_snapshot(self, device):
        from ui.cctv_views import SnapshotWindow

        self._cctv_view(SnapshotWindow, device).show()

    def _cctv_live_view(self, device):
        from ui.cctv_views import LiveViewWindow

        self._cctv_view(LiveViewWindow, device).show()

    def _show_cctv_popup(self, row):
        from ui.cctv_views import SnapshotPopup

        device = self._cctv_device_at(row)
        blocked = self._cctv_view_block(device)
        if blocked:
            self.status_bar.showMessage(f"No picture from {device.ip or device.mac}: {blocked}.", 4000)
            return
        popup = self._cctv_view(SnapshotPopup, device)
        popup.live_button.clicked.connect(lambda _=False: (popup.close(), self._cctv_live_view(device)))
        cell = self.cctv_table.visualItemRect(self.cctv_table.item(row, COL_STATUS))
        popup.show_near(self.cctv_table.viewport().mapToGlobal(cell.bottomLeft()))

    def _close_cctv_views(self):
        views = sys.modules.get("ui.cctv_views")  # only loaded once something has been viewed
        if views is not None:
            for kind in (views.SnapshotPopup, views.SnapshotWindow, views.LiveViewWindow):
                for window in self.findChildren(kind):
                    window.close()

    def _copy_cctv_rtsp(self, device):
        from cctv.brand_setup import rtsp_url

        self._copy_to_clipboard(rtsp_url(device), "RTSP link (add the user name and password)")

    # -- export ----------------------------------------------------------------

    def export_cctv_to_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Camera List", f"NetT-Cameras_{datetime.now():%Y%m%d_%H%M%S}.csv", "CSV Files (*.csv)"
        )
        if not path:
            return
        try:
            self._write_cctv_csv(path)
            self.status_bar.showMessage(f"Exported camera list to {path}", 4000)
        except OSError as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not export the camera list:\n{exc}")

    def _write_cctv_csv(self, path):
        """The rows currently shown (hidden brands are left out)."""
        with open(path, "w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.writer(handle)
            writer.writerow([
                "Brand", "Type", "Status", "Name", "Model", "IP", "Subnet mask", "Gateway", "IP mode", "MAC",
                "Firmware", "Serial", "HTTP port", "Device port", "IP shared with", "Found by",
            ])
            for row in self._visible_cctv_rows():
                d = self._cctv_device_at(row)
                values = [
                    d.maker or d.brand, device_types.device_kind(d), STATUSES[self._cctv_status(d)][0][2:], d.name, d.model, d.ip, d.mask, d.gateway,
                    {True: "DHCP", False: "Static"}.get(d.dhcp, ""), d.mac, d.firmware, d.serial,
                    d.http_port or "", d.device_port or "", ", ".join(d.shared_with), ", ".join(sorted(d.sources)),
                ]
                # Names come from the network: stop Excel running one as a formula.
                writer.writerow([f"'{v}" if str(v)[:1] in ("=", "+", "-", "@") else v for v in values])
