"""UniFi tab: finds UniFi devices and registers new ones with a controller over SSH."""

import ipaddress
from datetime import date, datetime

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from app_paths import UNIFI_DEVICES_PATH, load_json, save_json
from scanner_workers import host_count, retain_thread
from ui import icons, theme
from ui.net_scan_tab import LARGE_SCAN_HOST_THRESHOLD, CheckBoxHeader, IPTableWidgetItem, KeepForegroundDelegate
from ui.widgets import NoWheelComboBox, RecentCombo
from unifi.models import CONNECTED, ELSEWHERE, LIKELY, MANAGED, NEW, PROBLEM, UNKNOWN, WAITING, DeviceMemory
from unifi.ssh import EXAMPLE_INFORM_URL, FACTORY_LOGINS, inform_url_problem

ROLE = Qt.ItemDataRole.UserRole
CONTROLLER_PAGE = "https://unifi.ui.com/"

COL_CHECK, COL_STATUS, COL_NAME, COL_MODEL, COL_IP, COL_MAC, COL_FIRMWARE = range(7)
HEADERS = ["", "Status", "Name", "Model", "IP", "MAC", "Firmware"]
WIDTHS = {COL_CHECK: 30, COL_STATUS: 150, COL_NAME: 130, COL_MODEL: 120, COL_IP: 125, COL_MAC: 145}

# state -> (text, theme colour, explanation)
STATUSES = {
    NEW: ("◆ Ready to adopt", "warning", "No controller has adopted it yet."),
    WAITING: ("▲ Click Adopt", "warning", "It has reached the controller: click Adopt there to finish."),
    CONNECTED: ("● Connected", "online", "Adopted by this controller."),
    MANAGED: ("● Already set up", "muted", "Adopted by a controller. Use Check Status to see which one."),
    LIKELY: (
        "● Probably adopted", "muted",
        "It doesn't answer Ubiquiti's search, which new devices do, so a controller has probably adopted it.\n"
        "Use Check Status, with that controller's device SSH login, to get its name and model.",
    ),
    ELSEWHERE: ("● Other controller", "muted", "Connected to a different controller."),
    PROBLEM: ("✗ Can't connect", "error", "It can't reach the controller. Check its DNS, gateway and firewall."),
    UNKNOWN: ("– Found", "muted", "On the network, but it didn't report whether it has been adopted."),
}


class UnifiTabMixin:
    def _build_unifi_tab(self):
        self._unifi_devices = {}  # uid -> UnifiDevice
        self._unifi_memory = DeviceMemory(load_json(UNIFI_DEVICES_PATH, {}))
        self._unifi_worker = None
        self._unifi_lldp_worker = None  # listens for LLDP after a search, to fill in names and models
        self._unifi_lldp_filled = 0
        self._unifi_networks = []
        self._unifi_local_ip = ""
        self._unifi_login = FACTORY_LOGINS[0]  # the last one used; never saved
        self._unifi_sort = (COL_IP, Qt.SortOrder.AscendingOrder)

        outer_layout = QVBoxLayout(self.unifi_tab)
        outer_layout.setContentsMargins(12, 12, 12, 12)
        layout = QVBoxLayout(self._make_tab_inner_box(outer_layout))
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        self.unifi_find_button = QPushButton("Find UniFi Devices")
        self.unifi_find_button.clicked.connect(self.start_unifi_search)
        theme.mark_primary(self.unifi_find_button)
        self.unifi_cancel_button = QPushButton("Cancel")
        self.unifi_cancel_button.setEnabled(False)
        self.unifi_cancel_button.clicked.connect(self.cancel_unifi_search)
        self.unifi_adopt_button = QPushButton()
        self.unifi_adopt_button.clicked.connect(lambda _=False: self._unifi_adopt(self._ticked_unifi_devices()))
        self.unifi_status_button = QPushButton("Check Status")
        self.unifi_status_button.clicked.connect(
            lambda _=False: self._unifi_check_status(self._ticked_unifi_devices())
        )
        site_manager = QPushButton("Open Site Manager")
        site_manager.setToolTip(f"Open {CONTROLLER_PAGE}")
        site_manager.clicked.connect(lambda _=False: self.open_url(CONTROLLER_PAGE))
        buttons = QHBoxLayout()
        for button in (self.unifi_find_button, self.unifi_cancel_button, self.unifi_adopt_button,
                       self.unifi_status_button, site_manager):
            button.setMinimumHeight(30)
            if button is site_manager:
                buttons.addStretch(1)
            buttons.addWidget(button)
        layout.addLayout(buttons)

        options = QHBoxLayout()
        self.unifi_interface_combo = NoWheelComboBox()
        self.unifi_interface_combo.setMinimumHeight(30)
        self.unifi_interface_combo.setMinimumWidth(250)
        options.addWidget(self.unifi_interface_combo)
        options.addWidget(QLabel("Also search:"))
        self.unifi_target_combo = RecentCombo(
            self.settings, "unifi_target_history", "Optional, for VPNs and other subnets: 10.1.1.0/24, 192.168.1.20-140"
        )
        self.unifi_target_combo.enter_pressed.connect(self.start_unifi_search)
        options.addWidget(self.unifi_target_combo, 1)
        layout.addLayout(options)

        controller = QHBoxLayout()
        controller.addWidget(QLabel("Controller:"))
        self.unifi_url_edit = QLineEdit(self.settings.value("unifi_inform_url", "", type=str))
        self.unifi_url_edit.setPlaceholderText(f"Your controller, e.g. {EXAMPLE_INFORM_URL}")
        self.unifi_url_edit.setMinimumHeight(30)
        self.unifi_url_edit.setToolTip("The inform address that devices are told to register with (set-inform)")
        self.unifi_url_edit.editingFinished.connect(self._save_unifi_url)
        controller.addWidget(self.unifi_url_edit, 1)
        layout.addLayout(controller)

        table = self.unifi_table = QTableWidget(0, len(HEADERS))
        table.setObjectName("unifiTable")  # gives the tick boxes the app's style (see theme.py)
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
        for column, width in WIDTHS.items():
            table.setColumnWidth(column, width)
        header.setSectionResizeMode(COL_CHECK, QHeaderView.ResizeMode.Fixed)
        header.setStretchLastSection(True)
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        table.setSortingEnabled(True)
        table.sortByColumn(*self._unifi_sort)
        header.sortIndicatorChanged.connect(self._on_unifi_sort_changed)
        header.sectionClicked.connect(self._on_unifi_header_clicked)
        table.cellClicked.connect(self._on_unifi_cell_clicked)
        table.itemChanged.connect(self._on_unifi_item_changed)
        table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        table.customContextMenuRequested.connect(self._show_unifi_menu)
        layout.addWidget(table, 1)

        self.unifi_summary = QLabel(
            "Find the new access points, tick them and press Adopt. They then appear in the controller for you to accept."
        )
        self.unifi_summary.setObjectName("mutedLabel")
        self.unifi_summary.setWordWrap(True)
        layout.addWidget(self.unifi_summary)

        self._sync_unifi_buttons()
        self._refresh_unifi_interface_list()

    # -- controller address ------------------------------------------------------

    def _save_unifi_url(self):
        url = self.unifi_url_edit.text().strip()
        if not url or not inform_url_problem(url):
            self.settings.setValue("unifi_inform_url", url)

    def _unifi_url(self):
        """The controller address, or '' after telling the user what is wrong with it."""
        url = self.unifi_url_edit.text().strip()
        problem = inform_url_problem(url)
        if problem:
            QMessageBox.warning(self, "Controller Address", problem)
            return ""
        return url

    # -- searching ---------------------------------------------------------------

    def _refresh_unifi_interface_list(self):
        ready = self._fill_interface_combo(self.unifi_interface_combo)
        self.unifi_find_button.setEnabled(ready and self._unifi_worker is None)

    def start_unifi_search(self):
        if self._unifi_worker is not None or self._scan_busy():
            return
        iface_id = self.unifi_interface_combo.currentData()
        local_ip = self._interface_id_to_ip.get(iface_id, "")
        if not local_ip:
            self._set_net_scan_message("Choose a network interface first.")
            return
        local_network = self._cctv_local_network(iface_id, local_ip)
        networks = [local_network] if local_network else []
        extra = self.unifi_target_combo.currentText().strip()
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
            self.unifi_target_combo.remember(extra)

        from unifi.discovery import UnifiDiscoveryWorker

        self._stop_unifi_lldp()
        self._unifi_devices = {}
        self.unifi_table.setRowCount(0)
        self._unifi_networks = [ipaddress.IPv4Network(network, strict=False) for network in networks]
        self._unifi_local_ip = local_ip
        self.unifi_summary.setText("Searching...")
        self.unifi_find_button.setEnabled(False)
        self.unifi_cancel_button.setEnabled(True)
        self.arp_scan_button.setEnabled(False)  # one scan at a time: they share the adapter
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(True)

        worker = self._unifi_worker = UnifiDiscoveryWorker(
            local_ip, networks, local_network, self.oui_dict, iface=iface_id,
            iface_label=self.unifi_interface_combo.currentText(), chunk_size=self.chunk_size,
        )
        self._sync_unifi_buttons()
        worker.device_found.connect(self._on_unifi_device)
        worker.status_update.connect(self.status_bar.showMessage)
        worker.scan_finished.connect(self._on_unifi_finished)
        retain_thread(worker).start()

    def cancel_unifi_search(self):
        if self._unifi_worker is not None:
            self._unifi_worker.request_stop()
            self.unifi_cancel_button.setEnabled(False)

    def _on_unifi_finished(self, error):
        cancelled = self._unifi_worker is not None and self._unifi_worker._stop_requested
        self._unifi_worker = None
        self._unifi_finished_at = datetime.now()
        self.progress_bar.setVisible(False)
        self.arp_scan_button.setEnabled(True)
        self.unifi_find_button.setEnabled(True)
        self.unifi_cancel_button.setEnabled(False)
        self._sync_unifi_buttons()

        found = len(self._unifi_devices)
        new = sum(device.state == NEW for device in self._unifi_devices.values())
        if found:
            text = f"{found} device{'s' if found != 1 else ''} found, {new} ready to adopt."
            unnamed = sum(d.state == LIKELY and not d.model for d in self._unifi_devices.values())
            if unnamed:
                text += f" Use Check Status once to fill in the name and model of {unnamed} that didn't answer."
        else:
            text = "No UniFi devices found. New ones take a minute or two to start after being plugged in."
        if error:
            text = f"Search failed, so this list may be incomplete: {error}"
        elif cancelled:
            text = f"Search cancelled. {text}"
        self.unifi_summary.setText(text)
        self.status_bar.showMessage("UniFi search finished.", 5000)
        if not error and not cancelled:
            self._start_unifi_lldp()

    # -- names and models from LLDP ------------------------------------------------

    def _unifi_missing_details(self):
        """Devices missing a name or a model, after the search and what was saved from before."""
        return [device for device in self._unifi_devices.values() if not device.name or not device.model]

    def _start_unifi_lldp(self):
        """Listens in the background for one LLDP interval, only when some device is missing a name or a model
        (adopted devices don't answer the search, but they still announce themselves)."""
        from lldp_discovery import LldpDiscoveryWorker
        from npcap import npcap_ready

        missing = self._unifi_missing_details()
        iface_id = self.unifi_interface_combo.currentData()
        if not missing or not iface_id or not npcap_ready() or self._unifi_lldp_worker is not None:
            return
        self._unifi_lldp_filled = 0
        self._unifi_lldp_text = self.unifi_summary.text()
        worker = self._unifi_lldp_worker = LldpDiscoveryWorker([iface_id], quiet=True)
        worker.neighbour_found.connect(lambda _adapter, _protocol, info: self._on_unifi_lldp(info))
        worker.progress.connect(self._on_unifi_lldp_progress)
        worker.lldp_finished.connect(self._on_unifi_lldp_finished)
        retain_thread(worker).start()

    def _stop_unifi_lldp(self):
        worker, self._unifi_lldp_worker = self._unifi_lldp_worker, None
        if worker is not None:
            for signal in (worker.neighbour_found, worker.progress, worker.lldp_finished):
                signal.disconnect()
            worker.request_stop()

    def _on_unifi_lldp_progress(self, elapsed, _total, _message):
        missing = len(self._unifi_missing_details())
        if missing:
            left = max(0, self._unifi_lldp_worker.ENOUGH_SECONDS - elapsed) if self._unifi_lldp_worker else 0
            self.unifi_summary.setText(f"{self._unifi_lldp_text} Listening for LLDP to fill in {missing} "
                                       f"device{'s' if missing != 1 else ''} missing a name or model… ({left} s)")

    def _on_unifi_lldp(self, info):
        """One LLDP announcement: matched to a device by its MAC address, else by its management IP."""
        from cctv.models import normalize_mac
        from lldp_discovery import model_of

        name, model = info.get("Device name", ""), model_of(info)
        if not (name or model):
            return
        mac = normalize_mac(info.get("Chassis ID", ""))
        addresses = {part.strip() for part in info.get("Management IP", "").split(",") if part.strip()}
        device = next((d for d in self._unifi_devices.values() if mac and d.mac == mac), None) or next(
            (d for d in self._unifi_devices.values() if d.ip in addresses), None)
        if device is None:
            return
        gaps = (not device.name and name) or (not device.model and model)
        self._learn_unifi_device(device.mac, name, model, "UniFi")
        if gaps:
            self._unifi_lldp_filled += 1

    def _on_unifi_lldp_finished(self, _found, _message):
        self._unifi_lldp_worker = None
        filled, missing = self._unifi_lldp_filled, len(self._unifi_missing_details())
        text = self._unifi_lldp_text
        if filled:
            text += f" Filled in {filled} from LLDP."
        if missing:
            text += (f" {missing} still missing a name or model: managed switches don't pass LLDP on, so use "
                     "Check Status (or a mirror port).")
        self.unifi_summary.setText(text)

    # -- table -------------------------------------------------------------------

    def _unifi_row(self, uid):
        for row in range(self.unifi_table.rowCount()):
            if self.unifi_table.item(row, COL_CHECK).data(ROLE) == uid:
                return row
        return -1

    def _unifi_device_at(self, row):
        return self._unifi_devices[self.unifi_table.item(row, COL_CHECK).data(ROLE)]

    def _on_unifi_device(self, device):
        """Adds the device's row, or updates it."""
        table = self.unifi_table
        self._unifi_memory.fill_in(device)
        self._unifi_devices[device.uid] = device
        table.blockSignals(True)
        table.setSortingEnabled(False)  # or the row would move while it is being filled in
        row = self._unifi_row(device.uid)
        if row < 0:
            row = table.rowCount()
            table.insertRow(row)
            for column in range(len(HEADERS)):
                item = IPTableWidgetItem() if column == COL_IP else QTableWidgetItem()
                if column in (COL_IP, COL_MAC):
                    item.setFont(self.mono_font)
                table.setItem(row, column, item)
            check = table.item(row, COL_CHECK)
            check.setData(ROLE, device.uid)
            check.setFlags(check.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            check.setCheckState(Qt.CheckState.Unchecked)
        for column, text in (
            (COL_NAME, device.name), (COL_MODEL, device.model), (COL_IP, device.ip), (COL_MAC, device.mac),
            (COL_FIRMWARE, device.firmware),
        ):
            item = table.item(row, column)
            item.setText(text or "---")
            item.setToolTip(text or "Not reported by the device")
        self._paint_unifi_row(row, device)
        table.setSortingEnabled(True)
        table.blockSignals(False)
        self._sync_unifi_buttons()

    def _paint_unifi_row(self, row, device):
        text, color, explanation = STATUSES[device.state]
        item = self.unifi_table.item(row, COL_STATUS)
        item.setText(text)
        item.setForeground(QColor(theme.colors()[color]))
        if device.detail:
            explanation += f"\nThe device says: {device.detail}"
        if device.remembered:
            explanation += f"\nDetails missing from this search were filled in from {device.remembered}."
        item.setToolTip(f"{explanation}\n\nFound by: {', '.join(sorted(device.sources))}")

    def _refresh_unifi_colors(self):
        table = self.unifi_table
        table.setSortingEnabled(False)
        for row in range(table.rowCount()):
            self._paint_unifi_row(row, self._unifi_device_at(row))
        table.setSortingEnabled(True)
        table.horizontalHeader().viewport().update()

    def _unifi_row_checked(self, row):
        return self.unifi_table.item(row, COL_CHECK).checkState() == Qt.CheckState.Checked

    def _ticked_unifi_devices(self):
        return [self._unifi_device_at(row) for row in range(self.unifi_table.rowCount()) if self._unifi_row_checked(row)]

    def _sync_unifi_buttons(self):
        rows, ticked = self.unifi_table.rowCount(), len(self._ticked_unifi_devices())
        self.unifi_table.horizontalHeader().setChecked(0 < rows == ticked)
        self.unifi_adopt_button.setText(f"Adopt ({ticked})" if ticked else "Adopt")
        for button, tip in ((self.unifi_adopt_button, "Register the ticked devices with the controller"),
                            (self.unifi_status_button, "Ask the ticked devices about their controller")):
            button.setEnabled(ticked > 0 and self._unifi_worker is None)
            button.setToolTip(tip if ticked else "Tick one or more devices in the list first")

    def _on_unifi_item_changed(self, item):
        if item.column() == COL_CHECK:
            self._sync_unifi_buttons()

    def _on_unifi_sort_changed(self, column, order):
        if column == COL_CHECK:  # that click means "tick all": keep the current sorting
            self.unifi_table.sortByColumn(*self._unifi_sort)
        else:
            self._unifi_sort = (column, order)

    def _on_unifi_header_clicked(self, column):
        if column != COL_CHECK:
            return
        rows = range(self.unifi_table.rowCount())
        state = Qt.CheckState.Unchecked if all(map(self._unifi_row_checked, rows)) else Qt.CheckState.Checked
        for row in rows:
            self.unifi_table.item(row, COL_CHECK).setCheckState(state)

    def _on_unifi_cell_clicked(self, row, column):
        if column in (COL_IP, COL_MAC):
            self._copy_to_clipboard(self.unifi_table.item(row, column).text(), HEADERS[column])

    # -- actions -----------------------------------------------------------------

    def _unifi_block(self, device):
        """Why this device can't be set up over SSH at the moment, or ''."""
        if self._unifi_worker is not None:
            return "wait for the search to finish"
        if not any(ipaddress.IPv4Address(device.ip) in network for network in self._unifi_networks):
            return "its address is outside this network. Check that DHCP is working, then restart it"
        if sum(other.ip == device.ip for other in self._unifi_devices.values()) > 1:
            return "another device has the same address. Connect them one at a time"
        return ""

    def _usable_unifi(self, devices):
        """The devices that can be reached, after telling the user about any that can't."""
        reasons = [(device, self._unifi_block(device)) for device in devices]
        blocked = [f"{device.ip}  {device.mac}: {reason}." for device, reason in reasons if reason]
        if blocked:
            QMessageBox.information(self, "UniFi", "These will be left out:\n\n" + "\n".join(blocked))
        return [device for device, reason in reasons if not reason]

    def _show_unifi_menu(self, pos):
        row = self.unifi_table.rowAt(pos.y())
        if row >= 0:
            self._build_unifi_menu(row).exec(self.unifi_table.viewport().mapToGlobal(pos))

    def _build_unifi_menu(self, row):
        device = self._unifi_device_at(row)
        # Same rule as the other tabs: act on every ticked row if this row is one of them.
        targets = self._ticked_unifi_devices() if self._unifi_row_checked(row) else [device]
        count = f" ({len(targets)} devices)" if len(targets) > 1 else ""
        menu = QMenu(self)
        menu.addAction(device.name or device.model or device.ip).setEnabled(False)
        menu.addSeparator()
        for icon, label, handler in (
            ("pin", "Adopt…", self._unifi_adopt),
            ("ping", "Check status…", self._unifi_check_status),
            ("restart", "Restart…", self._unifi_restart),
        ):
            menu.addAction(icons.icon(icon), f"{label}{count}").triggered.connect(
                lambda _=False, run=handler: run(targets)
            )
        menu.addSeparator()
        menu.addAction(icons.icon("terminal"), "Open SSH session…").triggered.connect(
            lambda _=False: self.open_ssh_prompt(device.ip)
        )
        menu.addAction(icons.icon("monitor"), f"Add to monitor{count}").triggered.connect(
            lambda _=False: self._add_unifi_to_monitor(targets)
        )
        copy_menu = menu.addMenu(icons.icon("copy"), "Copy")
        for label, value in (("IP", device.ip), ("MAC", device.mac), ("Model", device.model)):
            action = copy_menu.addAction(f"{label}:  {value or '---'}")
            action.setEnabled(bool(value))
            action.triggered.connect(lambda _=False, v=value, l=label: self._copy_to_clipboard(v, l))
        return menu

    def _add_unifi_to_monitor(self, devices):
        from ui.device_online_tool import DeviceOnlineToolWindow

        rows = [{"ip": d.ip, "mac": d.mac, "hostname": d.name or d.model, "ports": []} for d in devices]
        self._report_monitor_result(DeviceOnlineToolWindow.open_or_reuse(rows, self.mono_font, self))

    def _run_unifi_job(self, title, devices, job, learnt):
        """learnt: filled in by the job, see unifi/ssh.py."""
        from ui.cctv_dialogs import ProgressDialog

        ProgressDialog(self, title, devices, job, self._unifi_local_ip, heading="Device").exec()
        self._apply_unifi_info(learnt)

    def _learn_unifi_device(self, mac, name, model, kind=""):
        """What Live Network heard a device say about itself (LLDP, UniFi discovery): remembered for UniFi
        devices, and filled in on this tab's list where its own search left gaps."""
        from cctv.models import normalize_mac

        mac = normalize_mac(mac)
        if not mac or not (name or model):
            return
        if not (kind.startswith("UniFi") or "ubiquiti" in (self._vendor_of(mac) or "").lower()):
            return
        entry = self._unifi_memory.entries.get(mac)
        entry = dict(entry) if isinstance(entry, dict) else {}
        changed = False
        for key, value in (("name", name), ("model", model)):
            if value and entry.get(key) != value:
                entry[key], changed = value, True
        if not changed:
            return
        entry["date"] = f"what it announced on the network (heard {date.today().isoformat()})"
        self._unifi_memory.entries[mac] = entry
        save_json(UNIFI_DEVICES_PATH, self._unifi_memory.entries)
        device = next((d for d in self._unifi_devices.values() if d.mac == mac), None)
        if device is not None and (not device.name or not device.model):
            self._on_unifi_device(device)  # fills in the gaps from memory

    def _apply_unifi_info(self, learnt):
        for uid, (info, state) in learnt.items():
            device = self._unifi_devices[uid]
            device.state = state
            device.detail = f"{info['status']} {info['url']}".strip()
            device.name = info["hostname"] or device.name
            device.model = info["model"] or device.model
            device.firmware = info["version"] or device.firmware
            device.remembered = ""
            self._unifi_memory.remember(device, date.today().isoformat())
            self._on_unifi_device(device)
        if learnt:
            save_json(UNIFI_DEVICES_PATH, self._unifi_memory.entries)
        waiting = sum(state == WAITING for _info, state in learnt.values())
        if waiting:
            self.unifi_summary.setText(
                f"{waiting} device{'s are' if waiting != 1 else ' is'} waiting in the controller: click Adopt there to finish."
            )

    def _unifi_adopt(self, devices):
        from ui.unifi_dialogs import AdoptDialog
        from unifi.ssh import adopt_job

        url = self._unifi_url()
        devices = self._usable_unifi(devices) if url else []
        if not devices:
            return
        dialog = AdoptDialog(self, devices, self._unifi_login, url)
        if dialog.exec():
            self._unifi_login, learnt = dialog.login(), {}
            job = adopt_job(self._unifi_login, url, learnt, move=dialog.move_check.isChecked())
            self._run_unifi_job("Adopting", devices, job, learnt)

    def _unifi_check_status(self, devices):
        from ui.unifi_dialogs import UnifiLoginDialog
        from unifi.ssh import status_job

        url = self._unifi_url()
        devices = self._usable_unifi(devices) if url else []
        if not devices:
            return
        note = "Asks which controller the device uses, and whether it can reach it. Nothing is changed."
        dialog = UnifiLoginDialog(self, "Check Status", devices, "Check", self._unifi_login, note)
        if dialog.exec():
            self._unifi_login, learnt = dialog.login(), {}
            self._run_unifi_job("Checking Status", devices, status_job(self._unifi_login, url, learnt), learnt)

    def _unifi_restart(self, devices):
        from ui.unifi_dialogs import UnifiLoginDialog
        from unifi.ssh import restart_job

        devices = self._usable_unifi(devices)
        if not devices:
            return
        note = "The device, and any Wi-Fi it provides, is offline for a few minutes while it restarts."
        dialog = UnifiLoginDialog(self, "Restart", devices, "Restart", self._unifi_login, note)
        if dialog.exec():
            self._unifi_login = dialog.login()
            self._run_unifi_job("Restarting", devices, restart_job(self._unifi_login), {})
