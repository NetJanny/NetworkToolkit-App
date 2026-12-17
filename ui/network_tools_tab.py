import ctypes
import ipaddress
import os
import sys
from datetime import datetime

from PyQt6.QtCore import QProcess, QTimer
from PyQt6.QtWidgets import (
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from lldp_discovery import LldpDiscoveryWorker
from npcap import npcap_ready
from scanner_workers import PingWorker, is_real_mac, retain_thread
from ui import help_text, theme
from ui.connection_check_tool import ConnectionCheckTool
from ui.dhcp_server_tool import DhcpServerTool
from ui.dhcp_tool import DhcpTool
from ui.dns_tool import DnsTool
from ui.line_quality_tool import LineQualityTool
from ui.snmp_tool import SnmpTool
from ui.speedtest_tool import SpeedtestTool
from ui.syslog_tool import SyslogTool
from ui.trace_tool import TraceTool
from ui.live_network_tab import LiveNetworkTab
from ui.web_links_tool import WebLinksTool
from ui.wifi_tab import WifiTab
from ui.ip_changer import IpChangerWindow, PopupButton
from ui.widgets import NoWheelComboBox, RecentCombo, ResultTable, TargetPicker, add_card_help


class NetworkToolsTabMixin:
    class NoSelectSpinBox(QSpinBox):
        def stepBy(self, steps):
            super().stepBy(steps)
            editor = self.lineEdit()
            if editor:
                editor.deselect()

    def _build_web_links_popup(self):
        """Web Links, in a small window opened from the globe icon beside Network Status (see scanner_app)."""
        self.links_button = PopupButton(
            "globe", "Web Links", "<b>Web Links</b><p>Your list of useful web pages: router and controller logins, "
            "suppliers, manuals. Opening one closes the list.</p>")
        self.links_popup = IpChangerWindow(self, "Web Links")
        self.web_links_tool = WebLinksTool(self.settings, self._set_tools_message)
        self.web_links_tool.setMinimumHeight(420)
        self.links_popup.body.addWidget(self.web_links_tool)
        self.web_links_tool.opened.connect(lambda _url: self.links_popup.close())
        self.links_popup.closed.connect(lambda: self.links_button.setChecked(False))
        self.links_button.toggled.connect(self._toggle_web_links)

    def _toggle_web_links(self, on):
        if on:
            self.web_links_tool.reload_if_changed()
            self.links_popup.present_below(self.links_button)
            self.web_links_tool.tree.setFocus()
            # First time only: fetch any site icons that aren't cached yet.
            QTimer.singleShot(500, self.web_links_tool.start_icon_downloads)
        elif self.links_popup.isVisible():
            self.links_popup.close()

    def _set_tools_message(self, message, timeout=3500):
        if hasattr(self, "status_bar"):
            self.status_bar.showMessage(message, timeout)

    def prefill_tools_network_defaults(self):
        settings = self.get_current_ip_settings(self.interface_combo.currentData()) if hasattr(self, "interface_combo") else {}
        gateway = settings.get("gateway", "")
        ip_value = settings.get("ip", "")
        mask_value = settings.get("mask", "")

        if hasattr(self, "tools_ping_target") and not self.tools_ping_target.currentText().strip() and gateway:
            self.tools_ping_target.setEditText(gateway)

        if hasattr(self, "tools_range_ip") and not self.tools_range_ip.currentText().strip() and ip_value and mask_value:
            self.tools_range_ip.setEditText(ip_value)
            self.tools_range_mask.setEditText(mask_value)

        if hasattr(self, "tools_cidr_input") and not self.tools_cidr_input.currentText().strip() and ip_value and mask_value:
            try:
                network = ipaddress.IPv4Network(f"{ip_value}/{mask_value}", strict=False)
                self.tools_cidr_input.setEditText(network.with_prefixlen)
            except ValueError:
                pass

    def _is_running_as_admin(self):
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False

    def _try_request_admin_relaunch(self):
        try:
            if getattr(sys, "frozen", False):
                executable = sys.executable
                params = ""
            else:
                executable = sys.executable
                script = os.path.abspath(sys.argv[0])
                params = f'"{script}"'
            result = ctypes.windll.shell32.ShellExecuteW(None, "runas", executable, params, None, 1)
            return int(result) > 32
        except Exception:
            return False

    def _build_network_tools_tab(self):
        root_layout = QVBoxLayout()
        self.network_tools_tab.setLayout(root_layout)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        root_layout.addWidget(scroll)
        self.tools_scroll = scroll

        content = QWidget()
        scroll.setWidget(content)

        # Two headed sections, each a responsive card grid: 1-3 columns depending on the available width
        # (see _update_network_tools_layouts). Cards are placed in reading order.
        sections = QVBoxLayout(content)
        sections.setContentsMargins(14, 8, 14, 14)
        sections.setSpacing(10)
        self.tools_grids = {}
        for key, title, note in self.TOOLS_SECTIONS:
            heading = QHBoxLayout()
            heading.setSpacing(10)
            label = QLabel(title)
            label.setObjectName("sectionHeading")
            heading.addWidget(label)
            hint = QLabel(note)
            hint.setObjectName("mutedLabel")
            heading.addWidget(hint, 1)
            sections.addLayout(heading)
            grid = self.tools_grids[key] = QGridLayout()
            grid.setContentsMargins(0, 0, 0, 8)
            grid.setHorizontalSpacing(14)
            grid.setVerticalSpacing(14)
            sections.addLayout(grid)
        sections.addStretch(1)
        self.tools_grid = self.tools_grids["standard"]  # for the spacing; set once the cards exist
        self.tools_cards = {}
        self.tools_grid_columns = 0

        CARD_HEIGHT = 390

        def make_tool_box(key, title):
            box = QGroupBox(title)
            box.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            box.setMinimumHeight(CARD_HEIGHT)
            box_layout = QVBoxLayout(box)
            box_layout.setContentsMargins(8, 8, 8, 8)
            box_layout.setSpacing(8)
            add_card_help(box, help_text.TOOLS[key])
            self.tools_cards[key] = box
            return box_layout

        # ---- Connection check ----
        self.connection_check_tool = ConnectionCheckTool(self.mono_font, self._set_tools_message)
        make_tool_box("check", "Connection Check").addWidget(self.connection_check_tool)

        # ---- DHCP ----
        self.dhcp_tool = DhcpTool(
            self.mono_font, self._set_tools_message, lambda: self._connected_adapters(wireless=True), self._vendor_of
        )
        make_tool_box("dhcp", "DHCP Server Finder").addWidget(self.dhcp_tool)
        self.dhcp_server_tool = DhcpServerTool(
            self.mono_font, self._set_tools_message, self.settings, lambda: self._connected_adapters(wireless=True),
            self._vendor_of, self._launch_elevated_commands, self._schedule_ip_tab_refresh,
        )
        make_tool_box("dhcp_server", "Temporary DHCP Server").addWidget(self.dhcp_server_tool)
        self.syslog_tool = SyslogTool(
            self.mono_font, self._set_tools_message, self.settings, lambda: self._connected_adapters(wireless=True),
            self._vendor_of, lambda: dict(self._scanned_devices()),
        )
        make_tool_box("syslog", "Syslog Server").addWidget(self.syslog_tool)
        self.snmp_tool = SnmpTool(self.mono_font, self._set_tools_message, self.settings, self._vendor_of,
                                  lambda: dict(self._scanned_devices()), self._scanned_macs)
        make_tool_box("snmp", "SNMP Device Info").addWidget(self.snmp_tool)

        # ---- LLDP ----
        lldp_layout = make_tool_box("lldp", "Switch Port Finder (LLDP / CDP)")
        self.tools_lldp_worker = None
        self._lldp_rows = []
        self._lldp_several = False
        self._lldp_found_at = None  # for the site report
        lldp_controls = QHBoxLayout()
        self.tools_lldp_refresh_button = QPushButton("Find Switch Port")
        self.tools_lldp_refresh_button.setMinimumHeight(30)
        self.tools_lldp_refresh_button.clicked.connect(self.refresh_tools_lldp_info)
        self.tools_lldp_progress = QProgressBar()
        self.tools_lldp_progress.setTextVisible(False)
        self.tools_lldp_progress.setVisible(False)
        lldp_controls.addWidget(self.tools_lldp_refresh_button)
        lldp_controls.addWidget(self.tools_lldp_progress, 1)
        lldp_controls.addStretch(0)
        lldp_layout.addLayout(lldp_controls)
        self.tools_lldp_result = ResultTable(
            self.mono_font, "Shows the switch, port and VLAN this PC's network cable is plugged into."
        )
        self.tools_lldp_result.copied.connect(self._set_tools_message)
        lldp_layout.addWidget(self.tools_lldp_result, 1)

        # ---- Ping ----
        ping_layout = make_tool_box("ping", "Ping Diagnostics")
        self.tools_ping_target = TargetPicker(self._scanned_devices, self._parse_targets)
        self.tools_ping_target.lineEdit().setPlaceholderText("Type an IP or hostname, or pick scanned devices from the list")
        self.tools_ping_target.setToolTip("Separate several targets with commas")
        self.tools_ping_target.enter_pressed.connect(self.run_tools_ping_test)
        ping_layout.addWidget(self.tools_ping_target)

        ping_controls = QHBoxLayout()
        ping_controls.setSpacing(8)
        ping_controls.addWidget(QLabel("Count:"))
        self.tools_ping_count_spin = self.NoSelectSpinBox()
        self.tools_ping_count_spin.setRange(1, 30)
        self.tools_ping_count_spin.setValue(4)
        ping_controls.addWidget(self.tools_ping_count_spin)
        self.tools_ping_run_button = QPushButton("Run Ping Test")
        self.tools_ping_run_button.clicked.connect(self.run_tools_ping_test)
        self.tools_const_ping_start_button = QPushButton("Start Constant Ping")
        self.tools_const_ping_start_button.clicked.connect(self.start_constant_ping)
        self.tools_const_ping_stop_button = QPushButton("Stop")
        self.tools_const_ping_stop_button.setEnabled(False)
        self.tools_const_ping_stop_button.clicked.connect(self.stop_constant_ping)
        for button in (
            self.tools_ping_run_button, self.tools_const_ping_start_button, self.tools_const_ping_stop_button
        ):
            button.setMinimumHeight(30)
            ping_controls.addWidget(button)
        ping_controls.addStretch(1)
        ping_layout.addLayout(ping_controls)

        self.tools_ping_output = QPlainTextEdit()
        self.tools_ping_output.setReadOnly(True)
        self.tools_ping_output.setFont(self.mono_font)
        self.tools_ping_output.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        ping_layout.addWidget(self.tools_ping_output)

        # ---- Trace route and DNS ----
        self.trace_tool = TraceTool(self.mono_font, self._set_tools_message, self._scanned_devices, self._parse_targets)
        make_tool_box("trace", "Trace Route").addWidget(self.trace_tool)
        self.dns_tool = DnsTool(self.mono_font, self._set_tools_message, self.settings)
        make_tool_box("dns", "DNS Lookup").addWidget(self.dns_tool)
        self.line_tool = LineQualityTool(self.mono_font, self._set_tools_message, self.settings)
        make_tool_box("line", "Link && Line Quality").addWidget(self.line_tool)
        # Live Network has a tab of its own; the site report still knows it as traffic_tool.
        self.live_network_tab = self.traffic_tool = LiveNetworkTab(
            self.mono_font, self._set_tools_message, lambda: self._connected_adapters(wireless=True),
            self._vendor_of, lambda: dict(self._scanned_devices()), self._gateways_of, self._learn_unifi_device,
        )
        live_layout = QVBoxLayout(self.live_network_page)
        live_layout.setContentsMargins(0, 0, 0, 0)
        live_layout.addWidget(self.live_network_tab)

        # ---- Speed test ----
        speed_layout = make_tool_box("speed", "Internet Speed Test")
        self.speedtest_tool = SpeedtestTool(self.mono_font, self._set_tools_message)
        speed_layout.addWidget(self.speedtest_tool)

        # ---- Wi-Fi: a tab of its own; the site report knows it as wifi_tool ----
        self.wifi_tab = self.wifi_tool = WifiTab(self.mono_font, self._set_tools_message, self._vendor_of)
        wifi_layout = QVBoxLayout(self.wifi_page)
        wifi_layout.setContentsMargins(0, 0, 0, 0)
        wifi_layout.addWidget(self.wifi_tab)

        # ---- CIDR ----
        cidr_layout = make_tool_box("cidr", "CIDR / Subnet Converter")
        cidr_row = QHBoxLayout()
        cidr_row.setSpacing(8)
        self.tools_cidr_input = RecentCombo(self.settings, "cidr_history", "CIDR, e.g. 192.168.1.0/24")
        self.tools_cidr_input.enter_pressed.connect(self.convert_cidr_to_range)
        self.tools_cidr_input.activated.connect(lambda _index: self.convert_cidr_to_range())
        self.tools_cidr_to_range_button = QPushButton("Convert")
        self.tools_cidr_to_range_button.clicked.connect(self.convert_cidr_to_range)
        self.tools_cidr_to_range_button.setMinimumHeight(30)
        cidr_row.addWidget(self.tools_cidr_input, 1)
        cidr_row.addWidget(self.tools_cidr_to_range_button)
        cidr_layout.addLayout(cidr_row)

        range_row = QHBoxLayout()
        range_row.setSpacing(8)
        self.tools_range_ip = RecentCombo(self.settings, "cidr_ip_history", "IP address")
        self.tools_range_ip.enter_pressed.connect(self.convert_range_to_cidr)
        self.tools_range_ip.activated.connect(lambda _index: self.convert_range_to_cidr())
        self.tools_range_mask = NoWheelComboBox()
        self.tools_range_mask.setEditable(True)
        self.tools_range_mask.setInsertPolicy(NoWheelComboBox.InsertPolicy.NoInsert)
        self.tools_range_mask.setCompleter(None)
        self.tools_range_mask.addItems(self.COMMON_MASKS)
        self.tools_range_mask.setCurrentIndex(-1)
        self.tools_range_mask.setMinimumHeight(30)
        self.tools_range_mask.lineEdit().setPlaceholderText("Subnet mask")
        self.tools_range_mask.lineEdit().returnPressed.connect(self.convert_range_to_cidr)
        self.tools_range_to_cidr_button = QPushButton("Convert")
        self.tools_range_to_cidr_button.clicked.connect(self.convert_range_to_cidr)
        self.tools_range_to_cidr_button.setMinimumHeight(30)
        range_row.addWidget(self.tools_range_ip, 1)
        range_row.addWidget(self.tools_range_mask, 1)
        range_row.addWidget(self.tools_range_to_cidr_button)
        cidr_layout.addLayout(range_row)

        self.tools_cidr_result = ResultTable(self.mono_font, "Press Enter to convert. Click a row to copy its value.")
        self.tools_cidr_result.copied.connect(self._set_tools_message)
        cidr_layout.addWidget(self.tools_cidr_result, 1)

        # ---- Links: a popup from the globe icon beside Network Status ----
        self._build_web_links_popup()

        theme.mark_primary(self.tools_ping_run_button)
        self.prefill_tools_network_defaults()
        QTimer.singleShot(0, self._update_network_tools_layouts)

    COMMON_MASKS = ["255.255.255.254", "255.255.255.252", "255.255.255.0", "255.255.0.0", "255.0.0.0"]

    def _vendor_of(self, mac):
        return self.oui_dict.get(mac.upper().replace(":", "")[:6], "Unknown")

    def _gateways_of(self, adapter_name):
        """The router addresses an adapter uses."""
        data = getattr(self, "_windows_interface_inventory", {}).get(adapter_name, {})
        return [part.strip() for part in str(data.get("gateway") or "").split(",") if part.strip()]

    def _connected_adapters(self, wireless=False):
        """Names of the connected adapters, wired only or Wi-Fi too; physical ones if there are any."""
        found = {
            name: data.get("description", "").lower()
            for name, data in getattr(self, "_windows_interface_inventory", {}).items()
            if wireless or not data.get("wireless")
        }
        virtual = ("virtual", "hyper-v", "vmware", "vpn", "tap-", "wireguard", "tunnel")
        physical = [name for name, description in found.items() if not any(word in description for word in virtual)]
        return physical or list(found)

    def _on_lldp_progress(self, elapsed, total, message):
        self.tools_lldp_progress.setRange(0, total)
        self.tools_lldp_progress.setValue(elapsed)
        self.tools_lldp_result.set_message(f"{message} {elapsed}s of up to {total}s")

    LLDP_FIELD_ORDER = [
        "Device name", "Port", "Port description", "Native VLAN", "Voice VLAN", "VLANs", "Management IP", "Model",
        "Device type", "Link", "Duplex", "PoE",
    ]

    def _on_lldp_neighbour(self, adapter, protocol, info):
        # Show the first answer immediately, while still listening for others.
        heading = (f"{adapter}: {protocol}", None)
        self._lldp_several = self._lldp_several or heading in self._lldp_rows
        self._lldp_rows.append(heading)
        order = self.LLDP_FIELD_ORDER + [key for key in info if key not in self.LLDP_FIELD_ORDER]
        self._lldp_rows += [(key, info[key]) for key in order if info.get(key)]
        self.tools_lldp_result.set_rows(self._lldp_rows)

    def _finish_lldp_refresh(self, found, message):
        self.tools_lldp_worker = None
        self.tools_lldp_progress.setVisible(False)
        self.tools_lldp_refresh_button.setText("Find Switch Port")
        self.tools_lldp_refresh_button.setEnabled(True)
        if self._lldp_several:
            message += " Several devices answered on one cable, so there is probably an unmanaged switch in between."
        if found:
            self._lldp_found_at = datetime.now()
        if found and not self._lldp_several:
            message += " Click a row to copy its value."
        self.tools_lldp_result.set_message(message)

    def refresh_tools_lldp_info(self):
        if self.tools_lldp_worker is not None:
            self.tools_lldp_refresh_button.setEnabled(False)
            self.tools_lldp_worker.request_stop()
            return

        adapters = self._connected_adapters()
        if not adapters:
            self.tools_lldp_result.set_message(
                "No connected wired adapter found. LLDP only works over a network cable, not Wi-Fi."
            )
            return

        use_npcap = npcap_ready()
        if not use_npcap and not self._is_running_as_admin():
            reply = QMessageBox.question(
                self,
                "Administrator Required",
                "Without Npcap, finding the switch port needs administrator rights.\n\n"
                "Relaunch the app as Administrator now?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes,
            )
            if reply == QMessageBox.StandardButton.Yes and self._try_request_admin_relaunch():
                QTimer.singleShot(400, self.close)
            else:
                self.tools_lldp_result.set_message(
                    "Not started. Install Npcap (npcap.com), or run the app as Administrator."
                )
            return

        self._lldp_rows = []
        self._lldp_several = False
        self._lldp_found_at = None
        self.tools_lldp_result.clear_rows()
        self.tools_lldp_progress.setRange(0, 0)
        self.tools_lldp_progress.setVisible(True)
        self.tools_lldp_refresh_button.setText("Stop")
        self.tools_lldp_worker = LldpDiscoveryWorker(adapters, use_npcap)
        self.tools_lldp_worker.progress.connect(self._on_lldp_progress)
        self.tools_lldp_worker.neighbour_found.connect(self._on_lldp_neighbour)
        self.tools_lldp_worker.lldp_finished.connect(self._finish_lldp_refresh)
        retain_thread(self.tools_lldp_worker).start()

    TOOLS_CARD_MIN_WIDTH = 440
    TOOLS_MAX_COLUMNS = 3
    # Columns available -> rows of (card, columns it spans). The speed test is wide.
    # Most used tools first, the occasional ones (switch port, temporary DHCP server) last.
    TOOLS_SECTIONS = (
        ("standard", "Standard", "Everyday checks of a connection"),
        ("advanced", "Advanced", "Managed switches, servers and device logs"),
    )
    # Section -> columns available -> rows of (card, columns it spans). The speed test is wide.
    # Most used tools first.
    TOOLS_LAYOUTS = {
        "standard": {
            1: [[("check", 1)], [("speed", 1)], [("ping", 1)], [("trace", 1)], [("dns", 1)], [("line", 1)],
                [("dhcp", 1)], [("cidr", 1)]],
            2: [[("check", 1), ("ping", 1)], [("speed", 2)], [("trace", 1), ("dns", 1)], [("line", 2)],
                [("dhcp", 1), ("cidr", 1)]],
            3: [[("check", 1), ("speed", 2)], [("ping", 1), ("trace", 1), ("dns", 1)], [("line", 3)],
                [("dhcp", 2), ("cidr", 1)]],
        },
        "advanced": {
            1: [[("lldp", 1)], [("dhcp_server", 1)], [("syslog", 1)], [("snmp", 1)]],
            2: [[("lldp", 1), ("dhcp_server", 1)], [("syslog", 2)], [("snmp", 2)]],
            3: [[("lldp", 1), ("dhcp_server", 2)], [("syslog", 3)], [("snmp", 3)]],
        },
    }

    def _tools_rows(self, columns):
        """Every section's rows for this many columns."""
        return [row for section in self.TOOLS_LAYOUTS.values() for row in section[columns]]

    def _update_network_tools_layouts(self):
        """Re-flow the tool cards into as many columns as fit (1-3)."""
        grid = getattr(self, "tools_grid", None)
        if grid is None or not self.tools_cards:
            return
        usable = self.network_tools_tab.width() - 2 * 14 - 24  # the sections' margins, and a scrollbar allowance
        columns = self._tools_columns_that_fit(usable, grid.horizontalSpacing())
        if columns == self.tools_grid_columns:
            return
        self.tools_grid_columns = columns

        for section, grid in self.tools_grids.items():
            for card in self.tools_cards.values():
                grid.removeWidget(card)
            for col in range(self.TOOLS_MAX_COLUMNS):
                grid.setColumnStretch(col, 1 if col < columns else 0)
            for row, cards in enumerate(self.TOOLS_LAYOUTS[section][columns]):
                col = 0
                for key, span in cards:
                    grid.addWidget(self.tools_cards[key], row, col, 1, span)
                    col += span

    def _tools_columns_that_fit(self, usable, spacing):
        """The most columns (up to 3) in which every card gets at least the width it needs.
        Cards differ (Ping Diagnostics needs more than most), and so do fonts and Windows text sizes."""
        for columns in range(self.TOOLS_MAX_COLUMNS, 1, -1):
            cell = (usable - spacing * (columns - 1)) / columns
            if cell < self.TOOLS_CARD_MIN_WIDTH:
                continue
            if all(
                self.tools_cards[key].minimumSizeHint().width() <= cell * span + spacing * (span - 1)
                for row in self._tools_rows(columns) for key, span in row
            ):
                return columns
        return 1

    def _scanned_devices(self):
        """[(ip, hostname)] for every device in the Net Scan table, in IP order."""
        devices = []
        for row in range(self.device_table.rowCount()):
            ip = self.device_table.item(row, 3).text().strip()
            name = self.device_table.item(row, 2).text().strip()
            devices.append((ip, "" if name == "---" else name))
        return sorted(devices, key=lambda device: ipaddress.IPv4Address(device[0]))

    def _scanned_macs(self):
        """{MAC: "ip  hostname"} for the Net Scan devices with a known MAC."""
        found = {}
        for row in range(self.device_table.rowCount()):
            mac = self.device_table.item(row, 4).text().strip().upper().replace("-", ":")
            ip, name = self.device_table.item(row, 3).text().strip(), self.device_table.item(row, 2).text().strip()
            if is_real_mac(mac):
                found[mac] = f"{ip}  {name}" if name and name != "---" else ip
        return found

    def _parse_targets(self, raw_text):
        text = (raw_text or "").replace("\n", ",")
        targets = []
        for part in text.split(","):
            value = part.strip()
            if value and value not in targets:
                targets.append(value)
        return targets

    def run_tools_ping_test(self):
        if self.tools_ping_worker and self.tools_ping_worker.isRunning():
            self.tools_ping_output.appendPlainText("A ping test is already running.")
            return

        targets = self._parse_targets(self.tools_ping_target.currentText())
        if not targets:
            self.tools_ping_output.appendPlainText("Enter one or more targets, or pick devices from the list.")
            return

        ping_count = self.tools_ping_count_spin.value()
        self.tools_ping_output.appendPlainText(
            f"Running ping test: count={ping_count}, targets={len(targets)}"
        )
        self.tools_ping_run_button.setEnabled(False)

        devices = [{"ip": t} for t in targets]
        max_workers = min(self.max_threads, max(1, len(devices)))
        self.tools_ping_worker = PingWorker(devices, max_workers, ping_count=ping_count)
        self.tools_ping_worker.ping_updated.connect(
            lambda idx, time_text: self._on_tools_ping_updated(targets[idx], time_text)
        )
        self.tools_ping_worker.scan_finished.connect(self._finish_tools_ping)
        retain_thread(self.tools_ping_worker).start()

    def _on_tools_ping_updated(self, target, time_text):
        self.tools_ping_output.appendPlainText(f"{target}: {time_text}")

    def _finish_tools_ping(self):
        self.tools_ping_output.appendPlainText("Ping test complete.")
        self.tools_ping_run_button.setEnabled(True)
        self.tools_ping_worker = None

    def start_constant_ping(self):
        if self.constant_ping_process and self.constant_ping_process.state() != QProcess.ProcessState.NotRunning:
            self.tools_ping_output.appendPlainText("Constant ping is already running.")
            return

        targets = self._parse_targets(self.tools_ping_target.currentText())
        if not targets:
            self.tools_ping_output.appendPlainText("Enter a target, or pick a device from the list.")
            return

        target = targets[0]
        self.tools_ping_output.appendPlainText(f"Starting constant ping to {target} ...")

        self.constant_ping_process = QProcess(self)
        self.constant_ping_process.readyReadStandardOutput.connect(self._read_constant_ping_output)
        self.constant_ping_process.readyReadStandardError.connect(self._read_constant_ping_output)
        self.constant_ping_process.finished.connect(self._constant_ping_finished)
        self.constant_ping_process.start("ping", ["-t", target])

        self.tools_const_ping_start_button.setEnabled(False)
        self.tools_const_ping_stop_button.setEnabled(True)

    def stop_constant_ping(self):
        if self.constant_ping_process and self.constant_ping_process.state() != QProcess.ProcessState.NotRunning:
            self.constant_ping_process.kill()

    def _read_constant_ping_output(self):
        if not self.constant_ping_process:
            return
        out = bytes(self.constant_ping_process.readAllStandardOutput()).decode(errors="ignore")
        err = bytes(self.constant_ping_process.readAllStandardError()).decode(errors="ignore")
        text = (out + err).strip()
        if text:
            self.tools_ping_output.appendPlainText(text)

    def _constant_ping_finished(self, _exit_code, _exit_status):
        self.tools_ping_output.appendPlainText("Constant ping stopped.")
        self.tools_const_ping_start_button.setEnabled(True)
        self.tools_const_ping_stop_button.setEnabled(False)
        self.constant_ping_process = None

    def convert_cidr_to_range(self):
        text = self.tools_cidr_input.currentText().strip()
        if not text:
            self._show_subnet_error("Enter a CIDR value first, e.g. 192.168.1.0/24.")
            return
        try:
            network = ipaddress.IPv4Network(text, strict=False)
        except ValueError as exc:
            self._show_subnet_error(f"Not a valid CIDR: {exc}")
            return
        self.tools_cidr_input.remember(text)
        self._show_subnet(text, network)

    def convert_range_to_cidr(self):
        ip_text = self.tools_range_ip.currentText().strip()
        mask_text = self.tools_range_mask.currentText().strip().lstrip("/")
        if not ip_text or not mask_text:
            self._show_subnet_error("Enter an IP address and subnet mask.")
            return
        try:
            host = ipaddress.IPv4Address(ip_text)
            network = ipaddress.IPv4Network(f"{host}/{mask_text}", strict=False)
        except ValueError as exc:
            self._show_subnet_error(f"Not a valid IP address or subnet mask: {exc}")
            return
        self.tools_range_ip.remember(str(host))
        self._show_subnet(str(host), network)

    def _show_subnet_error(self, message):
        self.tools_cidr_result.clear_rows()
        self.tools_cidr_result.set_message(message)

    def _show_subnet(self, entered, network):
        if network.num_addresses <= 2:  # /31 and /32: every address is usable
            first, last, usable = network.network_address, network.broadcast_address, network.num_addresses
        else:
            first, last = network.network_address + 1, network.broadcast_address - 1
            usable = network.num_addresses - 2
        self.tools_cidr_result.set_message(f"Result for {entered}. Click a row to copy its value.")
        self.tools_cidr_result.set_rows([
            ("CIDR", network.with_prefixlen),
            ("Subnet mask", network.netmask),
            ("Wildcard mask", network.hostmask),
            ("Network", network.network_address),
            ("First usable", first),
            ("Last usable", last),
            ("Broadcast", network.broadcast_address),
            ("Usable hosts", f"{usable:,}"),
        ])

    def _on_tab_changed(self, index):
        self._update_tab_help()
        if self.tabs.widget(index) is self.network_tools_tab:
            QTimer.singleShot(0, self._update_network_tools_layouts)
