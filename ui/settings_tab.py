import sys

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSizePolicy,
    QScrollArea,
    QSlider,
    QVBoxLayout,
    QWidget,
)

from ui import help_text
from ui.about_card import AboutCard
from ui.settings_cards import SettingsCardsMixin
from ui.updates_card import UpdatesCard
from ui.widgets import add_card_help


class SettingsTabMixin(SettingsCardsMixin):
    class NoWheelSlider(QSlider):
        def wheelEvent(self, event):
            event.ignore()

    def _make_settings_section_card(self, title, min_height=0, help_html=""):
        card = QGroupBox(title)
        if help_html:
            add_card_help(card, help_html)
        if min_height > 0:
            card.setMinimumHeight(min_height)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(8, 8, 8, 8)
        card_layout.setSpacing(8)
        body_layout = QFormLayout()
        body_layout.setVerticalSpacing(8)
        card_layout.addLayout(body_layout)
        return card, body_layout

    def _build_settings_tab(self):
        outer_layout = QVBoxLayout()
        outer_layout.setContentsMargins(12, 12, 12, 12)
        self.settings_tab.setLayout(outer_layout)

        inner_box = self._make_tab_inner_box(outer_layout)
        layout = QVBoxLayout(inner_box)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(10)

        content_layout = QHBoxLayout()

        left_scroll = self.settings_scroll = QScrollArea()
        left_scroll.setWidgetResizable(True)
        left_scroll.setFrameShape(QScrollArea.Shape.NoFrame)
        # Never cut a card off: the column is kept wide enough (below), with a scroll bar as a last resort.
        left_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        left_scroll_content = QWidget()
        left_scroll.setWidget(left_scroll_content)
        sections_layout = QVBoxLayout(left_scroll_content)
        sections_layout.setContentsMargins(0, 0, 6, 0)
        sections_layout.setSpacing(10)
        
        layout.addWidget(QLabel("Adjust settings and they will take effect immediately."))


        appearance_card, appearance_form = self._make_settings_section_card("Appearance")
        from ui import theme

        self.theme_combo = QComboBox()
        for key, label in (("system", "Match Windows"), ("light", "Light"), ("dark", "Dark")):
            self.theme_combo.addItem(label, key)
        index = self.theme_combo.findData(theme.theme_choice())
        self.theme_combo.setCurrentIndex(max(0, index))
        self.theme_combo.setMinimumHeight(30)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        appearance_form.addRow("Theme:", self.theme_combo)
        self.system_accent_checkbox = QCheckBox("Use Windows accent colour")
        self.system_accent_checkbox.setToolTip("Follow the accent colour set in Windows Settings > Personalisation > Colours")
        self.system_accent_checkbox.setChecked(theme.using_system_accent())
        self.system_accent_checkbox.toggled.connect(self._on_system_accent_toggled)
        appearance_form.addRow("", self.system_accent_checkbox)
        sections_layout.addWidget(appearance_card)

        help_card, help_form = self._make_settings_section_card("Help")
        self.tutorial_button = QPushButton("Show Tutorial")
        self.tutorial_button.setToolTip("A quick tour of each tab")
        self.tutorial_button.setMinimumHeight(30)
        self.tutorial_button.clicked.connect(self.show_tutorial)
        tutorial_row = QHBoxLayout()
        tutorial_row.addWidget(self.tutorial_button)
        tutorial_row.addWidget(QLabel("A quick tour of what each tab does."))
        tutorial_row.addStretch(1)
        help_form.addRow(tutorial_row)
        sections_layout.addWidget(help_card)

        performance_card, performance_form = self._make_settings_section_card("Performance", 180, help_text.PERFORMANCE)

        thread_section = QVBoxLayout()
        thread_header = QHBoxLayout()
        thread_header.addWidget(QLabel("Max Threads:"))
        self.thread_value_label = QLabel(str(self.max_threads))
        thread_header.addWidget(self.thread_value_label)
        thread_header.addStretch(1)
        thread_section.addLayout(thread_header)

        self.thread_slider = self.NoWheelSlider(Qt.Orientation.Horizontal)
        self.thread_slider.setRange(1, 40)
        self.thread_slider.setValue(self.max_threads)
        self.thread_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.thread_slider.setTickInterval(5)
        self.thread_slider.valueChanged.connect(self.update_thread_count)
        self.thread_slider.valueChanged.connect(lambda v: self.thread_value_label.setText(str(v)))
        thread_section.addWidget(self.thread_slider)
        thread_range = QHBoxLayout()
        thread_range.addWidget(QLabel("1"))
        thread_range.addStretch(1)
        thread_range.addWidget(QLabel("40"))
        thread_section.addLayout(thread_range)
        performance_form.addRow(thread_section)

        chunk_section = QVBoxLayout()
        chunk_header = QHBoxLayout()
        chunk_header.addWidget(QLabel("Scan Chunk Size:"))
        self.chunk_value_label = QLabel(str(self.chunk_size))
        chunk_header.addWidget(self.chunk_value_label)
        chunk_header.addStretch(1)
        chunk_section.addLayout(chunk_header)

        self.chunk_slider = self.NoWheelSlider(Qt.Orientation.Horizontal)
        self.chunk_slider.setRange(10, 100)
        self.chunk_slider.setValue(self.chunk_size)
        self.chunk_slider.setTickPosition(QSlider.TickPosition.TicksBelow)
        self.chunk_slider.setTickInterval(10)
        self.chunk_slider.valueChanged.connect(self.update_chunk_size)
        self.chunk_slider.valueChanged.connect(lambda v: self.chunk_value_label.setText(str(v)))
        chunk_section.addWidget(self.chunk_slider)
        chunk_range = QHBoxLayout()
        chunk_range.addWidget(QLabel("10"))
        chunk_range.addStretch(1)
        chunk_range.addWidget(QLabel("100"))
        chunk_section.addLayout(chunk_range)
        performance_form.addRow(chunk_section)
        sections_layout.addWidget(performance_card)

        scanning_card, scanning_form = self._make_settings_section_card("Scanning Settings", 165, help_text.SCANNING)

        self.ports_edit = QLineEdit()
        self.ports_edit.setText(self.ports_list)
        self.ports_edit.textChanged.connect(self.update_ports_list)
        self.ports_edit.setMinimumHeight(30)
        scanning_form.addRow("Ports to scan (comma-separated):", self.ports_edit)

        self.strip_localdomain_checkbox = QCheckBox("Hide .localdomain suffix from hostnames")
        self.strip_localdomain_checkbox.setChecked(self.strip_localdomain)
        self.strip_localdomain_checkbox.stateChanged.connect(
            lambda state: self._set_persisted_setting("strip_localdomain", bool(state))
        )
        scanning_form.addRow("Hostnames:", self.strip_localdomain_checkbox)

        self.auto_port_scan_checkbox = QCheckBox("Auto-start port scan after ARP scan")
        self.auto_port_scan_checkbox.setChecked(self.auto_port_scan)
        self.auto_port_scan_checkbox.stateChanged.connect(
            lambda state: self._set_persisted_setting("auto_port_scan", bool(state))
        )
        scanning_form.addRow("Port Scan:", self.auto_port_scan_checkbox)
        self._add_port_extras(scanning_form)
        sections_layout.addWidget(scanning_card)

        make_card = self._make_settings_section_card
        sections_layout.addWidget(self._build_report_content_card(make_card))
        sections_layout.addWidget(self._build_diagnostics_card(make_card))
        sections_layout.addWidget(self._build_advanced_card(make_card))

        maintenance_card, maintenance_form = self._make_settings_section_card(
            "Cache, Clean Up And Reset", 120, help_text.MAINTENANCE
        )

        self.clear_cache_button = QPushButton("Clear App ARP Scan Hostname/MAC Cache")
        self.clear_cache_button.clicked.connect(self.clear_hostname_cache)
        self.clear_cache_button.setMinimumHeight(30)
        maintenance_form.addRow(self.clear_cache_button)

        self.clear_local_net_cache_button = QPushButton("Clear PC ARP and DNS Cache")
        self.clear_local_net_cache_button.clicked.connect(self.clear_local_network_cache)
        self.clear_local_net_cache_button.setMinimumHeight(30)
        maintenance_form.addRow(self.clear_local_net_cache_button)
        self._add_cleanup_buttons(maintenance_form)
        sections_layout.addWidget(maintenance_card)

        updates_box, updates_form = self._make_settings_section_card("Updates")
        self.updates_card = UpdatesCard(self.settings)
        self.updates_card.update_found.connect(self._show_update_notice)
        self.updates_card.close_requested.connect(self.close)
        updates_form.addRow(self.updates_card)
        sections_layout.addWidget(updates_box)

        about_box, about_form = self._make_settings_section_card("About")
        self.about_card = AboutCard()
        self.about_card.notice_requested.connect(self.show_notice)
        about_form.addRow(self.about_card)
        sections_layout.addWidget(about_box)
        sections_layout.addStretch(1)

        # The settings get the larger share, and never less than their cards need.
        self._fit_settings_column()
        content_layout.addWidget(left_scroll, 3)

        cache_panel = QWidget()
        cache_panel.setMinimumWidth(220)
        cache_layout = QVBoxLayout(cache_panel)
        cache_layout.setContentsMargins(0, 0, 0, 0)
        cache_layout.setSpacing(8)
        cache_layout.addWidget(QLabel("Cached Hostnames"))
        self.cached_mac_list = QPlainTextEdit()
        self.cached_mac_list.setFont(self.mono_font)
        self.cached_mac_list.setReadOnly(True)
        self.cached_mac_list.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.cached_mac_list.setMinimumHeight(0)
        self.cached_mac_list.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        cache_layout.addWidget(self.cached_mac_list)
        content_layout.addWidget(cache_panel, 2)

        layout.addLayout(content_layout, 1)
        self.refresh_cached_mac_list()

    def _fit_settings_column(self):
        """Keep the settings column as wide as its widest card (again when Advanced is opened)."""
        scroll = self.settings_scroll
        scroll.setMinimumWidth(
            scroll.widget().minimumSizeHint().width() + scroll.verticalScrollBar().sizeHint().width() + 2
        )

    def _show_update_notice(self, version):
        self.update_notice.setText(f"Version {version} is available")
        self.update_notice.setVisible(True)

    def _open_updates(self):
        self.update_notice.setVisible(False)
        self.tabs.setCurrentWidget(self.settings_tab)
        bar = self.settings_scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def _is_mac_cache_key(self, value):
        parts = value.split(":")
        if len(parts) != 6:
            return False
        return all(
            len(part) == 2 and all(ch in "0123456789ABCDEFabcdef" for ch in part)
            for part in parts
        )

    def _cache_hostname_text(self, cache_value):
        hostname = cache_value.get("hostname", "Unknown") if isinstance(cache_value, dict) else str(cache_value)
        if self.strip_localdomain and hostname.endswith(".localdomain"):
            hostname = hostname[: -len(".localdomain")]
        return hostname

    def refresh_cached_mac_list(self):
        if not hasattr(self, "cached_mac_list"):
            return

        rows = []
        mac_addresses = sorted(key.upper() for key in self.hostname_cache if self._is_mac_cache_key(key))
        if mac_addresses:
            for mac in mac_addresses:
                cache_value = self.hostname_cache.get(mac, self.hostname_cache.get(mac.lower(), "Unknown"))
                hostname = self._cache_hostname_text(cache_value)
                ip = cache_value.get("ip", "---") if isinstance(cache_value, dict) else "---"
                rows.append((mac, ip, hostname))

        if rows:
            col1 = max(len("MAC Address"), *(len(row[0]) for row in rows))
            col2 = max(len("IP Address"), *(len(row[1]) for row in rows))
            header = f"{'MAC Address':<{col1}}  {'IP Address':<{col2}}  Hostname"
            separator = f"{'-' * col1}  {'-' * col2}  {'-' * 8}"
            lines = [header, separator]
            for mac, ip, hostname in rows:
                lines.append(f"{mac:<{col1}}  {ip:<{col2}}  {hostname}")
        else:
            lines = ["<none>"]
        self.cached_mac_list.setPlainText("\n".join(lines))

    def _on_theme_changed(self, _index):
        from ui import theme

        key = self.theme_combo.currentData()
        self.settings.setValue("theme", key)
        theme.apply_theme(key)
        self._refresh_theme_dependent_widgets()

    def _on_system_accent_toggled(self, checked):
        from ui import theme

        self.settings.setValue("use_system_accent", bool(checked))
        theme.apply_theme(theme.theme_choice(), use_system_accent=checked)
        self._refresh_theme_dependent_widgets()

    def _on_windows_theme_changed(self, _scheme):
        """Windows switched between light and dark while the app is running."""
        from ui import theme

        if theme.theme_choice() == "system" and not theme.is_applying():
            theme.apply_theme("system")
            self._refresh_theme_dependent_widgets()

    def _refresh_theme_dependent_widgets(self):
        """Repaint things drawn in code (not by the style sheet) in the new colours."""
        self._refresh_icon_colors()
        self._recolor_scan_status_dots()
        self._refresh_cctv_colors()
        self._refresh_unifi_colors()
        self.web_links_tool.refresh_icons()
        monitor_module = sys.modules.get("ui.device_online_tool")
        window = monitor_module.DeviceOnlineToolWindow._instance if monitor_module else None
        if window is not None:
            try:
                window.apply_theme_colors()
            except RuntimeError:
                pass

    def _recolor_scan_status_dots(self):
        # Re-colour the status dots already in the scan table.
        for row in range(self.device_table.rowCount()):
            item = self.device_table.item(row, 7)
            if item is not None:
                self._set_online_indicator(row, item.data(Qt.ItemDataRole.UserRole) or "unknown")
        self._paint_shared_addresses()
        if self.scan_notice.isVisibleTo(self.net_scan_tab):
            self._warn_about_shared_addresses()
        self.device_table.horizontalHeader().viewport().update()
        self.status_bar.showMessage("Theme applied.", 3000)

    def _set_persisted_setting(self, name, value):
        """Apply a setting and write it straight to settings.ini, so it survives
        a crash or forced close (previously settings were only saved on exit)."""
        setattr(self, name, value)
        self.settings.setValue(name, value)

    def update_thread_count(self, value):
        self._set_persisted_setting("max_threads", value)

    def update_chunk_size(self, value):
        self._set_persisted_setting("chunk_size", value)

    def clear_hostname_cache(self):
        reply = QMessageBox.question(
            self,
            "Clear Cache",
            "Are you sure you want to clear the hostname cache?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.hostname_cache = {}
            self.save_hostname_cache()
            self.refresh_cached_mac_list()
            QMessageBox.information(self, "Cache Cleared", "Hostname cache has been cleared.")

    def clear_local_network_cache(self):
        reply = QMessageBox.question(
            self,
            "Clear Local Network Cache",
            "Clear local ARP and DNS cache now? This may require administrator privileges.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        try:
            import subprocess

            arp_result = subprocess.run("arp -d *", shell=True, capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)
            dns_result = subprocess.run("ipconfig /flushdns", shell=True, capture_output=True, text=True, creationflags=subprocess.CREATE_NO_WINDOW)

            if arp_result.returncode == 0 and dns_result.returncode == 0:
                QMessageBox.information(self, "Success", "Local ARP and DNS cache cleared.")
                self.status_bar.showMessage("Local ARP and DNS cache cleared.")
            else:
                error_parts = []
                if arp_result.returncode != 0:
                    error_parts.append(
                        f"ARP: {arp_result.stderr.strip() or arp_result.stdout.strip() or 'Unknown error'}"
                    )
                if dns_result.returncode != 0:
                    error_parts.append(
                        f"DNS: {dns_result.stderr.strip() or dns_result.stdout.strip() or 'Unknown error'}"
                    )
                QMessageBox.warning(self, "Cache Clear Failed", "\n".join(error_parts))
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Exception occurred: {str(e)}")

    def update_ports_list(self, text):
        from scanner_workers import parse_ports

        self._set_persisted_setting("ports_list", text)
        # Flag invalid entries (non-numbers, >65535) instead of silently dropping them.
        tokens = [t.strip().strip('"') for t in text.split(",") if t.strip()]
        valid = len(parse_ports(text)) == len(set(tokens))
        self.ports_edit.setStyleSheet("" if valid else "QLineEdit { border: 1px solid #c62828; }")
        self.ports_edit.setToolTip("" if valid else "Ports must be numbers between 1 and 65535.")
