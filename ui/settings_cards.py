"""Settings cards for diagnostics, advanced values, the site report, and clean-up and reset.

The site report's Look And Saving card is shown on the Site Report tab, beside the preview; the rest on Settings.

Each control is bound to a key in app_settings: it shows the saved value, saves a change at once,
and is put back by "Restore Defaults". `app_settings.apply` then hands the value to the tools.
"""

import os
import shutil
import sys
from datetime import datetime

from PyQt6.QtCore import QProcess, QStandardPaths, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices, QImage, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QColorDialog,
    QDoubleSpinBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QWidget,
)

import app_paths
import app_settings
import diagnostics
import site_report
from ui import help_text
from ui.widgets import NoWheelComboBox

log = diagnostics.logger(__name__)
INVALID_STYLE = "QLineEdit { border: 1px solid #c62828; }"


class NoWheelSpinBox(QSpinBox):
    def wheelEvent(self, event):
        event.ignore()


class NoWheelDoubleSpinBox(QDoubleSpinBox):
    def wheelEvent(self, event):
        event.ignore()


def _row(*widgets, stretch=True):
    layout = QHBoxLayout()
    layout.setSpacing(8)
    for widget in widgets:
        if isinstance(widget, str):
            widget = QLabel(widget)
        layout.addWidget(widget)
    if stretch:
        layout.addStretch(1)
    return layout


class SettingsCardsMixin:
    # -- binding controls to settings ------------------------------------------------

    def _bound(self):
        if not hasattr(self, "_bound_widgets"):
            self._bound_widgets = {}  # key -> widget
        return self._bound_widgets

    def _setting_changed(self, key, value):
        app_settings.put(self.settings, key, value)
        app_settings.apply(self.settings)
        if key == "log_level":
            diagnostics.set_level(value)
        if key.startswith("report_"):
            self.schedule_report_preview()
        log.debug("Setting %s changed to %r", key, value)

    def _bind_check(self, key, text, tooltip=""):
        box = QCheckBox(text)
        box.setToolTip(tooltip)
        box.setChecked(app_settings.get(self.settings, key))
        box.toggled.connect(lambda on: self._setting_changed(key, bool(on)))
        self._bound()[key] = box
        return box

    def _bind_combo(self, key, items):
        """items: [(value, label)]"""
        combo = NoWheelComboBox()
        combo.setMinimumHeight(30)
        for value, label in items:
            combo.addItem(label, value)
        combo.setCurrentIndex(max(0, combo.findData(app_settings.get(self.settings, key))))
        combo.currentIndexChanged.connect(lambda _i: self._setting_changed(key, combo.currentData()))
        self._bound()[key] = combo
        return combo

    def _bind_number(self, key, suffix="", decimals=0, step=1):
        option = app_settings.OPTIONS[key]
        if isinstance(option.default, float):
            spin = NoWheelDoubleSpinBox()
            spin.setDecimals(decimals)
        else:
            spin = NoWheelSpinBox()
        spin.setRange(option.low, option.high)
        spin.setSingleStep(step)
        spin.setSuffix(suffix)
        spin.setKeyboardTracking(False)  # save when typing is done, not at every digit
        spin.setMinimumHeight(28)
        spin.setMinimumWidth(110)
        spin.setValue(app_settings.get(self.settings, key))
        spin.setToolTip(f"Default: {option.default:g}{suffix}")
        spin.valueChanged.connect(lambda value: self._setting_changed(key, value))
        self._bound()[key] = spin
        return spin

    def _bind_text(self, key, placeholder="", valid=None, invalid_tip=""):
        """A line edit saved as typed; with `valid`, only valid text is saved."""
        edit = QLineEdit(app_settings.get(self.settings, key))
        edit.setPlaceholderText(placeholder)
        edit.setMinimumHeight(30)

        def changed(text):
            ok = valid is None or valid(text)
            edit.setStyleSheet("" if ok else INVALID_STYLE)
            edit.setToolTip("" if ok else invalid_tip)
            if ok:
                self._setting_changed(key, text.strip())

        edit.textChanged.connect(changed)
        self._bound()[key] = edit
        return edit

    def _load_bound(self, keys):
        """Show the saved values again (after Restore Defaults) without saving them back."""
        for key in keys:
            widget = self._bound().get(key)
            if widget is None:
                continue
            value = app_settings.get(self.settings, key)
            widget.blockSignals(True)
            if isinstance(widget, QCheckBox):
                widget.setChecked(value)
            elif isinstance(widget, NoWheelComboBox):
                widget.setCurrentIndex(max(0, widget.findData(value)))
            elif isinstance(widget, (QSpinBox, QDoubleSpinBox)):
                widget.setValue(value)
            elif isinstance(widget, QLineEdit):
                widget.setText(value)
                widget.setStyleSheet("")
            elif isinstance(widget, QPlainTextEdit):
                widget.setPlainText(value)
            widget.blockSignals(False)

    def _restore_defaults(self, keys, what):
        reply = QMessageBox.question(self, "Restore Defaults", f"Put the {what} back to their defaults?")
        if reply != QMessageBox.StandardButton.Yes:
            return
        app_settings.restore_defaults(self.settings, keys)
        self._load_bound(keys)
        app_settings.apply(self.settings)
        self.status_bar.showMessage(f"The {what} are back to their defaults.", 4000)

    # -- Scanning: port presets and names --------------------------------------------

    def _add_port_extras(self, form):
        self.port_preset_combo = NoWheelComboBox()
        self.port_preset_combo.setMinimumHeight(30)
        self.port_preset_combo.addItem("Choose a preset…", "")
        for name, ports in app_settings.PORT_PRESETS:
            self.port_preset_combo.addItem(name, ports)
            self.port_preset_combo.setItemData(self.port_preset_combo.count() - 1, ports, Qt.ItemDataRole.ToolTipRole)
        self.port_preset_combo.activated.connect(self._use_port_preset)
        form.addRow("Port presets:", self.port_preset_combo)

        self.port_names_edit = self._bind_text(
            "port_names", "e.g. 554=rtsp, 37777=dahua", app_settings.port_names_valid,
            "Write each as port=name, separated by commas.",
        )
        self.port_names_edit.setToolTip("Your own names for ports in the Open Ports column, added to the built-in ones")
        self.port_names_edit.textChanged.connect(lambda _text: self.apply_port_names())
        form.addRow("Extra port names:", self.port_names_edit)

    def _use_port_preset(self, index):
        ports = self.port_preset_combo.itemData(index)
        if ports:
            self.ports_edit.setText(ports)
            self.status_bar.showMessage(f"Ports to scan set to the {self.port_preset_combo.itemText(index)} preset.", 4000)
        self.port_preset_combo.setCurrentIndex(0)

    # -- Diagnostics -----------------------------------------------------------------

    def _build_diagnostics_card(self, make_card):
        card, form = make_card("Diagnostics", 0, help_text.DIAGNOSTICS)
        level = self._bind_combo("log_level", list(diagnostics.LEVEL_NAMES.items()))
        level.setToolTip("Detailed records every step of a scan: use it while chasing a problem, then turn it back down")
        form.addRow("Log file:", _row(level))

        buttons = []
        for text, slot, tip in (
            ("Open Log Folder", self._open_log_folder, "The log files, kept to a few MB"),
            ("Open Data Folder", lambda: self._open_folder(app_paths.RUNTIME_DIR),
             "Settings, caches, history and presets"),
            ("Export Support Bundle…", self._export_support_bundle,
             "One .zip with this PC's details, the settings (no passwords) and the logs"),
        ):
            button = QPushButton(text)
            button.setMinimumHeight(30)
            button.setToolTip(tip)
            button.clicked.connect(slot)
            buttons.append(button)
        form.addRow(_row(*buttons))

        self.npcap_status_label = QLabel()
        self.npcap_status_label.setWordWrap(True)
        form.addRow("Npcap:", self.npcap_status_label)
        use_npcap = self._bind_check(
            "use_npcap", "Use Npcap for fast ARP scans (Net Scan and CCTV)",
            "Turn off if scans miss devices or fail on a VPN or unusual adapter. "
            "Scans then use ping and Windows' own ARP table, which is slower.",
        )
        use_npcap.toggled.connect(lambda _on: self._refresh_npcap_status())
        form.addRow("", use_npcap)
        self._refresh_npcap_status()
        return card

    def _refresh_npcap_status(self):
        ok, text = diagnostics.npcap_status()
        if not app_settings.get(self.settings, "use_npcap"):
            self.npcap_status_label.setText(f"Not used: turned off below. Scans use ping and the ARP table. Status: {text}")
            return
        self.npcap_status_label.setText(("✓ " if ok else "✗ ") + text)

    def _open_folder(self, folder):
        os.makedirs(folder, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(folder))

    def _open_log_folder(self):
        self._open_folder(diagnostics.LOG_DIR)

    def _export_support_bundle(self):
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        name = f"NetworkToolkit support {datetime.now():%Y-%m-%d %H%M}.zip"
        path, _ = QFileDialog.getSaveFileName(self, "Export Support Bundle", os.path.join(folder, name), "Zip file (*.zip)")
        if not path:
            return
        self.settings.sync()
        try:
            diagnostics.write_support_bundle(path, self.settings)
        except OSError as exc:
            QMessageBox.critical(self, "Export Failed", f"Could not save the support bundle:\n{exc}")
            return
        hint = ""
        if app_settings.get(self.settings, "log_level") == "errors":
            hint = ("\n\nThe log only holds errors. For more detail, set the log file to Detailed, "
                    "do what goes wrong again, then export another bundle.")
        self.status_bar.showMessage(f"Support bundle saved to {path}", 6000)
        reply = QMessageBox.question(
            self, "Support Bundle Saved",
            "The support bundle has been saved. It holds this PC's details, your settings without passwords, "
            f"and the logs. Read it before sending it on.{hint}\n\nOpen its folder now?",
        )
        if reply == QMessageBox.StandardButton.Yes:
            self._open_folder(os.path.dirname(path))

    # -- Advanced --------------------------------------------------------------------

    def _build_advanced_card(self, make_card):
        card, form = make_card("Advanced", 0, help_text.ADVANCED)
        self.advanced_toggle = QPushButton("Show Advanced Settings")
        self.advanced_toggle.setCheckable(True)
        self.advanced_toggle.setMinimumHeight(30)
        intro = QLabel("Timeouts, test servers and alarm levels. Most users never need these.")
        intro.setWordWrap(True)
        intro_row = QHBoxLayout()
        intro_row.addWidget(self.advanced_toggle)
        intro_row.addWidget(intro, 1)
        form.addRow(intro_row)

        body = QWidget()
        body.setVisible(False)
        grid = QGridLayout(body)
        grid.setContentsMargins(0, 4, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(6)
        self.advanced_toggle.toggled.connect(body.setVisible)
        self.advanced_toggle.toggled.connect(lambda _on: self._fit_settings_column())
        self.advanced_toggle.toggled.connect(
            lambda on: self.advanced_toggle.setText("Hide Advanced Settings" if on else "Show Advanced Settings")
        )

        rows = [
            ("Scanning", None, None),
            ("Port scan timeout:", self._bind_number("port_timeout", " s", 1, 0.1),
             "Raise on slow links, Wi-Fi or VPNs if open ports are missed"),
            ("ARP listen time:", self._bind_number("arp_listen", " s", 1, 0.1),
             "How long to wait for devices to answer ARP. Raise for sleepy devices"),
            ("Internet checks", None, None),
            ("Internet test servers:", self._bind_text(
                "internet_targets", app_settings.DEFAULT_TARGETS, app_settings.targets_valid,
                "IPv4 addresses, separated by commas. Add :port for a port other than 443."),
             "Used by Connection Check, Network Status and Link & Line Quality. Change them where these are blocked"),
            ("Network Status window", None, None),
            ("Ping the router every:", self._bind_number("status_ping_seconds", " s", 1, 0.5), ""),
            ("Check the internet every:", self._bind_number("status_internet_seconds", " s", 0, 1),
             "Checks every 2 s while the internet is lost, whatever this says"),
            ("CCTV", None, None),
            ("Live picture refresh:", self._bind_number("cctv_snapshot_seconds", " s", 1, 0.5),
             "Raise to use less bandwidth on weak links"),
            ("Traffic Watch alarms", None, None),
            ("Broadcast storm above:", self._bind_number("tw_broadcast_storm", " /s", 0, 50), "Broadcast frames a second"),
            ("High broadcast above:", self._bind_number("tw_broadcast_high", " /s", 0, 10), "Broadcast frames a second"),
            ("Multicast flood above:", self._bind_number("tw_multicast_flood", " /s", 0, 100), "Multicast frames a second"),
            ("Chatty device above:", self._bind_number("tw_chatty_rate", " /s", 0, 5), "One device's broadcasts a second"),
        ]
        for line, (label, widget, tip) in enumerate(rows):
            if widget is None:
                heading = QLabel(f"<b>{label}</b>")
                grid.addWidget(heading, line, 0, 1, 3)
                continue
            grid.addWidget(QLabel(label), line, 0)
            grid.addWidget(widget, line, 1)
            note = QLabel(tip)
            note.setObjectName("mutedLabel")
            note.setWordWrap(True)
            note.setMinimumWidth(120)
            grid.addWidget(note, line, 2)
        grid.setColumnStretch(2, 1)
        restore = QPushButton("Restore Advanced Defaults")
        restore.setMinimumHeight(30)
        restore.clicked.connect(lambda: self._restore_defaults(app_settings.ADVANCED_KEYS, "advanced settings"))
        grid.addLayout(_row(restore), len(rows), 0, 1, 3)
        form.addRow(body)
        return card

    # -- Site report -----------------------------------------------------------------

    REPORT_LOOK_KEYS = (
        "report_company", "report_footer", "report_heading_color", "report_page_size", "report_orientation",
        "report_date_format", "report_file_pattern", "report_default_folder", "report_after_save", "report_save_both",
    )
    REPORT_CONTENT_KEYS = (
        "report_sections", "report_serials", "report_notes", "report_device_columns", "report_skip_offline",
        "report_hide_external_ip",
    )

    def _build_report_look_card(self, make_card):
        card, form = make_card("Site Report: Look And Saving", 0, help_text.REPORT_LOOK)
        company = self._bind_text("report_company", "Shown above the report's title")
        form.addRow("Company name:", company)

        self.report_logo_preview = QLabel()
        choose = QPushButton("Choose…")
        remove = self.report_logo_remove = QPushButton("Remove")
        for button in (choose, remove):
            button.setMinimumHeight(30)
        choose.clicked.connect(self._choose_report_logo)
        remove.clicked.connect(self._remove_report_logo)
        form.addRow("Logo:", _row(self.report_logo_preview, choose, remove))
        self._show_report_logo()

        self.report_color_button = QPushButton()
        self.report_color_button.setMinimumHeight(30)
        self.report_color_button.clicked.connect(self._choose_report_color)
        color_default = QPushButton("Default")
        color_default.setMinimumHeight(30)
        color_default.clicked.connect(lambda: self._set_report_color(""))
        form.addRow("Heading colour:", _row(self.report_color_button, color_default))
        self._show_report_color()

        footer = QPlainTextEdit(app_settings.get(self.settings, "report_footer"))
        footer.setPlaceholderText("Contact details or a disclaimer, printed at the end")
        footer.setFixedHeight(56)
        footer.textChanged.connect(lambda: self._setting_changed("report_footer", footer.toPlainText()))
        self._bound()["report_footer"] = footer
        form.addRow("Footer:", footer)

        size = self._bind_combo("report_page_size", [("A4", "A4"), ("Letter", "Letter")])
        turn = self._bind_combo("report_orientation", [("landscape", "Landscape"), ("portrait", "Portrait")])
        form.addRow("PDF page:", _row(size, turn))
        form.addRow("Date format:", _row(self._bind_combo(
            "report_date_format", [(key, label) for key, (label, _) in app_settings.DATE_FORMATS.items()])))

        pattern = self._bind_text(
            "report_file_pattern", site_report.DEFAULT_FILE_PATTERN, lambda text: bool(text.strip()),
            "The file name can't be empty.",
        )
        pattern.setToolTip("Use {site}, {date} and {engineer}. An empty one is left out.")
        self.report_name_example = QLabel()
        self.report_name_example.setObjectName("mutedLabel")
        pattern.textChanged.connect(lambda _text: self._show_report_name_example())
        form.addRow("File name:", pattern)
        form.addRow("", self.report_name_example)
        self._show_report_name_example()

        folder = self.report_folder_edit = self._bind_text("report_default_folder", "The last folder used")
        folder.setReadOnly(True)
        browse = QPushButton("Browse…")
        clear = QPushButton("Clear")
        for button in (browse, clear):
            button.setMinimumHeight(30)
        browse.clicked.connect(self._choose_report_folder)
        clear.clicked.connect(lambda: folder.setText(""))
        folder_row = QHBoxLayout()
        folder_row.addWidget(folder, 1)
        folder_row.addWidget(browse)
        folder_row.addWidget(clear)
        form.addRow("Save in:", folder_row)

        form.addRow("After saving:", _row(self._bind_combo(
            "report_after_save", [("ask", "Ask whether to open it"), ("open", "Open it"), ("nothing", "Do nothing")])))
        form.addRow("", self._bind_check("report_save_both", "Save a PDF and an HTML copy together"))

        restore = QPushButton("Restore Defaults")
        restore.setMinimumHeight(30)
        restore.clicked.connect(self._restore_report_look)
        form.addRow("", _row(restore))
        return card

    def _restore_report_look(self):
        self._restore_defaults(self.REPORT_LOOK_KEYS, "site report look and saving settings")
        self._show_report_color()
        self._show_report_name_example()
        self.schedule_report_preview()

    def _show_report_name_example(self):
        pattern = app_settings.get(self.settings, "report_file_pattern")
        self.report_name_example.setText(
            "For example: " + site_report.file_name("Example Site", "pdf", pattern=pattern, engineer="A. Engineer")
        )

    def _choose_report_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Save Reports In", self.report_folder_edit.text())
        if folder:
            self.report_folder_edit.setText(os.path.normpath(folder))

    def _show_report_logo(self):
        pixmap = QPixmap(app_paths.REPORT_LOGO_PATH) if os.path.exists(app_paths.REPORT_LOGO_PATH) else QPixmap()
        if pixmap.isNull():
            self.report_logo_preview.setPixmap(QPixmap())
            self.report_logo_preview.setText("No logo")
        else:
            self.report_logo_preview.setPixmap(pixmap.scaledToHeight(36, Qt.TransformationMode.SmoothTransformation))
        self.report_logo_remove.setEnabled(not pixmap.isNull())

    def _choose_report_logo(self):
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.PicturesLocation)
        path, _ = QFileDialog.getOpenFileName(
            self, "Choose Logo", folder, "Pictures (*.png *.jpg *.jpeg *.bmp *.gif)")
        if not path:
            return
        image = QImage(path)
        if image.isNull():
            QMessageBox.warning(self, "Logo", "That picture couldn't be read.")
            return
        # A copy in the data folder: the report keeps working if the original moves.
        if image.height() > 240:
            image = image.scaledToHeight(240, Qt.TransformationMode.SmoothTransformation)
        os.makedirs(os.path.dirname(app_paths.REPORT_LOGO_PATH), exist_ok=True)
        if not image.save(app_paths.REPORT_LOGO_PATH, "PNG"):
            QMessageBox.warning(self, "Logo", "The logo couldn't be saved.")
            return
        log.info("Report logo set from %s", path)
        self._show_report_logo()
        self.schedule_report_preview()

    def _remove_report_logo(self):
        try:
            os.remove(app_paths.REPORT_LOGO_PATH)
        except OSError:
            pass
        self._show_report_logo()
        self.schedule_report_preview()

    def _show_report_color(self):
        color = app_settings.get(self.settings, "report_heading_color")
        if color:
            text = "#ffffff" if QColor(color).lightness() < 140 else "#000000"
            self.report_color_button.setText(color)
            self.report_color_button.setStyleSheet(f"QPushButton {{ background: {color}; color: {text}; }}")
        else:
            self.report_color_button.setText("Text colour (default)")
            self.report_color_button.setStyleSheet("")

    def _choose_report_color(self):
        current = app_settings.get(self.settings, "report_heading_color") or "#1b1b1f"
        color = QColorDialog.getColor(QColor(current), self, "Heading Colour")
        if color.isValid():
            self._set_report_color(color.name())

    def _set_report_color(self, color):
        self._setting_changed("report_heading_color", color)
        self._show_report_color()

    def _build_report_content_card(self, make_card):
        from ui.report_data import NOT_TICKED_BY_DEFAULT, SECTIONS

        card, form = make_card("Site Report: Contents", 0, help_text.REPORT_CONTENT)
        chosen = app_settings.get(self.settings, "report_sections")
        self.report_section_checks = {}
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        for position, (key, title) in enumerate(SECTIONS):
            box = QCheckBox(title)
            box.setChecked(key not in NOT_TICKED_BY_DEFAULT if chosen == "*" else key in chosen.split(","))
            box.toggled.connect(self._save_report_sections)
            self.report_section_checks[key] = box
            grid.addWidget(box, position // 2, position % 2)
        form.addRow(QLabel("Ticked to start with, once they have something to show:"))
        form.addRow(grid)
        form.addRow(_row(
            self._bind_check("report_serials", "Camera serial numbers"),
            self._bind_check("report_notes", "Net Scan notes"),
        ))

        columns = set(app_settings.get(self.settings, "report_device_columns").split(","))
        self.report_column_checks = {}
        form.addRow(QLabel("Device list columns (the IP address is always shown):"))
        column_grid = QGridLayout()
        column_grid.setHorizontalSpacing(12)
        for position, (key, title) in enumerate(app_settings.DEVICE_COLUMNS):
            box = QCheckBox(title)
            box.setChecked(key in columns)
            box.toggled.connect(self._save_report_columns)
            self.report_column_checks[key] = box
            column_grid.addWidget(box, position // 3, position % 3)
        form.addRow(column_grid)
        form.addRow(self._bind_check("report_skip_offline", "Leave out devices that are offline"))
        hide_ip = self._bind_check(
            "report_hide_external_ip", "Leave out the external IP address from the speed test",
            "This site's public address: leave it out of reports that may be passed around")
        form.addRow(hide_ip)

        restore = QPushButton("Restore Defaults")
        restore.setMinimumHeight(30)
        restore.clicked.connect(self._restore_report_content)
        form.addRow(_row(restore))
        return card

    def _save_report_sections(self):
        keys = [key for key, box in self.report_section_checks.items() if box.isChecked()]
        self._setting_changed("report_sections", ",".join(keys))

    def _save_report_columns(self):
        keys = [key for key, box in self.report_column_checks.items() if box.isChecked()]
        self._setting_changed("report_device_columns", ",".join(keys))

    def _restore_report_content(self):
        from ui.report_data import NOT_TICKED_BY_DEFAULT

        self._restore_defaults(self.REPORT_CONTENT_KEYS, "site report contents settings")
        columns = set(app_settings.get(self.settings, "report_device_columns").split(","))
        for checks, ticked in ((self.report_section_checks, lambda key: key not in NOT_TICKED_BY_DEFAULT),
                               (self.report_column_checks, lambda key: key in columns)):
            for key, box in checks.items():
                box.blockSignals(True)
                box.setChecked(ticked(key))
                box.blockSignals(False)
        self.schedule_report_preview()

    # -- Clean up and reset ----------------------------------------------------------

    def _add_cleanup_buttons(self, form):
        for text, slot, tip in (
            ("Clear Speed Test History", self._clear_speedtest_history, "Every past speed test result and its notes"),
            ("Forget Saved UniFi Devices", self._forget_unifi_devices,
             "The names and models learnt from UniFi devices over SSH"),
            ("Delete Downloaded Tools", self._delete_downloaded_tools,
             "Programs earlier versions of the app downloaded, such as the Speedtest CLI. They are no longer needed"),
        ):
            button = QPushButton(text)
            button.setMinimumHeight(30)
            button.setToolTip(tip)
            button.clicked.connect(slot)
            form.addRow(button)
        for text, slot, tip in (
            ("Reset Window And Column Layout…", self._reset_layout,
             "The window's size and place, and the Net Scan columns. The app restarts"),
            ("Reset All Settings…", self._reset_all_settings,
             "Every setting back to its default. Saved data (presets, history, caches) is kept. The app restarts"),
        ):
            button = QPushButton(text)
            button.setMinimumHeight(30)
            button.setToolTip(tip)
            button.clicked.connect(slot)
            form.addRow(button)

    def _confirm(self, title, text):
        reply = QMessageBox.question(
            self, title, text, QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return reply == QMessageBox.StandardButton.Yes

    def _clear_speedtest_history(self):
        if self.speedtest_tool.busy():
            QMessageBox.information(self, "Speed Test Running", "Wait for the speed test to finish first.")
            return
        if self._confirm("Clear Speed Test History", "Delete every saved speed test result and its notes?"):
            self.speedtest_tool.clear_history()
            self.status_bar.showMessage("Speed test history cleared.", 4000)

    def _forget_unifi_devices(self):
        if self._confirm("Forget Saved UniFi Devices",
                         "Forget the names and models learnt from UniFi devices? They are learnt again at the next SSH login."):
            self._unifi_memory.entries.clear()
            app_paths.save_json(app_paths.UNIFI_DEVICES_PATH, {})
            self.status_bar.showMessage("Saved UniFi devices forgotten.", 4000)

    def _delete_downloaded_tools(self):
        if self.speedtest_tool.busy():
            QMessageBox.information(self, "Speed Test Running", "Wait for the speed test to finish first.")
            return
        if not os.path.isdir(app_paths.TOOLS_DIR):
            self.status_bar.showMessage("There are no downloaded tools.", 4000)
            return
        if not self._confirm("Delete Downloaded Tools",
                             "Delete the programs earlier versions of the app downloaded? They are no longer needed."):
            return
        try:
            shutil.rmtree(app_paths.TOOLS_DIR)
        except OSError as exc:
            log.error("Could not delete %s: %s", app_paths.TOOLS_DIR, exc)
            QMessageBox.warning(self, "Delete Failed", f"Some files couldn't be deleted:\n{exc}")
            return
        self.status_bar.showMessage("Downloaded tools deleted.", 4000)

    def _reset_layout(self):
        if self._confirm("Reset Window And Column Layout",
                         "Put the window and the Net Scan columns back as they were at first start?\n\n"
                         "The app restarts. Scan results that aren't saved are lost."):
            self._restart_after(app_settings.reset_layout)

    def _reset_all_settings(self):
        if self._confirm("Reset All Settings",
                         "Put every setting back to its default, including the theme, scan settings, "
                         "advanced settings and site report settings?\n\n"
                         "Saved data is kept: IP presets, web links, speed test history and the device cache. "
                         "The report logo is removed.\n\n"
                         "The app restarts. Scan results that aren't saved are lost."):
            def reset(settings):
                app_settings.reset_all(settings)
                try:
                    os.remove(app_paths.REPORT_LOGO_PATH)
                except OSError:
                    pass

            self._restart_after(reset)

    def _restart_after(self, change):
        """Close (which saves what is open), change settings.ini, then start again."""
        log.info("Restarting after a reset")
        self._discard_layout_on_close = True
        self.close()
        change(self.settings)
        if getattr(sys, "frozen", False):
            QProcess.startDetached(sys.executable, sys.argv[1:])
        else:
            QProcess.startDetached(sys.executable, sys.argv)
        QApplication.instance().quit()
