import csv
import os
import sys
from PyQt6.QtCore import QSettings, QTimer
from PyQt6.QtGui import QFont, QIcon, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QStatusBar,
    QTabWidget,
    QWidget,
)
from ui.cctv_tab import CctvTabMixin
from ui.ip_tab import IpTabMixin
from ui.net_scan_tab import NetScanTabMixin
from ui.network_tools_tab import NetworkToolsTabMixin
from ui.settings_tab import SettingsTabMixin
from ui.site_report_tab import SiteReportTabMixin
from ui.ip_changer import IpButton
from ui.status_window import NetworkStatusWindow, StatusButton
from ui.tab_activity import TabActivity
from ui.unifi_tab import UnifiTabMixin
from scanner_workers import stop_all_threads
from ui import help_text, notice, theme, tutorial
from ui.widgets import HelpIcon
import app_settings
import diagnostics
from version import APP_VERSION

from app_paths import (
    APP_NAME,
    EXTRAS_DIR,
    HOSTCACHE_PATH,
    SETTINGS_PATH,
    load_json,
    prepare_runtime_dir,
    save_json,
)


log = diagnostics.logger("app")

# Every tab is laid out to fit this (the inside of the window), and grows from there.
MINIMUM_SIZE = (1117, 637)


class NetworkScannerApp(
    IpTabMixin, NetScanTabMixin, CctvTabMixin, UnifiTabMixin, NetworkToolsTabMixin, SiteReportTabMixin,
    SettingsTabMixin, QMainWindow
):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Network Toolkit")
        self.settings = QSettings(SETTINGS_PATH, QSettings.Format.IniFormat)

        self.devices = []
        self.oui_dict = {}
        import threading
        threading.Thread(target=self._load_oui_background, daemon=True).start()
        self.max_threads = app_settings.get(self.settings, "max_threads")
        self.ports_list = app_settings.get(self.settings, "ports_list")
        self.chunk_size = app_settings.get(self.settings, "chunk_size")
        self.strip_localdomain = app_settings.get(self.settings, "strip_localdomain")
        self.auto_port_scan = app_settings.get(self.settings, "auto_port_scan")
        # Set by Settings > Reset: closing must not save the window and columns again.
        self._discard_layout_on_close = False
        app_settings.apply(self.settings)
        self.hostname_cache = self.load_hostname_cache()
        self.mono_font = QFont("Consolas")
        self.mono_font.setStyleHint(QFont.StyleHint.Monospace)
        self._port_progress_total = 0
        self._port_progress_done = 0
        self._ping_progress_total = 0
        self._ping_progress_done = 0
        self._header_select_all_checked = False
        self._interface_name_map = {}
        self._interface_id_to_name = {}
        self._interface_id_to_ip = {}
        self._interface_dhcp_map = {}
        self.tools_ping_worker = None
        self.constant_ping_process = None
        self.tools_grid = None
        self.tools_cards = {}
        self.status_window = None
        self.tutorial = None
        # Only a brand new install starts the tour by itself; anyone who has used the app before has a saved window.
        self._first_start = self.settings.value("geometry") is None
        # When each list was last filled, for the site report
        self._scan_finished_at = self._cctv_finished_at = self._unifi_finished_at = None
        self.common_port_names = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            123: "ntp",
            135: "rpc",
            139: "netbios",
            143: "imap",
            443: "https",
            445: "smb",
            993: "imaps",
            995: "pop3s",
            3389: "rdp",
        }
        self._base_port_names = dict(self.common_port_names)
        self.apply_port_names()

        geometry = self.settings.value("geometry")
        if geometry:
            self.restoreGeometry(geometry)
        else:
            self.resize(*MINIMUM_SIZE)

        self.setMinimumSize(*self._minimum_size())

        self._setup_ui()
        self.load_table_settings()
        self._run_startup_checks()
        QApplication.instance().styleHints().colorSchemeChanged.connect(self._on_windows_theme_changed)

    def closeEvent(self, a0):
        # The other settings are saved as soon as they are changed.
        if not self._discard_layout_on_close:
            self.settings.setValue("geometry", self.saveGeometry())
            self.settings.setValue("status_window_open", self.status_button.isChecked())
            self.save_table_settings()
        self.save_hostname_cache()
        self._shutdown_background_work()
        log.info("Closed")
        if a0 is not None:
            a0.accept()

    def _shutdown_background_work(self):
        """Stop workers/processes so Python never tears down a running QThread
        (which crashes with "QThread: Destroyed while thread is still running")."""
        # Only touch the monitor module if it was ever opened (it imports matplotlib).
        monitor_module = sys.modules.get("ui.device_online_tool")
        if monitor_module is not None:
            window = monitor_module.DeviceOnlineToolWindow._instance
            if window is not None:
                try:
                    window.close()
                except RuntimeError:
                    pass

        self._close_cctv_views()
        self.ip_changer.close()
        self.links_popup.close()
        if self.status_window is not None:
            self.status_window.close()

        from PyQt6.QtCore import QProcess
        process = self.constant_ping_process
        try:
            if process is not None and process.state() != QProcess.ProcessState.NotRunning:
                process.kill()
                process.waitForFinished(1000)
        except RuntimeError:
            pass
        self._stop_unifi_lldp()
        self.speedtest_tool.shutdown()
        self.dhcp_server_tool.shutdown()
        self.syslog_tool.shutdown()
        self.traffic_tool.shutdown()
        self.wifi_tool.shutdown()
        self.line_tool.shutdown()
        self.updates_card.shutdown()

        stop_all_threads(timeout_ms=3000)

    def resizeEvent(self, a0):
        super().resizeEvent(a0)
        self._update_network_tools_layouts()

    def load_table_settings(self):
        header = self.device_table.horizontalHeader()
        if header is None:
            return

        order_raw = self.settings.value("net_scan_column_order", "", type=str)
        if order_raw:
            try:
                order = [int(x) for x in order_raw.split(",") if x.strip() != ""]
                count = self.device_table.columnCount()
                if len(order) == count and sorted(order) == list(range(count)):
                    header.blockSignals(True)
                    for logical in range(count):
                        current_visual = header.visualIndex(logical)
                        target_visual = order[logical]
                        if current_visual != target_visual:
                            header.moveSection(current_visual, target_visual)
                    header.blockSignals(False)
            except Exception:
                header.blockSignals(False)

        # The last column stretches to fill the table, so its saved width is ignored.
        for i in range(2, self.device_table.columnCount() - 1):
            width = self.settings.value(f"column_width_{i}", -1, type=int)
            if width > 0:
                self.device_table.setColumnWidth(i, width)

        if hasattr(self, "_enforce_locked_scan_columns"):
            self._enforce_locked_scan_columns()
        self.device_table.setColumnWidth(0, 30)
        self.device_table.setColumnWidth(1, 52)

    def save_table_settings(self):
        header = self.device_table.horizontalHeader()
        if header is None:
            return

        order = [str(header.visualIndex(i)) for i in range(self.device_table.columnCount())]
        self.settings.setValue("net_scan_column_order", ",".join(order))

        for i in range(2, self.device_table.columnCount()):
            width = self.device_table.columnWidth(i)
            self.settings.setValue(f"column_width_{i}", width)

    def _setup_ui(self):
        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)

        self.net_scan_tab = QWidget()
        self.net_scan_tab.setObjectName("tabPage")
        self.cctv_tab = QWidget()
        self.cctv_tab.setObjectName("tabPage")
        self.unifi_tab = QWidget()
        self.unifi_tab.setObjectName("tabPage")
        self.network_tools_tab = QWidget()
        self.network_tools_tab.setObjectName("tabPage")
        self.settings_tab = QWidget()
        self.settings_tab.setObjectName("tabPage")
        # Filled once the tools exist (see _build_network_tools_tab).
        self.live_network_page = QWidget()
        self.live_network_page.setObjectName("tabPage")
        self.wifi_page = QWidget()
        self.wifi_page.setObjectName("tabPage")
        self.site_report_page = QWidget()
        self.site_report_page.setObjectName("tabPage")

        self.tabs.addTab(self.net_scan_tab, "Net Scan")
        self.tabs.addTab(self.cctv_tab, "CCTV")
        self.tabs.addTab(self.unifi_tab, "UniFi")
        self.tabs.addTab(self.live_network_page, "Live Network")
        self.tabs.addTab(self.wifi_page, "Wi-Fi")
        self.tabs.addTab(self.network_tools_tab, "Network Tools")
        self.tabs.addTab(self.site_report_page, "Site Report")
        self.tabs.addTab(self.settings_tab, "Settings")
        self._tab_help = {
            self.net_scan_tab: help_text.NET_SCAN,
            self.cctv_tab: help_text.CCTV,
            self.unifi_tab: help_text.UNIFI,
            self.network_tools_tab: help_text.NETWORK_TOOLS,
            self.live_network_page: help_text.LIVE_NETWORK,
            self.wifi_page: help_text.WIFI,
            self.site_report_page: help_text.SITE_REPORT,
            self.settings_tab: help_text.SETTINGS,
        }
        # At the top right: the Network Status window, and an icon that always explains the tab being shown.
        self.status_button = StatusButton()
        self.status_button.toggled.connect(self._toggle_status_window)
        self.tab_help_icon = HelpIcon("")
        corner = QWidget()
        corner_layout = self._corner_layout = QHBoxLayout(corner)
        corner_layout.setContentsMargins(0, 4, 14, 4)
        corner_layout.setSpacing(6)
        corner_layout.addWidget(self.status_button)
        self.ip_button = IpButton()
        self.ip_button.toggled.connect(self._toggle_ip_changer)
        corner_layout.addWidget(self.ip_button)
        corner_layout.addWidget(self.tab_help_icon)
        self.tabs.setCornerWidget(corner)
        self._update_tab_help()
        self.tabs.currentChanged.connect(self._on_tab_changed)

        for number in range(1, self.tabs.count() + 1):
            shortcut = QShortcut(QKeySequence(f"F{number}"), self)
            shortcut.setAutoRepeat(False)
            shortcut.activated.connect(lambda index=number - 1: self.tabs.setCurrentIndex(index))
            self.tabs.setTabToolTip(number - 1, f"F{number}")

        self._build_ip_changer()
        self.ip_changer.closed.connect(lambda: self.ip_button.setChecked(False))
        self._build_net_scan_tab()
        self._build_cctv_tab()
        self._build_unifi_tab()
        self._build_network_tools_tab()
        self._corner_layout.insertWidget(0, self.links_button)  # Web Links, left of Network Status
        self._build_site_report_tab()  # reads from every other tab's tools
        self._build_settings_tab()
        self.tab_activity = TabActivity(self.tabs, self._tab_activity,
                                        {index: f"F{index + 1}" for index in range(self.tabs.count())})

        status_bar = self.statusBar()
        if status_bar is None:
            raise RuntimeError("Failed to create status bar")
        self.status_bar: QStatusBar = status_bar
        # What the user is told is also what the log needs, at the Normal level.
        self.status_bar.messageChanged.connect(lambda text: text and log.info("Status: %s", text))
        self.status_bar.showMessage("Ready")

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedWidth(200)
        self.status_bar.addPermanentWidget(self.progress_bar)

        self.update_notice = QPushButton()
        self.update_notice.setToolTip("Open the Updates section in Settings")
        self.update_notice.setVisible(False)
        self.update_notice.clicked.connect(self._open_updates)
        self.status_bar.addPermanentWidget(self.update_notice)

    def _tab_activity(self):
        """{tab page: [what is running on it]}, for the spinners on the tabs."""
        from PyQt6.QtCore import QProcess

        from ui.tool_base import RunTool

        def running(worker):
            try:
                return worker is not None and (worker.isRunning() if hasattr(worker, "isRunning") else True)
            except RuntimeError:  # already deleted
                return False

        found = {}

        def add(page, what, busy):
            if busy:
                found.setdefault(page, []).append(what)

        add(self.net_scan_tab, "ARP scan", running(getattr(self, "arp_worker", None)))
        add(self.net_scan_tab, "ping", running(getattr(self, "ping_worker", None)))
        add(self.net_scan_tab, "port scan", running(getattr(self, "port_worker", None)))
        add(self.net_scan_tab, "looking up names", running(getattr(self, "hostname_worker", None))
            or running(getattr(self, "names_worker", None)))
        add(self.cctv_tab, "finding cameras", self._cctv_worker is not None)
        add(self.unifi_tab, "finding UniFi devices", self._unifi_worker is not None)
        add(self.unifi_tab, "listening for LLDP", self._unifi_lldp_worker is not None)
        tools = self.network_tools_tab
        names = {"ConnectionCheckTool": "connection check", "DhcpServerTool": "temporary DHCP server",
                 "DhcpTool": "DHCP server finder", "DnsTool": "DNS lookup", "LineQualityTool": "line quality test",
                 "SyslogTool": "syslog server", "SnmpTool": "SNMP query", "TraceTool": "trace route"}
        for tool in tools.findChildren(RunTool):
            add(tools, names.get(type(tool).__name__, tool._button_text.lower()), tool.busy())
        add(tools, "speed test", self.speedtest_tool.busy())
        add(tools, "ping", running(getattr(self, "tools_ping_worker", None)))
        process = self.constant_ping_process
        add(tools, "constant ping", process is not None and process.state() != QProcess.ProcessState.NotRunning)
        add(tools, "switch port finder", running(getattr(self, "tools_lldp_worker", None)))
        add(self.live_network_page, "watching the network", self.live_network_tab.busy())
        add(self.wifi_page, "watching Wi-Fi", self.wifi_tab.busy())
        return found

    def _toggle_ip_changer(self, on):
        if on:
            self.show_ip_changer()
        elif self.ip_changer.isVisible():
            self.ip_changer.close()

    def _toggle_status_window(self, on):
        if on:
            if self.status_window is None:
                self.status_window = NetworkStatusWindow(self.settings, self._vendor_of, self)
                self.status_window.closed.connect(lambda: self.status_button.setChecked(False))
            self.status_window.present(self)
        elif self.status_window is not None and self.status_window.isVisible():
            self.status_window.close()

    def show_tutorial(self):
        """The guided tour of the tabs (see ui/tutorial.py)."""
        if self.tutorial is not None:
            return
        pages = {self.tabs.tabText(i): self.tabs.widget(i) for i in range(self.tabs.count())}
        steps = [(pages[name], title, html) for name, title, html in help_text.TOUR if name in pages]
        self.tutorial = tutorial.TutorialOverlay(self, self.tabs, steps)
        self.tutorial.finished.connect(self._on_tutorial_finished)
        self.tutorial.start()

    def _on_tutorial_finished(self):
        self.tutorial = None
        self.settings.setValue(tutorial.SETTING_KEY, True)

    def show_tutorial_on_first_start(self):
        if self._first_start and not self.settings.value(tutorial.SETTING_KEY, False, type=bool):
            self.show_tutorial()

    def show_notice(self, new_tools=()):
        """The "Before you start" notice (see ui/notice.py), marked as read once closed."""
        notice.NoticeDialog(self, new_tools).exec()
        self.settings.setValue(notice.SETTING_KEY, APP_VERSION)

    def show_startup_messages(self):
        """The notice when it hasn't been read (or new tools came with an update), then the first-start tour."""
        show, new_tools = notice.pending(self.settings.value(notice.SETTING_KEY, "", type=str), APP_VERSION)
        if show:
            self.show_notice(new_tools)
        self.show_tutorial_on_first_start()

    def _update_tab_help(self):
        self.tab_help_icon.setToolTip(self._tab_help[self.tabs.currentWidget()] + help_text.TAB_KEYS)

    def _make_tab_inner_box(self, parent_layout):
        inner_box = QWidget()
        parent_layout.addWidget(inner_box, 1)
        return inner_box

    def _load_oui_background(self):
        oui_dict = self.load_oui()
        self.oui_dict = oui_dict

    def _run_startup_checks(self):
        # Interface count is only known once the background NIC load finishes, so the
        # summary is shown from there (see _show_network_ready_message). PowerShell
        # availability is implied by that load succeeding; no extra process needed.
        self._startup_summary_shown = False

    def _show_network_ready_message(self):
        if getattr(self, "_startup_summary_shown", True):
            self.status_bar.showMessage("Network interfaces refreshed.", 3500)
            return
        self._startup_summary_shown = True
        import ctypes

        try:
            admin_ok = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            admin_ok = False
        iface_count = len(getattr(self, "_interface_id_to_name", {}))
        self.status_bar.showMessage(
            f"Ready | Admin Mode: {'✓' if admin_ok else '✗'} | Network Interfaces: {iface_count}", 6000
        )

    def load_hostname_cache(self):
        return load_json(HOSTCACHE_PATH, {})

    def save_hostname_cache(self):
        save_json(HOSTCACHE_PATH, self.hostname_cache)

    def load_oui(self):
        oui_dict = {}
        oui_path = os.path.join(EXTRAS_DIR, "oui.csv")
        try:
            with open(oui_path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    oui = row["Assignment"].upper()
                    vendor = row["Organization Name"]
                    oui_dict[oui] = vendor
        except FileNotFoundError:
            log.error("%s not found: devices will show no maker", oui_path)
        return oui_dict

    def _minimum_size(self):
        """MINIMUM_SIZE, unless the screen is smaller: then as much of it as there is."""
        screen = self.screen() or QApplication.primaryScreen()
        width, height = MINIMUM_SIZE
        if screen is not None:
            room = screen.availableGeometry()
            frame = 40  # title bar and borders
            width, height = min(width, room.width() - 16), min(height, room.height() - frame)
        return width, height

    def apply_port_names(self):
        """The built-in port names plus the user's own from Settings."""
        self.common_port_names = {
            **self._base_port_names, **app_settings.parse_port_names(app_settings.get(self.settings, "port_names")),
        }

    def show_crash_notice(self, text):
        """An unexpected error was logged: say so once a session, without stopping the app."""
        if getattr(self, "_crash_notice_shown", False):
            self.status_bar.showMessage(f"Unexpected error: {text} (saved to the log)", 8000)
            return
        self._crash_notice_shown = True
        from PyQt6.QtWidgets import QMessageBox

        QMessageBox.warning(
            self, "Unexpected Error",
            f"Something went wrong:\n{text}\n\nThe details were saved to the log. The app will keep running; "
            "if something looks wrong, restart it.\n\nTo report it, use Settings > Diagnostics > Export Support Bundle.",
        )


def _set_windows_app_identity():
    """Give the process its own taskbar identity.

    Without this, Windows groups the window under python.exe (when run from source)
    and taskbar pinning/icon refresh can behave inconsistently.
    """
    try:
        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("NetworkToolkit.App")
    except Exception:
        pass


def main():
    _set_windows_app_identity()
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    # One icon for every window (main window, monitor, dialogs). The .ico carries
    # 16-256 px frames so Windows picks a sharp one at any display scaling.
    icon_path = os.path.join(EXTRAS_DIR, "app_icon.ico")
    if os.path.exists(icon_path):
        app.setWindowIcon(QIcon(icon_path))
    # Theme is applied before any widget exists so everything is built styled.
    prepare_runtime_dir()
    startup_settings = QSettings(SETTINGS_PATH, QSettings.Format.IniFormat)
    diagnostics.start(app_settings.get(startup_settings, "log_level"))
    import platform

    log.info("Network Toolkit %s started on %s", APP_VERSION, platform.platform())
    theme.apply_theme(
        startup_settings.value("theme", theme.DEFAULT_THEME, type=str),
        app,
        use_system_accent=startup_settings.value("use_system_accent", True, type=bool),
    )
    window = NetworkScannerApp()
    diagnostics.start(app_settings.get(window.settings, "log_level"), on_crash=window.show_crash_notice)
    window.show()
    QTimer.singleShot(400, window.show_startup_messages)  # once the window has been laid out
    if window.settings.value("status_window_open", False, type=bool):
        window.status_button.setChecked(True)
    sys.exit(app.exec())
