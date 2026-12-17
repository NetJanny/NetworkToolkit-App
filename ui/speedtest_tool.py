"""Internet Speed Test card: Cloudflare's public speed test (see speed_test.py) plus a history of past results."""

import ipaddress
from concurrent.futures import ThreadPoolExecutor

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMenu,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

import app_paths
import dns_client
import speed_test
from scanner_workers import TaskWorker, retain_thread
from ui import theme
from ui.widgets import ResultTable

OPENDNS_SERVERS = ("208.67.222.222", "208.67.220.220")
_LOOKUP_POOL = ThreadPoolExecutor(max_workers=1)
RUN_TEXT = "Run Speed Test"

ROLE = Qt.ItemDataRole.UserRole
NOTES_COLUMN = 4


def _is_public_ip(text):
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def lookup_public_ip():
    """This PC's public IPv4 address, as OpenDNS sees it, or None."""
    for server in OPENDNS_SERVERS:
        try:
            message, _ = dns_client.query(server, "myip.opendns.com", "A", timeout=1.5)
        except dns_client.DnsError:
            continue
        for record in message.answers:
            if record.kind == "A" and _is_public_ip(record.value):
                return record.value
    return None


def _number(value, unit="", digits=1):
    return f"{value:.{digits}f} {unit}".strip() if isinstance(value, (int, float)) else "Not measured"


def result_rows(test):
    """Packet loss and ISP are left out when the test didn't give them (Cloudflare results)."""
    rows = [
        ("Download", _number(test.get("download"), "Mbps", 2)),
        ("Upload", _number(test.get("upload"), "Mbps", 2)),
        ("Ping", _number(test.get("ping"), "ms")),
        ("Jitter", _number(test.get("jitter"), "ms")),
        ("Packet loss", _number(test.get("loss"), "%")),
        ("ISP", test.get("isp", "")),
        ("External IP", test.get("ip", "")),
        ("Server", test.get("server", "")),
        ("Tested", test.get("time", "")),
    ]
    return [row for row in rows
            if not (row[0] == "Packet loss" and test.get("loss") is None) and not (row[0] == "ISP" and not row[1])]


class SpeedtestTool(QWidget):
    def __init__(self, mono_font, show_message):
        super().__init__()
        self._show_message = show_message
        self._worker = None
        self._result = None
        self._ip_lookup = None
        self.latest = None  # the last test since the app was opened, for the site report
        data = app_paths.load_json(app_paths.SPEEDTEST_HISTORY_PATH, {})
        tests, notes = data.get("tests"), data.get("notes")
        self._tests = [test for test in tests if isinstance(test, dict)] if isinstance(tests, list) else []
        self._notes = notes if isinstance(notes, dict) else {}

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(9)
        layout.addWidget(splitter)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)
        controls = QHBoxLayout()
        self.run_button = QPushButton(RUN_TEXT)
        self.run_button.setMinimumHeight(30)
        self.run_button.clicked.connect(self.run)
        theme.mark_primary(self.run_button)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)
        controls.addWidget(self.run_button)
        controls.addWidget(self.progress, 1)
        controls.addStretch(0)
        left_layout.addLayout(controls)
        self.result = ResultTable(mono_font, "Press Run Speed Test to measure this connection with Cloudflare's public speed test.")
        self.result.copied.connect(show_message)
        left_layout.addWidget(self.result, 1)
        splitter.addWidget(left)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(8)
        hint = QLabel("History by external IP. Click a test for details; double-click Notes to name a site.")
        hint.setObjectName("mutedLabel")
        hint.setWordWrap(True)
        hint.setMinimumHeight(30)
        right_layout.addWidget(hint)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["External IP / test", "Down Mbps", "Up Mbps", "Ping", "Notes"])
        self.tree.setIndentation(16)
        self.tree.setExpandsOnDoubleClick(False)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        header = self.tree.header()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setStretchLastSection(True)
        for column, width in enumerate((190, 85, 75, 65)):
            self.tree.setColumnWidth(column, width)
        self.tree.itemClicked.connect(self._clicked)
        self.tree.itemDoubleClicked.connect(self._double_clicked)
        self.tree.itemChanged.connect(self._note_edited)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._show_menu)
        right_layout.addWidget(self.tree, 1)
        splitter.addWidget(right)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        self._rebuild()

    # -- running a test ------------------------------------------------------------

    def run(self):
        if self._worker is not None:
            self.run_button.setEnabled(False)  # until the test has really stopped
            self._worker.request_stop()
            return
        self._result = None
        self.result.clear_rows()
        self.result.set_message("Contacting Cloudflare…")
        self.run_button.setText("Stop")
        self.progress.setValue(0)
        self.progress.setVisible(True)
        self._ip_lookup = _LOOKUP_POOL.submit(lookup_public_ip)
        self._worker = TaskWorker(self._job)
        self._worker.item.connect(self._progress)
        self._worker.done.connect(self._finished)
        retain_thread(self._worker).start()

    def _job(self, worker):
        def progress(stage, percent, mbps):
            worker.item.emit((stage, percent, mbps))

        try:
            self._result = speed_test.run(progress, worker.stopped)
        except speed_test.Stopped:
            pass

    def _progress(self, item):
        stage, percent, mbps = item
        self.progress.setValue(int(percent))
        self.result.set_message(f"{stage}… {mbps:.0f} Mbps" if mbps is not None else f"{stage}…")

    def _finished(self, error):
        worker, self._worker = self._worker, None
        test, self._result = self._result, None
        self.run_button.setText(RUN_TEXT)
        self.run_button.setEnabled(True)
        self.progress.setVisible(False)
        lookup, self._ip_lookup = self._ip_lookup, None
        if test is None:
            if error:
                self.result.set_message(f"Speed test failed: {error}. Check this PC can reach speed.cloudflare.com.")
            else:
                self.result.set_message("Speed test stopped." if worker.stopped() else "Speed test failed.")
            return
        # This PC's own public IPv4 address. Cloudflare's view is only a fallback, and only when it is
        # IPv4: an IPv6 address changes often and would split the history.
        own_ip = lookup.result() if lookup is not None else None
        seen = test["ip"]
        test["ip"] = own_ip or (seen if _is_public_ip(seen) and ":" not in seen else "Unknown")
        self.result.set_message("Click a row to copy its value.")
        self.result.set_rows(result_rows(test))
        self._tests.append(test)
        self.latest = test
        self._save()
        self._rebuild(open_ip=test["ip"])

    # -- history -------------------------------------------------------------------

    def _save(self):
        if not app_paths.save_json(app_paths.SPEEDTEST_HISTORY_PATH, {"notes": self._notes, "tests": self._tests}):
            self._show_message("Could not save the speed test history.")

    def _rebuild(self, open_ip=None):
        """Newest first. Groups stay open if they were open."""
        opened = {open_ip}
        for index in range(self.tree.topLevelItemCount()):
            group = self.tree.topLevelItem(index)
            if group.isExpanded():
                opened.add(group.data(0, ROLE))
        self.tree.blockSignals(True)
        self.tree.clear()
        groups = {}
        for test in reversed(self._tests):
            ip = str(test.get("ip", "Unknown"))
            group = groups.get(ip)
            if group is None:
                group = groups[ip] = QTreeWidgetItem(self.tree)
                group.setData(0, ROLE, ip)
                group.setText(NOTES_COLUMN, str(self._notes.get(ip, "")))
                group.setToolTip(NOTES_COLUMN, "Double-click to name this connection, e.g. the customer or site")
                group.setFlags(group.flags() | Qt.ItemFlag.ItemIsEditable)
                font = group.font(0)
                font.setBold(True)
                group.setFont(0, font)
            item = QTreeWidgetItem(group, [
                str(test.get("time", "")),
                _number(test.get("download")),
                _number(test.get("upload")),
                _number(test.get("ping"), "ms"),
            ])
            item.setData(0, ROLE, test)
            for name, value in result_rows(test):
                if name not in ("External IP", "Tested"):
                    detail = QTreeWidgetItem(item, [f"{name}:  {value}"])
                    detail.setFirstColumnSpanned(True)
        for ip, group in groups.items():
            count = group.childCount()
            group.setText(0, f"{ip}  ({count} test{'s' if count != 1 else ''})")
            group.setExpanded(ip in opened)
        self.tree.blockSignals(False)

    @staticmethod
    def _is_group(item):
        return item.parent() is None

    def _clicked(self, item, column):
        if self._is_group(item) and column == NOTES_COLUMN:
            return  # leave room for the double-click that edits the note
        item.setExpanded(not item.isExpanded())

    def _double_clicked(self, item, column):
        if self._is_group(item) and column == NOTES_COLUMN:
            self.tree.editItem(item, NOTES_COLUMN)

    def _note_edited(self, item, column):
        if column != NOTES_COLUMN or not self._is_group(item):
            return
        ip, note = item.data(0, ROLE), item.text(NOTES_COLUMN).strip()[:200]
        if note:
            self._notes[ip] = note
        else:
            self._notes.pop(ip, None)
        self._save()

    def _show_menu(self, pos):
        item = self.tree.itemAt(pos)
        if item is None:
            return
        while item.parent() is not None and item.parent().parent() is not None:
            item = item.parent()  # a detail line belongs to its test
        menu = QMenu(self)
        if self._is_group(item):
            ip = item.data(0, ROLE)
            menu.addAction("Edit note").triggered.connect(lambda: self.tree.editItem(item, NOTES_COLUMN))
            menu.addAction("Copy IP address").triggered.connect(lambda: self._copy(ip))
            menu.addSeparator()
            menu.addAction("Delete all tests for this IP…").triggered.connect(lambda: self._delete_group(ip))
        else:
            test = item.data(0, ROLE)
            menu.addAction("Copy results").triggered.connect(
                lambda: self._copy("\n".join(f"{name}: {value}" for name, value in result_rows(test)))
            )
            if str(test.get("url", "")).startswith("https://"):
                menu.addAction("Open result on speedtest.net").triggered.connect(
                    lambda: QDesktopServices.openUrl(QUrl(test["url"]))
                )
            menu.addSeparator()
            menu.addAction("Delete this test").triggered.connect(lambda: self._delete([test]))
        menu.exec(self.tree.viewport().mapToGlobal(pos))

    def _copy(self, text):
        QApplication.clipboard().setText(text)
        self._show_message("Copied to the clipboard.")

    def _delete_group(self, ip):
        tests = [test for test in self._tests if str(test.get("ip", "Unknown")) == ip]
        reply = QMessageBox.question(self, "Delete History", f"Delete {len(tests)} saved test(s) and the note for {ip}?")
        if reply == QMessageBox.StandardButton.Yes:
            self._notes.pop(ip, None)
            self._delete(tests)

    def _delete(self, tests):
        # Qt hands back copies of the records, so compare by value.
        for test in tests:
            if test in self._tests:
                self._tests.remove(test)
        self._save()
        self._rebuild()

    def busy(self):
        return self._worker is not None

    def clear_history(self):
        """Settings > Clean Up: forget every past result and its notes."""
        self._tests, self._notes = [], {}
        self._save()
        self._rebuild()

    def shutdown(self):
        worker = self._worker
        if worker is not None:
            worker.done.disconnect()
            worker.request_stop()
            worker.wait(2000)
