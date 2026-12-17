"""Internet Speed Test card: Ookla's Speedtest CLI plus a history of past results.

The CLI is third-party software, so it is not shipped with the app. It is used if
already on the PC, otherwise downloaded from Ookla after the user agrees.
"""

import hashlib
import io
import ipaddress
import json
import os
import shutil
import subprocess
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from PyQt6.QtCore import QProcess, Qt, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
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
from ui import theme
from ui.widgets import ResultTable

DOWNLOAD_URL = "https://install.speedtest.net/app/cli/ookla-speedtest-1.2.0-win64.zip"
# Same checksum as Microsoft's winget package Ookla.Speedtest.CLI 1.2.0.
DOWNLOAD_SHA256 = "13e3d888b845d301a556419e31f14ab9bff57e3f06089ef2fd3bdc9ba6841efa"
INSTALLED_EXE = os.path.join(app_paths.TOOLS_DIR, "speedtest.exe")
OPENDNS_SERVERS = ("208.67.222.222", "208.67.220.220")
_LOOKUP_POOL = ThreadPoolExecutor(max_workers=1)

ROLE = Qt.ItemDataRole.UserRole
NOTES_COLUMN = 4


def find_speedtest():
    """Path of an installed Ookla CLI, or None."""
    for path in (INSTALLED_EXE, os.path.join(app_paths.APP_ROOT, "extras", "ookla_speedtest", "speedtest.exe")):
        if os.path.exists(path):
            return path
    path = shutil.which("speedtest")
    if path and path.lower().endswith(".exe"):
        # An unrelated Python tool uses the same command name but other options.
        try:
            result = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=5,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            if "Speedtest by Ookla" in (result.stdout or ""):
                return path
        except (OSError, subprocess.SubprocessError):
            pass
    return None


def parse_result(raw):
    """CLI JSON output -> the flat record kept in the history, or None."""
    start, end = raw.find("{"), raw.rfind("}")
    try:
        data = json.loads(raw[start:end + 1])
        download, upload = data["download"]["bandwidth"], data["upload"]["bandwidth"]
    except (ValueError, KeyError, TypeError):
        return None
    ping, server = data.get("ping") or {}, data.get("server") or {}
    place = ", ".join(part for part in (server.get("location"), server.get("country")) if part)
    return {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ip": (data.get("interface") or {}).get("externalIp") or "Unknown",
        "isp": data.get("isp") or "Unknown",
        # The CLI reports bytes per second.
        "download": round(download * 8 / 1_000_000, 2),
        "upload": round(upload * 8 / 1_000_000, 2),
        "ping": ping.get("latency"),
        "jitter": ping.get("jitter"),
        "loss": data.get("packetLoss"),
        "server": (server.get("name") or "Unknown") + (f" ({place})" if place else ""),
        "url": (data.get("result") or {}).get("url") or "",
    }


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
    return [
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


class SpeedtestTool(QWidget):
    def __init__(self, mono_font, show_message):
        super().__init__()
        self._show_message = show_message
        self._process = None
        self._output = []
        self._error = ""
        self._reply = None
        self._ip_lookup = None
        self.latest = None  # the last test since the app was opened, for the site report
        self._network = None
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
        self.run_button = QPushButton("Run Speedtest")
        self.run_button.setMinimumHeight(30)
        self.run_button.clicked.connect(self.run)
        theme.mark_primary(self.run_button)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        controls.addWidget(self.run_button)
        controls.addWidget(self.progress, 1)
        controls.addStretch(0)
        left_layout.addLayout(controls)
        self.result = ResultTable(mono_font, "Press Run Speedtest to measure this connection.")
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

    # -- getting the CLI ---------------------------------------------------------

    def _offer_download(self):
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle("Download Speedtest")
        box.setTextFormat(Qt.TextFormat.RichText)
        box.setText(
            "This tool uses <b>Speedtest CLI by Ookla</b>, which isn't on this PC.<br><br>"
            "Download it from Ookla now (about 1 MB)?"
        )
        box.setInformativeText(
            "It is third-party software, licensed by Ookla for personal, non-commercial use. By downloading it you "
            "accept Ookla's <a href='https://www.speedtest.net/about/eula'>licence</a>, "
            "<a href='https://www.speedtest.net/about/terms'>terms</a> and "
            "<a href='https://www.speedtest.net/about/privacy'>privacy policy</a>."
        )
        download = box.addButton("Download", QMessageBox.ButtonRole.AcceptRole)
        box.addButton(QMessageBox.StandardButton.Cancel)
        box.setDefaultButton(download)
        box.exec()
        if box.clickedButton() is download:
            self._download()

    def _download(self):
        self._set_busy("Downloading Speedtest from Ookla…")
        if self._network is None:
            self._network = QNetworkAccessManager(self)
        request = QNetworkRequest(QUrl(DOWNLOAD_URL))
        request.setTransferTimeout(30000)
        self._reply = self._network.get(request)
        self._reply.downloadProgress.connect(self._download_progress)
        self._reply.finished.connect(self._downloaded)

    def _download_progress(self, received, total):
        if total > 0:
            self.progress.setRange(0, total)
            self.progress.setValue(received)

    def _downloaded(self):
        reply, self._reply = self._reply, None
        reply.deleteLater()
        if reply.error() != QNetworkReply.NetworkError.NoError:
            self._set_idle(f"Download failed: {reply.errorString()}")
            return
        data = bytes(reply.readAll())
        if hashlib.sha256(data).hexdigest() != DOWNLOAD_SHA256:
            self._set_idle("Download stopped: the file doesn't match Ookla's published version, so it was not saved.")
            return
        try:
            os.makedirs(app_paths.TOOLS_DIR, exist_ok=True)
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                content = archive.read("speedtest.exe")
            with open(INSTALLED_EXE + ".tmp", "wb") as handle:
                handle.write(content)
            os.replace(INSTALLED_EXE + ".tmp", INSTALLED_EXE)
        except (OSError, KeyError, zipfile.BadZipFile) as exc:
            self._set_idle(f"Could not save Speedtest: {exc}")
            return
        self._set_idle("")
        self.run()

    # -- running a test ------------------------------------------------------------

    def _set_busy(self, message):
        self.run_button.setEnabled(False)
        self.progress.setRange(0, 0)
        self.progress.setVisible(True)
        self.result.set_message(message)

    def _set_idle(self, message):
        self.run_button.setEnabled(True)
        self.progress.setVisible(False)
        self.result.set_message(message)

    def run(self):
        if self._process is not None or self._reply is not None:
            return
        exe = find_speedtest()
        if exe is None:
            self._offer_download()
            return
        self._output = []
        self._error = ""
        self.result.clear_rows()
        self._set_busy("Running speed test… this takes about 30 seconds.")
        self._ip_lookup = _LOOKUP_POOL.submit(lookup_public_ip)
        self._process = QProcess(self)
        self._process.readyReadStandardOutput.connect(self._read)
        self._process.readyReadStandardError.connect(self._read)
        self._process.finished.connect(self._finished)
        self._process.errorOccurred.connect(self._process_error)
        self._process.start(exe, ["-f", "json", "--accept-license", "--accept-gdpr"])

    def _read(self):
        if self._process is not None:
            self._output.append(bytes(self._process.readAllStandardOutput()))
            self._error += bytes(self._process.readAllStandardError()).decode(errors="ignore")

    def _process_error(self, error):
        # Only this error comes without a `finished` signal.
        if error == QProcess.ProcessError.FailedToStart and self._process is not None:
            message = self._process.errorString()
            self._process = None
            self._set_idle(f"Speedtest could not start: {message}")

    def _finished(self, exit_code, _status):
        self._read()
        self._process = None
        test = parse_result(b"".join(self._output).decode("utf-8", errors="replace"))
        if test is None:
            lines = [line.strip() for line in self._error.splitlines() if line.strip()]
            self._set_idle(f"Speed test failed: {lines[-1] if lines else f'exit code {exit_code}'}")
            return
        # This PC's own public IP. The CLI's externalIp is only a fallback: it is the
        # address the test server saw, which can be the server's own NAT address.
        own_ip = self._ip_lookup.result() if self._ip_lookup is not None else None
        self._ip_lookup = None
        test["ip"] = own_ip or (test["ip"] if _is_public_ip(test["ip"]) else "Unknown")
        self._set_idle("Click a row to copy its value.")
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
        """Running a test, or downloading the CLI."""
        return self._process is not None or self._reply is not None

    def clear_history(self):
        """Settings > Clean Up: forget every past result and its notes."""
        self._tests, self._notes = [], {}
        self._save()
        self._rebuild()

    def shutdown(self):
        if self._reply is not None:
            self._reply.abort()
        process = self._process
        if process is not None:
            process.finished.disconnect()
            process.kill()
            process.waitForFinished(1000)
