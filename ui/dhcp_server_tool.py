"""Temporary DHCP Server card, and the small window that stays on top while it runs."""

import ipaddress
import json
import time
from dataclasses import replace
from datetime import datetime

from PyQt6.QtCore import QEvent, Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

import connection_check
import dhcp_discovery
import dhcp_server
import npcap
from ui import theme
from ui.tool_base import RunTool
from ui.widgets import NoWheelComboBox

DEFAULTS = {"server": "192.168.1.250", "mask": "255.255.255.0", "first": "192.168.1.100", "last": "192.168.1.199"}
RESTORE_KEY = "dhcp_server_restore"
APPLY_SECONDS = 25  # for Windows to change an address, once allowed to


def set_address_command(index, config, dhcp):
    """A static address replaces DHCP, but is only added to the addresses of an adapter that is already static."""
    if dhcp:
        return (f"netsh interface ipv4 set address name={index} source=static "
                f"address={config.server} mask={config.network.netmask}")
    return f"netsh interface ipv4 add address name={index} address={config.server} mask={config.network.netmask}"


def restore_command(index, record):
    if record["dhcp"]:
        return f"netsh interface ipv4 set address name={index} source=dhcp"
    return f"netsh interface ipv4 delete address name={index} address={ipaddress.IPv4Address(record['address'])}"


def adapter_state(guid):
    """(npcap.Adapter, uses DHCP) as Windows has it now."""
    adapter = npcap.find_adapter(guid)
    row = next((row for row in connection_check.read_adapters() if row["index"] == adapter.index), None)
    if row is None:
        raise npcap.NpcapError(f"Windows gave no settings for {adapter.name}")
    return adapter, bool(row["dhcp"])


def _has_address(adapter, address):
    return any(str(own.ip) == address for own in adapter.addresses)


def _wait_for(process, ready, stopped):
    """Waits for the administrator prompt `process`, then for ready(). Returns whether it happened."""
    while process.poll() is None:
        if stopped():
            return False
        time.sleep(0.2)
    if process.returncode:  # refused
        return False
    deadline = time.monotonic() + APPLY_SECONDS
    while time.monotonic() < deadline and not stopped():
        if ready():
            return True
        time.sleep(0.5)
    return False


class StatusWindow(QWidget):
    """Closing it asks to stop the server, so that one never runs unseen."""

    stop_clicked = pyqtSignal()
    restore_clicked = pyqtSignal()

    def __init__(self, mono_font, get_vendor):
        super().__init__(None, Qt.WindowType.Window | Qt.WindowType.WindowStaysOnTopHint)
        self.setWindowTitle("Temporary DHCP Server")
        self._mono_font = mono_font
        self._get_vendor = get_vendor
        self._ends_at = None  # time.monotonic(); None when not running
        self._color = "muted"
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        self.state = QLabel()
        self.details = QLabel()
        self.details.setObjectName("mutedLabel")
        self.warning = QLabel()
        for label in (self.state, self.details, self.warning):
            label.setWordWrap(True)
            layout.addWidget(label)
        self.warning.hide()
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["IP address", "Device", "MAC address", "Given"])
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(26)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        header = self.table.horizontalHeader()
        for column in (0, 2, 3):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        layout.addWidget(self.table, 1)
        buttons = QHBoxLayout()
        self.count = QLabel()
        self.count.setObjectName("mutedLabel")
        self.restore_button = QPushButton("Put This PC's IP Back")
        self.restore_button.clicked.connect(self.restore_clicked)
        self.stop_button = QPushButton("Stop Server")
        self.stop_button.clicked.connect(self.stop_clicked)
        theme.mark_primary(self.stop_button, self.restore_button)
        buttons.addWidget(self.count, 1)
        buttons.addWidget(self.restore_button)
        buttons.addWidget(self.stop_button)
        layout.addLayout(buttons)
        self._timer = QTimer(self)
        self._timer.setInterval(500)
        self._timer.timeout.connect(self._tick)
        self.resize(520, 300)

    def running(self):
        return self._ends_at is not None

    def show_running(self, config, adapter_name):
        self._ends_at = time.monotonic() + config.minutes * 60
        self.details.setText(f"{adapter_name}: handing out {config.first} to {config.last}, from {config.server}")
        self.stop_button.show()
        self.stop_button.setEnabled(True)
        self.restore_button.hide()
        self.set_leases([], (), False)
        self._tick()
        self._timer.start()
        self.showNormal()
        self.raise_()

    def show_stopped(self, text, color="muted", can_restore=False):
        self._ends_at = None
        self._timer.stop()
        self._set_state(text, color)
        self.stop_button.hide()
        self.restore_button.setVisible(can_restore)

    def _set_state(self, text, color):
        self._color = color
        self.state.setText(text)
        self._paint()

    def _paint(self):
        colors = theme.colors()
        self.state.setStyleSheet(f"color: {colors[self._color]}; font-weight: 600; font-size: 11pt;")
        self.warning.setStyleSheet(f"color: {colors['warning']}; font-weight: 600;")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "_timer"):
            self._paint()

    def _tick(self):
        left = max(0, round(self._ends_at - time.monotonic()))
        self._set_state(f"● Running. Stops by itself in {left // 60}:{left % 60:02}", "online")

    def set_leases(self, leases, others, full):
        self.table.setRowCount(len(leases))
        for row, lease in enumerate(leases):
            vendor = self._get_vendor(lease.mac)
            device = lease.name or vendor
            given = datetime.fromtimestamp(lease.given_at).strftime("%H:%M:%S")
            for column, text in enumerate((lease.ip, device, lease.mac, given)):
                item = QTableWidgetItem(text)
                item.setToolTip(f"{device} ({vendor})" if column == 1 else text)
                if column in (0, 2):
                    item.setFont(self._mono_font)
                self.table.setItem(row, column, item)
        self.count.setText(f"{len(leases)} device{'' if len(leases) == 1 else 's'} given an address"
                           if leases else "No device has asked for an address yet")
        warnings = []
        if others:
            warnings.append(f"Another DHCP server is active on this network: {', '.join(sorted(others))}. "
                            "Stop this one unless you are sure.")
        if full:
            warnings.append("The pool is full: at least one device was turned away.")
        self.warning.setText(" ".join(warnings))
        self.warning.setVisible(bool(warnings))

    def closeEvent(self, event):
        if not self.running():
            super().closeEvent(event)
            return
        event.ignore()
        if QMessageBox.question(self, "Temporary DHCP Server", "Stop the DHCP server?") == \
                QMessageBox.StandardButton.Yes:
            self.stop_clicked.emit()


class DhcpServerTool(RunTool):
    """Checks the network, asks, changes this PC's address if wanted, then serves. Each of these
    stages is a job of its own, as the questions have to come from the GUI thread."""

    def __init__(self, mono_font, show_message, settings, get_adapters, get_vendor, run_elevated, on_ip_changed):
        """get_adapters() -> names of the likely adapters. run_elevated(commands, title) -> the process showing
        the administrator prompt, or False. on_ip_changed() is called after this PC's address was changed."""
        super().__init__("Start DHCP Server", show_message)
        self._settings = settings
        self._get_adapters = get_adapters
        self._run_elevated = run_elevated
        self._on_ip_changed = on_ip_changed
        self._stage = ""  # "check", "address", "serve" or "restore" while busy
        self._found = {}  # what the jobs reported
        self._config = None
        self._served = False
        self._message_color = None

        self.adapter_combo = NoWheelComboBox()
        self.adapter_combo.setMinimumHeight(30)
        self.edits = {
            key: QLineEdit(settings.value(f"dhcp_server_{key}", value, type=str)) for key, value in DEFAULTS.items()
        }
        for edit in self.edits.values():
            edit.setMinimumHeight(30)
        self.edits["server"].setToolTip("The address this PC uses while it is the DHCP server")
        self.minutes = QSpinBox()
        self.minutes.setMinimumHeight(30)
        self.minutes.setRange(1, dhcp_server.MAX_MINUTES)
        self.minutes.setSuffix(" min")
        self.minutes.setValue(settings.value("dhcp_server_minutes", dhcp_server.MAX_MINUTES, type=int))
        self.minutes.setToolTip(f"The server stops by itself after this long, {dhcp_server.MAX_MINUTES} minutes at most")

        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.setVerticalSpacing(8)
        grid.addWidget(QLabel("Adapter"), 0, 0)
        grid.addWidget(self.adapter_combo, 0, 1, 1, 3)
        for row, (label, left, middle, right) in enumerate((
            ("This PC's IP", self.edits["server"], "Mask", self.edits["mask"]),
            ("Pool", self.edits["first"], "to", self.edits["last"]),
        ), start=1):
            grid.addWidget(QLabel(label), row, 0)
            grid.addWidget(left, row, 1)
            grid.addWidget(QLabel(middle), row, 2, Qt.AlignmentFlag.AlignCenter)
            grid.addWidget(right, row, 3)
        grid.addWidget(QLabel("Stop after"), 3, 0)
        grid.addWidget(self.minutes, 3, 1)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        self.body.addLayout(grid)
        self.body.addLayout(self.controls)

        self.caution = QLabel("⚠ Only for a network without a DHCP server. A second one gives devices clashing or "
                              "wrong addresses, and can take them offline.")
        self.message = QLabel("Hands out IP addresses only: no gateway, DNS or internet access.")
        self.message.setObjectName("mutedLabel")
        for label in (self.caution, self.message):
            label.setWordWrap(True)
            self.body.addWidget(label)
        self.restore_button = QPushButton("Put This PC's IP Back")
        self.restore_button.setMinimumHeight(30)
        self.restore_button.clicked.connect(self.restore)
        self.body.addWidget(self.restore_button, 0, Qt.AlignmentFlag.AlignLeft)
        self.body.addStretch(1)

        self.status = StatusWindow(mono_font, get_vendor)
        self.status.stop_clicked.connect(self.stop)
        self.status.restore_clicked.connect(self.restore)
        self._paint()
        self._show_restore()
        if self._record():
            self.set_message("This PC still has the IP address it was given for the DHCP server.", "warning")

    # -- display ---------------------------------------------------------------

    def set_message(self, text, color=None):
        self._message_color = color
        self.message.setText(text)
        self._paint()

    def _paint(self):
        colors, color = theme.colors(), self._message_color
        self.caution.setStyleSheet(f"color: {colors['warning']}; font-weight: 600;")
        self.message.setStyleSheet(f"color: {colors[color]}; font-weight: 600;" if color else "")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "status"):
            self._paint()

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self._fill_adapters()

    def _fill_adapters(self):
        try:
            found = [adapter for adapter in npcap.adapters() if adapter.connected and adapter.mac]
        except npcap.NpcapError:
            found = []
        likely = self._get_adapters()
        found.sort(key=lambda adapter: (adapter.name not in likely, adapter.name))
        chosen = self.adapter_combo.currentData()
        self.adapter_combo.clear()
        for adapter in found:
            address = str(adapter.addresses[0].ip) if adapter.addresses else "no IP address"
            self.adapter_combo.addItem(f"{adapter.name}  ({address})", adapter.guid)
        self.adapter_combo.setCurrentIndex(max(0, self.adapter_combo.findData(chosen)) if found else -1)

    # -- remembering this PC's own settings --------------------------------------

    def _record(self):
        """{guid, name, address, dhcp} to undo, or None. Kept in settings.ini in case the app is closed first."""
        try:
            record = json.loads(self._settings.value(RESTORE_KEY, "", type=str))
            ipaddress.IPv4Address(record["address"])  # it ends up in an administrator command
            return record if {"guid", "name", "dhcp"} <= set(record) else None
        except (ValueError, TypeError, KeyError):
            return None

    def _set_record(self, record):
        if record:
            self._settings.setValue(RESTORE_KEY, json.dumps(record))
        else:
            self._settings.remove(RESTORE_KEY)
        self._settings.sync()
        self._show_restore()

    def _show_restore(self):
        self.restore_button.setVisible(self._record() is not None and not self.busy())

    # -- starting ----------------------------------------------------------------

    def stop(self):
        if self.busy():
            self.run_button.setEnabled(False)
            self.status.stop_button.setEnabled(False)
            self._worker.request_stop()

    def _lock(self, locked):
        for widget in (self.adapter_combo, self.minutes, *self.edits.values()):
            widget.setEnabled(not locked)

    def _run(self, stage, job):
        self._stage = stage
        self._lock(True)
        self.run_job(job)
        self._show_restore()

    def start(self):
        if not npcap.npcap_ready():
            self.set_message("This needs Npcap, which is free from npcap.com. If it is installed, it may only allow "
                             "administrators.", "error")
            return
        guid = self.adapter_combo.currentData()
        if not guid:
            self._fill_adapters()
            self.set_message("No connected network adapter found.", "error")
            return
        if self._record():
            self.set_message("Put this PC's IP back first: it still has the address from last time.", "warning")
            return
        try:
            config = dhcp_server.make_config(*(self.edits[key].text() for key in DEFAULTS), self.minutes.value())
        except ValueError as exc:
            self.set_message(str(exc), "error")
            return
        for key, edit in self.edits.items():
            self._settings.setValue(f"dhcp_server_{key}", edit.text().strip())
        self._settings.setValue("dhcp_server_minutes", config.minutes)
        self._config, self._found = config, {}
        self.set_message("Checking for other DHCP servers, and for addresses already in use…")

        def job(worker):
            adapter, dhcp = adapter_state(guid)
            servers = set()
            errors = dhcp_discovery.find_servers(
                [adapter.name], lambda _name, offer: servers.add(offer.server), worker.stopped
            )
            if errors:
                raise npcap.NpcapError("; ".join(errors))
            answers = npcap.arp_answers(
                adapter, adapter.source_ip(config.network) or "0.0.0.0",
                {*dhcp_server.pool_ips(config), str(config.server)}, stopped=worker.stopped,
            )
            own = adapter.mac.hex(":").upper()
            in_use = {ip: macs - {own} for ip, macs in answers.items() if macs - {own}}
            worker.item.emit({"adapter": adapter, "dhcp": dhcp, "servers": servers, "in_use": in_use})

        self._run("check", job)

    def _ask(self, title, text, buttons, icon):
        """Returns the index of the button pressed. The last one is Cancel, and the default."""
        box = QMessageBox(icon, title, text, parent=self.window())
        role = QMessageBox.ButtonRole
        added = [box.addButton(label, role.AcceptRole) for label in buttons[:-1]]
        added.append(box.addButton(buttons[-1], role.RejectRole))
        box.setDefaultButton(added[-1])
        box.setEscapeButton(added[-1])
        box.exec()
        return added.index(box.clickedButton())

    def _confirm_start(self):
        config, servers = self._config, self._found["servers"]
        if servers:
            return self._ask(
                "This network already has a DHCP server",
                f"A DHCP server is already running on this network: {', '.join(sorted(servers))}\n\n"
                "Starting a second one WILL cause problems. Devices can get clashing addresses, or lose their internet "
                "connection because this server gives them no gateway. That can last up to an hour after it stops.\n\n"
                "Only continue if you know exactly why you need this.",
                ["Start Anyway", "Cancel"], QMessageBox.Icon.Critical) == 0
        return self._ask(
            "Start a DHCP server?",
            "No other DHCP server answered, but that doesn't prove there is none.\n\n"
            "Running this on a network that already has one, such as any normal home or office network with a router, "
            "causes clashing addresses and can take devices offline.\n\n"
            f"It will hand out {config.first} to {config.last} on {self._found['adapter'].name}, and stop after "
            f"{config.minutes} minute{'' if config.minutes == 1 else 's'}.",
            ["Start Server", "Cancel"], QMessageBox.Icon.Warning) == 0

    def _checked(self):
        """The network was checked: ask, then go on."""
        config, adapter, dhcp = self._config, self._found["adapter"], self._found["dhcp"]
        address = str(config.server)
        clash = self._found["in_use"].get(address)
        if clash:
            self.set_message(f"{address} is already used by another device ({', '.join(sorted(clash))}). "
                             "Choose another address for this PC.", "error")
            return
        if not self._confirm_start():
            self.set_message("Not started.")
            return
        if _has_address(adapter, address) and not dhcp:
            self._serve(config)
            return

        current = ", ".join(str(own.ip) for own in adapter.addresses) or "none"
        effect = ("Until it is put back, this PC may have no internet through this adapter." if dhcp else
                  "It is added next to the fixed address this PC already has.")
        keep = ["Keep Current IP"] if adapter.addresses else []
        answer = self._ask(
            "Change this PC's IP address?",
            f"This PC's address on {adapter.name} is {current}{' (automatic)' if dhcp else ''}.\n\n"
            f"Give it the static address {address}? Without an address in the same range as the pool, this PC can't "
            f"reach the devices it gives addresses to. {effect}\n\n"
            "Windows will ask for administrator approval, now and when it is put back.",
            ["Use Static IP", *keep, "Cancel"], QMessageBox.Icon.Question)
        if answer == 0:
            self._change_address(adapter, dhcp)
        elif keep and answer == 1:
            self._serve(replace(config, server=ipaddress.IPv4Address(adapter.source_ip(config.network))))
        else:
            self.set_message("Not started.")

    def _change_address(self, adapter, dhcp):
        config = self._config
        self._set_record({"guid": adapter.guid, "name": adapter.name, "address": str(config.server), "dhcp": dhcp})
        process = self._run_elevated([set_address_command(adapter.index, config, dhcp)], "Change IP Address")
        if not process:
            self._set_record(None)
            self.set_message("Not started: the administrator prompt could not be opened.", "error")
            return
        self.set_message("Approve the administrator prompt to change this PC's IP address…")

        def ready():
            now, uses_dhcp = adapter_state(adapter.guid)
            return _has_address(now, str(config.server)) and not uses_dhcp

        def job(worker):
            changed = _wait_for(process, ready, worker.stopped)
            worker.item.emit({"changed": changed, "refused": bool(process.returncode)})

        self._run("address", job)

    def _serve(self, config):
        self._config, self._served = config, False
        guid, in_use = self._found["adapter"].guid, self._found["in_use"]

        def job(worker):
            adapter = npcap.find_adapter(guid)
            server = dhcp_server.Server(config, adapter.mac, in_use)
            server.run(adapter, lambda: worker.item.emit(
                {"leases": server.leases(), "others": set(server.others), "full": server.full}
            ), worker.stopped)

        self.set_message("Starting…")
        self._run("serve", job)

    # -- putting this PC's address back ------------------------------------------

    def restore(self):
        record = self._record()
        if not record or self.busy():
            return
        self._found = {}
        try:
            adapter = npcap.find_adapter(record["guid"])
        except npcap.NpcapError:
            self.set_message(f"{record['name']} isn't there now. Connect it, then try again.", "error")
            return
        process = self._run_elevated([restore_command(adapter.index, record)], "Put IP Address Back")
        if not process:
            self.set_message("The administrator prompt could not be opened.", "error")
            return
        self.set_message("Approve the administrator prompt to put this PC's IP address back…")
        self.status.restore_button.setEnabled(False)

        def ready():
            now, uses_dhcp = adapter_state(record["guid"])
            return uses_dhcp if record["dhcp"] else not _has_address(now, record["address"])

        self._run("restore", lambda worker: worker.item.emit({"restored": _wait_for(process, ready, worker.stopped)}))

    # -- what the thread reports -------------------------------------------------

    def on_item(self, item):
        if "leases" not in item:
            self._found.update(item)
            return
        if not self._served:
            self._served = True
            self.set_message("Running. The window on top shows the devices.", "online")
            self.status.show_running(self._config, self._found["adapter"].name)
        self.status.set_leases(item["leases"], item["others"], item["full"])

    def on_done(self, error, stopped):
        stage, self._stage = self._stage, ""
        self._lock(False)
        self._show_restore()
        self._fill_adapters()
        if stage == "check":
            if error:
                self.set_message(f"Not started: {error}", "error")
            elif stopped:
                self.set_message("Not started.")
            else:
                self._checked()
        elif stage == "address":
            if self._found.get("changed") and not stopped:
                self._on_ip_changed()
                self._serve(self._config)
            elif self._found.get("refused"):
                self._set_record(None)  # nothing was changed
                self.set_message("Not started: the IP address change wasn't approved.")
            else:
                # It may still be applied later, so the way back is kept.
                self.set_message("Not started: this PC's IP address didn't change in time. Put it back, then try "
                                 "again.", "error")
        elif stage == "serve":
            self._server_ended(error, stopped)
        elif stage == "restore":
            self.status.restore_button.setEnabled(True)
            if self._found.get("restored"):
                self._set_record(None)
                self.set_message("This PC's IP address is back as it was.")
                self.status.close()
                self._fill_adapters()
                self._on_ip_changed()
            else:
                self.set_message("This PC's IP address wasn't put back. Try again, or use the IP Settings tab.", "error")

    def _server_ended(self, error, stopped):
        text, color = ("Stopped.", "muted") if stopped else ("Stopped: the time is up.", "warning")
        if error:
            text, color = f"Stopped: {error}", "error"
        changed = self._record() is not None
        if changed:
            text += " This PC still has its temporary IP address."
        self.set_message(text, None if color == "muted" else color)
        if self._served:
            self.status.show_stopped(text, color, changed)

    def shutdown(self):
        """The app is closing."""
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
        self.status.show_stopped("")
        self.status.close()
        record = self._record()
        if not record or self._stage == "restore":
            return
        answer = QMessageBox.question(
            self.window(), "Temporary DHCP Server",
            f"This PC still has the IP address {record['address']} from the DHCP server.\n\nPut its own settings back "
            "now? Windows will ask for administrator approval. Otherwise you can do it here next time.",
        )
        if answer == QMessageBox.StandardButton.Yes:
            try:
                index = npcap.find_adapter(record["guid"]).index
            except npcap.NpcapError:
                return
            # The record stays, as nothing is left running to see whether it was approved.
            self._run_elevated([restore_command(index, record)], "Put IP Address Back")
