"""Dialogs for the CCTV tab's set-up actions. Nothing is sent until the action button is pressed."""

import ipaddress
import re

from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from cctv.actions import ADMIN, AddressCheckWorker, CctvActionWorker
from cctv.brand_setup import password_problem
from cctv.models import DAHUA, UNIVIEW
from scanner_workers import retain_thread
from ui import theme


def device_label(device):
    return f"{device.name or device.model or device.brand}  ({device.ip or device.mac})"


def _password_edit(placeholder=""):
    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.EchoMode.Password)
    edit.setPlaceholderText(placeholder)
    return edit


def _table(headers):
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
    table.setFocusPolicy(Qt.FocusPolicy.NoFocus)
    table.setShowGrid(False)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def _colored(item, name):
    item.setForeground(QColor(theme.colors()[name]))
    return item


class ActionDialog(QDialog):
    """A form with a message line and one action button, enabled once problem() is ''."""

    NOUN = "camera"

    def __init__(self, parent, title, devices, action, width=460):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(width)
        self.devices = devices
        self.layout_ = QVBoxLayout(self)
        self.layout_.setSpacing(10)
        names = "\n".join(device_label(device) for device in devices[:6])
        if len(devices) > 6:
            names += f"\n…and {len(devices) - 6} more"
        if names:
            self.layout_.addWidget(QLabel(names))
        self.form = QFormLayout()
        self.layout_.addLayout(self.form)

        self.message = QLabel()
        self.message.setObjectName("mutedLabel")
        self.message.setWordWrap(True)
        self.buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        self.action_button = self.buttons.addButton(action, QDialogButtonBox.ButtonRole.AcceptRole)
        theme.mark_primary(self.action_button)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)

    def finish_layout(self):
        self.layout_.addWidget(self.message)
        self.layout_.addWidget(self.buttons)
        for edit in self.findChildren(QLineEdit):
            edit.textChanged.connect(self.refresh)
        self.refresh()

    def add_note(self, text):
        note = QLabel(text)
        note.setWordWrap(True)
        self.layout_.addWidget(note)

    def add_login(self, login):
        self.user_edit = QLineEdit(login[0])
        self.password_edit = _password_edit(f"The {self.NOUN}'s current password")
        self.password_edit.setText(login[1])
        self.form.addRow("User name:", self.user_edit)
        self.form.addRow("Password:", self.password_edit)

    def add_new_password(self, default=""):
        self.new_edit = _password_edit(f"{9 if any(d.brand == UNIVIEW for d in self.devices) else 8} to 32 characters")
        self.repeat_edit = _password_edit()
        self.new_edit.setText(default)
        self.repeat_edit.setText(default)
        show = QCheckBox("Show")
        show.toggled.connect(self._show_new_password)
        self.form.addRow("New password:", self.new_edit)
        self.form.addRow("Repeat it:", self.repeat_edit)
        self.form.addRow("", show)

    def _show_new_password(self, shown):
        mode = QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        self.new_edit.setEchoMode(mode)
        self.repeat_edit.setEchoMode(mode)

    def login(self):
        return self.user_edit.text().strip(), self.password_edit.text()

    def login_problem(self):
        user, password = self.login()
        if not re.fullmatch(r"[\w.@\-]+", user) or not password:
            return f"Enter the {self.NOUN}'s user name and password."
        return ""

    def new_password_problem(self):
        new, repeat = self.new_edit.text(), self.repeat_edit.text()
        if not new:
            return "Choose a new password."
        return password_problem(new, self.devices) or ("" if new == repeat else "The two passwords don't match yet.")

    def problem(self):
        return ""

    def refresh(self, *_args):
        problem = self.problem()
        self.message.setText(problem)
        self.action_button.setEnabled(not problem)

    def accept(self):
        if not self.problem():
            super().accept()


class InitialiseDialog(ActionDialog):
    def __init__(self, parent, devices, default_password=""):
        count = len(devices)
        super().__init__(parent, "Set Up Camera", devices, f"Set Up {count} Cameras" if count > 1 else "Set Up Camera")
        self.add_note(
            f"Sets the first password for the '{ADMIN}' account. "
            + ("All of these cameras get the same password. " if count > 1 else "")
            + "Write it down: a lost password can only be cleared with a factory reset."
            + ("\nCloud access and online update checks are left off on Dahua cameras."
               if any(d.brand == DAHUA for d in devices) else "")
        )
        self.add_new_password(default_password)
        if default_password:
            self.add_note("Filled in with your default password. Tick Show to check it.")
        self.finish_layout()

    def problem(self):
        return self.new_password_problem()


class LoginDialog(ActionDialog):
    """Just a login, for jobs with nothing else to choose."""

    def __init__(self, parent, title, devices, action, login, note=""):
        super().__init__(parent, title, devices, action)
        if note:
            self.add_note(note)
        self.add_login(login)
        self.finish_layout()

    def problem(self):
        return self.login_problem()


class PasswordDialog(ActionDialog):
    def __init__(self, parent, devices, login):
        super().__init__(parent, "Change Password", devices, "Change Password")
        self.add_note("Recorders and other software that use this account will need the new password.")
        self.add_login(login)
        self.add_new_password()
        self.finish_layout()

    def problem(self):
        return self.login_problem() or self.new_password_problem()


class ResetDialog(ActionDialog):
    def __init__(self, parent, devices, login):
        count = len(devices)
        super().__init__(parent, "Factory Reset", devices, f"Reset {count} Cameras" if count > 1 else "Reset Camera")
        self.scope_combo = QComboBox()
        self.scope_combo.addItem("Settings only: keep IP address and passwords", False)
        self.scope_combo.addItem("Everything, as new", True)
        self.scope_combo.currentIndexChanged.connect(self._scope_changed)
        self.form.addRow("Reset:", self.scope_combo)
        self.add_login(login)
        self.scope_note = QLabel()
        self.scope_note.setWordWrap(True)
        self.layout_.addWidget(self.scope_note)
        self.confirm_check = QCheckBox("I understand that this can't be undone")
        self.confirm_check.toggled.connect(self.refresh)
        self.layout_.addWidget(self.confirm_check)
        self.finish_layout()
        self._scope_changed()

    def everything(self):
        return bool(self.scope_combo.currentData())

    def _scope_changed(self, *_args):
        self.confirm_check.setChecked(False)  # agreed to the other choice, not this one
        self.scope_note.setText(
            "Erases every setting, including the IP address and all passwords. The camera goes back to its factory "
            "address or DHCP, may leave this network, and must be set up again."
            if self.everything() else
            "Picture, recording, detection, time and other settings go back to factory values."
        )
        self.refresh()

    def problem(self):
        return self.login_problem() or ("" if self.confirm_check.isChecked() else "Tick the box to confirm.")


class TimeDialog(ActionDialog):
    def __init__(self, parent, devices, login):
        super().__init__(parent, "Set Time", devices, "Set Time")
        self.add_note("Sets the clock from this PC. The camera's time zone setting is not changed.")
        self.add_login(login)
        self.ntp_edit = QLineEdit()
        self.ntp_edit.setPlaceholderText("Optional, e.g. 192.168.1.1 or pool.ntp.org")
        self.form.addRow("NTP server:", self.ntp_edit)
        self.finish_layout()

    def ntp_server(self):
        return self.ntp_edit.text().strip()

    def problem(self):
        server = self.ntp_server()
        if server and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]{0,62}", server):
            return "The NTP server must be an IP address or a name such as pool.ntp.org."
        return self.login_problem()


class NetworkDialog(ActionDialog):
    """New address for one camera, or a run of addresses for several, with a checked preview."""

    SPARE_ADDRESSES = 32  # looked at beyond the ones needed, to step over those in use

    def __init__(self, parent, devices, login, local_ip, local_network):
        count = len(devices)
        super().__init__(
            # No name list at the top: the preview table shows the cameras.
            parent, "Change IP Address", [], f"Change {count} Cameras" if count > 1 else "Change IP Address", 640
        )
        self.devices = devices
        self._local_ip = local_ip
        self._network = ipaddress.IPv4Network(local_network, strict=False) if local_network else None
        self._plan = {}
        self._used = {}
        self._candidate_ips = []
        self._checked = set()
        self._checking = False
        self._generation = 0

        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Fixed address", False)
        self.mode_combo.addItem("Automatic (DHCP)", True)
        self.ip_edit = QLineEdit()
        self.mask_edit = QLineEdit(str(self._network.netmask) if self._network else devices[0].mask)
        same_network = next((d.gateway for d in devices if self._in_network(d.gateway)), "")
        self.gateway_edit = QLineEdit(same_network)
        self.ip_edit.setPlaceholderText("e.g. 192.168.1.50")
        if count == 1 and self._in_network(devices[0].ip) and not devices[0].shared_with:
            self.ip_edit.setText(devices[0].ip)
        self.form.addRow("Type:", self.mode_combo)
        self.form.addRow("First address:" if count > 1 else "New address:", self.ip_edit)
        self.form.addRow("Subnet mask:", self.mask_edit)
        self.form.addRow("Gateway:", self.gateway_edit)
        self.add_login(login)

        self.preview = _table(["Camera", "Now", "New", "Check"])
        self.preview.setMinimumHeight(min(60 + 30 * count, 280))
        self.layout_.addWidget(self.preview, 1)
        self.duplicates_check = QCheckBox("Allow addresses that are already in use")
        self.duplicates_check.setToolTip(
            "Sets the address even if another device has it. Until one of them is changed, neither may be reachable."
        )
        self.duplicates_check.toggled.connect(self._duplicates_toggled)
        self.layout_.addWidget(self.duplicates_check)

        self._timer = QTimer(self, singleShot=True, interval=500)
        self._timer.timeout.connect(self._check_addresses)
        for edit in (self.ip_edit, self.mask_edit, self.gateway_edit):
            edit.textChanged.connect(self._address_edited)
        self.mode_combo.currentIndexChanged.connect(self._address_edited)
        self.finish_layout()
        self._address_edited()

    def set_gateway_default(self, gateway):
        if not self.gateway_edit.text() and self._in_network(gateway):
            self.gateway_edit.setText(gateway)

    def _in_network(self, ip):
        try:
            return bool(ip and self._network and ipaddress.IPv4Address(ip) in self._network)
        except ValueError:
            return False

    def _dhcp(self):
        return bool(self.mode_combo.currentData())

    def _address_problem(self):
        if self._dhcp():
            return ""
        try:
            network = ipaddress.IPv4Network(f"{self.ip_edit.text().strip()}/{self.mask_edit.text().strip()}", strict=False)
            first = ipaddress.IPv4Address(self.ip_edit.text().strip())
        except ValueError:
            return "Enter a valid address and subnet mask."
        if not first.is_private or first.is_loopback or first.is_link_local:
            return "Use a private address, such as 192.168.x.x or 10.x.x.x."
        if not 8 <= network.prefixlen <= 30 or first in (network.network_address, network.broadcast_address):
            return "That address can't be used with this subnet mask."
        gateway = self.gateway_edit.text().strip()
        try:
            if ipaddress.IPv4Address(gateway) not in network:
                return "The gateway must be in the same subnet as the new address."
        except ValueError:
            return "Enter the gateway (usually the router's address)."
        return ""

    def _address_edited(self, *_args):
        dhcp = self._dhcp()
        for edit in (self.ip_edit, self.mask_edit, self.gateway_edit):
            edit.setEnabled(not dhcp)
        self.duplicates_check.setEnabled(not dhcp)
        self._generation += 1
        self._plan = {}
        self._checking = not dhcp and not self._address_problem()
        if self._checking:
            self._timer.start()
        else:
            self._timer.stop()
        if dhcp:
            self._plan = {
                d.uid: {"ip": d.ip, "mask": d.mask or "255.255.255.0", "gateway": d.gateway or "0.0.0.0", "dhcp": True}
                for d in self.devices
            }
        self._show_plan()
        self.refresh()

    def _candidates(self):
        network = ipaddress.IPv4Network(f"{self.ip_edit.text().strip()}/{self.mask_edit.text().strip()}", strict=False)
        first = int(ipaddress.IPv4Address(self.ip_edit.text().strip()))
        wanted = 1 if len(self.devices) == 1 else len(self.devices) + self.SPARE_ADDRESSES
        last = min(first + wanted, int(network.broadcast_address))
        reserved = {self.gateway_edit.text().strip(), self._local_ip}
        return [ip for ip in (str(ipaddress.IPv4Address(n)) for n in range(first, last)) if ip not in reserved]

    def _check_addresses(self):
        generation = self._generation
        candidates = self._candidates()
        # ARP only reaches this PC's own subnet.
        local = [ip for ip in candidates if self._in_network(ip)]
        worker = AddressCheckWorker(local, self._local_ip)
        worker.checked.connect(lambda used: self._on_checked(generation, candidates, set(local), used))
        retain_thread(worker).start()

    def _on_checked(self, generation, candidates, checked, used):
        if generation != self._generation:
            return
        self._checking = False
        # Windows only sees one of the devices on a shared address, so that looks free to it.
        used = {**used, **{d.ip: "shared" for d in self.devices if d.shared_with}}
        self._used, self._checked, self._candidate_ips = used, checked, candidates
        self._assign_addresses()

    def allow_duplicates(self):
        return self.duplicates_check.isChecked()

    def _duplicates_toggled(self, _on):
        # While a check is running, its result will take the tick into account.
        if not self._dhcp() and not self._checking and not self._address_problem():
            self._assign_addresses()

    def _assign_addresses(self):
        self._plan = {}
        free = iter(self._candidate_ips)
        mask, gateway = self.mask_edit.text().strip(), self.gateway_edit.text().strip()
        for device in self.devices:
            # An address in use is only fine for the camera that already has it.
            ip = next((ip for ip in free if self.allow_duplicates() or self._owner(ip, device) is None), None)
            if ip is None:
                break
            self._plan[device.uid] = {"ip": ip, "mask": mask, "gateway": gateway, "dhcp": False}
        self._show_plan()
        self.refresh()

    def _owner(self, ip, device):
        """MAC address of another device using `ip` ("shared" if unknown), or None."""
        owner = self._used.get(ip, device.mac)
        return None if owner == device.mac else owner

    def _show_plan(self):
        self.preview.setRowCount(len(self.devices))
        for row, device in enumerate(self.devices):
            new = self._plan.get(device.uid)
            if self._checking:
                address, check, color = "…", "Checking…", "muted"
            elif new is None:
                address, check, color = "---", "No free address" if not self._address_problem() else "", "error"
            elif new["dhcp"]:
                address, check, color = "From DHCP", "Address chosen by your router", "muted"
            elif self._owner(new["ip"], device):
                owner = self._owner(new["ip"], device)
                address, color = new["ip"], "warning"
                check = "In use by more than one device" if owner == "shared" else f"In use by {owner}"
            elif new["ip"] in self._checked:
                address, check, color = new["ip"], "Already this camera's" if new["ip"] in self._used else "Free", "online"
            else:
                address, check, color = new["ip"], "Not checked: other subnet", "warning"
            name = device.name or device.model or device.mac
            for column, text in enumerate((name, device.ip or "---", address, check)):
                self.preview.setItem(row, column, QTableWidgetItem(text))
            _colored(self.preview.item(row, 3), color)

    def plan(self):
        return self._plan

    def problem(self):
        address_problem = self._address_problem()
        if address_problem:
            return address_problem
        if self._checking:
            return "Checking that the addresses are free…"
        if len(self._plan) < len(self.devices):
            if len(self.devices) == 1:
                if not self._candidate_ips:
                    return "That address belongs to the gateway or to this PC."
                return "That address is already in use by another device. Tick the box above to use it anyway."
            return "There aren't enough free addresses from that starting point."
        return self.login_problem()

    def refresh(self, *_args):
        super().refresh()
        new = next(iter(self._plan.values()), None)
        if not self.message.text() and new and not new["dhcp"] and not self._in_network(new["ip"]):
            self.message.setText("Note: this PC is on a different subnet, so it won't be able to open the camera there.")


class ProgressDialog(QDialog):
    """Runs a job and shows each camera's result. Closing it early skips cameras not yet started."""

    def __init__(self, parent, title, devices, job, local_ip, on_success=None, heading="Camera"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumSize(620, min(180 + 30 * len(devices), 460))
        self._devices = {device.uid: device for device in devices}
        self._rows = {device.uid: row for row, device in enumerate(devices)}
        self._on_success = on_success
        self._running = True
        self.any_success = False
        self.refused = []  # devices that refused the login

        layout = QVBoxLayout(self)
        self.table = _table([heading, "Result"])
        self.table.setWordWrap(True)
        self.table.setRowCount(len(devices))
        for row, device in enumerate(devices):
            self.table.setItem(row, 0, QTableWidgetItem(device_label(device)))
            self.table.setItem(row, 1, _colored(QTableWidgetItem("Waiting…"), "muted"))
        layout.addWidget(self.table, 1)
        self.close_button = QPushButton("Stop")
        self.close_button.clicked.connect(self.reject)
        layout.addWidget(self.close_button, 0, Qt.AlignmentFlag.AlignRight)

        self._worker = CctvActionWorker(devices, job, local_ip)
        self._worker.result.connect(self._on_result)
        self._worker.login_failed.connect(self._on_login_failed)
        self._worker.work_finished.connect(self._on_finished)
        retain_thread(self._worker).start()

    def _on_result(self, uid, worked, message):
        item = self.table.item(self._rows[uid], 1)
        item.setText(("✓ " if worked else "✗ ") + message)
        item.setToolTip(message)
        _colored(item, "online" if worked else "error")
        self.table.resizeRowToContents(self._rows[uid])
        if worked:
            self.any_success = True
            if self._on_success:
                self._on_success(self._devices[uid])

    def _on_login_failed(self, uid):
        self.refused.append(self._devices[uid])

    def _on_finished(self):
        self._running = False
        self.close_button.setText("Close")
        self.close_button.setEnabled(True)

    def reject(self):
        if self._running:
            # A change already sent can't be recalled, so wait to learn how it went.
            self._worker.request_stop()
            self.close_button.setText("Stopping…")
            self.close_button.setEnabled(False)
            return
        super().reject()
