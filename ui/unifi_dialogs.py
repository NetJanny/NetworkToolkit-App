"""Dialogs for the UniFi tab. Nothing is sent until the action button is pressed."""

from PyQt6.QtWidgets import QCheckBox, QLineEdit

from ui.cctv_dialogs import ActionDialog


class UnifiLoginDialog(ActionDialog):
    NOUN = "device"

    def __init__(self, parent, title, devices, action, login, note=""):
        super().__init__(parent, title, devices, action)
        if note:
            self.add_note(note)
        self.add_login(login)
        show = QCheckBox("Show")
        show.toggled.connect(lambda shown: self.password_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if shown else QLineEdit.EchoMode.Password
        ))
        self.form.addRow("", show)
        self.add_options()
        self.finish_layout()

    def add_options(self):
        pass

    def problem(self):
        return self.login_problem()


class AdoptDialog(UnifiLoginDialog):
    def __init__(self, parent, devices, login, inform_url):
        count = len(devices)
        super().__init__(
            parent, "Adopt UniFi Devices", devices, f"Adopt {count} Devices" if count > 1 else "Adopt", login,
            f"Registers {'these devices' if count > 1 else 'this device'} with:\n{inform_url}\n\n"
            "New devices use the factory login, ubnt / ubnt (ui / ui is tried as well). A device that has been "
            "adopted before needs its controller's device SSH login, or a factory reset.",
        )

    def add_options(self):
        self.move_check = QCheckBox("Also move devices that are connected to another controller")
        self.form.addRow("", self.move_check)
