"""Updates section of the Settings tab, and the once-a-day check behind it."""

import time

from PyQt6.QtCore import QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import QCheckBox, QHBoxLayout, QLabel, QMessageBox, QProgressBar, QPushButton, QVBoxLayout, QWidget

import updater
from scanner_workers import threads_running
from ui import theme
from version import APP_VERSION

DAY = 24 * 60 * 60
STARTUP_DELAY_MS = 5000


class UpdatesCard(QWidget):
    update_found = pyqtSignal(str)    # version, from the automatic check only
    close_requested = pyqtSignal()

    def __init__(self, settings):
        super().__init__()
        self._settings = settings
        self._release = None
        self._quiet = False
        self._mode = updater.install_mode()
        self._updater = updater.Updater(self)
        self._updater.checked.connect(self._checked)
        self._updater.progress.connect(self._show_progress)
        self._updater.downloaded.connect(self._downloaded)
        self._updater.setup_running.connect(self.close_requested)
        self._updater.failed.connect(self._failed)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.status = QLabel(f"Version {APP_VERSION}")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        buttons = QHBoxLayout()
        self.check_button = QPushButton("Check for Updates")
        self.check_button.setMinimumHeight(30)
        self.check_button.clicked.connect(self.check)
        self.install_button = QPushButton()
        self.install_button.setMinimumHeight(30)
        self.install_button.setVisible(False)
        self.install_button.clicked.connect(self._install_clicked)
        theme.mark_primary(self.install_button)
        self.notes_button = QPushButton("What's New")
        self.notes_button.setMinimumHeight(30)
        self.notes_button.setVisible(False)
        self.notes_button.clicked.connect(self._open_releases)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setMinimumHeight(30)
        self.cancel_button.setVisible(False)
        self.cancel_button.clicked.connect(self._cancel)
        for button in (self.check_button, self.install_button, self.notes_button, self.cancel_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)

        self.auto_checkbox = QCheckBox("Check automatically once a day")
        self.auto_checkbox.setChecked(settings.value("auto_update_check", True, type=bool))
        self.auto_checkbox.toggled.connect(lambda on: settings.setValue("auto_update_check", bool(on)))
        layout.addWidget(self.auto_checkbox)

        self._report_last_update()
        self._startup_timer = QTimer(self)
        self._startup_timer.setSingleShot(True)
        self._startup_timer.timeout.connect(self._daily_check)
        self._startup_timer.start(STARTUP_DELAY_MS)

    def shutdown(self):
        self._startup_timer.stop()
        self._updater.shutdown()

    def _report_last_update(self):
        wanted = self._settings.value("pending_update", "", type=str)
        if not wanted:
            return
        self._settings.remove("pending_update")
        if wanted == APP_VERSION:
            self.status.setText(f"Updated to version {APP_VERSION}.")
            updater.clear_downloads()
        else:
            self.status.setText(f"Version {APP_VERSION}. The update to {wanted} didn't finish.")

    # -- checking ------------------------------------------------------------------

    def _daily_check(self):
        # Source runs are for development, so they only check when asked.
        if not updater.app_paths.FROZEN or not self.auto_checkbox.isChecked() or not self.check_button.isEnabled():
            return
        age = time.time() - self._settings.value("last_update_check", 0.0, type=float)
        if 0 <= age < DAY:
            return
        self._start_check(quiet=True)

    def check(self):
        self._start_check(quiet=False)

    def _start_check(self, quiet):
        self._quiet = quiet
        self.check_button.setEnabled(False)
        if not quiet:
            self.status.setText("Checking for updates...")
        self._updater.check()

    def _checked(self, release):
        quiet, self._quiet = self._quiet, False
        self._settings.setValue("last_update_check", time.time())
        self.check_button.setEnabled(True)
        self._release = release
        self._show_offer(release is not None)
        if release is None:
            if not quiet:
                self.status.setText(f"Version {APP_VERSION} is the latest version.")
            return
        self.status.setText(f"Version {release.version} is available. You have {APP_VERSION}.")
        if quiet:
            self.update_found.emit(release.version)

    def _show_offer(self, visible):
        if self._mode in ("user", "all"):
            text = "Download and Install"
            if self._release is not None:
                text += f" ({self._release.size / 1_000_000:.0f} MB)"
        else:
            text = "Open Download Page"
        self.install_button.setText(text)
        self.check_button.setVisible(not visible)  # there isn't room for all three
        self.install_button.setVisible(visible)
        self.notes_button.setVisible(visible and self._mode in ("user", "all"))

    def _failed(self, message):
        quiet, self._quiet = self._quiet, False
        self._settings.remove("pending_update")
        self._set_busy(False)
        if not quiet:  # being offline at startup isn't worth mentioning
            self.status.setText(message)

    # -- installing ----------------------------------------------------------------

    def _open_releases(self):
        QDesktopServices.openUrl(QUrl(updater.RELEASES_PAGE))

    def _install_clicked(self):
        if self._mode == "other":
            QMessageBox.information(
                self, "Update",
                "Network Toolkit is running as a different Windows account from the one it was installed for.\n\n"
                "Close it, open it normally (not as administrator) and update from there.",
            )
        elif self._mode is None:
            self._open_releases()
        else:
            self._set_busy(True)
            self.status.setText(f"Downloading version {self._release.version}...")
            self._updater.download(self._release)

    def _set_busy(self, busy):
        self.check_button.setEnabled(not busy)
        self.progress.setValue(0)
        self.progress.setVisible(busy)
        self.cancel_button.setVisible(busy)
        self._show_offer(not busy and self._release is not None)

    def _show_progress(self, percent):
        self.progress.setValue(percent)

    def _cancel(self):
        self._updater.cancel()
        self._set_busy(False)
        self.status.setText("Update cancelled.")

    def _downloaded(self, path):
        version = self._release.version
        self._set_busy(False)
        text = f"Version {version} is ready. Network Toolkit will close, update and open again."
        if threads_running():
            text += "\n\nSomething is still running, such as a scan, a camera change or the ping monitor. " \
                    "Updating now will stop it."
        box = QMessageBox(QMessageBox.Icon.Question, "Install Update", text, parent=self)
        install = box.addButton("Install Now", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Later", QMessageBox.ButtonRole.RejectRole)
        box.exec()
        if box.clickedButton() is not install:
            updater.clear_downloads()
            self.status.setText(f"Version {version} is available. You have {APP_VERSION}.")
            return
        self.check_button.setEnabled(False)
        self._show_offer(False)
        self.status.setText("Starting the update...")
        self._settings.setValue("pending_update", version)
        self._settings.sync()
        self._updater.install(path, self._mode)
