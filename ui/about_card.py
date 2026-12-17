"""About section of the Settings tab: version, licence, source code and third-party software."""

import os
import platform

from PyQt6.QtCore import PYQT_VERSION_STR, QT_VERSION_STR, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import (
    QDialog,
    QDialogButtonBox,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

import app_paths
import updater
from version import APP_VERSION

SOURCE_URL = f"https://github.com/{updater.UPDATE_REPO}"

# (name, licence, note) of what the app is built on, or uses.
THIRD_PARTY = (
    ("Python", "PSF License", ""),
    ("Qt 6", "LGPL-3.0", ""),
    ("PyQt6", "GPL-3.0", ""),
    ("paramiko", "LGPL-2.1", "SSH to UniFi devices"),
    ("cryptography", "Apache-2.0 or BSD-3-Clause", ""),
    ("matplotlib", "PSF-based matplotlib licence", "graphs and site reports"),
    ("NumPy", "BSD-3-Clause", ""),
    ("netifaces2", "MIT", ""),
    ("IEEE OUI list", "IEEE public registry", "device makers from MAC addresses"),
    ("Npcap", "Npcap licence", "not included: installed separately from npcap.com"),
    ("Cloudflare speed test", "online service", "speed.cloudflare.com, used by the speed test"),
)


def licence_path():
    """The GPL text: bundled in extras by the build, at the top of the source otherwise."""
    for path in (os.path.join(app_paths.EXTRAS_DIR, "LICENSE"), os.path.join(app_paths.APP_ROOT, "LICENSE")):
        if os.path.exists(path):
            return path
    return None


def about_html():
    rows = "".join(
        f"<tr><td>{name}</td><td>&nbsp;&nbsp;{licence}</td><td>&nbsp;&nbsp;{note}</td></tr>"
        for name, licence, note in THIRD_PARTY
    )
    return (
        f"<p><b>Network Toolkit {APP_VERSION}</b><br>"
        f"Python {platform.python_version()}, Qt {QT_VERSION_STR}, PyQt {PYQT_VERSION_STR}</p>"
        "<p>Free software under the GNU General Public License v3, with no warranty. "
        f"Source code: <a href='{SOURCE_URL}'>{SOURCE_URL}</a></p>"
        f"<p><b>Third-party software</b></p><table>{rows}</table>"
        "<p>With the libraries these use (BSD, MIT and Apache licences). Not affiliated with or endorsed by "
        "the makers of the devices it works with.</p>"
    )


class LicenceDialog(QDialog):
    def __init__(self, parent, text):
        super().__init__(parent)
        self.setWindowTitle("Licence")
        self.resize(640, 560)
        layout = QVBoxLayout(self)
        view = QPlainTextEdit(text)
        view.setReadOnly(True)
        layout.addWidget(view)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)


class AboutCard(QWidget):
    notice_requested = pyqtSignal()

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        text = QLabel(about_html())
        text.setTextFormat(Qt.TextFormat.RichText)
        text.setWordWrap(True)
        text.setOpenExternalLinks(True)
        text.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        layout.addWidget(text)

        buttons = QHBoxLayout()
        for label, slot in (
            ("View Licence", self._show_licence),
            ("Open Data Folder", self._open_data_folder),
            ("Show Safety Notice", self.notice_requested.emit),
        ):
            button = QPushButton(label)
            button.setMinimumHeight(30)
            button.clicked.connect(slot)
            buttons.addWidget(button)
        buttons.addStretch(1)
        layout.addLayout(buttons)

    def _show_licence(self):
        path = licence_path()
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except (OSError, TypeError):
            QMessageBox.information(self, "Licence", f"The licence file is missing. It is at {SOURCE_URL}.")
            return
        LicenceDialog(self, text).exec()

    def _open_data_folder(self):
        os.makedirs(app_paths.RUNTIME_DIR, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(app_paths.RUNTIME_DIR))
