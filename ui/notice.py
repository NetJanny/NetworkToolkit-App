"""The "Before you start" notice: which tools send traffic or change devices, and what's new.

Shown once on first start, and again after an update whose RELEASE_NOTES entry lists new tools.
Settings > About shows it on request.
"""

import html

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import QDialog, QDialogButtonBox, QLabel, QVBoxLayout

import updater

SETTING_KEY = "notice_seen"  # the app version whose notice was last read

# Per version, the major tools it added, as (name, where to find it). Add a row with tools to a
# release to show the notice again after updating to it; a row with no tools shows nothing.
RELEASE_NOTES = (
    ("1.7.0", ()),
)

# What can be noticed on a network, or changes something: (tool, where, what to know).
CAUTIONS = (
    ("Net Scan", "Net Scan tab",
     "an ARP sweep and port scan of the whole subnet. Security systems may report it as an attack."),
    ("Temporary DHCP Server", "Network Tools > Advanced",
     "hands out addresses. Never run it on a network that already has a DHCP server."),
    ("Loop test", "Live Network tab", "sends a test frame every two seconds."),
    ("Change IP Address", "beside Network Status",
     "changes this PC's address. A wrong one can clash with another device."),
    ("Camera setup", "CCTV tab",
     "changes cameras' passwords, IP addresses and time, restarts them and can factory reset them."),
    ("Adopt and restart", "UniFi tab", "registers UniFi devices with a controller and restarts them."),
)


def pending(seen, current):
    """(show, new_tools) for the version last acknowledged, `seen`, and the running one.

    Shown when it has never been acknowledged, or when a version after `seen`, up to `current`,
    added tools: new_tools lists those."""
    if not seen or updater.parse_version(seen) is None:
        return True, []
    seen_v, current_v = updater.parse_version(seen), updater.parse_version(current)
    new_tools = [
        tool for version, tools in RELEASE_NOTES
        if updater.parse_version(version) is not None and seen_v < updater.parse_version(version) <= current_v
        for tool in tools
    ]
    return bool(new_tools), new_tools


def notice_html(new_tools=()):
    def item(name, where, text):
        return f"<li><b>{html.escape(name)}</b> ({html.escape(where)}): {html.escape(text)}</li>"

    parts = []
    if new_tools:
        parts.append("<p><b>New in this version</b></p><ul>")
        parts += [f"<li><b>{html.escape(name)}</b>: {html.escape(where)}</li>" for name, where in new_tools]
        parts.append("</ul>")
    parts.append(
        "<p>Most of this app only listens or asks. These tools send traffic that can be noticed, or change "
        "devices:</p><ul>"
    )
    parts += [item(*caution) for caution in CAUTIONS]
    parts.append(
        "</ul><p>On a customer's network, or any network that isn't yours, <b>get permission first</b>, and "
        "tell their IT or security team before scanning.</p>"
    )
    return "".join(parts)


class NoticeDialog(QDialog):
    def __init__(self, parent=None, new_tools=()):
        super().__init__(parent)
        self.setWindowTitle("What's New" if new_tools else "Before You Start")
        self.setMinimumWidth(560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 14)
        layout.setSpacing(12)
        title = QLabel("What's new, and before you start" if new_tools else "Before you start")
        title.setStyleSheet("font-size: 13pt; font-weight: 600;")
        layout.addWidget(title)
        body = QLabel(notice_html(new_tools))
        body.setTextFormat(Qt.TextFormat.RichText)
        body.setWordWrap(True)
        layout.addWidget(body)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)
