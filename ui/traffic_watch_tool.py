"""Traffic Watch card: loops, storms, chatty devices, Spanning Tree and VLANs, live."""

from html import escape

from PyQt6.QtCore import QEvent
from PyQt6.QtWidgets import QGridLayout, QLabel

import npcap
import traffic_watch
from ui import theme
from ui.tool_base import RunTool
from ui.widgets import AdapterCombo, GridTable

TOP_SENDERS = 30


def _rate(value):
    value = round(value, 1)
    return f"{value:.0f}" if value >= 1 or value == 0 else f"{value:.1f}"


def _short(text, limit=26):
    return text if len(text) <= limit else text[:limit - 1].rstrip(" ,.") + "…"


def stp_text(snapshot, get_vendor):
    """One line about Spanning Tree, or '' if nothing was seen."""
    if not snapshot.bridges:
        return ""
    latest = list(snapshot.bridges.values())
    protocols = sorted({bpdu.protocol for bpdu in latest})
    nearest = min(latest, key=lambda bpdu: bpdu.root_cost)
    vendor = get_vendor(nearest.root_mac)
    root = nearest.root + (f" ({vendor})" if vendor and vendor != "Unknown" else "")
    text = f"{'/'.join(protocols)}. Root bridge {root}, cost {nearest.root_cost} from here"
    if len(snapshot.roots) > 1:
        text += f"; {len(snapshot.roots)} roots announced"
    changes = snapshot.topology_changes
    return text + f". {changes} topology change{'' if changes == 1 else 's'} seen."


def vlan_text(snapshot):
    if not snapshot.vlans:
        return ""
    vlans = sorted(snapshot.vlans)
    shown = ", ".join(str(vlan) for vlan in vlans[:20]) + ("…" if len(vlans) > 20 else "")
    return f"Tagged traffic reaches this port, VLAN {shown}."


class TrafficWatchTool(RunTool):
    def __init__(self, mono_font, show_message, get_adapters, get_vendor, get_names):
        """get_names() -> {ip: name} from the last scan."""
        super().__init__("Start Watching", show_message)
        self._get_vendor = get_vendor
        self._get_names = get_names
        self._names = {}
        self.latest = None  # the last Snapshot, for the site report
        self._message_color = None

        self.adapter_combo = AdapterCombo(get_adapters)
        grid = QGridLayout()
        grid.setHorizontalSpacing(8)
        grid.addWidget(QLabel("Adapter"), 0, 0)
        grid.addWidget(self.adapter_combo, 0, 1)
        grid.setColumnStretch(1, 1)
        self.body.addLayout(grid)
        self.body.addLayout(self.controls)

        self.rates = QLabel()
        self.rates.setObjectName("mutedLabel")
        self.findings = QLabel("Watches the broadcast and multicast traffic that reaches this PC, and sends a test "
                               "frame now and then, to find loops, storms and noisy devices. Runs until stopped.")
        self.findings.setObjectName("mutedLabel")
        self.details = QLabel()
        self.details.setObjectName("mutedLabel")
        for label in (self.rates, self.findings, self.details):
            label.setWordWrap(True)
            self.body.addWidget(label)
        self.rates.hide()
        self.details.hide()
        self.senders = GridTable(mono_font, ["Device", "IP address", "Now /s", "Peak /s", "Sends", "MAC address",
                                             "Frames"])
        self.senders.message_label.setText("Busiest devices")
        self.senders.copied.connect(show_message)
        self.body.addWidget(self.senders, 1)

    # -- display -----------------------------------------------------------------

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self.adapter_combo.refill()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "senders") and self.latest:
            self._show_findings(self.latest)
        elif event.type() == QEvent.Type.PaletteChange and hasattr(self, "senders"):
            self._paint_message()

    def set_message(self, text, color=None):
        self._message_color = color
        self.findings.setText(escape(text))
        self._paint_message()

    def _paint_message(self):
        color = self._message_color
        self.findings.setStyleSheet(f"color: {theme.colors()[color]}; font-weight: 600;" if color else "")

    def _describe(self, sender):
        name = self._names.get(sender.ip, "")
        if name:
            return name
        vendor = self._get_vendor(sender.mac)
        return "" if vendor == "Unknown" else vendor

    def _show_findings(self, snapshot):
        colors = theme.colors()
        self._message_color = None
        self.findings.setStyleSheet("")
        self.findings.setText("<br>".join(
            f'<span style="color:{colors[finding.color]}; font-weight:600">{"●" if finding.color != "muted" else "○"} '
            f"{escape(finding.text)}</span>"
            for finding in snapshot.findings
        ))

    # -- running -----------------------------------------------------------------

    def start(self):
        if not npcap.npcap_ready():
            self.set_message("This needs Npcap, which is free from npcap.com. If it is installed, it may only allow "
                             "administrators.", "error")
            return
        adapter = self.adapter_combo.current()
        if adapter is None:
            self.adapter_combo.refill()
            self.set_message("No connected network adapter found.", "error")
            return
        self._names = dict(self._get_names())
        self.latest = None
        self.senders.set_rows([])
        self.rates.setText("Listening…")
        self.rates.show()
        self.details.hide()
        self.set_message(f"Watching {adapter.name}…")
        self.adapter_combo.setEnabled(False)
        self.run_job(lambda worker: traffic_watch.watch(adapter, worker.item.emit, worker.stopped))

    def on_item(self, snapshot):
        self.latest = snapshot
        seconds = int(snapshot.seconds)
        self.rates.setText(
            f"Broadcast {_rate(snapshot.broadcast_rate)}/s (peak {_rate(snapshot.peak_broadcast)}) · "
            f"Multicast {_rate(snapshot.multicast_rate)}/s (peak {_rate(snapshot.peak_multicast)}) · "
            f"{len(snapshot.senders)} devices · {seconds // 60}:{seconds % 60:02} watched"
        )
        self._show_findings(snapshot)
        details = [text for text in (stp_text(snapshot, self._get_vendor), vlan_text(snapshot)) if text]
        self.details.setText("\n".join(details))
        self.details.setVisible(bool(details))
        self.senders.set_rows([
            (_short(self._describe(sender)), sender.ip, _rate(sender.rate), _rate(sender.peak),
             ", ".join(kind for kind, _ in sender.kinds.most_common(3)), sender.mac, str(sender.frames))
            for sender in snapshot.senders[:TOP_SENDERS]
        ])

    def on_done(self, error, stopped):
        self.adapter_combo.setEnabled(True)
        self.adapter_combo.refill()
        if error:
            self.set_message(f"Stopped: {error}", "error")
        elif self.latest is None:
            self.rates.hide()
            self.set_message("Stopped.")
        else:
            self.rates.setText(self.rates.text().replace(" watched", " watched. Stopped"))

    def report_rows(self):
        """(name, value) rows for the site report, or [] before it has run."""
        snapshot = self.latest
        if snapshot is None:
            return []
        rows = [
            ("Watched for", f"{int(snapshot.seconds)} seconds"),
            ("Broadcasts", f"{_rate(snapshot.broadcast_rate)} a second at the end, "
                           f"peak {_rate(snapshot.peak_broadcast)}"),
            ("Multicast", f"{_rate(snapshot.multicast_rate)} a second at the end, "
                          f"peak {_rate(snapshot.peak_multicast)}"),
        ]
        rows += [("Finding", (finding.text, finding.color)) for finding in snapshot.findings]
        stp = stp_text(snapshot, self._get_vendor)
        if stp:
            rows.append(("Spanning Tree", stp))
        if snapshot.vlans:
            rows.append(("VLANs seen", ", ".join(str(vlan) for vlan in sorted(snapshot.vlans))))
        return rows

    def shutdown(self):
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
