"""Live Network tab: what is happening on the wired network, live.

Health tiles, two graphs, and tables of the devices heard, the conversations and protocols (on a
mirror port), and the events seen; with findings and the network's infrastructure at the side.
The engine is traffic_watch (loops, storms, Spanning Tree) with network_insight (everything else).
"""

import csv
import ipaddress
import os
from datetime import datetime
from html import escape

from PyQt6.QtCore import QEvent, QStandardPaths, Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

import diagnostics
import network_insight
import npcap
import traffic_watch
from ui import theme
from ui.live_graph import LiveGraph, bits_text, bytes_text
from ui.tool_base import RunTool
from ui.widgets import AdapterCombo, GridTable

log = diagnostics.logger(__name__)
TOP_ROWS = 300


def rate_text(value):
    value = round(value, 1)
    return f"{value:.0f}" if value >= 1 or value == 0 else f"{value:.1f}"


def _short(text, limit=26):
    return text if len(text) <= limit else text[:limit - 1].rstrip(" ,.") + "…"


def _ip_order(ip):
    try:
        return 0, int(ipaddress.IPv4Address(ip))
    except ValueError:
        return 1, 0


def _ago(when, now):
    seconds = max(0, int((now - when).total_seconds()))
    if seconds < 60:
        return f"{seconds} s ago"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    return when.strftime("%H:%M")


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


class HealthTile(QFrame):
    """One status at a glance: a coloured dot, a title and a short value."""

    def __init__(self):
        super().__init__()
        self.setObjectName("healthTile")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(1)
        self.title = QLabel()
        self.title.setObjectName("mutedLabel")
        self.value = QLabel()
        self.value.setTextFormat(Qt.TextFormat.RichText)
        layout.addWidget(self.title)
        layout.addWidget(self.value)
        self._tile = None
        self._restyle()

    def show_tile(self, tile):
        self._tile = tile
        self.title.setText(tile.title)
        self.setToolTip(tile.tip)
        self._paint()

    def _paint(self):
        if self._tile is None:
            return
        color = theme.colors()[self._tile.color]
        self.value.setText(f'<span style="color:{color}">●</span> <b>{escape(self._tile.text)}</b>')

    def _restyle(self):
        colors = theme.colors()
        style = (f"QFrame#healthTile {{ border: 1px solid {colors['border']}; border-radius: 6px; "
                 f"background: {colors['surface']}; }}")
        # Setting a style sheet changes the palette again: only set it when it differs, or this never ends.
        if style != self.styleSheet():
            self.setStyleSheet(style)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._restyle()
            self._paint()


def _scrolling_label():
    label = QLabel()
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.RichText)
    label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
    label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    scroll = QScrollArea()
    scroll.setWidgetResizable(True)
    scroll.setFrameShape(QFrame.Shape.NoFrame)
    scroll.setWidget(label)
    return label, scroll


class LiveNetworkTab(RunTool):
    def __init__(self, mono_font, show_message, get_adapters, get_vendor, get_names, get_gateways, on_learnt=None):
        """get_names() -> {ip: name} from the last scan; get_gateways(adapter name) -> router IPs.
        on_learnt(mac, name, model, kind): called when a device says what it is (name or model), once each."""
        super().__init__("Start Watching", show_message)
        self._on_learnt = on_learnt
        self._learnt = {}  # MAC -> (name, model) already passed on
        self._mono_font = mono_font
        self._get_vendor = get_vendor
        self._get_names = get_names
        self._get_gateways = get_gateways
        self._names = {}
        self.latest = None  # the last traffic_watch.Snapshot, for the site report
        self.events = []  # every network_insight.Event since starting
        self.buffer = network_insight.CaptureBuffer()
        self._adapter = None
        self._counters = None  # this PC's adapter (bytes in, bytes out) a second ago

        self.body.setContentsMargins(12, 12, 12, 12)
        self.adapter_combo = AdapterCombo(get_adapters)
        self.loop_check = QCheckBox("Loop test")
        self.loop_check.setChecked(True)
        self.loop_check.setToolTip("Send a small test frame every two seconds: if it comes back, the network has a "
                                   "loop. Turn off where nothing may be sent.")
        self.save_capture_button = QPushButton("Save Capture…")
        self.save_capture_button.setToolTip("Save the last frames heard as a .pcap file, to open in Wireshark")
        self.save_capture_button.clicked.connect(self.save_capture)
        self.save_events_button = QPushButton("Save Events…")
        self.save_events_button.setToolTip("Save the event list as a CSV file")
        self.save_events_button.clicked.connect(self.save_events)
        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(self.run_button)
        self.progress.setMaximumWidth(70)
        top.addWidget(self.progress)
        top.addWidget(QLabel("Adapter"))
        top.addWidget(self.adapter_combo, 1)
        top.addWidget(self.loop_check)
        for button in (self.save_capture_button, self.save_events_button):
            button.setMinimumHeight(30)
            top.addWidget(button)
        self.body.addLayout(top)

        self.status = QLabel("Watches the wired network this PC is plugged into: what devices announce, loops, "
                             "storms, DHCP, conflicts and the router. On a mirror (SPAN) port it also shows the "
                             "traffic between other devices. Runs until stopped.")
        self.status.setObjectName("mutedLabel")
        self.status.setWordWrap(True)
        self.body.addWidget(self.status)

        self.tiles = []
        tiles = QGridLayout()
        tiles.setSpacing(6)
        for index in range(8):
            tile = HealthTile()
            tile.show_tile(network_insight.Tile(
                ("Port", "Loops", "Broadcasts", "Spanning Tree", "DHCP", "IP conflicts", "Router", "IGMP querier")[index],
                "muted", "–"))
            self.tiles.append(tile)
            tiles.addWidget(tile, 0, index)
            tiles.setColumnStretch(index, 1)
        self.body.addLayout(tiles)

        self.frames_graph = LiveGraph("Broadcast and multicast", [("Broadcast", "warning"), ("Multicast", "accent")],
                                      "/s", fmt=rate_text)
        self.data_graph = LiveGraph("Data", [("This PC in", "online"), ("out", "accent"), ("Others", "warning")],
                                    fmt=bits_text)
        graphs = QHBoxLayout()
        graphs.setSpacing(8)
        graphs.addWidget(self.frames_graph)
        graphs.addWidget(self.data_graph)
        graph_box = QWidget()
        graph_box.setLayout(graphs)
        graphs.setContentsMargins(0, 0, 0, 0)

        self.devices = GridTable(mono_font, ["Device", "IP address", "MAC address", "Maker", "Model / type",
                                             "Heard via", "Bcast /s", "Data now", "Sent", "Received", "Last heard"])
        self.conversations = GridTable(mono_font, ["Between", "And", "Protocol", "Now", "Total", "Frames",
                                                   "Last seen"])
        self.protocols = GridTable(mono_font, ["Protocol", "Now", "Total", "Frames", "Share"])
        self.event_table = GridTable(mono_font, ["Time", "Event"])
        self.inner_tabs = QTabWidget()
        self.inner_tabs.setDocumentMode(True)
        for table, title in ((self.devices, "Devices"), (self.conversations, "Conversations"),
                             (self.protocols, "Protocols"), (self.event_table, "Events")):
            table.copied.connect(show_message)
            self.inner_tabs.addTab(table, title)
        self.inner_tabs.currentChanged.connect(lambda _index: self._fill_tables())
        self.devices.set_message("Devices heard, newest information first. Names come from what devices announce.")
        self.conversations.set_message(self._mirror_hint())
        self.protocols.set_message(self._mirror_hint())
        self.event_table.set_message("What has changed since watching started.")

        left = QSplitter(Qt.Orientation.Vertical)
        left.setChildrenCollapsible(False)
        left.addWidget(graph_box)
        left.addWidget(self.inner_tabs)
        left.setStretchFactor(0, 1)
        left.setStretchFactor(1, 3)
        left.setSizes([130, 400])

        self.findings, findings_scroll = _scrolling_label()
        self.network, network_scroll = _scrolling_label()
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(4, 0, 0, 0)
        for text, scroll in (("Findings", findings_scroll), ("Network", network_scroll)):
            heading = QLabel(f"<b>{text}</b>")
            right_layout.addWidget(heading)
            right_layout.addWidget(scroll, 1)
        right.setMinimumWidth(240)

        split = QSplitter(Qt.Orientation.Horizontal)
        split.setChildrenCollapsible(False)
        split.addWidget(left)
        split.addWidget(right)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 1)
        split.setSizes([760, 300])
        self.body.addWidget(split, 1)
        self._show_idle()

    @staticmethod
    def _mirror_hint(mirror=False):
        if mirror:
            return "Traffic between other devices, from the mirror port."
        return ("Plug into a mirror (SPAN) port to see the traffic between other devices. An ordinary port only "
                "passes on what is broadcast, multicast or flooded.")

    # -- display -----------------------------------------------------------------

    def _show_idle(self):
        self.findings.setText('<span style="color:%s">Press Start Watching.</span>' % theme.colors()["muted"])
        self.network.setText("")
        self.save_capture_button.setEnabled(False)
        self.save_events_button.setEnabled(False)

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self.adapter_combo.refill()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and getattr(self, "latest", None) is not None:
            self._show_findings(self.latest)
            self._color_events()

    def set_message(self, text, color=None):
        style = f' style="color:{theme.colors()[color]}; font-weight:600"' if color else ""
        self.findings.setText(f"<span{style}>{escape(text)}</span>")

    def _describe(self, device):
        name = device.name or self._names.get(device.ip, "")
        return name

    def _vendor(self, mac):
        vendor = self._get_vendor(mac)
        return "" if not vendor or vendor == "Unknown" else vendor

    def _show_findings(self, snapshot):
        colors = theme.colors()
        self.findings.setText("<br>".join(
            f'<span style="color:{colors[finding.color]}; font-weight:600">'
            f'{"●" if finding.color != "muted" else "○"} {escape(finding.text)}</span>'
            for finding in snapshot.findings
        ))

    def _show_network(self, snapshot):
        insight = snapshot.insight
        rows = []

        def add(name, value):
            if value:
                rows.append(f"<b>{escape(name)}:</b> {escape(value)}")

        # Switches one by one, with the port and VLAN they report; everything else grouped by what it is.
        others = {}
        for mac, (protocol, info) in insight.neighbours.items():
            role = info.get("Role", "Switch")
            name = info.get("Device name") or mac
            if role != "Switch":
                model = info.get("Model", "")
                address = info.get("Management IP", "").split(",")[0].strip()
                extra = ", ".join(part for part in (model, address) if part)
                others.setdefault((role, protocol), []).append(f"{name} ({extra})" if extra else name)
                continue
            port = info.get("Port description") or info.get("Port", "")
            vlan = info.get("Native VLAN") or info.get("VLANs", "")
            add(f"Switch ({protocol})", ", ".join(part for part in (
                name, f"port {port}" if port else "", f"VLAN {vlan}" if vlan else "",
                info.get("Management IP", "")) if part))
        for (role, protocol), names in sorted(others.items()):
            plural = role if len(names) == 1 else ("Switches" if role == "Switch" else role + "s")
            add(f"{plural} ({protocol})", "; ".join(sorted(names)))
        if insight.router_macs:
            gateways = ", ".join(self._get_gateways(self._adapter.name)) if self._adapter else ""
            vendor = self._vendor(insight.router_macs[-1])
            add("Router", f"{gateways} {insight.router_macs[-1]}" + (f" ({vendor})" if vendor else ""))
        for ip, mac in insight.dhcp_servers.items():
            add("DHCP server", f"{ip} {mac}".strip())
        add("Spanning Tree", stp_text(snapshot, self._get_vendor))
        add("VLANs", vlan_text(snapshot))
        if insight.querier:
            add("IGMP querier", f"{insight.querier[0]} ({insight.querier[1]})")
        if insight.groups:
            add("Multicast groups joined", str(insight.groups))
        for mac, (ip, prefixes) in insight.ipv6_routers.items():
            add("IPv6 router", f"{ip} {mac}" + (f", prefix {', '.join(prefixes)}" if prefixes else ""))
        add("Devices heard", str(len(insight.devices)))
        if insight.mirror:
            add("Between other devices", f"{bits_text(insight.foreign_bits)}, {rate_text(insight.foreign_frames)} "
                                         "frames a second")
        self.network.setText("<br>".join(rows) or "Nothing heard yet.")

    def _pass_on(self, insight):
        """Tells the rest of the app what devices said about themselves (the UniFi tab uses it)."""
        if self._on_learnt is None:
            return
        learnt = [(device.mac, device.name, device.model, device.kind) for device in insight.devices
                  if device.name or device.model]
        # LLDP's chassis ID is the device's own MAC address, which may differ from the port that sent it.
        for mac, (_protocol, info) in insight.neighbours.items():
            chassis = info.get("Chassis ID", "")
            if len(chassis) == 17 and chassis.count(":") == 5 and chassis.upper() != mac:
                learnt.append((chassis.upper(), info.get("Device name", ""), info.get("Model", ""),
                               info.get("Role", "")))
        for mac, name, model, kind in learnt:
            if self._learnt.get(mac) != (name, model):
                self._learnt[mac] = (name, model)
                try:
                    self._on_learnt(mac, name, model, kind)
                except Exception:
                    log.exception("Passing on what %s said failed", mac)

    def _fill_tables(self):
        snapshot = self.latest
        if snapshot is None or snapshot.insight is None:
            return
        insight, now = snapshot.insight, datetime.now()
        current = self.inner_tabs.currentWidget()
        if current is self.devices:
            broadcasts = {sender.mac: sender.broadcast_rate for sender in snapshot.senders}
            devices = sorted(insight.devices, key=lambda device: (_ip_order(device.ip), device.mac))
            self.devices.set_rows([(
                _short(self._describe(device)), device.ip, device.mac, _short(self._vendor(device.mac), 22),
                _short(" ".join(part for part in (device.kind, device.model) if part), 30),
                ", ".join(kind for kind, _ in device.heard.most_common(3)),
                rate_text(broadcasts.get(device.mac, 0.0)),
                bits_text(device.rate * 8) if device.rate else "",
                bytes_text(device.sent) if device.sent else "", bytes_text(device.received) if device.received else "",
                _ago(device.last_seen, now),
            ) for device in devices[:TOP_ROWS * 4]])
            self.devices.set_message(f"{len(devices)} devices heard. Names and models come from what they announce"
                                     " (DHCP, mDNS, UPnP, NetBIOS, camera and UniFi discovery, LLDP).")
        elif current is self.conversations:
            self.conversations.set_message(self._mirror_hint(insight.mirror))
            self.conversations.set_rows([(
                talk.a, talk.b, talk.service, bits_text(talk.rate * 8) if talk.rate else "", bytes_text(talk.bytes),
                str(talk.frames), _ago(talk.last_seen, now),
            ) for talk in insight.conversations[:TOP_ROWS]])
        elif current is self.protocols:
            self.protocols.set_message(self._mirror_hint(insight.mirror))
            total = sum(row[2] for row in insight.protocols) or 1
            self.protocols.set_rows([(
                name, bits_text(rate * 8) if rate else "", bytes_text(size), str(frames), f"{100 * size / total:.1f}%",
            ) for name, frames, size, rate in insight.protocols[:TOP_ROWS]])
        elif current is self.event_table:
            self._show_events()

    def _show_events(self):
        self.event_table.set_rows([(event.when.strftime("%H:%M:%S"), event.text) for event in reversed(self.events)])
        self._color_events()

    def _color_events(self):
        colors = theme.colors()
        events = list(reversed(self.events))
        for row in range(min(self.event_table.table.rowCount(), len(events))):
            item = self.event_table.table.item(row, 1)
            if item is not None:
                color = events[row].color
                item.setForeground(QColor(colors[color]) if color != "muted" else QColor(colors["muted"]))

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
        self._adapter = adapter
        self._names = dict(self._get_names())
        self.latest = None
        self.events = []
        self.buffer.clear()
        self._counters = None
        for table in (self.devices, self.conversations, self.protocols, self.event_table):
            table.set_rows([])
        self.frames_graph.clear()
        self.data_graph.clear()
        self.status.setText(f"Listening on {adapter.name}…")
        self.set_message(f"Watching {adapter.name}…")
        self.adapter_combo.setEnabled(False)
        self.loop_check.setEnabled(False)
        self.save_capture_button.setEnabled(True)
        self.save_events_button.setEnabled(True)
        gateways = tuple(self._get_gateways(adapter.name))
        loop_test = self.loop_check.isChecked()
        log.info("Live Network started on %s (gateways %s, loop test %s)", adapter.name, gateways, loop_test)
        self.run_job(lambda worker: traffic_watch.watch(
            adapter, worker.item.emit, worker.stopped, loop_test, gateways, self._get_vendor, self.buffer))

    def _pc_rates(self):
        """(bits in, bits out) a second on this PC's adapter."""
        import adapter_status

        if self._adapter is None or not self._adapter.index:
            return 0.0, 0.0
        counters = adapter_status.read_counters(self._adapter.index)
        if counters is None:
            return 0.0, 0.0
        previous, self._counters = self._counters, (counters[0], counters[1], datetime.now())
        if previous is None:
            return 0.0, 0.0
        seconds = max((self._counters[2] - previous[2]).total_seconds(), 1e-3)
        return (counters[0] - previous[0]) * 8 / seconds, (counters[1] - previous[1]) * 8 / seconds

    def on_item(self, snapshot):
        self.latest = snapshot
        insight = snapshot.insight
        if insight is not None:
            self.events.extend(insight.events)
            for event in insight.events:
                log.info("Live Network event: %s", event.text)
        for tile, value in zip(self.tiles, network_insight.health(snapshot)):
            tile.show_tile(value)
        pc_in, pc_out = self._pc_rates()
        self.frames_graph.add(snapshot.broadcast_rate, snapshot.multicast_rate)
        self.data_graph.add(pc_in, pc_out, insight.foreign_bits if insight else 0)

        seconds = int(snapshot.seconds)
        kept, span = self.buffer.span()
        parts = [f"Watching {self._adapter.name if self._adapter else ''}",
                 f"{seconds // 60}:{seconds % 60:02}", f"{snapshot.frames:,} broadcast and multicast frames",
                 f"capture keeps the last {int(span)} s ({kept:,} frames)"]
        if snapshot.dropped:
            parts.append(f"{snapshot.dropped:,} frames missed: the link is busier than this PC can read")
        self.status.setText(" · ".join(parts))
        self._show_findings(snapshot)
        if insight is not None:
            self._pass_on(insight)
            self._show_network(snapshot)
            self._fill_tables()
            if insight.events and self.inner_tabs.currentWidget() is not self.event_table:
                self.inner_tabs.setTabText(3, f"Events ({len(self.events)})")
            elif self.inner_tabs.currentWidget() is self.event_table:
                self.inner_tabs.setTabText(3, "Events")

    def on_done(self, error, stopped):
        self.adapter_combo.setEnabled(True)
        self.loop_check.setEnabled(True)
        self.adapter_combo.refill()
        if error:
            self.set_message(f"Stopped: {error}", "error")
        elif self.latest is None:
            self.set_message("Stopped.")
        else:
            self.status.setText(self.status.text().replace("Watching", "Watched", 1) + " · Stopped")

    # -- saving ------------------------------------------------------------------

    def _ask_path(self, title, name, kinds):
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        path, _ = QFileDialog.getSaveFileName(self, title, os.path.join(folder, name), kinds)
        return path

    def save_capture(self):
        kept, span = self.buffer.span()
        if not kept:
            QMessageBox.information(self, "Save Capture", "Nothing has been captured yet.")
            return
        path = self._ask_path("Save Capture", f"Network capture {datetime.now():%Y-%m-%d %H%M}.pcap",
                              "Capture file (*.pcap)")
        if not path:
            return
        try:
            count = self.buffer.save(path)
        except OSError as exc:
            QMessageBox.critical(self, "Save Failed", f"Could not save the capture:\n{exc}")
            return
        self._show_message(f"Saved {count:,} frames ({int(span)} seconds) to {path}", 6000)

    def save_events(self):
        if not self.events:
            QMessageBox.information(self, "Save Events", "No events yet.")
            return
        path = self._ask_path("Save Events", f"Network events {datetime.now():%Y-%m-%d %H%M}.csv", "CSV file (*.csv)")
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(["Time", "Level", "Event"])
                level = {"error": "Problem", "warning": "Warning", "online": "Information", "muted": "Information"}
                for event in self.events:
                    writer.writerow([event.when.strftime("%Y-%m-%d %H:%M:%S"), level.get(event.color, ""), event.text])
        except OSError as exc:
            QMessageBox.critical(self, "Save Failed", f"Could not save the events:\n{exc}")
            return
        self._show_message(f"Events saved to {path}", 6000)

    # -- site report and closing ---------------------------------------------------

    def report_rows(self):
        """(name, value) rows for the site report, or [] before it has run."""
        snapshot = self.latest
        if snapshot is None:
            return []
        insight = snapshot.insight
        rows = [
            ("Watched for", f"{int(snapshot.seconds)} seconds"
                            + (", on a mirror port" if insight is not None and insight.mirror else "")),
            ("Broadcasts", f"{rate_text(snapshot.broadcast_rate)} a second at the end, "
                           f"peak {rate_text(snapshot.peak_broadcast)}"),
            ("Multicast", f"{rate_text(snapshot.multicast_rate)} a second at the end, "
                          f"peak {rate_text(snapshot.peak_multicast)}"),
        ]
        rows += [("Finding", (finding.text, finding.color)) for finding in snapshot.findings]
        stp = stp_text(snapshot, self._get_vendor)
        if stp:
            rows.append(("Spanning Tree", stp))
        if snapshot.vlans:
            rows.append(("VLANs seen", ", ".join(str(vlan) for vlan in sorted(snapshot.vlans))))
        if insight is not None:
            if insight.dhcp_servers:
                rows.append(("DHCP servers", ", ".join(insight.dhcp_servers)))
            rows.append(("IGMP querier", insight.querier[0] if insight.querier else "None heard"))
            rows.append(("Devices heard", str(len(insight.devices))))
            problems = [event for event in self.events if event.color in ("error", "warning")]
            for event in problems[-10:]:
                rows.append((f"Event {event.when:%H:%M}", (event.text, event.color)))
        return rows

    def shutdown(self):
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
