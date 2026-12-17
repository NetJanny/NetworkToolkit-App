"""Wi-Fi tab: the Wi-Fi around this PC, live.

Normal mode works with any Wi-Fi adapter: Windows' Wi-Fi service gives the connection and the access
points in range with what their beacons say (wifi_watch). Monitor mode, for adapters and drivers that
support it, hears every frame on a channel through Npcap: clients, retries, airtime and attacks
(wifi_air). Both show health tiles, two graphs, tables, events and findings, like Live Network.
"""

import csv
import os
import time
import uuid
from datetime import datetime
from html import escape

from PyQt6.QtCore import QEvent, QStandardPaths, Qt, QUrl
from PyQt6.QtGui import QColor, QDesktopServices
from PyQt6.QtWidgets import (
    QFileDialog,
    QSpinBox,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

import diagnostics
import network_insight
import npcap
import wifi_air
import wifi_info
import wifi_watch
from ui import theme
from ui.live_graph import LiveGraph, bytes_text
from ui.live_network_tab import HealthTile, _ago, _scrolling_label, _short, rate_text
from ui.tool_base import RunTool
from ui.widgets import GridTable, NoWheelComboBox

log = diagnostics.logger(__name__)
REFRESH_SECONDS = 2.0
SCAN_SECONDS = 10.0
NORMAL, MONITOR = 0, 1


def guid_text(raw):
    """wlanapi's 16-byte GUID -> "{XXXXXXXX-...}", as Npcap names adapters."""
    return "{" + str(uuid.UUID(bytes_le=bytes(raw))).upper() + "}"


def watch(worker, guid=None):
    """Emits {"connection", "networks"} (networks with their beacon elements) every two seconds."""
    with wifi_info.Wlan() as wlan:
        next_scan = 0.0
        while not worker.stopped():
            adapters = wlan.adapters()
            if not adapters:
                raise wifi_info.WifiError("This PC has no Wi-Fi adapter, or it is turned off.")
            chosen = next((adapter for adapter in adapters if adapter[0] == guid), None)
            # The one asked for, else the connected one, else the first
            guid_, name, connected = chosen or next((adapter for adapter in adapters if adapter[2]), adapters[0])
            if time.monotonic() >= next_scan:
                wlan.scan(guid_)
                next_scan = time.monotonic() + SCAN_SECONDS
            try:
                connection = wlan.connection(guid_, name) if connected else None
            except wifi_info.LocationOffError:
                raise
            except wifi_info.WifiError:
                connection = None  # it disconnected just now
            worker.item.emit({"connection": connection, "networks": wlan.networks(guid_, with_elements=True)})
            refresh = time.monotonic() + REFRESH_SECONDS
            while time.monotonic() < refresh and not worker.stopped():
                time.sleep(0.05)


def connection_rows(connection, networks):
    """(name, value[, colour]) rows about the connection, for the side panel and the site report."""
    rows = []
    if connection:
        words, color = wifi_info.rate_signal(connection.rssi)
        rows = [
            ("Network", connection.ssid),
            ("Signal", f"{connection.rssi} dBm, {connection.quality}% ({words.lower()})", color),
            ("Access point", connection.bssid),
        ]
        own = next((n for n in networks if n.bssid == connection.bssid), None)
        if own:
            others = len(wifi_info.same_channel(networks, own.band, own.channel)) - 1
            rows += [
                ("Channel", f"{own.channel} ({own.band}, {own.width} MHz wide)"),
                ("Sharing it", f"{others} other access point{'' if others == 1 else 's'}"),
            ]
            load = wifi_info.bss_load(own.elements)
            if load:
                rows.append(("Channel load", f"{load[1]}% busy, {load[0]} clients on this access point"))
            features = wifi_info.features_of(own.elements)
            if features:
                rows.append(("Supports", ", ".join(name for name, _ in features)))
        rows += [
            ("Standard", connection.standard),
            ("Security", connection.security),
            ("Receive rate", f"{connection.receive:g} Mbps"),
            ("Send rate", f"{connection.transmit:g} Mbps"),
        ]
    summary = wifi_info.channel_summary(networks)
    if summary:
        rows += [("Access points per channel", None), *summary]
    return rows


def _signal(rssi):
    return "" if rssi is None else f"{rssi} dBm"


class WifiTab(RunTool):
    def __init__(self, mono_font, show_message, get_vendor):
        super().__init__("Start Watching", show_message)
        self._get_vendor = get_vendor
        self.latest = None  # {"connection", "networks"} from normal mode, for the site report
        self.snapshot = None  # the last wifi_watch.WifiSnapshot or wifi_air.AirSnapshot
        self.events = []
        self.buffer = network_insight.CaptureBuffer(link_type=npcap.RADIOTAP)
        self._mode = NORMAL
        self._channel = wifi_air.STAY
        self._engine = None
        self._location_off = False
        self._adapter_name = ""

        self.body.setContentsMargins(12, 12, 12, 12)
        self.adapter_combo = NoWheelComboBox()
        self.adapter_combo.setMinimumHeight(30)
        self.mode_combo = NoWheelComboBox()
        self.mode_combo.setMinimumHeight(30)
        self.mode_combo.addItem("Normal: any adapter", NORMAL)
        self.mode_combo.addItem("Monitor mode: hears every frame", MONITOR)
        self.mode_combo.setToolTip("Monitor mode needs Npcap installed with \"Support raw 802.11 traffic\" and an "
                                   "adapter whose driver allows it. The adapter leaves its network while watching.")
        self.mode_combo.currentIndexChanged.connect(self._mode_changed)
        self.channel_combo = NoWheelComboBox()
        self.channel_combo.setMinimumHeight(30)
        self.channel_combo.addItem("Current channel", wifi_air.STAY)
        self.channel_combo.addItem("Hop all channels", wifi_air.HOP)
        for channel in sorted(set(wifi_air.HOP_CHANNELS)):
            self.channel_combo.addItem(f"Channel {channel}", channel)
        self.channel_combo.setToolTip("Monitor mode hears one channel at a time. Changing it needs WlanHelper.exe, "
                                      "which comes with Npcap.")
        self.channel_combo.currentIndexChanged.connect(
            lambda _index: setattr(self, "_channel", self.channel_combo.currentData()))
        self.location_button = QPushButton("Open Location Settings")
        self.location_button.setVisible(False)
        self.location_button.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("ms-settings:privacy-location")))
        self.save_capture_button = QPushButton("Save Capture…")
        self.save_capture_button.setToolTip("Save the Wi-Fi frames heard as a .pcap file, to open in Wireshark "
                                            "(monitor mode)")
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
        top.addWidget(self.adapter_combo, 2)
        top.addWidget(self.mode_combo, 1)
        top.addWidget(self.channel_combo)
        for button in (self.location_button, self.save_capture_button, self.save_events_button):
            button.setMinimumHeight(30)
            top.addWidget(button)
        self.body.addLayout(top)

        self.status = QLabel()
        self.status.setObjectName("mutedLabel")
        self.status.setWordWrap(True)
        self.body.addWidget(self.status)

        self.tiles = []
        tiles = QGridLayout()
        tiles.setSpacing(6)
        for index in range(8):
            tile = HealthTile()
            self.tiles.append(tile)
            tiles.addWidget(tile, 0, index)
            tiles.setColumnStretch(index, 1)
        self.body.addLayout(tiles)

        # Two graphs for each mode, on a stack.
        self.signal_graph = LiveGraph("Signal", [("This connection", "online")], " dBm", floor=-100, top=-20)
        self.rate_graph = LiveGraph("Link rate", [("Receive", "online"), ("Send", "accent")], " Mbps")
        self.frames_graph = LiveGraph("Frames", [("Management", "muted"), ("Control", "accent"), ("Data", "online")],
                                      "/s", fmt=rate_text)
        self.air_graph = LiveGraph("Air", [("Airtime used", "accent"), ("Retries", "warning"),
                                           ("Damaged", "error")], "%", top=100)
        self.graphs = QStackedWidget()
        for pair in ((self.signal_graph, self.rate_graph), (self.frames_graph, self.air_graph)):
            page = QWidget()
            row = QHBoxLayout(page)
            row.setContentsMargins(0, 0, 0, 0)
            row.setSpacing(8)
            for graph in pair:
                row.addWidget(graph)
            self.graphs.addWidget(page)

        self.access_points = GridTable(mono_font, [])
        self.signal_filter = QSpinBox()
        self.signal_filter.setRange(-100, -30)
        self.signal_filter.setSingleStep(5)
        self.signal_filter.setValue(-100)
        self.signal_filter.setSuffix(" dBm")
        self.signal_filter.setPrefix("Down to ")
        self.signal_filter.setSpecialValueText("All signals")  # at -100
        self.signal_filter.setToolTip("Hide access points weaker than this. -67 dBm is about the weakest that "
                                      "is good for calls and video; -80 dBm is barely usable.")
        self.signal_filter.setMinimumHeight(28)
        self.signal_filter.setFixedWidth(150)
        self.signal_filter.valueChanged.connect(lambda _value: self._fill_tables())
        self.access_points.add_control(self.signal_filter)
        self.networks = GridTable(mono_font, ["Network", "Access points", "Bands", "Best signal", "Security",
                                              "Makers"])
        self.channels = GridTable(mono_font, ["Band", "Channel", "Access points", "Strongest", "Busy",
                                              "Overlapping"])
        self.clients = GridTable(mono_font, ["Device", "Maker", "Joined to", "Signal", "Frames", "Retries", "Data",
                                             "Usual rate", "Looking for", "Last heard"])
        self.event_table = GridTable(mono_font, ["Time", "Event"])
        self.inner_tabs = QTabWidget()
        self.inner_tabs.setDocumentMode(True)
        for table, title in ((self.access_points, "Access Points"), (self.networks, "Networks"),
                             (self.channels, "Channels"), (self.clients, "Clients"), (self.event_table, "Events")):
            table.copied.connect(show_message)
            self.inner_tabs.addTab(table, title)
        self.inner_tabs.currentChanged.connect(lambda _index: self._fill_tables())
        self.event_table.set_message("What has changed since watching started.")

        left = QSplitter(Qt.Orientation.Vertical)
        left.setChildrenCollapsible(False)
        left.addWidget(self.graphs)
        left.addWidget(self.inner_tabs)
        left.setStretchFactor(0, 1)
        left.setStretchFactor(1, 3)
        left.setSizes([130, 400])

        self.findings, findings_scroll = _scrolling_label()
        self.details, details_scroll = _scrolling_label()
        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(4, 0, 0, 0)
        self.details_heading = QLabel("<b>Connection</b>")
        for heading, scroll in ((QLabel("<b>Findings</b>"), findings_scroll), (self.details_heading, details_scroll)):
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
        self._mode_changed()
        self._show_idle()

    # -- set up --------------------------------------------------------------------

    def refill_adapters(self):
        chosen = self.adapter_combo.currentData()
        self.adapter_combo.clear()
        try:
            with wifi_info.Wlan() as wlan:
                found = wlan.adapters()
        except wifi_info.WifiError:
            found = []
        for guid, description, connected in found:
            self.adapter_combo.addItem(f"{description}{'' if connected else '  (not connected)'}", guid)
        if found:
            self.adapter_combo.setCurrentIndex(max(0, self.adapter_combo.findData(chosen)))

    def showEvent(self, event):
        super().showEvent(event)
        if not self.busy():
            self.refill_adapters()

    def _mode_changed(self, _index=None):
        mode = self.mode_combo.currentData()
        monitor = mode == MONITOR
        self.channel_combo.setVisible(monitor)
        self.graphs.setCurrentIndex(1 if monitor else 0)
        if monitor:
            self.access_points.headers = ["Network", "Signal", "Ch", "Security", "Clients", "Airtime", "Retries",
                                          "Beacons", "Data", "Supports", "Maker", "Access point"]
            self.status.setText("Monitor mode hears every Wi-Fi frame on one channel, from every network: clients, "
                                "retries, airtime, failed joins and deauthentication attacks. The adapter leaves its "
                                "network while watching.")
            self.clients.set_message("Devices heard on this channel, busiest first.")
        else:
            self.access_points.headers = ["Network", "Signal", "Band", "Ch", "MHz", "Clients", "Busy", "Standard",
                                          "Security", "Supports", "Maker", "Access point", "First seen"]
            self.status.setText("Shows the Wi-Fi connection and every access point in range, from what Windows' Wi-Fi "
                                "service and the access points' beacons tell any adapter. Runs until stopped.")
            self.clients.set_message("Client devices can only be heard in monitor mode, with an adapter that "
                                     "supports it.")
        table = self.access_points.table
        table.setColumnCount(len(self.access_points.headers))
        table.setHorizontalHeaderLabels(self.access_points.headers)
        self.access_points.set_rows([])
        titles = (("Connection", "Signal", "Channel", "Channel load", "Access points", "Bands", "Roams", "Security")
                  if not monitor else ("Channel", "Airtime used", "Retries", "Damaged frames", "Deauth attacks",
                                       "Slow rates", "Access points", "Clients"))
        for tile, title in zip(self.tiles, titles):
            tile.show_tile(network_insight.Tile(title, "muted", "–"))
        self.details_heading.setText("<b>Connection</b>" if not monitor else "<b>Busiest access points</b>")

    def _show_idle(self):
        self.findings.setText('<span style="color:%s">Press Start Watching.</span>' % theme.colors()["muted"])
        self.details.setText("")
        self.save_capture_button.setEnabled(False)
        self.save_events_button.setEnabled(False)

    def set_message(self, text, color=None):
        style = f' style="color:{theme.colors()[color]}; font-weight:600"' if color else ""
        self.findings.setText(f"<span{style}>{escape(text)}</span>")

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and getattr(self, "snapshot", None) is not None:
            self._show_findings(self.snapshot)
            self._color_events()

    # -- running -------------------------------------------------------------------

    def start(self):
        if self.adapter_combo.count() == 0:
            self.refill_adapters()
        guid = self.adapter_combo.currentData()
        if guid is None:
            self.set_message("This PC has no Wi-Fi adapter, or it is turned off.", "error")
            return
        self._adapter_name = self.adapter_combo.currentText().replace("  (not connected)", "")
        self._mode = self.mode_combo.currentData()
        self.latest = self.snapshot = None
        self.events = []
        self.buffer.clear()
        self._location_off = False
        self.location_button.setVisible(False)
        for table in (self.access_points, self.networks, self.channels, self.clients, self.event_table):
            table.set_rows([])
        for graph in (self.signal_graph, self.rate_graph, self.frames_graph, self.air_graph):
            graph.clear()
        self.inner_tabs.setTabText(4, "Events")
        self.adapter_combo.setEnabled(False)
        self.mode_combo.setEnabled(False)
        self.save_events_button.setEnabled(True)
        if self._mode == MONITOR:
            if not npcap.npcap_ready():
                self.adapter_combo.setEnabled(True)
                self.mode_combo.setEnabled(True)
                self.set_message("Monitor mode needs Npcap, which is free from npcap.com, installed with \"Support "
                                 "raw 802.11 traffic\" ticked.", "error")
                return
            try:
                adapter = npcap.find_adapter(guid_text(guid))
            except npcap.NpcapError as exc:
                self.adapter_combo.setEnabled(True)
                self.mode_combo.setEnabled(True)
                self.set_message(str(exc), "error")
                return
            self.save_capture_button.setEnabled(True)
            self.set_message(f"Starting monitor mode on {adapter.name}…")
            log.info("Wi-Fi monitor mode started on %s", adapter.name)
            self.run_job(lambda worker: wifi_air.watch(adapter, worker.item.emit, worker.stopped, self._get_vendor,
                                                       self.buffer, lambda: self._channel))
        else:
            self.save_capture_button.setEnabled(False)
            self._engine = wifi_watch.WifiWatch(self._get_vendor)
            self.set_message("Reading the Wi-Fi details…")
            log.info("Wi-Fi watch started on %s", self._adapter_name)

            def job(worker):
                try:
                    watch(worker, guid)
                except wifi_info.LocationOffError:
                    self._location_off = True
                    raise

            self.run_job(job)

    def on_item(self, item):
        if isinstance(item, dict):
            self.latest = item
            snapshot = self._engine.update(item["connection"], item["networks"])
        else:
            snapshot = item
        self.snapshot = snapshot
        self.events.extend(snapshot.events)
        for event in snapshot.events:
            log.info("Wi-Fi event: %s", event.text)
        for tile, value in zip(self.tiles, snapshot.tiles):
            tile.show_tile(value)
        seconds = int(snapshot.seconds)
        clock = f"{seconds // 60}:{seconds % 60:02}"
        if isinstance(snapshot, wifi_air.AirSnapshot):
            self.frames_graph.add(snapshot.management, snapshot.control, snapshot.data)
            self.air_graph.add(snapshot.busy_percent, snapshot.retry_percent, snapshot.bad_fcs_percent)
            kept, span = self.buffer.span()
            hopping = " (hopping)" if self._channel == wifi_air.HOP else ""
            self.status.setText(f"Monitor mode on {self._adapter_name} · {clock} · channel {snapshot.channel or '?'}"
                                f"{hopping} · {snapshot.frames:,} frames heard · capture keeps the last {int(span)} s "
                                f"({kept:,} frames)")
            self._show_busiest(snapshot)
        else:
            connection = snapshot.connection
            self.signal_graph.add(connection.rssi if connection else None)
            self.rate_graph.add(connection.receive if connection else None, connection.transmit if connection else None)
            self.status.setText(f"Watching {self._adapter_name} · {clock} · {len(snapshot.access_points)} access "
                                f"points, {len(snapshot.ssids)} networks in range · searches every "
                                f"{int(SCAN_SECONDS)} s")
            self._show_connection()
        self._show_findings(snapshot)
        self._fill_tables()
        if snapshot.events and self.inner_tabs.currentWidget() is not self.event_table:
            self.inner_tabs.setTabText(4, f"Events ({len(self.events)})")
        elif self.inner_tabs.currentWidget() is self.event_table:
            self.inner_tabs.setTabText(4, "Events")

    def on_done(self, error, stopped):
        self.adapter_combo.setEnabled(True)
        self.mode_combo.setEnabled(True)
        if error:
            self.set_message(f"Stopped: {error}", "error")
            self.location_button.setVisible(self._location_off)
        elif self.snapshot is None:
            self.set_message("Stopped.")
        else:
            self.status.setText(self.status.text() + " · Stopped")

    # -- display -------------------------------------------------------------------

    def _vendor(self, mac):
        vendor = self._get_vendor(mac)
        return "" if not vendor or vendor == "Unknown" else vendor

    def _show_findings(self, snapshot):
        colors = theme.colors()
        self.findings.setText("<br>".join(
            f'<span style="color:{colors[finding.color]}; font-weight:600">'
            f'{"●" if finding.color != "muted" else "○"} {escape(finding.text)}</span>'
            for finding in snapshot.findings))

    def _show_connection(self):
        colors = theme.colors()
        lines = []
        for row in self.connection_rows():
            name, value = row[0], row[1]
            if value is None:
                lines.append(f"<br><b>{escape(name)}</b>")
                continue
            color = row[2] if len(row) > 2 else None
            shown = f'<span style="color:{colors[color]}">{escape(value)}</span>' if color else escape(value)
            lines.append(f"<b>{escape(name)}:</b> {shown}")
        self.details.setText("<br>".join(lines) or "Not connected to Wi-Fi.")

    def _show_busiest(self, snapshot):
        radios = sorted(snapshot.radios, key=lambda radio: -radio.share)[:8]
        self.details.setText("<br>".join(
            f"<b>{escape(radio.ssid or '(hidden)')}</b> {radio.bssid}: {radio.share:.0f}% of the air, "
            f"{len(radio.clients)} client{'' if len(radio.clients) == 1 else 's'}"
            for radio in radios if radio.share >= 0.5) or "Nothing busy heard yet.")

    def _fill_tables(self):
        snapshot = self.snapshot
        if snapshot is None:
            return
        current = self.inner_tabs.currentWidget()
        if current is self.event_table:
            self._show_events()
        elif isinstance(snapshot, wifi_air.AirSnapshot):
            self._fill_air(snapshot, current)
        else:
            self._fill_normal(snapshot, current)

    def _strong_enough(self, rssi):
        cutoff = self.signal_filter.value()
        return cutoff <= self.signal_filter.minimum() or (rssi is not None and rssi >= cutoff)

    def _shown_text(self, shown, total, what):
        if shown == total:
            return f"{total} {what}"
        return f"{shown} of {total} {what} (weaker than {self.signal_filter.value()} dBm hidden)"

    def _fill_normal(self, snapshot, current):
        connected = snapshot.connection.bssid if snapshot.connection else ""
        if current is self.access_points:
            shown = [ap for ap in snapshot.access_points if self._strong_enough(ap.rssi) or ap.bssid == connected]
            self.access_points.set_rows([(
                ("▸ " if ap.bssid == connected else "") + _short(ap.ssid if not ap.hidden else "(hidden)", 28),
                f"{ap.rssi} dBm", ap.band, str(ap.channel), str(ap.width),
                "" if ap.clients is None else str(ap.clients), "" if ap.busy is None else f"{ap.busy}%",
                ap.standard, ap.security, " ".join(ap.features), _short(ap.vendor, 20), ap.bssid,
                ap.first_seen.strftime("%H:%M:%S"),
            ) for ap in shown])
            counted = self._shown_text(len(shown), len(snapshot.access_points), "access points")
            self.access_points.set_message(f"{counted}"
                                           " in range, strongest first. "
                                           "▸ marks the one this PC is joined to. Clients and Busy come from the "
                                           "access point's own BSS Load, where it sends one.")
        elif current is self.networks:
            self._fill_networks(snapshot.ssids)
        elif current is self.channels:
            self.channels.set_rows([(
                channel.band, str(channel.channel), str(channel.access_points), f"{channel.strongest} dBm",
                "" if channel.busy is None else f"{channel.busy}%",
                str(channel.overlapping) if channel.overlapping else "",
            ) for channel in snapshot.channels])
            self.channels.set_message("Channels in use. Busy is the highest any access point on it reports; "
                                      "Overlapping counts the access points on neighbouring 2.4 GHz channels.")

    def _fill_networks(self, ssids):
        self.networks.set_rows([(
            _short(ssid.name, 32), str(ssid.access_points), ssid.bands, f"{ssid.best_rssi} dBm", ssid.security,
            ssid.vendors,
        ) for ssid in ssids])
        self.networks.set_message(f"{len(ssids)} networks (names), each from one or more access points.")

    def _fill_air(self, snapshot, current):
        now = time.monotonic()
        if current is self.access_points:
            shown = [radio for radio in snapshot.radios if self._strong_enough(radio.rssi)]
            self.access_points.set_rows([(
                _short(radio.ssid or ("(hidden)" if radio.hidden else ""), 28), _signal(radio.rssi),
                str(radio.channel or ""), radio.security, str(len(radio.clients)), f"{radio.share:.0f}%",
                f"{100 * radio.retries / radio.frames:.0f}%" if radio.frames else "", str(radio.beacons),
                bytes_text(radio.data_bytes) if radio.data_bytes else "", " ".join(radio.features),
                _short(radio.vendor, 20), radio.bssid,
            ) for radio in shown])
            self.access_points.set_message(f"{self._shown_text(len(shown), len(snapshot.radios), 'access points')} "
                                           "heard on this channel, strongest first. Airtime is their share of the "
                                           "last second.")
        elif current is self.networks:
            groups = {}
            for radio in snapshot.radios:
                groups.setdefault(radio.ssid if radio.ssid and not radio.hidden else "(hidden)", []).append(radio)
            self._fill_networks(sorted((wifi_watch.Ssid(
                name, len(group), ", ".join(sorted({radio.band for radio in group if radio.band})),
                max((radio.rssi for radio in group if radio.rssi is not None), default=-100),
                ", ".join(sorted({radio.security for radio in group if radio.security})),
                ", ".join(sorted({radio.vendor for radio in group if radio.vendor}))[:60],
            ) for name, group in groups.items()), key=lambda ssid: -ssid.best_rssi))
        elif current is self.channels:
            self.channels.set_rows([])
            self.channels.set_message("Monitor mode hears one channel at a time: switch to Normal mode to see every "
                                      "channel, or hop channels to visit each in turn.")
        elif current is self.clients:
            rows = []
            for station in snapshot.stations[:500]:
                radio = next((r for r in snapshot.radios if r.bssid == station.bssid), None)
                joined = (radio.ssid or station.bssid) if radio else station.bssid
                rate = station.rates.most_common(1)[0][0] if station.rates else None
                maker = self._vendor(station.mac) if not station.randomised else "(private address)"
                rows.append((
                    station.mac, _short(maker, 20), _short(joined, 24), _signal(station.rssi), str(station.frames),
                    f"{100 * station.retries / station.frames:.0f}%" if station.frames else "",
                    bytes_text(station.data_bytes) if station.data_bytes else "",
                    f"{rate:g} Mbps" if rate else "", _short(", ".join(sorted(station.probes)), 40),
                    _ago(datetime.fromtimestamp(time.time() - (now - station.last_seen)), datetime.now()),
                ))
            self.clients.set_rows(rows)
            count = len(snapshot.stations)
            self.clients.set_message(f"{count} device{'' if count == 1 else 's'} heard, busiest first. "
                                     "'Looking for' lists the networks a device asks for by name.")

    def _show_events(self):
        self.event_table.set_rows([(event.when.strftime("%H:%M:%S"), event.text) for event in reversed(self.events)])
        self._color_events()

    def _color_events(self):
        colors = theme.colors()
        events = list(reversed(self.events))
        for row in range(min(self.event_table.table.rowCount(), len(events))):
            item = self.event_table.table.item(row, 1)
            if item is not None:
                item.setForeground(QColor(colors[events[row].color]))

    # -- saving ----------------------------------------------------------------------

    def _ask_path(self, title, name, kinds):
        folder = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        path, _ = QFileDialog.getSaveFileName(self, title, os.path.join(folder, name), kinds)
        return path

    def save_capture(self):
        kept, span = self.buffer.span()
        if not kept:
            QMessageBox.information(self, "Save Capture", "Nothing has been captured yet. Frames are only kept in "
                                                          "monitor mode.")
            return
        path = self._ask_path("Save Capture", f"Wi-Fi capture {datetime.now():%Y-%m-%d %H%M}.pcap",
                              "Capture file (*.pcap)")
        if not path:
            return
        try:
            count = self.buffer.save(path)
        except OSError as exc:
            QMessageBox.critical(self, "Save Failed", f"Could not save the capture:\n{exc}")
            return
        self._show_message(f"Saved {count:,} Wi-Fi frames ({int(span)} seconds) to {path}", 6000)

    def save_events(self):
        if not self.events:
            QMessageBox.information(self, "Save Events", "No events yet.")
            return
        path = self._ask_path("Save Events", f"Wi-Fi events {datetime.now():%Y-%m-%d %H%M}.csv", "CSV file (*.csv)")
        if not path:
            return
        level = {"error": "Problem", "warning": "Warning", "online": "Information", "muted": "Information"}
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(["Time", "Level", "Event"])
                for event in self.events:
                    writer.writerow([event.when.strftime("%Y-%m-%d %H:%M:%S"), level.get(event.color, ""), event.text])
        except OSError as exc:
            QMessageBox.critical(self, "Save Failed", f"Could not save the events:\n{exc}")
            return
        self._show_message(f"Events saved to {path}", 6000)

    # -- site report and closing -------------------------------------------------------

    def connection_rows(self):
        if not self.latest:
            return []
        return connection_rows(self.latest["connection"], self.latest["networks"])

    def report_rows(self):
        """Rows for the site report: the connection, then the findings and problems seen."""
        rows = [row[:2] for row in self.connection_rows()]
        if self.snapshot is not None:
            rows += [("Finding", (finding.text, finding.color)) for finding in self.snapshot.findings
                     if finding.color in ("error", "warning")]
            problems = [event for event in self.events if event.color in ("error", "warning")]
            rows += [(f"Event {event.when:%H:%M}", (event.text, event.color)) for event in problems[-10:]]
        return rows

    def shutdown(self):
        if self.busy():
            self._worker.done.disconnect()
            self._worker.item.disconnect()
            self._worker.request_stop()
