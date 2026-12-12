"""Wi-Fi Info card: the current connection, live, and the networks around it."""

import time

from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtGui import QDesktopServices
from PyQt6.QtWidgets import QPushButton, QSplitter

import wifi_info
from ui.tool_base import RunTool
from ui.widgets import GridTable, ResultTable

REFRESH_SECONDS = 2.0
SCAN_SECONDS = 10.0


def watch(worker):
    """Emits {"connection", "networks"} every two seconds until stopped."""
    with wifi_info.Wlan() as wlan:
        next_scan = 0.0
        while not worker.stopped():
            adapters = wlan.adapters()
            if not adapters:
                raise wifi_info.WifiError("This PC has no Wi-Fi adapter, or it is turned off.")
            # The connected adapter, or else the first
            guid, name, connected = next((adapter for adapter in adapters if adapter[2]), adapters[0])
            if time.monotonic() >= next_scan:
                wlan.scan(guid)
                next_scan = time.monotonic() + SCAN_SECONDS
            try:
                connection = wlan.connection(guid, name) if connected else None
            except wifi_info.LocationOffError:
                raise
            except wifi_info.WifiError:
                connection = None  # it disconnected just now
            worker.item.emit({"connection": connection, "networks": wlan.networks(guid)})
            refresh = time.monotonic() + REFRESH_SECONDS
            while time.monotonic() < refresh and not worker.stopped():
                time.sleep(0.05)


class WifiTool(RunTool):
    def __init__(self, mono_font, show_message):
        super().__init__("Show Wi-Fi", show_message)
        self.location_button = QPushButton("Open Location Settings")
        self.location_button.setMinimumHeight(30)
        self.location_button.setVisible(False)
        self.location_button.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("ms-settings:privacy-location"))
        )
        self.controls.insertWidget(1, self.location_button)
        self.body.addLayout(self.controls)
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(9)
        self.result = ResultTable(mono_font, "Shows this connection's signal, channel and speed, live.")
        self.result.copied.connect(show_message)
        self.nearby = GridTable(
            mono_font, ["Network", "Signal", "Band", "Ch", "MHz", "Security", "Access point"], "Networks in range",
        )
        self.nearby.copied.connect(show_message)
        splitter.addWidget(self.result)
        splitter.addWidget(self.nearby)
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)
        self.body.addWidget(splitter, 1)
        self.latest = None

    def start(self):
        self.location_button.setVisible(False)
        self.latest = None
        self.result.clear_rows()
        self.result.set_message("Reading the Wi-Fi details…")
        self.nearby.set_rows([])
        self._location_off = False

        def job(worker):
            try:
                watch(worker)
            except wifi_info.LocationOffError:
                self._location_off = True
                raise

        self.run_job(job)

    def connection_rows(self):
        connection, networks = self.latest["connection"], self.latest["networks"]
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

    def network_rows(self):
        return [(n.ssid, f"{n.rssi} dBm", n.band, str(n.channel), str(n.width), n.security, n.bssid)
                for n in self.latest["networks"]]

    def on_item(self, item):
        self.latest = item
        self.result.set_rows(self.connection_rows())
        connection = item["connection"]
        if connection is None:
            self.result.set_message("Not connected to Wi-Fi.", "warning")
        else:
            words, color = wifi_info.rate_signal(connection.rssi)
            self.result.set_message(f"{words} signal. Updates until you press Stop.", color)
        self.nearby.set_rows(self.network_rows())
        self.nearby.set_message(f"{len(item['networks'])} access points in range, strongest first")

    def on_done(self, error, stopped):
        if error:
            self.collected_at = None
            self.latest = None
            self.result.clear_rows()
            self.nearby.set_rows([])
            self.result.set_message(error, "error")
            self.location_button.setVisible(self._location_off)
        elif self.latest and self.latest["connection"]:
            self.result.set_message("Stopped. Click a row to copy its value.")
