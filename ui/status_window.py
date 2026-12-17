"""Network Status: a small window that stays above the others and shows this PC's connections, live."""

import time

import ipaddress

from PyQt6.QtCore import QEvent, QPoint, QRectF, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QGuiApplication, QPainter
from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

import adapter_status as data
import wifi_info
from scanner_workers import TaskWorker, retain_thread
from ui import icons, theme

POLL_SECONDS = 1.0
WIDTH = 330
TITLES = {data.ETHERNET: "Ethernet", data.WIFI: "Wi-Fi", data.VPN: "VPN"}
ROWS = {
    data.ETHERNET: ("IP address", "Gateway", "Internet", "Up for", "Traffic"),
    data.WIFI: ("Network", "Signal", "Access point", "Radio", "Link rate", "IP address", "Gateway", "Internet",
                "Up for", "Traffic"),
    data.VPN: ("IP address", "Tunnel", "Ping", "Up for", "Traffic"),
}
PING_ROWS = ("Gateway", "Ping")
UP_FOR_TIP = "How long it has been connected. With ≥, it was already connected when this window opened."


def watch(worker):
    """Emits a Snapshot every second until stopped."""
    monitor = data.Monitor()
    try:
        while not worker.stopped():
            worker.item.emit(monitor.poll())
            until = time.monotonic() + POLL_SECONDS
            while time.monotonic() < until and not worker.stopped():
                time.sleep(0.05)
    finally:
        monitor.close()


# -------------------------------------------------------------------- what the values say

def ms_text(milliseconds):
    return "<1 ms" if milliseconds < 1 else f"{milliseconds:.0f} ms"


def ping_text(target, pings):
    last, _average, loss = data.ping_summary(pings)
    if not pings:
        return target
    answer = "no answer" if last is None else ms_text(last)
    return f"{target} · {answer}" + (f" · {loss}% loss" if loss else "")


def internet_text(result):
    """(words, colour role)"""
    if result is None:
        return "Checking…", "muted"
    if result is False:
        return "No internet", "error"
    return f"Online · {ms_text(result)}", "online"


def health(status):
    """Colour role for the light beside the adapter's name."""
    recent = status.pings[-3:]
    if recent and all(ms is None for ms in recent):
        return "error"
    if status.kind == data.WIFI and status.wifi and status.wifi.problem:
        return "warning"
    if status.internet is False or any(ms is None for ms in status.pings[-10:]):
        return "warning"
    if status.kind == data.WIFI and status.wifi and status.wifi.ssid and status.wifi.rssi < -75:
        return "warning"
    if not status.pings and status.internet is None:
        return "muted"
    return "online"


def row_values(status, now, vendor_of):
    """{row: (text, colour role of its light or None)}; rows with no text are hidden."""
    values = {}
    addresses = ", ".join(f"{ip}/{prefix}" for ip, prefix in status.addresses)
    if addresses:
        source = "" if status.kind == data.VPN else " · DHCP" if status.dhcp else " · static"
        values["IP address"] = (addresses + source, None)
    if status.kind != data.VPN:
        values["Gateway"] = (ping_text(status.gateway, status.pings) if status.gateway else "None", None)
        values["Internet"] = internet_text(status.internet) if status.gateway else ("No gateway", "error")
    else:
        values["Tunnel"] = ("All traffic (full tunnel)" if status.carries_internet
                            else "Its own networks only (split tunnel)", None)
        values["Ping"] = (ping_text(status.ping_target, status.pings) if status.ping_target
                          else "Nothing to ping", None)
    up_for = data.duration_text(now - status.up_since)
    values["Up for"] = (("≥ " if status.seen_from_start else "") + up_for, None)
    values["Traffic"] = (f"↓ {data.rate_text(status.receive_rate)}    ↑ {data.rate_text(status.send_rate)}", None)

    wifi = status.wifi
    if status.kind == data.WIFI and wifi is not None:
        if wifi.problem:
            values["Network"] = (wifi.problem, "warning")
        elif wifi.ssid:
            words, role = wifi_info.rate_signal(wifi.rssi)
            values["Network"] = (wifi.ssid, None)
            values["Signal"] = (f"{wifi.rssi} dBm · {wifi.quality}% · {words}", role)
            vendor = vendor_of(wifi.bssid) if vendor_of else ""
            maker = f" · {vendor}" if vendor and vendor != "Unknown" else ""
            values["Access point"] = (f"{wifi.ap_name} · {wifi.bssid}" if wifi.ap_name else wifi.bssid + maker, None)
            radio = [part for part in (wifi.band, f"ch {wifi.channel}" if wifi.channel else "", wifi.standard)
                     if part and part != "Unknown"]
            values["Radio"] = (" · ".join(radio), None)
            values["Link rate"] = (f"↓ {wifi.receive:g}    ↑ {wifi.transmit:g} Mbps", None)
    return values


# -------------------------------------------------------------------- small painted parts

class Dot(QWidget):
    def __init__(self, size=8):
        super().__init__()
        self.setFixedSize(size, size)
        self._role = "muted"

    def set_role(self, role):
        if role != self._role:
            self._role = role
            self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(theme.colors()[self._role]))
        painter.drawEllipse(QRectF(0.5, 0.5, self.width() - 1, self.height() - 1))


class PingStrip(QWidget):
    """The last pings as bars, newest on the right: taller is slower, a red bar got no answer."""

    def __init__(self):
        super().__init__()
        self.setFixedSize(data.HISTORY * 2, 14)
        self.setToolTip("The last pings, newest on the right. Taller is slower; red got no answer.")
        self._pings = []

    def set_pings(self, pings):
        if pings != self._pings:
            self._pings = list(pings[-data.HISTORY:])
            self.update()

    def paintEvent(self, _event):
        colors = theme.colors()
        painter = QPainter(self)
        height = self.height()
        painter.fillRect(0, height - 1, self.width(), 1, QColor(colors["border"]))
        answered = [ms for ms in self._pings if ms is not None]
        scale = max(20.0, max(answered, default=0.0))
        x = self.width() - 2 * len(self._pings)
        for ms in self._pings:
            if ms is None:
                bar, color = height, colors["error"]
            else:
                bar = max(2, round(height * ms / scale))
                color = colors["warning"] if ms >= 100 else colors["online"]
            painter.fillRect(x, height - bar, 1, bar, QColor(color))
            x += 2


class StatusButton(QToolButton):
    """The icon beside the tabs that opens the window."""

    def __init__(self):
        super().__init__()
        self.setCheckable(True)
        self.setFixedSize(24, 22)
        self.setAccessibleName("Network Status")
        self.setToolTip("<b>Network Status</b><p>A small window, always on top, showing this PC's Ethernet, "
                        "Wi-Fi and VPN connections live. <b>Static</b> and <b>DHCP</b> change this PC's IP address "
                        "quickly.</p>")
        self._draw()

    def _draw(self):
        colors = theme.colors()
        self.setIcon(icons.icon("status", colors["muted"], colors["accent"]))

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange:
            self._draw()


# -------------------------------------------------------------------- one connection

class AdapterCard(QFrame):
    def __init__(self, kind):
        super().__init__()
        self.setObjectName("statusCard")
        self.kind = kind
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 9)
        layout.setSpacing(5)

        header = QHBoxLayout()
        header.setSpacing(6)
        self.light = Dot(9)
        self.title = QLabel(TITLES[kind])
        self.title.setObjectName("statusCardTitle")
        self.name = QLabel()
        self.name.setObjectName("mutedLabel")
        self.default_tag = QLabel("Internet")
        self.default_tag.setObjectName("statusTag")
        self.default_tag.setToolTip("Windows sends internet traffic through this connection")
        self.speed = QLabel()
        self.speed.setObjectName("mutedLabel")
        header.addWidget(self.light)
        header.addWidget(self.title)
        header.addWidget(self.name, 1)
        header.addWidget(self.default_tag)
        header.addWidget(self.speed)
        layout.addLayout(header)

        grid = QGridLayout()
        grid.setContentsMargins(15, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(3)
        grid.setColumnStretch(1, 1)
        self.rows = {}
        for number, row in enumerate(ROWS[kind]):
            label = QLabel(row)
            label.setObjectName("mutedLabel")
            value = QLabel()
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value.setWordWrap(True)
            light = Dot(7)
            light.setVisible(False)
            line = QHBoxLayout()
            line.setSpacing(5)
            line.addWidget(light, 0, Qt.AlignmentFlag.AlignVCenter)
            line.addWidget(value, 1)
            strip = None
            if row in PING_ROWS:
                strip = PingStrip()
                line.addWidget(strip, 0, Qt.AlignmentFlag.AlignVCenter)
            if row == "Up for":
                label.setToolTip(UP_FOR_TIP)
                value.setToolTip(UP_FOR_TIP)
            grid.addWidget(label, number, 0, Qt.AlignmentFlag.AlignTop)
            grid.addLayout(line, number, 1)
            self.rows[row] = (label, value, light, strip)
        layout.addLayout(grid)

    def show_status(self, status, now, vendor_of):
        self.light.set_role(health(status))
        self.name.setText(status.name if status.name != TITLES[status.kind] else "")
        self.name.setToolTip(status.description)
        self.title.setToolTip(status.description)
        self.default_tag.setVisible(status.carries_internet)
        speed = data.link_speed_text(status.link_speed) if status.kind == data.ETHERNET else ""
        self.speed.setText(speed)
        self.speed.setVisible(bool(speed))

        values = row_values(status, now, vendor_of)
        for row, (label, value, light, strip) in self.rows.items():
            text, role = values.get(row, ("", None))
            for widget in (label, value):
                widget.setVisible(bool(text))
            value.setText(text)
            light.setVisible(bool(text) and role is not None)
            if role:
                light.set_role(role)
            if strip is not None:
                strip.setVisible(bool(text) and bool(status.ping_target))
                strip.set_pings(status.pings)


# -------------------------------------------------------------------- quick IP change

def change_target(adapters):
    """The adapter the Static and DHCP buttons change: Ethernet first, else the one carrying the internet,
    else any but a VPN. None if there is none."""
    usable = [status for status in adapters if status.kind != data.VPN]
    return (next((status for status in usable if status.kind == data.ETHERNET), None)
            or next((status for status in usable if status.carries_internet), None)
            or (usable[0] if usable else None))


def current_values(status):
    """The adapter's settings as {ip, mask, gateway, dns1, dns2}, to start the dialog from."""
    values = dict.fromkeys(("ip", "mask", "gateway", "dns1", "dns2"), "")
    if status is not None and status.addresses:
        ip, prefix = status.addresses[0]
        values["ip"], values["mask"] = ip, str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
        values["gateway"] = status.gateway
        values["dns1"], values["dns2"] = (list(status.dns) + ["", ""])[:2]
    return values


class StaticIpDialog(QDialog):
    """Asks for an adapter's fixed IP settings, with the IP Settings tab's presets to pick from."""

    def __init__(self, parent, adapters, target, presets):
        super().__init__(parent)
        from ui.ip_tab import clean_ip_values

        self._clean = clean_ip_values
        self._adapters = adapters
        self.values = None
        self.setWindowTitle("Static IP Address")
        layout = QVBoxLayout(self)
        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        self.adapter_combo = QComboBox()
        for status in adapters:
            self.adapter_combo.addItem(f"{status.name} ({TITLES[status.kind]})", status.index)
        self.adapter_combo.setCurrentIndex(max(0, self.adapter_combo.findData(target.index)))
        self.adapter_combo.currentIndexChanged.connect(self._adapter_changed)
        form.addRow("Adapter", self.adapter_combo)
        self._presets = presets
        self.preset_combo = QComboBox()
        self.preset_combo.addItem("Choose a preset…" if presets else "No presets saved (see IP Settings)")
        for preset in presets:
            self.preset_combo.addItem(f"{preset['name']}  –  {preset['ip']}")
        self.preset_combo.setEnabled(bool(presets))
        self.preset_combo.activated.connect(self._preset_chosen)
        form.addRow("Preset", self.preset_combo)
        self.edits = {}
        for key, label, hint in (("ip", "IP address", "e.g. 192.168.1.50"), ("mask", "Subnet mask", "255.255.255.0 or 24"),
                                 ("gateway", "Gateway", "optional"), ("dns1", "DNS server", "optional"),
                                 ("dns2", "Second DNS", "optional")):
            edit = QLineEdit()
            edit.setPlaceholderText(hint)
            edit.returnPressed.connect(self.accept)
            self.edits[key] = edit
            form.addRow(label, edit)
        layout.addLayout(form)
        self.error = QLabel()
        self.error.setWordWrap(True)
        self.error.setStyleSheet(f"color: {theme.colors()['error']}; font-weight: 600;")
        self.error.setVisible(False)
        layout.addWidget(self.error)
        note = QLabel("Windows asks for administrator approval to apply it.")
        note.setObjectName("mutedLabel")
        layout.addWidget(note)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Apply")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.setMinimumWidth(340)
        self._adapter_changed()

    def adapter(self):
        return next(status for status in self._adapters if status.index == self.adapter_combo.currentData())

    def _adapter_changed(self, _index=None):
        status = self.adapter()
        # A static adapter starts from what it has; one on DHCP from an empty form (its lease is no use).
        values = current_values(status) if not status.dhcp else dict(current_values(None), mask="255.255.255.0")
        self._fill(values)

    def _preset_chosen(self, index):
        if index > 0:
            self._fill(self._presets[index - 1])

    def _fill(self, values):
        for key, edit in self.edits.items():
            edit.setText(values.get(key, ""))

    def accept(self):
        try:
            self.values = self._clean({key: edit.text() for key, edit in self.edits.items()})
        except ValueError as exc:
            self.error.setText(f"Please check the addresses: {exc}")
            self.error.setVisible(True)
            return
        super().accept()


# -------------------------------------------------------------------- the window

class NetworkStatusWindow(QWidget):
    closed = pyqtSignal()

    def __init__(self, settings, vendor_of=None, ip_changer=None):
        """ip_changer: has quick_set_static(name, values), quick_set_dhcp(name) and ip_presets(); the main window."""
        self._settings = settings
        self._ip_changer = ip_changer
        self._adapters = []  # the last snapshot's
        self._on_top = settings.value("status_window_on_top", True, type=bool)
        super().__init__(None, self._flags())
        self.setWindowTitle("Network Status")
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground, True)  # for the rounded corners
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating, True)
        self._vendor_of = vendor_of
        self._worker = None
        self._cards = {}  # (index, kind) -> AdapterCard
        self._build()
        self._restyle()

    def _flags(self):
        flags = Qt.WindowType.Tool | Qt.WindowType.FramelessWindowHint
        return flags | Qt.WindowType.WindowStaysOnTopHint if self._on_top else flags

    def _build(self):
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSizeConstraint(QLayout.SizeConstraint.SetFixedSize)  # the window fits what it shows
        panel = QFrame()
        panel.setObjectName("statusPanel")
        panel.setFixedWidth(WIDTH)
        outer.addWidget(panel)
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(10, 6, 8, 10)
        layout.setSpacing(8)

        self.header = QWidget()
        self.header.setCursor(Qt.CursorShape.SizeAllCursor)
        self.header.setToolTip("Drag to move")
        header = QHBoxLayout(self.header)
        header.setContentsMargins(2, 0, 0, 0)
        header.setSpacing(4)
        title = QLabel("Network Status")
        title.setObjectName("statusCardTitle")
        title.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.pin_button = QToolButton()
        self.pin_button.setCheckable(True)
        self.pin_button.setChecked(self._on_top)
        self.pin_button.setFixedSize(24, 24)
        self.pin_button.setToolTip("Keep this window above all others")
        self.pin_button.toggled.connect(self._set_on_top)
        self.static_button = QToolButton()
        self.static_button.setText("Static")
        self.static_button.clicked.connect(self._static_clicked)
        self.dhcp_button = QToolButton()
        self.dhcp_button.setText("DHCP")
        self.dhcp_button.clicked.connect(self._dhcp_clicked)
        for button in (self.static_button, self.dhcp_button):
            button.setFixedHeight(24)
            button.setObjectName("ipModeOff")
            button.setEnabled(False)
            button.setVisible(self._ip_changer is not None)
        self.close_button = QToolButton()
        self.close_button.setText("✕")
        self.close_button.setFixedSize(24, 24)
        self.close_button.setToolTip("Close")
        self.close_button.clicked.connect(self.close)
        header.addWidget(title)
        header.addStretch(1)
        header.addWidget(self.static_button)
        header.addWidget(self.dhcp_button)
        header.addSpacing(4)
        header.addWidget(self.pin_button)
        header.addWidget(self.close_button)
        self.header.installEventFilter(self)
        layout.addWidget(self.header)

        internet = QHBoxLayout()
        internet.setContentsMargins(2, 0, 0, 0)
        internet.setSpacing(6)
        self.internet_light = Dot(9)
        self.internet_label = QLabel("Reading the connections…")
        self.internet_label.setWordWrap(True)
        internet.addWidget(self.internet_light)
        internet.addWidget(self.internet_label, 1)
        layout.addLayout(internet)
        self.note = QLabel()  # what a Static or DHCP click did, for a few seconds
        self.note.setWordWrap(True)
        self.note.setVisible(False)
        layout.addWidget(self.note)
        self._note_timer = QTimer(self)
        self._note_timer.setSingleShot(True)
        self._note_timer.timeout.connect(lambda: self.note.setVisible(False))

        self.cards_layout = QVBoxLayout()
        self.cards_layout.setSpacing(8)
        layout.addLayout(self.cards_layout)
        self.empty_label = QLabel("Not connected to any network.")
        self.empty_label.setObjectName("mutedLabel")
        self.empty_label.setVisible(False)
        layout.addWidget(self.empty_label)

    def _restyle(self):
        c = theme.colors()
        self.setStyleSheet(f"""
            QFrame#statusPanel {{ background: {c["window"]}; border: 1px solid {c["border_strong"]};
                                  border-radius: 10px; }}
            QFrame#statusCard {{ background: {c["surface"]}; border: 1px solid {c["border"]}; border-radius: 8px; }}
            QLabel#statusCardTitle {{ font-weight: 600; }}
            QLabel#statusTag {{ color: {c["accent"]}; border: 1px solid {c["accent"]}; border-radius: 4px;
                                padding: 0 4px; font-size: 8pt; }}
            QToolButton#ipModeOn {{ background: {c["accent"]}; color: {c["accent_text"]}; border: 1px solid
                                    {c["accent"]}; border-radius: 5px; padding: 0 7px; font-weight: 600; }}
            QToolButton#ipModeOff {{ background: transparent; color: {c["muted"]}; border: 1px solid {c["border"]};
                                     border-radius: 5px; padding: 0 7px; }}
            QToolButton#ipModeOff:hover {{ border-color: {c["border_strong"]}; color: {c["text"]}; }}
            QToolButton#ipModeOn:disabled, QToolButton#ipModeOff:disabled {{ color: {c["muted"]};
                                     background: transparent; border-color: {c["border"]}; }}
        """)
        self.pin_button.setIcon(icons.icon("pin", c["muted"], c["accent"]))

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and not getattr(self, "_restyling", False):
            self._restyling = True  # setting the style sheet sends another palette change
            try:
                self._restyle()
            finally:
                self._restyling = False

    # ---------------------------------------------------------------- quick IP change

    def _show_ip_mode(self):
        target = change_target(self._adapters)
        static = target is not None and not target.dhcp
        for button, on in ((self.static_button, static), (self.dhcp_button, target is not None and not static)):
            button.setEnabled(target is not None)
            name = "ipModeOn" if on else "ipModeOff"
            if button.objectName() != name:
                button.setObjectName(name)
                button.style().unpolish(button)
                button.style().polish(button)
        if target is None:
            tip = "No Ethernet or Wi-Fi connection to change"
            self.static_button.setToolTip(tip)
            self.dhcp_button.setToolTip(tip)
            return
        address = target.addresses[0][0] if target.addresses else "no address"
        self.static_button.setToolTip(
            f"<b>{target.name}</b> has a fixed address ({address}). Click to change it." if static
            else f"Give <b>{target.name}</b> a fixed (static) IP address")
        self.dhcp_button.setToolTip(
            f"<b>{target.name}</b> gets its address by DHCP ({address})" if not static
            else f"Set <b>{target.name}</b> to get its address by DHCP")

    def beside(self, size):
        """Where a window of this size goes next to this one without covering it: to the left, else the right,
        else below or above; kept on the screen."""
        frame = self.frameGeometry()
        screen = (self.screen() or QGuiApplication.primaryScreen()).availableGeometry()
        gap = 8
        top = min(max(frame.top(), screen.top()), screen.bottom() - size.height())
        left = min(max(frame.left(), screen.left()), screen.right() - size.width())
        for x, y in ((frame.left() - gap - size.width(), top), (frame.right() + gap, top),
                     (left, frame.bottom() + gap), (left, frame.top() - gap - size.height())):
            if (screen.left() <= x and x + size.width() <= screen.right() + 1
                    and screen.top() <= y and y + size.height() <= screen.bottom() + 1):
                return QPoint(x, y)
        return QPoint(frame.left() - gap - size.width(), top)  # no room anywhere: at least not on top of it

    def _say(self, text, role="muted"):
        self.note.setText(text)
        self.note.setStyleSheet(f"color: {theme.colors()[role]};")
        self.note.setVisible(True)
        self._note_timer.start(8000)

    def _static_clicked(self):
        target = change_target(self._adapters)
        if target is None or self._ip_changer is None:
            return
        adapters = [status for status in self._adapters if status.kind != data.VPN]
        dialog = StaticIpDialog(self, adapters, target, self._ip_changer.ip_presets())
        if self._on_top:  # or this window, always on top, covers it
            dialog.setWindowFlag(Qt.WindowType.WindowStaysOnTopHint, True)
        dialog.adjustSize()
        dialog.move(self.beside(dialog.frameGeometry().size()))
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        adapter, values = dialog.adapter(), dialog.values
        if self._ip_changer.quick_set_static(adapter.name, values):
            self._say(f"Setting {adapter.name} to {values['ip']}: approve the administrator prompt.")
        else:
            self._say(f"Could not change {adapter.name}.", "error")

    def _dhcp_clicked(self):
        target = change_target(self._adapters)
        if target is None or self._ip_changer is None:
            return
        if target.dhcp:
            self._say(f"{target.name} already gets its address by DHCP.")
            return
        if self._ip_changer.quick_set_dhcp(target.name):
            self._say(f"Setting {target.name} to DHCP: approve the administrator prompt.")
        else:
            self._say(f"Could not change {target.name}.", "error")

    def eventFilter(self, watched, event):
        if (watched is self.header and event.type() == QEvent.Type.MouseButtonPress
                and event.button() == Qt.MouseButton.LeftButton and self.windowHandle() is not None):
            self.windowHandle().startSystemMove()  # Windows moves it, snapping included
            return True
        return super().eventFilter(watched, event)

    def _set_on_top(self, on_top):
        self._on_top = on_top
        self._settings.setValue("status_window_on_top", on_top)
        position = self.pos()
        self.setWindowFlags(self._flags())  # this hides the window
        self.move(position)
        self.show()

    # ---------------------------------------------------------------- place and lifetime

    def present(self, near=None):
        """Shows the window where it last was, or at the top right of `near`'s screen."""
        if not self.isVisible():
            saved = self._settings.value("status_window_pos")
            screen = QGuiApplication.screenAt(saved) if isinstance(saved, QPoint) else None
            if screen is None:
                screen = (near.screen() if near is not None else None) or QGuiApplication.primaryScreen()
                area = screen.availableGeometry()
                saved = QPoint(area.right() - WIDTH - 24, area.top() + 24)
            self.move(saved)
        self.show()
        self.raise_()

    def showEvent(self, event):
        super().showEvent(event)
        if self._worker is None:
            self._worker = TaskWorker(watch)
            self._worker.item.connect(self._show_snapshot)
            retain_thread(self._worker).start()

    def closeEvent(self, event):
        self._settings.setValue("status_window_pos", self.pos())
        self.stop()
        super().closeEvent(event)
        self.closed.emit()

    def stop(self):
        worker, self._worker = self._worker, None
        if worker is not None:
            worker.item.disconnect(self._show_snapshot)
            worker.request_stop()

    # ---------------------------------------------------------------- the live part

    def _show_snapshot(self, snapshot):
        now = time.monotonic()
        self._adapters = list(snapshot.adapters)
        self._show_ip_mode()
        if snapshot.problem:
            self.internet_light.set_role("error")
            self.internet_label.setText(snapshot.problem)
        else:
            words, role = internet_text(snapshot.internet)
            if words == "Checking…":
                words = "Checking the internet…"
            elif snapshot.internet_adapter and snapshot.internet is not False:
                words = f"Internet: {words[0].lower()}{words[1:]} · via {snapshot.internet_adapter}"
            elif snapshot.internet is not False:
                words = f"Internet: {words[0].lower()}{words[1:]}"
            self.internet_light.set_role(role)
            self.internet_label.setText(words)

        keys = [(status.index, status.kind) for status in snapshot.adapters]
        if keys != list(self._cards):
            old = self._cards
            self._cards = {key: old.pop(key, None) or AdapterCard(key[1]) for key in keys}
            for card in old.values():
                card.deleteLater()
            for card in self._cards.values():  # in order: re-adding a widget moves it to the end
                self.cards_layout.addWidget(card)
        for status in snapshot.adapters:
            self._cards[(status.index, status.kind)].show_status(status, now, self._vendor_of)
        self.empty_label.setVisible(not snapshot.adapters and not snapshot.problem)
