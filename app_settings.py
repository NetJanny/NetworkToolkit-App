"""Every setting the Settings tab offers: its default, its limits, and where it takes effect.

Settings are kept in settings.ini (QSettings). `get` always returns a usable value: anything
missing, damaged or out of range gives the default. `apply` hands the advanced values to the
modules that use them, so those modules keep plain constants and stay easy to test.
"""

import ipaddress
from dataclasses import dataclass

DATE_FORMATS = {
    "long": ("17 December 2026", "%d %B %Y"),
    "dmy": ("17/12/2026", "%d/%m/%Y"),
    "mdy": ("12/17/2026", "%m/%d/%Y"),
    "iso": ("2026-12-17", "%Y-%m-%d"),
}

# Columns of the device list in the site report, after the IP address (always shown).
DEVICE_COLUMNS = (
    ("name", "Name"),
    ("model", "Maker and model"),
    ("mac", "MAC address"),
    ("status", "Status"),
    ("ports", "Open ports"),
)

PORT_PRESETS = (
    ("Quick", "22,80,443,445,8080,8443"),
    ("Common services", "22,23,25,53,80,110,135,139,143,443,445,993,995,3389"),
    ("CCTV", "80,443,554,8000,8080,8443,37777,37778"),
    ("Network equipment", "22,23,80,443,8080,8291,8443,8728,8880"),
    ("Windows and servers", "53,88,135,139,389,443,445,1433,3306,3389,5985"),
    ("Remote access", "22,23,443,3389,5900,5938"),
)

DEFAULT_TARGETS = "1.1.1.1, 8.8.8.8"


@dataclass(frozen=True)
class Option:
    default: object
    low: float | None = None
    high: float | None = None
    choices: tuple = ()


OPTIONS = {
    # Performance and scanning
    "max_threads": Option(20, 1, 40),
    "chunk_size": Option(50, 10, 100),
    "ports_list": Option(PORT_PRESETS[0][1]),
    "strip_localdomain": Option(True),
    "auto_port_scan": Option(True),
    "port_names": Option(""),
    # Diagnostics
    "log_level": Option("errors", choices=("errors", "normal", "detailed")),
    "use_npcap": Option(True),
    # Advanced
    "port_timeout": Option(1.0, 0.2, 10.0),
    "arp_listen": Option(1.5, 0.5, 10.0),
    "internet_targets": Option(DEFAULT_TARGETS),
    "status_ping_seconds": Option(2.0, 1.0, 60.0),
    "status_internet_seconds": Option(5.0, 2.0, 300.0),
    "cctv_snapshot_seconds": Option(1.5, 0.5, 30.0),
    "tw_broadcast_storm": Option(500, 50, 100000),
    "tw_broadcast_high": Option(100, 10, 100000),
    "tw_multicast_flood": Option(2000, 100, 1000000),
    "tw_chatty_rate": Option(50, 5, 100000),
    # Site report
    "report_company": Option(""),
    "report_footer": Option(""),
    "report_heading_color": Option(""),
    "report_page_size": Option("A4", choices=("A4", "Letter")),
    "report_orientation": Option("landscape", choices=("landscape", "portrait")),
    "report_date_format": Option("long", choices=tuple(DATE_FORMATS)),
    "report_file_pattern": Option("Network report - {site} {date}"),
    "report_default_folder": Option(""),
    "report_after_save": Option("ask", choices=("ask", "open", "nothing")),
    "report_save_both": Option(False),
    "report_sections": Option("*"),  # "*": every section that has something
    "report_serials": Option(False),
    "report_notes": Option(False),
    "report_device_columns": Option(",".join(key for key, _ in DEVICE_COLUMNS)),
    "report_skip_offline": Option(False),
    "report_hide_external_ip": Option(False),
}

ADVANCED_KEYS = (
    "port_timeout", "arp_listen", "internet_targets", "status_ping_seconds", "status_internet_seconds",
    "cctv_snapshot_seconds", "tw_broadcast_storm", "tw_broadcast_high", "tw_multicast_flood", "tw_chatty_rate",
)

# Kept by "Reset all settings": undoing the temporary DHCP server's address change, an update
# waiting to install, the tour and the "Before you start" notice.
PROTECTED_KEYS = ("dhcp_server_restore", "pending_update", "tutorial_shown", "notice_seen")

# Window size and position, and the Net Scan columns: "Reset window and column layout".
LAYOUT_KEYS = ("geometry", "net_scan_column_order", "device_online_tool/geometry", "status_window_pos")
LAYOUT_PREFIXES = ("column_width_",)


def reset_layout(settings):
    for key in settings.allKeys():
        if key in LAYOUT_KEYS or key.startswith(LAYOUT_PREFIXES):
            settings.remove(key)
    settings.sync()


def get(settings, key):
    """The setting's value, or its default if missing, damaged or out of range."""
    option = OPTIONS[key]
    default = option.default
    try:
        value = settings.value(key, default, type=type(default))
    except (TypeError, ValueError):
        return default
    if value is None:
        return default
    if option.choices and value not in option.choices:
        return default
    if option.low is not None and not option.low <= value <= option.high:
        return default
    return value


def put(settings, key, value):
    settings.setValue(key, value)


def restore_defaults(settings, keys):
    for key in keys:
        settings.remove(key)


def reset_all(settings):
    """Forget every setting except PROTECTED_KEYS."""
    kept = {key: settings.value(key) for key in PROTECTED_KEYS if settings.contains(key)}
    settings.clear()
    for key, value in kept.items():
        settings.setValue(key, value)
    settings.sync()


def parse_targets(text):
    """'1.1.1.1, 9.9.9.9:53' -> [("1.1.1.1", 443), ("9.9.9.9", 53)]. Invalid entries are left out."""
    targets = []
    for part in str(text or "").replace(";", ",").split(","):
        host, _, port = part.strip().partition(":")
        try:
            ip = str(ipaddress.IPv4Address(host))
        except ValueError:
            continue
        if port and not (port.isdigit() and 0 < int(port) < 65536):
            continue
        target = (ip, int(port) if port else 443)
        if target not in targets:
            targets.append(target)
    return targets


def targets_valid(text):
    parts = [part for part in str(text or "").replace(";", ",").split(",") if part.strip()]
    return bool(parts) and len(parse_targets(text)) == len(parts)


def parse_port_names(text):
    """'554=rtsp, 37777 = dahua' -> {554: "rtsp", 37777: "dahua"}."""
    names = {}
    for part in str(text or "").split(","):
        port, _, name = part.partition("=")
        port, name = port.strip(), name.strip()
        if port.isdigit() and 0 < int(port) < 65536 and name:
            names[int(port)] = name
    return names


def port_names_valid(text):
    parts = [part for part in str(text or "").split(",") if part.strip()]
    return len(parse_port_names(text)) == len(parts)


def apply(settings):
    """Hand the current advanced settings to the modules that use them."""
    import adapter_status
    import connection_check
    import line_quality
    import scanner_workers
    import traffic_watch
    from ui import cctv_views

    scanner_workers.PortScanWorker.PORT_TIMEOUT = get(settings, "port_timeout")
    scanner_workers.ArpScanWorker.RAW_ARP_TIMEOUT = get(settings, "arp_listen")
    scanner_workers.ArpScanWorker.USE_NPCAP = get(settings, "use_npcap")

    targets = tuple(parse_targets(get(settings, "internet_targets"))) or tuple(parse_targets(DEFAULT_TARGETS))
    connection_check.INTERNET_HOSTS = targets
    adapter_status.INTERNET_HOSTS = targets
    line_quality.INTERNET_TARGET = targets[0][0]

    adapter_status.PING_SECONDS = get(settings, "status_ping_seconds")
    adapter_status.INTERNET_SECONDS = get(settings, "status_internet_seconds")
    cctv_views.SnapshotPoller.INTERVAL = get(settings, "cctv_snapshot_seconds")

    traffic_watch.BROADCAST_STORM = get(settings, "tw_broadcast_storm")
    traffic_watch.BROADCAST_HIGH = get(settings, "tw_broadcast_high")
    traffic_watch.MULTICAST_FLOOD = get(settings, "tw_multicast_flood")
    traffic_watch.CHATTY_RATE = get(settings, "tw_chatty_rate")
