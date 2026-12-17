"""Collects what the app has found since it was opened, for the site report."""

import ipaddress
from datetime import datetime

import app_settings
from cctv import device_types
from site_report import Section
from ui import cctv_tab, unifi_tab
from ui.connection_check_tool import STATES
from ui.net_scan_tab import ONLINE_STATES
from ui.speedtest_tool import result_rows


def _ip_order(ip):
    try:
        return int(ipaddress.IPv4Address(ip))
    except ValueError:
        return 0


def _network(window):
    section = Section("network", "This PC's network")
    for name, data in sorted(getattr(window, "_windows_interface_inventory", {}).items()):
        section.rows += [
            (name, None),
            ("IP address", f"{data['ip']} / {window._prefix_length_to_netmask(data['prefix_length'])}"),
            ("Gateway", data["gateway"] or "None"),
            ("DNS servers", ", ".join(data["dns"]) or "None"),
        ]
    if section.rows:
        section.collected_at = datetime.now()
    return section


def _check(window):
    tool = window.connection_check_tool
    rows = [(step.name, (step.detail, STATES[step.state][1])) for step in tool.steps]
    return Section("check", "Connection check", tool.collected_at, tool.summary, rows=rows)


def _switch(window):
    return Section("switch", "Switch port", getattr(window, "_lldp_found_at", None), rows=list(window._lldp_rows))


def _dhcp(window):
    tool = window.dhcp_tool
    intro = "More than one DHCP server answered." if tool.several() else "" if tool.offers else "No DHCP server answered."
    return Section("dhcp", "DHCP servers", tool.collected_at, intro, rows=tool.rows())


def _without_serials(window, with_serials):
    """Some cameras give their serial number as their name. Returns what to show for a name."""
    serials = set() if with_serials else {d.serial.upper() for d in window._cctv_devices.values() if d.serial}
    return lambda name: "" if name.split(".")[0].upper() in serials else name


def _device_columns(settings):
    chosen = set(app_settings.get(settings, "report_device_columns").split(","))
    return [(key, title) for key, title in app_settings.DEVICE_COLUMNS if key in chosen]


def _devices(window, with_serials, with_notes):
    table, rows = window.device_table, []
    clean = _without_serials(window, with_serials)
    columns = _device_columns(window.settings)
    skip_offline = app_settings.get(window.settings, "report_skip_offline")
    left_out = 0
    for row in range(table.rowCount()):
        text = [table.item(row, column).text() for column in range(2, 10)]
        state = table.item(row, 7).data(0x0100)
        if skip_offline and state == "offline":
            left_out += 1
            continue
        online = {"online": "Online", "no_ping": "Up, ignores ping", "offline": "Offline"}.get(state, "Not checked")
        values = {
            "name": "" if text[0] == "---" else clean(text[0]),
            "model": table.item(row, 5).text(),
            "mac": text[2],
            "status": (online, ONLINE_STATES[state][1]),
            "ports": "" if text[6] == "---" else text[6],
        }
        rows.append([text[1]] + [values[key] for key, _ in columns] + ([text[7]] if with_notes else []))
    rows.sort(key=lambda row: _ip_order(row[0]))
    headers = ["IP address"] + [title for _, title in columns]
    intro = f"{len(rows)} device{'s' if len(rows) != 1 else ''}"
    if left_out:
        intro += f", not counting {left_out} offline"
    return Section("devices", "Devices", window._scan_finished_at if rows else None,
                   intro, headers + (["Notes"] if with_notes else []), rows)


def _conflicts(window):
    users = {ip: set(macs) for ip, macs in getattr(window, "_shared_ips", {}).items()}
    for device in window._cctv_devices.values():
        if device.shared_with:
            users.setdefault(device.ip, set()).update(mac for mac in (device.mac, *device.shared_with) if mac)
    rows = [[ip, ", ".join(sorted(macs))] for ip, macs in sorted(users.items(), key=lambda item: _ip_order(item[0]))]
    found_at = max(filter(None, (window._scan_finished_at, window._cctv_finished_at)), default=None)
    return Section("conflicts", "IP conflicts", found_at if rows else None,
                   "These addresses are used by more than one device. Each device needs its own.",
                   ["IP address", "MAC addresses using it"], rows)


def _cameras(window, with_serials):
    rows = []
    clean = _without_serials(window, with_serials)
    for device in sorted(window._cctv_devices.values(), key=lambda d: _ip_order(d.ip)):
        label, color, _ = cctv_tab.STATUSES[window._cctv_status(device)]
        rows.append([device.ip, device.maker or device.brand, device_types.device_kind(device), clean(device.name),
                     device.model,
                     device.mac, device.firmware, (label[2:], color)] + ([device.serial] if with_serials else []))
    headers = ["IP address", "Brand", "Type", "Name", "Model", "MAC address", "Firmware", "Status"]
    return Section("cameras", "Cameras and recorders", window._cctv_finished_at if rows else None, "",
                   headers + (["Serial number"] if with_serials else []), rows)


def _unifi(window):
    rows = []
    for device in sorted(window._unifi_devices.values(), key=lambda d: _ip_order(d.ip)):
        label, color, _ = unifi_tab.STATUSES[device.state]
        rows.append([device.ip, device.name, device.model, device.mac, device.firmware, (label[2:], color)])
    return Section("unifi", "UniFi devices", window._unifi_finished_at if rows else None, "",
                   ["IP address", "Name", "Model", "MAC address", "Firmware", "Status"], rows)


def _line(window):
    tool = window.line_tool
    rows = tool.report_rows()
    when = (tool.collected_at or datetime.now()) if rows else None
    return Section("line", "Link and line quality", when, rows=rows)


def _traffic(window):
    tool = window.traffic_tool
    rows = tool.report_rows()
    when = (tool.collected_at or datetime.now()) if rows else None  # it may still be running
    return Section("traffic", "Loops and broadcast traffic", when, rows=rows)


def _wifi(window):
    tool = window.wifi_tool
    when = tool.collected_at or (datetime.now() if tool.latest else None)
    if not (when and tool.latest and tool.latest["connection"]):
        return Section("wifi", "Wi-Fi")
    return Section("wifi", "Wi-Fi", when, rows=tool.report_rows())


def _speed(window):
    test = window.speedtest_tool.latest
    if not test:
        return Section("speed", "Internet speed")
    when = datetime.strptime(test["time"], "%Y-%m-%d %H:%M:%S")
    hidden = {"Tested"} | ({"External IP"} if app_settings.get(window.settings, "report_hide_external_ip") else set())
    return Section("speed", "Internet speed", when, rows=[row for row in result_rows(test) if row[0] not in hidden])


def _appendix(window):
    """How the app was set up: explains why a scan may have missed something."""
    import diagnostics
    from version import APP_VERSION

    get = lambda key: app_settings.get(window.settings, key)  # noqa: E731
    npcap_text = diagnostics.npcap_status()[1] if get("use_npcap") else "Turned off in Settings"
    targets = ", ".join(f"{ip}:{port}" for ip, port in app_settings.parse_targets(get("internet_targets")))
    rows = [
        ("App version", APP_VERSION),
        ("Npcap (fast ARP scan)", npcap_text),
        ("Ports scanned", get("ports_list")),
        ("Scan threads", str(get("max_threads"))),
        ("Port timeout", f"{get('port_timeout'):g} seconds"),
        ("ARP listen time", f"{get('arp_listen'):g} seconds"),
        ("Internet test servers", targets),
    ]
    return Section("appendix", "Technical details", datetime.now(),
                   "How this app was set up when the checks were made.", rows=rows)


# (key, title) of every section, in report order. Settings lists these for the default ticks.
SECTIONS = (
    ("network", "This PC's network"), ("check", "Connection check"), ("switch", "Switch port"),
    ("dhcp", "DHCP servers"), ("line", "Link and line quality"), ("traffic", "Loops and broadcast traffic"),
    ("wifi", "Wi-Fi"), ("speed", "Internet speed"), ("conflicts", "IP conflicts"), ("devices", "Devices"),
    ("cameras", "Cameras and recorders"), ("unifi", "UniFi devices"), ("appendix", "Technical details"),
)
NOT_TICKED_BY_DEFAULT = ("appendix",)


def collect(window, with_serials=False, with_notes=False):
    """Every section, in the order of the report. Those without data have no `collected_at`."""
    return [
        _network(window), _check(window), _switch(window), _dhcp(window), _line(window), _traffic(window),
        _wifi(window), _speed(window),
        _conflicts(window), _devices(window, with_serials, with_notes), _cameras(window, with_serials), _unifi(window),
        _appendix(window),
    ]
