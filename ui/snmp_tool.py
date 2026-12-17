"""SNMP Device Info card: asks a switch, router, access point, printer or NAS about itself."""

import ipaddress

from PyQt6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QTabWidget

import snmp
from ui.tool_base import RunTool
from ui.widgets import GridTable, NoWheelComboBox, RecentCombo, ResultTable

SWEEP_LIMIT = 1024  # addresses at most when finding SNMP devices


def size_text(count):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if count < 1024 or unit == "TB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1024
    return ""


def speed_text(mbps):
    if not mbps:
        return ""
    return f"{mbps // 1000} Gbps" if mbps >= 1000 and mbps % 1000 == 0 else f"{mbps} Mbps"


def summary_rows(report):
    """(name, value[, colour]) rows for the Summary tab; a value of None starts a heading."""
    rows = [("Device", None)]
    rows += list(report.system.items())
    if report.hardware:
        rows.append(("Hardware", None))
        rows += list(report.hardware.items())
    if report.addresses:
        rows.append(("IP addresses", None))
        rows += [(ip, mask) for ip, mask in report.addresses]
    ports = [port for port in report.ports if port.kind in (6, 62, 69, 117)] or report.ports  # Ethernet if known
    if ports:
        up = [port for port in ports if port.status == "up"]
        errors = [port for port in ports if port.in_errors or port.out_errors]
        rows.append(("Ports", None))
        rows.append(("Ports", f"{len(ports)} ({len(up)} up)"))
        speeds = {}
        for port in up:
            speeds[speed_text(port.speed) or "unknown speed"] = speeds.get(speed_text(port.speed) or "unknown speed",
                                                                            0) + 1
        if speeds:
            rows.append(("Linked at", ", ".join(f"{count} × {speed}" for speed, count in speeds.items())))
        slow = [port.name for port in up if 0 < port.speed < 1000]
        if slow:
            rows.append(("Below 1 Gbps", ", ".join(slow[:8]) + ("…" if len(slow) > 8 else ""), "warning"))
        if errors:
            rows.append(("With errors", ", ".join(f"{port.name} ({port.in_errors + port.out_errors})"
                                                   for port in errors[:8]) + ("…" if len(errors) > 8 else ""),
                         "warning"))
    if report.poe or any(port.poe for port in report.ports):
        rows.append(("Power over Ethernet", None))
        rows += list(report.poe.items())
        powered = [port.name for port in report.ports if port.poe == "delivering power"]
        faults = [port.name for port in report.ports if "fault" in port.poe]
        if powered:
            rows.append(("Powering", f"{len(powered)} ports: " + ", ".join(powered[:8])
                         + ("…" if len(powered) > 8 else "")))
        if faults:
            rows.append(("PoE fault", ", ".join(faults), "error"))
    if report.neighbours:
        rows.append(("Neighbours (LLDP)", f"{len(report.neighbours)}, see the Neighbours tab"))
    if report.mac_table:
        rows.append(("Devices learnt", f"{len(report.mac_table)} MAC addresses, see the MAC Table tab"))
    if report.cpu or report.storage:
        rows.append(("Health", None))
        if report.cpu:
            rows.append(("Processor load", f"{round(sum(report.cpu) / len(report.cpu))} %"
                         + (f" average of {len(report.cpu)}" if len(report.cpu) > 1 else "")))
        for name, used, size in report.storage:
            if size:
                share = used / size
                rows.append((name, f"{size_text(used)} of {size_text(size)} ({share:.0%})",
                             "warning" if share > 0.9 else None))
    if report.missing:
        rows.append(("Not offered by this device", None))
        rows.append(("–", ", ".join(report.missing)))
    return rows


class SnmpTool(RunTool):
    def __init__(self, mono_font, show_message, settings, vendor_of, scanned_devices, scanned_macs):
        super().__init__("Ask Device", show_message)
        self._vendor_of = vendor_of
        self._scanned_devices = scanned_devices  # {ip: name} from Net Scan
        self._scanned_macs = scanned_macs  # {MAC: "ip  name"} from Net Scan
        self._sweeping = False
        self.target = RecentCombo(settings, "snmp_history", "IP address of a switch, router, AP, printer or NAS")
        self.target.enter_pressed.connect(self._enter_pressed)
        self.community = QLineEdit("public")
        self.community.setMinimumHeight(30)
        self.community.setToolTip("The SNMP community string: the device's read password. Often \"public\". "
                                  "It isn't saved.")
        self.community.setEchoMode(QLineEdit.EchoMode.PasswordEchoOnEdit)
        self.version = NoWheelComboBox()
        self.version.setMinimumHeight(30)
        self.version.addItem("v2c", snmp.V2C)
        self.version.addItem("v1", snmp.V1)
        self.version.setToolTip("v2c reads tables much faster. Use v1 only for old devices.")
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.target, 3)
        row.addWidget(QLabel("Community:"))
        row.addWidget(self.community, 1)
        row.addWidget(self.version)
        self.body.addLayout(row)
        self.find_button = QPushButton("Find SNMP Devices")
        self.find_button.setMinimumHeight(30)
        self.find_button.setToolTip("Asks every device found by Net Scan (or the network typed, e.g. 192.168.1.0/24) "
                                    "for its name, to see which ones have SNMP on")
        self.find_button.clicked.connect(self._find_clicked)
        self.controls.insertWidget(1, self.find_button)
        self.body.addLayout(self.controls)

        self.tabs = QTabWidget()
        self.summary = ResultTable(mono_font, "Asks the device for its name, model, ports, neighbours, MAC table, "
                                              "PoE and health. SNMP must be on, with a read community.", wrap=True)
        self.ports = GridTable(mono_font, ["Port", "Status", "Speed", "Description", "PoE", "Errors", "Traffic in/out",
                                           "Devices"])
        self.neighbours = GridTable(mono_font, ["On port", "Neighbour", "Its port", "Description", "Chassis ID"])
        self.mac_table = GridTable(mono_font, ["Port", "MAC address", "Maker", "VLAN", "Device (Net Scan)"])
        for widget, title in ((self.summary, "Summary"), (self.ports, "Ports"), (self.neighbours, "Neighbours"),
                              (self.mac_table, "MAC Table")):
            widget.copied.connect(show_message)
            self.tabs.addTab(widget, title)
        self.body.addWidget(self.tabs, 1)

    def _enter_pressed(self):
        if not self.busy():
            self.start()

    def _settings(self):
        community = self.community.text().strip()
        if not community:
            self.summary.set_message("Enter the community string (often \"public\").", "warning")
            return None
        return community, self.version.currentData()

    def _clear(self):
        self.summary.clear_rows()
        for table in (self.ports, self.neighbours, self.mac_table):
            table.set_rows([])
            table.set_message("")
        for index, title in enumerate(("Summary", "Ports", "Neighbours", "MAC Table")):
            self.tabs.setTabText(index, title)
        self.tabs.setCurrentWidget(self.summary)

    def start(self):
        host = self.target.currentText().strip()
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            self.summary.set_message("Enter the device's IPv4 address. To search a network, use Find SNMP Devices.")
            return
        settings = self._settings()
        if settings is None:
            return
        community, version = settings
        self.target.remember(host)
        self._sweeping = False
        self._clear()
        self.summary.set_message(f"Asking {host}…")
        self.find_button.setEnabled(False)

        def job(worker):
            report = snmp.collect(host, community, version, progress=lambda text: worker.item.emit(text),
                                  stopped=worker.stopped)
            worker.item.emit(report)

        self.run_job(job)

    def _find_clicked(self):
        if self.busy():
            return
        settings = self._settings()
        if settings is None:
            return
        community, version = settings
        typed = self.target.currentText().strip()
        names = self._scanned_devices()
        if "/" in typed:
            try:
                network = ipaddress.IPv4Network(typed, strict=False)
            except ValueError:
                self.summary.set_message("That network isn't valid. Use the form 192.168.1.0/24.")
                return
            hosts = [str(ip) for ip in network.hosts()][:SWEEP_LIMIT]
        else:
            hosts = list(names)
        if not hosts:
            self.summary.set_message("Run Net Scan first, or type a network such as 192.168.1.0/24, then click Find "
                                     "SNMP Devices.")
            return
        self._sweeping = True
        self._clear()
        self.summary.set_message(f"Asking {len(hosts)} addresses for their SNMP name…")
        self.find_button.setEnabled(False)

        def job(worker):
            found = snmp.sweep(hosts, community, version, stopped=worker.stopped)
            worker.item.emit(("sweep", found, names, len(hosts)))

        self.run_job(job)

    def on_item(self, item):
        if isinstance(item, str):
            self.summary.set_message(item)
        elif isinstance(item, tuple):
            _kind, found, names, asked = item
            self._show_sweep(found, names, asked)
        else:
            self._show_report(item)

    def _show_sweep(self, found, names, asked):
        if not found:
            self.summary.set_message(f"None of the {asked} addresses answered. SNMP may be off, or the community "
                                     "string differs.", "warning")
            return
        rows = [(f"{ip}  {name or names.get(ip, '')}".rstrip(), description or "–") for ip, name, description in
                sorted(found, key=lambda entry: ipaddress.IPv4Address(entry[0]))]
        self.summary.set_rows(rows)
        self.summary.set_message(f"{len(found)} of {asked} addresses answer SNMP. Click a row to copy it; type an "
                                 "address above and click Ask Device for the details.")

    def _show_report(self, report):
        self.summary.set_rows(summary_rows(report))
        name = report.system.get("Name") or report.host
        self.summary.set_message(f"{name} answered SNMP {report.version} in {report.seconds:.1f} s. "
                                 "Click a row to copy its value.", "online")
        self.ports.set_rows([
            (port.name or str(port.index), ("disabled" if port.admin_down else port.status) or "?",
             speed_text(port.speed) if port.status == "up" else "", port.alias, port.poe,
             str(port.in_errors + port.out_errors) if port.in_errors or port.out_errors else "",
             f"{size_text(port.in_bytes)} / {size_text(port.out_bytes)}" if port.in_bytes or port.out_bytes else "",
             str(len(port.macs)) if port.macs else "")
            for port in report.ports])
        self.ports.set_message(f"{len(report.ports)} interfaces. Traffic and errors count since the device started."
                               if report.ports else "The device didn't list its ports.")
        self.neighbours.set_rows([(n.local_port, n.name, n.port, n.description, n.chassis) for n in report.neighbours])
        self.neighbours.set_message("What the device has heard over LLDP on each port." if report.neighbours else
                                    "No LLDP neighbours: LLDP may be off, or the device doesn't offer the LLDP MIB.")
        known = self._scanned_macs()
        self.mac_table.set_rows([(port, mac, self._vendor_of(mac), vlan, known.get(mac, ""))
                                 for port, mac, vlan in report.mac_table])
        self.mac_table.set_message("Which device is on which port: the switch's MAC address table." if
                                   report.mac_table else "No MAC table: the device may not be a switch, or doesn't "
                                                         "offer the Bridge MIB.")
        self.tabs.setTabText(1, f"Ports ({len(report.ports)})")
        self.tabs.setTabText(2, f"Neighbours ({len(report.neighbours)})")
        self.tabs.setTabText(3, f"MAC Table ({len(report.mac_table)})")

    def on_done(self, error, stopped):
        self.find_button.setEnabled(True)
        if error:
            self.summary.set_message(error[0].upper() + error[1:] + "." if error.startswith("no answer") else
                                     f"SNMP failed: {error}", "error")
        elif stopped:
            self.summary.set_message("Stopped.")
