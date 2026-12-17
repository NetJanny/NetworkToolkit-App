import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time

import netifaces
from PyQt6.QtCore import QThread, QTimer, Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

import app_paths
from windows_net import run_powershell_json


IP_FIELDS = ("ip", "mask", "gateway", "dns1", "dns2")


def clean_ip_values(values):
    """{ip, mask, gateway, dns1, dns2} as typed -> the same, checked and tidied (a mask of "24" becomes
    255.255.255.0). Raises ValueError saying what is wrong. They go into a script run as administrator."""
    values = {key: str(values.get(key) or "").strip() for key in IP_FIELDS}
    if not values["ip"] or not values["mask"]:
        raise ValueError("IP Address and Subnet Mask are required.")
    values["mask"] = str(ipaddress.IPv4Network(f"0.0.0.0/{values['mask'].lstrip('/')}").netmask)
    for key in ("ip", "gateway", "dns1", "dns2"):
        values[key] = str(ipaddress.IPv4Address(values[key])) if values[key] else ""
    return values


def static_commands(adapter_name, values):
    """netsh commands giving an adapter fixed settings, from clean_ip_values()."""
    name = adapter_name.replace('"', "")
    commands = [
        f'netsh interface ipv4 set address name="{name}" source=static address={values["ip"]} '
        f'mask={values["mask"]} gateway={values["gateway"] or "none"} gwmetric=1'
    ]
    if values["dns1"]:
        commands.append(f'netsh interface ipv4 set dnsservers name="{name}" source=static address={values["dns1"]} '
                        "register=primary validate=no")
        if values["dns2"]:
            commands.append(f'netsh interface ipv4 add dnsservers name="{name}" address={values["dns2"]} index=2 '
                            "validate=no")
    return commands


def dhcp_commands(adapter_name):
    name = adapter_name.replace('"', "")
    return [f'netsh interface ipv4 set address name="{name}" source=dhcp',
            f'netsh interface ipv4 set dnsservers name="{name}" source=dhcp']


_PRIVATE_LAN_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# Whole-word match so e.g. "Local Area Connection" or "Floor 2" are not mistaken for
# "lo"/"ras" virtual adapters.
_EXCLUDED_IFACE_RE = re.compile(r"\b(loopback|lo|bluetooth|ppp|ras|isatap|6to4|teredo)\b", re.IGNORECASE)

# NDIS_PHYSICAL_MEDIUM values (Get-NetAdapter returns them as numbers).
_NDIS_MEDIUM_NAMES = {1: "wireless", 8: "wireless", 9: "native 802.11", 14: "802.3"}

# One PowerShell process gathers everything the IP tab needs. Previously four separate
# processes ran back to back (Get-NetIPConfiguration alone takes ~4 s); this takes ~2 s
# and also returns DNS servers, so no netsh calls are needed on the UI thread.
_INVENTORY_PS = r"""
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric, InterfaceMetric)
$ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$ipif = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    $idx = $_.InterfaceIndex
    $ip = $ips | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    $gw = $routes | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    $cfg = $ipif | Where-Object { $_.InterfaceIndex -eq $idx } | Select-Object -First 1
    [PSCustomObject]@{
        InterfaceIndex = [int]$idx
        InterfaceAlias = [string]$_.Name
        InterfaceGuid = [string]$_.InterfaceGuid
        InterfaceDescription = [string]$_.InterfaceDescription
        Status = [string]$_.Status
        NdisPhysicalMedium = [int]$_.NdisPhysicalMedium
        IPv4Address = if ($ip) { [string]$ip.IPAddress } else { '' }
        PrefixLength = if ($ip) { [int]$ip.PrefixLength } else { $null }
        Gateway = if ($gw) { [string]$gw.NextHop } else { '' }
        DnsServers = @($dns | Where-Object { $_.InterfaceIndex -eq $idx } | ForEach-Object { $_.ServerAddresses })
        Dhcp = if ($cfg) { [string]$cfg.Dhcp } else { '' }
    }
})
$defaultIndex = if ($routes.Count -gt 0) { [int]$routes[0].InterfaceIndex } else { $null }
[PSCustomObject]@{ DefaultIndex = $defaultIndex; Adapters = $adapters } | ConvertTo-Json -Compress -Depth 4
"""


def _is_private_lan_ip(ip):
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return any(addr in net for net in _PRIVATE_LAN_NETWORKS)


def _dhcp_mode(value):
    state = str(value if value is not None else "").strip().lower()
    if state in ("enabled", "true", "1"):
        return "DHCP"
    if state in ("disabled", "false", "0"):
        return "Static"
    return "Unknown"


class IpTabMixin:
    class IpNoWheelComboBox(QComboBox):
        def wheelEvent(self, event):
            event.ignore()

    def _build_ip_tab(self):
        outer_layout = QVBoxLayout()
        outer_layout.setContentsMargins(12, 12, 12, 12)
        self.ip_tab.setLayout(outer_layout)

        inner_box = self._make_tab_inner_box(outer_layout)
        root_layout = QHBoxLayout(inner_box)
        root_layout.setContentsMargins(14, 14, 14, 14)
        root_layout.setSpacing(12)

        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)

        self.network_label = QLabel("Local Network: unknown")
        self.network_label.setAlignment(Qt.AlignmentFlag.AlignLeft)
        left_layout.addWidget(self.network_label)

        interface_layout = QHBoxLayout()
        self.interface_combo = self.IpNoWheelComboBox()
        self.interface_combo.currentIndexChanged.connect(self.on_interface_changed)
        self.set_dhcp_button = QPushButton("Set DHCP")
        self.set_dhcp_button.clicked.connect(self.set_interface_dhcp)
        interface_layout.addWidget(self.interface_combo)
        interface_layout.addWidget(self.set_dhcp_button)

        form_layout = QFormLayout()
        form_layout.setLabelAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        form_layout.setFormAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        form_layout.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form_layout.setHorizontalSpacing(12)
        form_layout.addRow("Network Interface:", interface_layout)

        preset_layout = QHBoxLayout()
        self.preset_combo = self.IpNoWheelComboBox()
        self.preset_combo.setToolTip("Fills in the boxes below. Nothing changes until you apply.")
        self.preset_combo.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.preset_combo.setMinimumContentsLength(20)
        self.preset_combo.activated.connect(self._on_preset_chosen)
        self.save_preset_button = QPushButton("Save…")
        self.save_preset_button.setToolTip("Save the settings in the boxes below as a preset")
        self.save_preset_button.clicked.connect(self._save_preset)
        self.delete_preset_button = QPushButton("Delete")
        self.delete_preset_button.setToolTip("Delete the selected preset")
        self.delete_preset_button.clicked.connect(self._delete_preset)
        preset_layout.addWidget(self.preset_combo, 1)
        preset_layout.addWidget(self.save_preset_button)
        preset_layout.addWidget(self.delete_preset_button)
        form_layout.addRow("Preset:", preset_layout)

        self.ip_edit = QLineEdit()
        self.ip_edit.setPlaceholderText("e.g., 192.168.1.100")
        form_layout.addRow("IP Address:", self.ip_edit)

        self.mask_edit = QLineEdit()
        self.mask_edit.setPlaceholderText("e.g., 255.255.255.0")
        form_layout.addRow("Subnet Mask:", self.mask_edit)

        self.gateway_edit = QLineEdit()
        self.gateway_edit.setPlaceholderText("e.g., 192.168.1.1")
        form_layout.addRow("Default Gateway:", self.gateway_edit)

        self.dns1_edit = QLineEdit()
        self.dns1_edit.setPlaceholderText("e.g., 1.1.1.1")
        form_layout.addRow("DNS Server 1:", self.dns1_edit)

        self.dns2_edit = QLineEdit()
        self.dns2_edit.setPlaceholderText("e.g., 8.8.8.8")
        form_layout.addRow("DNS Server 2:", self.dns2_edit)

        self._last_enter_apply = 0.0
        for field in (self.ip_edit, self.mask_edit, self.gateway_edit, self.dns1_edit, self.dns2_edit):
            field.returnPressed.connect(self._apply_from_enter)
            field.textChanged.connect(self._show_matching_preset)

        for field in [
            self.interface_combo,
            self.preset_combo,
            self.save_preset_button,
            self.delete_preset_button,
            self.ip_edit,
            self.mask_edit,
            self.gateway_edit,
            self.dns1_edit,
            self.dns2_edit,
        ]:
            field.setMinimumHeight(30)

        left_layout.addLayout(form_layout)
        self._load_presets()

        button_layout = QHBoxLayout()
        self.refresh_button = QPushButton("Refresh Network")
        self.refresh_button.clicked.connect(self.update_local_network)
        self.apply_button = QPushButton("Apply IP Settings")
        self.apply_button.clicked.connect(self.apply_ip_settings)
        from ui import theme

        theme.mark_primary(self.apply_button)
        button_layout.addWidget(self.refresh_button)
        button_layout.addWidget(self.apply_button)
        button_layout.addStretch(1)
        self.set_dhcp_button.setMinimumHeight(30)
        self.refresh_button.setMinimumHeight(30)
        self.apply_button.setMinimumHeight(30)
        left_layout.addLayout(button_layout)
        left_layout.addStretch(1)

        right_widget = QWidget()
        right_layout = QVBoxLayout(right_widget)
        right_layout.addWidget(QLabel("All NIC Configuration"))
        self.nic_info_box = QPlainTextEdit()
        self.nic_info_box.setReadOnly(True)
        self.nic_info_box.setFont(self.mono_font)
        self.nic_info_box.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        right_layout.addWidget(self.nic_info_box)

        root_layout.addWidget(left_widget, 1)
        root_layout.addWidget(right_widget, 1)

        QTimer.singleShot(0, self._async_update_local_network)

    def _async_update_local_network(self):
        """Load interface data in a background thread so the UI stays responsive."""
        existing_thread = getattr(self, "_iface_load_thread", None)
        if existing_thread and existing_thread.isRunning():
            return

        if hasattr(self, "_set_net_scan_interaction_enabled"):
            self._set_net_scan_interaction_enabled(False)

        if hasattr(self, "status_bar"):
            self.status_bar.showMessage("Refreshing network interfaces...", 0)

        if hasattr(self, "refresh_button"):
            self.refresh_button.setEnabled(False)
            self.refresh_button.setText("Refreshing...")
        if hasattr(self, "interface_combo"):
            self.interface_combo.blockSignals(True)
            self.interface_combo.clear()
            self.interface_combo.addItem("Loading interfaces...", None)
            self.interface_combo.blockSignals(False)
        if hasattr(self, "network_label"):
            self.network_label.setText("Local Network: loading...")
        if hasattr(self, "nic_info_box"):
            self.nic_info_box.setPlainText("Loading NIC details...")

        def _apply_ui():
            self.refresh_interface_list(skip_reload=True)
            network = self.get_local_network(self.interface_combo.currentData())
            self.network_label.setText(
                f"Local Network: {network if network else 'unable to determine'}"
            )
            settings = self.get_current_ip_settings(self.interface_combo.currentData())
            self.ip_edit.setText(settings.get("ip", ""))
            self.mask_edit.setText(settings.get("mask", ""))
            self.gateway_edit.setText(settings.get("gateway", ""))
            self.dns1_edit.setText(settings.get("dns1", ""))
            self.dns2_edit.setText(settings.get("dns2", ""))
            if hasattr(self, "_refresh_scan_interface_list"):
                self._refresh_scan_interface_list()
            self._refresh_cctv_interface_list()
            self._refresh_unifi_interface_list()
            if hasattr(self, "prefill_tools_network_defaults"):
                self.prefill_tools_network_defaults()
            self._async_refresh_nic_info_box()
            if hasattr(self, "refresh_button"):
                self.refresh_button.setEnabled(True)
                self.refresh_button.setText("Refresh Network")
            if hasattr(self, "_show_network_ready_message"):
                self._show_network_ready_message()
            elif hasattr(self, "status_bar"):
                self.status_bar.showMessage("Network interfaces refreshed.", 3500)

        def _apply_error(error_message):
            if hasattr(self, "refresh_button"):
                self.refresh_button.setEnabled(True)
                self.refresh_button.setText("Refresh Network")
            if hasattr(self, "status_bar"):
                self.status_bar.showMessage(f"Network refresh failed: {error_message}", 5000)
            if hasattr(self, "interface_combo") and self.interface_combo.count() == 0:
                self.interface_combo.addItem("No interfaces found", None)
            if hasattr(self, "_refresh_scan_interface_list"):
                self._refresh_scan_interface_list()

        outer_self = self

        class _IfaceLoadThread(QThread):
            done = pyqtSignal()
            failed = pyqtSignal(str)

            def run(self):
                try:
                    # One PowerShell call fills the inventory, DHCP map and name map;
                    # the separate loaders are only a fallback if it failed.
                    outer_self._load_windows_interface_inventory()
                    if not outer_self._interface_name_map:
                        outer_self._load_interface_name_map()
                    if not outer_self._interface_dhcp_map:
                        outer_self._load_interface_dhcp_map()
                    self.done.emit()
                except Exception as exc:
                    self.failed.emit(str(exc))

        self._iface_load_thread = _IfaceLoadThread()
        self._iface_load_thread.done.connect(_apply_ui)
        self._iface_load_thread.failed.connect(_apply_error)
        # No deleteLater(): we keep a Python reference and call isRunning() on it
        # next time, which raises "wrapped C/C++ object has been deleted" (and PyQt6
        # aborts the app) once Qt has destroyed the object. Replacing the reference on
        # the next refresh frees the finished thread safely.
        self._iface_load_thread.start()

    def _build_nic_info_text(self):
        rows = []
        gateways = self._safe_netifaces_gateways().get(netifaces.AF_INET, [])
        windows_inventory = getattr(self, "_windows_interface_inventory", {})
        if windows_inventory:
            for iface, iface_data in sorted(windows_inventory.items(), key=lambda row: row[0].lower()):
                ip_value = iface_data.get("ip", "---")
                if not self._is_interface_usable(iface, ip_value):
                    continue
                mask_value = self._prefix_length_to_netmask(iface_data.get("prefix_length")) or "---"
                gw_value = iface_data.get("gateway", "") or "---"
                iface_display_name = self._friendly_interface_name(iface)
                ip_mode = self._get_ip_mode_for_interface(iface_display_name)
                dns_servers = iface_data.get("dns")
                if dns_servers is None:
                    dns_servers = self._get_dns_servers_for_interface(iface_display_name)
                dns_value = ", ".join(dns_servers) if dns_servers else "---"
                rows.append((iface_display_name, ip_mode, ip_value, mask_value, gw_value, dns_value))
        else:
            for iface in netifaces.interfaces():
                addrs = self._safe_ifaddresses(iface)
                ipv4 = addrs.get(netifaces.AF_INET, [{}])[0]
                ip_value = ipv4.get("addr", "---")
                if not self._is_interface_usable(iface, ip_value):
                    continue
                mask_value = ipv4.get("netmask", "---")
                gw_value = "---"
                iface_display_name = self._friendly_interface_name(iface)
                ip_mode = self._get_ip_mode_for_interface(iface_display_name)
                for gw, gw_iface, _is_default in gateways:
                    if gw_iface == iface:
                        gw_value = gw
                        break
                dns_servers = self._get_dns_servers_for_interface(iface_display_name)
                dns_value = ", ".join(dns_servers) if dns_servers else "---"
                rows.append((iface_display_name, ip_mode, ip_value, mask_value, gw_value, dns_value))

        if not rows:
            return "<no interfaces>"

        lines = []
        for iface_name, ip_mode, ip_value, mask_value, gw_value, dns_value in rows:
            lines.append("|--------------------------------------------------------------")
            lines.append("")
            lines.append(f"Interface Name: {iface_name}")
            lines.append("")
            lines.append(f"IP Mode:        {ip_mode}")
            lines.append(f"IP Address:     {ip_value}")
            lines.append(f"Subnet Mask:    {mask_value}")
            lines.append(f"Gateway:        {gw_value}")
            lines.append(f"DNS Servers:    {dns_value}")
            lines.append("")
        lines.append("|--------------------------------------------------------------")
        return "\n".join(lines)

    def _async_refresh_nic_info_box(self):
        existing_thread = getattr(self, "_nic_info_thread", None)
        if existing_thread and existing_thread.isRunning():
            return

        outer_self = self

        class _NicInfoThread(QThread):
            done = pyqtSignal(str)

            def run(self):
                text = outer_self._build_nic_info_text()
                self.done.emit(text)

        self._nic_info_thread = _NicInfoThread()
        self._nic_info_thread.done.connect(lambda text: self.nic_info_box.setPlainText(text))
        self._nic_info_thread.start()

    def _get_dns_servers_for_interface(self, iface_name):
        dns_values = []
        try:
            cmd = ["netsh", "interface", "ipv4", "show", "dnsservers", f'name="{iface_name}"']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    if ":" in line:
                        value = line.split(":", 1)[1].strip()
                    else:
                        value = line
                    try:
                        ipaddress.IPv4Address(value)
                        dns_values.append(value)
                    except Exception:
                        continue
        except Exception:
            pass
        return dns_values

    def _get_ip_mode_for_interface(self, iface_name):
        if not self._interface_dhcp_map:
            self._load_interface_dhcp_map()

        mode = self._interface_dhcp_map.get(iface_name)
        if mode in ("DHCP", "Static"):
            return mode

        try:
            cmd = ["netsh", "interface", "ipv4", "show", "config", f'name="{iface_name}"']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode == 0:
                output = result.stdout.lower()
                if "dhcp enabled" in output and "yes" in output:
                    return "DHCP"
                if "dhcp enabled" in output and "no" in output:
                    return "Static"
        except Exception:
            pass
        return "Unknown"

    def _safe_netifaces_gateways(self):
        try:
            return netifaces.gateways()
        except NotImplementedError:
            return self._fallback_gateways_from_powershell()
        except Exception:
            return {}

    def _safe_ifaddresses(self, iface_name):
        try:
            return netifaces.ifaddresses(iface_name)
        except Exception:
            return {}

    def _prefix_length_to_netmask(self, prefix_length):
        try:
            return str(ipaddress.IPv4Network(f"0.0.0.0/{int(prefix_length)}").netmask)
        except Exception:
            return ""

    def _load_windows_interface_inventory(self):
        inventory = {}
        name_map = {}
        dhcp_map = {}
        default_iface = None
        default_index = ""
        try:
            payload = run_powershell_json(_INVENTORY_PS)
            if not isinstance(payload, dict):
                self._windows_interface_inventory = {}
                self._default_interface_id = None
                return

            default_index = str(payload.get("DefaultIndex") or "").strip()
            rows = payload.get("Adapters") or []
            if isinstance(rows, dict):
                rows = [rows]

            for row in rows:
                iface_alias = str(row.get("InterfaceAlias") or "").strip()
                if not iface_alias:
                    continue
                guid = str(row.get("InterfaceGuid") or "").strip().upper().strip("{}")
                if guid:
                    name_map[guid] = iface_alias
                    name_map["{" + guid + "}"] = iface_alias
                dhcp_map[iface_alias] = _dhcp_mode(row.get("Dhcp"))

                iface_desc = str(row.get("InterfaceDescription") or "").strip()
                status = str(row.get("Status") or "").strip().lower()
                try:
                    medium = _NDIS_MEDIUM_NAMES.get(int(row.get("NdisPhysicalMedium")), "")
                except (TypeError, ValueError):
                    medium = ""
                ip = str(row.get("IPv4Address") or "").strip()
                gateway = row.get("Gateway")
                gateway = gateway.strip() if isinstance(gateway, str) else ""
                prefix_length = row.get("PrefixLength")
                iface_index = str(row.get("InterfaceIndex") or "").strip()
                dns_servers = row.get("DnsServers") or []
                if isinstance(dns_servers, str):
                    dns_servers = [dns_servers]
                dns_servers = [str(d).strip() for d in dns_servers if str(d).strip()]

                if not ip or status != "up" or ip.startswith("127."):
                    continue

                medium_hint = " ".join([medium, iface_alias.lower(), iface_desc.lower()]).strip()
                is_ethernet_or_wifi = True
                if medium_hint:
                    is_ethernet_or_wifi = any(
                        token in medium_hint
                        for token in ("802.3", "ethernet", "native 802.11", "wireless", "wi-fi", "wifi", "wlan")
                    )
                if not is_ethernet_or_wifi:
                    continue

                is_default = bool(default_index and iface_index == default_index)
                inventory[iface_alias] = {
                    "ip": ip,
                    "gateway": gateway,
                    "prefix_length": prefix_length,
                    "is_default": is_default,
                    "description": iface_desc,
                    "dns": dns_servers,
                    "wireless": any(
                        token in medium_hint for token in ("802.11", "wireless", "wi-fi", "wifi", "wlan")
                    ),
                }
                if is_default:
                    default_iface = iface_alias
        except Exception:
            inventory = {}
            default_iface = None

        if name_map:
            self._interface_name_map = name_map
        if dhcp_map:
            self._interface_dhcp_map = dhcp_map

        # Prioritize interfaces with private IP addresses for local network scanning
        private_network_interfaces = [
            (alias, data) for alias, data in inventory.items()
            if _is_private_lan_ip(data["ip"])
        ]
        
        if private_network_interfaces:
            # Prefer the default route interface if it has a private IP
            default_private = next((alias for alias, data in private_network_interfaces if data.get("is_default")), None)
            if default_private:
                default_iface = default_private
            else:
                # Otherwise, pick the first private network interface
                default_iface = sorted(private_network_interfaces, key=lambda row: row[0].lower())[0][0]
        elif not default_iface:
            # Fallback: if no private networks and no default route, pick any connected adapter
            connected_interfaces = [
                (alias, data) for alias, data in inventory.items()
                if not data["ip"].startswith("169.254.")
            ]
            if connected_interfaces:
                default_iface = sorted(connected_interfaces, key=lambda row: row[0].lower())[0][0]

        self._windows_interface_inventory = inventory
        self._default_interface_id = default_iface

    def _fallback_gateways_from_powershell(self):
        gateways = {netifaces.AF_INET: []}
        try:
            command = (
                "Get-NetRoute -AddressFamily IPv4 "
                "| Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' -and $_.NextHop -ne '0.0.0.0' } "
                "| Sort-Object RouteMetric,InterfaceMetric "
                "| Select-Object InterfaceAlias,NextHop "
                "| ConvertTo-Json -Compress"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode != 0 or not result.stdout.strip():
                return gateways

            rows = json.loads(result.stdout)
            if isinstance(rows, dict):
                rows = [rows]

            for row in rows:
                iface_alias = str(row.get("InterfaceAlias", "")).strip()
                next_hop = str(row.get("NextHop", "")).strip()
                if not iface_alias or not next_hop:
                    continue

                iface_id = self._resolve_iface_id_from_alias(iface_alias)
                gateways[netifaces.AF_INET].append((next_hop, iface_id, False))

            if gateways[netifaces.AF_INET]:
                default_gw, default_iface, _ = gateways[netifaces.AF_INET][0]
                gateways["default"] = {netifaces.AF_INET: (default_gw, default_iface)}
        except Exception:
            return {netifaces.AF_INET: []}
        return gateways

    def _resolve_iface_id_from_alias(self, iface_alias):
        alias_lower = iface_alias.lower()

        for iface_id, friendly in getattr(self, "_interface_id_to_name", {}).items():
            if str(friendly).strip().lower() == alias_lower:
                return iface_id

        for iface_key, friendly in getattr(self, "_interface_name_map", {}).items():
            if str(friendly).strip().lower() == alias_lower:
                return iface_key

        return iface_alias

    def _refresh_nic_info_box(self):
        if not hasattr(self, "nic_info_box"):
            return
        self.nic_info_box.setPlainText(self._build_nic_info_text())

    def update_local_network(self):
        self._async_update_local_network()

    def _load_interface_name_map(self):
        mapping = {}
        try:
            command = "Get-NetAdapter | Select-Object InterfaceGuid,Name | ConvertTo-Json -Compress"
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    guid = str(item.get("InterfaceGuid", "")).strip().upper()
                    name = str(item.get("Name", "")).strip()
                    if guid and name:
                        mapping[guid] = name
                        mapping["{" + guid + "}"] = name
        except Exception:
            pass
        self._interface_name_map = mapping

    def _load_interface_dhcp_map(self):
        mapping = {}
        try:
            command = "Get-NetIPInterface -AddressFamily IPv4 | Select-Object InterfaceAlias,Dhcp | ConvertTo-Json -Compress"
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", command],
                capture_output=True,
                text=True,
                timeout=6,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode == 0 and result.stdout.strip():
                data = json.loads(result.stdout)
                if isinstance(data, dict):
                    data = [data]
                for item in data:
                    alias = str(item.get("InterfaceAlias", "")).strip()
                    if alias:
                        # Windows PowerShell serialises the enum as a number (1/0).
                        mapping[alias] = _dhcp_mode(item.get("Dhcp"))
        except Exception:
            pass
        self._interface_dhcp_map = mapping

    def _friendly_interface_name(self, iface_name):
        if not self._interface_name_map:
            self._load_interface_name_map()
        key = str(iface_name).strip().upper()
        return self._interface_name_map.get(key, self._interface_name_map.get(key.strip("{}"), iface_name))

    def _is_interface_usable(self, iface_name, ip_address=None):
        if ip_address and ip_address.startswith("127."):
            return False
        friendly_name = self._friendly_interface_name(iface_name)
        return not (_EXCLUDED_IFACE_RE.search(friendly_name) or _EXCLUDED_IFACE_RE.search(str(iface_name)))

    def refresh_interface_list(self, skip_reload=False):
        if not hasattr(self, "interface_combo"):
            return

        if not skip_reload:
            self._load_interface_dhcp_map()
            self._load_windows_interface_inventory()
        selected_iface = self.interface_combo.currentData()
        self.interface_combo.blockSignals(True)
        self.interface_combo.clear()
        self._interface_id_to_name = {}
        self._interface_id_to_ip = {}

        windows_inventory = getattr(self, "_windows_interface_inventory", {})
        if windows_inventory:
            for iface, iface_data in sorted(windows_inventory.items(), key=lambda row: row[0].lower()):
                ip = iface_data.get("ip", "")
                if not ip:
                    continue
                apipa_label = " (APIPA)" if ip.startswith("169.254.") else ""
                nic_name = self._friendly_interface_name(iface)
                self._interface_id_to_name[iface] = nic_name
                self._interface_id_to_ip[iface] = ip
                self.interface_combo.addItem(f"{nic_name} ({ip}){apipa_label}", iface)
        else:
            for iface in netifaces.interfaces():
                addrs = self._safe_ifaddresses(iface)
                if netifaces.AF_INET in addrs:
                    addr = addrs[netifaces.AF_INET][0]
                    ip = addr.get("addr")
                    if ip and self._is_interface_usable(iface, ip):
                        nic_name = self._friendly_interface_name(iface)
                        self._interface_id_to_name[iface] = nic_name
                        self._interface_id_to_ip[iface] = ip
                        self.interface_combo.addItem(f"{nic_name} ({ip})", iface)

        if not self._default_interface_id and self._interface_id_to_name:
            self._default_interface_id = next(iter(self._interface_id_to_name))

        if self.interface_combo.count() > 0:
            preferred_iface = self._default_interface_id or selected_iface
            restore_index = self.interface_combo.findData(preferred_iface)
            if restore_index >= 0:
                self.interface_combo.setCurrentIndex(restore_index)
            else:
                self.interface_combo.setCurrentIndex(0)

        self.interface_combo.blockSignals(False)

    def _selected_interface_for_netsh(self):
        iface_id = self.interface_combo.currentData() if hasattr(self, "interface_combo") else None
        if not iface_id:
            return None
        iface_name = self._interface_id_to_name.get(iface_id) or self._friendly_interface_name(iface_id)
        return iface_name.replace('"', "")

    def on_interface_changed(self, _index):
        if hasattr(self, "interface_combo") and self.interface_combo.count() > 0:
            settings = self.get_current_ip_settings(self.interface_combo.currentData())
            self.ip_edit.setText(settings.get("ip", ""))
            self.mask_edit.setText(settings.get("mask", ""))
            self.gateway_edit.setText(settings.get("gateway", ""))
            self.dns1_edit.setText(settings.get("dns1", ""))
            self.dns2_edit.setText(settings.get("dns2", ""))
            network = self.get_local_network(self.interface_combo.currentData())
            self.network_label.setText(f"Local Network: {network if network else 'unable to determine'}")
            if hasattr(self, "prefill_tools_network_defaults"):
                self.prefill_tools_network_defaults()

    def get_current_ip_settings(self, iface_name=None):
        windows_inventory = getattr(self, "_windows_interface_inventory", {})

        if iface_name and iface_name in windows_inventory:
            iface_data = windows_inventory.get(iface_name, {})
            ip = iface_data.get("ip", "")
            netmask = self._prefix_length_to_netmask(iface_data.get("prefix_length"))
            iface_gateway = iface_data.get("gateway", "") or ""
            # DNS comes from the background inventory, so this stays off the network
            # and out of subprocesses (it runs on the UI thread).
            dns_servers = iface_data.get("dns")
            if dns_servers is None:
                dns_servers = self._get_dns_servers_for_interface(self._friendly_interface_name(iface_name))
            dns1 = dns_servers[0] if len(dns_servers) >= 1 else (iface_gateway or "")
            dns2 = dns_servers[1] if len(dns_servers) >= 2 else "1.1.1.1"
            return {
                "ip": ip,
                "mask": netmask,
                "gateway": iface_gateway,
                "dns1": dns1,
                "dns2": dns2,
            }

        interfaces = [iface_name] if iface_name else netifaces.interfaces()
        gateways = self._safe_netifaces_gateways()

        for iface in interfaces:
            if not iface:
                continue
            addrs = self._safe_ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                addr = addrs[netifaces.AF_INET][0]
                ip = addr.get("addr")
                netmask = addr.get("netmask")
                if ip and netmask:
                    iface_gateway = ""
                    for gw, gw_iface, _is_default in gateways.get(netifaces.AF_INET, []):
                        if gw_iface == iface:
                            iface_gateway = gw
                            break
                    if not iface_gateway:
                        iface_gateway = (
                            gateways.get("default", {}).get(netifaces.AF_INET, [""])[0]
                            if gateways.get("default")
                            else ""
                        )

                    friendly_name = self._friendly_interface_name(iface)
                    dns_servers = self._get_dns_servers_for_interface(friendly_name)
                    dns1 = dns_servers[0] if len(dns_servers) >= 1 else (iface_gateway or "")
                    dns2 = dns_servers[1] if len(dns_servers) >= 2 else "1.1.1.1"
                    return {
                        "ip": ip,
                        "mask": netmask,
                        "gateway": iface_gateway or "",
                        "dns1": dns1,
                        "dns2": dns2,
                    }
        return {"ip": "", "mask": "", "gateway": "", "dns1": "", "dns2": "1.1.1.1"}

    def _schedule_ip_tab_refresh(self):
        QTimer.singleShot(1500, self.update_local_network)
        QTimer.singleShot(4000, self.update_local_network)

    def get_local_network(self, iface_name=None):
        windows_inventory = getattr(self, "_windows_interface_inventory", {})

        if iface_name and iface_name not in windows_inventory:
            mapped_iface = self._resolve_iface_id_from_alias(iface_name)
            if mapped_iface in windows_inventory:
                iface_name = mapped_iface

        if iface_name and iface_name in windows_inventory:
            iface_data = windows_inventory.get(iface_name, {})
            ip = iface_data.get("ip", "")
            netmask = self._prefix_length_to_netmask(iface_data.get("prefix_length"))
            if ip and netmask and self._is_interface_usable(iface_name, ip):
                network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                return str(network)

        if iface_name:
            interfaces = [iface_name]
        else:
            interfaces = []
            if getattr(self, "_default_interface_id", None):
                interfaces.append(self._default_interface_id)
            interfaces.extend([iface for iface in netifaces.interfaces() if iface not in interfaces])
        for iface in interfaces:
            if not iface:
                continue
            addrs = self._safe_ifaddresses(iface)
            if netifaces.AF_INET in addrs:
                addr = addrs[netifaces.AF_INET][0]
                ip = addr.get("addr")
                netmask = addr.get("netmask")
                if (
                    ip
                    and self._is_interface_usable(iface, ip)
                    and netmask
                    and _is_private_lan_ip(ip)
                ):
                    network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                    return str(network)
        return None

    # -- presets ---------------------------------------------------------------

    PRESET_FIELDS = IP_FIELDS

    def _preset_edits(self):
        return dict(zip(
            self.PRESET_FIELDS, (self.ip_edit, self.mask_edit, self.gateway_edit, self.dns1_edit, self.dns2_edit)
        ))

    def _load_presets(self):
        self._presets = [
            {key: str(entry.get(key) or "").strip() for key in ("name",) + self.PRESET_FIELDS}
            for entry in app_paths.load_json(app_paths.IP_PRESETS_PATH, [])
            if isinstance(entry, dict) and entry.get("name") and entry.get("ip")
        ]
        self._fill_preset_combo()

    def _fill_preset_combo(self):
        self.preset_combo.clear()
        self.preset_combo.addItem("Choose a preset…" if self._presets else "No presets saved yet")
        for preset in self._presets:
            gateway = f"gateway {preset['gateway']}" if preset["gateway"] else "no gateway"
            self.preset_combo.addItem(f"{preset['name']}   –   {preset['ip']}, {gateway}", preset["name"])
        self._show_matching_preset()

    def _show_matching_preset(self, _text=None):
        """Select the preset the boxes currently match, so the list never misleads."""
        current = {key: edit.text().strip() for key, edit in self._preset_edits().items()}
        index = 0
        for position, preset in enumerate(self._presets, start=1):
            if all(preset[key] == value for key, value in current.items()):
                index = position
                break
        self.preset_combo.setCurrentIndex(index)
        self.delete_preset_button.setEnabled(index > 0)

    def _on_preset_chosen(self, index):
        if index <= 0:
            return
        preset = self._presets[index - 1]
        for key, edit in self._preset_edits().items():
            edit.blockSignals(True)
            edit.setText(preset[key])
            edit.blockSignals(False)
        self._show_matching_preset()
        self.ip_edit.setFocus()
        self.status_bar.showMessage(f"{preset['name']} loaded. Press Enter or Apply IP Settings to use it.", 6000)

    def _save_presets(self):
        if not app_paths.save_json(app_paths.IP_PRESETS_PATH, self._presets):
            QMessageBox.warning(self, "Presets", f"Could not save {app_paths.IP_PRESETS_PATH}")
        self._fill_preset_combo()

    def _save_preset(self):
        values = self._validated_ip_form()
        if values is None:
            return
        name, ok = QInputDialog.getText(
            self, "Save Preset", "Name for these settings:", QLineEdit.EchoMode.Normal,
            self.preset_combo.currentData() or "",
        )
        name = name.strip()
        if not ok or not name:
            return
        preset = {"name": name, **values}
        existing = next((i for i, p in enumerate(self._presets) if p["name"].lower() == name.lower()), None)
        if existing is None:
            self._presets.append(preset)
        else:
            reply = QMessageBox.question(self, "Save Preset", f"Replace the existing preset \"{name}\"?")
            if reply != QMessageBox.StandardButton.Yes:
                return
            self._presets[existing] = preset
        # Show the values as saved (e.g. a mask typed as "24" becomes 255.255.255.0).
        for key, edit in self._preset_edits().items():
            edit.setText(values[key])
        self._save_presets()
        self.status_bar.showMessage(f"Preset saved: {name}", 4000)

    def _delete_preset(self):
        index = self.preset_combo.currentIndex()
        if index <= 0:
            return
        name = self._presets[index - 1]["name"]
        if QMessageBox.question(self, "Delete Preset", f"Delete the preset \"{name}\"?") == QMessageBox.StandardButton.Yes:
            del self._presets[index - 1]
            self._save_presets()

    # -- applying --------------------------------------------------------------

    def _apply_from_enter(self):
        # Holding Enter repeats the key; don't stack up admin prompts.
        now = time.monotonic()
        if now - self._last_enter_apply >= 2:
            self._last_enter_apply = now
            self.apply_ip_settings()

    def _validated_ip_form(self):
        """The boxes as clean values, or None after telling the user what is wrong."""
        values = {key: edit.text().strip() for key, edit in self._preset_edits().items()}
        if not values["ip"] or not values["mask"]:
            QMessageBox.warning(self, "Invalid Input", "IP Address and Subnet Mask are required.")
            return None
        try:
            return clean_ip_values(values)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Input", f"Please check the address fields:\n{exc}")
            return None

    def apply_ip_settings(self):
        # These values are written into a script that runs elevated: validate strictly.
        values = self._validated_ip_form()
        if values is None:
            return
        iface_name = self._selected_interface_for_netsh()
        if not iface_name:
            QMessageBox.warning(self, "Interface Not Found", "Please choose a network interface first.")
            return
        if self._launch_elevated_commands(static_commands(iface_name, values), "Apply IP Settings"):
            self.status_bar.showMessage("Approve UAC to apply IP settings.", 4500)
            self._schedule_ip_tab_refresh()

    def set_interface_dhcp(self):
        iface_name = self._selected_interface_for_netsh()
        if not iface_name:
            QMessageBox.warning(self, "Interface Not Found", "Please choose a network interface first.")
            return

        if self._launch_elevated_commands(dhcp_commands(iface_name), "Set DHCP"):
            self.status_bar.showMessage("Approve UAC to switch interface to DHCP.", 4500)
            self._schedule_ip_tab_refresh()

    # -- quick changes from the Network Status window -----------------------------

    def quick_set_static(self, adapter_name, values):
        """values from clean_ip_values(). True once the admin prompt is showing."""
        if self._launch_elevated_commands(static_commands(adapter_name, values), "Static IP"):
            self._schedule_ip_tab_refresh()
            return True
        return False

    def quick_set_dhcp(self, adapter_name):
        if self._launch_elevated_commands(dhcp_commands(adapter_name), "DHCP"):
            self._schedule_ip_tab_refresh()
            return True
        return False

    def ip_presets(self):
        return list(getattr(self, "_presets", []))

    def _launch_elevated_commands(self, commands, title):
        """Returns the process showing the admin prompt (it ends with an error if refused), or False."""
        try:
            # Unique, unpredictable file name (a fixed name could be swapped out by
            # another process before the elevated PowerShell runs it). BOM so Windows
            # PowerShell 5.1 reads non-ASCII adapter names correctly.
            fd, script_path = tempfile.mkstemp(prefix="network_toolkit_admin_", suffix=".ps1")
            script_content = "\n".join(commands)
            with os.fdopen(fd, "w", encoding="utf-8-sig", newline="\n") as handle:
                handle.write("$ErrorActionPreference = 'Stop'\n")
                handle.write(script_content + "\n")
                handle.write("Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue\n")

            escaped_path = script_path.replace("'", "''")
            ps_script = (
                "Start-Process -FilePath 'powershell.exe' "
                "-Verb RunAs "
                "-WindowStyle Hidden "
                f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File','{escaped_path}')"
            )
            process = subprocess.Popen(
                ["powershell", "-NoProfile", "-Command", ps_script], creationflags=subprocess.CREATE_NO_WINDOW
            )
            self.status_bar.showMessage(f"{title}: admin prompt launched.", 4000)
            return process
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Failed to start elevated window: {str(e)}")
            return False
