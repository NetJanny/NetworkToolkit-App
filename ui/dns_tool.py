"""DNS Lookup card: asks this PC's DNS servers and public ones the same question."""

import concurrent.futures
import ipaddress

from PyQt6.QtWidgets import QCheckBox, QHBoxLayout

import connection_check
import dns_client
import windows_net
from ui.tool_base import RunTool
from ui.widgets import NoWheelComboBox, RecentCombo, ResultTable

PUBLIC_SERVERS = (("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9"))
RECORD_TYPES = {
    "A": "IPv4 address", "AAAA": "IPv6 address", "CNAME": "alias", "MX": "mail server", "TXT": "text, such as SPF",
    "NS": "name server", "SRV": "service", "PTR": "name of an address",
}


def own_servers():
    """DNS servers of the adapter in use."""
    adapters = connection_check.read_adapters()
    local, vpn = connection_check.choose_adapters(adapters, windows_net.route_index("1.1.1.1"))
    return list(dict.fromkeys([*(vpn["dns"] if vpn else []), *(local["dns"] if local else [])]))


def look_up(server, name, kind):
    """{"server", "ms", "values", "problem"}"""
    try:
        message, milliseconds = dns_client.query(server, name, kind)
    except dns_client.DnsError as exc:
        return {"server": server, "ms": None, "values": [], "problem": str(exc)}
    values = [(record.kind, record.value) for record in message.answers]
    problem = "" if values else dns_client.RCODES.get(message.rcode, "Lookup failed") or f"No {kind} records"
    return {"server": server, "ms": milliseconds, "values": values, "problem": problem}


def compare(answers):
    """(theme colour or None, what the answers show together)."""
    replied = [answer for answer in answers if answer["ms"] is not None]
    silent = [answer["server"] for answer in answers if answer["ms"] is None]
    if not replied:
        return "error", "None of the DNS servers answered."
    if silent:
        return "warning", f"No answer from {', '.join(silent)}."
    if len({frozenset(answer["values"]) for answer in replied}) > 1:
        return "warning", ("The servers give different answers. That is normal for large sites and for names that "
                           "also exist on the local network; otherwise one may be out of date.")
    if len(replied) == 1:
        return None, "Click a row to copy its value."
    return None, "All the servers agree. Click a row to copy its value."


class DnsTool(RunTool):
    def __init__(self, mono_font, show_message, settings):
        super().__init__("Look Up", show_message)
        self.name = RecentCombo(settings, "dns_history", "Name or IP address, e.g. example.com")
        self.name.enter_pressed.connect(self._enter_pressed)
        self.kind = NoWheelComboBox()
        self.kind.setMinimumHeight(30)
        for kind, meaning in RECORD_TYPES.items():
            self.kind.addItem(f"{kind}  ({meaning})", kind)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(self.name, 3)
        row.addWidget(self.kind, 2)
        self.body.addLayout(row)
        self.public_check = QCheckBox("Compare with public servers")
        self.public_check.setToolTip("Also asks Cloudflare, Google and Quad9. Local names are never sent to them.")
        self.public_check.setChecked(settings.value("dns_compare_public", True, type=bool))
        self.public_check.toggled.connect(lambda on: settings.setValue("dns_compare_public", on))
        self.controls.insertWidget(1, self.public_check)
        self.body.addLayout(self.controls)
        self.result = ResultTable(mono_font, "Asks this PC's DNS servers, one by one.", wrap=True)
        self.result.copied.connect(show_message)
        self.body.addWidget(self.result, 1)

    def _enter_pressed(self):
        if not self.busy():
            self.start()

    def start(self):
        name = self.name.currentText().strip()
        if not name:
            self.result.set_message("Enter a name or an IP address.")
            return
        kind = self.kind.currentData()
        question = name
        try:
            question, kind = ipaddress.ip_address(name).reverse_pointer, "PTR"
            self.kind.setCurrentIndex(self.kind.findData("PTR"))
        except ValueError:
            if kind == "PTR":
                self.result.set_message("PTR looks up the name of an address: enter an IP address.")
                return
        try:
            dns_client.encode_name(question)
        except dns_client.DnsError as exc:
            self.result.set_message(str(exc))
            return
        self.name.remember(name)
        public = PUBLIC_SERVERS if self.public_check.isChecked() and not dns_client.is_local_name(name) else ()
        self.result.clear_rows()
        self.result.set_message(f"Looking up {name}…")

        def job(worker):
            servers = own_servers()
            labels = {server: "This PC's server" for server in servers}
            for label, server in public:
                labels[server] = f"{label}, also used by this PC" if server in labels else label
            if not labels:
                raise RuntimeError("this PC has no DNS server set")
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(labels)) as pool:
                answers = list(pool.map(lambda server: look_up(server, question, kind), labels))
            worker.item.emit((labels, answers))

        self.run_job(job)

    def on_item(self, item):
        labels, answers = item
        rows = []
        for answer in answers:
            time = "" if answer["ms"] is None else f", {max(1, round(answer['ms']))} ms"
            rows.append((f"{answer['server']}  ({labels[answer['server']]}){time}", None))
            rows += answer["values"] or [("–", answer["problem"])]
        self.result.set_rows(rows)
        color, text = compare(answers)
        self.result.set_message(text, color)

    def on_done(self, error, stopped):
        if error:
            self.result.set_message(f"The lookup failed: {error}", "error")
