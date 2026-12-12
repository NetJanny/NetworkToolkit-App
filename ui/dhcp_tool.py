"""DHCP Server Finder card: lists every DHCP server that answers on this network, and its likely address pool."""

import dhcp_discovery
import dhcp_pool
from npcap import npcap_ready
from ui.tool_base import RunTool
from ui.widgets import ResultTable


class DhcpTool(RunTool):
    def __init__(self, mono_font, show_message, get_adapters, get_vendor):
        """get_adapters() -> names of the connected adapters; get_vendor(mac) -> maker."""
        super().__init__("Find DHCP Servers", show_message)
        self._get_adapters = get_adapters
        self._get_vendor = get_vendor
        self.body.addLayout(self.controls)
        self.result = ResultTable(mono_font, "Lists every DHCP server on this network and what it hands out.")
        self.result.copied.connect(show_message)
        self.body.addWidget(self.result, 1)
        self.offers = []  # (adapter name, Offer)
        self._pools = {}  # (adapter name, server, its MAC) -> rows
        self._errors = []

    def start(self):
        if not npcap_ready():
            self.result.set_message("This needs Npcap, which is free from npcap.com. If it is installed, "
                                    "it may only allow administrators.")
            return
        adapters = self._get_adapters()
        if not adapters:
            self.result.set_message("No connected network adapter found.")
            return
        self.offers, self._pools, self._errors = [], {}, []
        self.result.clear_rows()
        self.result.set_message(f"Asking on {', '.join(adapters)}…")

        def job(worker):
            found = []

            def on_offer(name, offer):
                found.append((name, offer))
                worker.item.emit((name, offer, None))

            self._errors = dhcp_discovery.find_servers(adapters, on_offer, worker.stopped)
            if found and not worker.stopped():
                worker.item.emit(None)
                dhcp_pool.suggest(found, lambda *item: worker.item.emit(item), worker.stopped)

        self.run_job(job)

    def rows(self):
        rows = []
        for name, offer in self.offers:
            rows.append((f"{offer.server}  on {name}", None))
            rows += self._pools.get((name, offer.server, offer.mac), [])
            rows.append(("MAC address", offer.mac))
            rows.append(("Maker", self._get_vendor(offer.mac)))
            rows += offer.fields
        return rows

    def several(self):
        """True if two different servers answered on the same adapter."""
        servers = {}
        for name, offer in self.offers:
            servers.setdefault(name, set()).add(offer.server)
        return any(len(found) > 1 for found in servers.values())

    def on_item(self, item):
        """item: (adapter name, Offer, None), the same with its pool rows, or None once the scan starts."""
        if item is None:
            self.result.set_message("Scanning for devices, to guess the address pool…")
            return
        name, offer, pool = item
        if pool is None:
            self.offers.append((name, offer))
        else:
            self._pools[name, offer.server, offer.mac] = pool
        self.result.set_rows(self.rows())

    def on_done(self, error, stopped):
        problem = error or "; ".join(self._errors)
        if self.several():
            self.result.set_message("More than one DHCP server answered. Unless they are a planned pair, one of them "
                                    "is probably a router that shouldn't be there.", "warning")
        elif self.offers:
            self.result.set_message("Nothing unexpected: one DHCP server per network. The suggested pool is a guess. "
                                    "Click a row to copy its value.")
        elif stopped:
            self.result.set_message("Stopped.")
        elif problem:
            self.result.set_message(f"The search failed: {problem}", "error")
        else:
            self.result.set_message("No DHCP server answered. There may be none, or the switch may be blocking it.",
                                    "warning")
        if problem and not self.offers:
            self.collected_at = None
