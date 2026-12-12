"""Trace Route card: every hop on the way to a target, with its delay and loss."""

import trace_route
from ui.tool_base import RunTool
from ui.widgets import GridTable, TargetPicker


def _ms(hop, value):
    return f"{value:.0f}" if hop.received else "–"


class TraceTool(RunTool):
    def __init__(self, mono_font, show_message, get_devices, parse_targets):
        super().__init__("Start Trace", show_message)
        self._parse = parse_targets
        self.target = TargetPicker(get_devices, parse_targets)
        self.target.lineEdit().setPlaceholderText("Type an IP or hostname, or pick a scanned device")
        self.target.enter_pressed.connect(self._enter_pressed)
        self.body.addWidget(self.target)
        self.body.addLayout(self.controls)
        self.result = GridTable(
            mono_font, ["Hop", "Address", "Loss", "Last", "Avg", "Worst", "Name"],
            "Shows each router on the way, and measures them until you press Stop.",
        )
        self.result.copied.connect(show_message)
        self.body.addWidget(self.result, 1)
        self._latest = None

    def _enter_pressed(self):
        if not self.busy():
            self.start()

    def trace_to(self, target):
        """Used by Net Scan's right-click menu."""
        if self.busy():
            self._show_message("Stop the trace that is running first.")
            return
        self.target.setEditText(target)
        self.start()

    def start(self):
        targets = self._parse(self.target.currentText())
        if not targets:
            self.result.set_message("Enter a target, or pick a device from the list.")
            return
        target = targets[0]
        self._latest = None
        self.result.set_rows([])
        self.result.set_message(f"Tracing to {target}…")

        def job(worker):
            address = trace_route.resolve(target)
            trace_route.trace(address, lambda hops, reached: worker.item.emit((hops, reached)), worker.stopped)

        self.run_job(job)

    def on_item(self, item):
        hops, reached = self._latest = item
        self.result.set_rows([
            (str(hop.number), hop.address or "no answer", f"{hop.loss:.0f}%", _ms(hop, hop.last), _ms(hop, hop.average),
             _ms(hop, hop.worst), hop.name)
            for hop in hops
        ])
        color, text = trace_route.verdict(hops, reached)
        self.result.set_message(text, color)

    def on_done(self, error, stopped):
        if error:
            self.result.set_message(f"The trace failed: {error}", "error")
        elif self._latest is None:
            self.result.set_message("Stopped.")
