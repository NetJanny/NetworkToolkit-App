"""Connection Check card: tests each step from the cable to the internet."""

import connection_check
from connection_check import FAILED, OK, SKIPPED, WARNING
from ui.tool_base import RunTool
from ui.widgets import ResultTable

# state -> (symbol, theme colour)
STATES = {OK: ("✓", "online"), WARNING: ("▲", "warning"), FAILED: ("✗", "error"), SKIPPED: ("–", "muted")}


class ConnectionCheckTool(RunTool):
    def __init__(self, mono_font, show_message):
        super().__init__("Check Connection", show_message)
        self.body.addLayout(self.controls)
        self.result = ResultTable(mono_font, "Tests the link, address, router, DNS and internet in turn.", wrap=True)
        self.result.copied.connect(show_message)
        self.body.addWidget(self.result, 1)
        self.steps = []
        self.summary = ""

    def start(self):
        self.steps = []
        self.summary = ""
        self.result.clear_rows()
        self.result.set_message("Checking… this takes a few seconds, or longer if something is wrong.")
        self.run_job(lambda worker: connection_check.run_checks(worker.item.emit, worker.stopped))

    def on_item(self, step):
        self.steps.append(step)
        self.result.set_rows([
            (f"{STATES[s.state][0]}  {s.name}", s.detail, STATES[s.state][1]) for s in self.steps
        ])

    def on_done(self, error, stopped):
        if error:
            self.result.set_message(f"The check failed: {error}")
        elif stopped:
            self.collected_at = None  # half a check can't be concluded from
            self.result.set_message("Stopped.")
        else:
            state, self.summary = connection_check.conclusion(self.steps)
            self.result.set_message(self.summary, STATES[state][1])
