"""What the cards on the Network Tools tab have in common: a run button that turns into Stop."""

from datetime import datetime

from PyQt6.QtWidgets import QHBoxLayout, QProgressBar, QPushButton, QVBoxLayout, QWidget

from scanner_workers import TaskWorker, retain_thread
from ui import theme


class RunTool(QWidget):
    """Subclasses fill `self.body` and implement `start`, calling `run_job`."""

    def __init__(self, button_text, show_message):
        super().__init__()
        self._show_message = show_message
        self._button_text = button_text
        self._worker = None
        self.collected_at = None  # when the results shown were gathered, for the site report
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(0, 0, 0, 0)
        self.body.setSpacing(8)
        self.run_button = QPushButton(button_text)
        self.run_button.setMinimumHeight(30)
        self.run_button.clicked.connect(self._clicked)
        theme.mark_primary(self.run_button)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        self.controls = QHBoxLayout()
        self.controls.setSpacing(8)
        self.controls.addWidget(self.run_button)
        self.controls.addWidget(self.progress, 1)
        self.controls.addStretch(0)

    def busy(self):
        return self._worker is not None

    def _clicked(self):
        if self.busy():
            self.run_button.setEnabled(False)  # until the work has really stopped
            self._worker.request_stop()
        else:
            self.start()

    def start(self):
        raise NotImplementedError

    def run_job(self, job):
        """Runs job(worker) on a thread. `on_item` gets what it emits, `on_done` the end."""
        self.collected_at = None
        self.run_button.setText("Stop")
        self.progress.setVisible(True)
        self._worker = TaskWorker(job)
        self._worker.item.connect(self.on_item)
        self._worker.done.connect(self._finished)
        retain_thread(self._worker).start()

    def _finished(self, error):
        stopped = self._worker.stopped()
        self._worker = None
        self.run_button.setText(self._button_text)
        self.run_button.setEnabled(True)
        self.progress.setVisible(False)
        if not error:
            self.collected_at = datetime.now()
        self.on_done(error, stopped)

    def on_item(self, item):
        pass

    def on_done(self, error, stopped):
        pass
