"""Seeing through a camera: the snapshot popup, the snapshot window and live video.

All three share CameraView: it logs in with a password already known, asks for one in
place if that is missing or refused, and never tries a refused password again.
"""

import ctypes
import glob
import os
import re
import threading
import time

from PyQt6 import QtCore
from PyQt6.QtCore import QRectF, QSize, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QGuiApplication, QImage, QPainter
from PyQt6.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from cctv.dahua_setup import ADMIN, DahuaSession, live_url
from cctv.errors import CameraError, LoginError
from scanner_workers import retain_thread
from ui import theme


def camera_title(device):
    return f"{device.name or device.model or device.brand}  ·  {device.ip}"


class SnapshotPoller(QtCore.QThread):
    """Fetches a picture every INTERVAL seconds until stopped, or until the login is refused."""

    INTERVAL = 1.5

    picture = pyqtSignal(bytes)
    problem = pyqtSignal(str, bool)  # message, login refused

    def __init__(self, device, login):
        super().__init__()
        self._device, self._login = device, login
        self._stop = threading.Event()

    def request_stop(self):
        self._stop.set()

    def run(self):
        while not self._stop.is_set():
            try:
                jpeg = DahuaSession(self._device.ip, *self._login, self._device.http_port).snapshot()
                if not self._stop.is_set():
                    self.picture.emit(jpeg)
            except LoginError as exc:
                if not self._stop.is_set():
                    self.problem.emit(str(exc), True)
                return
            except CameraError as exc:
                if not self._stop.is_set():
                    self.problem.emit(str(exc), False)
            self._stop.wait(self.INTERVAL)


class PictureLabel(QWidget):
    """Shows a picture as large as fits, keeping its shape."""

    def __init__(self, size):
        super().__init__()
        self._size, self._image, self._text = size, QImage(), ""
        self.setMinimumSize(320, 180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

    def sizeHint(self):
        return self._size

    def has_picture(self):
        return not self._image.isNull()

    def set_jpeg(self, jpeg):
        image = QImage.fromData(jpeg)
        if not image.isNull():
            self.set_image(image)

    def set_image(self, image):
        self._image = image
        self.update()

    def set_text(self, text):
        self._text = text
        self.update()

    def paintEvent(self, _event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), Qt.GlobalColor.black)
        if self.has_picture():
            size = self._image.size().scaled(self.size(), Qt.AspectRatioMode.KeepAspectRatio)
            area = QRectF((self.width() - size.width()) / 2, (self.height() - size.height()) / 2,
                          size.width(), size.height())
            painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
            painter.drawImage(area, self._image)
        elif self._text:
            painter.setPen(Qt.GlobalColor.lightGray)
            painter.drawText(self.rect().adjusted(12, 12, -12, -12),
                             Qt.AlignmentFlag.AlignCenter | Qt.TextFlag.TextWordWrap, self._text)
        painter.end()


class CameraView(QWidget):
    """A self-refreshing picture, a status line, and a login row shown only when needed."""

    picture_taken = pyqtSignal(bytes)
    login_worked = pyqtSignal(tuple)  # once per login
    login_refused = pyqtSignal(tuple)
    problem = pyqtSignal(str)  # anything other than the login

    def __init__(self, device, size, login=None, cached=None):
        """login: (user, password) to try first, or None. cached: (jpeg, time) or None."""
        super().__init__()
        self._device, self.login, self._poller = device, None, None
        self._login_confirmed = False
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.picture = PictureLabel(size)
        layout.addWidget(self.picture, 1)
        self.status = QLabel()
        self.status.setObjectName("mutedLabel")
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.login_row = QWidget()
        row = QHBoxLayout(self.login_row)
        row.setContentsMargins(0, 0, 0, 0)
        self.user_edit = QLineEdit(login[0] if login else ADMIN)
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("Camera password")
        self.password_edit.returnPressed.connect(self._login_entered)
        self.login_button = QPushButton("Log In")
        self.login_button.clicked.connect(self._login_entered)
        theme.mark_primary(self.login_button)
        row.addWidget(self.user_edit, 1)
        row.addWidget(self.password_edit, 2)
        row.addWidget(self.login_button)
        layout.addWidget(self.login_row)
        self.login_row.setVisible(False)

        self._seen = ""
        if cached:
            self.picture.set_jpeg(cached[0])
            self._seen = time.strftime("%H:%M:%S", time.localtime(cached[1]))
        if login:
            self.start(login)
        else:
            self._ask_login("Enter the camera's password to see a picture.")

    def start(self, login):
        self.stop()
        self.login, self._login_confirmed = login, False
        self.login_row.setVisible(False)
        self.status.setText(f"Last picture {self._seen}. Updating…" if self._seen else "Connecting…")
        self.picture.set_text("Connecting…")
        poller = self._poller = SnapshotPoller(self._device, login)
        poller.picture.connect(self._on_picture)
        poller.problem.connect(self._on_problem)
        retain_thread(poller).start()

    def stop(self):
        if self._poller is not None:
            self._poller.picture.disconnect()
            self._poller.problem.disconnect()
            self._poller.request_stop()
            self._poller = None

    def _login_entered(self):
        user, password = self.user_edit.text().strip(), self.password_edit.text()
        if not re.fullmatch(r"[\w.@\-]+", user) or not password:
            self.status.setText("Enter the camera's user name and password.")
            return
        self.start((user, password))

    def _ask_login(self, message):
        self.status.setText(message)
        self.picture.set_text("No picture yet")
        self.login_row.setVisible(True)
        self.password_edit.clear()
        self.password_edit.setFocus()

    def _on_picture(self, jpeg):
        self._seen = time.strftime("%H:%M:%S")
        self.status.setText(f"Updated {self._seen}, refreshing every {SnapshotPoller.INTERVAL:g} seconds")
        self.picture.set_jpeg(jpeg)
        self.picture_taken.emit(jpeg)
        if not self._login_confirmed:
            self._login_confirmed = True
            self.login_worked.emit(self.login)

    def _on_problem(self, message, refused):
        if refused:
            self.stop()
            self.login_refused.emit(self.login)
            self._ask_login(message)
        else:
            self.status.setText(f"{message} Trying again…")
            self.picture.set_text("No picture yet")
            self.problem.emit(message)


class SnapshotPopup(QWidget):
    """Opens beside the clicked cell and closes on a click anywhere else."""

    def __init__(self, parent, device, login, cached):
        super().__init__(parent, Qt.WindowType.Popup)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        header = QHBoxLayout()
        header.addWidget(QLabel(camera_title(device)), 1)
        self.live_button = QPushButton("Live View")
        header.addWidget(self.live_button)
        layout.addLayout(header)
        self.view = CameraView(device, QSize(480, 270), login, cached)
        layout.addWidget(self.view, 1)

    def show_near(self, point):
        """At `point` (global), moved as needed to stay on that screen."""
        self.adjustSize()
        screen = QGuiApplication.screenAt(point) or QGuiApplication.primaryScreen()
        area = screen.availableGeometry()
        self.move(
            max(area.left(), min(point.x(), area.right() - self.width())),
            max(area.top(), min(point.y(), area.bottom() - self.height())),
        )
        self.show()

    def closeEvent(self, event):
        self.view.stop()
        super().closeEvent(event)


class SnapshotWindow(QWidget):
    def __init__(self, parent, device, login, cached):
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle(f"Snapshot: {camera_title(device)}")
        self._device = device
        self._jpeg = cached[0] if cached else b""
        layout = QVBoxLayout(self)
        self.view = CameraView(device, QSize(960, 540), login, cached)
        self.view.picture_taken.connect(self._keep)
        layout.addWidget(self.view, 1)
        self.save_button = QPushButton("Save Picture…")
        self.save_button.setEnabled(bool(self._jpeg))
        self.save_button.clicked.connect(self._save)
        layout.addWidget(self.save_button, 0, Qt.AlignmentFlag.AlignRight)

    def _keep(self, jpeg):
        self._jpeg = jpeg
        self.save_button.setEnabled(True)

    def _save(self):
        jpeg = self._jpeg  # the one on screen now, not one that arrives while choosing a name
        name = re.sub(r"[^\w.\-]+", "_", self._device.name or self._device.ip)
        path, _ = QFileDialog.getSaveFileName(self, "Save Picture", f"{name}.jpg", "JPEG Pictures (*.jpg)")
        if path:
            try:
                with open(path, "wb") as handle:
                    handle.write(jpeg)
            except OSError as exc:
                QMessageBox.warning(self, "Save Picture", f"Could not save the picture:\n{exc}")

    def closeEvent(self, event):
        self.view.stop()
        super().closeEvent(event)


def _silence_ffmpeg():
    """FFmpeg prints every stream address it opens, password included, to the console."""
    import PyQt6

    for path in glob.glob(os.path.join(os.path.dirname(PyQt6.__file__), "Qt6", "bin", "avutil-*.dll")):
        ctypes.CDLL(path).av_log_set_level(-8)  # AV_LOG_QUIET


class LiveViewWindow(QWidget):
    """Live video for aiming a camera. Snapshots check the login first and fill the wait."""

    FIRST_FRAME_SECONDS = 15
    STALLED_SECONDS = 6
    FRAME_MS = 33  # at most about 30 pictures a second

    def __init__(self, parent, device, login, cached):
        super().__init__(parent, Qt.WindowType.Window)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowTitle(f"Live: {camera_title(device)}")
        self._device = device
        self._login = None  # set once the camera has accepted it
        self._player = self._sink = None
        self._frames = 0
        self._last_frame = None  # when the frame on screen belongs in the stream

        layout = QVBoxLayout(self)
        self.view = CameraView(device, QSize(960, 540), login, cached)
        layout.addWidget(self.view, 1)
        controls = QHBoxLayout()
        self.quality_check = QCheckBox("Full quality")
        self.quality_check.setToolTip("The main stream: sharper, but slower to start and harder on the network")
        self.quality_check.toggled.connect(lambda _on: self._play())
        self.retry_button = QPushButton("Reconnect")
        self.retry_button.setEnabled(False)
        self.retry_button.clicked.connect(lambda _=False: self._play())
        controls.addWidget(self.quality_check)
        controls.addStretch(1)
        controls.addWidget(self.retry_button)
        layout.addLayout(controls)

        self._timeout = QtCore.QTimer(self, singleShot=True)
        self._timeout.timeout.connect(lambda: self._failed("No video arrived from the camera."))
        self._next_frame = QtCore.QTimer(self, singleShot=True)
        self._next_frame.timeout.connect(self._show_latest_frame)
        self.view.login_worked.connect(self._start_video)
        # No snapshot to check the login with: the stream may still work.
        self.view.problem.connect(lambda _message: self._start_video(self.view.login))

    def _start_video(self, login):
        self._login = login
        self.view.stop()
        self.retry_button.setEnabled(True)
        self._play()

    def _play(self):
        if self._login is None:
            return
        # Loaded on first use: the video libraries would slow the app's start.
        from PyQt6.QtMultimedia import QMediaPlayer, QPlaybackOptions, QVideoSink

        self._stop_player()
        self._frames, self._last_frame = 0, None
        self.view.status.setText("Starting live video…")
        player = self._player = QMediaPlayer(self)
        _silence_ffmpeg()
        sink = self._sink = QVideoSink(self)
        player.setVideoSink(sink)
        options = QPlaybackOptions()
        options.setPlaybackIntent(QPlaybackOptions.PlaybackIntent.LowLatencyStreaming)
        # Closing waits for a read in progress, so this is how long a dead camera can hold it up.
        options.setNetworkTimeout(3000)
        player.setPlaybackOptions(options)
        # Qt's own error text can contain the address, and with it the password.
        player.errorOccurred.connect(lambda *_: self._failed("The video stream stopped or could not be opened."))
        player.mediaStatusChanged.connect(self._on_media_status)

        url = QUrl(live_url(self._device, sub_stream=not self.quality_check.isChecked()))
        url.setUserName(self._login[0], QUrl.ParsingMode.DecodedMode)
        url.setPassword(self._login[1], QUrl.ParsingMode.DecodedMode)
        player.setSource(url)
        player.play()
        self._timeout.start(self.FIRST_FRAME_SECONDS * 1000)
        self._next_frame.start(self.FRAME_MS)

    def _show_latest_frame(self):
        """Shows the newest frame and skips any that came before it.

        Do not use videoFrameChanged for this: it queues every frame, and when a 4K stream
        outruns the conversion here the queue freezes the window and fills the memory.
        """
        if self._sink is None:
            return
        started = time.monotonic()
        self._show_frame(self._sink.videoFrame())
        spent = int((time.monotonic() - started) * 1000)
        # A pause at least as long as the work keeps the window responsive on a slow PC.
        self._next_frame.start(max(self.FRAME_MS - spent, spent, 1))

    def _show_frame(self, frame):
        if not frame.isValid() or frame.startTime() == self._last_frame:
            return
        self._last_frame = frame.startTime()
        image = frame.toImage()
        if image.isNull():
            return
        self._frames += 1
        self._timeout.start(self.STALLED_SECONDS * 1000)
        self.view.picture.set_image(image)
        if self._frames == 1:
            quality = "full quality" if self.quality_check.isChecked() else "preview quality"
            self.view.status.setText(f"Live, {quality} ({image.width()} × {image.height()})")

    def _on_media_status(self, status):
        from PyQt6.QtMultimedia import QMediaPlayer

        if status == QMediaPlayer.MediaStatus.EndOfMedia:
            self._failed("The camera ended the video stream.")

    def _failed(self, message):
        self._stop_player()
        self.view.status.setText(f"{message} Press Reconnect to try again.")

    def _stop_player(self):
        self._timeout.stop()
        self._next_frame.stop()
        player, self._player = self._player, None
        sink, self._sink = self._sink, None
        if player is not None:
            player.blockSignals(True)
            sink.blockSignals(True)
            player.stop()
            player.deleteLater()
            sink.deleteLater()

    def closeEvent(self, event):
        self.view.stop()
        self._stop_player()
        super().closeEvent(event)
