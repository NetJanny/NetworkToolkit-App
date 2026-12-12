"""Finds, downloads and starts new versions of the app, published as GitHub releases.

A release is only offered if it holds a setup file named for its version, with the size and
SHA-256 GitHub recorded when it was uploaded. A download that doesn't match is deleted.
"""

import ctypes
import hashlib
import json
import os
import re
import subprocess
import winreg
from collections import namedtuple

from PyQt6.QtCore import QObject, QTimer, QUrl, pyqtSignal
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest

import app_paths
from version import APP_VERSION

# Must be a public repository: installed copies read it without signing in.
UPDATE_REPO = "NetJanny/NetworkToolkit-App"
API_URL = f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{UPDATE_REPO}/releases"
DOWNLOAD_PREFIX = f"https://github.com/{UPDATE_REPO}/releases/download/"
UPDATES_DIR = os.path.join(app_paths.RUNTIME_DIR, "updates")
MAX_SETUP_BYTES = 500 * 1024 * 1024

# AppId in installer/NetworkToolkit.iss, plus the suffix Inno Setup adds.
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{381E9D1A-415A-4960-9E99-A2FCF67BDA80}_is1"

Release = namedtuple("Release", "version url size sha256")


def parse_version(text):
    """"v1.2.3" -> (1, 2, 3), or None."""
    match = re.fullmatch(r"v?(\d{1,5})\.(\d{1,5})\.(\d{1,5})", str(text or ""), re.ASCII)
    return tuple(int(part) for part in match.groups()) if match else None


def parse_release(data):
    """GitHub's release JSON -> Release, or None if it can't be safely installed."""
    if not isinstance(data, dict):
        return None
    numbers = parse_version(data.get("tag_name"))
    if numbers is None:
        return None
    version = ".".join(str(number) for number in numbers)
    for asset in data.get("assets") or []:
        if asset.get("name") != f"NetworkToolkit-Setup-{version}.exe":
            continue
        url, size = asset.get("browser_download_url") or "", asset.get("size")
        digest = re.fullmatch(r"sha256:([0-9a-f]{64})", asset.get("digest") or "")
        if url.startswith(DOWNLOAD_PREFIX) and digest and isinstance(size, int) and 0 < size <= MAX_SETUP_BYTES:
            return Release(version, url, size, digest.group(1))
    return None


def is_newer(version, current=APP_VERSION):
    return (parse_version(version) or ()) > (parse_version(current) or ())


def install_mode():
    """How this copy was installed.

    "user" or "all": by the installer, for this user or for everyone.
    "other": by the installer, but for a different Windows account than the one running it.
    None: a portable copy or the source code, which can't update itself.
    """
    if not app_paths.FROZEN or not os.path.exists(os.path.join(app_paths.APP_ROOT, "unins000.exe")):
        return None
    for hive, mode in ((winreg.HKEY_CURRENT_USER, "user"), (winreg.HKEY_LOCAL_MACHINE, "all")):
        try:
            with winreg.OpenKey(hive, UNINSTALL_KEY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                folder = winreg.QueryValueEx(key, "InstallLocation")[0]
        except OSError:
            continue
        if os.path.normcase(os.path.normpath(folder)) == os.path.normcase(os.path.normpath(app_paths.APP_ROOT)):
            return mode
    return "other"


def clear_downloads():
    """Delete setups left by earlier updates."""
    try:
        names = os.listdir(UPDATES_DIR)
    except OSError:
        return
    for name in names:
        if name.startswith("NetworkToolkit-Setup-"):
            _delete(os.path.join(UPDATES_DIR, name))


def _delete(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _mutex_exists(name):
    """True once the setup has created its "I'm running" marker."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    handle = kernel32.OpenMutexW(0x00100000, False, name)  # SYNCHRONIZE
    if handle:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        return True
    return ctypes.get_last_error() == 5  # access denied: it exists, but belongs to an administrator


class Updater(QObject):
    checked = pyqtSignal(object)      # a newer Release, or None if this is the latest
    progress = pyqtSignal(int)        # percent
    downloaded = pyqtSignal(str)      # path of the verified setup
    setup_running = pyqtSignal()      # the setup is waiting for the app to close
    failed = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._network = QNetworkAccessManager(self)
        self._reply = None
        self._release = None
        self._file = None
        self._hash = None
        self._received = 0
        self._setup = None
        self._setup_timer = QTimer(self)
        self._setup_timer.setInterval(250)
        self._setup_timer.timeout.connect(self._poll_setup)

    def shutdown(self):
        """Stop any transfer without reporting it."""
        reply, self._reply = self._reply, None
        if reply is not None:
            reply.abort()
            reply.deleteLater()
        self._discard()

    def _get(self, url, timeout_ms):
        request = QNetworkRequest(QUrl(url))
        request.setRawHeader(b"User-Agent", b"NetworkToolkit")
        request.setTransferTimeout(timeout_ms)  # restarts whenever data arrives
        self._reply = self._network.get(request)
        return self._reply

    # -- checking ------------------------------------------------------------------

    def check(self):
        if self._reply is None:
            self._get(API_URL, 15000).finished.connect(self._check_finished)

    def _check_finished(self):
        reply, self._reply = self._reply, None
        if reply is None:
            return
        reply.deleteLater()
        status = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
        if status == 404:
            self.failed.emit("No releases have been published yet.")
        elif status in (403, 429):
            self.failed.emit("GitHub is limiting requests from this network. Try again in an hour.")
        elif reply.error() != QNetworkReply.NetworkError.NoError:
            self.failed.emit(f"Couldn't check for updates: {reply.errorString()}")
        else:
            try:
                data = json.loads(bytes(reply.readAll()))
                newer = is_newer(data["tag_name"])
                release = parse_release(data)
            except (ValueError, KeyError, TypeError, AttributeError):
                self.failed.emit("Couldn't check for updates: GitHub's answer wasn't understood.")
                return
            if newer and release is None:
                self.failed.emit("The latest release has no setup file that can be verified.")
            else:
                self.checked.emit(release if newer else None)

    # -- downloading ---------------------------------------------------------------

    def download(self, release):
        if self._reply is not None:
            return
        clear_downloads()
        try:
            os.makedirs(UPDATES_DIR, exist_ok=True)
            self._file = open(os.path.join(UPDATES_DIR, f"NetworkToolkit-Setup-{release.version}.exe"), "wb")
        except OSError as exc:
            self.failed.emit(f"Couldn't save the update: {exc}")
            return
        self._release, self._hash, self._received = release, hashlib.sha256(), 0
        reply = self._get(release.url, 30000)
        reply.readyRead.connect(self._read)
        reply.finished.connect(self._download_finished)

    def cancel(self):
        self.shutdown()

    def _read(self):
        # An error page's text must not be mistaken for the file.
        reply = self._reply
        if reply is None or self._file is None:
            return
        if reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute) != 200:
            return
        data = bytes(reply.readAll())
        self._received += len(data)
        if self._received > self._release.size:
            self._stop("The download was larger than expected, so it was deleted.")
            return
        try:
            self._file.write(data)
        except OSError as exc:
            self._stop(f"Couldn't save the update: {exc}")
            return
        self._hash.update(data)
        self.progress.emit(self._received * 100 // self._release.size)

    def _stop(self, message):
        self.shutdown()
        self.failed.emit(message)

    def _discard(self):
        if self._file is not None:
            path = self._file.name
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None
            _delete(path)

    def _download_finished(self):
        self._read()
        reply, self._reply = self._reply, None
        if reply is None:
            return
        reply.deleteLater()
        if reply.error() != QNetworkReply.NetworkError.NoError:
            self._discard()
            self.failed.emit(f"The download failed: {reply.errorString()}")
            return
        if self._received != self._release.size or self._hash.hexdigest() != self._release.sha256:
            self._discard()
            self.failed.emit("The download didn't match the published file, so it was deleted. Try again.")
            return
        path = self._file.name
        try:
            self._file.close()
        except OSError as exc:
            self._discard()
            self.failed.emit(f"Couldn't save the update: {exc}")
            return
        self._file = None
        self.downloaded.emit(path)

    # -- installing ----------------------------------------------------------------

    def install(self, path, mode):
        """Start the setup. It waits for this process to close, installs, then reopens the app."""
        # PyInstaller's own variables would confuse the new version when the setup starts it.
        env = {name: value for name, value in os.environ.items() if not name.upper().startswith("_PYI")}
        command = [path, "/SILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
                   "/ALLUSERS" if mode == "all" else "/CURRENTUSER", f"/UPDATEPID={os.getpid()}"]
        try:
            if app_paths.FROZEN:
                # Don't let the setup look for DLLs in the folder it is about to replace.
                ctypes.windll.kernel32.SetDllDirectoryW(None)
            self._setup = subprocess.Popen(command, cwd=UPDATES_DIR, env=env)
        except OSError as exc:
            self.failed.emit(f"Couldn't start the update: {exc}")
            return
        self._setup_timer.start()

    def _poll_setup(self):
        # Closing only once the setup is really running keeps the app open if the
        # administrator prompt is refused or antivirus blocks the file.
        if _mutex_exists(f"NetworkToolkitUpdate-{os.getpid()}"):
            self._setup_timer.stop()
            self.setup_running.emit()
        elif self._setup.poll() is not None:
            self._setup_timer.stop()
            self.failed.emit("The update was cancelled or blocked, so nothing was changed.")
