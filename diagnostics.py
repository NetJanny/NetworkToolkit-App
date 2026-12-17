"""The app's log file, the crash handler and the support bundle.

Messages go to logs\\networktoolkit.log in the data folder, kept to a few MB. The level is set
in Settings > Diagnostics: errors only (the default), normal, or detailed. Nothing is logged
until `start` is called, so tests and tools that import app modules leave no files behind.
"""

import ctypes
import logging
import logging.handlers
import os
import platform
import sys
import threading
import zipfile
from datetime import datetime

import app_paths

LOG_DIR = os.path.join(app_paths.RUNTIME_DIR, "logs")
LOG_NAME = "networktoolkit.log"
LEVELS = {"errors": logging.WARNING, "normal": logging.INFO, "detailed": logging.DEBUG}
LEVEL_NAMES = {"errors": "Errors only", "normal": "Normal", "detailed": "Detailed"}
ROOT = "toolkit"
# Keys in settings.ini whose values are left out of a support bundle.
PRIVATE_WORDS = ("password", "secret", "token", "login", "credential")

_root = logging.getLogger(ROOT)
_root.setLevel(logging.WARNING)
_root.addHandler(logging.NullHandler())
_root.propagate = False
_handler = None
_on_crash = None


def logger(name):
    """A logger for one module: diagnostics.logger(__name__)."""
    return _root.getChild(name)


def log_path(folder=None):
    return os.path.join(folder or LOG_DIR, LOG_NAME)


def start(level="errors", folder=None, on_crash=None):
    """Write to the log file from now on, and log unexpected errors.

    on_crash(text) is called on the main thread after an unexpected error has been logged."""
    global _handler, _on_crash
    folder = folder or LOG_DIR
    if _handler is None:
        try:
            os.makedirs(folder, exist_ok=True)
            _handler = logging.handlers.RotatingFileHandler(
                log_path(folder), maxBytes=1_000_000, backupCount=3, encoding="utf-8", delay=True,
            )
        except OSError:
            return False
        _handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(threadName)s %(name)s: %(message)s"))
        _root.addHandler(_handler)
        sys.excepthook = _excepthook
        threading.excepthook = _thread_excepthook
    _on_crash = on_crash
    set_level(level)
    return True


def stop():
    """Close the log file (used by tests and on exit)."""
    global _handler
    if _handler is not None:
        _root.removeHandler(_handler)
        _handler.close()
        _handler = None
    sys.excepthook = sys.__excepthook__
    threading.excepthook = threading.__excepthook__


def set_level(level):
    _root.setLevel(LEVELS.get(level, logging.WARNING))


def _excepthook(kind, value, trace):
    # PyQt calls this for an error in a slot. Logging it, instead of letting PyQt end the
    # app, keeps the user's work (scan results, open tools) on screen.
    _root.critical("Unexpected error", exc_info=(kind, value, trace))
    if _on_crash is not None and threading.current_thread() is threading.main_thread():
        try:
            _on_crash(f"{kind.__name__}: {value}")
        except Exception:
            pass


def _thread_excepthook(args):
    if args.exc_type is not SystemExit:
        _root.critical("Unexpected error in thread %s", getattr(args.thread, "name", "?"),
                       exc_info=(args.exc_type, args.exc_value, args.exc_traceback))


# -- support bundle --------------------------------------------------------------


def _is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def npcap_status():
    """(ok, text) for the Settings tab and the support bundle."""
    import npcap

    try:
        paths = npcap._dll_paths()
    except Exception:
        paths = []
    if not paths:
        return False, "Not installed. Net Scan uses the slower compatibility scan, and Traffic Watch can't run."
    if not npcap.npcap_ready():
        return False, "Installed, but limited to administrators. Run the app as administrator to use it."
    return True, f"Ready ({paths[0]})"


def system_info(settings=None):
    """[(name, value)] describing this PC and app, for the support bundle."""
    from version import APP_VERSION

    info = [("Generated", datetime.now().strftime("%Y-%m-%d %H:%M:%S")), ("App version", APP_VERSION)]
    try:
        import updater

        mode = updater.install_mode()
        info.append(("Install type", {"user": "installed for this user", "all": "installed for everyone",
                                      "other": "installed for another account"}.get(mode, "portable or source")))
    except Exception as exc:
        info.append(("Install type", f"unknown ({exc})"))
    info += [
        ("Run from", "built app" if app_paths.FROZEN else "source"),
        ("Windows", platform.platform()),
        ("Python", sys.version.split()[0]),
        ("Administrator", "yes" if _is_admin() else "no"),
        ("Npcap", npcap_status()[1]),
        ("Data folder", app_paths.RUNTIME_DIR),
    ]
    if settings is not None:
        import app_settings

        for key in ("log_level", "use_npcap", "max_threads", "chunk_size", "ports_list", *app_settings.ADVANCED_KEYS):
            info.append((f"Setting {key}", str(app_settings.get(settings, key))))
    try:
        import npcap

        for adapter in npcap.adapters():
            addresses = ", ".join(f"{address.ip}/{address.network.prefixlen}" for address in adapter.addresses)
            state = "connected" if adapter.connected else "not connected"
            info.append((f"Adapter {adapter.name}", f"{state}; {addresses or 'no IPv4 address'}"))
    except Exception as exc:
        info.append(("Adapters", f"not listed ({exc})"))
    return info


def _clean_settings(path):
    """settings.ini without private values and without saved window shapes."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        return f"; settings.ini could not be read: {exc}\n"
    cleaned = []
    for line in lines:
        key, equals, _ = line.partition("=")
        name = key.strip().lower()
        if equals and any(word in name for word in PRIVATE_WORDS):
            line = f"{key}=<removed>"
        elif equals and (name.endswith("geometry") or "@bytearray" in line.lower()):
            continue
        cleaned.append(line)
    return "\n".join(cleaned) + "\n"


def write_support_bundle(path, settings=None, settings_path=None, log_folder=None):
    """A .zip with system details, the settings (no passwords) and the recent logs."""
    if _handler is not None:
        _handler.flush()
    log_folder = log_folder or LOG_DIR
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("system.txt", "".join(f"{name}: {value}\n" for name, value in system_info(settings)))
        bundle.writestr("settings.ini", _clean_settings(settings_path or app_paths.SETTINGS_PATH))
        try:
            names = sorted(name for name in os.listdir(log_folder) if name.startswith(LOG_NAME))
        except OSError:
            names = []
        for name in names:
            bundle.write(os.path.join(log_folder, name), f"logs/{name}")
    return path
