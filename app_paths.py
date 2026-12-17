"""Where the app keeps its files, plus small JSON helpers.

Read-only resources ship in `extras`. Everything the app writes (settings, caches,
history, presets, downloaded tools) lives in the Windows user profile, so it
survives rebuilds and updates and is never shared along with the app folder.
"""

import json
import logging
import os
import shutil
import sys

APP_NAME = "NetworkToolkit"
FROZEN = bool(getattr(sys, "frozen", False))
APP_ROOT = os.path.dirname(os.path.abspath(sys.executable if FROZEN else __file__))
RESOURCE_ROOT = getattr(sys, "_MEIPASS", APP_ROOT)
EXTRAS_DIR = os.path.join(RESOURCE_ROOT, "extras")
RUNTIME_DIR = os.path.join(os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or APP_ROOT, APP_NAME)

SETTINGS_PATH = os.path.join(RUNTIME_DIR, "settings.ini")
HOSTCACHE_PATH = os.path.join(RUNTIME_DIR, "hostcache.json")
WEB_LINKS_PATH = os.path.join(RUNTIME_DIR, "web_links.json")
IP_PRESETS_PATH = os.path.join(RUNTIME_DIR, "ip_presets.json")
SPEEDTEST_HISTORY_PATH = os.path.join(RUNTIME_DIR, "speedtest_history.json")
UNIFI_DEVICES_PATH = os.path.join(RUNTIME_DIR, "unifi_devices.json")
LINK_ICONS_DIR = os.path.join(RUNTIME_DIR, "link_icons")
REPORT_LOGO_PATH = os.path.join(RUNTIME_DIR, "report_logo.png")
TOOLS_DIR = os.path.join(RUNTIME_DIR, "tools")


def prepare_runtime_dir():
    """Create the data folder, adopt files from older versions, seed the defaults."""
    os.makedirs(RUNTIME_DIR, exist_ok=True)
    if FROZEN:
        for name in ("settings.ini", "hostcache.json"):
            _adopt_old_file(os.path.join(APP_ROOT, name), os.path.join(RUNTIME_DIR, name))
    for target, name in (
        (SETTINGS_PATH, "settings.ini"),
        (WEB_LINKS_PATH, "web_links.json"),
        (IP_PRESETS_PATH, "ip_presets.json"),
    ):
        # When run from source, the default settings.ini is in the project root.
        for source in (os.path.join(EXTRAS_DIR, name), os.path.join(APP_ROOT, name)):
            if not os.path.exists(target) and os.path.exists(source):
                try:
                    shutil.copy2(source, target)
                except OSError:
                    pass


def _adopt_old_file(old_path, new_path):
    """Older builds kept their data next to the .exe: move it across once, if newer."""
    try:
        if not os.path.exists(old_path):
            return
        if os.path.exists(new_path):
            if os.path.getmtime(old_path) <= os.path.getmtime(new_path):
                return
            shutil.copy2(new_path, new_path + ".bak")
        shutil.copy2(old_path, new_path)
        os.replace(old_path, old_path + ".migrated")
    except OSError:
        pass


def load_json(path, default):
    """Parsed JSON, or `default` if the file is missing, damaged or the wrong type."""
    try:
        # utf-8-sig: tolerate the BOM some editors add when the user edits a file.
        with open(path, "r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return default
    except (OSError, ValueError):
        # Keep a damaged file for recovery instead of overwriting it on the next save.
        logging.getLogger("toolkit.app_paths").warning("%s is damaged; a copy was kept as .damaged", path)
        try:
            shutil.copy2(path, path + ".damaged")
        except OSError:
            pass
        return default
    return data if isinstance(data, type(default)) else default


def save_json(path, data):
    """Write to a temp file then swap it in, so a crash can't leave half a file."""
    tmp_path = path + ".tmp"
    try:
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
        os.replace(tmp_path, path)
        return True
    except OSError as exc:
        logging.getLogger("toolkit.app_paths").error("Could not save %s: %s", path, exc)
        return False
