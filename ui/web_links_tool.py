"""Web Links: links from web_links.json, grouped, with cached site icons. Shown in a popup from the globe icon
beside Network Status, which closes when a link is opened (`opened`)."""

import ipaddress
import json
import os
import re
import time
from urllib.parse import urljoin

from PyQt6.QtCore import QBuffer, QByteArray, QIODevice, QObject, QSize, Qt, QUrl, pyqtSignal
from PyQt6.QtGui import QDesktopServices, QIcon, QImageReader
from PyQt6.QtNetwork import QNetworkAccessManager, QNetworkReply, QNetworkRequest
from PyQt6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

import app_paths
from ui import icons

ROLE = Qt.ItemDataRole.UserRole
DEFAULT_CATEGORY = "My links"


def clean_url(url):
    url = (url or "").strip()
    if url and not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    return url


def host_of(url):
    return QUrl(url).host().lower()


class SiteIconCache(QObject):
    """Downloads each site's icon once, straight from the site, a few at a time."""

    icon_ready = pyqtSignal(str)  # host
    MAX_PARALLEL = 4
    MAX_BYTES = 1_000_000
    RETRY_SECONDS = 30 * 24 * 3600  # sites without a usable icon

    def __init__(self, parent=None):
        super().__init__(parent)
        self._network = QNetworkAccessManager(self)
        self._queue = []
        self._active = 0
        self._requested = set()
        self._missing_path = os.path.join(app_paths.LINK_ICONS_DIR, "missing.json")
        self._missing = None

    def _path(self, host):
        return os.path.join(app_paths.LINK_ICONS_DIR, re.sub(r"[^a-z0-9.\-]", "_", host) + ".png")

    def cached(self, url):
        path = self._path(host_of(url))
        return QIcon(path) if os.path.exists(path) else None

    def request(self, url):
        host = host_of(url)
        if not host or host in self._requested or os.path.exists(self._path(host)):
            return
        try:
            if not ipaddress.ip_address(host).is_global:
                return  # a device on whatever LAN we are on today, not a website
        except ValueError:
            pass
        if self._missing is None:
            self._missing = app_paths.load_json(self._missing_path, {})
        if time.time() - self._missing.get(host, 0) < self.RETRY_SECONDS:
            return
        self._requested.add(host)
        self._queue.append((host, f"{QUrl(url).scheme()}://{host}/"))
        self._next()

    def _next(self):
        while self._queue and self._active < self.MAX_PARALLEL:
            host, root = self._queue.pop(0)
            self._active += 1
            self._get(root + "favicon.ico", lambda reply, h=host, r=root: self._got_favicon(h, r, reply))

    def _get(self, url, callback):
        request = QNetworkRequest(QUrl(url))
        request.setRawHeader(b"User-Agent", b"Mozilla/5.0")
        request.setTransferTimeout(8000)
        reply = self._network.get(request)
        reply.downloadProgress.connect(
            lambda received, _total, r=reply: r.abort() if received > self.MAX_BYTES else None
        )
        reply.finished.connect(lambda: callback(reply))

    @staticmethod
    def _body(reply):
        reply.deleteLater()
        ok = reply.error() == QNetworkReply.NetworkError.NoError
        return bytes(reply.readAll()) if ok else b""

    def _got_favicon(self, host, root, reply):
        if self._store(host, self._body(reply)):
            self._done()
        else:
            self._get(root, lambda r: self._got_page(host, r))

    def _got_page(self, host, reply):
        base = reply.url().toString()
        html = self._body(reply).decode("utf-8", errors="ignore")
        for tag in re.findall(r"<link\b[^>]*>", html, re.IGNORECASE):
            rel = re.search(r"""\brel\s*=\s*["']?([^"'>]*)""", tag, re.IGNORECASE)
            href = re.search(r"""\bhref\s*=\s*["']?([^"'\s>]+)""", tag, re.IGNORECASE)
            if rel and href and "icon" in rel.group(1).lower():
                address = urljoin(base, href.group(1).replace("&amp;", "&"))
                if address.startswith(("http://", "https://")):
                    self._get(address, lambda r: self._got_linked_icon(host, r))
                    return
        self._give_up(host, reply)

    def _got_linked_icon(self, host, reply):
        if self._store(host, self._body(reply)):
            self._done()
        else:
            self._give_up(host, reply)

    def _give_up(self, host, reply):
        # Only remember sites that answered. If we were offline or the site timed out,
        # try again the next time the app runs.
        if reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute) is not None:
            os.makedirs(app_paths.LINK_ICONS_DIR, exist_ok=True)
            self._missing[host] = int(time.time())
            app_paths.save_json(self._missing_path, self._missing)
        self._done()

    def _done(self):
        self._active -= 1
        self._next()

    def _store(self, host, data):
        image = self._best_image(data)
        if image is None:
            return False
        os.makedirs(app_paths.LINK_ICONS_DIR, exist_ok=True)
        image = image.scaled(
            32, 32, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
        )
        if not image.save(self._path(host), "PNG"):
            return False
        self.icon_ready.emit(host)
        return True

    @staticmethod
    def _best_image(data):
        """Largest frame up to 64 px (.ico files hold several sizes), or None."""
        if not data:
            return None
        buffer = QBuffer()
        buffer.setData(QByteArray(data))
        buffer.open(QIODevice.OpenModeFlag.ReadOnly)
        reader = QImageReader(buffer)
        reader.setDecideFormatFromContent(True)
        best = None
        for index in range(max(1, min(reader.imageCount(), 16))):
            if index and not reader.jumpToImage(index):
                break
            image = reader.read()
            if image.isNull():
                continue
            if best is None or best.width() < image.width() <= 64:
                best = image
        return best


class LinkDialog(QDialog):
    def __init__(self, parent, categories, link=None):
        super().__init__(parent)
        self.setWindowTitle("Edit Link" if link else "Add Link")
        self.setMinimumWidth(420)
        link = link or {}
        form = QFormLayout(self)
        self.name_edit = QLineEdit(link.get("name", ""))
        self.url_edit = QLineEdit(link.get("url", ""))
        self.url_edit.setPlaceholderText("https://")
        self.description_edit = QLineEdit(link.get("description", ""))
        self.category_combo = QComboBox()
        self.category_combo.setEditable(True)
        self.category_combo.addItems(categories)
        self.category_combo.setCurrentText(link.get("category", DEFAULT_CATEGORY))
        form.addRow("Name:", self.name_edit)
        form.addRow("Address:", self.url_edit)
        form.addRow("Description:", self.description_edit)
        form.addRow("Group:", self.category_combo)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    def accept(self):
        if not self.name_edit.text().strip() or not host_of(clean_url(self.url_edit.text())):
            QMessageBox.warning(self, self.windowTitle(), "Please enter a name and a valid web address.")
            return
        super().accept()

    def link(self):
        return {
            "category": self.category_combo.currentText().strip() or DEFAULT_CATEGORY,
            "name": self.name_edit.text().strip(),
            "url": clean_url(self.url_edit.text()),
            "description": self.description_edit.text().strip(),
        }


class WebLinksTool(QWidget):
    opened = pyqtSignal(str)  # the URL just opened

    def __init__(self, settings, show_message):
        super().__init__()
        self._show_message = show_message
        self._links = []
        self._file_time = None
        self._icons_started = False
        self._icon_cache = SiteIconCache(self)
        self._icon_cache.icon_ready.connect(self._apply_icon)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(2)
        self.tree.setHeaderHidden(True)
        self.tree.setRootIsDecorated(False)
        self.tree.setIndentation(10)
        self.tree.setIconSize(QSize(16, 16))
        self.tree.setUniformRowHeights(True)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.tree.itemActivated.connect(lambda item, _column: self._open(item))
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._show_menu)
        self.tree.currentItemChanged.connect(
            lambda item, _old: self.open_button.setEnabled(self._link_of(item) is not None)
        )
        layout.addWidget(self.tree)

        row = QHBoxLayout()
        row.addStretch(1)
        self.add_button = QPushButton("Add Link…")
        self.add_button.clicked.connect(lambda: self._edit(None))
        self.open_button = QPushButton("Open Link")
        self.open_button.setEnabled(False)
        self.open_button.clicked.connect(lambda: self._open(self.tree.currentItem()))
        for button in (self.add_button, self.open_button):
            button.setMinimumHeight(30)
            row.addWidget(button)
        layout.addLayout(row)

        self._import_old_links(settings)
        self.reload_if_changed()

    # -- data ------------------------------------------------------------------

    def _import_old_links(self, settings):
        """Links used to live in settings.ini: bring across any the new file lacks."""
        raw = settings.value("website_links_json", "")
        if not raw:
            return
        try:
            old = json.loads(raw) if isinstance(raw, str) else raw
        except ValueError:
            old = []
        links = app_paths.load_json(app_paths.WEB_LINKS_PATH, [])
        known = {host_of(str(link.get("url", ""))) for link in links if isinstance(link, dict)}
        for entry in old if isinstance(old, list) else []:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name") or entry.get("label") or "").strip()
            url = clean_url(str(entry.get("url") or ""))
            if name and url and host_of(url) not in known:
                links.append({"category": DEFAULT_CATEGORY, "name": name, "url": url, "description": ""})
        if app_paths.save_json(app_paths.WEB_LINKS_PATH, links):
            settings.remove("website_links_json")

    def reload_if_changed(self):
        """Pick up edits made to the file by hand; called when the tab is opened."""
        try:
            file_time = os.path.getmtime(app_paths.WEB_LINKS_PATH)
        except OSError:
            file_time = 0
        if file_time == self._file_time:
            return
        self._file_time = file_time
        self._links = []
        for entry in app_paths.load_json(app_paths.WEB_LINKS_PATH, []):
            if isinstance(entry, dict) and entry.get("name") and entry.get("url"):
                link = {key: str(entry.get(key) or "").strip() for key in ("category", "name", "url", "description")}
                link["url"] = clean_url(link["url"])
                link["category"] = link["category"] or DEFAULT_CATEGORY
                self._links.append(link)
        self._rebuild()

    def _save(self):
        if not app_paths.save_json(app_paths.WEB_LINKS_PATH, self._links):
            QMessageBox.warning(self, "Web Links", f"Could not save {app_paths.WEB_LINKS_PATH}")
            return
        self._file_time = os.path.getmtime(app_paths.WEB_LINKS_PATH)
        self._rebuild()

    def _categories(self):
        return list(dict.fromkeys(link["category"] for link in self._links))

    # -- view ------------------------------------------------------------------

    def _rebuild(self):
        self.tree.clear()
        for category in self._categories():
            heading = QTreeWidgetItem([category])
            heading.setFlags(Qt.ItemFlag.ItemIsEnabled)
            font = heading.font(0)
            font.setBold(True)
            heading.setFont(0, font)
            self.tree.addTopLevelItem(heading)
            heading.setFirstColumnSpanned(True)
            for link in self._links:
                if link["category"] != category:
                    continue
                item = QTreeWidgetItem([link["name"], link["description"] or link["url"]])
                item.setData(0, ROLE, link)
                for column in (0, 1):
                    item.setToolTip(column, "\n".join(filter(None, (link["description"], link["url"]))))
                heading.addChild(item)
        self.tree.expandAll()
        self.refresh_icons()
        if self._icons_started:
            self.start_icon_downloads()

    def _link_items(self):
        for top in range(self.tree.topLevelItemCount()):
            heading = self.tree.topLevelItem(top)
            for row in range(heading.childCount()):
                yield heading.child(row)

    def refresh_icons(self):
        """Also called after a theme change (the fallback globe follows the theme)."""
        globe = icons.icon("globe")
        for item in self._link_items():
            item.setIcon(0, self._icon_cache.cached(self._link_of(item)["url"]) or globe)

    def _apply_icon(self, host):
        for item in self._link_items():
            url = self._link_of(item)["url"]
            if host_of(url) == host:
                item.setIcon(0, self._icon_cache.cached(url))

    def start_icon_downloads(self):
        self._icons_started = True
        for link in self._links:
            self._icon_cache.request(link["url"])

    # -- actions ---------------------------------------------------------------

    @staticmethod
    def _link_of(item):
        return item.data(0, ROLE) if item is not None else None

    def _index_of(self, item):
        return self._links.index(self._link_of(item))

    def _open(self, item):
        link = self._link_of(item)
        if link:
            QDesktopServices.openUrl(QUrl(link["url"]))
            self.opened.emit(link["url"])

    def _edit(self, item):
        dialog = LinkDialog(self, self._categories(), self._link_of(item))
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        if item is None:
            self._links.append(dialog.link())
        else:
            self._links[self._index_of(item)] = dialog.link()
        self._save()

    def _remove(self, item):
        link = self._link_of(item)
        reply = QMessageBox.question(self, "Remove Link", f"Remove \"{link['name']}\" from the list?")
        if reply == QMessageBox.StandardButton.Yes:
            del self._links[self._index_of(item)]
            self._save()

    def _copy(self, url):
        QApplication.clipboard().setText(url)
        self._show_message(f"Link copied: {url}")

    def _show_menu(self, pos):
        item = self.tree.itemAt(pos)
        link = self._link_of(item)
        menu = QMenu(self)
        if link:
            menu.addAction(icons.icon("globe"), "Open").triggered.connect(lambda: self._open(item))
            menu.addAction(icons.icon("copy"), "Copy address").triggered.connect(lambda: self._copy(link["url"]))
            menu.addSeparator()
            menu.addAction("Edit…").triggered.connect(lambda: self._edit(item))
            menu.addAction("Remove").triggered.connect(lambda: self._remove(item))
            menu.addSeparator()
        menu.addAction("Add link…").triggered.connect(lambda: self._edit(None))
        menu.exec(self.tree.viewport().mapToGlobal(pos))
