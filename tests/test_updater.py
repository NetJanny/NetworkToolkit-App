"""Update checks and downloads against a local web server standing in for GitHub."""

import hashlib
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from PyQt6.QtCore import QCoreApplication, QEventLoop, QTimer

import updater

SETUP = os.urandom(300_000)
DIGEST = hashlib.sha256(SETUP).hexdigest()


def release(version="9.1.0", url=None, **changes):
    asset = {
        "name": f"NetworkToolkit-Setup-{version}.exe", "size": len(SETUP), "digest": "sha256:" + DIGEST,
        "browser_download_url": url or updater.DOWNLOAD_PREFIX + f"v{version}/NetworkToolkit-Setup-{version}.exe",
    }
    asset.update(changes)
    return {"tag_name": "v" + version, "assets": [asset]}


class ParsingTests(unittest.TestCase):
    def test_versions_compare_as_numbers(self):
        self.assertTrue(updater.is_newer("v1.10.0", "1.9.9"))
        self.assertFalse(updater.is_newer("1.0.0", "1.0.0"))
        self.assertFalse(updater.is_newer("0.9.0", "1.0.0"))
        for text in ("", None, "1.0", "1.0.0-beta", "1.0.0\n", "../1.0.0"):
            self.assertIsNone(updater.parse_version(text))

    def test_good_release(self):
        found = updater.parse_release(release())
        self.assertEqual((found.version, found.size, found.sha256), ("9.1.0", len(SETUP), DIGEST))

    def test_unsafe_releases_are_refused(self):
        for changes in (
            {"name": "other.exe"}, {"digest": None}, {"digest": "md5:abc"}, {"size": 0}, {"size": 10 ** 12},
            {"browser_download_url": "http://github.com/x.exe"},
            {"browser_download_url": "https://github.com/someone/else/releases/download/v9.1.0/x.exe"},
        ):
            self.assertIsNone(updater.parse_release(release(**changes)), changes)


class Server(BaseHTTPRequestHandler):
    status, body, promised = 200, b"", None

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Length", str(self.promised or len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):
        pass


class NetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QCoreApplication.instance() or QCoreApplication([])

    def setUp(self):
        self.handler = type("Handler", (Server,), {})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self.handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/"
        folder = tempfile.TemporaryDirectory()
        self.folder = folder.name
        self.addCleanup(folder.cleanup)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        for name, value in (("API_URL", self.url), ("DOWNLOAD_PREFIX", self.url), ("UPDATES_DIR", self.folder)):
            patch = mock.patch.object(updater, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def run_updater(self, method, *args):
        """Outcome as (signal name, value)."""
        worker, loop, seen = updater.Updater(), QEventLoop(), []
        for name in ("checked", "downloaded", "failed"):
            getattr(worker, name).connect(lambda value, name=name: (seen.append((name, value)), loop.quit()))
        QTimer.singleShot(0, lambda: getattr(worker, method)(*args))
        QTimer.singleShot(10000, loop.quit)
        loop.exec()
        worker.shutdown()
        self.assertEqual(len(seen), 1)
        return seen[0]

    def check(self, body, status=200):
        self.handler.status = status
        self.handler.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        return self.run_updater("check")

    def download(self, body, status=200, promised=None):
        self.handler.status, self.handler.body, self.handler.promised = status, body, promised
        return self.run_updater("download", updater.Release("9.1.0", self.url, len(SETUP), DIGEST))

    def test_check(self):
        kind, found = self.check(release(url=self.url + "x.exe"))
        self.assertEqual((kind, found.version), ("checked", "9.1.0"))
        self.assertEqual(self.check(release("0.0.1")), ("checked", None))

    def test_check_failures(self):
        self.assertIn("No releases", self.check(b"{}", 404)[1])
        self.assertIn("limiting", self.check(b"{}", 403)[1])
        self.assertIn("verified", self.check(release(digest=None))[1])
        for body in (b"not json", b"[]", b"{}", b'{"tag_name": "v9.0.0", "assets": [1]}'):
            self.assertEqual(self.check(body)[0], "failed")

    def test_offline(self):
        with mock.patch.object(updater, "API_URL", "http://127.0.0.1:1/"):
            self.assertEqual(self.run_updater("check")[0], "failed")

    def test_download(self):
        kind, path = self.download(SETUP)
        self.assertEqual(kind, "downloaded")
        with open(path, "rb") as handle:
            self.assertEqual(handle.read(), SETUP)

    def test_bad_downloads_are_deleted(self):
        changed = bytes([SETUP[0] ^ 1]) + SETUP[1:]
        for args in ((changed,), (SETUP[:-1],), (SETUP + b"x",), (SETUP, 500), (SETUP[:1000], 200, len(SETUP))):
            self.assertEqual(self.download(*args)[0], "failed")
            self.assertEqual(os.listdir(self.folder), [])

    def test_closing_mid_download_leaves_nothing(self):
        worker = updater.Updater()
        worker.download(updater.Release("9.1.0", self.url, len(SETUP), DIGEST))
        worker.shutdown()
        self.assertEqual(os.listdir(self.folder), [])


if __name__ == "__main__":
    unittest.main()
