"""Dahua set-up against a stand-in camera that checks logins and decrypts what it is sent."""

import base64
import hashlib
import json
import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cctv import dahua
from cctv.actions import CctvActionWorker
from cctv.dahua_setup import DahuaSession, DhipClient, login_hash, password_problem
from cctv.errors import CameraError, LoginError
from cctv.models import CctvDevice

MAC = "24:52:6A:00:00:01"
REALM = "Login to 0123456789abcdef0123456789abcdef"


class FakeCamera:
    """The multicast side, on a loopback port; replies have the shape seen in the capture."""

    def __init__(self, password=""):
        self.password = password
        self.ip, self.dhcp, self.access = "192.168.1.108", False, None
        self.drop_account_reply = False
        self.failed_logins = 0
        self.methods = []
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        threading.Thread(target=self._serve, daemon=True).start()

    def encrypt_info(self):
        numbers = self.private_key.public_key().public_numbers()
        return {"asymmetric": "RSA", "cipher": ["AES", "RPAC"], "pub": f"N:{numbers.n:X},E:{numbers.e:06X}"}

    def decrypt(self, params):
        key = self.private_key.decrypt(bytes.fromhex(params["salt"]), padding.PKCS1v15())
        assert params["cipher"] == "RPAC-256" and len(key) == 32
        decryptor = Cipher(algorithms.AES(key), modes.CBC(b"0" * 16)).decryptor()
        data = decryptor.update(base64.b64decode(params["content"])) + decryptor.finalize()
        return json.loads(data.rstrip(b"\x00"))

    def _serve(self):
        while True:
            try:
                data, sender = self.socket.recvfrom(65535)
            except OSError:
                return
            message = dahua.parse_packet(data)
            method, params = message["method"], message["params"]
            self.methods.append(method)
            if method != "DHDiscover.search" and message["mac"] != MAC.lower():
                continue
            reply = self._answer(method, params)
            if reply:
                # A different camera answers first: its replies must be ignored.
                for mac in ("24:52:6a:ff:ff:ff", MAC.lower()):
                    self.socket.sendto(dahua.build_packet({"mac": mac, "method": reply[0], "params": reply[1]}), sender)

    def _answer(self, method, params):
        if method == "DHDiscover.search":
            return "client.notifyDevInfo", {"deviceInfo": {
                "Init": 2 if self.password else 1,
                "IPv4Address": {"IPAddress": self.ip, "SubnetMask": "255.255.255.0", "DhcpEnable": self.dhcp}}}
        if method == "Security.getEncryptInfo":
            return "client.notifyEncryptInfo", {**self.encrypt_info(), "result": True}
        if method == "DevInit.account":
            content = self.decrypt(params)
            assert content["name"] == "admin"
            self.password = content["pwd"]
            return None if self.drop_account_reply else ("client.notifyDevInit", {"result": True})
        if method == "DevInit.access":
            self.access = self.decrypt(params)
            return "client.notifyDevInitNext", {"result": True}
        if method == "DHDiscover.setConfig":
            if not params["password"]:
                return "client.notifyCfgChange", {
                    "code": 16789519, "encryption": "Default", "random": "69a67bf1", "realm": REALM, "result": False}
            if params["password"] != login_hash("admin", self.password, REALM, "69a67bf1"):
                self.failed_logins += 1
                return "client.notifyCfgChange", {"code": 16789511, "realm": REALM, "result": False}
            address = params["deviceConfig"]["IPv4Address"]
            self.ip, self.dhcp = address["IPAddress"], address["DhcpEnable"]
            return "client.notifyCfgChange", {"result": True}
        return None


class MulticastTests(unittest.TestCase):
    def client(self, camera):
        client = DhipClient("127.0.0.1", MAC)
        client.TARGET = camera.socket.getsockname()
        client.REPLY_SECONDS = 0.6
        self.addCleanup(client.__exit__)
        self.addCleanup(camera.socket.close)
        return client

    def test_initialise(self):
        camera = FakeCamera()
        self.assertEqual(self.client(camera).initialise("Throwaway-1"), "")
        self.assertEqual(camera.password, "Throwaway-1")
        self.assertEqual(camera.access, {"NetAccess": 0, "UpgradeCheck": 0})

    def test_initialise_with_lost_reply(self):
        camera = FakeCamera()
        camera.drop_account_reply = True
        self.client(camera).initialise("Throwaway-1")
        self.assertEqual(camera.methods.count("DevInit.account"), 1)

    def test_initialise_leaves_a_set_up_camera_alone(self):
        camera = FakeCamera(password="Existing-1")
        with self.assertRaises(CameraError):
            self.client(camera).initialise("Throwaway-1")
        self.assertEqual(camera.password, "Existing-1")
        self.assertNotIn("DevInit.account", camera.methods)

    def test_change_ip(self):
        camera = FakeCamera(password="Existing-1")
        client = self.client(camera)
        client.set_network("admin", "Existing-1", "192.168.69.240", "255.255.255.0", "192.168.69.1")
        self.assertEqual(client.wait_for(lambda d: d.ip == "192.168.69.240", 2).ip, "192.168.69.240")

    def test_wrong_password_is_tried_once(self):
        camera = FakeCamera(password="Existing-1")
        with self.assertRaises(LoginError):
            self.client(camera).set_network("admin", "wrong", "192.168.69.240", "255.255.255.0", "192.168.69.1")
        self.assertEqual((camera.failed_logins, camera.ip), (1, "192.168.1.108"))

    def test_silent_camera(self):
        camera = FakeCamera()
        client = self.client(camera)
        client.mac = "24:52:6A:00:00:99"
        with self.assertRaises(CameraError):
            client.set_network("admin", "x", "192.168.69.240", "255.255.255.0", "192.168.69.1")


class FakeWeb(BaseHTTPRequestHandler):
    camera = None
    calls = []
    ntp = {}
    JPEG = b"\xff\xd8picture"

    def log_message(self, *_args):
        pass

    def _reply(self, body, status=200, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        given = self.headers.get("Authorization", "")
        if not given:
            challenge = 'Digest realm="r, 1", qop="auth", nonce="n1", opaque="o1"'
            return self._reply(b"", 401, [("WWW-Authenticate", challenge)])
        fields = dict(part.split("=", 1) for part in given[7:].replace('"r, 1"', "r1").replace('"', "").split(", "))
        md5 = lambda text: hashlib.md5(text.encode()).hexdigest()
        expected = md5(":".join([md5(f"admin:r, 1:{self.camera.password}"), "n1", fields["nc"], fields["cnonce"],
                                 "auth", md5(f"GET:{self.path}")]))
        if fields["response"] == expected and "magicBox" in self.path:
            self.calls.append(self.path)
            return self._reply(b"OK\r\n")
        if fields["response"] == expected:
            return self._reply(self.JPEG)
        return self._reply(b"", 401)

    def do_POST(self):
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, params = message["method"], message["params"]
        self.calls.append(method)
        reply = {"result": True, "params": None}
        if method == "global.login" and not params["password"]:
            reply = {"result": False, "session": "s1", "error": {"code": 268632079},
                     "params": {"encryption": "Default", "random": "42", "realm": REALM}}
        elif method == "global.login":
            good = params["password"] == login_hash("admin", self.camera.password, REALM, "42")
            reply = {"result": good, "session": message["session"], **({} if good else {"error": {"code": 268632085}})}
        elif message.get("session") != "s1":
            reply = {"result": False, "error": {"code": 1, "message": "no session"}}
        elif method == "Security.getEncryptInfo":
            reply["params"] = self.camera.encrypt_info()
        elif method == "Security.modifyPasswordPlain":
            content = self.camera.decrypt(params)
            reply["result"] = content["pwdOld"] == self.camera.password
            self.camera.password = content["pwd"]
        elif method == "configManager.getConfig":
            reply["params"] = {"table": dict(self.ntp)}
        elif method == "configManager.setConfig":
            type(self).ntp = params["table"]
        self._reply(json.dumps(reply).encode())


class HttpTests(unittest.TestCase):
    def setUp(self):
        FakeWeb.camera = FakeCamera(password="Existing-1")
        FakeWeb.calls = []
        FakeWeb.ntp = {"Enable": False, "Address": "old", "TimeZone": 13, "Port": 123}
        self.server = HTTPServer(("127.0.0.1", 0), FakeWeb)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(FakeWeb.camera.socket.close)

    def session(self, password="Existing-1"):
        return DahuaSession("127.0.0.1", "admin", password, self.server.server_port)

    def test_change_password(self):
        with self.session() as camera:
            camera.change_password("Changed-22")
        self.assertEqual(FakeWeb.camera.password, "Changed-22")
        self.assertEqual(FakeWeb.calls[-1], "global.logout")

    def test_time_and_ntp(self):
        with self.session() as camera:
            camera.set_time()
            camera.set_ntp("192.168.69.1")
        self.assertEqual(FakeWeb.ntp, {"Enable": True, "Address": "192.168.69.1", "TimeZone": 13, "Port": 123})

    def test_snapshot(self):
        with self.session() as camera:
            self.assertEqual(camera.snapshot(), FakeWeb.JPEG)

    def test_reboot(self):
        with self.session() as camera:
            camera.reboot()
        self.assertEqual(FakeWeb.calls[-1], "magicBox.reboot")

    def test_factory_reset_levels(self):
        for everything, level in ((False, 1), (True, 0)):  # the other way round from Uniview
            with self.session() as camera:
                camera.factory_reset(everything)
            self.assertEqual(FakeWeb.calls[-1], f"/cgi-bin/magicBox.cgi?action=resetSystemEx&type={level}")

    def test_wrong_password_is_tried_once(self):
        with self.assertRaises(LoginError):
            self.session("wrong").__enter__()
        self.assertEqual(FakeWeb.calls, ["global.login", "global.login"])

    def test_public_address_is_refused(self):
        with self.assertRaises(CameraError):
            DahuaSession("8.8.8.8", "admin", "x")


class BatchTests(unittest.TestCase):
    def test_one_refused_password_stops_the_batch(self):
        tried = []

        def job(device, _local_ip):
            tried.append(device.uid)
            raise LoginError("refused")

        worker = CctvActionWorker([CctvDevice(uid=uid) for uid in range(5)], job, "127.0.0.1")
        worker.run()
        self.assertEqual(tried, [0])

    def test_all_run_after_one_login_works(self):
        tried = []
        worker = CctvActionWorker([CctvDevice(uid=uid) for uid in range(5)], lambda d, _ip: tried.append(d.uid) or "ok", "")
        worker.run()
        self.assertEqual(sorted(tried), list(range(5)))


class PasswordRuleTests(unittest.TestCase):
    def test_rules(self):
        for bad in ("short1", "onlyletters", "1234567890", "has space1", 'quote"123', "pässword1", "x1" * 17):
            self.assertTrue(password_problem(bad), bad)
        self.assertEqual(password_problem("Throwaway-1"), "")


if __name__ == "__main__":
    unittest.main()
