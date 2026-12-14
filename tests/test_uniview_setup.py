"""Uniview set-up against a fake camera that answers as an IPC3618LB (firmware B6108.5.2) does."""

import base64
import json
import threading
import unittest
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cctv import actions, brand_setup, uniview_setup
from cctv.errors import CameraError, LoginError
from cctv.models import DAHUA, NEEDS_SETUP, READY, UNIVIEW, UNKNOWN, CctvDevice
from cctv.uniview_setup import FACTORY_PASSWORD, UniviewSession

KEY = rsa.generate_private_key(public_exponent=65537, key_size=1024)
GOOD = "Toolkit-2026"


class FakeWeb(BaseHTTPRequestHandler):
    """The camera's state lives on the server object."""

    def log_message(self, *_args):
        pass

    def _reply(self, data="null", status=200, code=0, headers=()):
        body = json.dumps({"Response": {
            "ResponseCode": code, "StatusCode": code, "StatusString": "Succeed" if not code else "Invalid Param", "Data": data,
        }}).encode()
        self._send(body, status, headers)

    def _send(self, body, status=200, headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _logged_in(self):
        header = self.headers.get("Authorization")
        if header:
            self.server.logins += 1
            checker = UniviewSession("127.0.0.1", "admin", self.server.password)
            client_nonce = header.split('cnonce="')[1].split('"')[0]
            with mock.patch("cctv.camera_http.secrets.token_hex", return_value=client_nonce):
                expected = checker._digest('Digest realm="88263f000001", nonce="n1", algorithm="MD5", qop="auth"',
                                           self.command, self.path)
            if header == expected:
                return True
        self._reply(status=401, code=3, headers=[
            ("WWW-Authenticate", 'Digest realm="88263f000001", nonce="n1", algorithm="MD5", qop="auth"')])
        return False

    def do_GET(self):
        self._handle(None)

    def do_PUT(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._handle(json.loads(self.rfile.read(length)) if length else {})

    def _handle(self, sent):
        camera = self.server
        path = self.path.split("/LAPI/")[-1][5:]
        if path == "System/Security/User/PIN/VertifyInfo":
            return self._reply({"FirstLogin": camera.first_login} if camera.first_login is not None else {})
        if not self._logged_in():
            return None
        if path.endswith("/Snapshot"):
            return self._send(b"\xff\xd8picture")
        if path == "System/Security/RSA":
            numbers = KEY.public_key().public_numbers()
            return self._reply({"RSAPublicKeyE": f"{numbers.e:06X}", "RSAPublicKeyN": f"{numbers.n:X}"})
        if path == "System/Security/User/PIN":
            current, new = (KEY.decrypt(base64.b64decode(sent[k]), padding.PKCS1v15()).decode() for k in ("CurrentPIN", "NewPIN"))
            if current != camera.password:
                return self._reply(code=2)
            camera.password, camera.first_login = new, 0
            return self._reply()
        if path == "System/DeviceInfo":
            return self._reply({})
        if path == "System/FactoryReset":
            camera.reset = sent["Mode"]
            return self._reply()
        if path == "System/Reboot":
            camera.reboots += sent is not None
            return self._reply()
        key = "Network/Interfaces" if path.startswith("Network/Interfaces") else path
        if key not in camera.settings:
            return self._reply(code=8)
        if sent is None:
            data = camera.settings[key]
            return self._reply({"Num": 1, "NetworkInterfaceList": [data]} if key == "Network/Interfaces" else data)
        camera.settings[key] = sent
        return self._reply()


class UniviewTests(unittest.TestCase):
    def setUp(self):
        self.camera = HTTPServer(("127.0.0.1", 0), FakeWeb)
        self.camera.password, self.camera.first_login = FACTORY_PASSWORD, 1
        self.camera.logins = self.camera.reboots = 0
        self.camera.settings = {
            "System/TimePrivate": {"TimeZone": 1, "LocalTime": {}},
            "System/Time/SyncMode": {"Mode": 0},
            "System/Time/NTP": {"Num": 1, "NTPServerInfos": [{
                "Enabled": 0, "AddressType": 0, "IPAddress": "0.0.0.0", "DomainName": "", "Port": 124,
                "SynchronizeInterval": 600}]},
            "Network/Interfaces": {"ID": 1, "MTU": 1500, "IPv4": {"IPGetType": 2, "AddressNum": 1, "AddressList": [
                {"Address": "192.168.1.13", "Netmask": "255.255.255.0", "Gateway": "192.168.1.1"}]}},
        }
        threading.Thread(target=self.camera.serve_forever, daemon=True).start()
        self.addCleanup(self.camera.server_close)
        self.addCleanup(self.camera.shutdown)
        self.device = CctvDevice(
            brand=UNIVIEW, ip="127.0.0.1", mac="88:26:3F:00:00:01", http_port=self.camera.server_port, uid=1)

    def session(self, password=FACTORY_PASSWORD):
        return brand_setup.open_session(self.device, "admin", password)

    def state(self):
        return uniview_setup.setup_state("127.0.0.1", self.camera.server_port)

    def test_first_password(self):
        self.assertEqual(self.state(), NEEDS_SETUP)
        self.assertEqual(actions.initialise_job(GOOD)(self.device, "127.0.0.1"), "Set up")
        self.assertEqual((self.camera.password, self.state()), (GOOD, READY))

    def test_a_set_up_camera_is_left_alone(self):
        self.camera.first_login, self.camera.password = 0, "Someone-elses1"
        with self.assertRaisesRegex(CameraError, "already been set up"):
            actions.initialise_job(GOOD)(self.device, "127.0.0.1")
        self.assertEqual((self.camera.password, self.camera.logins), ("Someone-elses1", 0))

    def test_unknown_state(self):
        self.camera.first_login = None
        self.assertEqual(self.state(), UNKNOWN)

    def test_change_password(self):
        actions.password_job("admin", FACTORY_PASSWORD, GOOD)(self.device, "")
        self.assertEqual(self.camera.password, GOOD)

    def test_wrong_password_is_tried_once(self):
        with self.assertRaises(LoginError):
            self.session("wrong").snapshot()
        self.assertEqual(self.camera.logins, 1)

    def test_snapshot(self):
        self.assertEqual(self.session().snapshot(), b"\xff\xd8picture")

    def test_reboot(self):
        self.session().reboot()
        self.assertEqual(self.camera.reboots, 1)

    def test_factory_reset_levels(self):
        for everything, mode in ((False, 0), (True, 1)):
            actions.reset_job("admin", FACTORY_PASSWORD, everything)(self.device, "")
            self.assertEqual(self.camera.reset, mode)

    def test_an_unreachable_camera_is_not_reported_as_restarting(self):
        self.camera.shutdown()
        self.camera.server_close()
        with self.assertRaisesRegex(CameraError, "Could not connect"):
            self.session().reboot()

    def test_time_keeps_the_time_zone(self):
        self.session().set_time(datetime(2026, 12, 13, 9, 30, 5))  # a Sunday
        self.assertEqual(self.camera.settings["System/TimePrivate"], {"TimeZone": 1, "LocalTime": {
            "Year": 2026, "Month": 12, "MonthDay": 13, "Hour": 9, "Minute": 30, "Second": 5, "WeekDay": 0,
            "Milliseconds": 0}})

    def test_ntp_by_name_and_by_ip(self):
        for server, expected in (("pool.ntp.org", (2, "", "pool.ntp.org")), ("10.0.0.1", (0, "10.0.0.1", ""))):
            self.session().set_ntp(server)
            saved = self.camera.settings["System/Time/NTP"]["NTPServerInfos"][0]
            self.assertEqual((saved["AddressType"], saved["IPAddress"], saved["DomainName"]), expected)
            self.assertEqual((saved["Enabled"], saved["Port"]), (1, 124))
            self.assertEqual(self.camera.settings["System/Time/SyncMode"], {"Mode": 3})

    def test_change_ip(self):
        new = {"ip": "192.168.1.50", "mask": "255.255.255.0", "gateway": "192.168.1.1"}
        self.session().set_network(**new)
        saved = self.camera.settings["Network/Interfaces"]
        self.assertEqual(saved["IPv4"]["AddressList"][0]["Address"], "192.168.1.50")
        self.assertEqual((saved["IPv4"]["IPGetType"], saved["MTU"]), (0, 1500))
        self.assertTrue(self.session().has_network("192.168.1.50"))
        self.session().set_network("", "", "", dhcp=True)
        self.assertTrue(self.session().has_network("", dhcp=True))
        self.assertFalse(self.session().has_network("192.168.1.50"))

    def test_network_job_reports_the_new_address(self):
        new = {"ip": "192.168.1.50", "mask": "255.255.255.0", "gateway": "192.168.1.1", "dhcp": False}
        job = actions.network_job("admin", FACTORY_PASSWORD, {1: new}, allow_duplicates=True)
        with mock.patch.object(uniview_setup, "wait_for_network", return_value="192.168.1.50"):
            self.assertEqual(job(self.device, "127.0.0.1"), "Now at 192.168.1.50")
        with mock.patch.object(uniview_setup, "wait_for_network", return_value=None):
            with self.assertRaisesRegex(CameraError, "can't be reached"):
                job(self.device, "127.0.0.1")


class BrandTests(unittest.TestCase):
    def test_password_rules(self):
        uniview, dahua = CctvDevice(brand=UNIVIEW), CctvDevice(brand=DAHUA)
        self.assertEqual(brand_setup.password_problem(GOOD, [uniview, dahua]), "")
        for password in ("Short-1", "nosymbols2026", "No-digits-here", "with space-1"):
            self.assertTrue(brand_setup.password_problem(password, [uniview]), password)
        # Fine for Dahua alone, but not for a mixed batch.
        self.assertEqual(brand_setup.password_problem("letters1", [dahua]), "")
        self.assertTrue(brand_setup.password_problem("letters1", [dahua, uniview]))

    def test_stream_addresses(self):
        device = CctvDevice(brand=UNIVIEW, ip="192.168.1.13")
        self.assertEqual(brand_setup.live_url(device), "rtsp://192.168.1.13:554/media/video1")
        self.assertEqual(
            brand_setup.rtsp_url(device, sub_stream=True), "rtsp://USERNAME:PASSWORD@192.168.1.13:554/media/video2")
        device.brand = DAHUA
        self.assertIn("/cam/realmonitor", brand_setup.live_url(device))


if __name__ == "__main__":
    unittest.main()
