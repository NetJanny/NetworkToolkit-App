"""UniFi search replies, and adoption against a small SSH server standing in for an access point."""

import socket
import threading
import unittest
from unittest import mock

import paramiko

from unifi import ssh
from unifi.discovery import MAC_SOURCE, SOURCE, UnifiDiscoveryWorker, parse_reply
from unifi.models import (
    CONNECTED, ELSEWHERE, LIKELY, MANAGED, NEW, PROBLEM, UNKNOWN, WAITING, DeviceMemory, DeviceRegistry, UnifiDevice,
)

URL = ssh.EXAMPLE_INFORM_URL
MAC = bytes.fromhex("f09fc2010203")


def reply(*fields, version=2, command=6):
    body = b"".join(bytes([kind]) + len(value).to_bytes(2, "big") + value for kind, value in fields)
    return bytes([version, command]) + len(body).to_bytes(2, "big") + body


class ReplyTests(unittest.TestCase):
    def test_new_access_point(self):
        device = parse_reply(reply(
            (0x01, MAC), (0x02, MAC + socket.inet_aton("192.168.1.50")), (0x0B, b"U6-Lite"), (0x15, b"U6-Lite"),
            (0x03, b"BZ.mt7621_6.5.28+14491.230127.2313"), (0x17, b"\0\0\0\x01"),
        ), "192.168.1.50")
        self.assertEqual(
            (device.ip, device.mac, device.model, device.firmware, device.state),
            ("192.168.1.50", "F0:9F:C2:01:02:03", "U6-Lite", "6.5.28", NEW),
        )

    def test_adopted(self):
        self.assertEqual(parse_reply(reply((0x01, MAC), (0x17, b"\0")), "10.0.0.2").state, MANAGED)

    def test_rejects_searches_and_damaged_replies(self):
        good = reply((0x01, MAC), (0x0B, b"AP"))
        for data in (b"", b"\x01\0\0\0", b"\x02\x08\0\0", good[:-1], good + b"x", reply((0x0B, b"no MAC")),
                     reply((0x01, MAC), command=8)):
            self.assertIsNone(parse_reply(data, "10.0.0.2"), data)

    def test_new_devices_on_the_same_fallback_address_stay_separate(self):
        registry = DeviceRegistry({})
        registry.add(UnifiDevice(ip="192.168.1.20", mac="A"))
        registry.add(UnifiDevice(ip="192.168.1.20", mac="B"))
        self.assertIsNone(registry.add(UnifiDevice(ip="192.168.1.20", mac="A")))
        self.assertEqual([d.uid for d in registry.devices], [1, 2])


class SilentDeviceTests(unittest.TestCase):
    def states(self, answers=(), stop=False):
        """Two devices known only by MAC address; `answers` are the MACs that reply when asked directly."""
        worker = UnifiDiscoveryWorker("127.0.0.1", [], "", {})
        worker.DIRECT_REPLY_SECONDS = 0.01
        for mac in "AB":
            worker._report(UnifiDevice(ip=f"10.0.0.{ord(mac)}", mac=mac, sources={MAC_SOURCE}))
        worker._stop_requested = stop

        def receive(_timeout):
            for mac in answers:
                worker._report(UnifiDevice(ip=f"10.0.0.{ord(mac)}", mac=mac, state=NEW, sources={SOURCE}))

        worker._receive = receive
        worker._ask_silent_devices()
        return [device.state for device in worker._registry.devices]

    def test_only_devices_that_stay_silent_are_probably_adopted(self):
        self.assertEqual(self.states(answers="A"), [NEW, LIKELY])

    def test_nothing_is_assumed_after_cancelling(self):
        self.assertEqual(self.states(stop=True), [UNKNOWN, UNKNOWN])


class MemoryTests(unittest.TestCase):
    def test_fills_in_only_what_is_missing(self):
        memory = DeviceMemory({})
        memory.remember(UnifiDevice(mac="A", name="Office", model="U6-Lite", firmware="6.5"), "2026-12-12")
        device = UnifiDevice(mac="A", firmware="6.6")
        memory.fill_in(device)
        self.assertEqual(
            (device.name, device.model, device.firmware, device.remembered), ("Office", "U6-Lite", "6.6", "2026-12-12")
        )
        other = UnifiDevice(mac="B")
        memory.fill_in(other)
        self.assertEqual((other.name, other.remembered), ("", ""))

    def test_damaged_entry_is_ignored(self):
        DeviceMemory({"A": "nonsense"}).fill_in(UnifiDevice(mac="A"))


class InfoTests(unittest.TestCase):
    def state(self, status):
        return ssh.state_of(ssh.parse_info(f"Model:   U6-Lite\nStatus:      {status}\n"), URL)

    def test_states(self):
        self.assertEqual(self.state(f"Connected ({URL})"), CONNECTED)
        self.assertEqual(self.state("Connected (http://10.0.0.5:8080/inform)"), ELSEWHERE)
        self.assertEqual(self.state(f"Server Reject ({URL})"), WAITING)
        self.assertEqual(self.state(f"Unable to resolve ({URL})"), PROBLEM)
        self.assertEqual(self.state("Unable to resolve (http://unifi:8080/inform)"), NEW)

    def test_address_can_not_carry_a_command(self):
        self.assertEqual(ssh.inform_url_problem(URL), "")
        for url in ("", "unifi.example.com", "http://x/inform; reboot", "http://$(reboot)/inform", URL + "\n"):
            self.assertTrue(ssh.inform_url_problem(url), url)


class FakeAccessPoint(paramiko.ServerInterface):
    """Accepts one login, and understands `info` and `set-inform`."""

    def __init__(self, login=("ubnt", "ubnt"), status="Unable to resolve (http://unifi:8080/inform)", after="Server Reject"):
        self.login, self.status, self.after = login, status, after
        self.commands, self.attempts = [], []
        self._key = paramiko.RSAKey.generate(2048)
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port = self._listener.getsockname()[1]
        self._transports = []
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self._listener.accept()
            except OSError:
                return
            transport = paramiko.Transport(client)
            transport.add_server_key(self._key)
            self._transports.append(transport)
            transport.start_server(server=self, event=threading.Event())

    def close(self):
        self._listener.close()
        for transport in self._transports:
            transport.close()

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.attempts.append((username, password))
        return paramiko.AUTH_SUCCESSFUL if (username, password) == self.login else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        command = command.decode()
        self.commands.append(command)
        output = ""
        if command.endswith("mca-cli-op info"):
            output = f"\nModel:       U6-Lite\nVersion:     6.5.28.14491\nHostname:    U6-Lite\nStatus:      {self.status}\n"
        elif "set-inform" in command:
            self.status = f"{self.after} ({command.split()[-1]})"

        def answer():
            channel.sendall(output.encode())
            channel.send_exit_status(0)
            channel.close()

        # After this method has returned, as the client must first hear that the command was accepted.
        threading.Timer(0.05, answer).start()
        return True


class AdoptTests(unittest.TestCase):
    def adopt(self, login=("ubnt", "ubnt"), move=False, ap_login=("ubnt", "ubnt"), **access_point):
        self.ap = FakeAccessPoint(ap_login, **access_point)
        self.addCleanup(self.ap.close)
        self.learnt = {}
        original = ssh.UnifiSsh.__init__
        with mock.patch.object(
            ssh.UnifiSsh, "__init__", lambda this, ip, user, password: original(this, ip, user, password, self.ap.port)
        ):
            job = ssh.adopt_job(login, URL, self.learnt, move=move, wait_seconds=1, poll_seconds=0.1)
            return job(UnifiDevice(ip="127.0.0.1", uid=1), "127.0.0.1")

    def sent(self):
        return [command for command in self.ap.commands if "set-inform" in command]

    def test_new_device(self):
        self.assertIn("click Adopt", self.adopt())
        self.assertEqual(len(self.sent()), 1)
        self.assertTrue(self.sent()[0].endswith(f"mca-cli-op set-inform {URL}"))
        self.assertEqual(self.learnt[1][1], WAITING)

    def test_second_factory_login(self):
        self.adopt(ap_login=("ui", "ui"))
        self.assertEqual(self.ap.attempts, [("ubnt", "ubnt"), ("ui", "ui")])

    def test_own_login_is_tried_once(self):
        with self.assertRaises(ssh.RefusedError):
            self.adopt(login=("admin", "wrong"))
        self.assertEqual(self.ap.attempts, [("admin", "wrong")])

    def test_unreachable_controller_is_reported(self):
        with self.assertRaisesRegex(ssh.UnifiError, "can't reach the controller: Unable to resolve"):
            self.adopt(after="Unable to resolve")
        self.assertEqual(self.learnt[1][1], PROBLEM)

    def test_another_controllers_device_is_only_moved_if_asked(self):
        other = "Connected (http://10.0.0.5:8080/inform)"
        with self.assertRaisesRegex(ssh.UnifiError, "another controller"):
            self.adopt(status=other)
        self.assertEqual(self.sent(), [])
        self.adopt(status=other, move=True)
        self.assertEqual(len(self.sent()), 1)

    def test_already_connected_is_left_alone(self):
        self.assertIn("Already connected", self.adopt(status=f"Connected ({URL})"))
        self.assertEqual(self.sent(), [])


if __name__ == "__main__":
    unittest.main()
