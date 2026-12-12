"""Sets up UniFi devices over SSH. The jobs are run by cctv.actions.CctvActionWorker."""

import re
import shlex
import time
from urllib.parse import urlsplit

from cctv.errors import CameraError
from cctv.models import clean_text
from unifi.models import CONNECTED, ELSEWHERE, NEW, PROBLEM, UNKNOWN, WAITING

EXAMPLE_INFORM_URL = "http://unifi.example.com:8080/inform"
# Which one depends on the firmware a device left the factory with.
FACTORY_LOGINS = (("ubnt", "ubnt"), ("ui", "ui"))

# `set-inform` and `info` are shortcuts that only exist in an interactive session. This is
# the program behind them.
CLI = "PATH=$PATH:/usr/bin:/bin:/usr/sbin:/sbin mca-cli-op"


class UnifiError(CameraError):
    """A message for the user. Unlike a LoginError it doesn't stop the rest of a batch: one
    access point that was adopted earlier is no reason to skip the new ones."""


class RefusedError(UnifiError):
    """Wrong user name or password."""


def inform_url_problem(url):
    if re.fullmatch(r"https?://[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?(?::\d{1,5})?/inform", url):
        return ""
    return f"Enter your controller's address. It should look like {EXAMPLE_INFORM_URL}"


def same_controller(url, other):
    return bool(url) and urlsplit(url).hostname == urlsplit(other).hostname


def parse_info(output):
    """{"model", "version", "hostname", "status", "url"} from the device's `info` command."""
    found = dict.fromkeys(("model", "version", "hostname", "status"), "")
    for line in output.splitlines():
        name, _colon, value = line.partition(":")
        name = name.strip().lower()
        if name in found:
            found[name] = clean_text(value)
    status = re.fullmatch(r"(.*?)\s*\((\S+)\)", found["status"])
    found["status"], found["url"] = status.groups() if status else (found["status"], "")
    return found


def state_of(info, inform_url):
    """What `info` says about the device's controller, as one of the states in models.py."""
    status = info["status"].lower()
    ours = same_controller(info["url"], inform_url)
    if status.startswith("connected"):
        return CONNECTED if ours else ELSEWHERE
    if "reject" in status:  # how a controller answers a device nobody has adopted yet
        return WAITING if ours else NEW
    if any(word in status for word in ("resolve", "timeout", "timed out", "unreachable", "refused")):
        return PROBLEM if ours else NEW
    return UNKNOWN


class UnifiSsh:
    def __init__(self, ip, user, password, port=22):
        self._address, self._login = (ip, port), (user, password)
        self._client = None

    def __enter__(self):
        logins = FACTORY_LOGINS if self._login in FACTORY_LOGINS else (self._login,)
        for login in logins[:-1]:
            try:
                self._connect(*login)
                return self
            except RefusedError:
                pass
        self._connect(*logins[-1])
        return self

    def __exit__(self, *_exc):
        self._client.close()

    def _connect(self, user, password):
        import paramiko

        client = paramiko.SSHClient()
        # A new device's key can't be known in advance, and it changes with every factory reset.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                *self._address, user, password, timeout=8, banner_timeout=12, auth_timeout=12,
                allow_agent=False, look_for_keys=False,
            )
        except paramiko.AuthenticationException:
            client.close()
            raise RefusedError(
                "The login was refused. Once adopted, a device needs its controller's device SSH login, "
                "or a factory reset."
            ) from None
        except (paramiko.SSHException, OSError, EOFError) as exc:
            client.close()
            raise UnifiError(f"Could not connect over SSH: {clean_text(exc) or type(exc).__name__}") from exc
        self._client = client

    def run(self, command, timeout=15):
        """(exit code, or -1 if there was none; everything it printed)"""
        import paramiko

        try:
            stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
            stdin.channel.shutdown_write()
            output = (stdout.read() + stderr.read()).decode("utf-8", "replace")
            return stdout.channel.recv_exit_status(), output
        except (paramiko.SSHException, OSError, EOFError) as exc:
            raise UnifiError("The connection was lost while waiting for the device.") from exc

    def cli(self, arguments):
        code, output = self.run(f"{CLI} {arguments}")
        if code == 127:
            raise UnifiError("This doesn't look like a UniFi device: it has no set-inform command.")
        if code > 0:
            raise UnifiError(f"The device reported an error: {clean_text(output) or code}")
        return output

    def info(self):
        return parse_info(self.cli("info"))


# Each job is called as job(device, local_ip) and returns the message to show. What it finds
# out goes into `learnt`: {device uid: (info, state)}.

def adopt_job(login, inform_url, learnt, move=False, wait_seconds=30, poll_seconds=3):
    """move: also take devices that are connected to another controller."""
    if inform_url_problem(inform_url):
        raise ValueError(inform_url_problem(inform_url))

    def run(device, _local_ip):
        with UnifiSsh(device.ip, *login) as ssh:
            def look():
                info = ssh.info()
                state = state_of(info, inform_url)
                learnt[device.uid] = (info, state)
                return info, state

            info, state = look()
            if state == CONNECTED:
                return "Already connected to this controller"
            if state == ELSEWHERE and not move:
                raise UnifiError(f"Nothing was changed: it is connected to another controller, {info['url']}")
            ssh.cli(f"set-inform {shlex.quote(inform_url)}")

            deadline = time.monotonic() + wait_seconds
            while time.monotonic() < deadline:
                time.sleep(poll_seconds)
                try:
                    info, state = look()
                except UnifiError:
                    return "Address sent, then the device disconnected. Look for it in the controller"
                if state == CONNECTED:
                    return "Connected to the controller"
                if state == WAITING:
                    return "Waiting in the controller: click Adopt there"
        if state == PROBLEM:
            raise UnifiError(f"Address sent, but the device can't reach the controller: {info['status']}")
        return f"Address sent. Look for it in the controller. Device status: {info['status'] or 'not given'}"
    return run


def status_job(login, inform_url, learnt):
    def run(device, _local_ip):
        with UnifiSsh(device.ip, *login) as ssh:
            info = ssh.info()
        learnt[device.uid] = (info, state_of(info, inform_url))
        return f"{info['status'] or 'It gave no status'} {info['url']}".strip()
    return run


def restart_job(login):
    def run(device, _local_ip):
        with UnifiSsh(device.ip, *login) as ssh:
            # In the background, so that the command can report back before the connection drops.
            ssh.run("PATH=$PATH:/usr/sbin:/sbin; (sleep 1; reboot) >/dev/null 2>&1 &")
        return "Restarting: allow a few minutes"
    return run
