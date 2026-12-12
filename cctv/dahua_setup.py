"""Dahua set-up: initialise, change the IP, then password / reboot / time / snapshot.

Two routes, both as used by Dahua's own ConfigTool and web page (checked against a
DH-IPC-HFW3849T1P, firmware 2.800):

* DHIP multicast for initialising and IP changes. The camera is picked out by its MAC
  address, so this works even when it is on a different subnet from this PC.
* HTTP (/RPC2) for everything that needs a login. Passwords are sent hashed or encrypted.
"""

import base64
import hashlib
import http.client
import ipaddress
import json
import secrets
import socket
import time
from datetime import datetime

from cctv import dahua
from cctv.errors import CameraError, LoginError
from cctv.models import NEEDS_SETUP, normalize_mac, valid_ip

ADMIN = "admin"

# Error codes seen in real replies.
_DHIP_LOGIN_CHALLENGE = 16789519
_DHIP_LOGIN_REFUSED = 16789511
_RPC_LOGIN_CHALLENGE = 268632079

_NO_ANSWER = "The camera did not answer. Check that it is still connected, and that Windows Firewall allows this app."


# -- passwords ------------------------------------------------------------------

def password_problem(password):
    """Why the camera would reject this password, or ''. Same rules as its own web page."""
    if not 8 <= len(password) <= 32:
        return "Use 8 to 32 characters."
    if any(not 33 <= ord(ch) <= 126 or ch in "\"';:&" for ch in password):
        return "Don't use spaces, accented characters or any of  \" ' ; : &"
    kinds = [
        any(ch.isalpha() for ch in password),
        any(ch.isdigit() for ch in password),
        any(not ch.isalnum() for ch in password),
    ]
    if sum(kinds) < 2:
        return "Mix at least two of: letters, numbers, symbols."
    return ""


def _md5(text):
    return hashlib.md5(text.encode("utf-8")).hexdigest().upper()


def login_hash(user, password, realm, random):
    return _md5(f"{user}:{random}:{_md5(f'{user}:{realm}:{password}')}")


def encrypt_content(encrypt_info, content):
    """{'cipher', 'salt', 'content'} as the camera's web page builds it: AES with a
    one-time key, and that key encrypted with the camera's RSA public key."""
    # Imported here because it is only needed for set-up, and slows the app's start.
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    try:
        numbers = dict(part.split(":", 1) for part in encrypt_info["pub"].split(","))
        key = rsa.RSAPublicNumbers(int(numbers["E"], 16), int(numbers["N"], 16)).public_key()
        ciphers = encrypt_info.get("cipher") or []
    except (KeyError, ValueError, AttributeError, TypeError) as exc:
        raise CameraError("The camera sent an encryption key this app doesn't understand.") from exc

    if "RPAC" in ciphers:
        name, digits, mode = "RPAC-256", 32, modes.CBC(b"0" * 16)
    elif "ROAE" in ciphers:
        name, digits, mode = "ROAE-256", 32, modes.ECB()
    elif "AES" in ciphers:
        name, digits, mode = "AES-128", 16, modes.ECB()
    else:
        raise CameraError("The camera uses an encryption type this app doesn't support.")

    aes_key = "".join(secrets.choice("0123456789") for _ in range(digits)).encode("ascii")
    data = json.dumps(content, separators=(",", ":")).encode("utf-8")
    data += b"\x00" * (-len(data) % 16)
    encryptor = Cipher(algorithms.AES(aes_key), mode).encryptor()
    return {
        "cipher": name,
        "salt": key.encrypt(aes_key, padding.PKCS1v15()).hex().upper(),
        "content": base64.b64encode(encryptor.update(data) + encryptor.finalize()).decode("ascii"),
    }


# -- multicast (no IP connection needed) ------------------------------------------

class DhipClient:
    """Talks to one camera, chosen by MAC address, through the multicast search port."""

    TARGET = (dahua.MULTICAST, dahua.PORT)
    REPLY_SECONDS = 6.0

    def __init__(self, local_ip, mac):
        self.mac = normalize_mac(mac)
        if not self.mac:
            raise CameraError("This camera's MAC address is not known, so it can't be set up this way.")
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self._socket.bind((local_ip, 0))
            self._socket.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
        except OSError as exc:
            self._socket.close()
            raise CameraError(f"Could not use the network adapter at {local_ip}: {exc}") from exc

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self._socket.close()

    def _ask(self, message, reply_method, seconds=None, attempts=1):
        """The matching reply from this camera. `attempts` > 1 only for harmless questions."""
        packet = dahua.build_packet(message)
        seconds = seconds or self.REPLY_SECONDS
        for _ in range(attempts):
            try:
                self._socket.sendto(packet, self.TARGET)
            except OSError as exc:
                raise CameraError(f"Could not send to the network: {exc}") from exc
            deadline = time.monotonic() + seconds / attempts
            while (left := deadline - time.monotonic()) > 0:
                self._socket.settimeout(left)
                try:
                    data = self._socket.recv(65535)
                except TimeoutError:
                    break
                except OSError:
                    continue
                reply = dahua.parse_packet(data)
                if reply and reply.get("method") == reply_method and normalize_mac(reply.get("mac")) == self.mac:
                    return reply, data
        return None, b""

    def _request(self, method, params, reply_method, **kwargs):
        message = {"mac": self.mac.lower(), "method": method, "params": {**params, "uni": 1}}
        reply, _ = self._ask(message, reply_method, **kwargs)
        if reply is None:
            raise CameraError(_NO_ANSWER)
        result = reply.get("params")
        return result if isinstance(result, dict) else {}

    def find(self, seconds=3.0):
        """The camera's current details, or None if it doesn't answer."""
        message = {"method": "DHDiscover.search", "params": {"mac": "", "uni": 1}}
        _, data = self._ask(message, "client.notifyDevInfo", seconds=seconds, attempts=3)
        return dahua.parse_reply(data) if data else None

    def initialise(self, password):
        """Set the first admin password. Returns a note for the user ('' if all is well)."""
        problem = password_problem(password)
        if problem:
            raise CameraError(problem)
        camera = self.find()
        if camera is None:
            raise CameraError(_NO_ANSWER)
        if camera.setup != NEEDS_SETUP:
            raise CameraError("This camera has already been set up, so it was left alone.")

        info = self._request("Security.getEncryptInfo", {}, "client.notifyEncryptInfo", attempts=3)
        account = encrypt_content(info, {"name": ADMIN, "pwd": password})
        try:
            accepted = self._request("DevInit.account", account, "client.notifyDevInit").get("result") is True
        except CameraError:
            # The answer can get lost: the camera's own status settles it.
            camera = self.find()
            accepted = camera is not None and camera.setup != NEEDS_SETUP
        if not accepted:
            raise CameraError("The camera did not accept the password. It has not been set up.")

        # Second step of the wizard: cloud access and online update checks, both left off.
        try:
            info = self._request("Security.getEncryptInfo", {}, "client.notifyEncryptInfo", attempts=3)
            access = encrypt_content(info, {"NetAccess": 0, "UpgradeCheck": 0})
            finished = self._request("DevInit.access", access, "client.notifyDevInitNext").get("result") is True
        except CameraError:
            finished = False
        return "" if finished else "Password set. The camera may still ask about cloud access on its web page."

    def set_network(self, user, password, ip, mask, gateway, dhcp=False, port=0):
        config = {"IPv4Address": {"DefaultGateway": gateway, "DhcpEnable": dhcp, "IPAddress": ip, "SubnetMask": mask}}
        if port:
            config["Port"] = port
        base = {"deviceConfig": config, "userName": user}
        # The first, unsigned request only fetches the login challenge.
        reply = self._request("DHDiscover.setConfig", {**base, "password": ""}, "client.notifyCfgChange")
        if reply.get("code") != _DHIP_LOGIN_CHALLENGE or not reply.get("random"):
            raise CameraError(f"The camera refused the change (code {reply.get('code', 'unknown')}).")
        if reply.get("encryption", "Default") != "Default":
            raise CameraError("The camera uses a login type this app doesn't support.")
        signed = {
            **base,
            "authorityType": "Default",
            "password": login_hash(user, password, reply.get("realm", ""), reply["random"]),
        }
        reply = self._request("DHDiscover.setConfig", signed, "client.notifyCfgChange")
        if reply.get("result") is not True:
            if reply.get("code") == _DHIP_LOGIN_REFUSED:
                raise LoginError("The camera refused the user name or password.")
            raise CameraError(f"The camera refused the change (code {reply.get('code', 'unknown')}).")

    def wait_for(self, check, seconds=45):
        """Keep searching until check(device) is true (the camera restarts its network)."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            device = self.find(seconds=2.0)
            if device is not None and check(device):
                return device
        return None


# -- HTTP (needs a login) ---------------------------------------------------------

class DahuaSession:
    """A logged-in session with the camera's web API. Use with `with`."""

    TIMEOUT = 8
    MAX_REPLY = 16 * 1024 * 1024

    def __init__(self, ip, user, password, port=80):
        address = valid_ip(ip)
        if not address or not ipaddress.IPv4Address(address).is_private:
            raise CameraError("Only cameras on a private network can be configured.")
        self._host, self._port = address, port or 80
        self._user, self._password = user, password
        self._session = None
        self._realm = ""
        self._next_id = 1

    def __enter__(self):
        self._login()
        return self

    def __exit__(self, *_exc):
        if self._session is not None:
            try:
                self._call("global.logout")
            except CameraError:
                pass

    def _http(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection(self._host, self._port, timeout=self.TIMEOUT)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            data = response.read(self.MAX_REPLY + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise CameraError(f"Could not connect to {self._host}: {exc or type(exc).__name__}") from exc
        finally:
            connection.close()
        if len(data) > self.MAX_REPLY:
            raise CameraError("The camera's reply was too large.")
        return response, data

    def _post(self, path, method, params):
        message = {"method": method, "params": params, "id": self._next_id}
        self._next_id += 1
        if self._session is not None:
            message["session"] = self._session
        _, data = self._http("POST", path, json.dumps(message), {"Content-Type": "application/json"})
        try:
            reply = json.loads(data)
        except ValueError as exc:
            raise CameraError("The camera sent a reply this app doesn't understand.") from exc
        if not isinstance(reply, dict):
            raise CameraError("The camera sent a reply this app doesn't understand.")
        return reply

    def _login(self):
        params = {"userName": self._user, "password": "", "clientType": "Web3.0"}
        reply = self._post("/RPC2_Login", "global.login", params)
        challenge = reply.get("params") if isinstance(reply.get("params"), dict) else {}
        if (reply.get("error") or {}).get("code") != _RPC_LOGIN_CHALLENGE or not challenge.get("random"):
            raise CameraError("The camera did not offer a login this app understands.")
        if challenge.get("encryption", "Default") != "Default":
            raise CameraError("The camera uses a login type this app doesn't support.")
        self._realm = challenge.get("realm", "")
        self._session = reply.get("session")
        params["password"] = login_hash(self._user, self._password, self._realm, challenge["random"])
        params.update(authorityType="Default", passwordType="Default")
        reply = self._post("/RPC2_Login", "global.login", params)
        if reply.get("result") is not True:
            self._session = None
            raise LoginError("The camera refused the user name or password (or the account is locked for a while).")
        self._session = reply.get("session", self._session)

    def _call(self, method, params=None):
        reply = self._post("/RPC2", method, params)
        if not reply.get("result"):
            error = reply.get("error") if isinstance(reply.get("error"), dict) else {}
            detail = str(error.get("message") or f"code {error.get('code', 'unknown')}")[:150]
            raise CameraError(f"The camera refused: {detail}")
        result = reply.get("params")
        return result if isinstance(result, dict) else {}

    def change_password(self, new_password):
        problem = password_problem(new_password)
        if problem:
            raise CameraError(problem)
        info = self._call("Security.getEncryptInfo")
        content = encrypt_content(info, {"name": self._user, "pwd": new_password, "pwdOld": self._password})
        # This call also updates the matching ONVIF user, which recorders log in with.
        self._call("Security.modifyPasswordPlain", content)
        self._password = new_password

    def reboot(self):
        try:
            self._call("magicBox.reboot")
        except CameraError as exc:
            if "Could not connect" not in str(exc):  # it may drop the line before answering
                raise
        self._session = None

    def set_time(self, when=None):
        when = when or datetime.now()
        self._call("global.setCurrentTime", {"time": when.strftime("%Y-%m-%d %H:%M:%S"), "tolerance": 5})

    def set_ntp(self, server):
        """Turn on NTP with `server`; every other setting (time zone included) stays as it is."""
        table = self._call("configManager.getConfig", {"name": "NTP"}).get("table")
        if not isinstance(table, dict):
            raise CameraError("The camera did not report its NTP settings, so nothing was changed.")
        table = {**table, "Enable": True, "Address": server}
        self._call("configManager.setConfig", {"name": "NTP", "table": table, "options": []})

    def snapshot(self, channel=1):
        """JPEG bytes of the current picture."""
        path = f"/cgi-bin/snapshot.cgi?channel={int(channel)}"
        response, data = self._http("GET", path)
        if response.status == 401:
            header = self._digest(response.getheader("WWW-Authenticate") or "", "GET", path)
            response, data = self._http("GET", path, headers={"Authorization": header})
        if response.status == 401:
            raise LoginError("The camera refused the user name or password for pictures.")
        if response.status != 200 or not data.startswith(b"\xff\xd8"):
            raise CameraError(f"The camera did not send a picture (HTTP {response.status}).")
        return data

    def _digest(self, challenge, method, path):
        """One digest answer. (urllib's version silently retries, which can lock the account.)"""
        from urllib.request import parse_http_list, parse_keqv_list

        scheme, _, rest = challenge.partition(" ")
        try:
            fields = parse_keqv_list(parse_http_list(rest))
            realm, nonce = fields["realm"], fields["nonce"]
        except (KeyError, ValueError) as exc:
            raise CameraError("The camera uses a login type this app doesn't support.") from exc
        if scheme.lower() != "digest" or fields.get("algorithm", "MD5").upper() != "MD5":
            raise CameraError("The camera uses a login type this app doesn't support.")

        def md5(text):
            return hashlib.md5(text.encode("utf-8")).hexdigest()

        ha1, ha2 = md5(f"{self._user}:{realm}:{self._password}"), md5(f"{method}:{path}")
        values = {"username": self._user, "realm": realm, "nonce": nonce, "uri": path}
        extra = ""
        if "auth" in fields.get("qop", "").split(","):
            count, client_nonce = "00000001", secrets.token_hex(8)
            values["response"] = md5(f"{ha1}:{nonce}:{count}:{client_nonce}:auth:{ha2}")
            values["cnonce"] = client_nonce
            extra = f", qop=auth, nc={count}"
        else:
            values["response"] = md5(f"{ha1}:{nonce}:{ha2}")
        if "opaque" in fields:
            values["opaque"] = fields["opaque"]
        return "Digest " + ", ".join(f'{name}="{value}"' for name, value in values.items()) + extra


def live_url(device, sub_stream=False, login=""):
    return f"rtsp://{login}{device.ip}:554/cam/realmonitor?channel=1&subtype={int(sub_stream)}"


def rtsp_url(device, sub_stream=False):
    """Stream address with placeholders: real passwords never go on the clipboard."""
    return live_url(device, sub_stream, "USERNAME:PASSWORD@")
