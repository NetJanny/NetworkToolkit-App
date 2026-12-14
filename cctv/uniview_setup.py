"""Uniview set-up: first password, IP address, password / reboot / time / snapshot.

Everything goes over HTTP (/LAPI/) with a digest login, as the camera's own web page does
(checked against an IPC3618LB-ADF28K-DL, firmware B6108.5.2). So unlike Dahua, a camera on
another subnet can't be changed: EZTools does that with a broadcast whose login is scrambled
in an undocumented way.
"""

import base64
import json
import socket
import time
from datetime import datetime

from cctv import onvif
from cctv.camera_http import CameraHttp
from cctv.errors import CameraError, LoginError
from cctv.models import NEEDS_SETUP, READY, UNKNOWN, normalize_mac, valid_ip

ADMIN = "admin"
FACTORY_PASSWORD = "123456"

_STATIC, _DHCP = 0, 2  # IPGetType
_NTP_BY_IP, _NTP_BY_NAME = 0, 2  # AddressType
_SYNC_WITH_NTP = 3  # SyncMode
_DHCP_SECONDS = 6

_FIRST_LOGIN = "/LAPI/V1.0/System/Security/User/PIN/VertifyInfo"  # spelt this way by the camera


def password_problem(password):
    """Why the camera's web page would reject this password, or ''."""
    if not 9 <= len(password) <= 32:
        return "Uniview cameras need 9 to 32 characters."
    if any(not 33 <= ord(ch) <= 126 for ch in password):
        return "Don't use spaces or accented characters."
    letters = any(ch.isalpha() for ch in password)
    digits = any(ch.isdigit() for ch in password)
    symbols = any(not ch.isalnum() for ch in password)
    if not (letters and digits and symbols):
        return "Uniview cameras need letters, numbers and symbols."
    return ""


class UniviewSession(CameraHttp):
    """The camera's web API. There is no session to open: every request carries the login."""

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        pass

    def _request(self, method, path, body=None):
        """One request, answering the login challenge once."""
        headers = {"Content-Type": "application/json"}
        response, data = self._http(method, path, body, headers)
        if response.status == 401 and self._password:
            headers["Authorization"] = self._digest(response.getheader("WWW-Authenticate") or "", method, path)
            response, data = self._http(method, path, body, headers)
        if response.status == 401:
            raise LoginError("The camera refused the user name or password (or the account is locked for a while).")
        return response, data

    def _call(self, method, path, values=None):
        body = None if values is None else json.dumps(values)
        response, data = self._request(method, path, body)
        try:
            reply = json.loads(data)["Response"]
            code = reply["ResponseCode"]
        except (ValueError, KeyError, TypeError) as exc:
            raise CameraError(f"The camera sent a reply this app doesn't understand (HTTP {response.status}).") from exc
        if code != 0 or reply.get("StatusCode", 0) != 0:
            detail = str(reply.get("StatusString") or reply.get("ResponseString") or f"code {code}")[:150]
            raise CameraError(f"The camera refused: {detail}")
        result = reply.get("Data")
        return result if isinstance(result, dict) else {}

    def needs_setup(self):
        """True until the password is first changed; None if the camera doesn't say. Needs no login."""
        _, data = self._http("GET", _FIRST_LOGIN)
        try:
            first = json.loads(data)["Response"]["Data"]["FirstLogin"]
        except (ValueError, KeyError, TypeError):
            return None
        return bool(first)

    def change_password(self, new_password):
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        problem = password_problem(new_password)
        if problem:
            raise CameraError(problem)
        key = self._call("GET", "/LAPI/V1.1/System/Security/RSA")
        try:
            public = rsa.RSAPublicNumbers(int(key["RSAPublicKeyE"], 16), int(key["RSAPublicKeyN"], 16)).public_key()
        except (KeyError, ValueError, TypeError) as exc:
            raise CameraError("The camera sent an encryption key this app doesn't understand.") from exc

        def encrypt(text):
            return base64.b64encode(public.encrypt(text.encode("ascii"), padding.PKCS1v15())).decode("ascii")

        self._call("PUT", "/LAPI/V1.0/System/Security/User/PIN", {
            "UserName": self._user,
            "NewPIN": encrypt(new_password),
            "CurrentPIN": encrypt(self._password),
            "RSAPublicKey": {"RSAPublicKeyE": key["RSAPublicKeyE"], "RSAPublicKeyN": key["RSAPublicKeyN"]},
        })
        self._password = new_password

    def initialise(self, password):
        """Replace the factory password. The session must have been opened with it."""
        if self.needs_setup() is False:
            raise CameraError("This camera has already been set up, so it was left alone.")
        try:
            self.change_password(password)
        except LoginError as exc:
            raise CameraError("The factory password no longer works, so this camera has already been set up.") from exc

    def _call_and_lose(self, path, values=None):
        """For requests after which the camera may drop the line before answering."""
        self._call("GET", "/LAPI/V1.0/System/DeviceInfo")  # so a camera that isn't there is noticed
        try:
            self._call("PUT", path, values)
        except CameraError as exc:
            if "Could not connect" not in str(exc):
                raise

    def reboot(self):
        self._call_and_lose("/LAPI/V1.0/System/Reboot")

    def factory_reset(self, everything=False):
        """Back to factory settings, then a restart. Unless `everything`, the network settings
        and users are kept."""
        self._call_and_lose("/LAPI/V1.0/System/FactoryReset", {"Mode": int(everything)})

    def set_time(self, when=None):
        when = when or datetime.now()
        path = "/LAPI/V1.0/System/TimePrivate"
        zone = self._call("GET", path).get("TimeZone")
        if zone is None:
            raise CameraError("The camera did not report its time zone, so nothing was changed.")
        self._call("PUT", path, {"TimeZone": zone, "LocalTime": {
            "Year": when.year, "Month": when.month, "MonthDay": when.day,
            "Hour": when.hour, "Minute": when.minute, "Second": when.second,
            # The camera stores junk in these two if they are left out. Sunday is 0.
            "WeekDay": when.isoweekday() % 7, "Milliseconds": 0,
        }})

    def set_ntp(self, server):
        """Turn on NTP with `server`; the port and interval stay as they are."""
        path = "/LAPI/V1.0/System/Time/NTP"
        settings = self._call("GET", path)
        servers = settings.get("NTPServerInfos")
        if not isinstance(servers, list) or not servers:
            raise CameraError("The camera did not report its NTP settings, so nothing was changed.")
        address = valid_ip(server)
        servers[0] = {
            **servers[0], "Enabled": 1,
            "AddressType": _NTP_BY_IP if address else _NTP_BY_NAME,
            "IPAddress": address, "DomainName": "" if address else server,
        }
        self._call("PUT", path, settings)
        self._call("PUT", "/LAPI/V1.0/System/Time/SyncMode", {"Mode": _SYNC_WITH_NTP})

    def network(self):
        """The first network interface's settings, as the camera stores them."""
        interfaces = self._call("GET", "/LAPI/V1.0/Network/Interfaces").get("NetworkInterfaceList")
        try:
            interface = interfaces[0]
            interface["ID"], interface["IPv4"]["IPGetType"], interface["IPv4"]["AddressList"][0]["Address"]
        except (KeyError, IndexError, TypeError) as exc:
            raise CameraError("The camera did not report its network settings, so nothing was changed.") from exc
        return interface

    def set_network(self, ip, mask, gateway, dhcp=False):
        interface = self.network()
        interface["IPv4"]["IPGetType"] = _DHCP if dhcp else _STATIC
        if not dhcp:
            interface["IPv4"]["AddressList"][0] = {"Address": ip, "Netmask": mask, "Gateway": gateway}
        try:
            self._call("PUT", f"/LAPI/V1.0/Network/Interfaces/{int(interface['ID'])}", interface)
        except LoginError:
            raise
        except CameraError as exc:
            if "Could not connect" not in str(exc):  # it moves to the new address before answering
                raise

    def has_network(self, ip, dhcp=False):
        settings = self.network()["IPv4"]
        if dhcp:
            return settings["IPGetType"] == _DHCP
        return settings["IPGetType"] == _STATIC and settings["AddressList"][0]["Address"] == ip

    def snapshot(self, channel=0):
        """JPEG bytes of the current picture."""
        response, data = self._request("GET", f"/LAPI/V1.0/Channels/{int(channel)}/Media/Video/Streams/0/Snapshot")
        if response.status != 200 or not data.startswith(b"\xff\xd8"):
            raise CameraError(f"The camera did not send a picture (HTTP {response.status}).")
        return data


def setup_state(ip, port=80):
    """NEEDS_SETUP, READY or UNKNOWN, as the camera tells anyone who asks."""
    try:
        session = UniviewSession(ip, "", "", port)
        session.TIMEOUT = 3
        first = session.needs_setup()
    except CameraError:
        return UNKNOWN
    return UNKNOWN if first is None else NEEDS_SETUP if first else READY


def find(local_ip, mac, seconds=3.0):
    """The camera with this MAC address, wherever it is now, or None if it doesn't answer."""
    mac = normalize_mac(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((local_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            sock.sendto(onvif.search_packet(), (onvif.MULTICAST, onvif.PORT))
        except OSError:
            return None
        deadline = time.monotonic() + seconds
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                data, sender = sock.recvfrom(65535)
            except TimeoutError:
                return None
            except OSError:
                continue
            device = onvif.parse_reply(data, sender[0])
            if device is not None and device.mac == mac:
                return device
    return None


def wait_for_network(local_ip, device, user, password, ip, dhcp, seconds=60):
    """The camera's address once it reports the new setting, or None. A fixed address is also tried
    directly, as searches don't reach other networks."""
    deadline = time.monotonic() + seconds
    if dhcp:
        time.sleep(_DHCP_SECONDS)  # it keeps its old address for a few seconds first
    while time.monotonic() < deadline:
        found = find(local_ip, device.mac, seconds=2.0)
        address = found.ip if found else "" if dhcp else ip
        if address and (dhcp or address == ip):
            try:
                if UniviewSession(address, user, password, device.http_port).has_network(ip, dhcp):
                    return address
            except LoginError:
                return None
            except CameraError:
                pass  # still starting
        time.sleep(1)
    return None


def live_url(device, sub_stream=False, login=""):
    return f"rtsp://{login}{device.ip}:554/media/video{2 if sub_stream else 1}"
