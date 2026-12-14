"""HTTP and digest login for one camera, shared by the brands' set-up modules."""

import hashlib
import http.client
import ipaddress
import secrets

from cctv.errors import CameraError
from cctv.models import valid_ip


class CameraHttp:
    TIMEOUT = 8
    MAX_REPLY = 16 * 1024 * 1024

    def __init__(self, ip, user, password, port=80):
        address = valid_ip(ip)
        if not address or not ipaddress.IPv4Address(address).is_private:
            raise CameraError("Only cameras on a private network can be configured.")
        self._host, self._port = address, port or 80
        self._user, self._password = user, password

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
