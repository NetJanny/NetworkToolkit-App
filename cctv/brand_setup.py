"""Picks the set-up code for a device's brand, so the app needn't know which is which."""

from cctv import dahua_setup, uniview_setup
from cctv.models import DAHUA, UNIVIEW

ADMIN = "admin"
_MODULES = {DAHUA: dahua_setup, UNIVIEW: uniview_setup}
SETUP_BRANDS = tuple(_MODULES)  # brands whose set-up is built and tested


def open_session(device, user, password):
    """A login to the device's web API. Use with `with`, except for snapshot()."""
    kind = uniview_setup.UniviewSession if device.brand == UNIVIEW else dahua_setup.DahuaSession
    return kind(device.ip, user, password, device.http_port)


def password_problem(password, devices):
    """Why one of these devices would reject this password, or ''."""
    modules = {_MODULES.get(device.brand, dahua_setup) for device in devices}
    return next(filter(None, (module.password_problem(password) for module in modules)), "")


def live_url(device, sub_stream=False, login=""):
    return _MODULES.get(device.brand, dahua_setup).live_url(device, sub_stream, login)


def rtsp_url(device, sub_stream=False):
    """Stream address with placeholders: real passwords never go on the clipboard."""
    return live_url(device, sub_stream, "USERNAME:PASSWORD@")
