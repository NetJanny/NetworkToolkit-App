"""Runs one set-up job over one or more cameras, off the GUI thread."""

import concurrent.futures
import ctypes
import socket

from PyQt6 import QtCore
from PyQt6.QtCore import pyqtSignal

from cctv import uniview_setup
from cctv.brand_setup import ADMIN, SETUP_BRANDS, open_session
from cctv.dahua_setup import DhipClient
from cctv.errors import CameraError, LoginError
from cctv.models import UNIVIEW, normalize_mac


def mac_using_ip(ip, local_ip):
    """MAC address of whoever answers ARP for `ip` on this network, or ''."""
    buffer = (ctypes.c_ubyte * 6)()
    length = ctypes.c_ulong(6)
    target = int.from_bytes(socket.inet_aton(ip), "little")
    source = int.from_bytes(socket.inet_aton(local_ip), "little")
    if ctypes.windll.iphlpapi.SendARP(target, source, ctypes.byref(buffer), ctypes.byref(length)) != 0:
        return ""
    return normalize_mac(bytes(buffer).hex())


class AddressCheckWorker(QtCore.QThread):
    """Finds which of a list of addresses are already in use."""

    checked = pyqtSignal(dict)  # {ip: MAC of the device using it}

    def __init__(self, ips, local_ip):
        super().__init__()
        self._ips, self._local_ip = list(ips), local_ip

    def run(self):
        used = {}
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                macs = pool.map(lambda ip: mac_using_ip(ip, self._local_ip), self._ips)
                used = {ip: mac for ip, mac in zip(self._ips, macs) if mac}
        finally:
            self.checked.emit(used)


# Each job is called as job(device, local_ip) and returns the message to show.

def initialise_job(password):
    def run(device, local_ip):
        if device.brand == UNIVIEW:
            with open_session(device, ADMIN, uniview_setup.FACTORY_PASSWORD) as camera:
                camera.initialise(password)
            return "Set up"
        with DhipClient(local_ip, device.mac) as camera:
            return camera.initialise(password) or "Set up"
    return run


def network_job(user, password, settings, allow_duplicates=False):
    """settings: {device uid: {"ip", "mask", "gateway", "dhcp"}}"""
    def run(device, local_ip):
        new = settings[device.uid]
        if not new["dhcp"] and not allow_duplicates:
            # Checked again here: time has passed since the preview.
            owner = mac_using_ip(new["ip"], local_ip)
            if owner and owner != device.mac:
                raise CameraError(f"{new['ip']} is already used by {owner}. Nothing was changed.")
        if device.brand == UNIVIEW:
            return _change_uniview_network(device, local_ip, user, password, new)
        with DhipClient(local_ip, device.mac) as camera:
            camera.set_network(user, password, port=device.device_port, **new)
            found = camera.wait_for(lambda d: d.dhcp is True if new["dhcp"] else d.ip == new["ip"])
        if found is None:
            raise CameraError("The camera accepted the change but hasn't answered since. Search again in a minute.")
        return f"Now at {found.ip}" + (" (DHCP)" if new["dhcp"] else "")
    return run


def _change_uniview_network(device, local_ip, user, password, new):
    with open_session(device, user, password) as camera:
        camera.set_network(**new)
    address = uniview_setup.wait_for_network(local_ip, device, user, password, new["ip"], new["dhcp"])
    if not address:
        raise CameraError(
            "The change was sent, but the camera can't be reached from this PC now. Search again in a minute."
        )
    return f"Now at {address}" + (" (DHCP)" if new["dhcp"] else "")


def password_job(user, password, new_password):
    def run(device, _local_ip):
        with open_session(device, user, password) as camera:
            camera.change_password(new_password)
        return "Password changed"
    return run


def reboot_job(user, password):
    def run(device, _local_ip):
        with open_session(device, user, password) as camera:
            camera.reboot()
        return "Restarting: allow about a minute"
    return run


def reset_job(user, password, everything):
    def run(device, _local_ip):
        with open_session(device, user, password) as camera:
            camera.factory_reset(everything)
        return "Resetting: allow about two minutes, then search again"
    return run


def time_job(user, password, ntp_server):
    def run(device, _local_ip):
        with open_session(device, user, password) as camera:
            camera.set_time()
            if ntp_server:
                camera.set_ntp(ntp_server)
        return f"Time set, NTP server {ntp_server}" if ntp_server else "Time set from this PC"
    return run


class CctvActionWorker(QtCore.QThread):
    result = pyqtSignal(int, bool, str)  # device uid, worked, message
    login_failed = pyqtSignal(int)  # device uid
    work_finished = pyqtSignal()

    def __init__(self, devices, job, local_ip):
        super().__init__()
        self._devices, self._job, self._local_ip = list(devices), job, local_ip
        self._stop_reason = ""

    def request_stop(self):
        self._stop_reason = self._stop_reason or "Cancelled: nothing was changed"

    def run(self):
        try:
            # One at a time until a login works, so that a mistyped password costs a single
            # failed attempt on a single camera, then the rest together.
            remaining = list(self._devices)
            while remaining and not self._run_one(remaining.pop(0)):
                pass
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(self._run_one, remaining))
        finally:
            self.work_finished.emit()

    def _run_one(self, device):
        if self._stop_reason:
            self.result.emit(device.uid, False, self._stop_reason)
            return False
        try:
            message = self._job(device, self._local_ip)
        except LoginError as exc:
            self._stop_reason = "Skipped: the password was refused by another camera"
            self.login_failed.emit(device.uid)
            self.result.emit(device.uid, False, str(exc))
            return False
        except CameraError as exc:
            self.result.emit(device.uid, False, str(exc))
            return False
        except Exception as exc:
            self.result.emit(device.uid, False, f"Unexpected problem: {type(exc).__name__}: {exc}")
            return False
        self.result.emit(device.uid, True, message)
        return True


__all__ = [
    "ADMIN", "SETUP_BRANDS", "AddressCheckWorker", "CctvActionWorker", "initialise_job", "mac_using_ip",
    "network_job", "password_job", "reboot_job", "reset_job", "time_job",
]
