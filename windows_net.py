"""Windows network functions that need no administrator rights and no text parsing."""

import base64
import ctypes
import json
import socket
import struct
import subprocess
from ctypes import wintypes
from dataclasses import dataclass

import npcap

# IP_STATUS values from ipexport.h
ICMP_OK = 0
ICMP_PACKET_TOO_BIG = 11009
ICMP_TTL_EXPIRED = 11013
_IP_FLAG_DF = 0x02


def run_powershell_json(script, timeout=20):
    """Run a PowerShell script (passed encoded, so no quoting pitfalls) and parse its JSON output."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode != 0 or not (result.stdout or "").strip():
        return None
    return json.loads(result.stdout)


class _IpOptions(ctypes.Structure):
    _fields_ = [("ttl", ctypes.c_ubyte), ("tos", ctypes.c_ubyte), ("flags", ctypes.c_ubyte),
                ("size", ctypes.c_ubyte), ("data", ctypes.c_void_p)]


class _EchoReply(ctypes.Structure):
    _fields_ = [("address", wintypes.DWORD), ("status", wintypes.ULONG), ("milliseconds", wintypes.ULONG),
                ("data_size", wintypes.USHORT), ("reserved", wintypes.USHORT), ("data", ctypes.c_void_p),
                ("options", _IpOptions)]


@dataclass
class Echo:
    address: str  # who answered: the target, or a router on the way
    status: int
    milliseconds: int


def _address_number(ip):
    return struct.unpack("=I", socket.inet_aton(ip))[0]


def _load():
    library = ctypes.WinDLL("iphlpapi", use_last_error=True)
    library.IcmpCreateFile.restype = wintypes.HANDLE
    library.IcmpCreateFile.argtypes = []
    library.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
    library.IcmpSendEcho.restype = wintypes.DWORD
    library.IcmpSendEcho.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_char_p, wintypes.WORD, ctypes.POINTER(_IpOptions),
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    ]
    library.SendARP.restype = wintypes.DWORD
    library.SendARP.argtypes = [wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG)]
    return library


_library = _load()


def ping(ip, timeout_ms=1000, ttl=128, size=32, dont_fragment=False):
    """One ping with `size` bytes of data. Returns an Echo (check its status), or None if nothing answered.

    With dont_fragment, a packet too big for this PC's own adapter gives an Echo with ICMP_PACKET_TOO_BIG."""
    handle = _library.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        return None
    try:
        payload = b"NetworkToolkit".ljust(size, b".")[:size]
        options = _IpOptions(ttl=ttl, flags=_IP_FLAG_DF if dont_fragment else 0)
        buffer = ctypes.create_string_buffer(ctypes.sizeof(_EchoReply) + len(payload) + 64)
        count = _library.IcmpSendEcho(
            handle, _address_number(ip), payload, len(payload), ctypes.byref(options), buffer, len(buffer), timeout_ms,
        )
        if not count:
            if dont_fragment and ctypes.get_last_error() == ICMP_PACKET_TOO_BIG:
                return Echo(ip, ICMP_PACKET_TOO_BIG, 0)
            return None
        reply = _EchoReply.from_buffer(buffer)
        return Echo(socket.inet_ntoa(struct.pack("=I", reply.address)), reply.status, reply.milliseconds)
    finally:
        _library.IcmpCloseHandle(handle)


def arp_lookup(ip):
    """MAC address of a device on the local network, or ''. Can take a few seconds if it is absent."""
    buffer = (ctypes.c_ubyte * 8)()
    size = wintypes.ULONG(6)
    code = _library.SendARP(_address_number(ip), 0, buffer, ctypes.byref(size))
    return "" if code or size.value != 6 else bytes(buffer[:6]).hex(":").upper()


def route_index(ip):
    """Index of the adapter Windows would use to reach `ip`, or None if there is no route."""
    return npcap._best_route_index(ip)
