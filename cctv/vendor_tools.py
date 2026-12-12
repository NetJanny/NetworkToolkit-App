"""Finds the manufacturers' own programs if they are installed on this PC."""

import os

from cctv.models import AJAX, DAHUA, HIKVISION, UNIVIEW

_PROGRAMS = {
    DAHUA: (("Dahua ConfigTool", r"ConfigTool\ConfigTool\ConfigTool.exe"),),
    HIKVISION: (
        ("HiTools Delivery", r"HiToolsDelivery\client\HiToolsDelivery.exe"),
        ("Hikvision SADP", r"SADP\SADP\sadptool.exe"),
    ),
    UNIVIEW: (("EZTools 3.0", r"EZTools 3.0\EZTools 3.0.exe"),),
    AJAX: (("Ajax PRO Desktop", r"Ajax PRO Desktop\AjaxPro.exe"),),
}


def find_tool(brand):
    """(name, path) of the installed tool for `brand`, or None."""
    roots = [os.environ.get(key) for key in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)")]
    for name, relative in _PROGRAMS.get(brand, ()):
        for root in roots:
            path = os.path.join(root, relative) if root else ""
            if path and os.path.isfile(path):
                return name, path
    return None
