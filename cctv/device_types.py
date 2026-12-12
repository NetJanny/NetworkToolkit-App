"""What kind of device a model number describes (camera, PTZ, ANPR, recorder, switch…).

Works from the makers' model naming, so a rebadged (OEM) device with its own model
number falls back to the class it reports, then to "Camera" if it offers video by ONVIF.
"""

import re

from cctv.models import AJAX, DAHUA, HIKVISION, OTHER, UNIVIEW

CAMERA = "Camera"
PTZ = "PTZ"
ANPR = "ANPR"
THERMAL = "Thermal"
NVR = "NVR"
DVR = "DVR"
SWITCH = "Switch"
INTERCOM = "Intercom"
ACCESS = "Access"
HUB = "Hub"
UNKNOWN_TYPE = "Unknown"

# First match wins, so the specific kinds come before plain cameras.
_MODEL_RULES = {
    DAHUA: (
        (r"ITC|ITSE|ANPR", ANPR),
        (r"^(IPC-)?(SD|PTZ)\d|^SDT", PTZ),
        (r"TPC", THERMAL),
        (r"NVR|^IVSS|^EVS", NVR),
        (r"XVR|HCVR|DVR", DVR),
        (r"^PFS|^CS\d|^S\d{4}|^SG\d", SWITCH),
        (r"^VT[OHSAT]|^DB\d", INTERCOM),
        (r"^AS[ICMRAG]\w*\d", ACCESS),
        (r"IPC|^HAC|^HDBW|^HFW|^HDW", CAMERA),
    ),
    HIKVISION: (
        (r"TC[MGV]\d|ANPR|LPR|2CD7\w+/P", ANPR),
        (r"2DE|2DF|2DY|2SE|2SF|2DP", PTZ),
        (r"2T[DABX]", THERMAL),
        (r"^I?DS-[789]\d+\w*H[QUGT]H?", DVR),
        (r"^I?DS-[789]\d+|NVR", NVR),
        (r"^DS-3[ET]", SWITCH),
        (r"^DS-K[VHDB]", INTERCOM),
        (r"^DS-K", ACCESS),
        (r"2CD|2XS|2CV|2CE", CAMERA),
    ),
    UNIVIEW: (
        (r"^HC\d|ANPR|LPR", ANPR),
        (r"^IPC6\d|^IPC9\d|PTZ", PTZ),
        (r"^TIC", THERMAL),
        (r"^NVR", NVR),
        (r"^XVR", DVR),
        (r"^NSW", SWITCH),
        (r"^OEI|^EI", INTERCOM),
        (r"^OET|^ET", ACCESS),
        (r"^IPC", CAMERA),
    ),
    AJAX: (
        (r"NVR", NVR),
        (r"HUB", HUB),
        (r"DOORBELL", INTERCOM),
        (r"CAM", CAMERA),
    ),
    OTHER: (  # only words that mean the same whoever made it
        (r"ANPR|LPR", ANPR),
        (r"PTZ", PTZ),
        (r"THERMAL", THERMAL),
        (r"NVR", NVR),
        (r"DVR|XVR", DVR),
        (r"DOORBELL|INTERCOM", INTERCOM),
    ),
}

# Dahua's own "DeviceClass" value, for models that don't follow the naming.
_CLASS_KINDS = {
    "IPC": CAMERA, "SD": PTZ, "PTZ": PTZ, "ITC": ANPR, "TPC": THERMAL, "NVR": NVR, "IVSS": NVR, "EVS": NVR,
    "DVR": DVR, "HCVR": DVR, "XVR": DVR, "SWITCH": SWITCH, "VTO": INTERCOM, "VTH": INTERCOM, "VTS": INTERCOM,
    "ASI": ACCESS, "ASC": ACCESS, "ASM": ACCESS, "ASA": ACCESS, "ASG": ACCESS,
}


def device_kind(device):
    model = re.sub(r"^(DHI?|UNV)-", "", device.model.upper().strip())
    if model:
        for pattern, kind in _MODEL_RULES.get(device.brand, ()):
            if re.search(pattern, model):
                return kind
    kind = _CLASS_KINDS.get(device.device_class.upper())
    if kind:
        return kind
    return CAMERA if "ONVIF" in device.sources else UNKNOWN_TYPE
