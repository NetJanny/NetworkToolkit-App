"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ipaddress
import queue
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from cctv import dahua, hikvision, onvif
from cctv.device_types import device_kind
from cctv.discovery import _MacScanner, can_query_directly
from cctv.models import AJAX, DAHUA, HIKVISION, NEEDS_SETUP, OTHER, READY, UNIVIEW, CctvDevice, DeviceRegistry

OUI = {
    "C0395A": "Zhejiang Dahua Technology Co., Ltd.",
    "48EA63": "Zhejiang Uniview Technologies Co., Ltd.",
    "C47905": "Zhejiang Uniview Technologies Co.,Ltd.",
    "9C756E": "Ajax Systems DMCC",
    "D4F547": "Google, Inc.",
    "00408C": "Axis Communications AB",
}


def dahua_reply(init=3738, ip="192.168.1.50", mac="c0:39:5a:00:00:01"):
    """Layout of a real IPC-HDW3549TM reply, with the identity changed."""
    info = {
        "DeviceClass": "IPC", "DeviceType": "IPC-HDW3549TM-AS-LED", "HttpPort": 80, "Init": init,
        "IPv4Address": {
            "DefaultGateway": "192.168.1.1", "DhcpEnable": False, "IPAddress": ip, "SubnetMask": "255.255.255.0",
        },
        "MachineName": "Test_Cam", "Port": 37777, "SerialNo": "TEST0001", "Vendor": "Private",
        "Version": "2.800.0000000.47.R",
    }
    message = {"mac": mac, "method": "client.notifyDevInfo", "params": {"deviceInfo": info}}
    return dahua.build_packet(message) + b"\n\x00"


def onvif_reply(name="Dahua", address="http://192.168.1.50/onvif/device_service", endpoint="", scopes=""):
    if endpoint:
        endpoint = f"<a:EndpointReference><a:Address>uuid:{endpoint}</a:Address></a:EndpointReference>"
    return (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Body><d:ProbeMatches><d:ProbeMatch>'
        f"{endpoint}<d:Scopes>onvif://www.onvif.org/name/{name} onvif://www.onvif.org/hardware/IPC-1 {scopes}</d:Scopes>"
        f"<d:XAddrs>{address}</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    ).encode()


def uniview_reply(*identity):
    """Scopes of a real IPC3618LE reply, with the identity changed."""
    scopes = " ".join(f"onvif://www.onvif.org/{scope}" for scope in (
        "manufacturer/UNIVIEW", *identity, "hardware/IPC3618LE-ADF28KC-DL", "name/IPC3618LE-ADF28KC-DL",
    ))
    return (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Body><d:ProbeMatches><d:ProbeMatch>'
        f"<d:Scopes>{scopes}</d:Scopes><d:XAddrs>http://192.168.1.60:80/onvif/device_service</d:XAddrs>"
        "</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
    ).encode()


UNIVIEW_IDENTITY = ("version/DIPC-B6108.1.68.240814", "serial/TEST0001", "macaddr/c47905000001")


class DahuaTests(unittest.TestCase):
    def test_reply(self):
        d = dahua.parse_reply(dahua_reply())
        self.assertEqual((d.brand, d.ip, d.mac), (DAHUA, "192.168.1.50", "C0:39:5A:00:00:01"))
        self.assertEqual((d.name, d.model, d.serial), ("Test_Cam", "IPC-HDW3549TM-AS-LED", "TEST0001"))
        self.assertEqual((d.mask, d.gateway, d.dhcp), ("255.255.255.0", "192.168.1.1", False))
        self.assertEqual((d.http_port, d.device_port, d.setup), (80, 37777, READY))

    def test_factory_state(self):
        self.assertEqual(dahua.parse_reply(dahua_reply(init=1)).setup, NEEDS_SETUP)

    def test_damaged_replies(self):
        good = dahua_reply()
        for length in range(len(good) - 2):
            self.assertIsNone(dahua.parse_reply(good[:length]))
        self.assertIsNone(dahua.parse_reply(dahua.search_packet()))  # our own query echoed back
        for body in (b"[]", b'{"method":"client.notifyDevInfo","params":[]}', b"\xff\xfe", b"[" * 5000):
            header = struct.pack("<I4sIIIIII", 0x20, b"DHIP", 0, 0, len(body), 0, len(body), 0)
            self.assertIsNone(dahua.parse_reply(header + body))


class HikvisionTests(unittest.TestCase):
    # Written from published descriptions, not captured from a device.
    REPLY = (
        b'<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Types>inquiry</Types>'
        b"<DeviceDescription>DS-TEST</DeviceDescription><DeviceSN>SN1</DeviceSN><CommandPort>8000</CommandPort>"
        b"<HttpPort>80</HttpPort><MAC>44-19-b6-00-00-01</MAC><IPv4Address>192.168.1.64</IPv4Address>"
        b"<IPv4SubnetMask>255.255.255.0</IPv4SubnetMask><DHCP>false</DHCP><Activated>false</Activated></ProbeMatch>"
    )

    def test_reply(self):
        d = hikvision.parse_reply(self.REPLY)
        self.assertEqual((d.brand, d.ip, d.mac), (HIKVISION, "192.168.1.64", "44:19:B6:00:00:01"))
        self.assertEqual((d.model, d.dhcp, d.setup), ("DS-TEST", False, NEEDS_SETUP))

    def test_ignored(self):
        self.assertIsNone(hikvision.parse_reply(hikvision.search_packet()))
        self.assertIsNone(hikvision.parse_reply(self.REPLY[:80]))
        self.assertIsNone(hikvision.parse_reply(b'<!DOCTYPE x [<!ENTITY a "b">]><ProbeMatch/>'))


class OnvifTests(unittest.TestCase):
    def test_reply(self):
        d = onvif.parse_reply(onvif_reply(), "192.168.1.50")
        self.assertEqual((d.brand, d.ip, d.model, d.name, d.http_port), (DAHUA, "192.168.1.50", "IPC-1", "", 80))

    def test_bad_address(self):
        d = onvif.parse_reply(onvif_reply(address="http://192.168.1.50:99999/x http://[::"), "192.168.1.50")
        self.assertEqual((d.ip, d.http_port), ("192.168.1.50", 0))


class UniviewOnvifTests(unittest.TestCase):
    def registry(self, *macs, reply_first=False):
        registry = DeviceRegistry(OUI)
        replies = [onvif.parse_reply(uniview_reply(*UNIVIEW_IDENTITY))]
        seen = [CctvDevice(ip="192.168.1.60", mac=mac, sources={"MAC address"}) for mac in macs]
        for device in (replies + seen if reply_first else seen + replies):
            registry.add(device)
        return registry

    def test_identity(self):
        d = onvif.parse_reply(uniview_reply(*UNIVIEW_IDENTITY))
        self.assertEqual((d.brand, d.model, d.http_port), (UNIVIEW, "IPC3618LE-ADF28KC-DL", 80))
        self.assertEqual((d.mac, d.serial, d.firmware), ("C4:79:05:00:00:01", "TEST0001", "DIPC-B6108.1.68.240814"))

    def test_missing_or_malformed_identity(self):
        for identity in ((), ("version/", "serial/", "macaddr/"), ("version", "serial", "macaddr/c479"),
                         ("macaddr/000000000000",), ("macaddr/not-a-mac",)):
            d = onvif.parse_reply(uniview_reply(*identity))
            self.assertEqual((d.brand, d.mac, d.serial, d.firmware), (UNIVIEW, "", "", ""), identity)

    def test_one_record_with_arp(self):
        for reply_first in (False, True):
            (d,) = self.registry("C4:79:05:00:00:01", reply_first=reply_first).devices
            self.assertEqual((d.mac, d.serial), ("C4:79:05:00:00:01", "TEST0001"))
            self.assertEqual(d.sources, {"ONVIF", "MAC address"})

    def test_wifi_module_with_another_makers_mac(self):
        for reply_first in (False, True):
            (d,) = self.registry("D4:F5:47:00:00:09", reply_first=reply_first).devices
            self.assertEqual((d.brand, d.serial), (UNIVIEW, "TEST0001"))

    def test_two_uniview_macs_on_one_ip_are_both_listed(self):
        # Two factory-fresh cameras look like this, so neither may be hidden.
        for reply_first in (False, True):
            self.assertEqual(len(self.registry("C4:79:05:00:00:02", reply_first=reply_first).devices), 2)


class DeviceKindTests(unittest.TestCase):
    def test_models(self):
        for brand, model, kind in (
            (DAHUA, "DH-IPC-HFW3849T1P-AS-PV", "Camera"), (DAHUA, "IPC-HDW3549TM-AS-LED", "Camera"),
            (DAHUA, "DH-SD49425XB-HNR", "PTZ"), (DAHUA, "DHI-ITC413-PW4D-IZ1", "ANPR"),
            (DAHUA, "DHI-NVR4216-16P-4KS3", "NVR"), (DAHUA, "DH-XVR5108HS", "DVR"), (DAHUA, "DH-PFS3010-8ET-96", "Switch"),
            (DAHUA, "DHI-VTO2202F-P", "Intercom"), (DAHUA, "DHI-ASI7213X", "Access"), (DAHUA, "DH-TPC-BF1241", "Thermal"),
            (HIKVISION, "DS-2CD2143G2-I", "Camera"), (HIKVISION, "DS-2DE4425IW-DE", "PTZ"),
            (HIKVISION, "iDS-2CD7A46G0/P-IZHSY", "ANPR"), (HIKVISION, "DS-7616NI-K2", "NVR"),
            (HIKVISION, "iDS-7208HQHI-M1/S", "DVR"), (HIKVISION, "DS-3E0510P-E", "Switch"),
            (HIKVISION, "DS-KV6113-WPE1", "Intercom"), (HIKVISION, "DS-K1T341AMF", "Access"),
            (HIKVISION, "DS-2TD2617-3/V1", "Thermal"), (UNIVIEW, "IPC3618LE-ADF28KC-DL", "Camera"),
            (UNIVIEW, "IPC6424SR-X25-VF", "PTZ"), (UNIVIEW, "NVR302-16E2-P16", "NVR"), (AJAX, "Hub 2 Plus", "Hub"),
        ):
            self.assertEqual(device_kind(CctvDevice(brand=brand, model=model)), kind, model)

    def test_rebadged_models(self):
        self.assertEqual(device_kind(CctvDevice(brand=DAHUA, model="OEM-1", device_class="NVR")), "NVR")
        self.assertEqual(device_kind(CctvDevice(brand=UNIVIEW, model="OEM-1", sources={"ONVIF"})), "Camera")
        self.assertEqual(device_kind(CctvDevice(brand=DAHUA)), "Unknown")


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.registry = DeviceRegistry(OUI)

    def test_one_camera_found_three_ways(self):
        self.registry.add(onvif.parse_reply(onvif_reply(), "192.168.1.50"))
        self.registry.add(CctvDevice(ip="192.168.1.50", mac="C0:39:5A:00:00:01", sources={"MAC address"}))
        self.registry.add(dahua.parse_reply(dahua_reply()), precise=True)
        self.assertIsNone(self.registry.add(dahua.parse_reply(dahua_reply()), precise=True))  # duplicate
        self.assertEqual(len(self.registry.devices), 1)
        device = self.registry.devices[0]
        self.assertEqual((device.model, device.dhcp, len(device.sources)), ("IPC-HDW3549TM-AS-LED", False, 3))

    def test_two_factory_cameras_on_one_ip(self):
        for mac in ("c0:39:5a:00:00:01", "c0:39:5a:00:00:02"):
            self.registry.add(dahua.parse_reply(dahua_reply(ip="192.168.1.108", mac=mac)), precise=True)
        self.assertEqual(len(self.registry.devices), 2)

    def test_brand_from_mac_in_either_order(self):
        for ip, mac_first in (("192.168.1.60", True), ("192.168.1.61", False)):
            sightings = [
                CctvDevice(ip=ip, mac="48:EA:63:00:00:0" + ip[-1], sources={"MAC address"}),
                CctvDevice(ip=ip, name="IPC", sources={"ONVIF"}),
            ]
            for device in sightings if mac_first else reversed(sightings):
                self.registry.add(device)
        self.assertEqual([d.brand for d in self.registry.devices], [UNIVIEW, UNIVIEW])
        self.assertEqual(self.registry.unbranded_count, 0)

    def test_other_makers_are_left_out(self):
        self.registry.add(CctvDevice(ip="192.168.1.70", mac="D4:F5:47:00:00:01", sources={"MAC address"}))
        self.registry.add(CctvDevice(ip="192.168.1.70", name="Other", sources={"ONVIF"}))
        self.registry.add(CctvDevice(ip="192.168.1.71", mac="9C:75:6E:00:00:01", sources={"MAC address"}))
        self.assertEqual([d.brand for d in self.registry.devices], [AJAX])
        self.assertEqual(self.registry.unbranded_count, 1)


class OtherMakerTests(unittest.TestCase):
    def setUp(self):
        self.registry = DeviceRegistry(OUI)

    def onvif(self, name, scopes="", ip="192.168.1.50", endpoint=""):
        return self.registry.add(onvif.parse_reply(onvif_reply(name, f"http://{ip}/", endpoint, scopes), ip))

    def arp(self, mac, ip="192.168.1.50"):
        return self.registry.add(CctvDevice(ip=ip, mac=mac, sources={"MAC address"}))

    def test_onvif_camera_of_another_maker(self):
        self.assertIsNone(self.onvif("Cam", "onvif://www.onvif.org/manufacturer/Acme"))
        self.arp("D4:F5:47:00:00:01")
        (d,) = self.registry.list_unbranded()
        self.assertEqual((d.brand, d.maker, d.name, d.model), (OTHER, "Acme", "Cam", "IPC-1"))
        self.assertEqual(self.registry.list_unbranded(), [])
        self.assertEqual(device_kind(d), "Camera")
        self.onvif("Cam", "onvif://www.onvif.org/manufacturer/Acme")  # a repeat doesn't list it again
        self.assertEqual(len(self.registry.devices) + len(self.registry.list_unbranded()), 1)

    def test_cctv_maker_known_by_mac_alone(self):
        for mac_first in (True, False):
            self.setUp()
            steps = [lambda: self.arp("00:40:8C:00:00:01"), lambda: self.onvif("P3245")]
            for step in steps if mac_first else reversed(steps):
                step()
            (d,) = self.registry.devices
            self.assertEqual((d.brand, d.maker, d.model), (OTHER, "Axis", "IPC-1"))

    def test_main_brand_learned_late(self):
        self.onvif("Rebadged")
        self.registry.list_unbranded()
        self.arp("C0:39:5A:00:00:01")
        (d,) = self.registry.devices
        self.assertEqual((d.brand, d.maker, d.mac), (DAHUA, "", "C0:39:5A:00:00:01"))

    def test_things_that_are_not_cctv(self):
        self.assertIsNone(self.arp("D4:F5:47:00:00:01"))
        printer = onvif_reply().replace(b"onvif://www.onvif.org/", b"http://printer/")
        self.assertIsNone(onvif.parse_reply(printer, "192.168.1.50"))
        self.assertEqual(self.registry.devices + self.registry.list_unbranded(), [])


class SharedAddressTests(unittest.TestCase):
    A, B = "65132a81-8750-fa96-0038-b6b64e318750", "65132a81-8750-fa96-0038-b6b64e318751"  # Dahua's style of id

    def setUp(self):
        self.registry = DeviceRegistry(OUI)

    def arp(self, mac, ip="192.168.1.50"):
        return self.registry.add(CctvDevice(ip=ip, mac=mac, sources={"MAC address"}))

    def onvif(self, endpoint, **kwargs):
        return self.registry.add(onvif.parse_reply(onvif_reply(endpoint=endpoint, **kwargs), "192.168.1.50"))

    def test_onvif_ids_tell_devices_apart(self):
        for endpoint in (self.A, self.B, self.A):
            self.onvif(endpoint)
        self.assertEqual([d.endpoint for d in self.registry.devices], [self.A, self.B])
        self.arp("C0:39:5A:00:00:01")
        self.arp("C0:39:5A:00:00:02")
        self.assertEqual([d.mac for d in self.registry.devices], ["C0:39:5A:00:00:01", "C0:39:5A:00:00:02"])

    def test_one_mac_is_not_given_to_two_devices(self):
        self.arp("C0:39:5A:00:00:01")
        self.onvif(self.A)
        self.onvif(self.B)
        self.assertEqual([d.mac for d in self.registry.devices], ["C0:39:5A:00:00:01", ""])

    def test_details_are_not_guessed(self):
        self.arp("C0:39:5A:00:00:01")
        self.arp("C0:39:5A:00:00:02")
        self.assertIsNone(self.onvif(self.A))
        self.assertEqual([d.model for d in self.registry.devices], ["", ""])

    def test_brands_on_one_address_stay_apart(self):
        self.arp("48:EA:63:00:00:01")
        self.onvif(self.A)
        self.assertEqual([d.brand for d in self.registry.devices], [UNIVIEW, DAHUA])
        self.assertEqual(self.registry.devices[0].model, "")

    def test_mac_at_the_end_of_the_id(self):
        registry = DeviceRegistry({**OUI, "4419B6": "Hangzhou Hikvision Digital Technology Co.,Ltd."})
        for tail, mac in (("4419b6000001", "44:19:B6:00:00:01"), ("b6b64e318750", "")):
            reply = onvif_reply("HIKVISION", f"http://192.168.1.{len(mac)}/", "00000000-1111-2222-3333-" + tail)
            self.assertEqual(registry.add(onvif.parse_reply(reply)).mac, mac)

    def test_other_scope_names(self):
        d = onvif.parse_reply(onvif_reply("HIKVISION", scopes="onvif://www.onvif.org/MAC/44:19:b6:00:00:01"))
        self.assertEqual(d.mac, "44:19:B6:00:00:01")

    def test_marking(self):
        ips = ("192.168.1.50", "192.168.1.50", "192.168.1.51", "192.168.1.52")
        macs = [f"C0:39:5A:00:00:0{n}" for n in range(1, 5)]
        for ip, mac in zip(ips, macs):
            self.arp(mac, ip)
        router, laptop = "D4:F5:47:00:00:01", "D4:F5:47:00:00:02"
        answers = {ips[0]: {*macs[:2], router}, ips[2]: {macs[2], router}, ips[3]: {macs[3], router, laptop}}
        self.registry.mark_shared(answers)
        self.assertEqual([d.shared_with for d in self.registry.devices], [[macs[1]], [macs[0]], [], [laptop]])
        self.assertEqual(self.registry.mark_shared(answers), [])


class OnvifDetailsTests(unittest.TestCase):
    # A real Ajax camera's answer, with the serial changed.
    AJAX_REPLY = (
        b'<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
        b'xmlns:tds="http://www.onvif.org/ver10/device/wsdl"><SOAP-ENV:Body><tds:GetDeviceInformationResponse>'
        b"<tds:Manufacturer>AJAX</tds:Manufacturer><tds:Model>sav533q-nand</tds:Model>"
        b"<tds:FirmwareVersion>2.532</tds:FirmwareVersion><tds:SerialNumber>30000001</tds:SerialNumber>"
        b"</tds:GetDeviceInformationResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )

    def ask(self, status, body):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.handle_request, daemon=True).start()
        return onvif.read_details("127.0.0.1", server.server_port)

    def test_answers(self):
        self.assertEqual(
            self.ask(200, self.AJAX_REPLY),
            {"maker": "AJAX", "model": "sav533q-nand", "serial": "30000001", "firmware": "2.532"},
        )
        self.assertEqual(self.ask(401, self.AJAX_REPLY), {})
        self.assertEqual(self.ask(200, b"<html>not xml"), {})


class MacScannerTests(unittest.TestCase):
    def test_old_arp_entries_for_other_subnets_are_ignored(self):
        found = queue.Queue()
        scanner = _MacScanner(["192.168.1.0/24"], ipaddress.IPv4Network("192.168.69.0/24"), found)
        scanner._emit_device("192.168.1.108", "24-52-6a-00-00-01")
        self.assertTrue(found.empty())
        scanner._emit_device("192.168.69.5", "24-52-6a-00-00-01")
        self.assertEqual(found.get_nowait(), ("192.168.69.5", "24:52:6A:00:00:01"))


class SafetyTests(unittest.TestCase):
    def test_only_private_addresses_are_queried(self):
        self.assertTrue(can_query_directly("10.8.0.5"))
        self.assertFalse(can_query_directly("8.8.8.8"))


if __name__ == "__main__":
    unittest.main()
