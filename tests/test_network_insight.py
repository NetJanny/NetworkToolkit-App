"""Run from the project folder: python -m unittest discover -s tests -t ."""

import os
import socket
import struct
import tempfile
import unittest

import dhcp_discovery
import network_insight as ni
import npcap
import traffic_watch as tw

PC = bytes.fromhex("020000000001")
CAMERA = bytes.fromhex("020000000002")
OTHER = bytes.fromhex("020000000003")
ROUTER = bytes.fromhex("0200000000fe")
FAKE_ROUTER = bytes.fromhex("0200000000ee")
GATEWAY = "192.168.1.1"


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def ip_bytes(ip):
    return socket.inet_aton(ip)


def arp(sender=CAMERA, sender_ip="192.168.1.64", target_ip=GATEWAY, operation=1, target=npcap.BROADCAST):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation) + sender + ip_bytes(sender_ip) + bytes(6)
    body += ip_bytes(target_ip)
    return target + sender + b"\x08\x06" + body.ljust(46, b"\x00")


def udp(source, target, source_ip, target_ip, source_port, target_port, payload):
    return dhcp_discovery.build_frame(source, target, source_ip, target_ip, source_port, target_port, payload)


def ipv4(source, target, source_ip, target_ip, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0,
                         ip_bytes(source_ip), ip_bytes(target_ip))
    return target + source + b"\x08\x00" + header + payload


def tcp(source, target, source_ip, target_ip, source_port, target_port, size=100):
    segment = struct.pack("!HHIIBBHHH", source_port, target_port, 0, 0, 5 << 4, 0x18, 1024, 0, 0) + b"x" * size
    return ipv4(source, target, source_ip, target_ip, 6, segment)


def dhcp(op, kind, client, options=b"", yiaddr="0.0.0.0", source=None, source_ip="0.0.0.0"):
    bootp = struct.pack("!BBBB", op, 1, 6, 0) + b"\x01\x02\x03\x04" + bytes(8) + ip_bytes(yiaddr)
    bootp += bytes(8) + client + bytes(10) + bytes(192) + b"\x63\x82\x53\x63"
    bootp += bytes([53, 1, kind]) + options + b"\xff"
    ports = (68, 67) if op == 1 else (67, 68)
    return udp(source or client, npcap.BROADCAST, source_ip, "255.255.255.255", *ports, bootp.ljust(300, b"\x00"))


def nbns_registration(name):
    encoded = b"".join(bytes([65 + (byte >> 4), 65 + (byte & 0x0F)]) for byte in name.ljust(15).encode() + b"\x00")
    payload = struct.pack("!HHHHHH", 1, (5 << 11) | 0x0110, 1, 0, 0, 1) + bytes([32]) + encoded + b"\x00"
    return udp(OTHER, npcap.BROADCAST, "192.168.1.70", "192.168.1.255", 137, 137, payload + bytes(20))


def igmp_query(source=ROUTER, ip=GATEWAY):
    return ipv4(source, bytes.fromhex("01005e000001"), ip, "224.0.0.1", 2, b"\x11\x64\x00\x00" + bytes(4))


def router_advert(source=ROUTER):
    prefix = struct.pack("!BBBBII", 3, 4, 64, 0xC0, 86400, 14400) + bytes(4) + bytes.fromhex("20010db8000000010000000000000000")
    payload = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 1800, 0, 0) + prefix
    header = struct.pack("!IHBB", 6 << 28, len(payload), 58, 255) + bytes.fromhex("fe80" + "00" * 13 + "fe") * 1
    header += bytes.fromhex("ff020000000000000000000000000001")
    return bytes.fromhex("333300000001") + source + b"\x86\xdd" + header + payload


class Case(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.watch = tw.Watch(PC, self.clock, gateways=(GATEWAY,), vendor_of=lambda mac: "")
        self.insight = self.watch.insight

    def second(self, frames=()):
        for frame in frames:
            self.watch.feed(frame)
        self.clock.now += 1
        return self.watch.snapshot()

    def device(self, snapshot, mac):
        return next(device for device in snapshot.insight.devices if device.mac == ni.mac_text(mac))


class FrameTests(unittest.TestCase):
    def test_dissect_and_service(self):
        packet = ni.dissect(tcp(CAMERA, OTHER, "192.168.1.64", "192.168.1.70", 50000, 554))
        self.assertEqual((packet.ip_source, packet.target_port, packet.protocol), ("192.168.1.64", 554, 6))
        self.assertEqual(ni.service(packet), "RTSP (video)")
        self.assertEqual(ni.service(ni.dissect(tcp(CAMERA, OTHER, "10.0.0.1", "10.0.0.2", 50000, 8081))), "TCP 8081")
        self.assertEqual(ni.service(ni.dissect(tcp(CAMERA, OTHER, "10.0.0.1", "10.0.0.2", 50000, 60000))),
                         "TCP (high ports)")
        self.assertEqual(ni.service(ni.dissect(arp())), "ARP")
        self.assertIsNone(ni.dissect(b"short"))
        self.assertTrue(ni.dissect(router_advert()).ipv6)

    def test_netbios_name(self):
        packet = ni.dissect(nbns_registration("RECEPTION-PC"))
        self.assertEqual(ni.netbios_name(packet.payload), "RECEPTION-PC")
        self.assertEqual(ni.netbios_name(b"\x00" * 60), "")

    def test_capture_filter(self):
        self.assertEqual(tw.capture_filter(PC), "not ether host 02:00:00:00:00:01 or ether multicast or vlan")


def lldp(source, name, description="", enabled=0x0004, port="Port 7"):
    """LLDP frame. enabled: capability bits (0x04 switch, 0x08 Wi-Fi AP, 0x10 router, 0x20 phone)."""
    def tlv(kind, data):
        return struct.pack("!H", kind << 9 | len(data)) + data

    body = (tlv(1, b"\x04" + source) + tlv(2, b"\x05" + port.encode()) + tlv(3, b"\x00\x78")
            + tlv(5, name.encode()) + (tlv(6, description.encode()) if description else b"")
            + tlv(7, struct.pack("!HH", enabled | 0x04, enabled)) + tlv(0, b""))
    return b"\x01\x80\xc2\x00\x00\x0e" + source + b"\x88\xcc" + body


def cdp(source, name, platform, capabilities):
    def tlv(kind, data):
        return struct.pack("!HH", kind, len(data) + 4) + data

    payload = b"\x02\xb4\x00\x00" + tlv(1, name.encode()) + tlv(4, struct.pack("!I", capabilities)) + \
        tlv(6, platform.encode())
    snap = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + payload
    return b"\x01\x00\x0c\xcc\xcc\xcc" + source + struct.pack("!H", len(snap)) + snap


class RoleTests(Case):
    def test_neighbours_are_told_apart(self):
        ap, switch, phone = bytes.fromhex("f4e2c6000001"), bytes.fromhex("f4e2c6000002"), bytes.fromhex("00aabb000003")
        snapshot = self.second([
            lldp(ap, "Office AP", "U6-Lite, 6.6.55", enabled=0x0008),
            lldp(switch, "Core USW", "USW-24-PoE, 7.0.50"),
            lldp(bytes.fromhex("f4e2c6000004"), "Loft", enabled=0x0008),  # capabilities alone
            cdp(phone, "SEP00AABB000003", "Cisco IP Phone 8841", 0x80 | 0x08),
            cdp(bytes.fromhex("00aabb000005"), "ap-hall", "cisco AIR-AP2802I-E-K9", 0x02),
        ])
        kinds = {device.name: device.kind for device in snapshot.insight.devices}
        self.assertEqual(kinds, {"Office AP": "Access point", "Core USW": "Switch", "Loft": "Access point",
                                 "SEP00AABB000003": "IP phone", "ap-hall": "Access point"})
        texts = [event.text for event in snapshot.insight.events]
        self.assertIn("LLDP: switch Core USW, port Port 7.", texts)
        self.assertIn("LLDP: access point Office AP (U6-Lite) announced itself.", texts)
        self.assertEqual(self.device(snapshot, ap).model, "U6-Lite")

    def test_live_network_passes_on_what_devices_say(self):
        from PyQt6.QtGui import QFont
        from PyQt6.QtWidgets import QApplication

        from ui import live_network_tab

        QApplication.instance() or QApplication([])
        heard = []
        tab = live_network_tab.LiveNetworkTab(QFont(), print, list, lambda mac: "", dict, lambda name: [],
                                              lambda *args: heard.append(args))
        ap = bytes.fromhex("f4e2c6000001")
        snapshot = self.second([lldp(ap, "Office AP", "U6-Lite, 6.6.55", enabled=0x0008)])
        tab.on_item(snapshot)
        tab.on_item(snapshot)  # told once only
        self.assertEqual(heard, [("F4:E2:C6:00:00:01", "Office AP", "U6-Lite", "Access point")])

    def test_unifi_discovery_keeps_the_brand(self):
        device = ni.Device("F4:E2:C6:00:00:01")
        device.kind = "UniFi"
        self.insight._better_kind(device, "Access point")
        self.assertEqual(device.kind, "Access point")
        self.insight._better_kind(device, "UniFi access point")
        self.assertEqual(device.kind, "UniFi access point")
        self.insight._better_kind(device, "Switch")
        self.assertEqual(device.kind, "UniFi access point")
        self.assertEqual(ni.device_role(model="UDM-Pro"), "Gateway")
        self.assertEqual(ni.device_role(capabilities="Switch / Router"), "Switch")
        self.assertEqual(ni.device_role(capabilities="Router"), "Router")


class AnnouncementTests(Case):
    def test_names_from_dhcp_and_netbios(self):
        options = bytes([12, 6]) + b"laptop" + bytes([60, 8]) + b"MSFT 5.0"
        snapshot = self.second([dhcp(1, 1, CAMERA, options), nbns_registration("RECEPTION-PC")])
        camera = self.device(snapshot, CAMERA)
        self.assertEqual((camera.name, camera.detail), ("laptop", "DHCP: MSFT 5.0"))
        self.assertIn("DHCP", camera.heard)
        self.assertEqual(self.device(snapshot, OTHER).name, "RECEPTION-PC")

    def test_dhcp_servers_and_a_rogue_one(self):
        snapshot = self.second([dhcp(1, 3, CAMERA, bytes([54, 4]) + ip_bytes(GATEWAY))])
        self.assertEqual(snapshot.insight.dhcp_servers, {GATEWAY: ""})
        self.assertEqual(snapshot.insight.events[0].text, f"DHCP server: {GATEWAY}")
        offer = dhcp(2, 2, CAMERA, bytes([54, 4]) + ip_bytes("192.168.1.99"), "192.168.1.150", OTHER, "192.168.1.99")
        snapshot = self.second([offer])
        self.assertEqual(snapshot.insight.dhcp_servers["192.168.1.99"], ni.mac_text(OTHER))
        self.assertEqual(snapshot.insight.events[0].color, "error")
        self.assertIn("2 DHCP servers", " ".join(finding.text for finding in snapshot.findings))
        tiles = {tile.title: tile for tile in ni.health(snapshot)}
        self.assertEqual((tiles["DHCP"].color, tiles["DHCP"].text), ("error", "2 servers"))

    def test_device_not_getting_an_address(self):
        for _ in range(ni.DHCP_RETRIES - 1):
            snapshot = self.second([dhcp(1, 1, CAMERA)])
        self.assertFalse(snapshot.insight.events)
        snapshot = self.second([dhcp(1, 1, CAMERA)])
        self.assertIn("isn't getting an address", snapshot.insight.events[0].text)

    def test_igmp_querier_and_ipv6_router(self):
        snapshot = self.second([igmp_query(), router_advert()])
        self.assertEqual(snapshot.insight.querier, (GATEWAY, ni.mac_text(ROUTER)))
        self.assertEqual(snapshot.insight.ipv6_routers[ni.mac_text(ROUTER)][1], ["2001:db8:0:1::/64"])
        tiles = {tile.title: tile for tile in ni.health(snapshot)}
        self.assertEqual(tiles["IGMP querier"].text, GATEWAY)

    def test_no_querier_for_video(self):
        video = udp(CAMERA, bytes.fromhex("01005e010101"), "192.168.1.64", "239.1.1.1", 5000, 5000, b"v" * 1200)
        self.clock.now += ni.QUERIER_WAIT
        snapshot = self.second([video])
        self.assertIn("No IGMP querier", " ".join(finding.text for finding in snapshot.findings))

    def test_new_devices_after_warm_up(self):
        snapshot = self.second([arp()])
        self.assertFalse([event for event in snapshot.insight.events if event.text.startswith("New device")])
        self.clock.now += ni.WARM_UP
        snapshot = self.second([arp(sender=OTHER, sender_ip="192.168.1.70")])
        self.assertIn("New device: 192.168.1.70", snapshot.insight.events[0].text)


class ArpTests(Case):
    def test_ip_conflict(self):
        snapshot = self.second([arp(), arp(sender=OTHER)])
        self.assertEqual(snapshot.insight.conflicts, {"192.168.1.64": [ni.mac_text(CAMERA), ni.mac_text(OTHER)]})
        self.assertIn("IP conflict on 192.168.1.64", snapshot.insight.events[0].text)
        self.assertEqual(snapshot.findings[0].color, "error")
        # Once one of them goes quiet, the conflict is over.
        self.clock.now += ni.CONFLICT_SECONDS + 1
        self.assertEqual(self.second([arp()]).insight.conflicts, {})

    def test_router_mac_change(self):
        reply = dict(sender_ip=GATEWAY, target_ip="192.168.1.64", operation=2)
        snapshot = self.second([arp(sender=ROUTER, **reply)])
        self.assertEqual(snapshot.insight.router_macs, [ni.mac_text(ROUTER)])
        self.assertEqual({tile.title: tile.text for tile in ni.health(snapshot)}["Router"], "Steady")
        snapshot = self.second([arp(sender=FAKE_ROUTER, **reply)])
        texts = " ".join(event.text for event in snapshot.insight.events)
        self.assertIn("router's MAC address changed", texts)
        self.assertIn("IP conflict on the router's address", texts)
        self.assertEqual({tile.title: tile.color for tile in ni.health(snapshot)}["Router"], "error")

    def test_scan(self):
        frames = [arp(target_ip=f"192.168.2.{n}") for n in range(2, 2 + ni.SCAN_ADDRESSES)]
        snapshot = self.second(frames)
        self.assertIn("is scanning the network", snapshot.insight.events[-1].text)
        self.assertEqual(len([e for e in self.second(frames).insight.events if "scanning" in e.text]), 0)  # said once


class MirrorTests(Case):
    def talk(self, count=30):
        frames = []
        for n in range(count):
            frames.append(tcp(CAMERA, OTHER, "192.168.1.64", "192.168.1.70", 50000, 554, 1000))
            frames.append(tcp(OTHER, CAMERA, "192.168.1.70", "192.168.1.64", 554, 50000, 100))
            frames.append(tcp(ROUTER, OTHER, "8.8.8.8", "192.168.1.70", 443, 50001 + n % 3, 200))
        return frames

    def test_standard_port(self):
        snapshot = self.second([arp()])
        self.assertFalse(snapshot.insight.mirror)
        self.assertEqual(ni.health(snapshot)[0].text, "Standard port")

    def test_mirror_port_is_noticed(self):
        snapshot = self.second(self.talk())
        insight = snapshot.insight
        self.assertTrue(insight.mirror)
        self.assertIn("Mirror port", insight.events[0].text)
        self.assertEqual(ni.health(snapshot)[0].text, "Mirror port")
        self.assertEqual(snapshot.frames, 0)  # unicast isn't counted as broadcast or multicast
        talk = insight.conversations[0]
        self.assertEqual((talk.a, talk.b, talk.service, talk.frames), ("192.168.1.64", "192.168.1.70", "RTSP (video)", 60))
        self.assertEqual(insight.protocols[0][0], "RTSP (video)")
        camera = self.device(snapshot, CAMERA)
        self.assertEqual(camera.ip, "192.168.1.64")
        self.assertGreater(camera.sent, camera.received)
        self.assertEqual(self.device(snapshot, ROUTER).ip, "")  # internet addresses aren't the router's own
        self.assertGreater(insight.foreign_bits, 0)
        for _ in range(ni.MIRROR_HOLD + ni.MIRROR_SECONDS):
            snapshot = self.second()
        self.assertFalse(snapshot.insight.mirror)

    def test_a_little_flooding_isnt_a_mirror(self):
        snapshot = self.second([tcp(CAMERA, OTHER, "192.168.1.64", "192.168.1.70", 50000, 80)] * 5)
        self.assertFalse(snapshot.insight.mirror)

    def test_dhcp_offer_on_a_mirror_port(self):
        offer = dhcp(2, 5, CAMERA, bytes([54, 4]) + ip_bytes(GATEWAY), "192.168.1.150", ROUTER, GATEWAY)
        unicast = CAMERA + offer[6:]  # sent to the client, not broadcast
        snapshot = self.second([unicast])
        self.assertEqual(snapshot.insight.dhcp_servers, {GATEWAY: ni.mac_text(ROUTER)})


class CaptureBufferTests(unittest.TestCase):
    def test_keeps_the_latest_and_saves_pcap(self):
        buffer = ni.CaptureBuffer(max_bytes=3 * (60 + 16), snap=60)
        for n in range(5):
            buffer.add(bytes([n]) * 100, when=1000.0 + n)
        self.assertEqual(buffer.span(), (3, 2.0))
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "c.pcap")
            self.assertEqual(buffer.save(path), 3)
            with open(path, "rb") as handle:
                data = handle.read()
        self.assertEqual(struct.unpack("<IHH", data[:8]), (0xA1B2C3D4, 2, 4))
        seconds, micros, kept, length = struct.unpack("<IIII", data[24:40])
        self.assertEqual((seconds, kept, length), (1002, 60, 100))
        self.assertEqual(data[40:41], b"\x02")
        self.assertEqual(len(data), 24 + 3 * (16 + 60))


class TileTests(Case):
    def test_quiet_start(self):
        snapshot = self.second()
        tiles = ni.health(snapshot)
        self.assertEqual([tile.title for tile in tiles],
                         ["Port", "Loops", "Broadcasts", "Spanning Tree", "DHCP", "IP conflicts", "Router", "IGMP querier"])
        self.assertEqual(tiles[1].color, "online")
        self.assertEqual(tiles[3].text, "Listening…")


if __name__ == "__main__":
    unittest.main()
