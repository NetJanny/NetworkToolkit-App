"""Run from the project folder: python -m unittest discover -s tests -t ."""

import ctypes
import unittest

import wifi_info as wifi
from wifi_info import Network


def rsn(*kinds):
    suite = b"\x00\x0f\xac"
    return (48, b"\x01\x00" + suite + b"\x04" + b"\x01\x00" + suite + b"\x04" + bytes([len(kinds), 0])
            + b"".join(suite + bytes([kind]) for kind in kinds) + b"\x00\x00")


def network(channel, band="2.4 GHz", rssi=-60):
    return Network("Example", "02:00:00:00:00:01", rssi, band, channel, 20, "", "")


class WifiTests(unittest.TestCase):
    def test_structure_sizes_match_windows(self):
        self.assertEqual(ctypes.sizeof(wifi._InterfaceInfo), 532)
        self.assertEqual(ctypes.sizeof(wifi._Connection), 604)
        self.assertEqual(ctypes.sizeof(wifi._Bss), 360)

    def test_channels(self):
        for megahertz, expected in ((2412, ("2.4 GHz", 1)), (2472, ("2.4 GHz", 13)), (2484, ("2.4 GHz", 14)),
                                    (5180, ("5 GHz", 36)), (5825, ("5 GHz", 165)), (5955, ("6 GHz", 1))):
            self.assertEqual(wifi.band_and_channel(megahertz), expected)

    def test_security(self):
        for elements, privacy, expected in (
            ([rsn(2)], True, "WPA2 Personal"), ([rsn(8)], True, "WPA3 Personal"),
            ([rsn(2, 8)], True, "WPA2/WPA3 Personal"), ([rsn(1)], True, "WPA2 Enterprise"),
            ([(221, b"\x00\x50\xf2\x01\x01\x00")], True, "WPA (old)"), ([], True, "WEP (old)"), ([], False, "Open"),
        ):
            self.assertEqual(wifi.security_of(elements, privacy), expected)
        for length in range(len(rsn(2, 8)[1])):  # cut off: must not raise
            wifi.security_of([(48, rsn(2, 8)[1][:length])], True)

    def test_elements(self):
        self.assertEqual(wifi._elements(b"\x00\x02ab\x03\x01\x06"), [(0, b"ab"), (3, b"\x06")])
        self.assertEqual(wifi._elements(b"\x00\x02ab\x03\x09\x06"), [(0, b"ab")])

    def test_width(self):
        self.assertEqual(wifi.width_of([]), 20)
        self.assertEqual(wifi.width_of([(61, b"\x24\x05")]), 40)
        self.assertEqual(wifi.width_of([(61, b"\x24\x05"), (192, b"\x01\x2a\x00")]), 80)
        self.assertEqual(wifi.width_of([(192, b"\x01\x2a\x32")]), 160)

    def test_neighbouring_channels_only_clash_on_the_low_band(self):
        networks = [network(1), network(4), network(6), network(11), network(36, "5 GHz"), network(40, "5 GHz")]
        self.assertEqual([n.channel for n in wifi.same_channel(networks, "2.4 GHz", 1)], [1, 4])
        self.assertEqual([n.channel for n in wifi.same_channel(networks, "5 GHz", 36)], [36])
        self.assertEqual(wifi.channel_summary(networks)[1], ("5 GHz", "ch 36: 1, ch 40: 1"))

    def test_signal_words(self):
        self.assertEqual([wifi.rate_signal(rssi)[0] for rssi in (-40, -60, -70, -85)],
                         ["Excellent", "Good", "Weak", "Very weak"])


if __name__ == "__main__":
    unittest.main()
