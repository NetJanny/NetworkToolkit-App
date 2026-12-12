"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from unittest import mock

import trace_route
import windows_net
from trace_route import Hop
from ui import dns_tool
from windows_net import ICMP_OK, ICMP_TTL_EXPIRED, Echo

UNREACHABLE = 11003


class TraceTests(unittest.TestCase):
    def run_trace(self, answer, rounds=1):
        updates = []
        with mock.patch.object(windows_net, "ping", side_effect=lambda _ip, _timeout, ttl: answer(ttl)), \
                mock.patch.object(trace_route, "_name_of", return_value=""), \
                mock.patch.object(trace_route, "ROUND_SECONDS", 0):
            trace_route.trace("192.0.2.9", lambda *update: updates.append(update), lambda: len(updates) >= rounds)
        return updates[-1]

    def test_stops_at_the_target(self):
        hops, reached = self.run_trace(
            lambda ttl: None if ttl == 2 else Echo(f"10.0.0.{ttl}", ICMP_TTL_EXPIRED, ttl) if ttl < 4
            else Echo("192.0.2.9", ICMP_OK, 20), rounds=2)
        self.assertTrue(reached)
        self.assertEqual([(h.address, h.sent, h.received) for h in hops],
                         [("10.0.0.1", 2, 2), ("", 2, 0), ("10.0.0.3", 2, 2), ("192.0.2.9", 2, 2)])

    def test_silent_target(self):
        hops, reached = self.run_trace(lambda ttl: Echo("10.0.0.1", ICMP_TTL_EXPIRED, 1) if ttl == 1 else None, rounds=4)
        self.assertFalse(reached)
        self.assertEqual(len(hops), 1)
        self.assertIn("after it", trace_route.verdict(hops, reached)[1])

    def test_router_reports_unreachable(self):
        hops, reached = self.run_trace(lambda ttl: Echo("10.0.0.1", ICMP_TTL_EXPIRED if ttl == 1 else UNREACHABLE, 1))
        self.assertFalse(reached)
        self.assertIn("can't be reached", trace_route.verdict(hops, reached)[1])

    def test_where_loss_starts(self):
        def hop(number, received):
            return Hop(number, f"10.0.0.{number}", sent=100, received=received, total=received)

        # Hop 2 only ignores pings; from hop 4 on the loss is real. Hop 5 never answers.
        color, text = trace_route.verdict([hop(1, 100), hop(2, 40), hop(3, 100), hop(4, 90), hop(5, 0), hop(6, 91)], True)
        self.assertEqual(color, "warning")
        self.assertIn("9% loss", text)
        self.assertIn("hop 4", text)
        self.assertIsNone(trace_route.verdict([hop(1, 100), hop(2, 40), hop(3, 100)], True)[0])
        self.assertEqual(trace_route.verdict([], False)[0], "error")

    def test_unknown_name(self):
        with mock.patch("socket.getaddrinfo", side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError, "could not be found"):
                trace_route.resolve("nothing.invalid")


class DnsCompareTests(unittest.TestCase):
    def test_compare(self):
        def answer(server, *values, ms=5):
            return {"server": server, "ms": ms, "values": [("A", value) for value in values], "problem": ""}

        same = [answer("a", "1", "2"), answer("b", "2", "1")]  # the order doesn't matter
        self.assertIn("agree", dns_tool.compare(same)[1])
        self.assertIn("different", dns_tool.compare([*same, answer("c", "3")])[1])
        self.assertEqual(dns_tool.compare([*same, answer("c", ms=None)]), ("warning", "No answer from c."))
        self.assertEqual(dns_tool.compare([answer("c", ms=None)])[0], "error")


if __name__ == "__main__":
    unittest.main()
