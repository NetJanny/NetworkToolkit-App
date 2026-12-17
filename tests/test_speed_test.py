"""Run from the project folder: python -m unittest discover -s tests -t ."""

import unittest
from datetime import datetime
from unittest import mock

import speed_test
from ui.speedtest_tool import result_rows


class SpeedTestTests(unittest.TestCase):
    def test_server_timing(self):
        header = 'cfSpeedEdge;dur=5, cfSpeedWorker;dur=19, cfL4;desc="?proto=TCP&rtt=18746"'
        self.assertEqual(speed_test.server_ms(header), 24.0)
        self.assertEqual(speed_test.server_ms(None), 0)

    def test_latency(self):
        self.assertEqual(speed_test.latency_stats([20, 22, 21, 25]), (21.5, 2.3))
        self.assertEqual(speed_test.latency_stats([20]), (20, None))
        self.assertEqual(speed_test.latency_stats([]), (None, None))

    def test_throughput_leaves_out_ramp_up(self):
        # 1 MB before the first second is left out; 10 MB over the remaining 4 seconds = 20 Mbps.
        events = [(100.5, 1_000_000)] + [(101 + n * 0.4, 1_000_000) for n in range(10)]
        self.assertEqual(speed_test.throughput_mbps(events, 100.0, 105.0), 20.0)
        self.assertIsNone(speed_test.throughput_mbps(events, 100.0, 100.0))

    def test_trace_and_record(self):
        trace = speed_test.parse_trace("fl=1\nip=203.0.113.9\ncolo=LHR\nloc=GB\n")
        record = speed_test.make_record(trace, 21.5, 2.7, 247.21, 70.44, datetime(2030, 1, 2, 15, 30))
        self.assertEqual(record["time"], "2030-01-02 15:30:00")
        self.assertEqual(record["server"], "Cloudflare LHR (GB)")
        self.assertEqual(record["ip"], "203.0.113.9")
        names = [name for name, _ in result_rows(record)]
        self.assertNotIn("Packet loss", names)  # Cloudflare doesn't measure it
        self.assertNotIn("ISP", names)
        self.assertEqual(dict(result_rows(record))["Download"], "247.21 Mbps")

    def test_old_ookla_results_keep_their_rows(self):
        old = {"download": 100, "upload": 20, "ping": 9, "jitter": 1, "loss": 0.0, "isp": "Example ISP",
               "ip": "203.0.113.9", "server": "Example (London)", "time": "2026-01-01 10:00:00"}
        names = [name for name, _ in result_rows(old)]
        self.assertIn("Packet loss", names)
        self.assertIn("ISP", names)

    def test_run_reports_stages_and_stops(self):
        stages = []
        with mock.patch.object(speed_test, "trace", return_value={"ip": "203.0.113.9", "colo": "LHR"}), \
             mock.patch.object(speed_test, "measure_latency", return_value=[20, 22]), \
             mock.patch.object(speed_test, "measure_throughput", side_effect=[100.0, 20.0]):
            record = speed_test.run(lambda stage, *_: stages.append(stage), lambda: False)
        self.assertEqual((record["download"], record["upload"], record["ping"]), (100.0, 20.0, 21.0))
        self.assertEqual(stages[0], "Contacting Cloudflare")
        with mock.patch.object(speed_test, "trace", return_value={}):
            with self.assertRaises(speed_test.Stopped):
                speed_test.run(lambda *_: None, lambda: True)


if __name__ == "__main__":
    unittest.main()
