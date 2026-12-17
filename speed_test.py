"""Internet speed test against Cloudflare's public speed test service (speed.cloudflare.com).

The same endpoints Cloudflare's own open-source speed test uses: GET /__down?bytes=N sends N bytes,
POST /__up takes a body, and /cdn-cgi/trace says which Cloudflare site answered. Nothing is
installed. A test takes about 25 seconds: latency, then download, then upload, each time-boxed.
"""

import http.client
import os
import re
import statistics
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime

HOST = "speed.cloudflare.com"
USER_AGENT = "NetworkToolkit"
LATENCY_SAMPLES = 20
STREAMS = 4                     # parallel connections, so fast lines are filled
PHASE_SECONDS = 10.0            # each of download and upload
RAMP_SECONDS = 1.0              # left out of the result while TCP speeds up
DOWN_BYTES = 25_000_000         # per request
UP_BYTES = 10_000_000           # per request
CHUNK = 64 * 1024
TIMEOUT = 10

_DUR_RE = re.compile(r"dur=([\d.]+)")


class SpeedTestError(Exception):
    pass


class Stopped(Exception):
    """The user stopped the test."""


# -- pure helpers (tested) ----------------------------------------------------------


def server_ms(header):
    """Time Cloudflare spent on the request itself, from its Server-Timing header(s)."""
    return sum(float(value) for value in _DUR_RE.findall(header or ""))


def latency_stats(samples):
    """(ping, jitter) in ms from round-trip samples: the median, and the mean change between samples."""
    samples = [sample for sample in samples if sample is not None]
    if not samples:
        return None, None
    ping = statistics.median(samples)
    if len(samples) < 2:
        return round(ping, 1), None
    jitter = sum(abs(b - a) for a, b in zip(samples, samples[1:])) / (len(samples) - 1)
    return round(ping, 1), round(jitter, 1)


def throughput_mbps(events, start, end, ramp=RAMP_SECONDS):
    """Mbps from (time, bytes) events between `start` and `end`, leaving out the first `ramp` seconds."""
    begin = start + ramp
    if end - begin <= 0:
        begin = start
    if end - begin <= 0:
        return None
    total = sum(size for moment, size in events if begin <= moment <= end)
    return round(total * 8 / (end - begin) / 1_000_000, 2)


def parse_trace(text):
    """/cdn-cgi/trace's 'key=value' lines -> dict."""
    result = {}
    for line in (text or "").splitlines():
        key, equals, value = line.partition("=")
        if equals:
            result[key.strip()] = value.strip()
    return result


def make_record(trace, ping, jitter, download, upload, when=None):
    """The flat record the speed test history keeps (the same fields Ookla results had)."""
    site = trace.get("colo") or "?"
    country = trace.get("loc")
    return {
        "time": (when or datetime.now()).strftime("%Y-%m-%d %H:%M:%S"),
        "ip": trace.get("ip") or "Unknown",
        "isp": "",
        "download": download,
        "upload": upload,
        "ping": ping,
        "jitter": jitter,
        "loss": None,
        "server": f"Cloudflare {site}" + (f" ({country})" if country else ""),
        "url": "",
        "source": "cloudflare",
    }


# -- network ----------------------------------------------------------------------


def _connection():
    """A connection to Cloudflare, through the system's HTTPS proxy if one is set."""
    proxy = urllib.request.getproxies().get("https")
    if proxy and not urllib.request.proxy_bypass(HOST):
        parsed = urllib.parse.urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        connection = http.client.HTTPSConnection(parsed.hostname, parsed.port or 8080, timeout=TIMEOUT)
        connection.set_tunnel(HOST, 443)
        return connection
    return http.client.HTTPSConnection(HOST, timeout=TIMEOUT)


def _get(connection, path):
    connection.request("GET", path, headers={"User-Agent": USER_AGENT})
    response = connection.getresponse()
    if response.status != 200:
        response.read()
        raise SpeedTestError(f"Cloudflare answered {response.status} {response.reason}")
    return response


def trace():
    connection = _connection()
    try:
        return parse_trace(_get(connection, "/cdn-cgi/trace").read(4096).decode("ascii", "replace"))
    finally:
        connection.close()


def measure_latency(stop, count=LATENCY_SAMPLES):
    """Round trips in ms over one kept-open connection; the first, which sets up the connection, is left out."""
    connection = _connection()
    samples = []
    try:
        for index in range(count + 1):
            if stop():
                raise Stopped()
            began = time.perf_counter()
            response = _get(connection, "/__down?bytes=0")
            elapsed = (time.perf_counter() - began) * 1000
            response.read()
            if index:
                samples.append(max(0.1, elapsed - server_ms(response.getheader("Server-Timing"))))
    finally:
        connection.close()
    return samples


class _Meter:
    """Bytes moved by every stream, with when they moved."""

    def __init__(self):
        self.events = []
        self.lock = threading.Lock()
        self.error = None

    def add(self, size):
        with self.lock:
            self.events.append((time.perf_counter(), size))

    def total(self):
        with self.lock:
            return sum(size for _, size in self.events)


def _download_stream(meter, deadline, stop):
    connection = _connection()
    try:
        while time.perf_counter() < deadline and not stop():
            response = _get(connection, f"/__down?bytes={DOWN_BYTES}")
            while time.perf_counter() < deadline and not stop():
                data = response.read(CHUNK)
                if not data:
                    break
                meter.add(len(data))
            else:
                return  # time is up mid-file: closing the connection drops the rest
    finally:
        connection.close()


def _upload_stream(meter, deadline, stop):
    block = os.urandom(CHUNK)
    connection = _connection()
    try:
        while time.perf_counter() < deadline and not stop():
            connection.putrequest("POST", "/__up")
            connection.putheader("User-Agent", USER_AGENT)
            connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("Content-Length", str(UP_BYTES))
            connection.endheaders()
            sent = 0
            while sent < UP_BYTES:
                if time.perf_counter() >= deadline or stop():
                    return
                size = min(CHUNK, UP_BYTES - sent)
                connection.send(block[:size])
                sent += size
                meter.add(size)
            response = connection.getresponse()
            response.read()
            if response.status != 200:
                raise SpeedTestError(f"Cloudflare answered {response.status} {response.reason}")
    finally:
        connection.close()


def measure_throughput(stream, stop, report, seconds=PHASE_SECONDS, streams=STREAMS):
    """Run `streams` copies of `stream` for `seconds`; report(fraction, live Mbps) twice a second. Returns Mbps."""
    meter = _Meter()
    start = time.perf_counter()
    deadline = start + seconds

    def run():
        try:
            stream(meter, deadline, stop)
        except Exception as exc:  # a failed stream ends the test only if no stream moved anything
            meter.error = exc

    workers = [threading.Thread(target=run, daemon=True) for _ in range(streams)]
    for worker in workers:
        worker.start()
    last_total, last_time = 0, start
    while any(worker.is_alive() for worker in workers):
        time.sleep(0.5)
        now, total = time.perf_counter(), meter.total()
        report(min(1.0, (now - start) / seconds), (total - last_total) * 8 / max(now - last_time, 1e-6) / 1_000_000)
        last_total, last_time = total, now
    for worker in workers:
        worker.join(TIMEOUT)
    if stop():
        raise Stopped()
    if not meter.events:
        raise SpeedTestError(str(meter.error or "no data moved"))
    return throughput_mbps(meter.events, start, min(time.perf_counter(), deadline))


def run(progress, stop):
    """The whole test. progress(stage, percent, mbps) as it goes; returns the history record.

    Raises Stopped if stop() became true, SpeedTestError or OSError if Cloudflare can't be reached."""
    progress("Contacting Cloudflare", 0, None)
    info = trace()
    if stop():
        raise Stopped()
    progress("Measuring latency", 2, None)
    ping, jitter = latency_stats(measure_latency(stop))
    progress("Download", 10, None)
    download = measure_throughput(_download_stream, stop,
                                  lambda done, mbps: progress("Download", 10 + done * 45, mbps))
    progress("Upload", 55, None)
    upload = measure_throughput(_upload_stream, stop,
                                lambda done, mbps: progress("Upload", 55 + done * 45, mbps))
    return make_record(info, ping, jitter, download, upload)
