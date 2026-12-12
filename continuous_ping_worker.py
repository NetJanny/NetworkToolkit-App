import concurrent.futures
import re
import subprocess
import threading
import time
from collections import deque
from PyQt6.QtCore import QThread, pyqtSignal


class ContinuousPingStatsWorker(QThread):
    """Continuously pings devices concurrently and tracks rolling averages and packet loss."""

    stats_updated = pyqtSignal(str, dict)  # (device_ip, stats_dict)
    status_update = pyqtSignal(str)
    worker_finished = pyqtSignal()

    def __init__(self, devices, ping_interval_sec=1, history_size_1min=60, history_size_5min=300, max_concurrent_pings=64):
        super().__init__()
        self.devices = list(devices)  # List of device dicts with 'ip', 'hostname', 'mac' keys
        self.ping_interval_sec = max(0.5, ping_interval_sec)
        self.history_size_1min = history_size_1min
        self.history_size_5min = history_size_5min
        # Every device should be pinged in the same cycle; threads are created lazily,
        # so a generous cap costs nothing for small device lists.
        self.max_concurrent_pings = max(1, max_concurrent_pings)
        self._should_stop = False
        self._stop_event = threading.Event()
        self._is_paused = False
        self._device_stats = {}
        self._lock = threading.Lock()

    def stop(self):
        self._should_stop = True
        self._stop_event.set()

    def pause(self):
        self._is_paused = True

    def resume(self):
        self._is_paused = False

    def run(self):
        """Continuously ping all devices concurrently at regular intervals."""
        # No early exit when empty: the monitor can open with no devices and have
        # some added later through add_devices().

        # Initialize stats for each device
        with self._lock:
            for device in self.devices:
                ip = device.get("ip", "")
                if not ip:
                    continue
                self._device_stats[ip] = {
                    "current_response_time": None,
                    "last_response_times_1min": deque(maxlen=self.history_size_1min),
                    "last_response_times_5min": deque(maxlen=self.history_size_5min),
                    "packet_loss_1min": 0.0,
                    "packet_loss_5min": 0.0,
                    "total_pings": 0,
                    "successful_pings": 0,
                }

        self.status_update.emit("Continuous ping monitor started")

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.max_concurrent_pings)
        try:
            while not self._should_stop:
                cycle_start = time.monotonic()
                if not self._is_paused:
                    with self._lock:
                        devices_snapshot = [d for d in self.devices if d.get("ip", "")]

                    if devices_snapshot:
                        # Ping all devices concurrently (one persistent pool, not one per cycle)
                        futures = {
                            executor.submit(self._ping_device, device.get("ip", "")): device.get("ip", "")
                            for device in devices_snapshot
                        }

                        for future in concurrent.futures.as_completed(futures):
                            if self._should_stop:
                                break
                            ip = futures[future]
                            try:
                                response_time = future.result()
                            except Exception:
                                response_time = None

                            # Update stats for this device.
                            with self._lock:
                                stats = self._device_stats.get(ip)
                                if stats is None:
                                    continue
                                if response_time is not None:
                                    stats["current_response_time"] = response_time
                                    stats["last_response_times_1min"].append(response_time)
                                    stats["last_response_times_5min"].append(response_time)
                                    stats["successful_pings"] += 1
                                else:
                                    stats["current_response_time"] = None
                                    stats["last_response_times_1min"].append(None)
                                    stats["last_response_times_5min"].append(None)

                                stats["total_pings"] += 1

                                # Recalculate rolling averages and packet loss
                                self._recalculate_stats(ip)
                                # Only scalars cross the thread boundary; the history
                                # deques stay private to this worker.
                                payload = {k: v for k, v in stats.items() if not isinstance(v, deque)}

                            # Emit update outside the lock
                            self.stats_updated.emit(ip, payload)

                # Keep a steady cadence (so "1 min" really is ~60 samples) and wake
                # immediately when stop() is called instead of sleeping blindly.
                elapsed = time.monotonic() - cycle_start
                self._stop_event.wait(max(0.0, self.ping_interval_sec - elapsed))

        except Exception as e:
            self.status_update.emit(f"Ping monitor error: {e}")
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
            self.worker_finished.emit()

    def _ping_device(self, ip):
        """Ping a device and return response time in ms, or None if no response."""
        try:
            result = subprocess.run(
                ["ping", "-n", "1", "-w", "1000", ip],
                capture_output=True,
                text=True,
                timeout=3,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            if result.returncode == 0:
                for line in result.stdout.split("\n"):
                    lower = line.lower()
                    if "time" in lower:
                        match = re.search(r"time\s*[=<]\s*(\d+)\s*ms", line, re.IGNORECASE)
                        if match:
                            return int(match.group(1))
            return None
        except Exception:
            return None

    def _recalculate_stats(self, ip):
        """Recalculate rolling averages and packet loss for a device."""
        stats = self._device_stats.get(ip, {})

        # 1-min stats
        times_1min = [t for t in stats.get("last_response_times_1min", []) if t is not None]
        loss_1min = len([t for t in stats.get("last_response_times_1min", []) if t is None])
        total_1min = len(stats.get("last_response_times_1min", []))
        stats["packet_loss_1min"] = (loss_1min / total_1min * 100) if total_1min > 0 else 0
        if times_1min:
            stats["avg_response_time_1min"] = sum(times_1min) / len(times_1min)
        else:
            stats["avg_response_time_1min"] = None

        # 5-min stats
        times_5min = [t for t in stats.get("last_response_times_5min", []) if t is not None]
        loss_5min = len([t for t in stats.get("last_response_times_5min", []) if t is None])
        total_5min = len(stats.get("last_response_times_5min", []))
        stats["packet_loss_5min"] = (loss_5min / total_5min * 100) if total_5min > 0 else 0
        if times_5min:
            stats["avg_response_time_5min"] = sum(times_5min) / len(times_5min)
        else:
            stats["avg_response_time_5min"] = None

    def add_devices(self, new_devices):
        """Add new devices to the ping list at runtime."""
        with self._lock:
            existing_ips = {d.get("ip", "") for d in self.devices if d.get("ip", "")}
            for device in new_devices:
                ip = device.get("ip", "")
                if not ip or ip in existing_ips:
                    continue
                self._device_stats[ip] = {
                    "current_response_time": None,
                    "last_response_times_1min": deque(maxlen=self.history_size_1min),
                    "last_response_times_5min": deque(maxlen=self.history_size_5min),
                    "packet_loss_1min": 0.0,
                    "packet_loss_5min": 0.0,
                    "total_pings": 0,
                    "successful_pings": 0,
                }
                self.devices.append(device)
                existing_ips.add(ip)

    def remove_devices(self, ips_to_remove):
        """Remove devices from the ping list at runtime."""
        remove_set = set(ips_to_remove)
        with self._lock:
            self.devices = [d for d in self.devices if d.get("ip", "") not in remove_set]
            for ip in remove_set:
                self._device_stats.pop(ip, None)
