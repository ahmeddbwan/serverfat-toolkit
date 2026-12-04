"""Continuous hardware telemetry sampler during test execution."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from app import config
from app.adapters.parsers import parse_sensors_json
from app.discovery.health import _read_edac_totals, _read_mce_count, _read_thermal_throttle_count
from app.util import capture, meminfo, now_iso, read_text, which, write_json


def _read_cpu_stat() -> tuple[int, int] | None:
    line = read_text("/proc/stat").splitlines()[0] if read_text("/proc/stat") else ""
    parts = line.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    nums = [int(x) for x in parts[1:8]]
    idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
    total = sum(nums)
    return total, idle


def _read_cpu_avg_mhz() -> float | None:
    freqs: list[float] = []
    for p in Path("/sys/devices/system/cpu").glob("cpu*/cpufreq/scaling_cur_freq"):
        try:
            freqs.append(int(read_text(p).strip()) / 1000.0)
        except ValueError:
            pass
    if freqs:
        return round(sum(freqs) / len(freqs), 1)
    for line in read_text("/proc/cpuinfo").splitlines():
        if line.startswith("cpu MHz"):
            try:
                freqs.append(float(line.split(":", 1)[1].strip()))
            except ValueError:
                pass
    return round(sum(freqs) / len(freqs), 1) if freqs else None


def _read_hwmon_temps() -> list[dict[str, Any]]:
    temps: list[dict[str, Any]] = []
    root = Path("/sys/class/hwmon")
    if root.is_dir():
        for hw in sorted(root.iterdir()):
            chip = read_text(hw / "name", hw.name).strip()
            for tin in sorted(hw.glob("temp*_input")):
                prefix = tin.name.split("_", 1)[0]
                try:
                    val = int(read_text(tin).strip()) / 1000.0
                except ValueError:
                    continue
                label = read_text(hw / f"{prefix}_label", f"{chip}:{prefix}").strip()
                crit = None
                max_c = None
                if (hw / f"{prefix}_crit").is_file():
                    try:
                        crit = int(read_text(hw / f"{prefix}_crit").strip()) / 1000.0
                    except ValueError:
                        pass
                if (hw / f"{prefix}_max").is_file():
                    try:
                        max_c = int(read_text(hw / f"{prefix}_max").strip()) / 1000.0
                    except ValueError:
                        pass
                temps.append({"chip": chip, "label": label, "temp_c": round(val, 1), "max_c": max_c, "crit_c": crit})
    if not temps and which("sensors"):
        s = capture(["sensors", "-j"], timeout=5)
        if s.ok:
            temps = parse_sensors_json(s.stdout).get("temperatures", [])
    return temps


def _read_net_counters() -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    root = Path("/sys/class/net")
    if not root.is_dir():
        return out
    for iface in sorted(root.iterdir()):
        if iface.name == "lo" or not (iface / "device").exists():
            continue
        st = iface / "statistics"
        try:
            out[iface.name] = {
                "rx_bytes": int(read_text(st / "rx_bytes", "0").strip() or 0),
                "tx_bytes": int(read_text(st / "tx_bytes", "0").strip() or 0),
                "rx_errors": int(read_text(st / "rx_errors", "0").strip() or 0),
                "tx_errors": int(read_text(st / "tx_errors", "0").strip() or 0),
            }
        except ValueError:
            pass
    return out


def sample_telemetry(prev_cpu: tuple[int, int] | None = None) -> tuple[dict[str, Any], tuple[int, int] | None]:
    """Take a single non-blocking hardware telemetry sample (never invents missing values)."""
    cur_cpu = _read_cpu_stat()
    cpu_pct = None
    if prev_cpu and cur_cpu:
        dt = cur_cpu[0] - prev_cpu[0]
        di = cur_cpu[1] - prev_cpu[1]
        if dt > 0:
            cpu_pct = round(100.0 * (dt - di) / dt, 1)

    mi = meminfo()
    ecc_ce, ecc_ue = _read_edac_totals()
    temps = _read_hwmon_temps()
    max_temp = max((t["temp_c"] for t in temps if t.get("temp_c") is not None), default=None)

    sample = {
        "timestamp": now_iso(),
        "cpu_util_pct": cpu_pct,
        "cpu_avg_mhz": _read_cpu_avg_mhz(),
        "thermal_throttle_events": _read_thermal_throttle_count(),
        "mem_available_mb": round(mi.get("MemAvailable", 0) / (1024 * 1024), 1) if "MemAvailable" in mi else None,
        "mem_total_mb": round(mi.get("MemTotal", 0) / (1024 * 1024), 1) if "MemTotal" in mi else None,
        "ecc_ce_total": ecc_ce,
        "ecc_ue_total": ecc_ue,
        "mce_count": _read_mce_count(),
        "temperatures": temps,
        "max_temp_c": max_temp,
        "net_counters": _read_net_counters(),
    }
    return sample, cur_cpu


class TelemetryCollector:
    """Background daemon thread recording telemetry to telemetry/metrics.jsonl and latest.json."""

    def __init__(self, run_dir: Path, interval_s: float = config.TELEMETRY_INTERVAL_S):
        self.run_dir = Path(run_dir)
        self.interval_s = interval_s
        self.tel_dir = self.run_dir / "telemetry"
        self.jsonl_path = self.tel_dir / "metrics.jsonl"
        self.latest_path = self.tel_dir / "latest.json"
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._prev_cpu: tuple[int, int] | None = None
        self.latest: dict[str, Any] = {}

    def start(self) -> None:
        self.tel_dir.mkdir(parents=True, exist_ok=True)
        self.sample_once()
        self._thread = threading.Thread(target=self._loop, name="serverfat-telemetry", daemon=True)
        self._thread.start()

    def sample_once(self) -> dict[str, Any]:
        sample, self._prev_cpu = sample_telemetry(self._prev_cpu)
        self.latest = sample
        self.tel_dir.mkdir(parents=True, exist_ok=True)
        with open(self.jsonl_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(sample) + "\n")
        write_json(self.latest_path, sample)
        return sample

    def _loop(self) -> None:
        while not self._stop.wait(self.interval_s):
            try:
                self.sample_once()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)

