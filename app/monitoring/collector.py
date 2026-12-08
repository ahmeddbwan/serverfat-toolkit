"""Continuous hardware telemetry sampler during test execution."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from app import config
from app.adapters.parsers import parse_sensors_json
from app.discovery.health import (
    _read_edac_totals,
    _read_mce_count,
    _read_pcie_aer_counts,
    _read_storage_io_errors_by_device,
    _read_storage_io_errors_total,
    _read_thermal_throttle_count,
)
from app.contracts import read_workload_entries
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
                    # keep the sensor visible as INVALID so a vanished/garbled reading is tracked, not ignored
                    temps.append({"id": f"{hw.name}/{prefix}", "chip": chip, "label": read_text(hw / f"{prefix}_label", f"{chip}:{prefix}").strip(),
                                  "temp_c": None, "max_c": None, "crit_c": None})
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
                temps.append({"id": f"{hw.name}/{prefix}", "chip": chip, "label": label, "temp_c": round(val, 1),
                              "max_c": max_c, "crit_c": crit})
    if not temps and which("sensors"):
        s = capture(["sensors", "-j"], timeout=5)
        if s.ok:
            temps = parse_sensors_json(s.stdout).get("temperatures", [])
    if not temps:
        tz_root = Path("/sys/class/thermal")
        if tz_root.is_dir():
            for tz in sorted(tz_root.glob("thermal_zone*")):
                tfile = tz / "temp"
                if not tfile.is_file():
                    continue
                ztype = read_text(tz / "type", tz.name).strip()
                try:
                    val = int(read_text(tfile).strip()) / 1000.0
                except ValueError:
                    temps.append({"id": tz.name, "chip": ztype, "label": ztype, "temp_c": None, "max_c": None, "crit_c": None})
                    continue
                crit = None
                for tp_type in sorted(tz.glob("trip_point_*_type")):
                    kind = read_text(tp_type).strip().lower()
                    if kind in ("critical", "hot"):
                        tp_temp = tz / tp_type.name.replace("_type", "_temp")
                        if tp_temp.is_file():
                            try:
                                crit = int(read_text(tp_temp).strip()) / 1000.0
                                break
                            except ValueError:
                                pass
                temps.append({"id": tz.name, "chip": ztype, "label": ztype, "temp_c": round(val, 1),
                              "max_c": None, "crit_c": crit})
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


def _read_vmstat_counter(name: str) -> int | None:
    for line in read_text("/proc/vmstat").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == name:
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def _read_psi_memory_full_avg10() -> float | None:
    return _read_psi_memory_avg10("full")


def _read_psi_memory_avg10(kind: str = "full") -> float | None:
    for line in read_text("/proc/pressure/memory").splitlines():
        if line.startswith(kind):
            for tok in line.split():
                if tok.startswith("avg10="):
                    try:
                        return float(tok.split("=", 1)[1])
                    except ValueError:
                        return None
    return None


def collect_swap_process_attribution(workload_registry: Path | None = None, proc_root: str = "/proc") -> dict[str, Any]:
    """On-demand process VmSwap attribution distinguishing ServerFAT workloads from other host activity."""
    root = Path(proc_root)
    if not root.is_dir():
        return {"available": False, "workload_vmswap_kb": None, "workload_vmrss_kb": None, "other_top_vmswap": [], "workload_pids": []}

    reg_pids: set[int] = set()
    if workload_registry and Path(workload_registry).is_file():
        try:
            for ent in read_workload_entries(Path(workload_registry)):
                reg_pids.add(int(ent["pid"]))
        except Exception:
            pass

    proc_info: dict[int, dict[str, Any]] = {}
    children_by_ppid: dict[int, list[int]] = {}
    for entry in root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        st_file = entry / "status"
        try:
            txt = st_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        comm = ""
        ppid = 0
        vmswap_kb = 0
        vmrss_kb = 0
        for line in txt.splitlines():
            if line.startswith("Name:"):
                comm = line.split(":", 1)[1].strip()
            elif line.startswith("PPid:"):
                try:
                    ppid = int(line.split(":", 1)[1].strip())
                except ValueError:
                    ppid = 0
            elif line.startswith("VmSwap:"):
                try:
                    vmswap_kb = int(line.split(":", 1)[1].split()[0])
                except (ValueError, IndexError):
                    pass
            elif line.startswith("VmRSS:"):
                try:
                    vmrss_kb = int(line.split(":", 1)[1].split()[0])
                except (ValueError, IndexError):
                    pass
        proc_info[pid] = {"pid": pid, "ppid": ppid, "comm": comm, "vmswap_kb": vmswap_kb, "vmrss_kb": vmrss_kb}
        children_by_ppid.setdefault(ppid, []).append(pid)

    # Walk descendants of registered workload PIDs so stress-ng/fio workers are included
    wl_pids: set[int] = set()
    stack = [p for p in reg_pids if p in proc_info]
    while stack:
        cur = stack.pop()
        if cur in wl_pids:
            continue
        wl_pids.add(cur)
        stack.extend(children_by_ppid.get(cur, []))

    wl_swap = sum(proc_info[p]["vmswap_kb"] for p in wl_pids) if wl_pids else (0 if reg_pids else None)
    wl_rss = sum(proc_info[p]["vmrss_kb"] for p in wl_pids) if wl_pids else (0 if reg_pids else None)
    others = sorted(
        (info for pid, info in proc_info.items() if pid not in wl_pids and info["vmswap_kb"] > 0),
        key=lambda x: x["vmswap_kb"],
        reverse=True,
    )[:5]
    return {
        "available": True,
        "workload_pids": sorted(wl_pids),
        "workload_vmswap_kb": wl_swap,
        "workload_vmrss_kb": wl_rss,
        "total_attributed_vmswap_kb": sum(i["vmswap_kb"] for i in proc_info.values()),
        "other_top_vmswap": [
            {"pid": i["pid"], "comm": i["comm"], "vmswap_kb": i["vmswap_kb"]} for i in others
        ],
    }


def sample_telemetry(
    prev_cpu: tuple[int, int] | None = None,
    *,
    mce_override: tuple[bool, int | None] | None = None,
) -> tuple[dict[str, Any], tuple[int, int] | None]:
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
    aer = _read_pcie_aer_counts()
    aer_fatal = sum(v.get("aer_dev_fatal", 0) for v in aer.values()) if aer else None
    io_by_dev = _read_storage_io_errors_by_device()
    io_total = sum(io_by_dev.values()) if io_by_dev else None
    mce_val = mce_override[1] if (mce_override is not None and mce_override[0]) else _read_mce_count()
    temps = _read_hwmon_temps()
    max_temp = max((t["temp_c"] for t in temps if t.get("temp_c") is not None), default=None)
    for t in temps:
        if "category" not in t:
            from app.safety.guards import classify_sensor
            t["category"] = classify_sensor(t.get("chip"), t.get("label"))

    swap_total = mi.get("SwapTotal")
    swap_free = mi.get("SwapFree")
    swap_cached = mi.get("SwapCached")
    swap_used = max(0, swap_total - swap_free) if (swap_total is not None and swap_free is not None) else None

    sample = {
        "timestamp": now_iso(),
        "monotonic_s": time.monotonic(),
        "epoch_s": time.time(),
        "cpu_util_pct": cpu_pct,
        "cpu_avg_mhz": _read_cpu_avg_mhz(),
        "thermal_throttle_events": _read_thermal_throttle_count(),
        "mem_available_mb": round(mi.get("MemAvailable", 0) / (1024 * 1024), 1) if "MemAvailable" in mi else None,
        "mem_total_mb": round(mi.get("MemTotal", 0) / (1024 * 1024), 1) if "MemTotal" in mi else None,
        "swap_total_mb": round(swap_total / (1024 * 1024), 1) if swap_total is not None else None,
        "swap_free_mb": round(swap_free / (1024 * 1024), 1) if swap_free is not None else None,
        "swap_used_mb": round(swap_used / (1024 * 1024), 1) if swap_used is not None else None,
        "swap_cached_mb": round(swap_cached / (1024 * 1024), 1) if swap_cached is not None else None,
        "ecc_ce_total": ecc_ce,
        "ecc_ue_total": ecc_ue,
        "mce_count": mce_val,
        "pcie_aer_fatal_total": aer_fatal,
        "storage_io_errors_by_device": io_by_dev,
        "storage_io_errors_total": io_total,
        "swap_out_pages": _read_vmstat_counter("pswpout"),
        "swap_in_pages": _read_vmstat_counter("pswpin"),
        "oom_kill_total": _read_vmstat_counter("oom_kill"),
        "psi_memory_full_avg10": _read_psi_memory_avg10("full"),
        "psi_memory_some_avg10": _read_psi_memory_avg10("some"),
        "temperatures": temps,
        "max_temp_c": max_temp,
        "net_counters": _read_net_counters(),
    }
    return sample, cur_cpu


class TelemetryCollector:
    """Background daemon thread recording telemetry to telemetry/metrics.jsonl and latest.json."""

    def __init__(self, run_dir: Path, interval_s: float = config.TELEMETRY_INTERVAL_S,
                 bmc_poll: Any = None, bmc_interval_s: float = 60.0):
        self.run_dir = Path(run_dir)
        self.bmc_poll = bmc_poll          # callable -> dict (see app.monitoring.bmc.poll_bmc) or None
        self.bmc_interval_s = bmc_interval_s
        self.bmc_status: dict[str, Any] = {"available": None}
        self._bmc_thread: threading.Thread | None = None
        self.interval_s = interval_s
        self.tel_dir = self.run_dir / "telemetry"
        self.jsonl_path = self.tel_dir / "metrics.jsonl"
        self.latest_path = self.tel_dir / "latest.json"
        self._stop = threading.Event()
        self._sample_lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._prev_cpu: tuple[int, int] | None = None
        self._last_mce_at: float = 0.0
        self._last_mce_val: int | None = None
        self._mce_poll_interval_s: float = 15.0
        self.latest: dict[str, Any] = {}

    def start(self) -> None:
        self.tel_dir.mkdir(parents=True, exist_ok=True)
        if self.bmc_poll is not None:
            self._poll_bmc_once()
        self.sample_once()
        self._thread = threading.Thread(target=self._loop, name="serverfat-telemetry", daemon=True)
        self._thread.start()
        if self.bmc_poll is not None:
            self._bmc_thread = threading.Thread(target=self._bmc_loop, name="serverfat-bmc", daemon=True)
            self._bmc_thread.start()

    def _poll_bmc_once(self) -> None:
        try:
            self.bmc_status = self.bmc_poll() or {"available": False}
        except Exception as exc:  # BMC trouble must never kill telemetry; it is reported as unavailable
            self.bmc_status = {"available": False, "reason": str(exc)[:200]}

    def _bmc_loop(self) -> None:
        while not self._stop.wait(self.bmc_interval_s):
            self._poll_bmc_once()

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def sample_once(self, force_mce: bool = False) -> dict[str, Any]:
        with self._sample_lock:
            now_m = time.monotonic()
            if force_mce or self._last_mce_at == 0.0 or (now_m - self._last_mce_at) >= self._mce_poll_interval_s:
                self._last_mce_val = _read_mce_count(timeout=3)
                self._last_mce_at = now_m
            sample, self._prev_cpu = sample_telemetry(self._prev_cpu, mce_override=(True, self._last_mce_val))
            bs = self.bmc_status
            if bs.get("available"):
                sample["failed_psus"] = list(bs.get("failed_psus") or [])
                sample["failed_fans"] = list(bs.get("failed_fans") or [])
                sample["bmc_critical_events"] = list(bs.get("bmc_critical_events") or [])
                sample["bmc_warnings"] = list(bs.get("bmc_warnings") or [])
                if bs.get("power"):
                    sample["power"] = list(bs["power"])
                elif bs.get("power_watts") is not None:
                    sample["power"] = [{
                        "label": "System Power",
                        "watts": float(bs["power_watts"]),
                        "scope": "total_system_power",
                        "source": bs.get("source") or "bmc",
                    }]
                bmc_temps = bs.get("temperatures") or []
                if bmc_temps:
                    from app.safety.guards import classify_sensor
                    seen_ids = {t.get("id") for t in sample["temperatures"] if t.get("id")}
                    for bt in bmc_temps:
                        bt_copy = dict(bt)
                        if "category" not in bt_copy:
                            bt_copy["category"] = classify_sensor(bt_copy.get("chip"), bt_copy.get("label"))
                        if bt_copy.get("id") not in seen_ids:
                            sample["temperatures"].append(bt_copy)
                            seen_ids.add(bt_copy.get("id"))
                    sample["max_temp_c"] = max(
                        (t["temp_c"] for t in sample["temperatures"] if t.get("temp_c") is not None),
                        default=sample.get("max_temp_c"),
                    )
            sample["bmc_monitoring"] = bool(bs.get("available"))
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
        if self._bmc_thread and self._bmc_thread.is_alive():
            self._bmc_thread.join(timeout=3.0)

