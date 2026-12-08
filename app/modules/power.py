"""Power and cooling monitoring module using hardware sensors, IPMI, RAPL, and optional Redfish."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_ipmitool_sdr
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, CommandPlan, RunInterruptedError, SafetyAbortError, TestResult, TestSpec
from app.monitoring.collector import sample_telemetry
from app.safety.guards import classify_sensor, sensor_limit, valid_temp
from app.util import capture, now_iso, read_text, terminate_process_group, which

_POWER_LOAD_PRESETS = (("15s", 15, "seconds"), ("1m", 1, "minutes"), ("3m", 3, "minutes"), ("5m", 5, "minutes"), ("15m", 15, "minutes"))


def _read_rapl_domains_uj() -> dict[str, tuple[str, int, int | None]]:
    """Read Intel RAPL energy domains with explicit scope classification (never equated to total server power)."""
    domains: dict[str, tuple[str, int, int | None]] = {}
    root = Path("/sys/class/powercap")
    if not root.is_dir():
        return domains
    for p in sorted(root.glob("intel-rapl:*")):
        ef = p / "energy_uj"
        if not ef.is_file():
            continue
        name = read_text(p / "name", p.name).strip()
        lname = name.lower()
        if lname.startswith("package"):
            scope = "cpu_package_power"
        elif lname == "core":
            scope = "cpu_core_power"
        elif lname in ("dram", "memory"):
            scope = "dram_power"
        elif lname == "psys":
            scope = "platform_power"
        else:
            scope = "cpu_uncore_or_other_rapl"
        try:
            uj = int(read_text(ef).strip())
        except ValueError:
            continue
        mx = None
        if (p / "max_energy_range_uj").is_file():
            try:
                mx = int(read_text(p / "max_energy_range_uj").strip())
            except ValueError:
                pass
        domains[f"{p.name}:{name}"] = (scope, uj, mx)
    return domains


def _compute_rapl_interval_watts(
    d0: dict[str, tuple[str, int, int | None]],
    d1: dict[str, tuple[str, int, int | None]],
    dt_s: float,
) -> dict[str, Any]:
    measurements: list[dict[str, Any]] = []
    pkg_total = dram_total = 0.0
    has_pkg = has_dram = False
    plat_w: float | None = None
    if dt_s <= 0:
        return {"cpu_package_watts": None, "dram_watts": None, "platform_watts": None, "measurements": []}
    for key, (scope, e0, mx) in d0.items():
        if key not in d1:
            continue
        _, e1, _ = d1[key]
        diff = (e1 - e0) if e1 >= e0 else ((mx - e0 + e1) if mx else -1)
        if diff < 0:
            continue
        watts = round(diff / (dt_s * 1_000_000.0), 2)
        measurements.append({
            "sensor": key.split(":", 1)[1],
            "scope": scope,
            "watts": watts,
            "unit": "W",
            "source": "linux_rapl_powercap",
            "method": f"energy_uj delta over {dt_s:.2f}s",
        })
        if scope == "cpu_package_power":
            pkg_total += watts
            has_pkg = True
        elif scope == "dram_power":
            dram_total += watts
            has_dram = True
        elif scope == "platform_power":
            plat_w = watts
    return {
        "cpu_package_watts": round(pkg_total, 2) if has_pkg else None,
        "dram_watts": round(dram_total, 2) if has_dram else None,
        "platform_watts": plat_w,
        "measurements": measurements,
    }


def _sample_bmc_power(inventory: dict[str, Any] | None = None, *, bmc_cfg: dict[str, Any] | None = None,
                      use_live_redfish: bool = False) -> tuple[float | None, str | None, list[dict[str, Any]]]:
    total_sys_w: float | None = None
    total_src: str | None = None
    measurements: list[dict[str, Any]] = []
    rf_sys = None
    if use_live_redfish and bmc_cfg and bmc_cfg.get("host"):
        try:
            from app.adapters.redfish import collect_redfish
            rf = collect_redfish(bmc_cfg)
            if rf.get("available"):
                rf_sys = rf.get("power_watts")
        except Exception:
            rf_sys = None
    if rf_sys is None:
        rf_sys = ((inventory or {}).get("power_cooling") or {}).get("power_watts")
    if rf_sys is not None:
        total_sys_w = float(rf_sys)
        total_src = "redfish_bmc"
        measurements.append({
            "sensor": "System Power",
            "scope": "total_system_power",
            "watts": total_sys_w,
            "unit": "W",
            "source": "redfish_bmc",
            "method": "BMC Redfish telemetry",
        })
    elif which("ipmitool"):
        sdr = capture(["ipmitool", "sdr", "list"], timeout=10)
        if sdr.ok:
            for pw in parse_ipmitool_sdr(sdr.stdout).get("power") or []:
                lbl = str(pw.get("label") or "IPMI Power")
                ll = lbl.lower()
                scope = "psu_input_power" if "in" in ll else ("psu_output_power" if "out" in ll else "total_system_power")
                w = pw.get("watts")
                if w is not None:
                    measurements.append({
                        "sensor": lbl,
                        "scope": scope,
                        "watts": float(w),
                        "unit": "W",
                        "source": "ipmitool_sdr",
                        "method": "IPMI SDR reading",
                    })
                    if total_sys_w is None and scope == "total_system_power":
                        total_sys_w = float(w)
                        total_src = "ipmitool_sdr"
    return total_sys_w, total_src, measurements


def _measure_power_provenance(sample_s: float = 1.5, inventory: dict[str, Any] | None = None,
                              bmc_cfg: dict[str, Any] | None = None, use_live_redfish: bool = False) -> dict[str, Any]:
    """Collect timestamped power measurements with explicit scope/source provenance.

    Never labels Intel RAPL CPU package power as total system power.
    """
    measurements: list[dict[str, Any]] = []
    d0 = _read_rapl_domains_uj()
    pkg_w = dram_w = plat_w = None
    if d0:
        t0 = time.monotonic()
        time.sleep(sample_s)
        d1 = _read_rapl_domains_uj()
        t1 = time.monotonic()
        dt = t1 - t0
        dt_s = dt if dt >= 0.5 * sample_s else sample_s
        rapl = _compute_rapl_interval_watts(d0, d1, dt_s)
        pkg_w = rapl["cpu_package_watts"]
        dram_w = rapl["dram_watts"]
        plat_w = rapl["platform_watts"]
        measurements.extend(rapl["measurements"])

    total_sys_w, total_src, bmc_meas = _sample_bmc_power(inventory, bmc_cfg=bmc_cfg, use_live_redfish=use_live_redfish)
    measurements.extend(bmc_meas)

    limitations: list[str] = []
    if total_sys_w is None and pkg_w is not None:
        limitations.append(
            "Intel RAPL measures CPU package/DRAM domains only (not total server/wall power); BMC/IPMI total system power unavailable."
        )
    elif not measurements:
        limitations.append("No RAPL or BMC power sensors available.")

    return {
        "total_system_power_watts": total_sys_w,
        "total_system_power_source": total_src,
        "cpu_package_power_watts": pkg_w,
        "dram_power_watts": dram_w,
        "platform_power_watts": plat_w,
        "power_measurements": measurements,
        "power_scope": ("total_system_and_cpu" if (total_sys_w is not None and pkg_w is not None)
                        else ("total_system_power" if total_sys_w is not None
                              else ("cpu_package_power_only" if pkg_w is not None else "unavailable"))),
        "limitations": limitations,
    }


def _run_power_baseline(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    sample, _ = sample_telemetry()
    pc = inventory.get("power_cooling") or {}
    temps = sample.get("temperatures") or pc.get("temperatures") or []
    fans = pc.get("fans") or []
    psus = pc.get("psus") or []
    pwr = _measure_power_provenance(1.0, inventory=inventory)
    pol = profile.get("safety_policies") or {}

    over_thresh: list[str] = []
    missing_limits: list[str] = []
    for t in temps:
        val = valid_temp(t.get("temp_c"))
        if val is None:
            continue
        cat = t.get("category") or classify_sensor(t.get("chip"), t.get("label"))
        lim, src = sensor_limit(t, cat, pol)
        if lim is not None:
            if val >= lim:
                over_thresh.append(f"{t.get('label')}: {val}C >= {lim}C ({src})")
        else:
            missing_limits.append(f"{t.get('label')} ({cat})")

    failed_psus = [
        p.get("name") for p in psus
        if str(p.get("health") or p.get("status") or "").lower() in ("critical", "failed", "fault", "absent", "ac lost")
    ]
    failed_fans = [
        f.get("label") for f in fans
        if str(f.get("health") or f.get("status") or "").lower() in ("critical", "failed", "fault", "non-recoverable")
    ]
    limitations = list(pwr.get("limitations") or [])
    if not temps:
        limitations.append("No hardware temperature sensors available in current environment.")
    if not psus:
        limitations.append("PSU telemetry unavailable locally (configure Redfish/IPMI for PSU redundancy verification).")
    if missing_limits:
        limitations.append(f"Sensors without critical/validated limits: {', '.join(missing_limits[:4])}")

    return {
        "temperature_count": len(temps),
        "max_temp_c": sample.get("max_temp_c"),
        "temperatures": temps[:20],
        "fan_count": len(fans),
        "psu_count": len(psus),
        "psus": psus,
        "total_system_power_watts": pwr["total_system_power_watts"],
        "cpu_package_power_watts": pwr["cpu_package_power_watts"],
        "dram_power_watts": pwr["dram_power_watts"],
        "platform_power_watts": pwr["platform_power_watts"],
        "power_scope": pwr["power_scope"],
        "power_measurements": pwr["power_measurements"],
        "over_threshold": over_thresh,
        "failed_psus": failed_psus,
        "failed_fans": failed_fans,
        "limitations": limitations,
        "_stdout_log": (
            f"Temps={len(temps)} Max={sample.get('max_temp_c')}C | Fans={len(fans)} | PSUs={len(psus)} | "
            f"SysPower={pwr['total_system_power_watts']}W | CpuPkgPower={pwr['cpu_package_power_watts']}W ({pwr['power_scope']})\n"
        ),
    }


def _load_telemetry_window_stats(evidence_dir: Path | None, run_state: Any) -> dict[str, Any]:
    """Summarize active-load telemetry captured during completed cpu_stress/system_burnin workloads."""
    import json
    if run_state is None or not getattr(run_state, "results", None):
        return {}
    completed_sources: list[str] = []
    windows: list[tuple[str, str]] = []
    for tid in ("cpu_stress", "system_burnin"):
        tr = run_state.results.get(tid)
        if tr is not None and getattr(tr, "execution_status", None) is not None:
            status_val = getattr(tr.execution_status, "value", str(tr.execution_status))
            end_iso = getattr(tr, "ended_at", None) or getattr(tr, "completed_at", None)
            if status_val == "completed" and tr.started_at and end_iso:
                completed_sources.append(tid)
                windows.append((tr.started_at, end_iso))
    if not completed_sources:
        return {}

    samples: list[dict[str, Any]] = []
    if evidence_dir is not None:
        for cand in (evidence_dir.parent.parent / "telemetry" / "metrics.jsonl", evidence_dir.parent / "telemetry" / "metrics.jsonl"):
            if cand.is_file():
                try:
                    for line in cand.read_text(encoding="utf-8", errors="replace").splitlines():
                        if line.strip():
                            samples.append(json.loads(line))
                except Exception:
                    samples = []
                break
    active_samples = [
        s for s in samples
        if s.get("timestamp") and any(s_iso <= str(s["timestamp"]) <= e_iso for s_iso, e_iso in windows)
    ]
    temps = [float(s["max_temp_c"]) for s in active_samples if s.get("max_temp_c") is not None]
    thrs = [int(s["thermal_throttle_events"]) for s in active_samples if s.get("thermal_throttle_events") is not None]
    utils = [float(s["cpu_util_pct"]) for s in active_samples if s.get("cpu_util_pct") is not None]
    base_res = run_state.results.get("power_cooling_baseline")
    base_metrics = getattr(base_res, "metrics", None) or {}
    base_health = getattr(run_state, "baseline_health", None) or {}
    base_thr = base_health.get("thermal_throttle_events")
    if base_thr is None and thrs:
        base_thr = min(thrs)
    return {
        "source_workloads": completed_sources,
        "active_sample_count": len(active_samples),
        "peak_temp_c": max(temps) if temps else None,
        "max_throttle_events": max(thrs) if thrs else None,
        "min_throttle_events": min(thrs) if thrs else None,
        "baseline_throttle_events": base_thr,
        "avg_cpu_util_pct": round(sum(utils) / len(utils), 1) if utils else None,
        "baseline_max_temp_c": base_metrics.get("max_temp_c"),
        "baseline_power_scope": base_metrics.get("power_scope"),
        "baseline_total_system_watts": base_metrics.get("total_system_power_watts"),
        "baseline_cpu_package_watts": base_metrics.get("cpu_package_power_watts"),
        "baseline_dram_watts": base_metrics.get("dram_power_watts"),
        "baseline_platform_watts": base_metrics.get("platform_power_watts"),
        "baseline_power_measurements": base_metrics.get("power_measurements") or [],
    }


def _run_power_load_check(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any] | None = None,
                          evidence_dir: Path | None = None, guard: Any = None, run_state: Any = None, **_: Any) -> dict[str, Any]:
    from app.modules import REGISTRY
    rc = run_config or {}
    params = (profile.get("tests") or {}).get("parameters") or {}
    dspec = resolve_test_duration(REGISTRY["power_cooling_load_check"], profile, rc)
    dur = dspec.seconds if dspec else 15
    reuse_enabled = bool(
        rc.get("reuse_workload_power_telemetry")
        if rc.get("reuse_workload_power_telemetry") is not None
        else params.get("reuse_workload_power_telemetry", False)
    )
    reused_stats = _load_telemetry_window_stats(evidence_dir, run_state) if reuse_enabled else {}

    # 1. Timestamped idle baseline before launching stress workload
    base_start_iso = now_iso()
    base_t0 = time.monotonic()
    idle_sample, prev_cpu = sample_telemetry()
    bmc_cfg = rc.get("_bmc_cfg")
    idle_pwr = _measure_power_provenance(min(2.0, max(1.0, dur * 0.25)), inventory=inventory, bmc_cfg=bmc_cfg, use_live_redfish=bool(bmc_cfg))
    base_dt = round(time.monotonic() - base_t0, 2)
    base_end_iso = now_iso()
    baseline_meas = {
        "started_at": base_start_iso,
        "ended_at": base_end_iso,
        "sampling_duration_s": base_dt,
        "sample_count": 1 if idle_pwr.get("power_scope") != "unavailable" else 0,
        "power_scope": idle_pwr.get("power_scope"),
        "cpu_package_avg_watts": idle_pwr.get("cpu_package_power_watts"),
        "cpu_package_peak_watts": idle_pwr.get("cpu_package_power_watts"),
        "dram_avg_watts": idle_pwr.get("dram_power_watts"),
        "platform_avg_watts": idle_pwr.get("platform_power_watts"),
        "total_system_avg_watts": idle_pwr.get("total_system_power_watts"),
        "total_system_peak_watts": idle_pwr.get("total_system_power_watts"),
    }

    reused_workload_telemetry = False
    eff_stress_dur = dur
    if reused_stats and reused_stats.get("peak_temp_c") is not None and (
        reused_stats.get("baseline_throttle_events") is not None or idle_sample.get("thermal_throttle_events") is not None
    ):
        reused_workload_telemetry = True
        if reused_stats.get("baseline_power_scope") not in (None, "unavailable"):
            baseline_meas["power_scope"] = reused_stats.get("baseline_power_scope")
            baseline_meas["total_system_avg_watts"] = reused_stats.get("baseline_total_system_watts")
            baseline_meas["total_system_peak_watts"] = reused_stats.get("baseline_total_system_watts")
            baseline_meas["cpu_package_avg_watts"] = reused_stats.get("baseline_cpu_package_watts")
            baseline_meas["cpu_package_peak_watts"] = reused_stats.get("baseline_cpu_package_watts")
            baseline_meas["dram_avg_watts"] = reused_stats.get("baseline_dram_watts")
            baseline_meas["platform_avg_watts"] = reused_stats.get("baseline_platform_watts")
            baseline_meas["sample_count"] = max(1, int(baseline_meas.get("sample_count") or 0))
            if not idle_pwr.get("power_measurements") and reused_stats.get("baseline_power_measurements"):
                idle_pwr["power_measurements"] = reused_stats["baseline_power_measurements"]
        eff_idle_scope = baseline_meas.get("power_scope") or idle_pwr.get("power_scope") or "unavailable"
        if eff_idle_scope == "unavailable":
            eff_stress_dur = 0
        else:
            # Sensors exist: run a compact 15s active burst for sustained RAPL + Redfish power provenance while reusing
            # the full peak thermal/throttle window from cpu_stress/system_burnin.
            eff_stress_dur = min(dur, 15)

    eff_idle_temp = (
        reused_stats.get("baseline_max_temp_c")
        if (reused_workload_telemetry and reused_stats.get("baseline_max_temp_c") is not None)
        else idle_sample.get("max_temp_c")
    )
    load_sample = idle_sample
    peak_temp = reused_stats.get("peak_temp_c") if reused_workload_telemetry else idle_sample.get("max_temp_c")
    if idle_sample.get("max_temp_c") is not None and (peak_temp is None or idle_sample["max_temp_c"] > peak_temp):
        peak_temp = idle_sample["max_temp_c"]
    stop_flag = (evidence_dir.parent.parent / "stop.request") if evidence_dir else None
    stress_executed = bool(reused_workload_telemetry)

    pkg_samples: list[float] = []
    dram_samples: list[float] = []
    plat_samples: list[float] = []
    sys_samples: list[float] = []
    util_samples: list[float] = []
    last_load_meas: list[dict[str, Any]] = []
    load_start_iso: str | None = None
    load_end_iso: str | None = None
    load_t0: float | None = None
    load_t1: float | None = None

    def _check_live() -> None:
        if stop_flag and stop_flag.exists():
            raise RunInterruptedError("Power load check stopped early by operator.")
        if guard is not None:
            st, why = guard.check()
            if st == "stop":
                raise RunInterruptedError(why)
            if st == "abort":
                raise SafetyAbortError(why)

    if eff_stress_dur > 0 and which("stress-ng"):
        logical_cpus = int(((inventory.get("cpu") or {}).get("logical_cpus")) or os.cpu_count() or 2)
        pol = profile.get("safety_policies") or {}
        max_unapproved = int(pol.get("max_cpu_stress_load_without_extended_approval", 75))
        cpu_load_pct = int(rc.get("power_load_cpu_pct") or params.get("power_load_cpu_pct") or max_unapproved)
        if not rc.get("allow_extended_stability"):
            cpu_load_pct = min(cpu_load_pct, max_unapproved)
        if rc.get("software_validation_mode"):
            cpus = max(1, min(logical_cpus, 4))
            cpu_load_pct = min(cpu_load_pct, 50)
        else:
            cpus = max(1, logical_cpus)
        cmd = [which("stress-ng") or "stress-ng", "--cpu", str(cpus), "--cpu-load", str(cpu_load_pct), "--timeout", f"{eff_stress_dur}s", "--quiet"]
        proc = guard.spawn(cmd, subprocess.DEVNULL, subprocess.DEVNULL, name="power_load") if guard is not None else subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + compute_process_timeout(eff_stress_dur, min_overhead_s=30)
            # Short settle wait while verifying process remains alive
            settle_end = time.monotonic() + min(1.5, max(0.25, eff_stress_dur * 0.15))
            while proc.poll() is None and time.monotonic() < settle_end:
                _check_live()
                time.sleep(min(0.25, max(0.05, settle_end - time.monotonic())))

            load_start_iso = now_iso()
            load_t0 = time.monotonic()
            last_bmc_poll = 0.0
            while proc.poll() is None:
                _check_live()
                if time.monotonic() > deadline:
                    terminate_process_group(proc, grace_s=3.0)
                    raise RuntimeError("Power load check timed out.")

                cur_s, prev_cpu = sample_telemetry(prev_cpu)
                if cur_s.get("max_temp_c") is not None:
                    peak_temp = cur_s["max_temp_c"] if peak_temp is None else max(peak_temp, cur_s["max_temp_c"])
                if isinstance(cur_s.get("cpu_util_pct"), (int, float)):
                    util_samples.append(float(cur_s["cpu_util_pct"]))
                load_sample = cur_s

                # Measure RAPL energy delta STRICTLY while stress-ng is alive (discard if it exits mid-interval)
                d0 = _read_rapl_domains_uj()
                t_a = time.monotonic()
                step_end = t_a + 1.0
                while proc.poll() is None and time.monotonic() < step_end:
                    _check_live()
                    time.sleep(min(0.25, max(0.05, step_end - time.monotonic())))
                if proc.poll() is not None:
                    break
                d1 = _read_rapl_domains_uj()
                t_b = time.monotonic()
                if d0 and d1 and (t_b - t_a) >= 0.2:
                    rapl = _compute_rapl_interval_watts(d0, d1, t_b - t_a)
                    if rapl["cpu_package_watts"] is not None:
                        pkg_samples.append(rapl["cpu_package_watts"])
                    if rapl["dram_watts"] is not None:
                        dram_samples.append(rapl["dram_watts"])
                    if rapl["platform_watts"] is not None:
                        plat_samples.append(rapl["platform_watts"])
                    if rapl["measurements"]:
                        last_load_meas = rapl["measurements"]
                else:
                    time.sleep(0.25)

                if (time.monotonic() - last_bmc_poll) >= 3.0 and proc.poll() is None:
                    last_bmc_poll = time.monotonic()
                    sys_w, _, bmc_m = _sample_bmc_power(inventory, bmc_cfg=bmc_cfg, use_live_redfish=True)
                    if sys_w is not None and proc.poll() is None:
                        sys_samples.append(sys_w)
                        last_load_meas = [*last_load_meas, *bmc_m]

                load_t1 = time.monotonic()
                load_end_iso = now_iso()

            stress_executed = (proc.returncode == 0)
            if proc.returncode != 0:
                raise RuntimeError(f"stress-ng exited with code {proc.returncode}")
        finally:
            terminate_process_group(proc, grace_s=2.0)
            if guard is not None:
                guard.reap()
        end_s, _ = sample_telemetry(prev_cpu)
        if end_s.get("max_temp_c") is not None:
            peak_temp = end_s["max_temp_c"] if peak_temp is None else max(peak_temp, end_s["max_temp_c"])
        load_sample = end_s
    elif not reused_workload_telemetry:
        end_t = time.monotonic() + dur
        while time.monotonic() < end_t:
            _check_live()
            time.sleep(min(0.5, max(0.05, end_t - time.monotonic())))
        load_sample, _ = sample_telemetry(prev_cpu)

    load_pkg_avg = round(sum(pkg_samples) / len(pkg_samples), 2) if pkg_samples else None
    load_pkg_peak = round(max(pkg_samples), 2) if pkg_samples else None
    load_dram_avg = round(sum(dram_samples) / len(dram_samples), 2) if dram_samples else None
    load_plat_avg = round(sum(plat_samples) / len(plat_samples), 2) if plat_samples else None
    load_sys_avg = round(sum(sys_samples) / len(sys_samples), 2) if sys_samples else None
    load_sys_peak = round(max(sys_samples), 2) if sys_samples else None

    eff_scope = (
        "total_system_and_cpu" if ((load_sys_avg is not None or idle_pwr.get("total_system_power_watts") is not None)
                                   and (load_pkg_avg is not None or idle_pwr.get("cpu_package_power_watts") is not None))
        else ("total_system_power" if (load_sys_avg is not None or idle_pwr.get("total_system_power_watts") is not None)
              else ("cpu_package_power_only" if (load_pkg_avg is not None or idle_pwr.get("cpu_package_power_watts") is not None)
                    else "unavailable"))
    )
    sustained_meas = {
        "started_at": load_start_iso,
        "ended_at": load_end_iso,
        "sampling_duration_s": round((load_t1 - load_t0), 2) if (load_t0 is not None and load_t1 is not None) else 0.0,
        "sample_count": max(len(pkg_samples), len(sys_samples)),
        "measured_during_active_load": bool(pkg_samples or sys_samples),
        "power_scope": eff_scope,
        "avg_cpu_util_pct": round(sum(util_samples) / len(util_samples), 1) if util_samples else None,
        "cpu_package_avg_watts": load_pkg_avg,
        "cpu_package_peak_watts": load_pkg_peak,
        "dram_avg_watts": load_dram_avg,
        "platform_avg_watts": load_plat_avg,
        "total_system_avg_watts": load_sys_avg,
        "total_system_peak_watts": load_sys_peak,
    }
    lims = list(idle_pwr.get("limitations") or [])
    if stress_executed and eff_scope != "unavailable" and sustained_meas["sample_count"] == 0:
        lims.append("Power sensor present, but no active-load sample completed before workload termination.")

    if reused_workload_telemetry:
        base_thr = reused_stats.get("baseline_throttle_events")
        if base_thr is None:
            base_thr = idle_sample.get("thermal_throttle_events")
        cand_thr = [v for v in (load_sample.get("thermal_throttle_events"), reused_stats.get("max_throttle_events")) if v is not None]
        load_thr = max(int(v) for v in cand_thr) if cand_thr else None
    else:
        base_thr = idle_sample.get("thermal_throttle_events")
        load_thr = load_sample.get("thermal_throttle_events")
    new_thr = (load_thr - int(base_thr)) if (base_thr is not None and load_thr is not None) else load_thr

    return {
        "duration_s": dur,
        "stress_executed": stress_executed,
        "reused_workload_telemetry": reused_workload_telemetry,
        "source_workloads": reused_stats.get("source_workloads", []) if reused_workload_telemetry else [],
        "idle_max_temp_c": eff_idle_temp,
        "load_max_temp_c": peak_temp if peak_temp is not None else load_sample.get("max_temp_c"),
        "idle_total_system_watts": baseline_meas["total_system_avg_watts"],
        "load_total_system_watts": load_sys_avg,
        "load_total_system_peak_watts": load_sys_peak,
        "idle_cpu_package_watts": baseline_meas["cpu_package_avg_watts"],
        "load_cpu_package_watts": load_pkg_avg,
        "load_cpu_package_peak_watts": load_pkg_peak,
        "baseline_measurement": baseline_meas,
        "sustained_load_measurement": sustained_meas,
        "power_scope": eff_scope,
        "power_measurements": last_load_meas or idle_pwr.get("power_measurements", []),
        "throttle_events": load_thr,
        "new_throttle_events": new_thr,
        "limitations": lims,
        "_stdout_log": (
            f"Duration={dur}s | Stress={stress_executed} | ActiveLoadSamples={sustained_meas['sample_count']} | "
            f"Idle={eff_idle_temp}C -> Peak={peak_temp}C | "
            f"SysPower={baseline_meas['total_system_avg_watts']}W->{load_sys_avg}W (peak={load_sys_peak}W) | "
            f"CpuPkgPower={baseline_meas['cpu_package_avg_watts']}W->{load_pkg_avg}W (peak={load_pkg_peak}W) | "
            f"NewThrottles={new_thr}\n"
        ),
    }


def _eval_power(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    bad = (res.metrics.get("over_threshold") or []) + (res.metrics.get("failed_psus") or []) + (res.metrics.get("failed_fans") or [])
    if bad:
        return AcceptanceStatus.FAIL, bad
    if not res.metrics.get("temperature_count") and not res.metrics.get("fan_count") and not res.metrics.get("psu_count"):
        return AcceptanceStatus.NOT_EVALUATED, ["No thermal, fan, or PSU telemetry readable."]
    if res.metrics.get("limitations"):
        return AcceptanceStatus.REVIEW_REQUIRED, res.metrics["limitations"]
    return AcceptanceStatus.PASS, ["All reported thermal, fan, and PSU telemetry within hardware thresholds."]


def _eval_power_load(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics or {}
    new_thr = m.get("new_throttle_events")
    if new_thr is not None and int(new_thr) > 0:
        return AcceptanceStatus.FAIL, [f"Thermal throttling occurred under load (+{new_thr} event(s))."]
    if not m.get("stress_executed"):
        return AcceptanceStatus.REVIEW_REQUIRED, ["Passive observation only (stress-ng did not execute); load thermal behavior not verified."]
    if m.get("load_max_temp_c") is None:
        return AcceptanceStatus.REVIEW_REQUIRED, ["Temperature telemetry unavailable during load check."]
    if new_thr is None:
        return AcceptanceStatus.REVIEW_REQUIRED, [f"Load peak temp {m.get('load_max_temp_c')}C recorded; kernel throttle counter unavailable."]
    smeas = m.get("sustained_load_measurement") or {}
    if m.get("power_scope") not in (None, "unavailable") and not smeas.get("measured_during_active_load"):
        return AcceptanceStatus.REVIEW_REQUIRED, ["Power sensors present but sustained-load power samples were not captured during active load."]
    return AcceptanceStatus.PASS, [f"Load thermal & power check completed without throttling (peak={m.get('load_max_temp_c')}C)."]


def _build_power_load_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["power_cooling_load_check"], profile, run_config)
    assert dspec is not None
    return CommandPlan(
        internal_fn=_run_power_load_check,
        timeout_s=compute_process_timeout(dspec.seconds, min_overhead_s=60),
        target="power_cooling",
        configured_duration=dspec.to_dict(),
        parameters={"duration_s": dspec.seconds, "configured_duration": dspec.to_dict()},
    )


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="power_cooling_baseline",
            name="Power, Thermal & Cooling Baseline",
            category="power",
            description="Inspect CPU/chassis/drive temperatures against hardware limits, fans, PSUs, and idle power.",
            optional_tools=("sensors", "ipmitool"),
            risk_level="low",
            estimated_duration_s=10,
            native_control_label="Sensor scan",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_power_baseline, target="power_cooling"),
            evaluate_acceptance=_eval_power,
        ),
        TestSpec(
            test_id="power_cooling_load_check",
            name="Thermal & Power Behavior Under Load",
            category="power",
            description="Observe configured-duration load temperatures, throttling, and power draw vs idle baseline.",
            optional_tools=("stress-ng", "sensors", "ipmitool"),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=15,
            min_duration_s=5,
            max_duration_s=3600,
            duration_param_key="power_load_duration_s",
            duration_presets=_POWER_LOAD_PRESETS,
            estimated_duration_s=15,
            build_plan=_build_power_load_plan,
            evaluate_acceptance=_eval_power_load,
        ),
    ]

