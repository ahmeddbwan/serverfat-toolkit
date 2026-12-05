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
from app.util import capture, read_text, terminate_process_group, which

_POWER_LOAD_PRESETS = (("15s", 15, "seconds"), ("1m", 1, "minutes"), ("5m", 5, "minutes"), ("15m", 15, "minutes"))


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


def _measure_power_provenance(sample_s: float = 1.5, inventory: dict[str, Any] | None = None) -> dict[str, Any]:
    """Collect power measurements with explicit scope/source provenance.

    Never labels Intel RAPL CPU package power as total system power.
    """
    measurements: list[dict[str, Any]] = []
    d0 = _read_rapl_domains_uj()
    if d0:
        time.sleep(sample_s)
        d1 = _read_rapl_domains_uj()
        pkg_total = 0.0
        has_pkg = False
        dram_total = 0.0
        has_dram = False
        plat_w = None
        for key, (scope, e0, mx) in d0.items():
            if key not in d1:
                continue
            _, e1, _ = d1[key]
            diff = (e1 - e0) if e1 >= e0 else ((mx - e0 + e1) if mx else -1)
            if diff < 0:
                continue
            watts = round(diff / (sample_s * 1_000_000.0), 2)
            measurements.append({
                "sensor": key.split(":", 1)[1],
                "scope": scope,
                "watts": watts,
                "unit": "W",
                "source": "linux_rapl_powercap",
                "method": f"energy_uj delta over {sample_s}s",
            })
            if scope == "cpu_package_power":
                pkg_total += watts
                has_pkg = True
            elif scope == "dram_power":
                dram_total += watts
                has_dram = True
            elif scope == "platform_power":
                plat_w = watts
    else:
        has_pkg = has_dram = False
        pkg_total = dram_total = 0.0
        plat_w = None

    total_sys_w: float | None = None
    total_src: str | None = None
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

    pkg_w = round(pkg_total, 2) if has_pkg else None
    dram_w = round(dram_total, 2) if has_dram else None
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


def _run_power_load_check(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any] | None = None,
                          evidence_dir: Path | None = None, guard: Any = None, **_: Any) -> dict[str, Any]:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["power_cooling_load_check"], profile, run_config or {})
    dur = dspec.seconds if dspec else 15

    idle_sample, prev_cpu = sample_telemetry()
    idle_pwr = _measure_power_provenance(1.0, inventory=inventory)
    load_pwr: dict[str, Any] = {}
    load_sample = idle_sample
    peak_temp = idle_sample.get("max_temp_c")
    stop_flag = (evidence_dir.parent.parent / "stop.request") if evidence_dir else None
    stress_executed = False

    def _check_live() -> None:
        if stop_flag and stop_flag.exists():
            raise RunInterruptedError("Power load check stopped early by operator.")
        if guard is not None:
            st, why = guard.check()
            if st == "stop":
                raise RunInterruptedError(why)
            if st == "abort":
                raise SafetyAbortError(why)

    if which("stress-ng"):
        cpus = max(1, min(os.cpu_count() or 2, 16))
        cmd = [which("stress-ng") or "stress-ng", "--cpu", str(cpus), "--timeout", f"{dur}s", "--quiet"]
        proc = guard.spawn(cmd, subprocess.DEVNULL, subprocess.DEVNULL, name="power_load") if guard is not None else subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
        )
        try:
            deadline = time.monotonic() + compute_process_timeout(dur, min_overhead_s=30)
            while proc.poll() is None:
                _check_live()
                if time.monotonic() > deadline:
                    terminate_process_group(proc, grace_s=3.0)
                    raise RuntimeError("Power load check timed out.")
                cur_s, prev_cpu = sample_telemetry(prev_cpu)
                if cur_s.get("max_temp_c") is not None:
                    peak_temp = cur_s["max_temp_c"] if peak_temp is None else max(peak_temp, cur_s["max_temp_c"])
                time.sleep(0.5)
            stress_executed = (proc.returncode == 0)
            if proc.returncode != 0:
                raise RuntimeError(f"stress-ng exited with code {proc.returncode}")
        finally:
            terminate_process_group(proc, grace_s=2.0)
            if guard is not None:
                guard.reap()
        load_sample, _ = sample_telemetry(prev_cpu)
        if load_sample.get("max_temp_c") is not None:
            peak_temp = load_sample["max_temp_c"] if peak_temp is None else max(peak_temp, load_sample["max_temp_c"])
        load_pwr = _measure_power_provenance(1.0, inventory=inventory)
    else:
        end_t = time.monotonic() + dur
        while time.monotonic() < end_t:
            _check_live()
            time.sleep(min(0.5, max(0.05, end_t - time.monotonic())))
        load_sample, _ = sample_telemetry(prev_cpu)

    idle_thr = idle_sample.get("thermal_throttle_events")
    load_thr = load_sample.get("thermal_throttle_events")
    new_thr = (load_thr - idle_thr) if (idle_thr is not None and load_thr is not None) else load_thr

    return {
        "duration_s": dur,
        "stress_executed": stress_executed,
        "idle_max_temp_c": idle_sample.get("max_temp_c"),
        "load_max_temp_c": peak_temp if peak_temp is not None else load_sample.get("max_temp_c"),
        "idle_total_system_watts": idle_pwr.get("total_system_power_watts"),
        "load_total_system_watts": load_pwr.get("total_system_power_watts"),
        "idle_cpu_package_watts": idle_pwr.get("cpu_package_power_watts"),
        "load_cpu_package_watts": load_pwr.get("cpu_package_power_watts"),
        "power_scope": (load_pwr or idle_pwr).get("power_scope"),
        "power_measurements": (load_pwr or idle_pwr).get("power_measurements", []),
        "throttle_events": load_thr,
        "new_throttle_events": new_thr,
        "limitations": (load_pwr or idle_pwr).get("limitations", []),
        "_stdout_log": (
            f"Duration={dur}s | Stress={stress_executed} | Idle={idle_sample.get('max_temp_c')}C -> Peak={peak_temp}C | "
            f"SysPower={idle_pwr.get('total_system_power_watts')}W->{load_pwr.get('total_system_power_watts')}W | "
            f"CpuPkgPower={idle_pwr.get('cpu_package_power_watts')}W->{load_pwr.get('cpu_package_power_watts')}W | "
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

