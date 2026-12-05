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


def _read_rapl_uj() -> int | None:
    p = Path("/sys/class/powercap/intel-rapl:0/energy_uj")
    if p.is_file():
        try:
            return int(read_text(p).strip())
        except ValueError:
            return None
    return None


def _measure_power_watts(sample_s: float = 2.0) -> float | None:
    e0 = _read_rapl_uj()
    if e0 is not None:
        time.sleep(sample_s)
        e1 = _read_rapl_uj()
        if e1 is not None and e1 >= e0:
            return round((e1 - e0) / (sample_s * 1_000_000.0), 1)
    if which("ipmitool"):
        sdr = capture(["ipmitool", "sdr", "list"], timeout=10)
        if sdr.ok:
            pw = parse_ipmitool_sdr(sdr.stdout).get("power") or []
            if pw:
                return pw[0].get("watts")
    return None


def _run_power_baseline(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    sample, _ = sample_telemetry()
    pc = inventory.get("power_cooling") or {}
    temps = sample.get("temperatures") or pc.get("temperatures") or []
    fans = pc.get("fans") or []
    psus = pc.get("psus") or []
    idle_watts = pc.get("power_watts") or _measure_power_watts(1.0)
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
    limitations = []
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
        "idle_power_watts": idle_watts,
        "over_threshold": over_thresh,
        "failed_psus": failed_psus,
        "failed_fans": failed_fans,
        "limitations": limitations,
        "_stdout_log": f"Temps={len(temps)} Max={sample.get('max_temp_c')}C | Fans={len(fans)} | PSUs={len(psus)} | Idle={idle_watts}W\n",
    }


def _run_power_load_check(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any] | None = None,
                          evidence_dir: Path | None = None, guard: Any = None, **_: Any) -> dict[str, Any]:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["power_cooling_load_check"], profile, run_config or {})
    dur = dspec.seconds if dspec else 15

    idle_sample, prev_cpu = sample_telemetry()
    idle_w = _measure_power_watts(1.0)
    load_w = None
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
        load_w = _measure_power_watts(1.0)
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
        "idle_watts": idle_w,
        "load_watts": load_w,
        "throttle_events": load_thr,
        "new_throttle_events": new_thr,
        "_stdout_log": f"Duration={dur}s | Stress={stress_executed} | Idle={idle_sample.get('max_temp_c')}C ({idle_w}W) -> Peak={peak_temp}C ({load_w}W) | NewThrottles={new_thr}\n",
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

