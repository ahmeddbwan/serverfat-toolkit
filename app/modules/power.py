"""Power and cooling monitoring module using hardware sensors, IPMI, RAPL, and optional Redfish."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_ipmitool_sdr
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, CommandPlan, RunInterruptedError, TestResult, TestSpec
from app.monitoring.collector import sample_telemetry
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

    over_thresh: list[str] = []
    for t in temps:
        val = t.get("temp_c")
        crit = t.get("crit_c") or t.get("max_c")
        if val is not None and crit is not None and float(val) >= float(crit):
            over_thresh.append(f"{t.get('label')}: {val}C >= hardware threshold {crit}C")

    failed_psus = [
        p.get("name") for p in psus
        if str(p.get("health") or p.get("status") or "").lower() in ("critical", "failed", "fault", "absent")
    ]
    limitations = []
    if not temps:
        limitations.append("No hardware temperature sensors available in current environment.")
    if not psus:
        limitations.append("PSU telemetry unavailable locally (configure Redfish/IPMI for PSU redundancy verification).")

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
        "limitations": limitations,
        "_stdout_log": f"Temps={len(temps)} Max={sample.get('max_temp_c')}C | Fans={len(fans)} | PSUs={len(psus)} | Idle={idle_watts}W\n",
    }


def _run_power_load_check(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any] | None = None,
                          evidence_dir: Path | None = None, **_: Any) -> dict[str, Any]:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["power_cooling_load_check"], profile, run_config or {})
    dur = dspec.seconds if dspec else 15

    idle_sample, prev_cpu = sample_telemetry()
    idle_w = _measure_power_watts(1.0)
    load_w = None
    load_sample = idle_sample
    stop_flag = (evidence_dir.parent.parent / "stop.request") if evidence_dir else None

    if which("stress-ng"):
        cpus = max(1, min(os.cpu_count() or 2, 16))
        proc = subprocess.Popen(
            [which("stress-ng") or "stress-ng", "--cpu", str(cpus), "--timeout", f"{dur}s", "--quiet"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + compute_process_timeout(dur, min_overhead_s=30)
            while proc.poll() is None:
                if stop_flag and stop_flag.exists():
                    terminate_process_group(proc, grace_s=3.0)
                    raise RunInterruptedError("Power load check stopped early by operator.")
                if time.monotonic() > deadline:
                    terminate_process_group(proc, grace_s=3.0)
                    break
                time.sleep(0.5)
        finally:
            terminate_process_group(proc, grace_s=2.0)
        load_sample, _ = sample_telemetry(prev_cpu)
        load_w = _measure_power_watts(1.0)
    else:
        # Pure passive thermal/power monitoring window if stress-ng is unavailable
        end_t = time.monotonic() + dur
        while time.monotonic() < end_t:
            if stop_flag and stop_flag.exists():
                raise RunInterruptedError("Power load check stopped early by operator.")
            time.sleep(min(0.5, max(0.05, end_t - time.monotonic())))
        load_sample, _ = sample_telemetry(prev_cpu)

    return {
        "duration_s": dur,
        "idle_max_temp_c": idle_sample.get("max_temp_c"),
        "load_max_temp_c": load_sample.get("max_temp_c"),
        "idle_watts": idle_w,
        "load_watts": load_w,
        "throttle_events": load_sample.get("thermal_throttle_events"),
        "_stdout_log": f"Duration={dur}s | Idle={idle_sample.get('max_temp_c')}C ({idle_w}W) -> Load={load_sample.get('max_temp_c')}C ({load_w}W)\n",
    }


def _eval_power(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("over_threshold") or res.metrics.get("failed_psus"):
        return AcceptanceStatus.FAIL, (res.metrics.get("over_threshold") or []) + (res.metrics.get("failed_psus") or [])
    if res.metrics.get("limitations"):
        return AcceptanceStatus.REVIEW_REQUIRED, res.metrics["limitations"]
    return AcceptanceStatus.PASS, ["All reported thermal, fan, and PSU telemetry within hardware thresholds."]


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
            evaluate_acceptance=lambda res, *_: (
                (AcceptanceStatus.PASS, ["Load thermal & power check completed without throttling."])
                if (res.metrics.get("throttle_events") or 0) == 0
                else (AcceptanceStatus.REVIEW_REQUIRED, [f"Thermal throttle events={res.metrics.get('throttle_events')}"])
            ),
        ),
    ]

