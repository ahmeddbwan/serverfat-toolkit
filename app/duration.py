"""Unified duration validation, normalization, timeout sizing, and estimation."""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from app.models import PreconditionResult, TestSpec

DURATION_UNITS: tuple[str, ...] = ("seconds", "minutes", "hours")
_UNIT_MULTIPLIERS: dict[str, int] = {
    "seconds": 1,
    "second": 1,
    "sec": 1,
    "secs": 1,
    "s": 1,
    "minutes": 60,
    "minute": 60,
    "min": 60,
    "mins": 60,
    "m": 60,
    "hours": 3600,
    "hour": 3600,
    "hr": 3600,
    "hrs": 3600,
    "h": 3600,
}
_CANONICAL_UNIT: dict[str, str] = {
    "seconds": "seconds",
    "second": "seconds",
    "sec": "seconds",
    "secs": "seconds",
    "s": "seconds",
    "minutes": "minutes",
    "minute": "minutes",
    "min": "minutes",
    "mins": "minutes",
    "m": "minutes",
    "hours": "hours",
    "hour": "hours",
    "hr": "hours",
    "hrs": "hours",
    "h": "hours",
}


def normalize_unit(unit: str | None) -> str | None:
    if not unit:
        return None
    return _CANONICAL_UNIT.get(str(unit).strip().lower())


def format_duration_human(seconds: int | float | None) -> str:
    if seconds is None:
        return "-"
    s_int = int(round(max(0, float(seconds))))
    if s_int < 60:
        return f"{s_int}s"
    h, rem = divmod(s_int, 3600)
    m, sec = divmod(rem, 60)
    parts: list[str] = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    if sec:
        parts.append(f"{sec}s")
    return " ".join(parts) or "0s"


@dataclass
class DurationSpec:
    value: float
    unit: str
    seconds: int
    source: str = "profile_default"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DurationSpec":
        unit = normalize_unit(str(d.get("unit", "seconds"))) or "seconds"
        val = float(d["value"])
        secs = int(d["seconds"])
        return cls(
            value=val,
            unit=unit,
            seconds=secs,
            source=str(d.get("source", "custom_override")),
        )

    def display(self) -> str:
        val_txt = str(int(self.value)) if float(self.value).is_integer() else f"{self.value:g}"
        short = {"seconds": "s", "minutes": "m", "hours": "h"}.get(self.unit, self.unit)
        if self.unit == "seconds":
            return f"{val_txt}s"
        return f"{val_txt}{short} ({self.seconds}s)"


def parse_duration_input(
    raw_value: str | int | float,
    unit: str = "seconds",
    source: str = "custom_override",
) -> tuple[bool, str, DurationSpec | None]:
    """Parse and normalize a numeric duration + unit into integer seconds."""
    canon_unit = normalize_unit(unit)
    if not canon_unit:
        return False, f"Unsupported time unit '{unit}'. Choose seconds, minutes, or hours.", None

    if raw_value is None or (isinstance(raw_value, str) and not raw_value.strip()):
        return False, "Duration value is required.", None
    if isinstance(raw_value, bool):
        return False, "Duration value must be a positive number.", None

    try:
        val = float(str(raw_value).strip()) if isinstance(raw_value, str) else float(raw_value)
    except ValueError:
        return False, f"Invalid numeric duration '{raw_value}'.", None

    if not math.isfinite(val) or val <= 0:
        return False, "Duration must be greater than zero.", None

    mult = _UNIT_MULTIPLIERS[canon_unit]
    secs = int(round(val * mult))
    if secs < 1:
        return False, "Normalized duration must be at least 1 second.", None

    clean_val: float = float(int(val)) if val.is_integer() else val
    return True, "", DurationSpec(value=clean_val, unit=canon_unit, seconds=secs, source=source)


def parse_duration_token(token: str, source: str = "cli_override") -> tuple[bool, str, DurationSpec | None]:
    """Parse compact CLI strings such as '30s', '15m', '2h', or bare seconds '60'."""
    s = (token or "").strip()
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([A-Za-z]*)$", s)
    if not m:
        return False, f"Invalid duration format '{token}'. Expected e.g. 30s, 15m, or 2h.", None
    num_str, unit_str = m.group(1), m.group(2) or "seconds"
    return parse_duration_input(num_str, unit_str, source=source)


def validate_duration_for_test(
    spec: "TestSpec",
    raw_value: str | int | float,
    unit: str = "seconds",
    source: str = "custom_override",
) -> tuple[bool, str, DurationSpec | None]:
    """Validate a duration strictly against the target TestSpec's capabilities & bounds."""
    if not spec.supports_duration:
        return False, f"'{spec.name}' uses native completion/pass control rather than fixed duration.", None

    ok, msg, dspec = parse_duration_input(raw_value, unit, source=source)
    if not ok or dspec is None:
        return False, msg, None

    if dspec.seconds < spec.min_duration_s:
        return (
            False,
            f"Requested duration {dspec.display()} is below minimum supported {format_duration_human(spec.min_duration_s)} for '{spec.name}'.",
            None,
        )
    if dspec.seconds > spec.max_duration_s:
        return (
            False,
            f"Requested duration {dspec.display()} exceeds maximum supported {format_duration_human(spec.max_duration_s)} for '{spec.name}'.",
            None,
        )
    return True, "", dspec


def compute_process_timeout(workload_s: int, min_overhead_s: int = 120, max_overhead_s: int = 900) -> int:
    """Keep process timeout strictly separate from workload duration for setup/cleanup headroom."""
    overhead = max(min_overhead_s, min(max_overhead_s, int(round(workload_s * 0.10))))
    return max(1, int(workload_s) + overhead)


def _spec_from_seconds(seconds: int, source: str) -> DurationSpec:
    if seconds >= 3600 and seconds % 3600 == 0:
        return DurationSpec(value=float(seconds // 3600), unit="hours", seconds=seconds, source=source)
    if seconds >= 60 and seconds % 60 == 0:
        return DurationSpec(value=float(seconds // 60), unit="minutes", seconds=seconds, source=source)
    return DurationSpec(value=float(seconds), unit="seconds", seconds=seconds, source=source)


def resolve_test_duration(
    spec: "TestSpec",
    profile: dict[str, Any],
    run_config: dict[str, Any],
) -> DurationSpec | None:
    """Resolve effective DurationSpec for a test without silently clamping invalid overrides."""
    if not spec.supports_duration:
        return None

    overrides = (run_config or {}).get("test_durations") or {}
    if spec.test_id in overrides and overrides[spec.test_id] is not None:
        entry = overrides[spec.test_id]
        if isinstance(entry, dict):
            ok, msg, dspec = validate_duration_for_test(
                spec,
                entry.get("value", entry.get("seconds", "")),
                entry.get("unit", "seconds"),
                source=str(entry.get("source") or "custom_override"),
            )
        else:
            ok, msg, dspec = validate_duration_for_test(spec, entry, "seconds", source="custom_override")
        if not ok or dspec is None:
            raise ValueError(msg)
        return dspec

    key = spec.duration_param_key
    if key and (run_config or {}).get(key) is not None:
        raw_val = run_config[key]
        ok, msg, dspec = validate_duration_for_test(spec, raw_val, "seconds", source="run_config_override")
        if not ok or dspec is None:
            raise ValueError(msg)
        return dspec

    params = ((profile or {}).get("tests") or {}).get("parameters") or {}
    if key and params.get(key) is not None:
        secs = int(params[key])
        return _spec_from_seconds(secs, source="profile_default")

    return _spec_from_seconds(int(spec.default_duration_s), source="test_default")


def estimate_inspection_duration(
    test_ids: list[str],
    profile: dict[str, Any],
    run_config: dict[str, Any],
    registry: dict[str, "TestSpec"],
    readiness_map: dict[str, "PreconditionResult"] | None = None,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Per-test and total duration planning that distinguishes KNOWN from UNCERTAIN durations.

    kinds:  ``known``            - operator-controlled runtime (seconds/minutes/hours),
            ``completion_based`` - ends when the tool finishes (e.g. memtester); range from capacity x passes,
            ``estimate``         - fixed rough allowance for short checks (not a guarantee).
    ``total_selected_s`` keeps its historical meaning (sum of the best single figure per test; the HIGH end for
    completion-based tests) while ``total_low_s``/``total_high_s`` carry the realistic range.
    """
    from app.profiles import STORAGE_PERF_TEST_IDS, is_storage_performance_excluded

    per_test_s: dict[str, int] = {}
    per_range: dict[str, list[int]] = {}
    kinds: dict[str, str] = {}
    basis: dict[str, str] = {}
    total_selected = 0
    total_ready = 0
    total_low = 0
    total_high = 0
    has_unbounded = False
    has_completion = False

    st_excluded, st_excl_reason = is_storage_performance_excluded(profile, run_config)
    params = ((profile or {}).get("tests") or {}).get("parameters") or {}
    reuse_pwr = bool(
        (run_config or {}).get("reuse_workload_power_telemetry")
        if (run_config or {}).get("reuse_workload_power_telemetry") is not None
        else params.get("reuse_workload_power_telemetry", False)
    )
    has_active_stress = ("cpu_stress" in test_ids) or ("system_burnin" in test_ids)

    idx = 0
    n_ids = len(test_ids)
    while idx < n_ids:
        tid = test_ids[idx]
        spec = registry.get(tid)
        if not spec:
            idx += 1
            continue

        # Collapse contiguous readonly_parallel runs just like ExecutionEngine.run()
        if getattr(spec, "execution_mode", "exclusive") == "readonly_parallel":
            batch_ids = [tid]
            j = idx + 1
            while j < n_ids:
                ns = registry.get(test_ids[j])
                if not ns or getattr(ns, "execution_mode", "exclusive") != "readonly_parallel":
                    break
                batch_ids.append(test_ids[j])
                j += 1
            batch_ests: list[int] = []
            batch_ready: list[int] = []
            for btid in batch_ids:
                bspec = registry[btid]
                est = int(bspec.estimated_duration_s)
                per_test_s[btid] = est
                per_range[btid] = [est, est]
                kinds[btid] = "estimate"
                basis[btid] = "read-only parallel batch check"
                batch_ests.append(est)
                if readiness_map is None or (readiness_map.get(btid) and readiness_map[btid].ready):
                    batch_ready.append(est)
            step_max = max(batch_ests) if len(batch_ids) > 1 else (batch_ests[0] if batch_ests else 0)
            total_selected += step_max
            total_low += step_max
            total_high += step_max
            if batch_ready:
                total_ready += max(batch_ready) if len(batch_ids) > 1 else batch_ready[0]
            idx = j
            continue

        lo = hi = 0
        if st_excluded and tid in STORAGE_PERF_TEST_IDS:
            est = lo = hi = 0
            kinds[tid] = "excluded"
            basis[tid] = st_excl_reason
        elif tid == "power_cooling_load_check" and reuse_pwr and has_active_stress:
            est = lo = hi = 15
            kinds[tid] = "known"
            basis[tid] = "reuses sustained thermal/throttle telemetry from cpu_stress/system_burnin (+ up to 15s active power capture)"
        elif spec.supports_duration:
            try:
                dspec = resolve_test_duration(spec, profile, run_config)
                est = dspec.seconds if dspec else int(spec.estimated_duration_s)
            except ValueError:
                est = int(spec.default_duration_s)
            lo = hi = est
            kinds[tid] = "known"
            basis[tid] = "operator/profile-configured runtime"
        elif getattr(spec, "estimate_fn", None):
            try:
                info = spec.estimate_fn(profile, inventory or {}, run_config)
            except Exception as exc:  # estimation must never block planning
                info = {"known": False, "basis": f"estimate unavailable: {exc}"}
            if info.get("known") and info.get("estimated_s") is not None:
                est = lo = hi = int(info["estimated_s"])
                kinds[tid] = "time_budgeted"
                basis[tid] = str(info.get("basis") or "time-budgeted execution")
            else:
                if info.get("high_s") is not None:
                    lo, hi = int(info["low_s"]), int(info["high_s"])
                    est = hi
                else:
                    est = int(spec.estimated_duration_s)
                    lo = hi = est
                kinds[tid] = "completion_based"
                basis[tid] = str(info.get("basis") or "completion-based; duration depends on hardware")
                has_completion = True
                has_unbounded = True
        else:
            est = int(spec.estimated_duration_s)
            lo = hi = est
            kinds[tid] = "estimate"
            basis[tid] = "fixed rough allowance (not a guarantee)"
            if spec.risk_level in ("medium", "high"):
                has_unbounded = True
        per_test_s[tid] = est
        per_range[tid] = [lo, hi]
        total_selected += est
        total_low += lo
        total_high += hi
        if readiness_map is None or (readiness_map.get(tid) and readiness_map[tid].ready):
            total_ready += est
        idx += 1

    return {
        "per_test_s": per_test_s,
        "per_test_range_s": per_range,
        "per_test_kind": kinds,
        "per_test_basis": basis,
        "total_selected_s": total_selected,
        "total_ready_s": total_ready,
        "total_low_s": total_low,
        "total_high_s": total_high,
        "has_unbounded_tests": has_unbounded,
        "has_completion_based_tests": has_completion,
        "uncertain": has_completion or has_unbounded,
    }
