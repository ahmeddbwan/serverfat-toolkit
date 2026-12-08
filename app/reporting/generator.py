"""Standalone HTML, JSON, CSV report generator, SHA256SUMS, and ZIP exporter."""
from __future__ import annotations

import csv
import datetime as _dt
import io
import json
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import config
from app.execution.acceptance import compute_run_summary
from app.models import RunState
from app.profiles import PROFILE_SCOPE_LABELS, dump_profile_yaml, is_storage_performance_excluded, load_profile
from app.safety.storage_budget import resolve_target_write_budget
from app.util import now_iso, read_json, redact, redact_obj, safe_name, sha256_file, write_json, write_text


_DELIVERY_EXCLUDED_FILES = frozenset({
    "upload-state.json",
    "upload-receipt.json",
    "upload-manifest.json",
    "upload.lock",
    "stop.request",
})


def _is_evidence_artifact(p: Path, run_dir: Path) -> bool:
    """Return True if p is a hardware evidence file included in SHA256SUMS and ZIP."""
    if not p.is_file():
        return False
    if p.name == "SHA256SUMS" or p.name in _DELIVERY_EXCLUDED_FILES or p.name.startswith(".") or p.suffix == ".zip":
        return False
    return True


def write_sha256sums(run_dir: Path) -> Path:
    """Write SHA256SUMS for every artifact file in run_dir (verifiable via `sha256sum -c`)."""
    run_dir = Path(run_dir)
    sums_path = run_dir / "SHA256SUMS"
    lines: list[str] = []
    for p in sorted(run_dir.rglob("*")):
        if not _is_evidence_artifact(p, run_dir):
            continue
        rel = p.relative_to(run_dir).as_posix()
        lines.append(f"{sha256_file(p)}  {rel}")
    write_text(sums_path, "\n".join(lines) + ("\n" if lines else ""), redact_secrets=False)
    return sums_path


def verify_sha256sums(run_dir: Path) -> tuple[bool, list[str]]:
    """Verify every file listed in SHA256SUMS inside run_dir cleanly."""
    run_dir = Path(run_dir).resolve()
    sums_path = run_dir / "SHA256SUMS"
    if not sums_path.is_file():
        return False, ["Missing SHA256SUMS manifest in run directory."]
    errors: list[str] = []
    count = 0
    for idx, line in enumerate(sums_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        raw = line.strip()
        if not raw:
            continue
        parts = raw.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS entry at line {idx}")
            continue
        expected_hex, rel = parts[0].strip().lower(), parts[1].strip()
        if not rel or rel.startswith("/") or ".." in Path(rel).parts:
            errors.append(f"Unsafe path in SHA256SUMS at line {idx}: {rel}")
            continue
        target = (run_dir / rel).resolve()
        try:
            target.relative_to(run_dir)
        except ValueError:
            errors.append(f"Path escapes run directory in SHA256SUMS: {rel}")
            continue
        if not target.is_file():
            errors.append(f"Missing artifact listed in SHA256SUMS: {rel}")
            continue
        actual_hex = sha256_file(target).lower()
        if actual_hex != expected_hex:
            errors.append(f"SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}")
        count += 1
    if count == 0 and not errors:
        return False, ["SHA256SUMS contains no entries."]
    return len(errors) == 0, errors


def build_safety_compliance_summary(
    run_dir: Path,
    state: RunState,
    profile: dict[str, Any],
    inventory: dict[str, Any],
    env_safe: dict[str, Any],
    summary: dict[str, Any],
    mon_selftest: dict[str, Any] | None,
) -> dict[str, Any]:
    """Assemble structured Safety Compliance Summary for results.json, summary.csv, and report.html."""
    pol = profile.get("safety_policies") or {}
    params = (profile.get("tests") or {}).get("parameters") or {}
    rcfg = state.run_config or {}
    scope = str(profile.get("inspection_scope") or "controlled_performance")
    scope_lbl = PROFILE_SCOPE_LABELS.get(scope, scope)

    tel_sum = read_json(run_dir / "evidence" / "safety_telemetry_summary.json", {}) or {}
    wb_data = state.storage_write_budget or read_json(run_dir / "evidence" / "storage_write_budget.json", {}) or {}
    if not (wb_data.get("targets")):
        wb_preview = resolve_target_write_budget(profile, rcfg, inventory)
    else:
        wb_preview = None

    # Peak temperatures across live telemetry summary and test metrics
    max_temps: dict[str, float] = dict(tel_sum.get("max_observed_temps_c") or {})
    power_samples: list[dict[str, Any]] = list(tel_sum.get("observed_power_watts") or [])
    durations_cmp: list[dict[str, Any]] = []
    intensities: dict[str, Any] = {}
    mem_cov: dict[str, Any] = {}
    power_provenance: list[dict[str, Any]] = []
    total_logical_writes = 0

    for tid, r in state.results.items():
        rm = redact_obj(r.metrics or {})
        durations_cmp.append({
            "test_id": tid,
            "configured_s": (r.configured_duration or {}).get("seconds"),
            "actual_s": r.duration_s,
            "deviation_s": r.duration_deviation_s,
            "execution_status": r.execution_status.value,
        })
        if tid == "cpu_stress":
            intensities[tid] = {
                "stages_planned": rm.get("progressive_stages_planned") or (r.parameters or {}).get("cpu_stress_load_stages"),
                "max_load_pct_reached": rm.get("max_load_pct_reached"),
                "escalation_halted": bool(rm.get("escalation_halted")),
                "escalation_halted_reason": rm.get("escalation_halted_reason"),
            }
        if tid == "system_burnin":
            intensities[tid] = {
                "cpu_workers": rm.get("cpu_workers"),
                "cpu_load_pct": rm.get("cpu_load_pct"),
                "vm_total_mb": rm.get("vm_total_mb"),
                "planned_subsystems": rm.get("planned_subsystems"),
                "workload_coverage": rm.get("workload_coverage"),
                "reduced_scope": rm.get("reduced_scope"),
            }
        if tid in ("mem_integrity", "mem_stress", "system_burnin"):
            cov_dict = rm.get("coverage") or rm.get("memory_coverage")
            if isinstance(cov_dict, dict):
                mem_cov[tid] = cov_dict
        elif tid in ("power_cooling_baseline", "power_cooling_load_check"):
            power_provenance.append({
                "test_id": tid,
                "power_scope": rm.get("power_scope"),
                "cpu_package_power_watts": rm.get("cpu_package_power_watts"),
                "load_cpu_package_watts": rm.get("load_cpu_package_watts"),
                "load_cpu_package_peak_watts": rm.get("load_cpu_package_peak_watts"),
                "dram_power_watts": rm.get("dram_power_watts"),
                "platform_power_watts": rm.get("platform_power_watts"),
                "total_system_power_watts": rm.get("total_system_power_watts"),
                "load_total_system_watts": rm.get("load_total_system_watts"),
                "baseline_measurement": rm.get("baseline_measurement"),
                "sustained_load_measurement": rm.get("sustained_load_measurement"),
            })
        if tid.startswith("storage_fio_"):
            total_logical_writes += int(rm.get("logical_write_bytes") or 0)
        for tentry in rm.get("temperatures") or []:
            if isinstance(tentry, dict) and isinstance(tentry.get("temp_c"), (int, float)):
                cat = str(tentry.get("category") or "other")
                val = float(tentry["temp_c"])
                if cat not in max_temps or val > max_temps[cat]:
                    max_temps[cat] = val

    # Write budget rollup
    st_excl, st_excl_reason = is_storage_performance_excluded(profile, rcfg)
    wb_targets = wb_data.get("targets") or {}
    if wb_targets:
        approved_wb_bytes = sum(int(t.get("approved_budget_bytes") or 0) for t in wb_targets.values())
        consumed_wb_bytes = sum(int(t.get("actual_logical_write_bytes") or 0) for t in wb_targets.values())
        remaining_wb_bytes = sum(int(t.get("remaining_budget_bytes") or 0) for t in wb_targets.values())
    else:
        approved_wb_bytes = wb_preview.get("approved_budget_bytes") if wb_preview else None
        consumed_wb_bytes = total_logical_writes
        remaining_wb_bytes = (max(0, int(approved_wb_bytes) - consumed_wb_bytes) if approved_wb_bytes is not None else 0)

    aborts: list[dict[str, Any]] = []
    if state.global_safety_abort:
        aborts.append({
            "test_id": state.global_safety_abort_test_id,
            "reason": redact(state.global_safety_reason),
        })
    for tid, r in state.results.items():
        if r.execution_status.value == "aborted" and tid != state.global_safety_abort_test_id:
            aborts.append({"test_id": tid, "reason": redact(r.blocker_reason)})

    hdiff = state.health_diff or {}
    gate_rep = state.safety_gate_report or {}
    # Authoritative effective memory allocation %: prefer actual executed parameter over override over profile default
    exec_mem_pcts: list[float] = []
    for mtid in ("mem_integrity", "mem_stress", "system_burnin"):
        mr = state.results.get(mtid)
        if not mr:
            continue
        p_pct = (mr.metrics or {}).get("effective_mem_alloc_pct")
        if p_pct is None:
            p_pct = (mr.parameters or {}).get("effective_mem_alloc_pct")
        if p_pct is not None:
            exec_mem_pcts.append(float(p_pct))
    prof_mem_default = float(params.get("mem_alloc_pct") if params.get("mem_alloc_pct") is not None else 0.50)
    try:
        op_mem_override = float(rcfg["mem_alloc_pct"]) if rcfg.get("mem_alloc_pct") is not None else None
    except (TypeError, ValueError):
        op_mem_override = None
    custom_mem_mib = rcfg.get("mem_custom_mib")
    if exec_mem_pcts:
        eff_mem_alloc_pct: float | None = exec_mem_pcts[0]
        mem_alloc_mode = "percentage"
    elif op_mem_override is not None:
        eff_mem_alloc_pct = op_mem_override
        mem_alloc_mode = "percentage"
    elif custom_mem_mib is not None:
        eff_mem_alloc_pct = None
        mem_alloc_mode = "custom_mib"
    else:
        eff_mem_alloc_pct = prof_mem_default
        mem_alloc_mode = "percentage"

    hist_inc = dict(tel_sum.get("historical_incident_state") or {})
    if not hist_inc:
        raw_inc = list(state.safety_incidents or [])
        if state.global_safety_abort and not any(i.get("severity") == "critical_abort" for i in raw_inc):
            raw_inc.append({
                "timestamp": state.updated_at,
                "severity": "critical_abort",
                "test_id": state.global_safety_abort_test_id,
                "metric": "global_safety_abort",
                "reason": redact(state.global_safety_reason),
            })
        hist_inc = {
            "had_safety_incident": bool(raw_inc or state.safety_warnings or tel_sum.get("warnings_log") or state.global_safety_abort),
            "had_safety_abort": bool(state.global_safety_abort or aborts),
            "highest_severity_observed": "critical_abort" if (state.global_safety_abort or aborts) else ("warning" if (state.safety_warnings or tel_sum.get("warnings_log")) else "normal"),
            "incident_count": len(raw_inc),
            "affected_workloads": list(dict.fromkeys([i.get("test_id") for i in raw_inc if i.get("test_id")])),
            "abort_reasons": aborts,
            "incidents": raw_inc,
        }
    err_cov = dict(hdiff.get("error_monitoring_coverage") or (state.post_health or {}).get("error_monitoring_coverage") or (state.baseline_health or {}).get("error_monitoring_coverage") or {})

    unverified = list(dict.fromkeys([
        *(gate_rep.get("unverified_conditions") or []),
        *[f"health_metric:{m}" for m in (hdiff.get("unavailable_metrics") or [])],
    ]))
    risks = [
        "Hardware stress testing carries residual thermal, electrical, and SSD wear risks even under bounded limits.",
        "Userspace memory tests exclude kernel/firmware-reserved RAM and never cover 100% of physical DRAM.",
        "Logical OS host write counters differ from physical SSD NAND writes due to write amplification and RAID geometry.",
    ]
    if env_safe.get("environment_type") != "bare_metal":
        risks.append(f"Executed in non-bare-metal environment ({env_safe.get('environment_type')}); NOT hardware qualification.")

    return redact_obj({
        "selected_profile": state.profile_name,
        "inspection_scope": scope,
        "inspection_scope_label": scope_lbl,
        "is_rapid_screening": bool(scope == "rapid_screening"),
        "rapid_screening_disclosure": (
            "Minimum-time Rapid FAT Screening (initial qualification only): time-budgeted memory integrity, "
            "shortened 5m/10m stress & burn-in, and unconfigured-storage write exclusion; "
            "NOT comprehensive bare-metal qualification."
            if scope == "rapid_screening"
            else ""
        ),
        "requires_extended_approval": bool(profile.get("requires_extended_approval", False)),
        "extended_approval_granted": bool(rcfg.get("allow_extended_stability", False)),
        "pre_test_safety_gate": gate_rep,
        "approved_workload_limits": {
            "cpu_stress_load_stages_pct": rcfg.get("cpu_stress_load_stages") or params.get("cpu_stress_load_stages") or [25, 50, 75],
            "max_cpu_load_without_extended_approval": pol.get("max_cpu_stress_load_without_extended_approval", 75),
            "burnin_cpu_load_pct": rcfg.get("burnin_cpu_load_pct") or params.get("burnin_cpu_load_pct") or 65,
            "max_burnin_duration_without_extended_approval_s": pol.get("max_burnin_duration_without_extended_approval_s", 3600),
            "max_mem_alloc_pct_without_extended_approval": pol.get("max_mem_alloc_pct_without_extended_approval", 0.50),
            "profile_default_mem_alloc_pct": prof_mem_default,
            "operator_override_mem_alloc_pct": op_mem_override,
            "effective_mem_alloc_pct": eff_mem_alloc_pct,
            "effective_mem_custom_mib": int(custom_mem_mib) if custom_mem_mib is not None else None,
            "memory_allocation_mode": mem_alloc_mode,
            "default_mem_alloc_pct": eff_mem_alloc_pct,
            "memtester_passes_default": params.get("memtester_passes", 1),
            "mem_integrity_time_budget_s": rcfg.get("mem_integrity_time_budget_s") or params.get("mem_integrity_time_budget_s"),
            "udp_bitrate": rcfg.get("udp_bitrate") or params.get("udp_bitrate") or "100M",
            "storage_write_approval_required": bool(pol.get("require_storage_write_approval", False)),
            "storage_write_approved": bool(rcfg.get("approve_storage_writes")),
        },
        "actual_workload_intensity": intensities,
        "requested_vs_actual_durations": durations_cmp,
        "max_observed_temperatures_c": max_temps,
        "power_measurements_and_provenance": {
            "test_snapshots": power_provenance,
            "live_telemetry_samples_count": len(power_samples),
        },
        "memory_allocation_and_coverage": mem_cov,
        "storage_write_budget": {
            "excluded_from_scope": st_excl,
            "exclusion_reason": st_excl_reason if st_excl else "",
            "approved_budget_bytes": approved_wb_bytes,
            "consumed_logical_write_bytes": consumed_wb_bytes,
            "remaining_budget_bytes": remaining_wb_bytes,
            "targets": wb_targets,
            "preview_policy": wb_preview,
        },
        "current_safety_state": tel_sum.get("current_safety_state") or {
            "response_level": tel_sum.get("last_response_level", "normal"),
            "detail": tel_sum.get("last_response_detail", ""),
        },
        "historical_safety_incidents": hist_inc,
        "final_inspection_disposition": tel_sum.get("final_inspection_disposition") or (
            "aborted_by_safety_policy" if state.global_safety_abort else state.status
        ),
        "safety_warnings": list(state.safety_warnings or tel_sum.get("warnings_log") or []),
        "safety_abort_events": aborts,
        "hardware_error_monitoring_coverage": err_cov,
        "mandatory_telemetry_availability": mon_selftest or {
            "recorded": False,
            "note": "No live worker telemetry selftest recorded.",
        },
        "pre_post_health_comparison": {
            "completed": state.health_diff is not None,
            "metric_status": hdiff.get("metric_status", {}),
            "storage_endurance_deltas": hdiff.get("storage_endurance_deltas", {}),
            "fan_psu_changes": hdiff.get("fan_psu_changes", []),
            "critical_findings": hdiff.get("critical_findings", []),
            "warnings": hdiff.get("warnings", []),
        },
        "unverified_safety_conditions": unverified,
        "remaining_risks_and_limitations": risks,
        "non_guarantee_statement": (
            "Absence of reported hardware errors does not guarantee that hardware is undamaged; "
            "hardware stress testing is never completely risk-free."
        ),
    })


def _extract_physical_disk_audit(
    state: RunState,
    inv_safe: dict[str, Any],
    profile: dict[str, Any],
    summary: dict[str, Any],
) -> dict[str, Any]:
    """Return authoritative physical_disk_audit payload from test metrics or inventory."""
    sh_res = state.results.get("storage_health_check")
    sh_metrics = (sh_res.metrics if sh_res and isinstance(sh_res.metrics, dict) else {}) or {}
    inv_st = inv_safe.get("storage") or {}
    audit = (
        sh_metrics.get("physical_disk_audit")
        or inv_st.get("physical_disk_audit")
        or ((((state.baseline_health or {}).get("raid_state") or {})).get("physical_disk_audit"))
    )
    if isinstance(audit, dict) and (audit.get("physical_disks") is not None or audit.get("controllers") is not None):
        audit_copy = dict(audit)
    else:
        from app.discovery.storage_disks import reconcile_physical_disks
        audit_copy = reconcile_physical_disks(
            perccli_data={
                "controllers": inv_st.get("controllers") or [],
                "virtual_disks": inv_st.get("virtual_disks") or [],
                "physical_disks": inv_st.get("physical_disks") or [],
            },
            os_records=[
                {
                    "source": "inventory_os",
                    "os_device": d.get("path") or d.get("name"),
                    "model": d.get("model"),
                    "serial_number": d.get("serial"),
                    "capacity_bytes": d.get("size_bytes"),
                    "interface_type": d.get("tran"),
                }
                for d in (inv_st.get("os_disks") or [])
            ],
        )

    domains = dict(audit_copy.get("verification_domains") or {})
    if summary.get("storage_performance_excluded"):
        domains["storage_performance_testing"] = {
            "status": "EXCLUDED_FROM_SCOPE",
            "excluded": True,
            "reason": summary.get("storage_performance_exclusion_reason") or "",
            "excluded_tests": summary.get("excluded_from_scope_tests") or [],
            "detail": summary.get("storage_performance_exclusion_reason") or "",
        }
    else:
        fio_runs = [r for tid, r in state.results.items() if tid.startswith("storage_fio_")]
        if fio_runs and any(r.execution_status.value == "completed" for r in fio_runs):
            domains["storage_performance_testing"] = {
                "status": "EXECUTED",
                "excluded": False,
                "detail": f"{sum(1 for r in fio_runs if r.execution_status.value == 'completed')}/{len(fio_runs)} storage performance test(s) completed.",
            }
    audit_copy["verification_domains"] = domains
    return redact_obj(audit_copy)


def _fmt_counter_csv(env: dict[str, Any] | None) -> str:
    if not isinstance(env, dict):
        return "NOT_AVAILABLE"
    st = env.get("status", "NOT_AVAILABLE")
    if st == "AVAILABLE":
        val = env.get("value")
        raw = env.get("raw_value")
        unit = env.get("raw_unit") or env.get("normalized_unit") or ""
        if raw is not None and str(raw) != str(val):
            return f"{val} (raw={raw} {unit})"
        return str(val)
    return str(st)


def _write_physical_disks_csv(
    run_dir: Path,
    state: RunState,
    audit: dict[str, Any],
) -> Path:
    """Write physical_disks.csv with identity, usage, endurance, health, and provenance columns."""
    pcsv = run_dir / "physical_disks.csv"
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "service_tag", "run_id", "controller_id", "controller_model", "enclosure_id", "bay", "slot",
        "manufacturer", "model", "dell_part_number", "serial_number", "manufacturing_date", "firmware_version",
        "capacity_display", "capacity_bytes", "media_type", "interface_type", "negotiated_link_speed",
        "physical_disk_state", "raid_configuration_state",
        "power_on_hours", "power_on_hours_status", "operating_days", "operating_years",
        "power_cycle_count", "start_stop_count", "total_bytes_written", "total_bytes_read",
        "percentage_used", "remaining_ssd_endurance_pct", "remaining_rated_write_endurance_pct",
        "unsafe_shutdown_count", "load_unload_cycle_count", "available_spare_pct", "available_spare_threshold_pct",
        "smart_health_status", "predictive_failure_status", "media_error_count", "other_error_count",
        "reallocated_sector_count", "current_pending_sector_count", "uncorrectable_sector_count",
        "read_error_counter", "write_error_counter", "current_temperature_c", "max_recorded_temperature_c",
        "critical_warning_flags", "health_status", "sources", "conflicts", "review_notes",
    ])
    for d in audit.get("physical_disks") or []:
        uc = d.get("usage_counters") or {}
        hi = d.get("health_indicators") or {}
        poh_env = uc.get("power_on_hours") or {}
        writer.writerow([
            state.service_tag,
            state.run_id,
            d.get("controller_id") if d.get("controller_id") is not None else "",
            d.get("controller_model") or "",
            d.get("enclosure_id") or "",
            d.get("bay") if d.get("bay") is not None else "",
            d.get("slot") if d.get("slot") is not None else "",
            d.get("manufacturer") or "",
            d.get("model") or "",
            d.get("dell_part_number") or "",
            d.get("serial_number") or "",
            d.get("manufacturing_date") or "",
            d.get("firmware_version") or "",
            d.get("capacity_display") or "",
            d.get("capacity_bytes") if d.get("capacity_bytes") is not None else "",
            d.get("media_type") or "",
            d.get("interface_type") or "",
            d.get("negotiated_link_speed") or "",
            d.get("physical_disk_state") or "",
            d.get("raid_configuration_state") or "",
            poh_env.get("value") if poh_env.get("status") == "AVAILABLE" else poh_env.get("status", "NOT_AVAILABLE"),
            poh_env.get("status", "NOT_AVAILABLE"),
            d.get("operating_days") if d.get("operating_days") is not None else "",
            d.get("operating_years") if d.get("operating_years") is not None else "",
            _fmt_counter_csv(uc.get("power_cycle_count")),
            _fmt_counter_csv(uc.get("start_stop_count")),
            _fmt_counter_csv(uc.get("total_bytes_written")),
            _fmt_counter_csv(uc.get("total_bytes_read")),
            _fmt_counter_csv(uc.get("percentage_used")),
            _fmt_counter_csv(uc.get("remaining_ssd_endurance_pct")),
            _fmt_counter_csv(uc.get("remaining_rated_write_endurance_pct")),
            _fmt_counter_csv(uc.get("unsafe_shutdown_count")),
            _fmt_counter_csv(uc.get("load_unload_cycle_count")),
            _fmt_counter_csv(uc.get("available_spare_pct")),
            _fmt_counter_csv(uc.get("available_spare_threshold_pct")),
            _fmt_counter_csv(hi.get("smart_health_status")),
            _fmt_counter_csv(hi.get("predictive_failure_status")),
            _fmt_counter_csv(hi.get("media_error_count")),
            _fmt_counter_csv(hi.get("other_error_count")),
            _fmt_counter_csv(hi.get("reallocated_sector_count")),
            _fmt_counter_csv(hi.get("current_pending_sector_count")),
            _fmt_counter_csv(hi.get("uncorrectable_sector_count")),
            _fmt_counter_csv(hi.get("read_error_counter")),
            _fmt_counter_csv(hi.get("write_error_counter")),
            _fmt_counter_csv(hi.get("current_temperature_c")),
            _fmt_counter_csv(hi.get("max_recorded_temperature_c")),
            _fmt_counter_csv(hi.get("critical_warning_flags")),
            d.get("overall_health_status") or "",
            ";".join(d.get("sources") or []),
            "; ".join(d.get("conflicts") or []),
            "; ".join(d.get("review_notes") or []),
        ])
    write_text(pcsv, buf.getvalue())
    return pcsv


def generate_reports(
    run_dir: Path,
    state: RunState | None = None,
    profile: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    env_dict: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Generate results.json, summary.csv, report.html, and SHA256SUMS."""
    run_dir = Path(run_dir)
    if state is None:
        raw = read_json(run_dir / "run-state.json")
        if not raw:
            raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
        state = RunState.from_dict(raw)
    if profile is None:
        pyaml = run_dir / "profile.yaml"
        profile, _, _ = load_profile(pyaml if pyaml.is_file() else state.profile_name)
    if inventory is None:
        inventory = read_json(run_dir / "inventory.json", {})
    if env_dict is None:
        env_dict = read_json(run_dir / "environment.json", {})

    if not (run_dir / "profile.yaml").exists():
        dump_profile_yaml(profile, run_dir / "profile.yaml")
    if not (run_dir / "inventory.json").exists():
        write_json(run_dir / "inventory.json", inventory)
    if not (run_dir / "environment.json").exists():
        write_json(run_dir / "environment.json", env_dict)

    inv_safe = {
        "system_identity": {},
        "cpu": {},
        "memory": {},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
        "network": {"physical_ports": [], "management_interfaces": []},
        "hardware_fingerprint": "",
        **(inventory or {}),
    }
    env_safe = {"environment_type": "unknown", "virtualization": "unknown", "limitations": [], "tools": {}, **(env_dict or {})}

    summary = compute_run_summary(state, profile, env_dict=env_safe, inventory=inv_safe)
    pd_audit = _extract_physical_disk_audit(state, inv_safe, profile, summary)
    if pd_audit.get("verification_domains"):
        summary["storage_verification_domains"] = pd_audit["verification_domains"]
    generated_at = now_iso()
    mon_selftest = read_json(run_dir / "evidence" / "monitoring_selftest.json", None)
    safety_compliance = build_safety_compliance_summary(
        run_dir, state, profile, inv_safe, env_safe, summary, mon_selftest
    )

    def _metric_summary(m: dict[str, Any]) -> str:
        skip_k = {"temperatures", "ports", "os_disks_health", "controllers", "virtual_disks", "physical_disks", "power_measurements"}
        return "; ".join(f"{k}={v}" for k, v in m.items() if k not in skip_k and not isinstance(v, (list, dict)))[:240]

    sys_id = inv_safe.get("system_identity") or {}
    hw_model = f"{sys_id.get('manufacturer') or 'Unknown'} {sys_id.get('model') or ''}".strip()
    thresholds_map = profile.get("acceptance_thresholds") or {}
    metric_class_map = {
        "cpu_spec_verify": "vendor_spec",
        "mem_inventory_verify": "vendor_spec",
        "net_inventory_verify": "vendor_spec",
        "pcie_link_verify": "vendor_spec",
        "pcie_aer_check": "informational",
        "storage_health_check": "vendor_spec",
        "power_cooling_baseline": "vendor_spec",
        "power_cooling_load_check": "reference_baseline",
        "mem_latency_mlc": "reference_baseline",
    }
    assessment_rows: list[dict[str, Any]] = []
    for tid, r in state.results.items():
        crit_note = thresholds_map.get(tid) or ("; ".join(r.acceptance_notes) if r.acceptance_notes else "Functional/profile rule")
        has_contract = any(
            k in thresholds_map and thresholds_map.get(k) is not None
            for k in (
                {"cpu_bench_single": "cpu_single_core_min_eps", "cpu_bench_multi": "cpu_multi_core_min_eps",
                 "cpu_bench_per_socket": "cpu_per_socket_min_eps", "mem_bandwidth_stream": "memory_stream_triad_min_mb_s",
                 "storage_fio_seq_read": "storage_seq_read_min_mb_s", "storage_fio_seq_write": "storage_seq_write_min_mb_s",
                 "storage_fio_rand_read": "storage_rand_read_min_iops", "storage_fio_rand_write": "storage_rand_write_min_iops",
                 "storage_fio_mixed_rw": "storage_mixed_rw_min_iops", "net_tcp_throughput": "network_tcp_min_gbps"}.get(tid, ""),
            )
        )
        m_class = "contractual_acceptance" if has_contract else metric_class_map.get(tid, "informational")
        assessment_rows.append({
            "service_tag": state.service_tag,
            "run_id": state.run_id,
            "hardware_model": hw_model,
            "qualification_scope": summary.get("qualification_scope"),
            "test_id": tid,
            "name": r.name,
            "category": r.category,
            "target": r.hardware_target,
            "verification_type": (summary.get("verification_types") or {}).get(tid),
            "metric_classification": m_class,
            "acceptance_criterion": crit_note,
            "actual_measurements": _metric_summary(redact_obj(r.metrics)),
            "configured_duration_s": (r.configured_duration or {}).get("seconds"),
            "actual_duration_s": r.duration_s,
            "execution_status": r.execution_status.value,
            "tool_verdict": r.acceptance_status.value,
            "engineer_verdict": (state.human_approval or {}).get("status", "PENDING_HUMAN_REVIEW"),
            "safety_incident": r.execution_status.value == "aborted" or r.blocker_scope == "safety_abort",
            "evidence_files": list(r.evidence_files),
            "findings": redact(r.blocker_reason or "; ".join(r.acceptance_notes)),
        })

    # Concise topology summary (SF-037)
    cpu_topo = (inv_safe.get("cpu") or {}).get("topology") or {}
    pcie_topo = (inv_safe.get("pcie") or {}).get("topology") or {}
    topology_summary = {
        "cpu_topology": {
            "sockets": [
                {
                    "socket_id": s.get("socket_id"),
                    "core_count": s.get("core_count"),
                    "logical_cpu_count": s.get("logical_cpu_count"),
                    "logical_cpus": s.get("logical_cpus"),
                }
                for s in (cpu_topo.get("sockets") or [])
            ],
            "numa_topology": cpu_topo.get("numa_topology") or {},
            "numa_distance_matrix": cpu_topo.get("numa_distance_matrix") or {},
            "cache_hierarchy": cpu_topo.get("cache_hierarchy") or [],
        },
        "pcie_topology": {
            "devices": [
                d for d in (pcie_topo.get("devices") or [])
                if d.get("associated_nics")
                or d.get("associated_storage")
                or d.get("physical_slot")
                or "bridge" not in str(d.get("class") or "").lower()
            ][:40],
            "root_count": len(pcie_topo.get("topology_tree") or []),
            "total_devices": len(pcie_topo.get("devices") or []),
            "limitations": pcie_topo.get("limitations") or [],
        },
    }

    # 1. results.json
    results_payload = {
        "generated_at": generated_at,
        "run_id": state.run_id,
        "service_tag": state.service_tag,
        "hardware_model": hw_model,
        "server_identity": {
            "service_tag": state.service_tag,
            "system_uuid": state.system_uuid,
            "hardware_fingerprint": state.hardware_fingerprint,
            "manufacturer": str(sys_id.get("manufacturer") or ""),
            "model": str(sys_id.get("model") or ""),
        },
        "installation_identity": redact_obj(dict(state.installation_identity or {})),
        "profile_name": state.profile_name,
        "profile_modified": state.profile_modified,
        "profile_modifications": state.profile_modifications,
        "execution_class": env_safe.get("execution_class", "unknown"),
        "qualification_scope": summary.get("qualification_scope"),
        "is_rapid_screening": bool(summary.get("is_rapid_screening", False)),
        "actual_total_duration_s": summary.get("actual_total_duration_s"),
        "outstanding_verification_requirements": list(summary.get("outstanding_verification_requirements") or []),
        "status": state.status,
        "summary": summary,
        "topology": topology_summary,
        "monitoring_selftest": mon_selftest,
        "global_safety_abort": state.global_safety_abort,
        "global_safety_abort_test_id": state.global_safety_abort_test_id,
        "global_safety_reason": state.global_safety_reason,
        "safety_incidents": list(state.safety_incidents or (safety_compliance.get("historical_safety_incidents") or {}).get("incidents") or []),
        "health_diff": state.health_diff,
        "safety_compliance": safety_compliance,
        "physical_disk_audit": pd_audit,
        "storage_verification_domains": pd_audit.get("verification_domains") or {},
        "tests": {k: v.to_dict() for k, v in state.results.items()},
        "engineering_assessment_rows": assessment_rows,
        "external_evidence": state.external_evidence,
        "human_approval": state.human_approval,
        "integrity_note": "SHA256SUMS provides SHA-256 file integrity checksums (not cryptographic digital signatures).",
    }
    results_json_path = run_dir / "results.json"
    write_json(results_json_path, results_payload)

    # 2. summary.csv (atomic write preserving existing columns cleanly while adding structured assessment fields)
    csv_path = run_dir / "summary.csv"
    csv_buf = io.StringIO()
    if True:
        writer = csv.writer(csv_buf)
        writer.writerow([
            "service_tag", "run_id", "test_id", "name", "category", "target",
            "execution_status", "acceptance_status",
            "configured_duration", "configured_duration_s", "duration_s", "duration_deviation_s",
            "started_at", "ended_at", "exit_code",
            "blocker_reason", "metrics_json", "acceptance_notes",
            "hardware_model", "qualification_scope", "verification_type",
            "tool_verdict", "engineer_verdict", "safety_incident", "evidence_files",
            "safety_scope", "workload_intensity", "logical_write_mb", "safety_warnings_count",
        ])
        sw_count = len(safety_compliance.get("safety_warnings") or [])
        s_scope = str(safety_compliance.get("inspection_scope") or "")
        for row, (tid, r) in zip(assessment_rows, state.results.items()):
            cd = r.configured_duration or {}
            cd_str = f"{cd.get('value')} {cd.get('unit')}" if cd else ""
            rm = r.metrics or {}
            lw_mb = round(float(rm.get("logical_write_bytes") or 0) / (1024 * 1024), 2) if rm.get("logical_write_bytes") else ""
            w_int = ""
            if rm.get("max_load_pct_reached"):
                w_int = f"max_cpu_load={rm.get('max_load_pct_reached')}%"
            elif rm.get("cpu_load_pct"):
                w_int = f"burnin_cpu_load={rm.get('cpu_load_pct')}%"
            elif (r.parameters or {}).get("udp_bitrate"):
                w_int = f"udp={r.parameters.get('udp_bitrate')}"
            writer.writerow([
                state.service_tag,
                state.run_id,
                tid,
                r.name,
                r.category,
                r.hardware_target,
                r.execution_status.value,
                r.acceptance_status.value,
                cd_str,
                cd.get("seconds", ""),
                r.duration_s,
                r.duration_deviation_s if r.duration_deviation_s is not None else "",
                r.started_at or "",
                r.ended_at or "",
                r.exit_code if r.exit_code is not None else "",
                redact(r.blocker_reason),
                json.dumps(redact_obj(r.metrics), sort_keys=True),
                redact("; ".join(r.acceptance_notes)),
                row["hardware_model"],
                row["qualification_scope"],
                row["verification_type"] or "",
                row["tool_verdict"],
                row["engineer_verdict"],
                row["safety_incident"],
                ";".join(r.evidence_files),
                s_scope,
                w_int,
                lw_mb,
                sw_count,
            ])
    write_text(csv_path, csv_buf.getvalue())
    pd_csv_path = _write_physical_disks_csv(run_dir, state, pd_audit)

    # 3. report.html (standalone, autoescaped, redacted)
    jenv = Environment(
        loader=FileSystemLoader(str(config.templates_dir())),
        autoescape=select_autoescape(["html", "xml"]),
    )
    tpl = jenv.get_template("report.html.j2")
    html = tpl.render(
        state=state,
        summary=summary,
        physical_disk_audit=pd_audit,
        topology=redact_obj(topology_summary),
        safety_compliance=safety_compliance,
        inventory=redact_obj(inv_safe),
        env=redact_obj(env_safe),
        profile=redact_obj(profile),
        generated_at=generated_at,
    )
    html_path = run_dir / "report.html"
    write_text(html_path, html)

    sums_path = write_sha256sums(run_dir)
    return {
        "results_json": results_json_path,
        "summary_csv": csv_path,
        "physical_disks_csv": pd_csv_path,
        "report_html": html_path,
        "sha256sums": sums_path,
    }


def export_run_archive(
    run_dir: Path,
    out_dir: Path | None = None,
    *,
    regenerate_reports: bool = True,
    zip_filename: str | None = None,
) -> Path:
    """Create a verified portable ZIP archive e.g. ServerFAT_<SERVICE-TAG>_<YYYYMMDD>.zip."""
    run_dir = Path(run_dir).resolve()
    raw = read_json(run_dir / "run-state.json")
    if not raw:
        raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
    state = RunState.from_dict(raw)
    req_files = ("results.json", "inventory.json", "summary.csv", "report.html", "SHA256SUMS")
    if regenerate_reports or not all((run_dir / fn).is_file() for fn in req_files):
        generate_reports(run_dir, state=state)

    stag = safe_name(state.service_tag, "UNKNOWN")
    date_str = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d")
    dest_dir = Path(out_dir).resolve() if out_dir else run_dir.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    if zip_filename:
        zip_path = dest_dir / safe_name(zip_filename, f"ServerFAT_{stag}_{state.run_id}.zip")
    else:
        zip_path = dest_dir / f"ServerFAT_{stag}_{date_str}.zip"
        if zip_path.exists():
            zip_path = dest_dir / f"ServerFAT_{stag}_{state.run_id}.zip"

    prefix = f"ServerFAT_{stag}_{state.run_id}"
    fd, tmp_name = tempfile.mkstemp(dir=dest_dir, prefix=f".{zip_path.name}.", suffix=".tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(run_dir.rglob("*")):
                if not p.is_file() or p.name.startswith(".") or p.name in _DELIVERY_EXCLUDED_FILES or p.suffix == ".zip":
                    continue
                arcname = f"{prefix}/{p.relative_to(run_dir).as_posix()}"
                zf.write(p, arcname)
        with zipfile.ZipFile(tmp_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise zipfile.BadZipFile(f"Corrupted ZIP entry during verification: {bad}")
        os.replace(tmp_path, zip_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return zip_path

