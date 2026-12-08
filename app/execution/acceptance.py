"""Engineering acceptance evaluator strictly separated from execution status."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult, TestSpec


def _verification_type(tid: str, spec: TestSpec | None) -> str:
    if tid in ("cpu_spec_verify", "mem_inventory_verify", "net_inventory_verify"):
        return "bom_and_inventory"
    if tid in ("storage_health_check", "pcie_link_verify", "pcie_aer_check", "power_cooling_baseline"):
        return "functional_health"
    if tid in ("mem_integrity", "storage_fio_verify"):
        return "integrity_verification"
    if tid in ("cpu_stress", "mem_stress", "storage_fio_sustained", "power_cooling_load_check", "system_burnin"):
        return "stability_and_burnin"
    if spec and spec.is_assisted:
        return "assisted_verification"
    return "performance_measurement"


def evaluate_test_acceptance(
    spec: TestSpec | None,
    result: TestResult,
    profile: dict[str, Any],
    inventory: dict[str, Any],
    health_diff: dict[str, Any] | None = None,
) -> tuple[AcceptanceStatus, list[str]]:
    """Evaluate engineering acceptance for a single test.

    Invariants:
    - Any non-COMPLETED test can NEVER receive AcceptanceStatus.PASS.
    - Unconfigured (null) performance thresholds yield NOT_EVALUATED or REVIEW_REQUIRED.
    - Critical new hardware errors or absolute health failures always yield FAIL.
    """
    notes: list[str] = []

    if result.execution_status in (ExecutionStatus.ABORTED, ExecutionStatus.ERROR, ExecutionStatus.TIMED_OUT):
        notes.append(f"Execution ended as {result.execution_status.value}: {result.blocker_reason or 'see logs'}")
        return AcceptanceStatus.FAIL, notes

    if result.execution_status != ExecutionStatus.COMPLETED:
        notes.append(f"Not completed ({result.execution_status.value}): cannot grant acceptance.")
        return AcceptanceStatus.NOT_EVALUATED, notes

    # Check tool exit code if external command ran
    if result.exit_code not in (None, 0):
        notes.append(f"Tool exited with non-zero exit code {result.exit_code}.")
        return AcceptanceStatus.FAIL, notes

    # Check post-test hardware error deltas if available (unknown/None stays None, never 0)
    thresholds = profile.get("acceptance_thresholds") or {}
    if health_diff:
        if thresholds.get("require_zero_new_uncorrectable_errors", True):
            if (health_diff.get("new_ecc_ue") or 0) > 0:
                notes.append(f"New uncorrectable ECC errors detected: {health_diff['new_ecc_ue']}")
                return AcceptanceStatus.FAIL, notes
            if (health_diff.get("new_mce") or 0) > 0:
                notes.append(f"New Machine Check Exceptions detected: {health_diff['new_mce']}")
                return AcceptanceStatus.FAIL, notes
            if (health_diff.get("new_pcie_aer_fatal") or 0) > 0:
                notes.append(f"New PCIe AER fatal errors detected: {health_diff['new_pcie_aer_fatal']}")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("new_storage_errors"):
                notes.append(f"New storage health errors: {'; '.join(health_diff['new_storage_errors'])}")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("raid_degraded_changes"):
                notes.append(f"RAID degraded during run: {'; '.join(health_diff['raid_degraded_changes'])}")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("unexpected_reboot"):
                notes.append("Unexpected server reboot occurred during test run.")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("hardware_config_changed"):
                notes.append("Hardware configuration fingerprint changed during test run.")
                return AcceptanceStatus.FAIL, notes
        max_ce = thresholds.get("max_new_correctable_ecc_per_run")
        new_ce = health_diff.get("new_ecc_ce")
        if max_ce is not None and new_ce is not None and int(new_ce) > int(max_ce):
            notes.append(f"New correctable ECC errors ({new_ce}) exceed threshold ({max_ce}).")
            return AcceptanceStatus.FAIL, notes

    # Delegate to test-specific evaluator if defined
    if spec and spec.evaluate_acceptance:
        status, mod_notes = spec.evaluate_acceptance(result, profile, inventory, health_diff)
        notes.extend(mod_notes)
        return status, notes

    notes.append("Execution completed cleanly; no threshold rules configured.")
    return AcceptanceStatus.NOT_EVALUATED, notes


def determine_qualification_scope(
    run_state: RunState,
    profile: dict[str, Any],
    inventory: dict[str, Any] | None = None,
    env_dict: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Classify qualification level rigorously without conflating generic bare-metal checks with R760 acceptance."""
    env = env_dict or {}
    inv = inventory or {}
    sys_id = inv.get("system_identity") or {}
    model = str(sys_id.get("model") or "")
    mfg = str(sys_id.get("manufacturer") or "")
    eclass = str(env.get("execution_class") or "")
    etype = str(env.get("environment_type") or "bare_metal")

    if eclass == "container_unsupported" or etype == "container":
        return "container_automated_validation", {"reason": "Container environment (no physical hardware validation)."}
    if eclass == "virtual_software_validation" or etype == "vm" or run_state.run_config.get("software_validation_mode"):
        return "vm_software_validation", {"reason": "Virtual machine software-validation mode (not bare-metal hardware qualification)."}
    if eclass == "bare_metal_unsupported":
        return "unsupported_platform", {"reason": "Unsupported OS/architecture for hardware qualification."}

    exp = profile.get("expected_hardware") or {}
    thresh = profile.get("acceptance_thresholds") or {}
    is_r760_hw = "r760" in model.lower() and "dell" in mfg.lower()
    has_bom = bool(exp.get("expected_memory_gb") is not None and exp.get("expected_nic_ports") is not None)
    has_perf_thresh = any(
        thresh.get(k) is not None
        for k in ("cpu_single_core_min_eps", "cpu_multi_core_min_eps", "memory_stream_triad_min_mb_s",
                  "storage_seq_read_min_mb_s", "network_tcp_min_gbps")
    )
    prof_name = str(profile.get("name") or "")
    if str(profile.get("inspection_scope") or "") == "rapid_screening" or prof_name == "dell-r760-rapid-fat":
        return "rapid_screening", {
            "reason": (
                f"Minimum-time Rapid FAT Screening ({prof_name or 'rapid_screening'}) on "
                f"{mfg or 'Unknown'} {model or 'Unknown'} — initial screening only, "
                "NOT comprehensive bare-metal or extended-stability hardware qualification."
            ),
            "is_dell_r760": is_r760_hw,
            "is_rapid_screening": True,
            "has_bom": has_bom,
            "has_acceptance_thresholds": has_perf_thresh,
        }
    if is_r760_hw and prof_name in ("dell-r760", "dell-r760-unconfigured-storage") and has_bom and has_perf_thresh:
        return "project_hardware_acceptance", {
            "reason": f"Dell PowerEdge R760 hardware ({model}) with populated BOM & acceptance thresholds.",
            "is_dell_r760": True, "has_bom": True, "has_acceptance_thresholds": True,
        }
    if is_r760_hw and prof_name in ("dell-r760", "dell-r760-unconfigured-storage"):
        return "dell_r760_hardware_qualification", {
            "reason": f"Dell PowerEdge R760 hardware ({model}) — BOM/project acceptance thresholds remain null/pending.",
            "is_dell_r760": True, "has_bom": has_bom, "has_acceptance_thresholds": has_perf_thresh,
        }
    return "bare_metal_software_validation", {
        "reason": f"Generic bare-metal system ({mfg or 'Unknown'} {model or 'Unknown'}); NOT Dell PowerEdge R760 or project FAT qualification.",
        "is_dell_r760": is_r760_hw, "has_bom": has_bom, "has_acceptance_thresholds": has_perf_thresh,
    }


def compute_run_summary(
    run_state: RunState,
    profile: dict[str, Any],
    env_dict: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Summarize execution coverage and acceptance while keeping failure/safety/unstarted/unavailable states distinct."""
    from app.modules import REGISTRY
    from app.profiles import STORAGE_PERF_TEST_IDS, is_storage_performance_excluded
    tests_cfg = profile.get("tests") or {}
    mandatory_ids = list(tests_cfg.get("mandatory") or [])
    st_excluded, st_excl_reason = is_storage_performance_excluded(profile, run_state.run_config)
    raw_infra_ids = list(tests_cfg.get("infrastructure_dependent_acceptance") or [])
    infra_req_ids = [
        tid for tid in raw_infra_ids
        if not (st_excluded and tid in STORAGE_PERF_TEST_IDS)
    ]
    results = run_state.results
    excluded_from_scope_tests: list[str] = []

    exec_counts: dict[str, int] = {s.value: 0 for s in ExecutionStatus}
    acc_counts: dict[str, int] = {s.value: 0 for s in AcceptanceStatus}
    by_category: dict[str, dict[str, int]] = {}
    verification_types: dict[str, str] = {}

    confirmed_hw_failures: list[str] = []
    tool_exec_failures: list[str] = []
    safety_incidents: list[str] = []
    not_executed_after_abort: list[str] = []
    incomplete_tests: list[str] = []
    missing_evidence_tests: list[str] = []
    pending_decisions: list[str] = []

    failed_tests: list[str] = []
    blocked_tests: list[str] = []
    skipped_tests: list[str] = []
    review_items: list[str] = []

    for tid, res in results.items():
        verification_types[tid] = _verification_type(tid, REGISTRY.get(tid))
        es = res.execution_status.value
        ac = res.acceptance_status.value
        exec_counts[es] = exec_counts.get(es, 0) + 1
        acc_counts[ac] = acc_counts.get(ac, 0) + 1

        cat = by_category.setdefault(res.category, {
            "total": 0, "completed": 0, "passed": 0, "failed": 0, "blocked": 0, "aborted": 0, "not_executed": 0,
        })
        cat["total"] += 1
        if res.execution_status == ExecutionStatus.COMPLETED:
            cat["completed"] += 1
        if res.acceptance_status == AcceptanceStatus.PASS:
            cat["passed"] += 1
        if res.execution_status == ExecutionStatus.ABORTED:
            cat["aborted"] += 1
            safety_incidents.append(f"{tid}: {res.blocker_reason or 'safety abort'}")
        elif res.execution_status == ExecutionStatus.NOT_EXECUTED:
            cat["not_executed"] += 1
            not_executed_after_abort.append(tid)
        elif res.execution_status in (ExecutionStatus.ERROR, ExecutionStatus.TIMED_OUT):
            tool_exec_failures.append(f"{tid} ({es}): {res.blocker_reason or 'tool execution error'}")
        elif res.acceptance_status == AcceptanceStatus.FAIL:
            confirmed_hw_failures.append(f"{tid}: {'; '.join(res.acceptance_notes) or 'acceptance failed'}")

        if res.acceptance_status == AcceptanceStatus.FAIL:
            cat["failed"] += 1
            failed_tests.append(tid)
        if res.execution_status == ExecutionStatus.BLOCKED:
            cat["blocked"] += 1
            blocked_tests.append(tid)
        if res.execution_status in (
            ExecutionStatus.SKIPPED, ExecutionStatus.NOT_APPLICABLE,
            ExecutionStatus.INTERRUPTED, ExecutionStatus.NOT_EXECUTED,
        ):
            skipped_tests.append(tid)
            if st_excluded and tid in STORAGE_PERF_TEST_IDS:
                excluded_from_scope_tests.append(tid)
        if res.execution_status in (ExecutionStatus.PENDING, ExecutionStatus.RUNNING, ExecutionStatus.INTERRUPTED, ExecutionStatus.NOT_EXECUTED):
            incomplete_tests.append(tid)
        if res.acceptance_status == AcceptanceStatus.REVIEW_REQUIRED:
            note = "; ".join(res.acceptance_notes) or "review required"
            review_items.append(f"{tid}: {note}")
            pending_decisions.append(f"{tid}: {note}")
        if res.execution_status == ExecutionStatus.COMPLETED and not res.evidence_files and REGISTRY.get(tid) and REGISTRY[tid].risk_level != "low":
            missing_evidence_tests.append(tid)

    mandatory_present = [m for m in mandatory_ids if m in results]
    all_mandatory_completed = bool(mandatory_present) and all(
        results[m].execution_status == ExecutionStatus.COMPLETED for m in mandatory_ids if m in results
    ) and all(m in results for m in mandatory_ids)
    all_mandatory_passed = all_mandatory_completed and all(
        results[m].acceptance_status == AcceptanceStatus.PASS for m in mandatory_ids if m in results
    )

    infra_missing = [
        tid for tid in infra_req_ids
        if tid not in results or results[tid].execution_status != ExecutionStatus.COMPLETED
    ]

    all_selected_tests_completed = bool(results) and all(
        r.execution_status == ExecutionStatus.COMPLETED for r in results.values()
    )
    execution_finalized = (run_state.status in ("completed", "aborted", "stopped")) and bool(results) and all(
        r.execution_status not in (ExecutionStatus.PENDING, ExecutionStatus.RUNNING)
        for r in results.values()
    )
    safety_aborted = bool(
        run_state.global_safety_abort
        or run_state.status == "aborted"
        or exec_counts.get(ExecutionStatus.ABORTED.value, 0) > 0
        or safety_incidents
    )
    # Distill execution status cleanly: a finalized run that aborted/stopped/errored is NEVER marked execution_completed=True
    execution_completed = bool(
        execution_finalized
        and not safety_aborted
        and run_state.status == "completed"
        and not incomplete_tests
        and exec_counts.get(ExecutionStatus.ABORTED.value, 0) == 0
        and exec_counts.get(ExecutionStatus.INTERRUPTED.value, 0) == 0
        and exec_counts.get(ExecutionStatus.ERROR.value, 0) == 0
        and exec_counts.get(ExecutionStatus.TIMED_OUT.value, 0) == 0
    )
    if safety_aborted:
        execution_outcome = "safety_aborted"
    elif run_state.status == "stopped" or exec_counts.get(ExecutionStatus.INTERRUPTED.value, 0) > 0:
        execution_outcome = "stopped_by_operator"
    elif not execution_finalized:
        execution_outcome = "in_progress"
    elif tool_exec_failures:
        execution_outcome = "finalized_with_errors"
    elif all_selected_tests_completed:
        execution_outcome = "completed_all_selected"
    else:
        execution_outcome = "completed_with_blockers_or_exclusions"

    hdiff = run_state.health_diff or {}
    if hdiff.get("critical_findings"):
        for f in hdiff["critical_findings"]:
            review_items.append(f"Health diff critical: {f}")
    unavailable_health = [
        f"{k}={v}" for k, v in (hdiff.get("metric_status") or {}).items()
        if v in ("unavailable", "baseline_missing", "post_missing", "counter_reset")
    ]

    qual_scope, qual_detail = determine_qualification_scope(run_state, profile, inventory=inventory, env_dict=env_dict)
    is_project_qual_eligible = qual_scope in ("dell_r760_hardware_qualification", "project_hardware_acceptance")

    all_evaluated_passed = (
        is_project_qual_eligible
        and not safety_aborted
        and acc_counts.get(AcceptanceStatus.FAIL.value, 0) == 0
        and acc_counts.get(AcceptanceStatus.REVIEW_REQUIRED.value, 0) == 0
        and not hdiff.get("critical_findings")
        and not hdiff.get("error")
        and not safety_incidents
        and not tool_exec_failures
        and not not_executed_after_abort
        and not incomplete_tests
        and not missing_evidence_tests
        and not infra_missing
        and acc_counts.get(AcceptanceStatus.PASS.value, 0) > 0
        and all_mandatory_passed
    )

    if safety_aborted:
        eng_acc_status = "REJECTED_SAFETY_ABORT"
    elif acc_counts.get(AcceptanceStatus.FAIL.value, 0) > 0 or hdiff.get("critical_findings") or confirmed_hw_failures:
        eng_acc_status = "FAILED_CRITERIA"
    elif all_evaluated_passed:
        eng_acc_status = "CRITERIA_SATISFIED_PENDING_SIGNOFF"
    else:
        eng_acc_status = "REVIEW_OR_PENDING"

    sh_res = results.get("storage_health_check")
    sh_metrics = (sh_res.metrics if sh_res and isinstance(sh_res.metrics, dict) else {}) or {}
    inv_storage = (inventory or {}).get("storage") or {}
    pd_audit = sh_metrics.get("physical_disk_audit") or inv_storage.get("physical_disk_audit") or {}
    storage_domains = pd_audit.get("verification_domains") or {}
    if storage_domains:
        storage_domains = dict(storage_domains)
        if st_excluded:
            storage_domains["storage_performance_testing"] = {
                "status": "EXCLUDED_FROM_SCOPE",
                "excluded": True,
                "reason": st_excl_reason,
                "excluded_tests": excluded_from_scope_tests,
                "detail": st_excl_reason,
            }

    actual_total_duration_s: float | None = None
    t_start_raw = getattr(run_state, "started_at", None) or getattr(run_state, "created_at", None)
    t_end_raw = getattr(run_state, "completed_at", None) or getattr(run_state, "updated_at", None)
    if t_start_raw and t_end_raw:
        try:
            t_start = datetime.fromisoformat(str(t_start_raw))
            t_end = datetime.fromisoformat(str(t_end_raw))
            actual_total_duration_s = max(0.0, round((t_end - t_start).total_seconds(), 2))
        except (TypeError, ValueError):
            actual_total_duration_s = None
    if actual_total_duration_s is None:
        actual_total_duration_s = round(sum(float(r.duration_s or 0.0) for r in results.values()), 2)

    is_rapid_screening = bool(qual_scope == "rapid_screening" or profile.get("inspection_scope") == "rapid_screening")
    outstanding_reqs: list[str] = []
    mem_int_res = results.get("mem_integrity")
    if mem_int_res and isinstance(mem_int_res.metrics, dict):
        if mem_int_res.metrics.get("time_budget_reached") and not mem_int_res.metrics.get("complete"):
            outstanding_reqs.append(
                "Full multi-pass memory integrity sweep not completed (time-budgeted screening only)."
            )
    if st_excluded:
        outstanding_reqs.append(
            "Storage performance and sustained write stress excluded (unconfigured physical disks / no Virtual Disks)."
        )
    if is_rapid_screening:
        burn_res = results.get("system_burnin")
        burn_cfg_s = (
            ((burn_res.configured_duration or {}).get("seconds") if burn_res else None)
            or (tests_cfg.get("parameters") or {}).get("burnin_duration_s")
        )
        if burn_cfg_s is not None and int(burn_cfg_s) < 3600:
            outstanding_reqs.append(
                f"Extended multi-hour system burn-in not performed ({int(burn_cfg_s)}s Rapid Screening burn-in only)."
            )
    if infra_missing:
        outstanding_reqs.append(
            f"Infrastructure-dependent network throughput tests not completed: {', '.join(infra_missing)}."
        )

    return {
        "execution_finalized": execution_finalized,
        "execution_completed": execution_completed,
        "all_selected_tests_completed": all_selected_tests_completed,
        "all_mandatory_completed": all_mandatory_completed,
        "safety_aborted": safety_aborted,
        "execution_outcome": execution_outcome,
        "engineering_acceptance_status": eng_acc_status,
        "all_applicable_criteria_satisfied": all_evaluated_passed,
        "qualification_scope": qual_scope,
        "qualification_assessment": qual_detail,
        "is_rapid_screening": is_rapid_screening,
        "actual_total_duration_s": actual_total_duration_s,
        "outstanding_verification_requirements": outstanding_reqs,
        "final_engineering_approval": (run_state.human_approval or {}).get("status", "PENDING_HUMAN_REVIEW"),
        "total_tests": len(results),
        "execution_counts": exec_counts,
        "acceptance_counts": acc_counts,
        "verification_types": verification_types,
        "by_category": by_category,
        "storage_performance_excluded": st_excluded,
        "storage_performance_exclusion_reason": st_excl_reason if st_excluded else "",
        "excluded_from_scope_tests": excluded_from_scope_tests,
        "storage_verification_domains": storage_domains,
        "physical_disk_review_items": list(pd_audit.get("review_items") or []),
        "confirmed_hardware_failures": confirmed_hw_failures,
        "tool_execution_failures": tool_exec_failures,
        "safety_incidents": safety_incidents,
        "not_executed_after_abort": not_executed_after_abort,
        "incomplete_tests": incomplete_tests,
        "missing_evidence_tests": missing_evidence_tests,
        "unavailable_health_metrics": unavailable_health,
        "pending_engineering_decisions": pending_decisions,
        "infrastructure_acceptance_missing": infra_missing,
        "failed_tests": failed_tests,
        "blocked_tests": blocked_tests,
        "skipped_or_interrupted_tests": skipped_tests,
        "review_items": review_items,
    }

