"""Engineering acceptance evaluator strictly separated from execution status."""
from __future__ import annotations

from typing import Any

from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult, TestSpec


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

    if result.execution_status in (ExecutionStatus.ABORTED, ExecutionStatus.ERROR):
        notes.append(f"Execution ended as {result.execution_status.value}: {result.blocker_reason or 'see logs'}")
        return AcceptanceStatus.FAIL, notes

    if result.execution_status != ExecutionStatus.COMPLETED:
        notes.append(f"Not completed ({result.execution_status.value}): cannot grant acceptance.")
        return AcceptanceStatus.NOT_EVALUATED, notes

    # Check tool exit code if external command ran
    if result.exit_code not in (None, 0):
        notes.append(f"Tool exited with non-zero exit code {result.exit_code}.")
        return AcceptanceStatus.FAIL, notes

    # Check post-test hardware error deltas if available
    thresholds = profile.get("acceptance_thresholds") or {}
    if health_diff:
        if thresholds.get("require_zero_new_uncorrectable_errors", True):
            if health_diff.get("new_ecc_ue", 0) > 0:
                notes.append(f"New uncorrectable ECC errors detected: {health_diff['new_ecc_ue']}")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("new_mce", 0) > 0:
                notes.append(f"New Machine Check Exceptions detected: {health_diff['new_mce']}")
                return AcceptanceStatus.FAIL, notes
            if health_diff.get("new_pcie_aer_fatal", 0) > 0:
                notes.append(f"New PCIe AER fatal errors detected: {health_diff['new_pcie_aer_fatal']}")
                return AcceptanceStatus.FAIL, notes
        max_ce = thresholds.get("max_new_correctable_ecc_per_run")
        if max_ce is not None and health_diff.get("new_ecc_ce", 0) > int(max_ce):
            notes.append(f"New correctable ECC errors ({health_diff['new_ecc_ce']}) exceed threshold ({max_ce}).")
            return AcceptanceStatus.FAIL, notes

    # Delegate to test-specific evaluator if defined
    if spec and spec.evaluate_acceptance:
        status, mod_notes = spec.evaluate_acceptance(result, profile, inventory, health_diff)
        notes.extend(mod_notes)
        return status, notes

    notes.append("Execution completed cleanly; no threshold rules configured.")
    return AcceptanceStatus.NOT_EVALUATED, notes


def compute_run_summary(run_state: RunState, profile: dict[str, Any]) -> dict[str, Any]:
    """Summarize execution coverage and acceptance without inventing an overall numeric score."""
    mandatory_ids = list((profile.get("tests") or {}).get("mandatory") or [])
    results = run_state.results

    exec_counts: dict[str, int] = {s.value: 0 for s in ExecutionStatus}
    acc_counts: dict[str, int] = {s.value: 0 for s in AcceptanceStatus}
    by_category: dict[str, dict[str, int]] = {}

    failed_tests: list[str] = []
    blocked_tests: list[str] = []
    skipped_tests: list[str] = []
    review_items: list[str] = []

    for tid, res in results.items():
        es = res.execution_status.value
        ac = res.acceptance_status.value
        exec_counts[es] = exec_counts.get(es, 0) + 1
        acc_counts[ac] = acc_counts.get(ac, 0) + 1

        cat = by_category.setdefault(res.category, {"total": 0, "completed": 0, "passed": 0, "failed": 0, "blocked": 0})
        cat["total"] += 1
        if res.execution_status == ExecutionStatus.COMPLETED:
            cat["completed"] += 1
        if res.acceptance_status == AcceptanceStatus.PASS:
            cat["passed"] += 1
        if res.acceptance_status == AcceptanceStatus.FAIL:
            cat["failed"] += 1
            failed_tests.append(tid)
        if res.execution_status == ExecutionStatus.BLOCKED:
            cat["blocked"] += 1
            blocked_tests.append(tid)
        if res.execution_status in (ExecutionStatus.SKIPPED, ExecutionStatus.NOT_APPLICABLE, ExecutionStatus.INTERRUPTED):
            skipped_tests.append(tid)
        if res.acceptance_status == AcceptanceStatus.REVIEW_REQUIRED:
            review_items.append(f"{tid}: {'; '.join(res.acceptance_notes) or 'review required'}")

    mandatory_present = [m for m in mandatory_ids if m in results]
    all_mandatory_completed = bool(mandatory_present) and all(
        results[m].execution_status == ExecutionStatus.COMPLETED for m in mandatory_ids if m in results
    ) and all(m in results for m in mandatory_ids)

    execution_completed = bool(results) and all(
        r.execution_status not in (ExecutionStatus.PENDING, ExecutionStatus.RUNNING, ExecutionStatus.INTERRUPTED)
        for r in results.values()
    )

    hdiff = run_state.health_diff or {}
    if hdiff.get("critical_findings"):
        for f in hdiff["critical_findings"]:
            review_items.append(f"Health diff critical: {f}")

    all_evaluated_passed = (
        acc_counts.get(AcceptanceStatus.FAIL.value, 0) == 0
        and not hdiff.get("critical_findings")
        and acc_counts.get(AcceptanceStatus.PASS.value, 0) > 0
        and all_mandatory_completed
    )

    return {
        "execution_completed": execution_completed,
        "all_mandatory_completed": all_mandatory_completed,
        "all_applicable_criteria_satisfied": all_evaluated_passed,
        "final_engineering_approval": (run_state.human_approval or {}).get("status", "PENDING_HUMAN_REVIEW"),
        "total_tests": len(results),
        "execution_counts": exec_counts,
        "acceptance_counts": acc_counts,
        "by_category": by_category,
        "failed_tests": failed_tests,
        "blocked_tests": blocked_tests,
        "skipped_or_interrupted_tests": skipped_tests,
        "review_items": review_items,
    }

