"""Guided assisted redundancy & failover verification module.

Never disconnects power, pulls drives, or modifies interfaces automatically.
All physical operations require explicit operator confirmation and prerequisites.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.models import (
    AcceptanceStatus,
    BlockerScope,
    CommandPlan,
    ExecutionStatus,
    PreconditionResult,
    TestReadinessState,
    TestResult,
    TestSpec,
)
from app.safety.guards import management_interfaces_for_run


def _psu_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    psus = (inventory.get("power_cooling") or {}).get("psus") or []
    if len(psus) < 2:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            reason=f"PSU redundancy requires >= 2 detected PSUs (found {len(psus)}).",
            remediation="Verify PSU installation or enable Redfish/IPMI PSU telemetry.",
        )
    # Verify remaining PSU capacity supports observed load
    capacities = [p.get("capacity_watts") or p.get("max_watts") for p in psus if (p.get("capacity_watts") or p.get("max_watts"))]
    cur_load = (inventory.get("power_cooling") or {}).get("power_watts")
    if capacities and cur_load and min(capacities) < cur_load * 1.15:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.SAFETY_ABORT,
            reason=f"Single PSU capacity ({min(capacities)}W) insufficient for safe failover headroom over {cur_load}W load.",
        )
    if not (run_config.get("assisted_confirmations") or {}).get("assist_psu_redundancy"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.SKIPPED,
            blocker_scope=BlockerScope.OPTIONAL,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="redundancy",
            reason="Assisted technician test requires interactive confirmation in Redundancy Testing.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _raid_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    vds = (inventory.get("storage") or {}).get("virtual_disks") or []
    redundant = [v for v in vds if str(v.get("raid_level", "")).upper() in ("RAID1", "RAID5", "RAID6", "RAID10", "R1", "R5", "R6", "R10")]
    if not redundant:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            reason="No redundant RAID virtual disks detected via PERCCLI; RAID failover test blocked.",
        )
    if any(v.get("degraded") for v in vds):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.SAFETY_ABORT,
            reason="Array is already degraded; cannot start assisted RAID failover test.",
        )
    if not (run_config.get("assisted_confirmations") or {}).get("assist_raid_failover"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.SKIPPED,
            blocker_scope=BlockerScope.OPTIONAL,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="redundancy",
            reason="Requires explicit authorization and interactive technician confirmation.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _nic_failover_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    ports = (inventory.get("network") or {}).get("physical_ports") or []
    mgmt = management_interfaces_for_run(inventory, run_config)
    non_mgmt = [p for p in ports if p.get("ifname") not in mgmt]
    if not non_mgmt:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            reason="No non-management network ports available for safe link-failover observation.",
        )
    if not (run_config.get("assisted_confirmations") or {}).get("assist_nic_failover"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.SKIPPED,
            blocker_scope=BlockerScope.OPTIONAL,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="redundancy",
            reason="Assisted NIC failover requires interactive technician confirmation.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _generic_assisted_precheck(test_id: str):
    def _pre(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
        if not (run_config.get("assisted_confirmations") or {}).get(test_id):
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.SKIPPED,
                blocker_scope=BlockerScope.OPTIONAL,
                readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
                action_target="redundancy",
                reason="Assisted manual test requires technician confirmation in Redundancy Testing.",
            )
        return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)
    return _pre


def _run_assisted_record(test_id: str, instruction: str):
    def _fn(run_config: dict[str, Any], run_state: Any = None, **_: Any) -> dict[str, Any]:
        rec = (run_config.get("assisted_observations") or {}).get(test_id) or {}
        if run_state:
            run_state.assisted_records[test_id] = rec
        return {
            "instruction": instruction,
            "operator": rec.get("operator", ""),
            "observed_outcome": rec.get("outcome", "recorded"),
            "notes": rec.get("notes", ""),
            "_stdout_log": f"Assisted test {test_id}: outcome={rec.get('outcome', 'recorded')} notes={rec.get('notes', '')}\n",
        }
    return _fn


def _eval_assisted(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    outcome = str(res.metrics.get("observed_outcome") or "").lower()
    if outcome == "pass":
        return AcceptanceStatus.PASS, [f"Operator verified pass: {res.metrics.get('notes', '')}"]
    if outcome == "fail":
        return AcceptanceStatus.FAIL, [f"Operator reported failure: {res.metrics.get('notes', '')}"]
    return AcceptanceStatus.REVIEW_REQUIRED, ["Assisted observation recorded; requires engineering review."]


ASSISTED_PROCEDURES = {
    "assist_psu_redundancy": "Unplug AC feed from PSU2 while observing PSU1 load & health, verify redundancy alert and recovery on reconnect.",
    "assist_nic_failover": "Disconnect test NIC port cable (non-management), confirm link-down detection, reconnect and verify negotiated speed.",
    "assist_raid_failover": "With explicit authorization on approved test VD, pull/fail one redundant drive, observe degraded state, reinsert and observe rebuild.",
    "assist_hotswap": "Verify drive/fan hot-swap detection and normal health recovery.",
    "assist_warm_reboot": "Perform OS warm reboot, confirm clean POST, boot, and all hardware inventory intact.",
    "assist_cold_boot": "Perform AC power cycle / cold boot and verify POST and hardware discovery.",
    "assist_power_recovery": "Verify AC power-loss recovery policy (Power On / Last State).",
    "assist_bmc_remote_mgmt": "Verify iDRAC/BMC web/Redfish/Virtual Console accessibility from remote management station.",
}


def get_tests() -> list[TestSpec]:
    specs = [
        ("assist_psu_redundancy", "Assisted PSU Redundancy & Feed Failover", _psu_precheck),
        ("assist_nic_failover", "Assisted Network Link Failover & Recovery", _nic_failover_precheck),
        ("assist_raid_failover", "Assisted RAID Degraded & Rebuild Observation", _raid_precheck),
        ("assist_hotswap", "Assisted Hot-Swap Verification", _generic_assisted_precheck("assist_hotswap")),
        ("assist_warm_reboot", "Assisted Warm Reboot Verification", _generic_assisted_precheck("assist_warm_reboot")),
        ("assist_cold_boot", "Assisted Cold Boot Verification", _generic_assisted_precheck("assist_cold_boot")),
        ("assist_power_recovery", "Assisted Power Recovery Behavior", _generic_assisted_precheck("assist_power_recovery")),
        ("assist_bmc_remote_mgmt", "Assisted Remote Management (iDRAC) Check", _generic_assisted_precheck("assist_bmc_remote_mgmt")),
    ]
    return [
        TestSpec(
            test_id=tid,
            name=name,
            category="redundancy",
            description=ASSISTED_PROCEDURES[tid],
            risk_level="assisted",
            is_assisted=True,
            estimated_duration_s=120,
            native_control_label="Technician confirmation",
            precheck=pre,
            build_plan=lambda p, i, rc, ev, _tid=tid: CommandPlan(
                internal_fn=_run_assisted_record(_tid, ASSISTED_PROCEDURES[_tid]),
                target="assisted_technician",
            ),
            evaluate_acceptance=_eval_assisted,
        )
        for tid, name, pre in specs
    ]

