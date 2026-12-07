"""Cumulative non-destructive storage write budget tracker and dual-limit planner."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.util import now_iso, read_json, read_text, write_json

_MIB = 1024 * 1024
_GIB = 1024 * 1024 * 1024

STORAGE_WORKLOAD_PROFILES: dict[str, dict[str, Any]] = {
    "storage_fio_seq_read": {"write_fraction": 0.0, "is_write_intensive": False, "dataset_prep_writes": True, "verify": False, "kind": "seq_read"},
    "storage_fio_rand_read": {"write_fraction": 0.0, "is_write_intensive": False, "dataset_prep_writes": True, "verify": False, "kind": "rand_read"},
    "storage_fio_seq_write": {"write_fraction": 1.0, "is_write_intensive": True, "dataset_prep_writes": False, "verify": False, "kind": "seq_write"},
    "storage_fio_rand_write": {"write_fraction": 1.0, "is_write_intensive": True, "dataset_prep_writes": False, "verify": False, "kind": "rand_write"},
    "storage_fio_mixed_rw": {"write_fraction": 0.30, "is_write_intensive": True, "dataset_prep_writes": True, "verify": False, "kind": "mixed_rw"},
    "storage_fio_sustained": {"write_fraction": 1.0, "is_write_intensive": True, "dataset_prep_writes": False, "verify": False, "kind": "sustained"},
    "storage_fio_verify": {"write_fraction": 1.0, "is_write_intensive": True, "dataset_prep_writes": False, "verify": True, "kind": "verify"},
    "system_burnin_storage": {"write_fraction": 0.30, "is_write_intensive": True, "dataset_prep_writes": True, "verify": False, "kind": "burnin_randrw"},
}


def target_key_for_meta(target_meta: dict[str, Any] | None, fallback_path: str | Path | None = None) -> str:
    if target_meta and target_meta.get("resolved_path"):
        return str(target_meta["resolved_path"])
    return str(Path(fallback_path).resolve()) if fallback_path else "unconfigured"


def _raid_attribution_info(inventory: dict[str, Any], target_meta: dict[str, Any] | None) -> dict[str, Any]:
    storage = inventory.get("storage") or {}
    vds = storage.get("virtual_disks") or []
    backing = set((target_meta or {}).get("backing_disks") or [])
    matched_vds = [
        {
            "dg_vd": v.get("dg_vd"),
            "raid_level": v.get("raid_level"),
            "state": v.get("state"),
            "os_device": v.get("os_device"),
        }
        for v in vds
        if not backing or any(b in str(v.get("os_device") or "") for b in backing)
    ]
    md_arrays = (target_meta or {}).get("md_arrays") or []
    if matched_vds or md_arrays or storage.get("raid_controllers_detected"):
        lim = (
            "Hardware/software RAID present: logical OS host writes differ from physical NAND/media writes "
            "due to RAID parity/mirroring multiplication, controller cache coalescing, and SSD write amplification."
        )
    else:
        lim = (
            "Logical host bytes written may differ from actual physical NAND writes due to filesystem metadata, "
            "controller/SSD write amplification, TRIM, and garbage collection."
        )
    return {
        "virtual_disks": matched_vds,
        "md_arrays": list(md_arrays),
        "backing_disks": sorted(backing),
        "physical_write_attribution_limitation": lim,
    }


def resolve_target_write_budget(
    profile: dict[str, Any],
    run_config: dict[str, Any],
    inventory: dict[str, Any],
    target_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Determine approved logical write budget without inventing universal SSD endurance numbers."""
    pol = profile.get("safety_policies") or {}
    approval_required = bool(pol.get("require_storage_write_approval", False))
    op_budget_gb = run_config.get("storage_write_budget_gb")
    pol_budget_gb = pol.get("storage_write_budget_gb")
    explicit_approved = bool(run_config.get("approve_storage_writes"))

    approved_bytes: int | None = None
    source = "unapproved"
    if explicit_approved or not approval_required:
        if op_budget_gb is not None:
            approved_bytes = max(0, int(float(op_budget_gb) * _GIB))
            source = "operator_approved" if explicit_approved else "operator_budget_no_gate"
        elif pol_budget_gb is not None:
            approved_bytes = max(0, int(float(pol_budget_gb) * _GIB))
            source = "operator_approved_profile_ceiling" if explicit_approved else "profile_policy"
        else:
            free_b = int((target_meta or {}).get("free_bytes") or (64 * _GIB))
            approved_bytes = max(256 * _MIB, min(32 * _GIB, int(free_b * 0.25)))
            source = "operator_approved_derived" if explicit_approved else "derived_conservative_cap"
    else:
        source = "awaiting_operator_approval"

    is_approved = bool(
        (not approval_required or explicit_approved)
        and approved_bytes is not None
        and approved_bytes > 0
    )
    raid_info = _raid_attribution_info(inventory, target_meta)
    return {
        "approval_required": approval_required,
        "approved": is_approved,
        "approved_budget_bytes": approved_bytes,
        "approved_budget_gb": round(approved_bytes / _GIB, 3) if approved_bytes is not None else None,
        "policy_ceiling_gb": float(pol_budget_gb) if pol_budget_gb is not None else None,
        "requested_budget_gb": float(op_budget_gb) if op_budget_gb is not None else None,
        "budget_source": source,
        "policy_note": pol.get("storage_write_budget_policy_note")
        or "Cumulative logical write budget tracks dataset init, seq/rand/mixed writes, verify, and burn-in I/O.",
        "raid_info": raid_info,
        "endurance_counters_before": _capture_target_disk_counters(inventory, target_meta),
    }


def _capture_target_disk_counters(inventory: dict[str, Any], target_meta: dict[str, Any] | None) -> dict[str, Any]:
    backing = set((target_meta or {}).get("backing_disks") or [])
    out: dict[str, Any] = {}
    for d in (inventory.get("storage") or {}).get("os_disks") or []:
        name = str(d.get("name") or "")
        if backing and name not in backing:
            continue
        out[name or "disk"] = {
            "model": d.get("model"),
            "serial": d.get("serial"),
            "tran": d.get("tran"),
            "size_bytes": d.get("size_bytes"),
        }
    return out


class StorageWriteBudgetTracker:
    """Tracks and enforces cumulative storage write budgets across an inspection run."""

    def __init__(self, run_dir: Path, profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]):
        self.run_dir = Path(run_dir)
        self.profile = profile
        self.inventory = inventory
        self.run_config = run_config
        self.file_path = self.run_dir / "evidence" / "storage_write_budget.json"
        existing = read_json(self.file_path)
        self.data: dict[str, Any] = (
            existing
            if isinstance(existing, dict) and isinstance(existing.get("targets"), dict)
            else {"schema_version": 1, "updated_at": now_iso(), "targets": {}}
        )

    def ensure_target(self, target_meta: dict[str, Any] | None, target_path: str | Path | None = None) -> tuple[str, dict[str, Any]]:
        tkey = target_key_for_meta(target_meta, target_path)
        rec = self.data["targets"].get(tkey)
        spec = resolve_target_write_budget(self.profile, self.run_config, self.inventory, target_meta)
        if rec is None:
            rec = {
                "target_path": tkey,
                **spec,
                "planned_logical_write_bytes": 0,
                "actual_logical_write_bytes": 0,
                "remaining_budget_bytes": spec["approved_budget_bytes"] if spec["approved_budget_bytes"] is not None else 0,
                "events": [],
            }
            self.data["targets"][tkey] = rec
        else:
            # Refresh approval/budget ceiling while preserving already-consumed bytes
            rec["approval_required"] = spec["approval_required"]
            rec["approved"] = spec["approved"]
            rec["approved_budget_bytes"] = spec["approved_budget_bytes"]
            rec["approved_budget_gb"] = spec["approved_budget_gb"]
            rec["budget_source"] = spec["budget_source"]
            rec["raid_info"] = spec["raid_info"]
            if spec["approved_budget_bytes"] is not None:
                rec["remaining_budget_bytes"] = max(0, int(spec["approved_budget_bytes"]) - int(rec["actual_logical_write_bytes"]))
        self._persist()
        return tkey, rec

    def _persist(self) -> None:
        self.data["updated_at"] = now_iso()
        write_json(self.file_path, self.data)

    def check_and_plan_workload(
        self,
        test_id: str,
        target_meta: dict[str, Any] | None,
        *,
        dataset_bytes: int,
        runtime_s: int = 0,
        target_path: str | Path | None = None,
        numjobs: int = 1,
        warmup_bytes: int = 0,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Validate write approval and compute remaining write-budget caps across all fio jobs, prep, and warmup."""
        wprof = STORAGE_WORKLOAD_PROFILES.get(
            test_id,
            {"write_fraction": 1.0, "is_write_intensive": True, "dataset_prep_writes": False, "verify": False, "kind": test_id},
        )
        tkey, rec = self.ensure_target(target_meta, target_path)
        req_jobs = max(1, int(numjobs))
        warmup_b = max(0, int(warmup_bytes))

        if (wprof["is_write_intensive"] or wprof.get("dataset_prep_writes")) and rec["approval_required"] and not rec["approved"]:
            return False, (
                f"Storage workload '{test_id}' writes to storage (dataset init or write/verify I/O) and requires "
                "explicit operator approval (--approve-storage-writes); a profile budget ceiling is not approval."
            ), {"target_path": tkey, "remaining_budget_bytes": 0}

        budget_total = rec.get("approved_budget_bytes")
        if budget_total is None or budget_total <= 0:
            if wprof["is_write_intensive"]:
                return False, "No positive approved storage write budget configured.", {"target_path": tkey, "remaining_budget_bytes": 0}
            return True, "", {
                "target_path": tkey,
                "dataset_prep_bytes": dataset_bytes,
                "warmup_bytes": warmup_b,
                "effective_numjobs": req_jobs,
                "per_job_io_size_mb": None,
                "per_job_io_size_bytes": None,
                "capped_dataset_mb": max(1, dataset_bytes // _MIB),
                "capped_io_size_bytes": None,
                "capped_io_size_mb": None,
                "remaining_budget_bytes": 0,
            }

        remaining = max(0, int(budget_total) - int(rec.get("actual_logical_write_bytes") or 0))
        rec["remaining_budget_bytes"] = remaining
        wf = float(wprof["write_fraction"])

        if wf == 0.0:
            # Read benchmark still allocates/writes dataset_bytes on initial file creation (plus any warmup writes)
            needed = dataset_bytes + warmup_b
            if remaining < needed:
                return False, (
                    f"Cumulative storage write budget exhausted for {tkey}: remaining {remaining // _MIB} MiB "
                    f"< dataset initialization + warmup size {needed // _MIB} MiB."
                ), {"target_path": tkey, "remaining_budget_bytes": remaining}
            planned_writes = needed
            rec["planned_logical_write_bytes"] = int(rec.get("planned_logical_write_bytes") or 0) + planned_writes
            self._persist()
            return True, "", {
                "target_path": tkey,
                "dataset_prep_bytes": dataset_bytes,
                "warmup_bytes": warmup_b,
                "effective_numjobs": req_jobs,
                "per_job_io_size_mb": None,
                "per_job_io_size_bytes": None,
                "capped_dataset_mb": max(1, dataset_bytes // _MIB),
                "planned_write_bytes": planned_writes,
                "capped_io_size_bytes": None,
                "capped_io_size_mb": None,
                "write_fraction": 0.0,
                "time_based": 1,
                "remaining_budget_bytes": remaining,
                "raid_limitation": rec["raid_info"]["physical_write_attribution_limitation"],
            }

        avail_for_fio = max(0, remaining - warmup_b)
        # Write / Mixed / Verify workload: total logical writes across ALL jobs bounded strictly by remaining budget.
        min_needed = dataset_bytes if wprof["verify"] else min(dataset_bytes, max(16 * _MIB, int(dataset_bytes * wf)))
        if avail_for_fio < min_needed:
            return False, (
                f"Cumulative storage write budget exhausted on {tkey}: remaining {avail_for_fio // _MIB} MiB "
                f"(after {warmup_b // _MIB} MiB warmup) < minimum required {min_needed // _MIB} MiB "
                f"(consumed {int(rec['actual_logical_write_bytes']) // _MIB} / {int(budget_total) // _MIB} MiB)."
            ), {"target_path": tkey, "remaining_budget_bytes": remaining}

        prep_b = 0
        dataset_mib = max(1, dataset_bytes // _MIB)
        avail_mib = max(1, avail_for_fio // _MIB)
        if wprof["verify"]:
            total_io_cap = min(dataset_bytes, avail_for_fio)
            planned_writes = total_io_cap + warmup_b
            capped_dataset_mib = min(dataset_mib, avail_mib)
        elif wf >= 1.0:
            total_io_cap = avail_for_fio
            planned_writes = avail_for_fio + warmup_b
            capped_dataset_mib = min(dataset_mib, avail_mib)
        else:
            # Mixed R/W (e.g. 70/30): reserve file-layout preparation writes plus I/O write fraction inside avail_for_fio.
            prep_b = min(dataset_bytes, max(16 * _MIB, avail_for_fio // 2))
            io_write_budget = max(0, avail_for_fio - prep_b)
            if io_write_budget < _MIB:
                prep_b = min(dataset_bytes, max(_MIB, avail_for_fio // 2))
                io_write_budget = max(0, avail_for_fio - prep_b)
            capped_dataset_mib = max(1, prep_b // _MIB)
            total_io_cap = max(_MIB, int(io_write_budget / wf)) if io_write_budget >= _MIB else _MIB
            planned_writes = min(remaining, warmup_b + prep_b + int(total_io_cap * wf))

        # Distribute io_size evenly across jobs so per_job_io_cap * effective_numjobs NEVER exceeds total_io_cap!
        total_cap_mib = max(1, total_io_cap // _MIB)
        effective_numjobs = min(req_jobs, total_cap_mib)
        per_job_mib = max(1, total_cap_mib // effective_numjobs)
        actual_total_io_mib = per_job_mib * effective_numjobs

        rec["planned_logical_write_bytes"] = int(rec.get("planned_logical_write_bytes") or 0) + planned_writes
        self._persist()
        return True, "", {
            "target_path": tkey,
            "dataset_prep_bytes": prep_b,
            "warmup_bytes": warmup_b,
            "planned_write_bytes": planned_writes,
            "requested_numjobs": req_jobs,
            "effective_numjobs": effective_numjobs,
            "per_job_io_size_mb": per_job_mib,
            "per_job_io_size_bytes": per_job_mib * _MIB,
            "capped_dataset_mb": capped_dataset_mib,
            "capped_io_size_bytes": actual_total_io_mib * _MIB,
            "capped_io_size_mb": actual_total_io_mib,
            "write_fraction": wf,
            "time_based": 0,  # Enforces whichever finishes first: runtime or per-job io_size
            "runtime_limit_s": runtime_s,
            "remaining_budget_bytes": remaining,
            "raid_limitation": rec["raid_info"]["physical_write_attribution_limitation"],
        }

    def record_actual_writes(
        self,
        test_id: str,
        target_meta: dict[str, Any] | None,
        *,
        dataset_prep_bytes: int,
        fio_write_bytes: int,
        actual_runtime_s: float,
        runtime_limit_s: int | None,
        capped_io_size_bytes: int | None,
        target_path: str | Path | None = None,
        attempt_status: str = "completed",
    ) -> dict[str, Any]:
        tkey, rec = self.ensure_target(target_meta, target_path)
        total_written = max(0, int(dataset_prep_bytes)) + max(0, int(fio_write_bytes))
        rec["actual_logical_write_bytes"] = int(rec.get("actual_logical_write_bytes") or 0) + total_written
        budget = rec.get("approved_budget_bytes")
        if budget is not None:
            rec["remaining_budget_bytes"] = max(0, int(budget) - int(rec["actual_logical_write_bytes"]))

        stopped_by = attempt_status if attempt_status not in ("completed", "") else "completed"
        if attempt_status == "completed":
            if capped_io_size_bytes and fio_write_bytes > 0 and runtime_limit_s and actual_runtime_s < 0.9 * float(runtime_limit_s):
                stopped_by = "write_budget_limit"
            elif runtime_limit_s and actual_runtime_s >= 0.9 * float(runtime_limit_s):
                stopped_by = "runtime_limit"

        ev = {
            "recorded_at": now_iso(),
            "test_id": test_id,
            "attempt_status": attempt_status,
            "dataset_prep_bytes": int(dataset_prep_bytes),
            "fio_write_bytes": int(fio_write_bytes),
            "total_logical_write_bytes": total_written,
            "capped_io_size_bytes": capped_io_size_bytes,
            "runtime_limit_s": runtime_limit_s,
            "actual_runtime_s": round(float(actual_runtime_s), 2),
            "stopped_by": stopped_by,
        }
        rec["events"].append(ev)
        self._persist()
        return ev

    def snapshot(self) -> dict[str, Any]:
        return {
            "updated_at": self.data.get("updated_at"),
            "targets": dict(self.data.get("targets") or {}),
        }

