"""Storage testing module: controller/SMART/NVMe health and strictly guarded fio benchmarks."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_fio_json, parse_nvme_smart, parse_smartctl_json
from app.adapters.perccli import collect_perccli
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, BlockerScope, CommandPlan, ExecutionStatus, PreconditionResult, TestReadinessState, TestResult, TestSpec
from app.safety.guards import validate_storage_target
from app.safety.storage_budget import STORAGE_WORKLOAD_PROFILES, StorageWriteBudgetTracker
from app.safety.storage_workdir import StorageWorkdir, WorkdirError
from app.util import capture, safe_name, which, write_text

_FIO_PRESETS = (("30s", 30, "seconds"), ("1m", 1, "minutes"), ("5m", 5, "minutes"), ("15m", 15, "minutes"))
_FIO_SUSTAINED_PRESETS = (("3m", 3, "minutes"), ("15m", 15, "minutes"), ("1h", 1, "hours"), ("4h", 4, "hours"))


def _perccli_applicable(profile: dict[str, Any] | None, inventory: dict[str, Any]) -> bool:
    """Return True only when hardware/profile actually indicates a Dell PERC / MegaRAID controller."""
    storage = inventory.get("storage") or {}
    if storage.get("perccli_applicable") is True:
        return True
    if storage.get("raid_controllers_detected") or storage.get("controllers") or storage.get("virtual_disks"):
        return True
    markers = ("perc", "megaraid", "lsi", "broadcom", "avago", "smart array", "adaptec")
    for d in storage.get("os_disks") or []:
        ident = f"{d.get('vendor') or ''} {d.get('model') or ''}".lower()
        if any(m in ident for m in markers):
            return True
    exp_ctrl = str(((profile or {}).get("expected_hardware") or {}).get("storage_controller") or "").lower()
    return any(m in exp_ctrl for m in (*markers, "raid"))


def _run_storage_health(profile: dict[str, Any], inventory: dict[str, Any], evidence_dir: Path, **_: Any) -> dict[str, Any]:
    storage = inventory.get("storage") or {}
    raid_applicable = _perccli_applicable(profile, inventory)
    has_perc_bin = bool(which("perccli2") or which("perccli64") or which("perccli"))
    perc = collect_perccli() if (raid_applicable or has_perc_bin) else {
        "available": False, "controllers": [], "virtual_disks": [], "physical_disks": []
    }
    disks_health: list[dict[str, Any]] = []
    issues: list[str] = []
    limitations: list[str] = []

    if raid_applicable and not perc.get("available"):
        limitations.append(
            "PERCCLI2/PERCCLI unavailable for detected RAID controller: OS-visible virtual disks do not expose individual RAID physical drives."
        )

    for d in storage.get("os_disks") or []:
        dev = d.get("path") or f"/dev/{d.get('name')}"
        entry: dict[str, Any] = {"name": d.get("name"), "device": dev, "model": d.get("model"), "serial": d.get("serial"), "tran": d.get("tran")}
        if which("smartctl"):
            sc = capture(["smartctl", "-a", "-j", dev], timeout=15)
            if sc.stdout:
                parsed = parse_smartctl_json(sc.stdout)
                entry.update(parsed)
                if parsed.get("smart_passed") is False or parsed.get("predictive_failure"):
                    issues.append(f"SMART failure/predictive alert on {dev}")
        if d.get("tran") == "nvme" and which("nvme"):
            nv = capture(["nvme", "smart-log", dev, "-o", "json"], timeout=15)
            if nv.stdout:
                nvp = parse_nvme_smart(nv.stdout)
                entry["nvme"] = nvp
                if nvp.get("critical_warning"):
                    issues.append(f"NVMe critical_warning={nvp['critical_warning']} on {dev}")
        disks_health.append(entry)

    for vd in perc.get("virtual_disks") or []:
        if vd.get("degraded"):
            issues.append(f"RAID Virtual Disk {vd.get('dg_vd')} is {vd.get('state')}")
    vd_os_devs = [str(v.get("os_device") or "") for v in (perc.get("virtual_disks") or []) if v.get("os_device")]
    fallback_vd_dev = vd_os_devs[0] if vd_os_devs else (disks_health[0]["device"] if disks_health else None)
    for pd in perc.get("physical_disks") or []:
        if pd.get("degraded") or str(pd.get("smart_alert") or "").lower() == "yes" or (pd.get("predictive_failure") or 0) > 0:
            issues.append(
                f"RAID Physical Disk {pd.get('eid_slt')} state={pd.get('state')} "
                f"smart={pd.get('smart_alert')} pred_fail={pd.get('predictive_failure')}"
            )
        if pd.get("smart_alert") is None and pd.get("did") is not None and fallback_vd_dev and which("smartctl"):
            sc_pd = capture(["smartctl", "-a", "-j", "-d", f"megaraid,{pd['did']}", fallback_vd_dev], timeout=12)
            if sc_pd.stdout:
                parsed_pd = parse_smartctl_json(sc_pd.stdout)
                if parsed_pd.get("smart_passed") is not None:
                    pd["smartctl_passthrough"] = parsed_pd
                    if parsed_pd.get("smart_passed") is False or parsed_pd.get("predictive_failure"):
                        issues.append(f"SMART passthrough failure on RAID PD {pd.get('eid_slt')} (DID={pd.get('did')})")

    has_pd_smart = any(
        (pd.get("smart_alert") is not None or pd.get("smartctl_passthrough"))
        for pd in (perc.get("physical_disks") or [])
    )
    if raid_applicable and perc.get("available") and (perc.get("physical_disks") or []) and not has_pd_smart:
        limitations.append("PERCCLI detected physical drives without detailed SMART health fields.")

    log_lines = [
        f"RAID_Applicable={raid_applicable} Controllers={len(perc.get('controllers', []))} VDs={len(perc.get('virtual_disks', []))} "
        f"PDs={len(perc.get('physical_disks', []))} OS_Disks={len(disks_health)}",
        *[f"ISSUE: {i}" for i in issues],
        *[f"NOTE: {l}" for l in limitations],
    ]
    return {
        "perccli_applicable": raid_applicable,
        "perccli_available": bool(perc.get("available")),
        "controllers": perc.get("controllers", []),
        "virtual_disks": perc.get("virtual_disks", []),
        "physical_disks": perc.get("physical_disks", []),
        "os_disks_health": disks_health,
        "issues": issues,
        "limitations": limitations,
        "_stdout_log": "\n".join(log_lines) + "\n",
    }


def _eval_storage_health(res: TestResult, profile: dict[str, Any] | None = None, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    issues = list(res.metrics.get("issues") or [])
    exp_ctrl = ((profile or {}).get("expected_hardware") or {}).get("storage_controller")
    ctrls = res.metrics.get("controllers") or []
    if exp_ctrl and ctrls:
        models = [str(c.get("model") or "") for c in ctrls]
        if not any(exp_ctrl.lower() in m.lower() for m in models):
            issues.append(f"Expected storage controller '{exp_ctrl}', detected {models}")
    if issues:
        return AcceptanceStatus.FAIL, issues

    disks = res.metrics.get("os_disks_health") or []
    if not disks and not ctrls:
        return AcceptanceStatus.NOT_EVALUATED, ["No OS disks or RAID controllers were available to inspect."]
    lims = list(res.metrics.get("limitations") or [])
    if disks and not any(d.get("smart_passed") is not None or d.get("nvme") for d in disks) and not res.metrics.get("perccli_available"):
        lims.append("No SMART/NVMe/PERCCLI health telemetry readable for inspected disk(s).")
    if lims:
        return AcceptanceStatus.REVIEW_REQUIRED, lims
    return AcceptanceStatus.PASS, ["All inspected controllers, virtual disks, and drives report healthy status."]


def _storage_target_from_config(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]) -> tuple[str | None, int]:
    approved = run_config.get("approved_storage_targets") or []
    target = run_config.get("storage_target") or (approved[0] if approved else None)
    params = (profile.get("tests") or {}).get("parameters") or {}
    size_gb = float(run_config.get("fio_size_gb") or params.get("fio_size_gb") or 2)
    req_bytes = max(64 * 1024 * 1024, int(size_gb * (1024 ** 3)))
    return target, req_bytes


def _fio_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    target, req_bytes = _storage_target_from_config(profile, inventory, run_config)
    approved = run_config.get("approved_storage_targets") or []
    if not target and not approved:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:storage",
            reason="No approved non-OS storage test directory configured.",
            remediation="Approve a dedicated non-OS mounted directory in Storage Configuration.",
        )
    ok, reason, meta = validate_storage_target(
        target, approved, inventory, required_bytes=req_bytes, policy=profile.get("safety_policies")
    )
    if not ok:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            action_target="config:storage",
            reason=reason,
            remediation="Approve a valid dedicated non-OS mounted directory in Storage Configuration.",
        )
    pol = profile.get("safety_policies") or {}
    tid = str(run_config.get("_current_precheck_test_id") or "")
    wprof = STORAGE_WORKLOAD_PROFILES.get(tid)
    if wprof and (wprof["is_write_intensive"] or wprof.get("dataset_prep_writes")) and pol.get("require_storage_write_approval"):
        if not run_config.get("approve_storage_writes"):
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
                action_target="config:storage",
                reason=(
                    "Storage workload requires explicit operator write approval (--approve-storage-writes); "
                    "a profile budget ceiling does not grant approval."
                ),
                remediation="Explicitly approve storage writes and set a logical write budget (--approve-storage-writes --storage-write-budget-gb).",
            )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY, target_meta=meta)


def _build_fio_plan(test_id: str, preset_id: str, rw: str, bs: str, iodepth: int, numjobs: int,
                    rwmix: int | None = None, verify: bool = False):
    def _builder(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
        from app.modules import REGISTRY
        target, req_bytes = _storage_target_from_config(profile, inventory, run_config)
        approved = run_config.get("approved_storage_targets") or []
        pol = profile.get("safety_policies")
        ok, reason, meta = validate_storage_target(target, approved, inventory, required_bytes=req_bytes, policy=pol)
        if not ok:
            raise RuntimeError(reason)

        spec = REGISTRY[test_id]
        dspec = resolve_test_duration(spec, profile, run_config) if spec.supports_duration else None
        runtime_s = dspec.seconds if dspec is not None else 0
        size_mb = max(64, req_bytes // (1024 * 1024))
        fio_direct = int(run_config.get("fio_direct", 1))
        fio_ioengine = str(run_config.get("fio_ioengine", "libaio"))
        job_file = ev_dir / f"{preset_id}.fio"

        tracker = run_config.get("_write_budget_tracker")
        if tracker is None:
            tracker = StorageWriteBudgetTracker(ev_dir.parent, profile, inventory, run_config)
        ok_b, why_b, bplan = tracker.check_and_plan_workload(
            test_id,
            meta,
            dataset_bytes=size_mb * 1024 * 1024,
            runtime_s=runtime_s,
            target_path=meta["resolved_path"],
            numjobs=numjobs,
        )
        if not ok_b:
            raise RuntimeError(why_b)

        # Toolkit-owned directory + exclusively-created test file: never overwrites or adopts existing data.
        wd = StorageWorkdir(meta["resolved_path"], str(run_config.get("_run_id") or "run"),
                            expected_dev=os.stat(meta["resolved_path"]).st_dev, label=preset_id)
        try:
            wd.create()
            test_file = wd.new_file(f"{preset_id}.bin")
        except WorkdirError as exc:
            wd.cleanup()
            raise RuntimeError(str(exc)) from exc
        manifest = ev_dir / f"{preset_id}.workdir.json"
        wd.write_manifest(manifest)

        time_based = int(bplan.get("time_based", 0 if verify else 1))
        per_job_cap_mb = bplan.get("per_job_io_size_mb")
        eff_numjobs = int(bplan.get("effective_numjobs") or numjobs)
        eff_size_mb = int(bplan.get("capped_dataset_mb") or size_mb)
        lines = [
            "[global]",
            f"ioengine={fio_ioengine}",
            f"direct={fio_direct}",
            f"filename={test_file}",
            f"size={eff_size_mb}M",
            "fallocate=none" if (per_job_cap_mb and not verify) else "",
            f"io_size={per_job_cap_mb}M" if (per_job_cap_mb and not verify) else "",
            f"bs={bs}",
            f"iodepth={iodepth}",
            f"numjobs={eff_numjobs}",
            "unlink=0",
            f"time_based={time_based}",
            f"runtime={runtime_s}" if (runtime_s and not verify) else "",
            "group_reporting=1",
            "percentile_list=50:95:99:99.9",
            "",
            f"[{preset_id}]",
            f"rw={rw}",
        ]
        if rwmix is not None:
            lines.append(f"rwmixread={rwmix}")
        if verify:
            lines.extend(["verify=crc32c", "do_verify=1", "verify_fatal=1"])
        job_text = "\n".join(l for l in lines if l != "") + "\n"
        write_text(job_file, job_text)

        def _pre_exec() -> tuple[bool, str]:
            try:
                wd.verify()
            except WorkdirError as exc:
                return False, f"Storage target substitution detected: {exc}"
            ok2, reason2, _ = validate_storage_target(target, approved, inventory, required_bytes=req_bytes,
                                                       policy=pol, revalidate_meta=meta)
            return (ok2, reason2) if not ok2 else (True, "")

        def _cleanup() -> list[str]:
            left = wd.cleanup()
            wd.write_manifest(manifest)
            return left

        cache_policies = [
            f"{v.get('dg_vd')}:{v.get('cache_policy')}"
            for v in (inventory.get("storage") or {}).get("virtual_disks", [])
            if v.get("cache_policy")
        ]
        backing = meta.get("backing_disks") or ([meta["device"]] if meta.get("device") else [])
        timeout_s = compute_process_timeout(runtime_s if not verify else max(180, size_mb // 2))
        return CommandPlan(
            argv=["fio", "--output-format=json", str(job_file)],
            timeout_s=timeout_s,
            target=f"{meta['resolved_path']} (backing: {','.join(backing)})",
            configured_duration=dspec.to_dict() if dspec else None,
            parameters={
                "rw": rw, "bs": bs, "iodepth": iodepth, "numjobs": eff_numjobs,
                "requested_numjobs": numjobs,
                "runtime_s": runtime_s if not verify else None,
                "configured_duration": dspec.to_dict() if dspec else None,
                "ioengine": fio_ioengine, "direct": fio_direct,
                "size_mb": eff_size_mb, "rwmixread": rwmix, "verify": verify,
                "cache_policies": cache_policies, "job_file": str(job_file),
                "workdir": str(wd.path), "test_file_path": str(test_file),
                "backing_disks": list(backing),
                "write_budget_plan": bplan, "target_meta": meta,
            },
            pre_exec_check=_pre_exec,
            cleanup_fn=_cleanup,
            components=("cpu", "storage"),
            limitations=[
                f"File-based test ({size_mb} MiB) on {meta['fstype']} in a toolkit-owned directory; "
                "controller/OS caching may affect results if dataset <= controller cache."
            ],
        )
    return _builder


def _parse_fio(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_fio_json(stdout)
    m["cache_policies"] = plan.parameters.get("cache_policies", [])
    m["dataset_mb"] = plan.parameters.get("size_mb")
    bplan = plan.parameters.get("write_budget_plan") or {}
    m["write_budget_plan"] = bplan
    m["dataset_prep_write_bytes"] = int(bplan.get("dataset_prep_bytes") or 0)
    m["logical_write_bytes"] = int(bplan.get("dataset_prep_bytes") or 0) + int(m.get("write_io_bytes") or 0)
    capped_bytes = bplan.get("capped_io_size_bytes")
    m["write_budget_cap_bytes"] = capped_bytes
    runtime_s = plan.parameters.get("runtime_s")
    actual_ms = int(m.get("job_runtime_ms") or 0)
    if capped_bytes and runtime_s and actual_ms < 0.9 * float(runtime_s) * 1000 and int(m.get("total_io_bytes") or 0) >= int(capped_bytes * 0.9):
        m["stopped_by_write_budget"] = True
    return m


def _verify_estimate_range(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]) -> dict[str, Any]:
    params = (profile.get("tests") or {}).get("parameters") or {}
    size_gb = max(0.0625, float(run_config.get("fio_size_gb") or params.get("fio_size_gb") or 2))
    lo = max(2, int(size_gb * 2))
    hi = max(15, int(size_gb * 15))
    return {
        "known": False,
        "low_s": lo,
        "high_s": hi,
        "basis": f"fio CRC32C write+verify is completion-based: {size_gb:g} GiB (est. 2-15 s/GiB, device-dependent)",
    }


def _eval_fio(metric_key: str | None, threshold_key: str | None, kind: str = "benchmark"):
    def _eval(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
        m = res.metrics
        if not m or m.get("job_count") is None:
            return AcceptanceStatus.FAIL, ["fio produced no parseable results; test unsupported by evidence."]
        if m.get("io_errors", 0) > 0 or m.get("verify_failures", 0) > 0:
            return AcceptanceStatus.FAIL, [f"fio reported {m.get('io_errors', 0)} I/O error(s) / {m.get('verify_failures', 0)} verify failure(s)."]
        if not m.get("total_io_bytes"):
            return AcceptanceStatus.FAIL, ["fio completed but transferred 0 bytes; no workload evidence."]
        cfg = ((res.configured_duration or {}).get("seconds")) or 0
        if cfg and (m.get("job_runtime_ms") or 0) < 0.9 * cfg * 1000 and not m.get("stopped_by_write_budget"):
            return AcceptanceStatus.FAIL, [f"fio ran {(m.get('job_runtime_ms') or 0) / 1000:.0f}s of {cfg}s requested (premature end)."]
        if not metric_key or not threshold_key:
            if kind == "integrity":
                return AcceptanceStatus.PASS, ["CRC32C data integrity verification passed with zero I/O or verification errors."]
            note = (
                "Stopped cleanly upon reaching approved cumulative write budget limit before runtime expiry."
                if m.get("stopped_by_write_budget")
                else "Functional/stability result only: workload ran its full runtime with zero I/O errors (no performance acceptance is implied)."
            )
            return AcceptanceStatus.PASS, [note]
        val = m.get(metric_key)
        th = (profile.get("acceptance_thresholds") or {}).get(threshold_key)
        if th is None:
            return AcceptanceStatus.NOT_EVALUATED, [f"{metric_key}={val} measured; no acceptance threshold configured (performance not accepted)."]
        if val is not None and float(val) >= float(th):
            return AcceptanceStatus.PASS, [f"{metric_key}={val} >= threshold {th}."]
        return AcceptanceStatus.FAIL, [f"{metric_key}={val} < threshold {th}."]
    return _eval


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="storage_health_check",
            name="Storage Controller, RAID, SMART & NVMe Health",
            category="storage",
            description="Inspect PERC controller, virtual/physical disks, SMART attributes, and NVMe health logs.",
            optional_tools=("perccli", "smartctl", "nvme"),
            risk_level="low",
            estimated_duration_s=15,
            native_control_label="Health scan",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_storage_health, target="all_storage"),
            evaluate_acceptance=_eval_storage_health,
        ),
        TestSpec(
            test_id="storage_fio_seq_read",
            name="Storage Sequential Read (1M QD32)",
            category="storage",
            description="Non-destructive file-based sequential read benchmark inside approved directory.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="fio_runtime_s",
            duration_presets=_FIO_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_seq_read", "seq_read", "read", "1M", 32, 2),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio("read_mb_s", "storage_seq_read_min_mb_s"),
        ),
        TestSpec(
            test_id="storage_fio_seq_write",
            name="Storage Sequential Write (1M QD32)",
            category="storage",
            description="File-based sequential write benchmark inside explicitly approved non-OS directory.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="fio_runtime_s",
            duration_presets=_FIO_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_seq_write", "seq_write", "write", "1M", 32, 2),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio("write_mb_s", "storage_seq_write_min_mb_s"),
        ),
        TestSpec(
            test_id="storage_fio_rand_read",
            name="Storage Random 4K Read (QD32 x4 jobs)",
            category="storage",
            description="Random 4KiB read IOPS and P95/P99 latency benchmark.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="fio_runtime_s",
            duration_presets=_FIO_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_rand_read", "rand_read", "randread", "4k", 32, 4),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio("read_iops", "storage_rand_read_min_iops"),
        ),
        TestSpec(
            test_id="storage_fio_rand_write",
            name="Storage Random 4K Write (QD32 x4 jobs)",
            category="storage",
            description="Random 4KiB write IOPS and P95/P99 latency benchmark inside approved directory.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="fio_runtime_s",
            duration_presets=_FIO_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_rand_write", "rand_write", "randwrite", "4k", 32, 4),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio("write_iops", "storage_rand_write_min_iops"),
        ),
        TestSpec(
            test_id="storage_fio_mixed_rw",
            name="Storage Mixed 70/30 Random R/W (4K QD32)",
            category="storage",
            description="Mixed 70% read / 30% write OLTP-style random workload.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="fio_runtime_s",
            duration_presets=_FIO_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_mixed_rw", "mixed_rw", "randrw", "4k", 32, 4, rwmix=70),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio("total_iops", "storage_mixed_rw_min_iops"),
        ),
        TestSpec(
            test_id="storage_fio_sustained",
            name="Storage Sustained Write Endurance",
            category="storage",
            description="Sustained random write stability over user-configured runtime.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=180,
            min_duration_s=10,
            max_duration_s=604800,
            duration_param_key="fio_sustained_runtime_s",
            duration_presets=_FIO_SUSTAINED_PRESETS,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_sustained", "sustained", "randwrite", "64k", 32, 2),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio(None, None, kind="stability"),
        ),
        TestSpec(
            test_id="storage_fio_verify",
            name="Storage CRC32C Data Integrity Verification",
            category="storage",
            description="Write and verify CRC32C data patterns inside approved directory.",
            required_tools=("fio",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=120,
            native_control_label="Dataset size (GiB)",
            estimate_fn=_verify_estimate_range,
            precheck=_fio_precheck,
            build_plan=_build_fio_plan("storage_fio_verify", "verify", "write", "128k", 16, 1, verify=True),
            parse_result=_parse_fio,
            evaluate_acceptance=_eval_fio(None, None, kind="integrity"),
        ),
    ]

