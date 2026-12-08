"""Combined system burn-in and stability testing module (SF-018 hardened)."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_fio_json, parse_iperf3_json, parse_stress_ng
from app.duration import compute_process_timeout, resolve_test_duration
from app.execution.guard import WorkloadGuard
from app.models import (
    AcceptanceStatus,
    BlockerScope,
    CommandPlan,
    ExecutionStatus,
    PreconditionResult,
    RunInterruptedError,
    SafetyAbortError,
    TestReadinessState,
    TestResult,
    TestSpec,
)
from app.monitoring.collector import sample_telemetry
from app.safety.guards import (
    InsufficientMemory,
    SafetyMonitor,
    allocate_workers,
    calculate_safe_memory_bytes,
    management_interfaces_for_run,
    memory_coverage_report,
    validate_network_route,
    validate_storage_target,
    verify_traffic_binding,
)
from app.safety.storage_budget import StorageWriteBudgetTracker
from app.safety.storage_workdir import StorageWorkdir, WorkdirError
from app.util import meminfo, now_iso, terminate_process_group, which, write_text

BURNIN_PRESETS = {
    "1h": 3600,
    "4h": 14400,
    "8h": 28800,
    "12h": 43200,
    "24h": 86400,
}
_BURNIN_DURATION_PRESETS = (("1h", 1, "hours"), ("4h", 4, "hours"), ("8h", 8, "hours"), ("12h", 12, "hours"), ("24h", 24, "hours"))
_MIB = 1024 * 1024


def _addr_for_peer(iface_obj: dict[str, Any] | None, peer: str) -> str | None:
    if not iface_obj:
        return None
    want_fam = "inet6" if ":" in peer else "inet"
    for a in iface_obj.get("addrs") or []:
        if a.get("family") == want_fam and a.get("local"):
            return str(a["local"])
    return None


def _new_workload_record(name: str, dur: int, scope: str, planned: bool = False, exclusion_reason: str = "") -> dict[str, Any]:
    return {
        "name": name,
        "planned": planned,
        "planned_scope": scope,
        "exclusion_reason": exclusion_reason,
        "started_at": None,
        "ended_at": None,
        "requested_runtime_s": dur if planned else 0,
        "actual_runtime_s": 0.0,
        "exit_code": None,
        "tool_errors": [],
        "timed_out": False,
        "safety_aborted": False,
        "safety_abort_reason": "",
        "interrupted": False,
        "premature_exit": False,
        "stopped_by_write_budget": False,
        "evidence_missing": False,
        "covered": False,
        "covered_with_write_budget_cap": False,
        "metrics": {},
    }


def _burnin_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["system_burnin"], profile, run_config)
    dur = dspec.seconds if dspec else 3600
    pol = profile.get("safety_policies") or {}
    max_unapproved_dur = int(pol.get("max_burnin_duration_without_extended_approval_s", 3600))
    if (
        dur > max_unapproved_dur
        and not run_config.get("allow_extended_stability")
        and not profile.get("requires_extended_approval")
    ):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:extended_approval",
            reason=(
                f"Burn-in duration {dur}s exceeds controlled limit {max_unapproved_dur}s "
                "without explicit extended stability approval (--approve-extended-stability)."
            ),
            remediation="Pass --approve-extended-stability or reduce burn-in duration within policy limit.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _run_system_burnin(
    profile: dict[str, Any],
    inventory: dict[str, Any],
    run_config: dict[str, Any],
    evidence_dir: Path,
    run_state: Any = None,
    guard: WorkloadGuard | None = None,
    **_: Any,
) -> dict[str, Any]:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["system_burnin"], profile, run_config)
    dur = dspec.seconds if dspec else 3600
    pol = profile.get("safety_policies") or {}
    params = (profile.get("tests") or {}).get("parameters") or {}
    max_unapproved_dur = int(pol.get("max_burnin_duration_without_extended_approval_s", 3600))
    if (
        dur > max_unapproved_dur
        and not run_config.get("allow_extended_stability")
        and not profile.get("requires_extended_approval")
    ):
        raise RuntimeError(
            f"Combined burn-in duration {dur}s exceeds controlled default cap {max_unapproved_dur}s without --approve-extended-stability."
        )
    total_cpus = os.cpu_count() or 2

    stop_flag = evidence_dir.parent.parent / "stop.request"
    if guard is None:
        safety = SafetyMonitor(profile, run_state.baseline_health if run_state else None)
        guard = WorkloadGuard(
            safety,
            lambda: sample_telemetry()[0],
            stop_flag.exists,
            requires_thermal=True,
            registry=evidence_dir.parent.parent / "workloads.json",
        )

    workloads: dict[str, dict[str, Any]] = {
        "cpu_memory": _new_workload_record("cpu_memory", dur, "CPU + VM memory verification", planned=True),
        "storage": _new_workload_record("storage", dur, "Approved directory fio randrw", planned=False),
        "network": _new_workload_record("network", dur, "Dedicated NIC iperf3 stream", planned=False),
    }
    limitations: list[str] = []
    procs: list[tuple[str, subprocess.Popen, Path, Any, float]] = []
    wd: StorageWorkdir | None = None
    storage_manifest = evidence_dir / "burnin_fio.workdir.json"
    storage_recheck: Any = None
    net_expected_ip: str | None = None
    net_is_loopback = False

    aborted_reason = ""
    interrupted = False
    timed_out = False
    warmup_done = False

    # 1. Plan storage ONLY when storage performance is NOT excluded AND approved target & fio exist
    from app.profiles import is_storage_performance_excluded
    st_excluded, st_excl_reason = is_storage_performance_excluded(profile, run_config)
    approved = run_config.get("approved_storage_targets") or []
    st_tgt = run_config.get("storage_target") or (approved[0] if approved else None)
    burnin_fio_bytes = 256 * _MIB
    fio_job_f: Path | None = None
    fio_log: Path | None = None
    wb_tracker = run_config.get("_write_budget_tracker")
    wb_meta_st: dict[str, Any] | None = None
    wb_plan_st: dict[str, Any] = {}
    if st_excluded:
        workloads["storage"]["planned"] = False
        workloads["storage"]["excluded_from_scope"] = True
        workloads["storage"]["exclusion_reason"] = st_excl_reason
        limitations.append(st_excl_reason)
    elif st_tgt and which("fio"):
        ok_st, reason_st, meta_st = validate_storage_target(
            st_tgt, approved, inventory, required_bytes=burnin_fio_bytes, policy=pol
        )
        if ok_st:
            if wb_tracker is None:
                wb_tracker = StorageWriteBudgetTracker(evidence_dir.parent.parent, profile, inventory, run_config)
            ok_wb, why_wb, wb_plan_st = wb_tracker.check_and_plan_workload(
                "system_burnin_storage",
                meta_st,
                dataset_bytes=burnin_fio_bytes,
                runtime_s=dur,
                target_path=meta_st["resolved_path"],
                numjobs=1,
            )
            if not ok_wb:
                ok_st = False
                reason_st = why_wb
        if ok_st:
            wb_meta_st = meta_st
            wd = StorageWorkdir(
                meta_st["resolved_path"],
                str(run_config.get("_run_id") or "burnin"),
                expected_dev=os.stat(meta_st["resolved_path"]).st_dev,
                label="burnin",
            )
            try:
                wd.create()
                f_bin = wd.new_file("burnin_fio.bin")
                wd.write_manifest(storage_manifest)
                fio_job_f = evidence_dir / "burnin_fio.job"
                fio_log = evidence_dir / "burnin_fio.log"
                per_job_mb = wb_plan_st.get("per_job_io_size_mb") or wb_plan_st.get("capped_io_size_mb")
                eff_size_mb = int(wb_plan_st.get("capped_dataset_mb") or 256)
                eff_jobs = int(wb_plan_st.get("effective_numjobs") or 1)
                write_text(
                    fio_job_f,
                    f"[global]\nioengine=libaio\ndirect=1\nfilename={f_bin}\nsize={eff_size_mb}M\n"
                    + ("fallocate=none\n" if per_job_mb else "")
                    + (f"io_size={per_job_mb}M\n" if per_job_mb else "")
                    + f"bs=64k\niodepth=8\nnumjobs={eff_jobs}\nunlink=0\ntime_based=0\nruntime={dur}\n[burnin]\nrw=randrw\nrwmixread=70\n",
                )
                workloads["storage"]["planned"] = True
                workloads["storage"]["planned_scope"] = f"{meta_st['resolved_path']} (backing: {','.join(meta_st.get('backing_disks') or [])})"

                def _recheck_storage() -> tuple[bool, str]:
                    assert wd is not None
                    try:
                        wd.verify()
                    except WorkdirError as exc:
                        return False, str(exc)
                    ok2, r2, _ = validate_storage_target(
                        st_tgt, approved, inventory, required_bytes=burnin_fio_bytes, policy=pol, revalidate_meta=meta_st
                    )
                    return ok2, r2

                storage_recheck = _recheck_storage
            except WorkdirError as exc:
                wd.cleanup()
                wd = None
                workloads["storage"]["exclusion_reason"] = str(exc)
                limitations.append(f"Storage excluded from burn-in: {exc}")
        else:
            workloads["storage"]["exclusion_reason"] = reason_st
            limitations.append(f"Storage excluded from burn-in: {reason_st}")
    else:
        msg = "no approved storage target or fio missing."
        workloads["storage"]["exclusion_reason"] = msg
        limitations.append(f"Storage excluded from burn-in: {msg}")

    # 2. Plan network if peer configured & explicitly routed via non-management NIC
    peer = run_config.get("network_peer")
    net_cmd: list[str] | None = None
    net_log: Path | None = None
    if peer and which("iperf3"):
        peer_s = str(peer)
        iface = run_config.get("network_interface")
        mgmt = management_interfaces_for_run(inventory, run_config)
        net_is_loopback = bool(run_config.get("allow_loopback_peer") and peer_s in ("127.0.0.1", "::1"))
        if net_is_loopback:
            ok_net = True
            net_expected_ip = peer_s
            workloads["network"]["planned"] = True
            workloads["network"]["planned_scope"] = f"loopback -> {peer_s}"
            net_cmd = [which("iperf3") or "iperf3", "-c", peer_s, "-t", str(dur), "-P", "2", "-J"]
        elif not iface:
            ok_net = False
            msg = "no dedicated network interface explicitly selected."
            workloads["network"]["exclusion_reason"] = msg
            limitations.append(f"Network excluded from burn-in: {msg}")
        else:
            ifaces = (inventory.get("network") or {}).get("physical_ports") or (inventory.get("network") or {}).get("interfaces") or []
            iface_obj = next((i for i in ifaces if i.get("ifname") == iface), None)
            src_ip = run_config.get("network_source_ip") or _addr_for_peer(iface_obj, peer_s)
            iface_addrs = [a.get("local") for a in (iface_obj or {}).get("addrs") or [] if a.get("local")] or None
            ok_net, net_msg = validate_network_route(iface, src_ip, peer_s, mgmt, iface_addrs=iface_addrs)
            if ok_net:
                net_expected_ip = src_ip
                workloads["network"]["planned"] = True
                workloads["network"]["planned_scope"] = f"{iface} ({src_ip}) -> {peer_s}"
                port = int(run_config.get("network_peer_port") or 5201)
                net_cmd = [which("iperf3") or "iperf3", "-c", peer_s, "-p", str(port), "-t", str(dur), "-P", "2", "-J",
                           "-B", str(src_ip), "--bind-dev", str(iface)]
            else:
                workloads["network"]["exclusion_reason"] = net_msg
                limitations.append(f"Network excluded from burn-in: {net_msg}")
        if ok_net:
            net_log = evidence_dir / "burnin_iperf3.log"
    else:
        msg = "no iperf3 test peer configured."
        workloads["network"]["exclusion_reason"] = msg
        limitations.append(f"Network excluded from burn-in: {msg}")

    # 3. Coordinate CPU + Memory budgets BEFORE launch (never oversubscribe cores or blindly mmap/munmap)
    include_io_net = workloads["storage"]["planned"] or workloads["network"]["planned"]
    default_cpu_load = int(run_config.get("burnin_cpu_load_pct") or params.get("burnin_cpu_load_pct") or (65 if include_io_net else 70))
    if not run_config.get("allow_extended_stability"):
        default_cpu_load = min(default_cpu_load, int(pol.get("max_cpu_stress_load_without_extended_approval", 75)))
    numa_nodes = list(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
    desired_vm = max(1, min(max(4, len(numa_nodes) * 4), max(1, total_cpus // 4)))
    cpu_factor = 0.65 if include_io_net else 0.75
    cpu_workers = max(1, min(int(total_cpus * cpu_factor), max(1, total_cpus - desired_vm)))
    raw_pct_val = run_config.get("burnin_mem_alloc_pct")
    if raw_pct_val is None:
        raw_pct_val = run_config.get("mem_alloc_pct")
    if raw_pct_val is None:
        raw_pct_val = params.get("burnin_mem_alloc_pct")
    if raw_pct_val is None:
        raw_pct_val = params.get("mem_alloc_pct")
    try:
        raw_mem_pct = float(raw_pct_val) if raw_pct_val is not None else 0.50
    except (TypeError, ValueError) as exc:
        if wd:
            wd.cleanup()
        raise RuntimeError(f"Invalid burn-in memory allocation fraction '{raw_pct_val}': {exc}") from exc
    max_mem_unapproved = float(pol.get("max_mem_alloc_pct_without_extended_approval", 0.50))
    req_mem_pct = raw_mem_pct if run_config.get("allow_extended_stability") else min(max_mem_unapproved, raw_mem_pct)
    budget_bytes, mem_info = calculate_safe_memory_bytes(
        requested_pct=req_mem_pct,
        mem_info_map=meminfo(),
        min_reserve_gb=float(pol.get("min_free_memory_reserve_gb") or 4.0),
        live_os=bool(run_config.get("_is_live_os")),
    )
    if mem_info.get("error"):
        if wd:
            wd.cleanup()
        raise RuntimeError(f"Mandatory memory telemetry unavailable: {mem_info['error']}.")
    limitations.append(str(mem_info.get("limitation") or ""))
    try:
        vm_workers, vm_per_worker_bytes = allocate_workers(budget_bytes, desired_vm, min_per_worker_bytes=32 * _MIB)
    except InsufficientMemory as exc:
        if wd:
            wd.cleanup()
        raise RuntimeError(str(exc)) from exc
    vm_per_worker_mb = vm_per_worker_bytes // _MIB
    vm_total_mb = vm_workers * vm_per_worker_mb
    requested_vm_bytes = int((mem_info.get("available_bytes") or 0) * req_mem_pct)
    phys_inst_bytes = int(((inventory.get("memory") or {}).get("total_installed_bytes") or mem_info.get("total_bytes") or 0))
    os_vis_bytes = int(mem_info.get("total_bytes") or phys_inst_bytes)
    mem_cov = memory_coverage_report(
        phys_inst_bytes or os_vis_bytes,
        requested_vm_bytes,
        vm_total_mb * _MIB,
        None,
        None,
        os_visible_bytes=os_vis_bytes,
        available_bytes=mem_info.get("available_bytes"),
        reserved_bytes=mem_info.get("reserved_bytes"),
        approved_safe_bytes=budget_bytes,
        installed_source=str((inventory.get("memory") or {}).get("total_installed_source") or "os"),
    )
    workloads["cpu_memory"]["planned_scope"] = f"{cpu_workers} CPU ({default_cpu_load}%) + {vm_workers}x{vm_per_worker_mb} MiB VM (--vm-keep)"

    cpu_log = evidence_dir / "burnin_stressng.log"
    critical_abort_msg = ""
    f_bin: Path | None = locals().get("f_bin")
    storage_writes_recorded = False

    try:
        # 4. Progressive thermal warm-up for sustained bare-metal runs (>= 60s), unless skipped as redundant
        skip_warmup = bool(run_config.get("skip_warmup") or params.get("burnin_skip_redundant_warmup", False))
        if dur >= 60 and not skip_warmup and which("stress-ng"):
            warm_workers = max(1, cpu_workers // 2)
            warm_load = min(50, default_cpu_load)
            warm_log = evidence_dir / "burnin_warmup.log"
            with open(warm_log, "w", encoding="utf-8") as wf:
                wres = guard.run(
                    [which("stress-ng") or "stress-ng", "--cpu", str(warm_workers), "--cpu-load", str(warm_load), "--timeout", "15s", "--quiet"],
                    timeout_s=45, stdout=wf, stderr=subprocess.STDOUT, name="burnin_warmup",
                )
            if wres.status == "aborted":
                aborted_reason = wres.reason
                raise SafetyAbortError(f"Burn-in warmup safety abort: {aborted_reason}")
            if wres.status == "interrupted":
                interrupted = True
                raise RunInterruptedError("Burn-in warmup interrupted by stop request.")
            warmup_done = True

        # Re-baseline safety deltas after warm-up immediately before coordinated child launch
        guard.safety.begin_workload(sample_telemetry()[0], test_id="system_burnin")

        # 5. Revalidate storage target immediately before launch
        if storage_recheck is not None:
            ok_re, why_re = storage_recheck()
            if not ok_re:
                raise RuntimeError(f"Storage target revalidation failed before burn-in launch: {why_re}")

        # 6. Launch all planned workloads under WorkloadGuard
        prlimit_exe = which("prlimit")
        prlimit_prefix = [prlimit_exe, f"--as={int((vm_per_worker_mb * 2 + 1024) * _MIB)}", "--"] if prlimit_exe else []
        use_numa_interleave = bool(
            (run_config.get("mem_numa_parallel") if run_config.get("mem_numa_parallel") is not None else params.get("mem_numa_parallel", False))
            and len(numa_nodes) >= 2
            and which("numactl")
        )
        numactl_prefix = [which("numactl") or "numactl", "--interleave=all"] if use_numa_interleave else []
        stress_cmd = [
            *prlimit_prefix,
            *numactl_prefix,
            which("stress-ng") or "stress-ng",
            "--cpu", str(cpu_workers),
            "--cpu-load", str(default_cpu_load),
            "--vm", str(vm_workers),
            "--vm-bytes", f"{vm_per_worker_mb}M",
            "--vm-keep",
            "--vm-madvise", "normal",
            "--vm-method", "all",
            "--verify",
            "--metrics-brief",
            "--timeout", f"{dur}s",
        ]
        cf = open(cpu_log, "w", encoding="utf-8")
        workloads["cpu_memory"]["started_at"] = now_iso()
        procs.append(("cpu_memory", guard.spawn(stress_cmd, cf, subprocess.STDOUT, name="burnin_cpu_memory"), cpu_log, cf, time.monotonic()))

        if workloads["storage"]["planned"] and fio_job_f and fio_log:
            ff = open(fio_log, "w", encoding="utf-8")
            workloads["storage"]["started_at"] = now_iso()
            procs.append(("storage", guard.spawn([which("fio") or "fio", "--output-format=json", str(fio_job_f)],
                                                 ff, subprocess.STDOUT, name="burnin_storage"), fio_log, ff, time.monotonic()))

        if workloads["network"]["planned"] and net_cmd and net_log:
            nf = open(net_log, "w", encoding="utf-8")
            workloads["network"]["started_at"] = now_iso()
            procs.append(("network", guard.spawn(net_cmd, nf, subprocess.STDOUT, name="burnin_network"), net_log, nf, time.monotonic()))

        # 7. Supervise children, track exact completion times, detect early exit / safety aborts
        overhead = max(60, min(300, int(dur * 0.1)))
        deadline = time.monotonic() + dur + overhead

        while True:
            alive_any = False
            for name, p, _, _, t_launch in procs:
                rc = p.poll()
                w = workloads[name]
                if rc is not None:
                    if w["ended_at"] is None:
                        w["ended_at"] = now_iso()
                        w["actual_runtime_s"] = round(time.monotonic() - t_launch, 2)
                        w["exit_code"] = rc
                        if rc != 0:
                            w["tool_errors"].append(f"process exited with code {rc}")
                        if dur >= 5 and w["actual_runtime_s"] < 0.9 * dur:
                            if name == "storage" and rc == 0 and wb_plan_st.get("capped_io_size_bytes"):
                                w["stopped_by_write_budget"] = True
                            else:
                                w["premature_exit"] = True
                        if name in ("cpu_memory", "storage") and (rc != 0 or w["premature_exit"]):
                            critical_abort_msg = f"Critical workload '{name}' exited prematurely (rc={rc}, runtime={w['actual_runtime_s']}s/{dur}s)"
                else:
                    alive_any = True

            if critical_abort_msg:
                # Terminate sibling workloads cleanly on critical subsystem failure
                for s_name, sp, _, _, _ in procs:
                    if sp.poll() is None:
                        workloads[s_name]["tool_errors"].append(
                            f"terminated after critical failure: {critical_abort_msg}"
                        )
                break
            if not alive_any:
                break

            g_state, g_why = guard.check()
            if g_state == "stop":
                interrupted = True
                for name, p, _, _, t_launch in procs:
                    if p.poll() is None:
                        workloads[name]["interrupted"] = True
                        workloads[name]["ended_at"] = now_iso()
                        workloads[name]["actual_runtime_s"] = round(time.monotonic() - t_launch, 2)
                break
            if g_state == "abort":
                aborted_reason = g_why
                if run_state:
                    run_state.global_safety_abort = True
                    run_state.global_safety_reason = g_why
                for name, p, _, _, t_launch in procs:
                    if p.poll() is None:
                        workloads[name]["safety_aborted"] = True
                        workloads[name]["safety_abort_reason"] = g_why
                        workloads[name]["ended_at"] = now_iso()
                        workloads[name]["actual_runtime_s"] = round(time.monotonic() - t_launch, 2)
                break

            if time.monotonic() >= deadline:
                timed_out = True
                for name, p, _, _, t_launch in procs:
                    if p.poll() is None:
                        workloads[name]["timed_out"] = True
                        workloads[name]["ended_at"] = now_iso()
                        workloads[name]["actual_runtime_s"] = round(time.monotonic() - t_launch, 2)
                        workloads[name]["tool_errors"].append("workload exceeded burn-in deadline")
                break

            time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
    finally:
        for name, p, _, fh, t_launch in procs:
            terminate_process_group(p, grace_s=4.0)
            w = workloads[name]
            if w["ended_at"] is None:
                w["ended_at"] = now_iso()
                w["actual_runtime_s"] = round(time.monotonic() - t_launch, 2)
            if w["exit_code"] is None:
                w["exit_code"] = p.returncode
            try:
                fh.close()
            except OSError:
                pass
        guard.reap()
        if workloads["storage"]["planned"] and wb_tracker is not None and wb_meta_st is not None and not storage_writes_recorded:
            # Record fio JSON writes or on-disk file bytes BEFORE cleanup so aborts/interrupts never bypass write budget
            partial_bytes = 0
            if fio_log and fio_log.is_file():
                pm_part = parse_fio_json(fio_log.read_text(errors="replace"))
                partial_bytes = int(pm_part.get("write_io_bytes") or 0)
            file_bytes = 0
            if f_bin is not None and f_bin.is_file():
                try:
                    file_bytes = int(f_bin.stat().st_size)
                except OSError:
                    file_bytes = 0
            prep_b = int(wb_plan_st.get("dataset_prep_bytes") or 0)
            if partial_bytes > 0:
                charged_prep = prep_b
                charged_fio = partial_bytes
            else:
                charged_prep = min(prep_b, file_bytes)
                charged_fio = max(0, file_bytes - charged_prep)
            st_att_status = (
                "aborted"
                if aborted_reason
                else ("interrupted" if interrupted else ("timed_out" if timed_out else "completed"))
            )
            wb_tracker.record_actual_writes(
                "system_burnin_storage",
                wb_meta_st,
                dataset_prep_bytes=charged_prep,
                fio_write_bytes=charged_fio,
                actual_runtime_s=float(workloads["storage"].get("actual_runtime_s") or 0.0),
                runtime_limit_s=dur,
                capped_io_size_bytes=wb_plan_st.get("capped_io_size_bytes"),
                target_path=wb_meta_st.get("resolved_path"),
                attempt_status=st_att_status,
            )
            storage_writes_recorded = True
        if wd is not None:
            leftovers = wd.cleanup()
            wd.write_manifest(storage_manifest)
            if leftovers:
                limitations.append(f"Burn-in storage cleanup left {len(leftovers)} item(s) untouched: {leftovers[:2]}")

    # 8. Parse evidence for EVERY planned workload (launched != covered)
    for name, _, log_p, _, _ in procs:
        w = workloads[name]
        txt = log_p.read_text(errors="replace") if log_p.is_file() else ""
        if not txt.strip():
            w["evidence_missing"] = True
            w["tool_errors"].append("empty/missing workload log")
            continue
        if name == "cpu_memory":
            pm = parse_stress_ng(txt)
            w["metrics"] = pm
            if not pm.get("successful_run_marker"):
                w["tool_errors"].append("stress-ng did not emit 'successful run completed'")
            if (pm.get("stressors_failed") or 0) > 0:
                w["tool_errors"].append(f"stress-ng failed stressors={pm.get('stressors_failed')}")
            if pm.get("error_mentions"):
                w["tool_errors"].extend(pm.get("error_lines") or ["stress-ng reported errors"])
        elif name == "storage":
            pm = parse_fio_json(txt)
            w["metrics"] = pm
            if not pm or pm.get("job_count") is None:
                w["evidence_missing"] = True
                w["tool_errors"].append("fio JSON output unparseable")
            else:
                if pm.get("io_errors", 0) > 0 or pm.get("verify_failures", 0) > 0:
                    w["tool_errors"].append(f"fio I/O errors={pm.get('io_errors', 0)}")
                if not pm.get("total_io_bytes"):
                    w["tool_errors"].append("fio transferred 0 bytes")
                if w.get("stopped_by_write_budget"):
                    w["covered_with_write_budget_cap"] = True
                    limitations.append(
                        f"Burn-in storage workload stopped at approved write budget after "
                        f"{w.get('actual_runtime_s')}s/{dur}s; full-duration storage stress was not completed."
                    )
        elif name == "network":
            pm = parse_iperf3_json(txt)
            w["metrics"] = pm
            if pm.get("error"):
                w["tool_errors"].append(f"iperf3 error: {pm['error']}")
            elif pm.get("gbps") is None:
                w["evidence_missing"] = True
                w["tool_errors"].append("iperf3 JSON missing throughput summary")
            elif not net_is_loopback and net_expected_ip:
                b_ok, b_msg = verify_traffic_binding(txt, net_expected_ip)
                w["metrics"]["binding_verified"] = b_ok
                w["metrics"]["binding_detail"] = b_msg
                if not b_ok:
                    w["tool_errors"].append(b_msg)

        w["covered"] = bool(
            w["exit_code"] == 0
            and not w["tool_errors"]
            and not w["timed_out"]
            and not w["safety_aborted"]
            and not w["interrupted"]
            and not w["premature_exit"]
            and not w.get("stopped_by_write_budget")
            and not w["evidence_missing"]
        )

    coverage = {name: bool(w["covered"]) for name, w in workloads.items()}
    planned_subsystems = {name: bool(w["planned"]) for name, w in workloads.items()}
    reduced_scope = not (coverage["storage"] and coverage["network"])
    if reduced_scope:
        omitted = [n for n, pl in planned_subsystems.items() if not pl]
        incomplete = [n for n, pl in planned_subsystems.items() if pl and not coverage[n]]
        limitations.append(
            f"REDUCED-SCOPE BURN-IN: omitted={omitted or 'none'}, incomplete/failed={incomplete or 'none'}; "
            "do not claim full-system validation."
        )

    payload = {
        "duration_requested_s": dur,
        "cpu_workers": cpu_workers,
        "cpu_load_pct": default_cpu_load,
        "effective_mem_alloc_pct": round(req_mem_pct, 4),
        "vm_workers": vm_workers,
        "vm_per_worker_mb": vm_per_worker_mb,
        "vm_total_mb": vm_total_mb,
        "coverage": mem_cov,
        "memory_allocation": mem_cov,
        "warmup_executed": warmup_done,
        "storage_write_budget_plan": wb_plan_st,
        "planned_subsystems": planned_subsystems,
        "workload_coverage": coverage,
        "workloads": workloads,
        "reduced_scope": reduced_scope,
        "timed_out": timed_out,
        "critical_abort_reason": critical_abort_msg,
        "limitations": limitations,
        "_stdout_log": (
            f"Burn-in ({dur}s) | Planned={planned_subsystems} | Covered={coverage} | "
            f"ReducedScope={reduced_scope}\n"
        ),
    }

    if aborted_reason:
        exc = SafetyAbortError(f"Burn-in safety abort: {aborted_reason}")
        exc.metrics = payload  # type: ignore[attr-defined]
        raise exc
    if interrupted:
        exc_i = RunInterruptedError("Burn-in interrupted by stop request.")
        exc_i.metrics = payload  # type: ignore[attr-defined]
        raise exc_i
    return payload


def _eval_burnin(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    workloads = res.metrics.get("workloads") or {}
    if not workloads:
        return AcceptanceStatus.FAIL, ["Missing burn-in per-workload evidence."]
    if res.metrics.get("timed_out"):
        return AcceptanceStatus.FAIL, ["Burn-in timed out before workloads completed cleanly."]

    failures: list[str] = []
    omitted: list[str] = []
    for name, w in workloads.items():
        if not w.get("planned"):
            omitted.append(f"{name} ({w.get('exclusion_reason') or 'excluded'})")
            continue
        if not w.get("covered"):
            if w.get("stopped_by_write_budget"):
                omitted.append(
                    f"{name} (stopped early at approved write budget after {w.get('actual_runtime_s')}s/{w.get('requested_runtime_s')}s)"
                )
                continue
            reasons = list(w.get("tool_errors") or [])
            if w.get("premature_exit"):
                reasons.append(f"premature exit ({w.get('actual_runtime_s')}s/{w.get('requested_runtime_s')}s)")
            if w.get("timed_out"):
                reasons.append("timed out")
            if w.get("evidence_missing"):
                reasons.append("evidence missing")
            if w.get("safety_aborted"):
                reasons.append(f"safety aborted: {w.get('safety_abort_reason')}")
            ec = w.get("exit_code")
            failures.append(f"{name}: {'; '.join(reasons) or f'exit_code={ec}'}")

    if failures:
        return AcceptanceStatus.FAIL, failures
    if omitted or res.metrics.get("reduced_scope"):
        return AcceptanceStatus.REVIEW_REQUIRED, [
            "Reduced-scope burn-in completed; omitted/excluded subsystem(s): " + "; ".join(omitted or ["unknown"])
        ]
    return AcceptanceStatus.PASS, ["Full combined CPU/memory/storage/network burn-in completed all workloads cleanly."]


def _build_burnin_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    from app.profiles import is_storage_performance_excluded
    st_excluded, st_excl_reason = is_storage_performance_excluded(profile, run_config)
    dspec = resolve_test_duration(REGISTRY["system_burnin"], profile, run_config)
    assert dspec is not None
    return CommandPlan(
        internal_fn=_run_system_burnin,
        timeout_s=compute_process_timeout(dspec.seconds),
        target="system_combined",
        configured_duration=dspec.to_dict(),
        parameters={
            "duration_s": dspec.seconds,
            "configured_duration": dspec.to_dict(),
            "storage_performance_excluded": st_excluded,
        },
        limitations=[st_excl_reason] if st_excluded else [],
        components=("cpu", "dimm") if st_excluded else ("cpu", "dimm", "storage"),
    )


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="system_burnin",
            name="Combined System Burn-in & Stability Test",
            category="burnin",
            description="Coordinated CPU, memory, and optional approved storage/network burn-in with live safety guards.",
            required_tools=("stress-ng",),
            optional_tools=("fio", "iperf3"),
            risk_level="high",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=3600,
            min_duration_s=10,
            max_duration_s=604800,
            duration_param_key="burnin_duration_s",
            duration_presets=_BURNIN_DURATION_PRESETS,
            estimated_duration_s=3600,
            execution_mode="coordinated",
            precheck=_burnin_precheck,
            build_plan=_build_burnin_plan,
            evaluate_acceptance=_eval_burnin,
        ),
    ]
