"""Memory testing module: DIMM inventory, memtester, stress-ng, STREAM, and optional Intel MLC."""
from __future__ import annotations

import os
import tempfile
import time
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_memtester, parse_mlc, parse_stream, parse_stress_ng
from app.duration import compute_process_timeout, resolve_test_duration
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
from app.safety.guards import (
    InsufficientMemory,
    allocate_workers,
    calculate_safe_memory_bytes,
    memory_coverage_report,
    numa_node_available_bytes,
)
from app.util import capture, meminfo, terminate_process_group, which

_MIB = 1024 * 1024
# Wide empirical range for single-threaded userspace memtester (seconds per GiB per pass).
# Observed bare-metal rates span ~60 s/GiB/pass (fast DDR5) up to ~400+ s/GiB/pass (DDR4 / laptop).
MEMTESTER_S_PER_GIB_LOW = 60
MEMTESTER_S_PER_GIB_HIGH = 480

_MEM_STRESS_PRESETS = (("10m", 10, "minutes"), ("30m", 30, "minutes"), ("1h", 1, "hours"), ("2h", 2, "hours"))


def _run_mem_inventory_verify(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    mem = inventory.get("memory") or {}
    dimms = mem.get("dimms") or []
    pop = [d for d in dimms if d.get("populated")]
    speeds_rated = {d.get("rated_speed_mts") for d in pop if d.get("rated_speed_mts")}
    speeds_cfg = {d.get("configured_speed_mts") for d in pop if d.get("configured_speed_mts")}
    by_socket: dict[str, int] = {}
    for d in pop:
        s = str(d.get("inferred_socket") if d.get("inferred_socket") is not None else "unknown")
        by_socket[s] = by_socket.get(s, 0) + 1

    mismatches: list[str] = []
    warnings: list[str] = []
    exp = profile.get("expected_hardware") or {}
    total_gb = round((mem.get("total_installed_bytes") or 0) / (1024 ** 3), 2)
    if exp.get("expected_memory_gb") is not None:
        if abs(total_gb - float(exp["expected_memory_gb"])) > 1.0:
            mismatches.append(f"Expected memory {exp['expected_memory_gb']} GiB, installed {total_gb} GiB")
    if exp.get("memory_type") and pop:
        types = {d.get("type") for d in pop if d.get("type")}
        if types and not any(exp["memory_type"].lower() in str(t).lower() for t in types):
            mismatches.append(f"Expected memory type {exp['memory_type']}, found {sorted(types)}")

    if speeds_rated and speeds_cfg and max(speeds_cfg) < min(speeds_rated):
        warnings.append(f"Configured DIMM speed ({sorted(speeds_cfg)} MT/s) lower than rated ({sorted(speeds_rated)} MT/s)")
    if len(by_socket) > 1 and len(set(by_socket.values())) > 1:
        warnings.append(f"Asymmetric DIMM population across sockets: {by_socket}")

    return {
        "total_installed_gb": total_gb,
        "os_visible_gb": round((mem.get("os_visible_bytes") or 0) / (1024 ** 3), 2),
        "dimm_slots_total": mem.get("dimm_slots_total"),
        "dimm_slots_populated": mem.get("dimm_slots_populated"),
        "ecc_capability": mem.get("ecc_capability"),
        "rated_speeds_mts": sorted(speeds_rated),
        "configured_speeds_mts": sorted(speeds_cfg),
        "dimms_by_socket": by_socket,
        "numa_nodes": len(mem.get("numa_nodes") or {}),
        "bom_mismatches": mismatches,
        "population_warnings": warnings,
        "_stdout_log": (
            f"Memory: {total_gb} GiB installed | DIMMs={mem.get('dimm_slots_populated')}/{mem.get('dimm_slots_total')} | "
            f"ECC={mem.get('ecc_capability')} | Configured MT/s={sorted(speeds_cfg)}\n"
        ),
    }


def _eval_mem_inventory(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    mm = res.metrics.get("bom_mismatches") or []
    if mm:
        return AcceptanceStatus.FAIL, mm
    warns = res.metrics.get("population_warnings") or []
    if warns:
        return AcceptanceStatus.REVIEW_REQUIRED, warns
    exp = profile.get("expected_hardware") or {}
    if exp.get("expected_memory_gb") is None and not exp.get("memory_type"):
        return AcceptanceStatus.NOT_EVALUATED, [
            "Memory inventory recorded (functional discovery only); no BOM memory expectation configured, so "
            "specification conformance was NOT evaluated."]
    return AcceptanceStatus.PASS, ["Memory inventory matches the configured BOM expectation (capacity/type), no population warnings."]


def _alloc_kwargs(profile: dict[str, Any], run_config: dict[str, Any], node: int | str | None = None) -> dict[str, Any]:
    params = (profile.get("tests") or {}).get("parameters") or {}
    pol = profile.get("safety_policies") or {}
    try:
        min_res = float(pol.get("min_free_memory_reserve_gb") if pol.get("min_free_memory_reserve_gb") is not None else 4.0)
    except (TypeError, ValueError):
        min_res = 4.0
    kw: dict[str, Any] = {
        "min_reserve_gb": min_res,
        "live_os": bool(run_config.get("_is_live_os")),
    }
    custom = run_config.get("mem_custom_mib")
    if custom is not None and custom != "":
        try:
            custom_mib = int(float(custom))
        except (TypeError, ValueError) as exc:
            raise InsufficientMemory(f"Invalid custom memory size '{custom}': {exc}") from exc
        if custom_mib <= 0:
            raise InsufficientMemory("Custom memory size must be > 0 MiB.")
        kw["requested_bytes"] = custom_mib * _MIB
    else:
        raw_pct = run_config.get("mem_alloc_pct")
        if raw_pct is None:
            raw_pct = params.get("mem_alloc_pct")
        try:
            pct = float(raw_pct) if raw_pct is not None else 0.50
        except (TypeError, ValueError) as exc:
            raise InsufficientMemory(f"Invalid memory allocation fraction '{raw_pct}': {exc}") from exc
        if pct <= 0:
            raise InsufficientMemory("Memory allocation fraction must be > 0.")
        kw["requested_pct"] = pct
    if node not in (None, "", "auto"):
        free = numa_node_available_bytes(node)
        if free is None:
            raise InsufficientMemory(f"NUMA node {node} memory availability unreadable; NUMA-local workload blocked.")
        kw["numa_available_bytes"] = free
    return kw


def _safe_alloc(profile: dict[str, Any], run_config: dict[str, Any], node: int | str | None = None) -> tuple[int, dict[str, Any]]:
    kw = _alloc_kwargs(profile, run_config, node)
    alloc, info = calculate_safe_memory_bytes(mem_info_map=meminfo(), **kw)
    req = info.get("effective_requested_bytes")
    if req is None:
        req = info.get("requested_bytes")
    if req is None:
        req = (info.get("limits") or {}).get("requested_pct_of_available")
    info["effective_requested_bytes"] = req
    info["effective_mem_alloc_pct"] = kw.get("requested_pct")
    info["requested_exceeds_safe"] = bool(req is not None and alloc > 0 and req > alloc)
    return alloc, info


def _mem_alloc_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    node = run_config.get("mem_numa_node")
    try:
        alloc_bytes, info = _safe_alloc(profile, run_config, node)
    except InsufficientMemory as exc:
        return PreconditionResult(ready=False, execution_status=ExecutionStatus.BLOCKED, blocker_scope=BlockerScope.TEST,
                                  readiness_state=TestReadinessState.BLOCKED, reason=str(exc),
                                  remediation="Pick an existing NUMA node or Auto.")
    if info.get("error"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            reason=f"Mandatory memory telemetry unavailable: {info['error']}.",
            remediation="Ensure /proc/meminfo MemTotal and MemAvailable are readable; memory workloads remain blocked.",
        )
    alloc_mb = int(info.get("allocated_mb") or 0)
    if alloc_bytes <= 0 or alloc_mb < 64:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            reason=f"Insufficient safe free memory to allocate >= 64 MiB ({info.get('limitation', '')}).",
            remediation="Free host memory; the safety reserve is never lowered to make a test fit.",
        )
    warns = []
    if info.get("requested_exceeds_safe"):
        eff_req = info.get("effective_requested_bytes")
        if eff_req is None:
            eff_req = info.get("requested_bytes")
        if isinstance(eff_req, (int, float)) and not isinstance(eff_req, bool):
            warns.append(f"Requested {int(eff_req) // _MIB} MiB exceeds the safe budget; clamped to {alloc_mb} MiB.")
        else:
            warns.append(f"Requested memory exceeds the safe budget; clamped to {alloc_mb} MiB.")
    return PreconditionResult(ready=True, target_meta=info, warnings=warns)


def memtester_estimate(
    mb: int,
    passes: int,
    *,
    parallel_nodes: int = 1,
    observed_stream_triad_mb_s: float | None = None,
) -> tuple[int, int]:
    """Return realistic (low_s, high_s) completion range accounting for capacity, passes, NUMA parallelism, and speed."""
    gib = max(mb, 1) / 1024.0
    s_low, s_high = MEMTESTER_S_PER_GIB_LOW, MEMTESTER_S_PER_GIB_HIGH
    if observed_stream_triad_mb_s and observed_stream_triad_mb_s > 0:
        # Scale empirically when observed Triad throughput is available (reference: ~25 GB/s vs >150 GB/s DDR5)
        if observed_stream_triad_mb_s < 40000:
            s_low, s_high = 180, 480
        elif observed_stream_triad_mb_s >= 120000:
            s_low, s_high = 60, 260
    effective_par = max(1.0, float(parallel_nodes) * 0.85) if parallel_nodes > 1 else 1.0
    return (
        max(1, int(gib * passes * s_low / effective_par)),
        max(1, int(gib * passes * s_high / effective_par)),
    )


def _memtester_estimate_range(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]) -> dict[str, Any]:
    """Capacity- and pass-based estimate for the pre-run plan (never an invented fixed number)."""
    params = (profile.get("tests") or {}).get("parameters") or {}
    node = run_config.get("mem_numa_node")
    try:
        _, info = _safe_alloc(profile, run_config, node)
    except InsufficientMemory as exc:
        return {"known": False, "basis": f"Memory estimation unavailable ({exc})"}
    if info.get("error") or int(info.get("allocated_mb") or 0) <= 0:
        return {"known": False, "basis": str(info.get("error") or "Insufficient safe free memory (unavailable)")}
    mb = int(info.get("allocated_mb") or 0)
    cap_mb = run_config.get("memtester_mb") or params.get("memtester_mb")
    if cap_mb:
        try:
            mb = min(mb, int(cap_mb))
        except (TypeError, ValueError):
            pass
    passes = max(1, int(run_config.get("memtester_passes") or params.get("memtester_passes") or 1))
    numa_nodes = list(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
    parallel = 1
    if run_config.get("mem_numa_parallel") and len(numa_nodes) >= 2 and which("numactl") and node in (None, "", "auto"):
        parallel = min(len(numa_nodes), max(1, mb // 64))
    obs_triad = run_config.get("observed_stream_triad_mb_s")
    lo, hi = memtester_estimate(mb, passes, parallel_nodes=parallel, observed_stream_triad_mb_s=obs_triad)
    return {
        "known": False, "low_s": lo, "high_s": hi, "mb": mb, "passes": passes, "parallel_nodes": parallel,
        "basis": f"memtester is completion-based (uncertain): {mb} MiB x {passes} pass(es)"
                 f"{f' across {parallel} NUMA nodes' if parallel > 1 else ''}; "
                 f"estimated range {lo}s..{hi}s (observed rate/bandwidth dependent; live safety monitor active)",
    }


def _prlimit_prefix(limit_bytes: int) -> list[str]:
    exe = which("prlimit")
    return [exe, f"--as={int(limit_bytes)}", "--"] if exe else []


def _plan_numa_parallel_memtester(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]) -> list[tuple[str, int]]:
    """Compute bounded per-NUMA-node MiB allocations staying strictly within aggregate and per-node safe budgets."""
    params = (profile.get("tests") or {}).get("parameters") or {}
    alloc_bytes, info = _safe_alloc(profile, run_config, None)
    if info.get("error") or int(info.get("allocated_mb") or 0) < 64:
        raise InsufficientMemory(str(info.get("error") or info.get("limitation") or "Insufficient safe free memory."))
    cap_mb = run_config.get("memtester_mb") or params.get("memtester_mb")
    if cap_mb:
        alloc_bytes = min(alloc_bytes, int(cap_mb) * _MIB)
    nodes = sorted(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys(), key=lambda x: int(x) if str(x).isdigit() else str(x))
    workers, per_bytes = allocate_workers(alloc_bytes, len(nodes), min_per_worker_bytes=64 * _MIB)
    per_mb = per_bytes // _MIB
    reserve_per_node = int(info.get("reserved_bytes") or 0) // max(1, len(nodes))
    plan: list[tuple[str, int]] = []
    for n in nodes[:workers]:
        nfree = numa_node_available_bytes(n)
        node_mb = per_mb
        if nfree is not None:
            safe_node_mb = max(0, (nfree - reserve_per_node // 2) // _MIB)
            node_mb = min(per_mb, safe_node_mb)
        if node_mb >= 64:
            plan.append((str(n), int(node_mb)))
    if not plan:
        raise InsufficientMemory("NUMA-parallel safe budget cannot satisfy >= 64 MiB on any NUMA node.")
    if sum(mb for _, mb in plan) > int(info["allocated_mb"]):
        raise InsufficientMemory("Sum of NUMA-parallel allocations exceeds aggregate safe memory budget.")
    return plan


def _run_memtester_numa_parallel(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any],
                                  evidence_dir: Path, guard: Any = None, **_: Any) -> dict[str, Any]:
    params = (profile.get("tests") or {}).get("parameters") or {}
    passes = max(1, int(run_config.get("memtester_passes") or params.get("memtester_passes") or 1))
    node_plan = _plan_numa_parallel_memtester(profile, inventory, run_config)
    total_planned_mb = sum(mb for _, mb in node_plan)
    _, agg_info = _safe_alloc(profile, run_config, None)
    mem_inv = inventory.get("memory") or {}
    phys_installed_bytes = int(mem_inv.get("total_installed_bytes") or agg_info.get("total_bytes") or 0)
    phys_source = str(mem_inv.get("total_installed_source") or "os")
    os_visible_bytes = int(agg_info.get("total_bytes") or phys_installed_bytes)
    _, hi = memtester_estimate(max(mb for _, mb in node_plan), passes)
    safety_timeout_s = max(3600, int(hi * 2.0) + 1800)
    deadline = time.monotonic() + safety_timeout_s

    procs: list[tuple[str, int, Path, Any, Any]] = []
    aborted_reason = ""
    interrupted = False
    timed_out = False
    try:
        for node, mb in node_plan:
            log_path = evidence_dir / f"memtester_node{node}.log"
            fh = open(log_path, "w", encoding="utf-8", errors="replace")
            argv = [*_prlimit_prefix((mb + 512) * _MIB), "numactl", f"--cpunodebind={node}", f"--membind={node}",
                    "memtester", f"{mb}M", str(passes)]
            if guard is not None:
                p = guard.spawn(argv, fh, fh, name=f"memtester_node{node}")
            else:
                import subprocess
                p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=fh, stderr=fh, start_new_session=True)
            procs.append((node, mb, log_path, fh, p))

        while True:
            alive = [p for _, _, _, _, p in procs if p.poll() is None]
            if not alive:
                break
            if guard is not None:
                st, why = guard.check()
                if st == "stop":
                    interrupted = True
                    break
                if st == "abort":
                    aborted_reason = why
                    break
            if time.monotonic() > deadline:
                timed_out = True
                break
            time.sleep(0.5)
    finally:
        for _, _, _, fh, p in procs:
            terminate_process_group(p, grace_s=3.0)
            try:
                fh.close()
            except OSError:
                pass
        if guard is not None:
            guard.reap()

    if aborted_reason:
        raise SafetyAbortError(aborted_reason)
    if interrupted:
        raise RunInterruptedError("Stopped by engineer.")
    if timed_out:
        raise RuntimeError(f"NUMA-parallel memtester timed out after {int(hi) + 900}s.")

    per_node: dict[str, Any] = {}
    all_failures: list[str] = []
    got_total = 0
    tested_total = 0
    subtests_ok = 0
    all_locked = True
    all_complete = True
    loops_completed_min = passes
    raw_logs: list[str] = []

    for node, mb, log_path, _, p in procs:
        txt = log_path.read_text(errors="replace") if log_path.is_file() else ""
        raw_logs.append(f"=== NUMA node {node} ({mb} MiB, rc={p.returncode}) ===\n{txt}")
        pm = parse_memtester(txt)
        per_node[node] = {"planned_mb": mb, "rc": p.returncode, **pm}
        got_total += int(pm.get("got_mb") or 0)
        tested_total += int(pm.get("tested_mb") or 0)
        subtests_ok += int(pm.get("subtests_passed") or 0)
        if not pm.get("locked"):
            all_locked = False
        if p.returncode != 0 or not pm.get("complete"):
            all_complete = False
        loops_completed_min = min(loops_completed_min, int(pm.get("loops_completed") or 0))
        for fl in pm.get("failures") or []:
            all_failures.append(f"node{node}:{fl}")

    eff_req_b = agg_info.get("effective_requested_bytes")
    if eff_req_b is None:
        eff_req_b = agg_info.get("requested_bytes")
    cov = memory_coverage_report(
        phys_installed_bytes,
        int(eff_req_b) if eff_req_b is not None else total_planned_mb * _MIB,
        got_total * _MIB,
        got_total * _MIB if all_locked else None,
        tested_total * _MIB,
        os_visible_bytes=os_visible_bytes,
        available_bytes=int(agg_info.get("available_bytes") or 0),
        reserved_bytes=int(agg_info.get("reserved_bytes") or 0),
        approved_safe_bytes=int(agg_info.get("allocated_bytes") or 0),
        installed_source=phys_source,
        passes_requested=passes,
        passes_completed=loops_completed_min,
    )
    return {
        "numa_parallel": True,
        "per_node": per_node,
        "effective_mem_alloc_pct": agg_info.get("effective_mem_alloc_pct"),
        "planned_mb": total_planned_mb,
        "got_mb": got_total,
        "tested_mb": tested_total if all_complete else 0,
        "locked": all_locked,
        "subtests_passed": subtests_ok,
        "failures": all_failures,
        "loops_total": passes,
        "loops_completed": loops_completed_min,
        "done_marker": all(v.get("done_marker") for v in per_node.values()),
        "complete": all_complete and not all_failures,
        "passed": all_complete and not all_failures,
        "coverage": cov,
        "coverage_pct": cov["tested_pct_of_installed"],
        "_stdout_log": "\n".join(raw_logs),
    }


def _build_memtester_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    params = (profile.get("tests") or {}).get("parameters") or {}
    node = run_config.get("mem_numa_node")
    node = None if node in (None, "", "auto") else node
    numa_nodes = list(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
    if run_config.get("mem_numa_parallel") and node is None and len(numa_nodes) >= 2 and which("numactl"):
        node_plan = _plan_numa_parallel_memtester(profile, inventory, run_config)
        passes = max(1, int(run_config.get("memtester_passes") or params.get("memtester_passes") or 1))
        total_mb = sum(mb for _, mb in node_plan)
        _, info = _safe_alloc(profile, run_config, None)
        mem_inv = inventory.get("memory") or {}
        phys_installed_bytes = int(mem_inv.get("total_installed_bytes") or info.get("total_bytes") or 0)
        _, hi = memtester_estimate(max(mb for _, mb in node_plan), passes)
        safety_timeout_s = max(3600, int(hi * 2.0) + 1800)

        def _pre_exec_numa() -> tuple[bool, str]:
            try:
                _plan_numa_parallel_memtester(profile, inventory, run_config)
                return True, ""
            except InsufficientMemory as exc:
                return False, str(exc)

        eff_req_b = info.get("effective_requested_bytes")
        return CommandPlan(
            internal_fn=_run_memtester_numa_parallel,
            timeout_s=safety_timeout_s,
            target=f"{total_mb} MiB across {len(node_plan)} NUMA nodes",
            parameters={"requested_mb": (int(eff_req_b) // _MIB) if eff_req_b is not None else total_mb,
                        "allocated_mb": total_mb, "safe_budget_mb": int(info.get("allocated_mb") or 0),
                        "effective_mem_alloc_pct": info.get("effective_mem_alloc_pct"),
                        "passes": passes, "numa_parallel": True,
                        "node_plan": node_plan, "total_mb": phys_installed_bytes // _MIB,
                        "os_visible_mb": int(info.get("total_bytes") or 0) // _MIB},
            limitations=[str(info.get("limitation") or ""), "Bounded NUMA-parallel userspace memtester; excludes kernel-reserved RAM."],
            pre_exec_check=_pre_exec_numa,
            components=("cpu", "dimm"),
        )

    _, info = _safe_alloc(profile, run_config, node)
    if info.get("error"):
        raise InsufficientMemory(str(info["error"]))
    mem_inv = inventory.get("memory") or {}
    phys_installed_bytes = int(mem_inv.get("total_installed_bytes") or info.get("total_bytes") or 0)
    phys_source = str(mem_inv.get("total_installed_source") or "os")
    os_visible_bytes = int(info.get("total_bytes") or phys_installed_bytes)
    cap_mb = run_config.get("memtester_mb") or params.get("memtester_mb")
    mb = min(int(info.get("allocated_mb") or 0), int(cap_mb)) if cap_mb else int(info.get("allocated_mb") or 0)
    if mb < 64:
        raise InsufficientMemory(f"Safe memory budget allows only {mb} MiB (< 64 MiB); memtester blocked.")
    passes = max(1, int(run_config.get("memtester_passes") or params.get("memtester_passes") or 1))
    lo, hi = memtester_estimate(mb, passes, observed_stream_triad_mb_s=run_config.get("observed_stream_triad_mb_s"))
    safety_timeout_s = max(3600, int(hi * 2.0) + 1800)
    argv = ["memtester", f"{mb}M", str(passes)]
    if node is not None:
        if not which("numactl"):
            raise RuntimeError("NUMA node selected but numactl is not installed.")
        argv = ["numactl", f"--cpunodebind={node}", f"--membind={node}", *argv]
    limit = _prlimit_prefix((mb + 512) * _MIB)
    safe_budget_mb = int(info.get("allocated_mb") or 0)
    floor_note = str(info.get("limitation") or "")

    def _pre_exec() -> tuple[bool, str]:
        _, now_info = _safe_alloc(profile, run_config, node)
        if now_info.get("error"):
            return False, f"Mandatory memory telemetry unavailable: {now_info['error']}."
        now_mb = int(now_info.get("allocated_mb") or 0)
        if mb > now_mb:
            return False, (f"Memory availability changed: planned {mb} MiB but only {now_mb} MiB is now safe "
                           f"(limited by {now_info.get('limiting_factor')}); not started.")
        return True, ""

    eff_req_b = info.get("effective_requested_bytes")
    return CommandPlan(
        argv=[*limit, *argv],
        timeout_s=safety_timeout_s,
        target=f"{mb} MiB userspace" + (f" on NUMA node {node}" if node is not None else ""),
        parameters={"requested_mb": (int(eff_req_b) // _MIB) if eff_req_b is not None else mb,
                    "allocated_mb": mb, "safe_budget_mb": safe_budget_mb,
                    "effective_mem_alloc_pct": info.get("effective_mem_alloc_pct"),
                    "passes": passes, "numa_node": node,
                    "total_mb": phys_installed_bytes // _MIB, "physically_installed_bytes": phys_installed_bytes,
                    "installed_source": phys_source, "os_visible_bytes": os_visible_bytes,
                    "available_bytes": int(info.get("available_bytes") or 0),
                    "reserved_mb": int(info.get("reserved_bytes") or 0) // _MIB,
                    "estimated_range_s": [lo, hi], "safety_timeout_s": safety_timeout_s,
                    "duration_basis": "completion-based (uncertain estimate; separate from safety timeout)"},
        limitations=[floor_note, "Userspace memtester cannot test kernel-reserved or locked physical RAM; tested memory "
                     "is reported from memtester's own output, not from the planned size."],
        pre_exec_check=_pre_exec,
        components=("cpu", "dimm"),
    )


def _parse_memtester_res(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_memtester(stdout + "\n" + stderr)
    phys_bytes = int(plan.parameters.get("physically_installed_bytes") or ((plan.parameters.get("total_mb") or 0) * _MIB))
    os_vis_bytes = int(plan.parameters.get("os_visible_bytes") or phys_bytes)
    req = plan.parameters.get("allocated_mb")
    got = m.get("got_mb")
    tested = m.get("tested_mb") or 0
    m["planned_mb"] = req
    m["effective_mem_alloc_pct"] = plan.parameters.get("effective_mem_alloc_pct")
    m["coverage"] = memory_coverage_report(
        phys_bytes,
        (plan.parameters.get("requested_mb") or req or 0) * _MIB if (plan.parameters.get("requested_mb") or req) else None,
        got * _MIB if got is not None else None,
        got * _MIB if (got is not None and m.get("locked")) else None,
        tested * _MIB,
        os_visible_bytes=os_vis_bytes,
        available_bytes=plan.parameters.get("available_bytes"),
        reserved_bytes=(plan.parameters.get("reserved_mb") or 0) * _MIB if plan.parameters.get("reserved_mb") is not None else None,
        approved_safe_bytes=(plan.parameters.get("safe_budget_mb") or req or 0) * _MIB if (plan.parameters.get("safe_budget_mb") or req) else None,
        installed_source=str(plan.parameters.get("installed_source") or "unknown"),
        passes_requested=plan.parameters.get("passes") or m.get("loops_total"),
        passes_completed=m.get("loops_completed"),
    )
    m["coverage_pct"] = m["coverage"]["tested_pct_of_installed"]
    m["coverage_os_visible_pct"] = m["coverage"]["tested_pct_of_os_visible"]
    return m


def _eval_memtester(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics
    if m.get("failures"):
        return AcceptanceStatus.FAIL, [f"memtester failures: {m.get('failures')}"]
    if not m.get("complete"):
        return AcceptanceStatus.FAIL, [
            f"memtester did not complete all requested passes (loops completed {m.get('loops_completed')}/{m.get('loops_total')}, "
            f"done marker={m.get('done_marker')}); tested memory counted as 0 MiB."]
    cov = m.get("coverage") or {}
    notes = [
        f"memtester completed {m.get('loops_completed')}/{m.get('loops_total')} pass(es), {m.get('subtests_passed')} subtests ok; "
        f"actual {m.get('got_mb')} MiB tested of {cov.get('physically_installed_mib')} MiB installed ({cov.get('tested_pct_of_installed')}%) "
        f"and {cov.get('os_visible_mib')} MiB OS-visible ({cov.get('tested_pct_of_os_visible')}%); "
        "userspace testing is not complete physical RAM coverage."
    ]
    planned = m.get("planned_mb") or 0
    if not m.get("locked"):
        return AcceptanceStatus.REVIEW_REQUIRED, notes + ["Memory was NOT locked (mlock failed); pages may have been swapped - review."]
    if planned and (m.get("got_mb") or 0) < 0.9 * planned:
        return AcceptanceStatus.REVIEW_REQUIRED, notes + [f"Actual allocation {m.get('got_mb')} MiB is below 90% of planned {planned} MiB."]
    return AcceptanceStatus.PASS, notes


def _build_mem_stress_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    spec = REGISTRY["mem_stress"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur = dspec.seconds
    node = run_config.get("mem_numa_node")
    node = None if node in (None, "", "auto") else node
    alloc_bytes, info = _safe_alloc(profile, run_config, node)
    if info.get("error"):
        raise InsufficientMemory(str(info["error"]))
    desired = max(1, min(os.cpu_count() or 2, 8))
    workers, per_worker_bytes = allocate_workers(alloc_bytes, desired)     # raises InsufficientMemory -> test blocked
    per_mb = per_worker_bytes // _MIB
    total_planned = workers * per_mb
    argv = ["stress-ng", "--vm", str(workers), "--vm-bytes", f"{per_mb}M", "--vm-method", "all",
            "--vm-keep", "--vm-madvise", "normal", "--verify", "--metrics-brief", "--timeout", f"{dur}s"]
    if node is not None:
        if not which("numactl"):
            raise RuntimeError("NUMA node selected but numactl is not installed.")
        argv = ["numactl", f"--cpunodebind={node}", f"--membind={node}", *argv]
    limit = _prlimit_prefix(int((per_mb * 2.0 + 1024) * _MIB))
    mem_inv = inventory.get("memory") or {}
    phys_installed_mb = int((mem_inv.get("total_installed_bytes") or info.get("total_bytes") or 0) // _MIB)
    os_visible_mb = int((info.get("total_bytes") or 0) // _MIB)

    def _pre_exec() -> tuple[bool, str]:
        _, ni = _safe_alloc(profile, run_config, node)
        if ni.get("error"):
            return False, f"Mandatory memory telemetry unavailable: {ni['error']}."
        now_mb = int(ni.get("allocated_mb") or 0)
        if total_planned > now_mb:
            return False, f"Memory availability changed: planned {total_planned} MiB but only {now_mb} MiB is now safe; not started."
        return True, ""

    eff_req_b = info.get("effective_requested_bytes")
    return CommandPlan(
        argv=[*limit, *argv],
        timeout_s=compute_process_timeout(dur),
        target=f"{workers}x{per_mb} MiB" + (f" on NUMA node {node}" if node is not None else ""),
        configured_duration=dspec.to_dict(),
        parameters={
            "workers": workers,
            "requested_workers": desired,
            "per_worker_mb": per_mb,
            "requested_mb": (int(eff_req_b) // _MIB) if eff_req_b is not None else total_planned,
            "total_mb": total_planned,
            "safe_budget_mb": int(info.get("allocated_mb") or 0),
            "effective_mem_alloc_pct": info.get("effective_mem_alloc_pct"),
            "physically_installed_mb": phys_installed_mb,
            "installed_mb": phys_installed_mb,
            "installed_source": str(mem_inv.get("total_installed_source") or "os"),
            "os_visible_mb": os_visible_mb,
            "available_bytes": int(info.get("available_bytes") or 0),
            "reserved_mb": int(info.get("reserved_bytes") or 0) // _MIB,
            "numa_node": node,
            "duration_s": dur,
            "configured_duration": dspec.to_dict(),
            "coverage_pct": round(100.0 * total_planned * _MIB / max(1, phys_installed_mb * _MIB), 2),
        },
        limitations=[str(info.get("limitation") or ""),
                     "stress-ng does not report the memory it actually touched: only the requested/planned allocation is known; "
                     "tested-memory coverage is not claimed."],
        pre_exec_check=_pre_exec,
        components=("cpu", "dimm"),
    )


def _parse_mem_stress_res(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_stress_ng(stdout + "\n" + stderr)
    phys_bytes = int((plan.parameters.get("physically_installed_mb") or plan.parameters.get("total_mb") or 0) * _MIB)
    os_vis_bytes = int((plan.parameters.get("os_visible_mb") or 0) * _MIB) or phys_bytes
    req_mb = plan.parameters.get("requested_mb") or plan.parameters.get("total_mb")
    alloc_mb = plan.parameters.get("total_mb")
    safe_mb = plan.parameters.get("safe_budget_mb") or alloc_mb
    m["effective_mem_alloc_pct"] = plan.parameters.get("effective_mem_alloc_pct")
    m["coverage"] = memory_coverage_report(
        phys_bytes,
        int(req_mb * _MIB) if req_mb is not None else None,
        int(alloc_mb * _MIB) if alloc_mb is not None else None,
        None,
        None,
        os_visible_bytes=os_vis_bytes,
        available_bytes=plan.parameters.get("available_bytes"),
        reserved_bytes=(plan.parameters.get("reserved_mb") or 0) * _MIB if plan.parameters.get("reserved_mb") is not None else None,
        approved_safe_bytes=int(safe_mb * _MIB) if safe_mb is not None else None,
        installed_source=str(plan.parameters.get("installed_source") or "os"),
    )
    return m


def _eval_mem_stress(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics or {}
    if res.exit_code not in (None, 0):
        return AcceptanceStatus.FAIL, [f"stress-ng exited with code {res.exit_code}."]
    if m.get("error_mentions"):
        return AcceptanceStatus.FAIL, [f"stress-ng reported failures: {m.get('error_lines')}"]
    if (m.get("stressors_failed") or 0) > 0:
        return AcceptanceStatus.FAIL, [f"stress-ng reported {m.get('stressors_failed')} failed stressor(s)."]
    if not m.get("successful_run_marker"):
        return AcceptanceStatus.FAIL, ["stress-ng did not report 'successful run completed'; result unsupported."]
    cfg = ((res.configured_duration or {}).get("seconds")) or 0
    rt = m.get("run_time_s")
    if cfg:
        if rt is not None and float(rt) < 0.9 * float(cfg):
            return AcceptanceStatus.REVIEW_REQUIRED, [f"stress-ng ran {rt}s of {cfg}s requested."]
        if rt is None and res.duration_s < 0.9 * float(cfg):
            return AcceptanceStatus.REVIEW_REQUIRED, [f"stress-ng wall-clock runtime {res.duration_s}s < 90% of {cfg}s requested."]
        if rt is None:
            return AcceptanceStatus.REVIEW_REQUIRED, [
                f"stress-ng completed cleanly (wall-clock {res.duration_s:.1f}s), but tool duration could not be parsed."
            ]
    if (m.get("stressors_skipped") or 0) > 0:
        return AcceptanceStatus.REVIEW_REQUIRED, [f"stress-ng skipped {m.get('stressors_skipped')} stressor(s)."]
    return AcceptanceStatus.PASS, [
        f"Memory stress ran {rt or res.duration_s:.1f}s with --verify and no reported failures "
        f"(planned {res.parameters.get('total_mb')} MiB; actual touched memory not reported by stress-ng)."
    ]


def _guarded_run(guard: Any, argv: list[str], timeout_s: int) -> tuple[int, str, str]:
    """Run a short workload under the common supervision path (stop/abort/timeout) and return (rc, out, err)."""
    if guard is None:
        r = capture(argv, timeout=timeout_s)
        return r.rc, r.stdout, r.stderr
    with tempfile.TemporaryFile("w+") as out, tempfile.TemporaryFile("w+") as err:
        gr = guard.run(argv, timeout_s, out, err, name="memory")
        out.seek(0)
        err.seek(0)
        o, e = out.read(), err.read()
    if gr.status == "aborted":
        from app.models import SafetyAbortError
        raise SafetyAbortError(gr.reason)
    if gr.status == "interrupted":
        from app.models import RunInterruptedError
        raise RunInterruptedError(gr.reason)
    if gr.status == "timeout":
        raise RuntimeError(gr.reason)
    return int(gr.rc if gr.rc is not None else -1), o, e


def _build_stream_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    return CommandPlan(
        internal_fn=_run_stream_numa, target="system_memory",
        timeout_s=1800,
        limitations=["STREAM measures userspace memory bandwidth via compiled OpenMP binary; it runs alone "
                     "(no competing workloads) so the figures are not distorted."],
        components=("cpu", "dimm"),
    )


def _parse_cache_size_bytes(raw: Any) -> int | None:
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return int(raw)
    s = str(raw or "").strip().upper()
    if not s:
        return None
    m = __import__("re").match(r"^([0-9.]+)\s*(K|KI?B|M|MI?B|G|GI?B)?$", s)
    if not m:
        return None
    val = float(m.group(1))
    unit = m.group(2) or ""
    if unit.startswith("G"):
        return int(val * 1024**3)
    if unit.startswith("M"):
        return int(val * 1024**2)
    if unit.startswith("K"):
        return int(val * 1024)
    return int(val)


def _detect_total_llc_bytes(inventory: dict[str, Any]) -> int | None:
    """Estimate total L3/LLC cache bytes across all sockets so STREAM exceeds 4x LLC."""
    cpu = inventory.get("cpu") or {}
    topo = cpu.get("topology") or {}
    sockets = max(1, int(cpu.get("sockets") or 1))
    for ch in topo.get("cache_hierarchy") or []:
        if not isinstance(ch, dict):
            continue
        lvl = str(ch.get("level") or ch.get("name") or "").upper()
        if "L3" in lvl or "3" == lvl:
            b = _parse_cache_size_bytes(ch.get("all_size") or ch.get("total_bytes") or ch.get("size"))
            if b:
                # lscpu -C often reports aggregate L3 ("165M") or per-instance ("82.5M (2 instances)")
                inst = int(ch.get("instances") or 1)
                return b * inst if (inst > 1 and not ch.get("all_size")) else b
    p_l3 = Path("/sys/devices/system/cpu/cpu0/cache/index3/size")
    if p_l3.is_file():
        per_sock = _parse_cache_size_bytes(p_l3.read_text(errors="replace").strip())
        if per_sock:
            return per_sock * sockets
    return None


def _compute_stream_elements(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    params = (profile.get("tests") or {}).get("parameters") or {}
    explicit = run_config.get("stream_elements") or params.get("stream_elements")
    total_llc = _detect_total_llc_bytes(inventory)
    avail_bytes = int(meminfo().get("MemAvailable") or (inventory.get("memory") or {}).get("os_available_bytes") or 0)
    if explicit:
        elems = max(1024, int(explicit))
    else:
        min_ws = 192 * _MIB
        target_ws = max(min_ws, (4 * total_llc) if total_llc else min_ws)
        if avail_bytes > 0:
            safe_cap = max(24 * _MIB, int(avail_bytes * 0.25))
            target_ws = min(target_ws, safe_cap)
        elems = max(8388608 if target_ws >= min_ws else 1048576, target_ws // 24)
    ws_bytes = elems * 24
    meta = {
        "working_set_mb": round(ws_bytes / _MIB, 1),
        "detected_total_llc_mb": round(total_llc / _MIB, 1) if total_llc else None,
        "llc_ratio": round(ws_bytes / total_llc, 2) if total_llc else None,
    }
    return elems, meta


def _run_stream_numa(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], evidence_dir: Path | None = None,
                     guard: Any = None, **_: Any) -> dict[str, Any]:
    stream_exe = which("stream")
    if not stream_exe:
        raise RuntimeError("STREAM binary not built")
    params = (profile.get("tests") or {}).get("parameters") or {}
    elems, ws_meta = _compute_stream_elements(profile, inventory, run_config)
    iters = int(run_config.get("stream_iterations") or params.get("stream_iterations") or 10)
    rc, out, err = _guarded_run(guard, [stream_exe, "-n", str(elems), "-t", str(iters)], 600)
    if rc != 0:
        raise RuntimeError(f"stream failed (rc={rc}): {err}")
    parsed = parse_stream(out)
    parsed.update(ws_meta)
    lims: list[str] = []
    if ws_meta.get("llc_ratio") is not None and float(ws_meta["llc_ratio"]) < 3.9:
        lims.append(
            f"STREAM working set ({ws_meta['working_set_mb']} MiB) is {ws_meta['llc_ratio']}x LLC "
            f"({ws_meta['detected_total_llc_mb']} MiB); cache effects may inflate bandwidth."
        )
    if lims:
        parsed["limitations"] = lims
    log_buf = out

    # Local vs remote NUMA check when multiple NUMA nodes and numactl are present
    numa_nodes = list(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
    numa_matrix: dict[str, Any] = {}
    if len(numa_nodes) > 1 and which("numactl"):
        for cnode in numa_nodes[:4]:
            for mnode in numa_nodes[:4]:
                rc2, out2, _e2 = _guarded_run(guard, ["numactl", f"--cpunodebind={cnode}", f"--membind={mnode}", stream_exe,
                                                      "-n", str(elems), "-t", "5"], 300)
                if rc2 == 0:
                    sp = parse_stream(out2)
                    numa_matrix[f"cpu{cnode}_mem{mnode}"] = sp.get("triad_mb_s")
                    log_buf += f"\n--- NUMA cpu{cnode}->mem{mnode} Triad={sp.get('triad_mb_s')} MB/s ---\n"
                else:
                    numa_matrix[f"cpu{cnode}_mem{mnode}"] = None
                    log_buf += f"\n--- NUMA cpu{cnode}->mem{mnode} FAILED rc={rc2} ---\n"
    parsed["numa_triad_matrix_mb_s"] = numa_matrix
    parsed["_stdout_log"] = log_buf
    return parsed


def _eval_stream(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    triad = res.metrics.get("triad_mb_s")
    if not res.metrics.get("validated"):
        return AcceptanceStatus.FAIL, ["STREAM numerical validation check failed."]
    th = (profile.get("acceptance_thresholds") or {}).get("memory_stream_triad_min_mb_s")
    if th is None:
        return AcceptanceStatus.NOT_EVALUATED, [f"STREAM Triad={triad} MB/s (no threshold configured)."]
    if triad is not None and float(triad) >= float(th):
        return AcceptanceStatus.PASS, [f"STREAM Triad={triad} MB/s >= {th} MB/s."]
    return AcceptanceStatus.FAIL, [f"STREAM Triad={triad} MB/s < {th} MB/s."]


def _run_mlc_matrices(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any],
                      guard: Any = None, **_: Any) -> dict[str, Any]:
    mlc_exe = which("mlc")
    if not mlc_exe:
        raise RuntimeError("Intel MLC binary not available")
    rc1, out1, err1 = _guarded_run(guard, [mlc_exe, "--latency_matrix"], 900)
    rc2, out2, err2 = _guarded_run(guard, [mlc_exe, "--bandwidth_matrix"], 900)
    combined = f"=== MLC LATENCY MATRIX (rc={rc1}) ===\n{out1}\n{err1}\n=== MLC BANDWIDTH MATRIX (rc={rc2}) ===\n{out2}\n{err2}\n"
    parsed = parse_mlc(combined)
    parsed["latency_rc"] = rc1
    parsed["bandwidth_rc"] = rc2
    parsed["_stdout_log"] = combined
    if rc1 != 0 and rc2 != 0:
        raise RuntimeError(f"mlc failed (lat_rc={rc1}, bw_rc={rc2}): {err1 or err2}")
    return parsed


def _build_mlc_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    return CommandPlan(
        internal_fn=_run_mlc_matrices,
        timeout_s=1800,
        target="system_memory_numa",
        parameters={"mode": "sequential_latency_and_bandwidth_matrix"},
        components=("cpu", "dimm"),
    )


def _parse_mlc_res(stdout: str, stderr: str, *_: Any) -> dict[str, Any]:
    return parse_mlc(stdout + "\n" + stderr)


def _eval_mlc(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics or {}
    if m.get("idle_latency_ns") is None and not m.get("bandwidth_matrix") and not m.get("latency_matrix"):
        return AcceptanceStatus.FAIL, ["Intel MLC produced no parseable latency or bandwidth matrix."]
    return AcceptanceStatus.NOT_EVALUATED, ["Intel MLC measurements recorded (no acceptance threshold configured)."]


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="mem_inventory_verify",
            name="Memory DIMM Inventory & Speed Verification",
            category="memory",
            description="Verify DIMM population, rated vs configured speeds, ECC capability, and NUMA distribution.",
            risk_level="low",
            estimated_duration_s=5,
            native_control_label="Inventory check",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_mem_inventory_verify, target="system_memory"),
            evaluate_acceptance=_eval_mem_inventory,
        ),
        TestSpec(
            test_id="mem_integrity",
            name="Memory Integrity Test (memtester)",
            category="memory",
            description="Safe auto-sized userspace memory pattern integrity verification.",
            required_tools=("memtester",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=0,
            native_control_label="Passes & RAM (completion-based)",
            estimate_fn=_memtester_estimate_range,
            precheck=_mem_alloc_precheck,
            build_plan=_build_memtester_plan,
            parse_result=_parse_memtester_res,
            evaluate_acceptance=_eval_memtester,
        ),
        TestSpec(
            test_id="mem_stress",
            name="Memory Stress Test (stress-ng)",
            category="memory",
            description="Sustained multi-worker virtual memory stress with verification.",
            required_tools=("stress-ng",),
            risk_level="high",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=600,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="mem_stress_duration_s",
            duration_presets=_MEM_STRESS_PRESETS,
            estimated_duration_s=600,
            precheck=_mem_alloc_precheck,
            build_plan=_build_mem_stress_plan,
            parse_result=_parse_mem_stress_res,
            evaluate_acceptance=_eval_mem_stress,
        ),
        TestSpec(
            test_id="mem_bandwidth_stream",
            name="Memory Bandwidth Benchmark (OpenMP STREAM)",
            category="memory",
            description="Measure Copy/Scale/Add/Triad memory bandwidth and local/remote NUMA bandwidth.",
            required_tools=("stream",),
            optional_tools=("numactl",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=30,
            native_control_label="Iterations",
            build_plan=_build_stream_plan,
            evaluate_acceptance=_eval_stream,
        ),
        TestSpec(
            test_id="mem_latency_mlc",
            name="Memory Latency & Bandwidth Matrix (Intel MLC)",
            category="memory",
            description="Optional Intel Memory Latency Checker across NUMA nodes.",
            required_tools=("mlc",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=120,
            native_control_label="Matrix run",
            build_plan=_build_mlc_plan,
            parse_result=_parse_mlc_res,
            evaluate_acceptance=_eval_mlc,
        ),
    ]

