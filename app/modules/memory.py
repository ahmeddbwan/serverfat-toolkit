"""Memory testing module: DIMM inventory, memtester, stress-ng, STREAM, and optional Intel MLC."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_memtester, parse_mlc, parse_stream, parse_stress_ng
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, BlockerScope, CommandPlan, ExecutionStatus, PreconditionResult, TestReadinessState, TestResult, TestSpec
from app.safety.guards import calculate_safe_memory_bytes
from app.util import capture, meminfo, which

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
    return AcceptanceStatus.PASS, ["Memory inventory, DIMM speeds, and NUMA topology verified."]


def _safe_alloc(profile: dict[str, Any], run_config: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    params = (profile.get("tests") or {}).get("parameters") or {}
    pol = profile.get("safety_policies") or {}
    pct = float(run_config.get("mem_alloc_pct") or params.get("mem_alloc_pct") or 0.65)
    min_res = float(pol.get("min_free_memory_reserve_gb", 4.0))
    return calculate_safe_memory_bytes(requested_pct=pct, mem_info_map=meminfo(), min_reserve_gb=min_res)


def _mem_alloc_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    alloc_bytes, info = _safe_alloc(profile, run_config)
    if info.get("allocated_mb", 0) < 64:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            reason=f"Insufficient safe free memory to allocate >= 64 MiB ({info.get('limitation', '')}).",
            remediation="Free host memory or lower safety reserve only if safe.",
        )
    return PreconditionResult(ready=True, target_meta=info)


def _build_memtester_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    params = (profile.get("tests") or {}).get("parameters") or {}
    _, info = _safe_alloc(profile, run_config)
    cap_mb = run_config.get("memtester_mb") or params.get("memtester_mb")
    mb = min(int(info["allocated_mb"]), int(cap_mb)) if cap_mb else int(info["allocated_mb"])
    passes = int(run_config.get("memtester_passes") or params.get("memtester_passes") or 1)
    return CommandPlan(
        argv=["memtester", f"{mb}M", str(passes)],
        timeout_s=max(300, passes * max(120, mb // 4)),
        target=f"{mb} MiB userspace",
        parameters={"allocated_mb": mb, "passes": passes, "coverage_pct": info["coverage_pct"]},
        limitations=[info["limitation"], "Userspace memtester cannot test kernel-reserved or locked physical RAM."],
    )


def _parse_memtester_res(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_memtester(stdout + "\n" + stderr)
    m["allocated_mb"] = plan.parameters.get("allocated_mb")
    m["coverage_pct"] = plan.parameters.get("coverage_pct")
    return m


def _eval_memtester(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("passed"):
        return AcceptanceStatus.PASS, [
            f"memtester passed {res.metrics.get('subtests_passed')} subtests on {res.metrics.get('tested_mb')} MiB "
            f"({res.metrics.get('coverage_pct')}% of RAM)."
        ]
    return AcceptanceStatus.FAIL, [f"memtester failures: {res.metrics.get('failures')}"]


def _build_mem_stress_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    spec = REGISTRY["mem_stress"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur = dspec.seconds
    _, info = _safe_alloc(profile, run_config)
    mb = int(info["allocated_mb"])
    workers = max(1, min(os.cpu_count() or 2, 8))
    per_worker = max(32, mb // workers)
    return CommandPlan(
        argv=["stress-ng", "--vm", str(workers), "--vm-bytes", f"{per_worker}M", "--vm-method", "all",
              "--verify", "--metrics-brief", "--timeout", f"{dur}s"],
        timeout_s=compute_process_timeout(dur),
        target=f"{workers}x{per_worker} MiB",
        configured_duration=dspec.to_dict(),
        parameters={
            "workers": workers,
            "total_mb": workers * per_worker,
            "duration_s": dur,
            "configured_duration": dspec.to_dict(),
            "coverage_pct": info["coverage_pct"],
        },
        limitations=[info["limitation"]],
    )


def _eval_mem_stress(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("completed_clean"):
        return AcceptanceStatus.PASS, ["Memory stress completed cleanly with pattern verification."]
    return AcceptanceStatus.REVIEW_REQUIRED, ["Memory stress finished; check stress-ng output."]


def _run_stream_numa(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], evidence_dir: Path | None = None, **_: Any) -> dict[str, Any]:
    stream_exe = which("stream")
    if not stream_exe:
        raise RuntimeError("STREAM binary not built")
    params = (profile.get("tests") or {}).get("parameters") or {}
    elems = int(run_config.get("stream_elements") or params.get("stream_elements") or 8388608)
    iters = int(run_config.get("stream_iterations") or params.get("stream_iterations") or 10)
    res = capture([stream_exe, "-n", str(elems), "-t", str(iters)], timeout=180)
    if not res.ok:
        raise RuntimeError(f"stream failed (rc={res.rc}): {res.stderr}")
    parsed = parse_stream(res.stdout)
    log_buf = res.stdout

    # Local vs remote NUMA check when multiple NUMA nodes and numactl are present
    numa_nodes = list(((inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
    numa_matrix: dict[str, Any] = {}
    if len(numa_nodes) > 1 and which("numactl"):
        for cnode in numa_nodes[:2]:
            for mnode in numa_nodes[:2]:
                r = capture(["numactl", f"--cpunodebind={cnode}", f"--membind={mnode}", stream_exe, "-n", str(elems), "-t", "5"], timeout=120)
                if r.ok:
                    sp = parse_stream(r.stdout)
                    numa_matrix[f"cpu{cnode}_mem{mnode}"] = sp.get("triad_mb_s")
                    log_buf += f"\n--- NUMA cpu{cnode}->mem{mnode} Triad={sp.get('triad_mb_s')} MB/s ---\n"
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


def _build_mlc_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    return CommandPlan(
        argv=["mlc", "--latency_matrix", "--bandwidth_matrix"],
        timeout_s=300,
        target="system_memory_numa",
        parameters={"mode": "latency_and_bandwidth_matrix"},
    )


def _parse_mlc_res(stdout: str, stderr: str, *_: Any) -> dict[str, Any]:
    return parse_mlc(stdout + "\n" + stderr)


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
            requires_thermal_monitoring=False,
            estimated_duration_s=180,
            native_control_label="Passes & Safe RAM %",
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
            parse_result=lambda out, err, *_: parse_stress_ng(out + "\n" + err),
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
            estimated_duration_s=30,
            native_control_label="Iterations",
            build_plan=lambda p, i, rc, ev: CommandPlan(
                internal_fn=_run_stream_numa,
                target="system_memory",
                limitations=["STREAM measures userspace memory bandwidth via compiled OpenMP binary."],
            ),
            evaluate_acceptance=_eval_stream,
        ),
        TestSpec(
            test_id="mem_latency_mlc",
            name="Memory Latency & Bandwidth Matrix (Intel MLC)",
            category="memory",
            description="Optional Intel Memory Latency Checker across NUMA nodes.",
            required_tools=("mlc",),
            risk_level="medium",
            estimated_duration_s=120,
            native_control_label="Matrix run",
            build_plan=_build_mlc_plan,
            parse_result=_parse_mlc_res,
            evaluate_acceptance=lambda res, *_: (AcceptanceStatus.NOT_EVALUATED, ["Intel MLC measurements recorded."]),
        ),
    ]

