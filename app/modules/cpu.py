"""CPU testing module: spec verification, single/multi/per-socket benchmarks, and stress."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_stress_ng, parse_sysbench_cpu, parse_turbostat
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, BlockerScope, CommandPlan, ExecutionStatus, PreconditionResult, TestReadinessState, TestResult, TestSpec
from app.util import capture, which

_CPU_BENCH_PRESETS = (("30s", 30, "seconds"), ("1m", 1, "minutes"), ("5m", 5, "minutes"), ("15m", 15, "minutes"))
_CPU_STRESS_PRESETS = (("15m", 15, "minutes"), ("1h", 1, "hours"), ("2h", 2, "hours"), ("4h", 4, "hours"))


def _cpu_scope_args(inventory: dict[str, Any], run_config: dict[str, Any]) -> tuple[list[str], int, str]:
    """Resolve optional socket/CPU affinity prefix and thread count."""
    cpu = inventory.get("cpu") or {}
    total_cpus = int(cpu.get("logical_cpus") or os.cpu_count() or 1)
    scope = str(run_config.get("cpu_scope") or "all")
    numa_nodes = cpu.get("numa_nodes") or {}
    if scope.startswith("socket:") and which("numactl"):
        sock = scope.split(":", 1)[1]
        if sock in numa_nodes:
            cpus_spec = numa_nodes[sock]
            # Count logical CPUs in range string e.g. 0-55 or 0,1,2
            cnt = _count_cpu_list(cpus_spec)
            return ["numactl", f"--cpunodebind={sock}"], max(1, cnt), f"socket_{sock}"
    if scope.startswith("cpus:") and which("taskset"):
        clist = scope.split(":", 1)[1]
        cnt = _count_cpu_list(clist)
        return ["taskset", "-c", clist], max(1, cnt), f"cpus_{clist}"
    return [], total_cpus, "all_sockets"


def _count_cpu_list(spec: str) -> int:
    total = 0
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            try:
                a, b = part.split("-", 1)
                total += max(1, int(b) - int(a) + 1)
            except ValueError:
                total += 1
        elif part.isdigit():
            total += 1
    return total or 1


def _run_cpu_spec_verify(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    cpu = inventory.get("cpu") or {}
    exp = profile.get("expected_hardware") or {}
    mismatches: list[str] = []
    if exp.get("cpu_model") and cpu.get("model_name"):
        if exp["cpu_model"].lower() not in cpu["model_name"].lower():
            mismatches.append(f"Expected CPU '{exp['cpu_model']}', found '{cpu['model_name']}'")
    if exp.get("cpu_sockets") and cpu.get("sockets"):
        if int(cpu["sockets"]) != int(exp["cpu_sockets"]):
            mismatches.append(f"Expected {exp['cpu_sockets']} socket(s), found {cpu['sockets']}")
    return {
        "model_name": cpu.get("model_name"),
        "sockets": cpu.get("sockets"),
        "physical_cores": cpu.get("physical_cores"),
        "logical_cpus": cpu.get("logical_cpus"),
        "hyperthreading_enabled": cpu.get("hyperthreading_enabled"),
        "numa_node_count": cpu.get("numa_node_count"),
        "instruction_sets": cpu.get("instruction_sets", []),
        "bom_mismatches": mismatches,
        "_stdout_log": (
            f"CPU: {cpu.get('model_name')} | Sockets={cpu.get('sockets')} | "
            f"Cores={cpu.get('physical_cores')} | Threads={cpu.get('logical_cpus')}\n"
        ),
    }


def _eval_cpu_spec(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if not res.metrics.get("model_name") and not res.metrics.get("logical_cpus"):
        return AcceptanceStatus.FAIL, ["Unable to read CPU model or topology."]
    mm = res.metrics.get("bom_mismatches") or []
    if mm:
        return AcceptanceStatus.FAIL, mm
    exp = profile.get("expected_hardware") or {}
    if not exp.get("cpu_model") and not exp.get("cpu_sockets"):
        return AcceptanceStatus.NOT_EVALUATED, [
            "CPU topology & instruction sets discovered (functional discovery only; no BOM CPU expectation configured)."
        ]
    return AcceptanceStatus.PASS, ["CPU configuration matches expected BOM specification."]


def _build_sysbench_plan(mode: str, test_id: str):
    def _builder(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
        from app.modules import REGISTRY
        spec = REGISTRY[test_id]
        dspec = resolve_test_duration(spec, profile, run_config)
        assert dspec is not None
        dur = dspec.seconds
        prefix, threads, scope_lbl = _cpu_scope_args(inventory, run_config)
        if mode == "single":
            threads = 1
            tgt = "cpu_single_thread"
        elif mode == "per_socket":
            numa = (inventory.get("cpu") or {}).get("numa_nodes") or {}
            if "0" in numa and which("numactl"):
                prefix = ["numactl", "--cpunodebind=0"]
                threads = _count_cpu_list(numa["0"])
                tgt = "socket_0"
            else:
                tgt = scope_lbl
        else:
            tgt = scope_lbl

        argv = [*prefix, "sysbench", "cpu", f"--threads={threads}", "--cpu-max-prime=20000", f"--time={dur}", "run"]
        return CommandPlan(
            argv=argv,
            timeout_s=compute_process_timeout(dur),
            target=tgt,
            configured_duration=dspec.to_dict(),
            parameters={
                "threads": threads,
                "cpu_max_prime": 20000,
                "duration_s": dur,
                "configured_duration": dspec.to_dict(),
                "scope": tgt,
            },
            limitations=["Sysbench primes workload measures integer throughput; it does not validate every CPU execution unit."],
        )
    return _builder


def _parse_sysbench(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_sysbench_cpu(stdout)
    if which("turbostat"):
        ts = capture(["turbostat", "--Summary", "--quiet", "--num_iterations", "1", "--interval", "1"], timeout=6)
        if ts.ok:
            m.update(parse_turbostat(ts.stdout))
    return m


def _eval_cpu_bench(key: str):
    def _eval(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
        eps = res.metrics.get("events_per_second")
        if eps is None:
            return AcceptanceStatus.FAIL, ["Unable to parse sysbench events_per_second; benchmark unsupported by evidence."]
        th = (profile.get("acceptance_thresholds") or {}).get(key)
        if th is None:
            return AcceptanceStatus.NOT_EVALUATED, [f"Measured {eps} events/s (no threshold configured in profile)."]
        if float(eps) >= float(th):
            return AcceptanceStatus.PASS, [f"Measured {eps} events/s >= threshold {th}."]
        return AcceptanceStatus.FAIL, [f"Measured {eps} events/s < threshold {th}."]
    return _eval


def _build_cpu_stress_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    spec = REGISTRY["cpu_stress"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur = dspec.seconds
    prefix, threads, scope_lbl = _cpu_scope_args(inventory, run_config)
    argv = [*prefix, "stress-ng", "--cpu", str(threads), "--cpu-method", "all",
            "--verify", "--metrics-brief", "--timeout", f"{dur}s"]
    return CommandPlan(
        argv=argv,
        timeout_s=compute_process_timeout(dur),
        target=scope_lbl,
        configured_duration=dspec.to_dict(),
        parameters={
            "workers": threads,
            "method": "all",
            "verify": True,
            "duration_s": dur,
            "configured_duration": dspec.to_dict(),
            "scope": scope_lbl,
        },
        limitations=["Userspace CPU stress exercises core pipelines and thermals; monitor MCE/EDAC for hardware faults."],
    )


def _parse_cpu_stress(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    return parse_stress_ng(stdout + "\n" + stderr)


def _eval_cpu_stress(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics or {}
    if res.exit_code not in (None, 0):
        return AcceptanceStatus.FAIL, [f"stress-ng exited with code {res.exit_code}."]
    if m.get("error_mentions"):
        return AcceptanceStatus.FAIL, [f"CPU stress reported errors: {m.get('error_lines')}"]
    if (m.get("stressors_failed") or 0) > 0:
        return AcceptanceStatus.FAIL, [f"CPU stress reported {m.get('stressors_failed')} failed stressor(s)."]
    if not m.get("successful_run_marker"):
        return AcceptanceStatus.FAIL, ["stress-ng did not report 'successful run completed'; result unsupported."]

    notes: list[str] = []
    if (m.get("stressors_skipped") or 0) > 0:
        if (m.get("stressors_passed") or 0) == 0:
            return AcceptanceStatus.FAIL, [f"CPU stress skipped all stressors (skipped={m.get('stressors_skipped')})."]
        notes.append(f"stress-ng skipped {m.get('stressors_skipped')} stressor(s) (passed={m.get('stressors_passed')}).")
    if (m.get("metrics_untrustworthy") or 0) > 0:
        notes.append(f"stress-ng reported {m.get('metrics_untrustworthy')} untrustworthy metric(s).")

    cfg = ((res.configured_duration or {}).get("seconds")) or 0
    rt = m.get("run_time_s")
    if cfg:
        if rt is not None:
            if float(rt) < 0.9 * float(cfg):
                return AcceptanceStatus.FAIL, [f"CPU stress exited early ({rt}s of {cfg}s requested)."]
        else:
            # Never classify a parser extraction miss as a hardware failure when wall-clock runtime proves full run.
            if res.duration_s < 0.9 * float(cfg):
                return AcceptanceStatus.FAIL, [f"CPU stress ran {res.duration_s}s of {cfg}s requested and tool duration unavailable."]
            return AcceptanceStatus.REVIEW_REQUIRED, [
                f"stress-ng completed cleanly (wall-clock {res.duration_s:.1f}s >= 90% of {cfg}s requested), "
                f"but tool-reported run time could not be parsed (raw={m.get('run_time_raw')!r})."
            ] + notes

    if notes:
        return AcceptanceStatus.REVIEW_REQUIRED, notes
    rt_txt = f"{rt}s" if rt is not None else f"{res.duration_s:.1f}s"
    return AcceptanceStatus.PASS, [
        f"CPU stress completed cleanly ({rt_txt}, passed={m.get('stressors_passed')}, skipped={m.get('stressors_skipped', 0)}, failed={m.get('stressors_failed', 0)})."
    ]


def _per_socket_precheck(profile: dict[str, Any], inventory: dict[str, Any], *_: Any) -> PreconditionResult:
    sockets = int((inventory.get("cpu") or {}).get("sockets") or 1)
    if sockets < 2:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.NOT_APPLICABLE,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.NOT_APPLICABLE,
            reason=f"Per-socket benchmark is not applicable on single-socket system (sockets={sockets}).",
        )
    return PreconditionResult(ready=True)


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="cpu_spec_verify",
            name="CPU Specification & Topology Verification",
            category="cpu",
            description="Verify detected processor model, sockets, cores, threads, NUMA, and instruction sets.",
            required_tools=("lscpu",),
            risk_level="low",
            estimated_duration_s=5,
            native_control_label="Discovery check",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_cpu_spec_verify, target="all_sockets"),
            evaluate_acceptance=_eval_cpu_spec,
        ),
        TestSpec(
            test_id="cpu_bench_single",
            name="CPU Single-Core Benchmark (sysbench)",
            category="cpu",
            description="Repeatable single-thread integer prime benchmark.",
            required_tools=("sysbench",),
            optional_tools=("turbostat",),
            risk_level="low",
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="cpu_bench_duration_s",
            duration_presets=_CPU_BENCH_PRESETS,
            estimated_duration_s=60,
            build_plan=_build_sysbench_plan("single", "cpu_bench_single"),
            parse_result=_parse_sysbench,
            evaluate_acceptance=_eval_cpu_bench("cpu_single_core_min_eps"),
        ),
        TestSpec(
            test_id="cpu_bench_multi",
            name="CPU Multi-Core Benchmark (sysbench)",
            category="cpu",
            description="Repeatable all-thread CPU benchmark across selected scope.",
            required_tools=("sysbench",),
            optional_tools=("turbostat", "numactl"),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="cpu_bench_duration_s",
            duration_presets=_CPU_BENCH_PRESETS,
            estimated_duration_s=60,
            build_plan=_build_sysbench_plan("multi", "cpu_bench_multi"),
            parse_result=_parse_sysbench,
            evaluate_acceptance=_eval_cpu_bench("cpu_multi_core_min_eps"),
        ),
        TestSpec(
            test_id="cpu_bench_per_socket",
            name="CPU Per-Socket Benchmark (sysbench + numactl)",
            category="cpu",
            description="Benchmark socket 0 isolated via NUMA affinity.",
            required_tools=("sysbench", "numactl"),
            optional_tools=("turbostat",),
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=60,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="cpu_bench_duration_s",
            duration_presets=_CPU_BENCH_PRESETS,
            estimated_duration_s=60,
            precheck=_per_socket_precheck,
            build_plan=_build_sysbench_plan("per_socket", "cpu_bench_per_socket"),
            parse_result=_parse_sysbench,
            evaluate_acceptance=_eval_cpu_bench("cpu_multi_core_min_eps"),
        ),
        TestSpec(
            test_id="cpu_stress",
            name="CPU Stability Stress Test (stress-ng)",
            category="cpu",
            description="Sustained CPU stress across all methods with result verification and thermal monitoring.",
            required_tools=("stress-ng",),
            optional_tools=("turbostat", "numactl"),
            risk_level="high",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=900,
            min_duration_s=1,
            max_duration_s=604800,
            duration_param_key="cpu_stress_duration_s",
            duration_presets=_CPU_STRESS_PRESETS,
            estimated_duration_s=900,
            build_plan=_build_cpu_stress_plan,
            parse_result=_parse_cpu_stress,
            evaluate_acceptance=_eval_cpu_stress,
        ),
    ]

