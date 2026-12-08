"""CPU testing module: spec verification, single/multi/per-socket benchmarks, and stress."""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_stress_ng, parse_sysbench_cpu, parse_turbostat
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
from app.safety.guards import SafetyResponseLevel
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
                tgt = f"all_sockets_seq ({len(numa)} nodes)"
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
                "utilization_class": "benchmark_full_utilization",
            },
            limitations=["Sysbench primes workload runs unthrottled to measure accurate performance; sustained stress uses separate progressive limits."],
        )
    return _builder


def _parse_sysbench(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    m = parse_sysbench_cpu(stdout)
    if which("turbostat"):
        ts = capture(["turbostat", "--Summary", "--quiet", "--num_iterations", "1", "--interval", "1"], timeout=6)
        if ts.ok:
            m.update(parse_turbostat(ts.stdout))
    return m


def _run_cpu_per_socket(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any],
                        guard: Any = None, **_: Any) -> dict[str, Any]:
    """Run sysbench sequentially across every discovered NUMA/socket node with live safety supervision."""
    from app.modules import REGISTRY
    spec = REGISTRY["cpu_bench_per_socket"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur_total = int(dspec.seconds)
    numa = (inventory.get("cpu") or {}).get("numa_nodes") or {}
    nodes = list(numa.keys())
    if not nodes:
        raise RuntimeError("No NUMA/socket topology available for per-socket CPU benchmark")
    sysbench_exe = which("sysbench") or "sysbench"
    numactl_exe = which("numactl")
    params = (profile.get("tests") or {}).get("parameters") or {}
    split_dur = (
        bool(run_config["cpu_per_socket_split_duration"])
        if run_config.get("cpu_per_socket_split_duration") is not None
        else bool(params.get("cpu_per_socket_split_duration", True))
    )
    dur_each = max(1, dur_total // len(nodes)) if split_dur else max(1, dur_total)
    per_sock: dict[str, Any] = {}
    logs: list[str] = []
    for n in nodes:
        threads = _count_cpu_list(str(numa[n]))
        argv = ([numactl_exe, f"--cpunodebind={n}"] if numactl_exe else []) + [
            sysbench_exe, "cpu", f"--threads={threads}", "--cpu-max-prime=20000", f"--time={dur_each}", "run"
        ]
        if guard is not None:
            with tempfile.TemporaryFile("w+") as out_f, tempfile.TemporaryFile("w+") as err_f:
                gr = guard.run(argv, compute_process_timeout(dur_each), out_f, err_f, name=f"cpu_socket_{n}")
                out_f.seek(0)
                err_f.seek(0)
                stdout = out_f.read()
                stderr = err_f.read()
            if gr.status == "aborted":
                raise SafetyAbortError(gr.reason)
            if gr.status == "interrupted":
                raise RunInterruptedError(gr.reason)
            if gr.status == "timeout":
                raise RuntimeError(gr.reason)
            if gr.rc != 0:
                raise RuntimeError(f"sysbench failed on socket {n} (rc={gr.rc}): {stderr}")
        else:
            r = capture(argv, timeout=compute_process_timeout(dur_each))
            if not r.ok:
                raise RuntimeError(f"sysbench failed on socket {n}: {r.stderr or r.error}")
            stdout = r.stdout
        parsed = parse_sysbench_cpu(stdout)
        per_sock[f"socket_{n}"] = {"threads": threads, **parsed}
        logs.append(f"=== socket_{n} (threads={threads}) ===\n{stdout}\n")

    eps_vals = [float(v["events_per_second"]) for v in per_sock.values() if v.get("events_per_second") is not None]
    min_eps = min(eps_vals) if eps_vals else None
    max_eps = max(eps_vals) if eps_vals else None
    imb_pct = round(((max_eps - min_eps) / max_eps) * 100.0, 2) if (min_eps is not None and max_eps and max_eps > 0) else None
    return {
        "sockets_tested": len(nodes),
        "split_duration_across_sockets": split_dur,
        "per_socket_duration_s": dur_each,
        "per_socket_results": per_sock,
        "per_socket_eps": {k: v.get("events_per_second") for k, v in per_sock.items()},
        "min_socket_eps": min_eps,
        "max_socket_eps": max_eps,
        "socket_imbalance_pct": imb_pct,
        "events_per_second": min_eps,
        "_stdout_log": "".join(logs),
    }


def _build_per_socket_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    spec = REGISTRY["cpu_bench_per_socket"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    numa = (inventory.get("cpu") or {}).get("numa_nodes") or {}
    params = (profile.get("tests") or {}).get("parameters") or {}
    split_dur = (
        bool(run_config["cpu_per_socket_split_duration"])
        if run_config.get("cpu_per_socket_split_duration") is not None
        else bool(params.get("cpu_per_socket_split_duration", True))
    )
    nodes_n = max(1, len(numa))
    per_sock_s = max(1, dspec.seconds // nodes_n) if split_dur else dspec.seconds
    return CommandPlan(
        internal_fn=_run_cpu_per_socket,
        timeout_s=compute_process_timeout(dspec.seconds if split_dur else dspec.seconds * nodes_n),
        target=f"all_sockets ({len(numa)} nodes)" if numa else "all_sockets",
        configured_duration=dspec.to_dict(),
        parameters={
            "sockets": len(numa) or 1,
            "duration_s": dspec.seconds,
            "per_socket_duration_s": per_sock_s,
            "split_duration_across_sockets": split_dur,
            "configured_duration": dspec.to_dict(),
            "scope": "all_sockets_sequential",
            "utilization_class": "benchmark_per_socket",
        },
        limitations=["Runs sysbench sequentially per NUMA/socket node to isolate per-socket throughput and detect inter-socket imbalance."],
    )


def _eval_cpu_per_socket(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    eps = res.metrics.get("min_socket_eps")
    if eps is None:
        eps = res.metrics.get("events_per_second")
    if eps is None:
        return AcceptanceStatus.FAIL, ["Unable to parse per-socket sysbench events_per_second."]
    th = (profile.get("acceptance_thresholds") or {}).get("cpu_per_socket_min_eps")
    imb = res.metrics.get("socket_imbalance_pct")
    if th is None:
        return AcceptanceStatus.NOT_EVALUATED, [
            f"Per-socket min={eps} events/s across {res.metrics.get('sockets_tested', '?')} socket(s) "
            f"(imbalance={imb}%; no cpu_per_socket_min_eps threshold configured)."
        ]
    if float(eps) >= float(th):
        return AcceptanceStatus.PASS, [f"Per-socket min={eps} events/s >= threshold {th} (imbalance={imb}%)."]
    return AcceptanceStatus.FAIL, [f"Per-socket min={eps} events/s < threshold {th} (imbalance={imb}%)."]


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


def _resolve_cpu_stress_stages(profile: dict[str, Any], run_config: dict[str, Any]) -> list[int]:
    pol = profile.get("safety_policies") or {}
    params = (profile.get("tests") or {}).get("parameters") or {}
    raw = run_config.get("cpu_stress_load_stages") or params.get("cpu_stress_load_stages") or pol.get("cpu_stress_load_stages") or [25, 50, 75]
    stages: list[int] = []
    for x in raw:
        v = max(10, min(100, int(x)))
        if v not in stages:
            stages.append(v)
    return sorted(stages) or [25, 50, 75]


def _cpu_stress_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    pol = profile.get("safety_policies") or {}
    stages = _resolve_cpu_stress_stages(profile, run_config)
    max_unapproved = int(pol.get("max_cpu_stress_load_without_extended_approval", 75))
    ext_approved = bool(run_config.get("allow_extended_stability")) or bool(profile.get("requires_extended_approval") and run_config.get("allow_extended_stability"))
    if any(s > max_unapproved for s in stages) and not ext_approved:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            reason=(
                f"CPU stress stage(s) {stages} exceed conservative {max_unapproved}% limit without explicit extended stability approval."
            ),
            remediation="Use conservative [25, 50, 75]% stages or pass --approve-extended-stability.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _run_cpu_stress_progressive(
    profile: dict[str, Any],
    inventory: dict[str, Any],
    run_config: dict[str, Any],
    evidence_dir: Path,
    guard: Any = None,
    **_: Any,
) -> dict[str, Any]:
    from app.modules import REGISTRY
    spec = REGISTRY["cpu_stress"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur = int(dspec.seconds)
    prefix, threads, scope_lbl = _cpu_scope_args(inventory, run_config)
    stages = _resolve_cpu_stress_stages(profile, run_config)
    stress_bin = which("stress-ng") or "stress-ng"

    if dur < len(stages):
        alloc_stages = [(stages[0], dur)]
    else:
        base_s = dur // len(stages)
        rem_s = dur - base_s * len(stages)
        alloc_stages = [(pct, base_s + (rem_s if idx == len(stages) - 1 else 0)) for idx, pct in enumerate(stages)]

    stage_results: list[dict[str, Any]] = []
    merged_logs: list[str] = []
    tot_passed = 0
    tot_skipped = 0
    tot_failed = 0
    tot_untrust = 0
    tot_err_mentions = 0
    err_lines: list[str] = []
    tot_rt = 0.0
    all_markers = True
    escalation_halted = False
    escalation_reason = ""
    stage_exit_nonzero: list[int] = []
    max_load_reached = 0

    for idx, (load_pct, stage_s) in enumerate(alloc_stages):
        if guard is not None:
            tel = guard.telemetry_fn() if callable(getattr(guard, "telemetry_fn", None)) else None
            lvl, msg = guard.safety.evaluate_live_status(tel, requires_thermal=guard.requires_thermal)
            if lvl in (SafetyResponseLevel.CRITICAL_ABORT, SafetyResponseLevel.TELEMETRY_UNAVAILABLE):
                raise SafetyAbortError(msg)
            if idx > 0 and lvl == SafetyResponseLevel.WARNING:
                escalation_halted = True
                escalation_reason = f"Halted CPU escalation before {load_pct}% stage due to safety warning: {msg}"
                break

        warn_before = len(guard.safety.warnings_log) if guard is not None else 0
        cmd = [
            *prefix, stress_bin, "--cpu", str(threads), "--cpu-load", str(load_pct),
            "--cpu-method", "all", "--verify", "--metrics-brief", "--timeout", f"{stage_s}s",
        ]
        log_f = evidence_dir / f"cpu_stress_stage_{load_pct}pct.log"
        rc = 0
        txt = ""
        if guard is not None:
            with open(log_f, "w", encoding="utf-8", errors="replace") as fh:
                gr = guard.run(cmd, compute_process_timeout(stage_s), fh, subprocess.STDOUT, name=f"cpu_stress_{load_pct}pct")
            txt = log_f.read_text(errors="replace") if log_f.is_file() else ""
            if gr.status == "aborted":
                exc = SafetyAbortError(gr.reason)
                exc.metrics = {"stages_completed": stage_results, "max_load_pct_reached": max_load_reached}  # type: ignore[attr-defined]
                raise exc
            if gr.status == "interrupted":
                exci = RunInterruptedError(gr.reason)
                exci.metrics = {"stages_completed": stage_results, "max_load_pct_reached": max_load_reached}  # type: ignore[attr-defined]
                raise exci
            if gr.status == "timeout":
                raise RuntimeError(gr.reason)
            rc = int(gr.rc if gr.rc is not None else -1)
        else:
            cr = capture(cmd, timeout=compute_process_timeout(stage_s))
            rc = cr.rc
            txt = (cr.stdout or "") + "\n" + (cr.stderr or "")
            log_f.write_text(txt, encoding="utf-8")

        merged_logs.append(f"=== Progressive CPU Stage {load_pct}% ({stage_s}s, rc={rc}) ===\n{txt}")
        pm = parse_stress_ng(txt)
        stage_results.append({"load_pct": load_pct, "requested_s": stage_s, "rc": rc, **pm})
        max_load_reached = load_pct
        if rc != 0:
            stage_exit_nonzero.append(rc)
        tot_passed += int(pm.get("stressors_passed") or 0)
        tot_skipped += int(pm.get("stressors_skipped") or 0)
        tot_failed += int(pm.get("stressors_failed") or 0)
        tot_untrust += int(pm.get("metrics_untrustworthy") or 0)
        tot_err_mentions += int(pm.get("error_mentions") or 0)
        err_lines.extend(pm.get("error_lines") or [])
        if pm.get("run_time_s") is not None:
            tot_rt += float(pm["run_time_s"])
        if not pm.get("successful_run_marker"):
            all_markers = False

        if rc != 0:
            break
        if guard is not None and idx < len(alloc_stages) - 1:
            tel_after = guard.telemetry_fn() if callable(getattr(guard, "telemetry_fn", None)) else None
            lvl2, msg2 = guard.safety.evaluate_live_status(tel_after, requires_thermal=guard.requires_thermal)
            new_warns = guard.safety.warnings_log[warn_before:]
            if lvl2 in (SafetyResponseLevel.CRITICAL_ABORT, SafetyResponseLevel.TELEMETRY_UNAVAILABLE):
                raise SafetyAbortError(msg2)
            if lvl2 == SafetyResponseLevel.WARNING or new_warns:
                wdetail = msg2 or (new_warns[-1].get("reason") if new_warns else "safety warning")
                escalation_halted = True
                escalation_reason = f"Halted CPU escalation after {load_pct}% stage due to warning: {wdetail}"
                break

    return {
        "progressive_stages_planned": [p for p, _ in alloc_stages],
        "stages_completed": stage_results,
        "max_load_pct_reached": max_load_reached,
        "escalation_halted": escalation_halted,
        "escalation_halted_reason": escalation_reason,
        "stage_exit_codes": stage_exit_nonzero,
        "successful_run_marker": bool(stage_results) and all_markers,
        "error_mentions": tot_err_mentions,
        "error_lines": err_lines[:10],
        "stressors_skipped": tot_skipped,
        "stressors_passed": tot_passed,
        "stressors_failed": tot_failed,
        "metrics_untrustworthy": tot_untrust,
        "run_time_s": round(tot_rt, 2) if stage_results and tot_rt > 0 else None,
        "run_time_raw": f"{round(tot_rt, 2)}s" if tot_rt > 0 else None,
        "utilization_class": "progressive_sustained_stress",
        "_stdout_log": "\n".join(merged_logs),
    }


def _build_cpu_stress_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    spec = REGISTRY["cpu_stress"]
    dspec = resolve_test_duration(spec, profile, run_config)
    assert dspec is not None
    dur = dspec.seconds
    prefix, threads, scope_lbl = _cpu_scope_args(inventory, run_config)
    stages = _resolve_cpu_stress_stages(profile, run_config)
    argv = [*prefix, "stress-ng", "--cpu", str(threads), "--cpu-load", str(stages[-1]), "--cpu-method", "all",
            "--verify", "--metrics-brief", "--timeout", f"{dur}s"]
    return CommandPlan(
        argv=argv,
        internal_fn=_run_cpu_stress_progressive,
        timeout_s=compute_process_timeout(dur),
        target=f"{scope_lbl} (stages={'%->'.join(map(str, stages))}%)",
        configured_duration=dspec.to_dict(),
        parameters={
            "workers": threads,
            "method": "all",
            "verify": True,
            "duration_s": dur,
            "configured_duration": dspec.to_dict(),
            "scope": scope_lbl,
            "cpu_stress_load_stages": stages,
            "utilization_class": "progressive_sustained_stress",
        },
        limitations=[
            f"Progressive CPU stress stages ({stages}%) start conservatively and halt escalation on thermal/ECC warnings; "
            "stage load targets are conservative starting points, not manufacturer-certified limits."
        ],
    )


def _parse_cpu_stress(stdout: str, stderr: str, plan: CommandPlan, ev_dir: Path) -> dict[str, Any]:
    return parse_stress_ng(stdout + "\n" + stderr)


def _eval_cpu_stress(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    m = res.metrics or {}
    if res.exit_code not in (None, 0) or (m.get("stage_exit_codes") or []):
        return AcceptanceStatus.FAIL, [f"stress-ng exited with non-zero code ({m.get('stage_exit_codes') or res.exit_code})."]
    if m.get("error_mentions"):
        return AcceptanceStatus.FAIL, [f"CPU stress reported errors: {m.get('error_lines')}"]
    if (m.get("stressors_failed") or 0) > 0:
        return AcceptanceStatus.FAIL, [f"CPU stress reported {m.get('stressors_failed')} failed stressor(s)."]
    if m.get("escalation_halted"):
        return AcceptanceStatus.REVIEW_REQUIRED, [str(m.get("escalation_halted_reason") or "CPU stress escalation halted due to warning.")]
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
            description="Benchmark every discovered CPU socket/NUMA node sequentially via NUMA affinity.",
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
            build_plan=_build_per_socket_plan,
            evaluate_acceptance=_eval_cpu_per_socket,
        ),
        TestSpec(
            test_id="cpu_stress",
            name="CPU Progressive Stability Stress (stress-ng)",
            category="cpu",
            description="Progressive staged CPU stress (25% -> 50% -> 75% default) with verification and thermal/warning halt.",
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
            precheck=_cpu_stress_precheck,
            build_plan=_build_cpu_stress_plan,
            parse_result=_parse_cpu_stress,
            evaluate_acceptance=_eval_cpu_stress,
        ),
    ]

