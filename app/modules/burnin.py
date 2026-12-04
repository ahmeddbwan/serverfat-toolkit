"""Combined system burn-in and stability testing module."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, CommandPlan, RunInterruptedError, SafetyAbortError, TestResult, TestSpec
from app.monitoring.collector import sample_telemetry
from app.safety.guards import SafetyMonitor, calculate_safe_memory_bytes, detect_management_interfaces, validate_network_route, validate_storage_target
from app.util import meminfo, terminate_process_group, which, write_text

BURNIN_PRESETS = {
    "1h": 3600,
    "4h": 14400,
    "8h": 28800,
    "12h": 43200,
    "24h": 86400,
}
_BURNIN_DURATION_PRESETS = (("1h", 1, "hours"), ("4h", 4, "hours"), ("8h", 8, "hours"), ("12h", 12, "hours"), ("24h", 24, "hours"))


def _run_system_burnin(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any],
                       evidence_dir: Path, run_state: Any = None, **_: Any) -> dict[str, Any]:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["system_burnin"], profile, run_config)
    dur = dspec.seconds if dspec else 3600
    total_cpus = os.cpu_count() or 2
    # Reserve CPU headroom so storage/network/monitoring and SSH stay responsive
    cpu_workers = max(1, int(total_cpus * 0.75))
    _, mem_info = calculate_safe_memory_bytes(requested_pct=0.50, mem_info_map=meminfo(),
                                              min_reserve_gb=float((profile.get("safety_policies") or {}).get("min_free_memory_reserve_gb", 4.0)))
    vm_workers = max(1, min(4, total_cpus // 2 or 1))
    vm_per_worker_mb = max(32, int(mem_info["allocated_mb"]) // vm_workers)

    coverage: dict[str, bool] = {"cpu": True, "memory": True, "storage": False, "network": False}
    limitations: list[str] = [mem_info["limitation"]]
    procs: list[tuple[str, subprocess.Popen]] = []
    cleanup_files: list[Path] = []
    safety = SafetyMonitor(profile, run_state.baseline_health if run_state else None)

    stop_flag = evidence_dir.parent.parent / "stop.request"
    aborted_reason = ""
    interrupted = False
    latencies_ms: list[float] = []

    try:
        # 1. CPU + Memory combined stress (balanced intensity, never blind max-out)
        cpu_log = evidence_dir / "burnin_stressng.log"
        cmd = [
            which("stress-ng") or "stress-ng",
            "--cpu", str(cpu_workers),
            "--vm", str(vm_workers),
            "--vm-bytes", f"{vm_per_worker_mb}M",
            "--verify",
            "--metrics-brief",
            "--timeout", f"{dur}s",
        ]
        with open(cpu_log, "w", encoding="utf-8") as cf:
            procs.append(("cpu_memory", subprocess.Popen(cmd, stdout=cf, stderr=subprocess.STDOUT, start_new_session=True)))

        # 2. Approved storage workload if safe target available
        approved = run_config.get("approved_storage_targets") or []
        st_tgt = run_config.get("storage_target") or (approved[0] if approved else None)
        if st_tgt and which("fio"):
            ok, reason, meta = validate_storage_target(st_tgt, approved, inventory, required_bytes=256 * 1024 * 1024,
                                                       policy=profile.get("safety_policies"))
            if ok:
                coverage["storage"] = True
                f_bin = Path(meta["resolved_path"]) / ".serverfat_burnin_fio.bin"
                cleanup_files.append(f_bin)
                job_f = evidence_dir / "burnin_fio.job"
                write_text(job_f, f"[global]\nioengine=libaio\ndirect=1\nfilename={f_bin}\nsize=256M\n"
                                  f"bs=64k\niodepth=8\nnumjobs=1\ntime_based=1\nruntime={dur}\n[burnin]\nrw=randrw\nrwmixread=70\n")
                fio_log = evidence_dir / "burnin_fio.log"
                with open(fio_log, "w", encoding="utf-8") as ff:
                    procs.append(("storage", subprocess.Popen([which("fio"), "--output-format=json", str(job_f)],
                                                              stdout=ff, stderr=subprocess.STDOUT, start_new_session=True)))
            else:
                limitations.append(f"Storage excluded from burn-in: {reason}")
        else:
            limitations.append("Storage excluded from burn-in: no approved storage target or fio missing.")

        # 3. Optional network workload if peer configured & routed safely
        peer = run_config.get("network_peer")
        if peer and which("iperf3"):
            iface = run_config.get("network_interface")
            mgmt = detect_management_interfaces(inventory)
            ok_net = bool(run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"))
            if not ok_net and iface:
                ok_net, net_msg = validate_network_route(iface, run_config.get("network_source_ip"), peer, mgmt)
                if not ok_net:
                    limitations.append(f"Network excluded from burn-in: {net_msg}")
            if ok_net:
                coverage["network"] = True
                net_log = evidence_dir / "burnin_iperf3.log"
                ncmd = [which("iperf3"), "-c", str(peer), "-t", str(dur), "-P", "2", "-J"]
                if run_config.get("network_source_ip") and peer not in ("127.0.0.1", "::1"):
                    ncmd.extend(["-B", str(run_config["network_source_ip"])])
                with open(net_log, "w", encoding="utf-8") as nf:
                    procs.append(("network", subprocess.Popen(ncmd, stdout=nf, stderr=subprocess.STDOUT, start_new_session=True)))
        else:
            limitations.append("Network excluded from burn-in: no iperf3 test peer configured.")

        reduced_scope = not (coverage["storage"] and coverage["network"])
        if reduced_scope:
            limitations.append("REDUCED-SCOPE BURN-IN: Not all subsystems were stressed; do not claim full-system validation.")

        t_start = time.monotonic()
        deadline = t_start + dur + 60
        prev_cpu = None
        while time.monotonic() < deadline:
            if stop_flag.exists():
                interrupted = True
                break
            alive = [name for name, p in procs if p.poll() is None]
            if not alive:
                break
            t_p0 = time.monotonic()
            sample, prev_cpu = sample_telemetry(prev_cpu)
            latencies_ms.append(round((time.monotonic() - t_p0) * 1000.0, 2))
            safe_ok, reason = safety.check_live(sample, requires_thermal=True)
            if not safe_ok:
                aborted_reason = reason
                if run_state:
                    run_state.global_safety_abort = True
                    run_state.global_safety_reason = reason
                break
            time.sleep(min(2.0, max(0.2, deadline - time.monotonic())))
    finally:
        for _, p in procs:
            terminate_process_group(p, grace_s=4.0)
        for cf in cleanup_files:
            try:
                cf.unlink(missing_ok=True)
            except OSError:
                pass

    if aborted_reason:
        raise SafetyAbortError(f"Burn-in safety abort: {aborted_reason}")
    if interrupted:
        raise RunInterruptedError("Burn-in interrupted by stop request.")

    return {
        "duration_requested_s": dur,
        "cpu_workers": cpu_workers,
        "vm_workers": vm_workers,
        "vm_total_mb": vm_workers * vm_per_worker_mb,
        "workload_coverage": coverage,
        "reduced_scope": not (coverage["storage"] and coverage["network"]),
        "max_telemetry_latency_ms": max(latencies_ms) if latencies_ms else None,
        "limitations": limitations,
        "_stdout_log": f"Burn-in finished ({dur}s). Coverage={coverage} | ReducedScope={not (coverage['storage'] and coverage['network'])}\n",
    }


def _eval_burnin(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("reduced_scope"):
        return AcceptanceStatus.REVIEW_REQUIRED, [
            "Reduced-scope burn-in completed (storage and/or network workload excluded); full-system burn-in incomplete."
        ]
    return AcceptanceStatus.PASS, ["Full combined CPU/memory/storage/network burn-in completed cleanly."]


def _build_burnin_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["system_burnin"], profile, run_config)
    assert dspec is not None
    return CommandPlan(
        internal_fn=_run_system_burnin,
        timeout_s=compute_process_timeout(dspec.seconds),
        target="system_combined",
        configured_duration=dspec.to_dict(),
        parameters={"duration_s": dspec.seconds, "configured_duration": dspec.to_dict()},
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
            build_plan=_build_burnin_plan,
            evaluate_acceptance=_eval_burnin,
        ),
    ]

