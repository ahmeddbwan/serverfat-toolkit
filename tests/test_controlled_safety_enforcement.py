"""Safety enforcement regression tests for controlled inspection profiles, gates, budgets & compliance."""
from __future__ import annotations

import json
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.discovery.health import diff_health
from app.execution.engine import ExecutionEngine
from app.execution.manager import prepare_resume
from app.main import main as cli_main
from app.models import (
    AcceptanceStatus,
    ExecutionStatus,
    HealthSnapshot,
    RunState,
    TestResult,
)
from app.modules import REGISTRY, cpu as cpu_mod, memory as mem_mod, network as net_mod, resolve_test_readiness, storage as st_mod
from app.preparation.readiness import assess_environment
from app.profiles import list_profiles, load_profile
from app.reporting.generator import export_run_archive, generate_reports
from app.safety.guards import (
    SafetyMonitor,
    SafetyResponseLevel,
    allocate_workers,
    calculate_safe_memory_bytes,
    evaluate_pre_test_safety_gate,
    validate_storage_target,
)
from app.safety.storage_budget import StorageWriteBudgetTracker
from app.ui.app import ServerFATApp
from app.util import write_json


def _bare_inv(tag: str = "R760SAFE") -> dict[str, Any]:
    return {
        "system_identity": {
            "manufacturer": "Dell Inc.",
            "model": "PowerEdge R760",
            "service_tag": tag,
            "uuid": f"uuid-{tag}",
            "os_pretty": "Ubuntu 24.04",
            "kernel": "6.8",
        },
        "cpu": {
            "model_name": "Intel(R) Xeon(R) Platinum 8458P",
            "sockets": 2,
            "physical_cores": 88,
            "logical_cpus": 176,
            "numa_nodes": {"0": "0-87", "1": "88-175"},
        },
        "memory": {
            "total_installed_bytes": 512 * 1024**3,
            "os_visible_bytes": 504 * 1024**3,
            "dimm_slots_populated": 16,
            "dimm_slots_total": 32,
            "ecc_capability": "Multi-bit ECC",
            "dimms": [],
        },
        "storage": {
            "controllers": [{"controller_id": 0, "model": "PERC H965i", "overall_status": "Optimal"}],
            "virtual_disks": [{"dg_vd": "0/0", "raid_level": "RAID1", "state": "Optl", "os_device": "/dev/sdb", "degraded": False}],
            "physical_disks": [],
            "os_disks": [{"name": "sda", "path": "/dev/sda", "size_bytes": 480 * 1024**3}],
            "block_tree": [],
            "system_disks": ["sda"],
            "raid_controllers_detected": ["PERC H965i"],
            "perccli_available": True,
        },
        "network": {
            "interfaces": [
                {"ifname": "ens33", "is_physical": True, "operstate": "up", "is_management": True, "addrs": [{"family": "inet", "local": "192.0.2.10"}]},
                {"ifname": "ens3f0", "is_physical": True, "operstate": "up", "is_management": False, "addrs": [{"family": "inet", "local": "198.51.100.10"}]},
            ],
            "physical_ports": [
                {"ifname": "ens33", "is_physical": True, "operstate": "up", "is_management": True, "addrs": [{"family": "inet", "local": "192.0.2.10"}]},
                {"ifname": "ens3f0", "is_physical": True, "operstate": "up", "is_management": False, "addrs": [{"family": "inet", "local": "198.51.100.10"}]},
            ],
            "management_interfaces": ["ens33"],
        },
        "power_cooling": {
            "fans": [{"label": "Fan1", "status": "ok", "rpm": 6200}],
            "psus": [{"label": "PSU1", "status": "ok"}],
            "temperatures": [{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 42.0, "crit_c": 100.0}],
        },
        "hardware_fingerprint": f"fp-{tag}",
    }


def _healthy_tel(temp_c: float = 55.0, monotonic_s: float = 100.0) -> dict[str, Any]:
    return {
        "monotonic_s": monotonic_s,
        "mem_available_mb": 200000.0,
        "mem_total_mb": 512000.0,
        "ecc_ce_total": 0,
        "ecc_ue_total": 0,
        "mce_count": 0,
        "thermal_throttle_events": 0,
        "swap_out_pages": 0,
        "swap_in_pages": 0,
        "psi_memory_full_avg10": 0.0,
        "psi_memory_some_avg10": 0.0,
        "oom_kill_total": 0,
        "bmc_monitoring": True,
        "failed_fans": [],
        "failed_psus": [],
        "bmc_critical_events": [],
        "temperatures": [
            {"chip": "coretemp-isa-0000", "label": "Package id 0", "category": "cpu_package", "temp_c": temp_c, "crit_c": 100.0},
        ],
        "power": [{"label": "package-0", "watts": 145.0, "scope": "cpu_package"}],
    }


def _bare_env() -> Any:
    env_rep = assess_environment()
    env_rep.environment_type = "bare_metal"
    env_rep.virtualization = "none"
    env_rep.os_name = "ubuntu"
    env_rep.os_version = "24.04"
    env_rep.arch = "x86_64"
    return env_rep


def test_three_inspection_safety_scopes_and_conservative_defaults():
    profs = {p["name"]: p for p in list_profiles()}
    assert profs["quick"]["inspection_scope"] == "hardware_health"
    assert profs["quick"]["requires_extended_approval"] is False

    assert profs["dell-r760"]["inspection_scope"] == "controlled_performance"
    assert profs["dell-r760"]["recommended_for_r760"] is True
    assert profs["dell-r760"]["requires_extended_approval"] is False

    assert profs["standard"]["inspection_scope"] == "controlled_performance"
    assert profs["full-fat"]["inspection_scope"] == "extended_stability"
    assert profs["full-fat"]["requires_extended_approval"] is True

    r760, _, _ = load_profile("dell-r760")
    params = r760["tests"]["parameters"]
    assert params["mem_alloc_pct"] == 0.50
    assert params["memtester_passes"] == 1
    assert params["cpu_stress_load_stages"] == [25, 50, 75]
    assert params["burnin_duration_s"] == 3600
    assert params["burnin_cpu_load_pct"] == 65
    assert params["udp_bitrate"] == "100M"
    assert r760["safety_policies"]["require_storage_write_approval"] is True
    assert r760["safety_policies"]["storage_write_budget_gb"] is None

    # Default TUI selection never auto-selects full-fat
    app = ServerFATApp(sync_execution=True)
    assert app.selected_profile != "full-fat"

    # Extended stability workloads are blocked unless explicitly approved
    env_rep = _bare_env()
    ff_prof, _, _ = load_profile("full-fat")
    pre = resolve_test_readiness(REGISTRY["system_burnin"], env_rep, _bare_inv(), ff_prof, {})
    assert not pre.ready and "extended" in pre.reason.lower()
    pre_ok = resolve_test_readiness(REGISTRY["system_burnin"], env_rep, _bare_inv(), ff_prof, {"allow_extended_stability": True})
    assert pre_ok.ready or "Extended" not in pre_ok.reason


def test_mandatory_pre_test_safety_gate_blocks_unsafe_without_blocking_readonly():
    prof, _, _ = load_profile("dell-r760")
    inv = _bare_inv()
    inv["power_cooling"]["fans"] = [{"label": "Fan1", "status": "critical", "rpm": 0}]
    env_rep = _bare_env()

    gate = evaluate_pre_test_safety_gate(prof, inv, env_rep, {"ecc_ue_total": 0}, _healthy_tel(), {})
    assert gate["passed_for_stress"] is False
    assert any(b["component"] == "cooling" and b["severity"] == "platform_critical" for b in gate["platform_critical_blockers"])

    # Unknown mandatory monitoring never counts as healthy
    gate_unmon = evaluate_pre_test_safety_gate(prof, _bare_inv(), env_rep, {}, {"mem_available_mb": 4096}, {})
    assert gate_unmon["passed_for_stress"] is False
    assert any(b["name"] == "mandatory_monitoring" for b in gate_unmon["platform_critical_blockers"])

    # In ExecutionEngine, safe read-only check completes while medium/high stress blocks on critical gate
    run_dir = Path("/tmp") / "sf-gate-unit-check"
    import shutil
    shutil.rmtree(run_dir, ignore_errors=True)
    try:
        (run_dir / "evidence" / "tests").mkdir(parents=True)
        (run_dir / "telemetry").mkdir(parents=True)
        st = RunState(
            run_id="G01", service_tag="R760SAFE", system_uuid="u", hardware_fingerprint="fp",
            profile_name="dell-r760", profile_sha256="x", created_at="2026-12-05T12:00:00+00:00",
            updated_at="2026-12-05T12:00:00+00:00", boot_id="b",
            selected_tests=["cpu_spec_verify", "cpu_stress"],
            results={
                "cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU Spec", category="cpu"),
                "cpu_stress": TestResult(test_id="cpu_stress", name="CPU Stress", category="cpu"),
            },
        )
        eng = ExecutionEngine(run_dir, st, prof, inv, env_rep, REGISTRY)
        final = eng.run()
        assert final.results["cpu_spec_verify"].execution_status == ExecutionStatus.COMPLETED
        assert final.results["cpu_stress"].execution_status == ExecutionStatus.BLOCKED
        assert "pre-test safety gate" in final.results["cpu_stress"].blocker_reason.lower()
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)


def test_progressive_cpu_stress_stages_and_halt_on_warning(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760")
    inv = _bare_inv()
    env_rep = _bare_env()

    # Stage >75% blocked without extended approval
    bad_pre = cpu_mod._cpu_stress_precheck(prof, inv, {"cpu_stress_load_stages": [25, 50, 75, 100]})
    assert not bad_pre.ready

    # sysbench multi-core benchmark remains unthrottled (benchmark_full_utilization)
    sb_plan = cpu_mod._build_sysbench_plan("multi", "cpu_bench_multi")(prof, inv, {}, tmp_path)
    assert sb_plan.parameters["utilization_class"] == "benchmark_full_utilization"
    assert "--cpu-load" not in sb_plan.argv

    # Simulate progressive stress-ng: 25% OK, warning at end of 25% -> halts escalation before 50%/75%
    tel_seq = [_healthy_tel(60.0, 100.0), _healthy_tel(91.5, 101.0)]  # crit=100, abort=95, warn>=90 -> 91.5 triggers WARNING
    tel_idx = {"i": 0}

    def _tel_fn():
        idx = min(tel_idx["i"], len(tel_seq) - 1)
        tel_idx["i"] += 1
        return tel_seq[idx]

    mon = SafetyMonitor(prof, {"ecc_ce_total": 0}, bare_metal=True, clock=lambda: 102.0)
    ran_loads: list[str] = []

    class _FakeGuard:
        safety = mon
        requires_thermal = True
        telemetry_fn = staticmethod(_tel_fn)

        def run(self, argv, timeout_s, out_fh, err_fh, name=""):
            if "--cpu-load" in argv:
                ran_loads.append(argv[argv.index("--cpu-load") + 1])
            out_fh.write(
                "stress-ng: info:  [1] skipped: 0\n"
                "stress-ng: info:  [1] passed: 8: cpu (8)\n"
                "stress-ng: info:  [1] failed: 0\n"
                "stress-ng: info:  [1] metrics untrustworthy: 0\n"
                "stress-ng: info:  [1] successful run completed in 3.00 secs\n"
            )
            return SimpleNamespace(rc=0, status="completed", reason="", runtime_s=3.0)

    ev_dir = tmp_path / "ev"
    ev_dir.mkdir()
    metrics = cpu_mod._run_cpu_stress_progressive(
        prof, inv, {"test_durations": {"cpu_stress": {"value": 9, "unit": "seconds", "seconds": 9, "source": "custom_override"}}},
        ev_dir, guard=_FakeGuard(),
    )
    assert ran_loads == ["25"]
    assert metrics["escalation_halted"] is True
    assert metrics["max_load_pct_reached"] == 25
    acc, _ = cpu_mod._eval_cpu_stress(TestResult(test_id="cpu_stress", name="CPU Stress", category="cpu", metrics=metrics))
    assert acc == AcceptanceStatus.REVIEW_REQUIRED


def test_cumulative_storage_write_budget_enforcement_and_dual_limit(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760")
    inv = _bare_inv()
    scratch = tmp_path / "fat_data"
    scratch.mkdir()
    monkeypatch.setattr(
        st_mod, "validate_storage_target",
        lambda *a, **k: (True, "ok", {"resolved_path": str(scratch), "device": "/dev/sdb1", "fstype": "ext4", "backing_disks": ["sdb"], "free_bytes": 100 * 1024**3}),
    )

    # 1. dell-r760 blocks write-intensive workload without explicit approval
    pre_unapproved = st_mod._fio_precheck(prof, inv, {"approved_storage_targets": [str(scratch)], "_current_precheck_test_id": "storage_fio_seq_write"})
    assert not pre_unapproved.ready

    # 2. Approve 1.5 GiB write budget and track cumulative dataset + write + burnin consumption
    rcfg = {
        "approved_storage_targets": [str(scratch)],
        "storage_target": str(scratch),
        "approve_storage_writes": True,
        "storage_write_budget_gb": 1.5,
        "fio_size_gb": 0.5,  # 512 MiB
        "test_durations": {
            "storage_fio_seq_read": {"value": 30, "unit": "seconds", "seconds": 30, "source": "custom_override"},
            "storage_fio_seq_write": {"value": 60, "unit": "seconds", "seconds": 60, "source": "custom_override"},
            "storage_fio_verify": {"value": 60, "unit": "seconds", "seconds": 60, "source": "custom_override"},
        },
    }
    tracker = StorageWriteBudgetTracker(tmp_path, prof, inv, rcfg)
    rcfg["_write_budget_tracker"] = tracker

    ev_dir = tmp_path / "evidence" / "tests"
    ev_dir.mkdir(parents=True)

    # Seq Read counts 512 MiB dataset prep against budget
    p_read = REGISTRY["storage_fio_seq_read"].build_plan(prof, inv, rcfg, ev_dir)
    tracker.record_actual_writes(
        "storage_fio_seq_read", p_read.parameters["target_meta"],
        dataset_prep_bytes=p_read.parameters["write_budget_plan"]["dataset_prep_bytes"],
        fio_write_bytes=0, actual_runtime_s=30.0, runtime_limit_s=30, capped_io_size_bytes=None,
        target_path=str(scratch),
    )
    snap1 = tracker.snapshot()["targets"][str(scratch)]
    assert snap1["actual_logical_write_bytes"] == 512 * 1024**2
    assert snap1["remaining_budget_bytes"] == 1024 * 1024**2  # 1024 MiB remaining

    # Seq Write enforces time_based=0, runtime=60, AND io_size=1024M (stops on whichever reaches first!)
    p_write = REGISTRY["storage_fio_seq_write"].build_plan(prof, inv, rcfg, ev_dir)
    job_txt = Path(p_write.parameters["job_file"]).read_text()
    assert "time_based=0" in job_txt
    assert "io_size=1024M" in job_txt
    assert "runtime=60" in job_txt

    # Simulate reaching io_size=1024M in 20s (<60s): _eval_fio sees stopped_by_write_budget=True -> PASS (not premature fail)
    parsed_w = st_mod._parse_fio(json.dumps({
        "jobs": [{"job_runtime": 20000, "error": 0, "read": {"iops": 0, "bw": 0, "io_bytes": 0}, "write": {"iops": 1000, "bw": 50000, "io_bytes": 1024 * 1024**2}}]
    }), "", p_write, ev_dir)
    assert parsed_w["stopped_by_write_budget"] is True
    acc_w, _ = st_mod._eval_fio("write_mb_s", None)(
        TestResult(test_id="storage_fio_seq_write", name="W", category="storage", configured_duration=p_write.configured_duration, metrics=parsed_w),
        prof,
    )
    assert acc_w == AcceptanceStatus.PASS

    tracker.record_actual_writes(
        "storage_fio_seq_write", p_write.parameters["target_meta"],
        dataset_prep_bytes=0, fio_write_bytes=1024 * 1024**2,
        actual_runtime_s=20.0, runtime_limit_s=60, capped_io_size_bytes=1024 * 1024**2,
        target_path=str(scratch),
    )

    # Budget is now 0 -> storage_fio_verify AND verify/write workloads MUST be blocked cleanly
    with pytest.raises(RuntimeError, match="write budget exhausted"):
        REGISTRY["storage_fio_verify"].build_plan(prof, inv, rcfg, ev_dir)
    assert "RAID" in snap1["raid_info"]["physical_write_attribution_limitation"]


def test_protected_storage_inaccessible_and_post_endurance_diff_preserves_unknown():
    inv = _bare_inv()
    ok_sys, why_sys, _ = validate_storage_target("/", ["/"], inv, mounts_text="/dev/sda1 / ext4 rw 0 0\n")
    assert ok_sys is False

    base = HealthSnapshot(
        label="baseline", collected_at="t0", boot_id="b1", hardware_fingerprint="fp1",
        ecc_ue_total=None, mce_count=None,
        storage_health={
            "nvme0n1": {"smart_passed": True, "power_on_hours": 100, "power_cycles": 5, "wear_pct": 1, "host_bytes_written": 1000000, "nvme_log": {"available_spare": 100}},
            "sdb": {"smart_passed": None},
        },
    )
    post = HealthSnapshot(
        label="post", collected_at="t1", boot_id="b1", hardware_fingerprint="fp1",
        ecc_ue_total=None, mce_count=None,
        storage_health={
            "nvme0n1": {"smart_passed": True, "power_on_hours": 101, "power_cycles": 5, "wear_pct": 1, "host_bytes_written": 6000000, "nvme_log": {"available_spare": 100}},
            "sdb": {"smart_passed": None},
        },
    )
    hdiff = diff_health(base, post)
    assert hdiff.new_ecc_ue is None
    assert hdiff.new_mce is None
    assert hdiff.storage_endurance_deltas["nvme0n1"]["host_bytes_written_delta"] == 5000000
    assert hdiff.storage_endurance_deltas["sdb"]["host_bytes_written_status"] == "unavailable"


def test_memory_overhead_and_network_controlled_udp_and_multiport_precheck(tmp_path, monkeypatch):
    # Aggregate memory allocation + overhead stays within budget
    workers, per_w = allocate_workers(1024 * 1024**2, 8, overhead_factor=1.05)
    assert workers * per_w <= int(1024 * 1024**2 / 1.05) + 1024**2

    prof, _, _ = load_profile("dell-r760")
    inv = _bare_inv()
    # Controlled UDP defaults to 100M, blocks -b 0 without extended approval
    p_udp = net_mod._build_iperf_plan("udp", "net_udp_throughput")(prof, inv, {"network_interface": "ens3f0", "network_source_ip": "198.51.100.10", "network_peer": "127.0.0.1", "allow_loopback_peer": True}, tmp_path)
    assert "100M" in p_udp.argv
    with pytest.raises(RuntimeError, match="unlimited UDP"):
        net_mod._build_iperf_plan("udp", "net_udp_throughput")(prof, inv, {"network_interface": "ens3f0", "network_source_ip": "198.51.100.10", "network_peer": "127.0.0.1", "allow_loopback_peer": True, "udp_bitrate": "0"}, tmp_path)

    # Multiport validates individual ports before concurrent launch
    monkeypatch.setattr(net_mod, "capture", lambda argv, timeout=15: SimpleNamespace(rc=1, stdout="", stderr="Connection refused"))
    with pytest.raises(RuntimeError, match="Individual port validation failed"):
        net_mod._run_multiport(
            prof, inv,
            {
                "allow_loopback_peer": True,
                "multiport_targets": [
                    {"ifname": "ens3f0", "peer": "127.0.0.1", "port": 5201},
                    {"ifname": "ens3f1", "peer": "127.0.0.1", "port": 5202},
                ],
            },
            tmp_path,
        )


def test_five_state_safety_policy_unsafe_resume_blocked_and_compliance_report(tmp_path, monkeypatch):
    prof, _, psha = load_profile("dell-r760")
    mon = SafetyMonitor(prof, {"ecc_ue_total": 0, "mce_count": 0}, bare_metal=True, clock=lambda: 100.0)

    # 1. Normal
    lvl1, _ = mon.evaluate_live_status(_healthy_tel(60.0, 100.0), requires_thermal=True)
    assert lvl1 == SafetyResponseLevel.NORMAL

    # 2. Warning (approaching crit 100 - 5 abort = 95 -> warn >= 90)
    lvl2, _ = mon.evaluate_live_status(_healthy_tel(91.0, 101.0), requires_thermal=True)
    assert lvl2 == SafetyResponseLevel.WARNING and len(mon.warnings_log) >= 1

    # 3. Critical abort (>= 95C)
    lvl3, _ = mon.evaluate_live_status(_healthy_tel(96.0, 102.0), requires_thermal=True)
    assert lvl3 == SafetyResponseLevel.CRITICAL_ABORT

    # 4. Telemetry unavailable after 3 missing samples -> TELEMETRY_UNAVAILABLE
    mon2 = SafetyMonitor(prof, {"ecc_ue_total": 0}, bare_metal=True, clock=lambda: 100.0)
    assert mon2.evaluate_live_status(_healthy_tel(50.0, 100.0), requires_thermal=True)[0] == SafetyResponseLevel.NORMAL
    for step in range(3):
        lvl4, _ = mon2.evaluate_live_status({"monotonic_s": 101.0 + step, "mem_available_mb": 10000.0, "temperatures": []}, requires_thermal=True)
    assert lvl4 == SafetyResponseLevel.TELEMETRY_UNAVAILABLE

    # 5. Unsafe auto-resume after safety abort is prevented without confirm_after_safety_abort=True
    rdir = tmp_path / "R760SAFE" / "R760SAFE_20261205_120000"
    (rdir / "evidence" / "tests").mkdir(parents=True)
    (rdir / "telemetry").mkdir(parents=True)
    st = RunState(
        run_id="R760SAFE_20261205_120000", service_tag="R760SAFE", system_uuid="uuid-R760SAFE",
        hardware_fingerprint="fp-R760SAFE", profile_name="dell-r760", profile_sha256=psha,
        created_at="2026-12-05T12:00:00+00:00", updated_at="2026-12-05T12:10:00+00:00",
        boot_id="boot-1", status="aborted", global_safety_abort=True, global_safety_reason="Thermal abort",
        global_safety_abort_test_id="cpu_stress",
        selected_tests=["cpu_spec_verify", "cpu_stress"],
        results={
            "cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU Spec", category="cpu", execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS),
            "cpu_stress": TestResult(test_id="cpu_stress", name="CPU Stress", category="cpu", execution_status=ExecutionStatus.ABORTED, acceptance_status=AcceptanceStatus.FAIL, blocker_reason="Thermal abort"),
        },
        health_diff={"new_ecc_ue": None, "new_mce": None, "metric_status": {"ecc_ue": "unavailable", "mce": "unavailable"}, "unavailable_metrics": ["ecc_ue", "mce"]},
    )
    write_json(rdir / "run-state.json", st.to_dict())
    inv = _bare_inv("R760SAFE")
    write_json(rdir / "inventory.json", inv)
    write_json(rdir / "environment.json", {"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "virtualization": "none", "limitations": [], "tools": {}})

    with pytest.raises(RuntimeError, match="confirm_after_safety_abort"):
        prepare_resume(rdir)

    # 6. Generate reports & export ZIP -> Safety Compliance Summary + engineering_assessment_rows + disclosure
    out = generate_reports(rdir, state=st, profile=prof, inventory=inv, env_dict={"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "virtualization": "none", "limitations": [], "tools": {}})
    rj = json.loads(Path(out["results_json"]).read_text())
    sc = rj["safety_compliance"]
    assert sc["inspection_scope"] == "controlled_performance"
    assert "does not guarantee that hardware is undamaged" in sc["non_guarantee_statement"]
    assert len(rj["engineering_assessment_rows"]) == 2
    assert "Safety Compliance Summary" in Path(out["report_html"]).read_text()
    assert "safety_scope" in Path(out["summary_csv"]).read_text()
    zp = export_run_archive(rdir, tmp_path)
    with zipfile.ZipFile(zp) as zf:
        assert zf.testzip() is None


def test_cli_plan_only_and_tui_preview_show_safety_scope_and_budgets(capsys):
    assert cli_main([
        "run", "--profile", "dell-r760", "--tests", "cpu_spec_verify,cpu_stress", "--plan-only",
    ]) == 0
    out = capsys.readouterr().out
    assert "Scope=controlled_performance" in out
    assert "CPU_Stages=[25, 50, 75]%" in out
    assert "MemPct=50%" in out

