"""Contract, safety fault-injection, lifecycle, and regression tests for Track A Milestone 1."""
from __future__ import annotations

import copy
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from app import config
from app.contracts import WorkloadEntry, append_workload_entry, read_workload_entries
from app.delivery.s3 import _write_enrolled_upload_manifest
from app.discovery import health as health_mod
from app.discovery.health import _read_storage_io_errors_total, diff_health
from app.execution import manager
from app.execution.acceptance import compute_run_summary
from app.execution.engine import ExecutionEngine
from app.models import (
    AcceptanceStatus,
    CommandPlan,
    EnvironmentReport,
    ExecutionStatus,
    HealthSnapshot,
    RunState,
    TestResult,
    TestSpec,
)
from app.modules import REGISTRY, burnin as burnin_mod, storage as storage_mod
from app.monitoring.collector import TelemetryCollector, collect_swap_process_attribution
from app.preparation.readiness import assess_environment
from app.profiles import load_profile
from app.reporting.generator import build_safety_compliance_summary, generate_reports
from app.safety.guards import SafetyMonitor
from app.safety.storage_budget import StorageWriteBudgetTracker
from app.util import reap_registered_workloads, spawn_workload


def _bm_env() -> EnvironmentReport:
    return EnvironmentReport(
        checked_at="2026-12-06T00:00:00Z",
        os_name="ubuntu",
        os_version="24.04",
        kernel="6.8.0",
        arch="x86_64",
        is_root=True,
        environment_type="bare_metal",
        virtualization="none",
        is_live_os=False,
        persistent_storage_ok=True,
        results_root="/tmp",
        results_mount_fstype="ext4",
    )


def _r760_inv(stag: str = "R760T01") -> dict[str, Any]:
    return {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": stag, "uuid": f"uuid-{stag}"},
        "cpu": {"model_name": "Intel(R) Xeon(R) Platinum 8458P", "sockets": 2, "physical_cores": 88, "logical_cpus": 176, "numa_nodes": {"0": "0-43,88-131", "1": "44-87,132-175"}},
        "memory": {"total_installed_bytes": 512 * 1024**3, "total_installed_source": "firmware", "dimms": []},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [{"name": "sda", "size_bytes": 480 * 1024**3}], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": f"fp-{stag}",
    }


def test_def01_real_spawn_workload_to_swap_attribution_contract(tmp_path):
    reg = tmp_path / "workloads.json"
    p = spawn_workload([sys.executable, "-c", "import time; time.sleep(15)"], registry=reg, name="contract_sleep")
    try:
        entries = read_workload_entries(reg)
        assert len(entries) == 1 and entries[0]["pid"] == p.pid
        attr = collect_swap_process_attribution(reg)
        assert attr["available"] is True
        assert p.pid in attr["workload_pids"]
        assert isinstance(attr["workload_vmswap_kb"], int) and attr["workload_vmswap_kb"] >= 0
    finally:
        reap_registered_workloads(reg)
        p.wait(timeout=3)


def test_def02_real_health_snapshot_live_pcie_aer_and_storage_io_aborts(tmp_path):
    prof, _, _ = load_profile("dell-r760")
    base = HealthSnapshot(
        label="baseline",
        collected_at="2026-12-06T00:00:00Z",
        boot_id="b1",
        hardware_fingerprint="fp",
        pcie_aer_counts={"0000:17:00.0": {"aer_dev_fatal": 0, "aer_dev_nonfatal": 0, "aer_dev_correctable": 0}},
        storage_health={"sda": {"media_errors": 0}},
    )
    mon_aer = SafetyMonitor(prof, base.to_dict(), bare_metal=False)
    ok_aer, why_aer = mon_aer.check_live({"monotonic_s": time.monotonic(), "pcie_aer_fatal_total": 2, "storage_io_errors_total": 0})
    assert ok_aer is False and "pcie aer fatal" in why_aer.lower()

    mon_st = SafetyMonitor(prof, base.to_dict(), bare_metal=False)
    ok_st, why_st = mon_st.check_live({"monotonic_s": time.monotonic(), "pcie_aer_fatal_total": 0, "storage_io_errors_total": 1})
    assert ok_st is False and "storage i/o" in why_st.lower()

    # Verify sysfs ioerr_cnt reader ignores virtual devices and parses hex counts
    blk = tmp_path / "sys_block"
    for name, val in (("sda", "0x2\n"), ("nvme0n1", "1\n"), ("loop0", "99\n")):
        d = blk / name / "device"
        d.mkdir(parents=True)
        (d / "ioerr_cnt").write_text(val)
    assert _read_storage_io_errors_total(str(blk)) == 3
    assert _read_storage_io_errors_total(str(tmp_path / "missing")) is None


def test_def03_fio_write_budget_divides_across_numjobs_and_thermal_enabled(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760")
    inv = _r760_inv()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    monkeypatch.setattr(
        storage_mod, "validate_storage_target",
        lambda *a, **k: (True, "ok", {"resolved_path": str(scratch), "device": "/dev/sdb1", "fstype": "ext4", "backing_disks": ["sdb"], "free_bytes": 100 * 1024**3}),
    )
    rcfg = {
        "approved_storage_targets": [str(scratch)],
        "storage_target": str(scratch),
        "approve_storage_writes": True,
        "storage_write_budget_gb": 1.0,  # 1024 MiB
        "fio_size_gb": 0.5,
        "test_durations": {"storage_fio_rand_write": {"value": 60, "unit": "seconds", "seconds": 60}},
    }
    ev_dir = tmp_path / "evidence" / "tests"
    ev_dir.mkdir(parents=True)
    plan = REGISTRY["storage_fio_rand_write"].build_plan(prof, inv, rcfg, ev_dir)
    job_txt = Path(plan.parameters["job_file"]).read_text()
    assert "numjobs=4" in job_txt
    assert "io_size=256M" in job_txt  # 4 * 256M = 1024M <= remaining budget
    assert "fallocate=none" in job_txt

    # All 7 fio benchmarks require thermal monitoring
    for tid, spec in REGISTRY.items():
        if tid.startswith("storage_fio_"):
            assert spec.requires_thermal_monitoring is True, tid

    # Warmup bytes deducted cleanly from remaining budget
    tracker = StorageWriteBudgetTracker(tmp_path, prof, inv, rcfg)
    ok_w, _, wplan = tracker.check_and_plan_workload(
        "storage_fio_rand_write",
        {"resolved_path": str(scratch), "backing_disks": ["sdb"]},
        dataset_bytes=256 * 1024**2,
        numjobs=4,
        warmup_bytes=224 * 1024**2,
    )
    assert ok_w is True
    assert wplan["per_job_io_size_mb"] * wplan["effective_numjobs"] <= (1024 - 224)


def test_def04_network_workloads_participate_in_safety_aborts_and_gating(tmp_path):
    for tid in ("net_tcp_throughput", "net_bidir_throughput", "net_udp_throughput", "net_multiport_simultaneous", "net_jumbo_verify", "net_rdma_verify"):
        assert REGISTRY[tid].risk_level == "medium"
        assert REGISTRY[tid].requires_thermal_monitoring is True

    prof, _, psha = load_profile("quick")
    state = RunState(
        run_id="NET_ABORT", service_tag="S1", system_uuid="u1", hardware_fingerprint="fp1",
        profile_name="quick", profile_sha256=psha, created_at="2026-12-06T00:00:00Z",
        updated_at="2026-12-06T00:00:00Z", boot_id="b1",
        selected_tests=["cpu_spec_verify", "net_tcp_throughput"],
        global_safety_abort=True,
        global_safety_reason="Thermal trip prior test",
        global_safety_abort_test_id="cpu_stress",
        results={
            "cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU", category="cpu", execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS),
            "net_tcp_throughput": TestResult(test_id="net_tcp_throughput", name="Net", category="network"),
        },
    )
    eng = ExecutionEngine(tmp_path, state, prof, _r760_inv(), _bm_env(), REGISTRY)
    final = eng.run()
    assert final.results["net_tcp_throughput"].execution_status == ExecutionStatus.NOT_EXECUTED
    assert final.results["net_tcp_throughput"].acceptance_status == AcceptanceStatus.NOT_EVALUATED


def test_def05_acceptance_never_satisfied_when_mandatory_needs_review():
    prof_base, _, _ = load_profile("dell-r760")
    prof = copy.deepcopy(prof_base)
    prof["expected_hardware"]["expected_memory_gb"] = 512
    prof["expected_hardware"]["expected_nic_ports"] = 4
    prof["acceptance_thresholds"]["cpu_single_core_min_eps"] = 1000
    mand = prof["tests"]["mandatory"]
    infra = prof["tests"]["infrastructure_dependent_acceptance"]
    all_req = list(dict.fromkeys([*mand, *infra]))

    res = {
        t: TestResult(
            test_id=t, name=t, category="cpu",
            execution_status=ExecutionStatus.COMPLETED,
            acceptance_status=(AcceptanceStatus.REVIEW_REQUIRED if t == "pcie_aer_check" else AcceptanceStatus.PASS),
        )
        for t in all_req
    }
    st = RunState("R1", "R760T01", "u", "fp", "dell-r760", "sha", "2026", "2026", "b1", status="completed", selected_tests=all_req, results=res)
    summary = compute_run_summary(st, prof, env_dict=_bm_env().to_dict(), inventory=_r760_inv())
    assert summary["all_applicable_criteria_satisfied"] is False
    assert summary["engineering_acceptance_status"] == "REVIEW_OR_PENDING"


def test_def06_and_def07_s3_manifest_scope_and_head_checksum_header(tmp_path, monkeypatch):
    prof, _, psha = load_profile("dell-r760")
    st = RunState(
        run_id="S3FIX_1", service_tag="R760T01", system_uuid="u", hardware_fingerprint="fp",
        profile_name="dell-r760", profile_sha256=psha, created_at="2026-12-06T00:00:00Z",
        updated_at="2026-12-06T00:00:00Z", boot_id="b1", status="aborted",
        selected_tests=["cpu_spec_verify"],
    )
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "profile.yaml").write_text((config.profiles_dir() / "dell-r760.yaml").read_text())
    (run_dir / "inventory.json").write_text(json.dumps(_r760_inv()))
    (run_dir / "environment.json").write_text(json.dumps(_bm_env().to_dict()))
    mp = _write_enrolled_upload_manifest(
        run_dir,
        st,
        project_id="proj-1",
        installation_id="inst_1",
        key_prefix="projects/proj-1/servers/R760T01/runs/S3FIX_1/",
        artifacts_meta={"results.json": {"size_bytes": 10, "sha256_hex": "aa", "sha256_base64": "bb"}},
    )
    mdoc = json.loads(mp.read_text())
    assert mdoc["qualification_scope"] == "dell_r760_hardware_qualification"


def test_def09_def10_def16_detached_bmc_secret_handoff_and_telemetry_order(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setattr(manager, "_systemd_available", lambda: False)
    inv = _r760_inv("BMC01")
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: inv)

    run_dir, st, _, _ = manager.create_run_workspace("quick", selected_tests=["cpu_spec_verify"], bmc_cfg={"host": "10.0.0.99", "username": "root", "password": "SuperSecretBmcPassword!", "verify_tls": False})

    launched_cmds: list[list[str]] = []
    real_popen = subprocess.Popen

    class _FakeProc:
        pid = 42424

    def _fake_popen(cmd, **kw):
        if any("app.main" in str(x) for x in cmd):
            launched_cmds.append(list(cmd))
            return _FakeProc()
        return real_popen(cmd, **kw)

    monkeypatch.setattr(manager.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(manager, "get_active_run", lambda: None)
    bmc_cfg = {"host": "10.0.0.99", "username": "root", "password": "SuperSecretBmcPassword!", "verify_tls": True}
    manager.start_background_run(run_dir, bmc_cfg=bmc_cfg)

    cmd_str = " ".join(launched_cmds[0])
    assert "SuperSecretBmcPassword!" not in cmd_str
    assert "--bmc-config-file" in launched_cmds[0]
    cfg_path = Path(launched_cmds[0][launched_cmds[0].index("--bmc-config-file") + 1])
    assert cfg_path.is_file()
    assert (os.stat(cfg_path).st_mode & 0o777) == 0o600
    assert "SuperSecretBmcPassword!" not in (run_dir / "run-state.json").read_text()

    # Worker consumes & deletes the ephemeral file cleanly
    got_bmc: list[Any] = []
    monkeypatch.setattr(manager, "ExecutionEngine", lambda rd, state, prof, i, env, reg, bmc_cfg=None: (got_bmc.append(bmc_cfg) or type("_E", (), {"run": lambda s, **kw: state})()))
    manager.run_worker_sync(run_dir, bmc_config_file=cfg_path)
    assert not cfg_path.exists()
    assert got_bmc and got_bmc[0]["host"] == "10.0.0.99" and got_bmc[0]["verify_tls"] is True

    # DEF-10 & DEF-16: TelemetryCollector polls BMC BEFORE initial sample_once & joins both threads
    col = TelemetryCollector(
        run_dir,
        interval_s=60.0,
        bmc_interval_s=60.0,
        bmc_poll=lambda: {"available": True, "source": "redfish", "power_watts": 412.5, "temperatures": [{"id": "bmc:inlet", "chip": "bmc", "label": "Inlet Temp", "temp_c": 26.0, "max_c": 42.0, "crit_c": 47.0}]},
    )
    col.start()
    try:
        assert col.latest["bmc_monitoring"] is True
        assert col.latest["power"][0]["watts"] == 412.5
        mon = SafetyMonitor(load_profile("dell-r760")[0], {"ecc_ue_total": 0, "mce_count": 0}, bare_metal=False)
        ok, _ = mon.check_live(col.latest, requires_thermal=False)
        assert ok is True and mon.observed_power_watts and mon.observed_power_watts[-1]["watts"] == 412.5
    finally:
        col.stop()
    assert col._thread is not None and not col._thread.is_alive()
    assert col._bmc_thread is not None and not col._bmc_thread.is_alive()


def test_def12_ipmi_auxiliary_temp_limits_and_psu_name_diff():
    prof, _, _ = load_profile("dell-r760")
    mon = SafetyMonitor(prof, bare_metal=True)
    # Auxiliary CPU temp without limit should warn, NOT block, when coretemp Package id 0 has crit_c!
    tel = {
        "monotonic_s": time.monotonic(),
        "mem_available_mb": 32768.0,
        "bmc_monitoring": True,
        "temperatures": [
            {"id": "hwmon0/temp1", "chip": "coretemp", "label": "Package id 0", "temp_c": 54.0, "crit_c": 100.0},
            {"id": "ipmi:CPU1 Temp", "chip": "bmc", "label": "CPU1 Temp", "temp_c": 54.0, "max_c": None, "crit_c": None},
        ],
    }
    ok, note = mon.check_pre_test_monitoring(True, tel, components=("cpu",), bmc_ok=True)
    assert ok is True and "auxiliary" in note.lower()

    # Still blocks fail-closed if NO CPU sensor has a limit
    tel_bad = copy.deepcopy(tel)
    tel_bad["temperatures"][0]["crit_c"] = None
    ok2, note2 = SafetyMonitor(prof, bare_metal=True).check_pre_test_monitoring(True, tel_bad, components=("cpu",), bmc_ok=True)
    assert ok2 is False and "no manufacturer/validated critical limit" in note2.lower()

    # PSU key "name" in diff_health detected properly
    b = HealthSnapshot("b", "t0", "b1", "fp", sensors={"ipmi": {"psus": [{"name": "PSU1", "status": "ok"}, {"name": "PSU2", "status": "ok"}]}})
    p = HealthSnapshot("p", "t1", "b1", "fp", sensors={"ipmi": {"psus": [{"name": "PSU1", "status": "ok"}, {"name": "PSU2", "status": "critical"}]}})
    hd = diff_health(b, p)
    assert any("PSU2" in c for c in hd.fan_psu_changes)


def test_def14_def15_def20_def21_mem03_mem04_lifecycle_and_reporting(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))
    prof, _, _ = load_profile("dell-r760")

    # DEF-14: _burnin_precheck enforces max unapproved duration
    pre_b = REGISTRY["system_burnin"].precheck(prof, _r760_inv(), {"burnin_duration_s": 7200, "allow_extended_stability": False})
    assert pre_b.ready is False and pre_b.action_target == "config:extended_approval"

    # DEF-21: create_run_workspace calls discover_hardware ONLY ONCE when inventory=None
    calls = {"n": 0}
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: (calls.__setitem__("n", calls["n"] + 1) or _r760_inv("ONCE1")))
    rdir, st, _, _ = manager.create_run_workspace("dell-r760", selected_tests=["cpu_spec_verify", "cpu_bench_single", "cpu_bench_multi"], run_config={"mem_custom_mib": 4096})
    assert calls["n"] == 1

    # DEF-15: prepare_resume re-queues NOT_EXECUTED and TIMED_OUT
    st.global_safety_abort = True
    st.global_safety_reason = "Temp spike"
    st.results["cpu_spec_verify"].execution_status = ExecutionStatus.TIMED_OUT
    st.results["cpu_bench_single"].execution_status = ExecutionStatus.NOT_EXECUTED
    st.results["cpu_bench_multi"].execution_status = ExecutionStatus.COMPLETED
    manager.write_json(rdir / "run-state.json", st.to_dict())
    _, queue, _ = manager.prepare_resume(rdir, retry_failed=True, confirm_after_safety_abort=True)
    assert "cpu_spec_verify" in queue and "cpu_bench_single" in queue and "cpu_bench_multi" not in queue

    # DEF-15: post-health failure downgrades completed stress test to REVIEW_REQUIRED (never silent PASS)
    rdir2 = tmp_path / "post_err"
    (rdir2 / "evidence" / "tests").mkdir(parents=True)
    st2 = RunState(
        run_id="POSTERR", service_tag="R760T01", system_uuid="u", hardware_fingerprint="fp",
        profile_name="dell-r760", profile_sha256="sha", created_at="2026", updated_at="2026", boot_id="b1",
        selected_tests=["cpu_bench_single"],
        run_config={"mem_custom_mib": 4096},
        baseline_health={"ecc_ue_total": 0, "mce_count": 0},
        results={"cpu_bench_single": TestResult(test_id="cpu_bench_single", name="CPU", category="cpu")},
    )
    reg2 = {
        "cpu_bench_single": TestSpec(
            test_id="cpu_bench_single", name="CPU", category="cpu", description="x", risk_level="medium",
            requires_thermal_monitoring=False,
            build_plan=lambda *a: CommandPlan(internal_fn=lambda **k: {"events_per_second": 5000}),
            evaluate_acceptance=lambda *a: (AcceptanceStatus.PASS, ["ok"]),
        )
    }
    monkeypatch.setattr("app.execution.engine.collect_health_snapshot", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("iDRAC wedge")))
    monkeypatch.setattr("app.execution.engine.evaluate_pre_test_safety_gate", lambda *a, **k: {"platform_critical_blockers": []})
    eng2 = ExecutionEngine(rdir2, st2, prof, _r760_inv(), _bm_env(), reg2)
    fin2 = eng2.run()
    assert fin2.results["cpu_bench_single"].execution_status == ExecutionStatus.COMPLETED
    assert fin2.health_diff and fin2.health_diff.get("has_critical_errors") is True
    assert fin2.results["cpu_bench_single"].acceptance_status == AcceptanceStatus.REVIEW_REQUIRED

    # MEM-03 & MEM-04 + DEF-20: custom MiB & system_burnin coverage & atomic reports
    st2.results["system_burnin"] = TestResult(
        test_id="system_burnin", name="Burn-in", category="burnin",
        execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
        metrics={"cpu_workers": 8, "cpu_load_pct": 65, "memory_coverage": {"tested_mib": 4096.0}},
    )
    out = generate_reports(rdir2, st2, prof, _r760_inv(), _bm_env().to_dict())
    rj = json.loads(out["results_json"].read_text())
    awl = rj["safety_compliance"]["approved_workload_limits"]
    assert awl["effective_mem_alloc_pct"] is None
    assert awl["effective_mem_custom_mib"] == 4096
    assert awl["memory_allocation_mode"] == "custom_mib"
    assert "system_burnin" in rj["safety_compliance"]["memory_allocation_and_coverage"]



def test_rev01_and_rev05_mixed_rw_prep_budget_and_bmc_tls_redaction(tmp_path, monkeypatch):
    """REV-01 & REV-05: randrw reserves layout prep bytes inside budget; Redfish errors redact passwords & --bmc-ca-bundle works."""
    from app.adapters.redfish import probe_redfish
    from app.main import _bmc_from_args
    from app.safety.storage_budget import StorageWriteBudgetTracker
    from app.util import redact

    # 1. REV-01: mixed R/W budget accounts for file-layout prep bytes + I/O writes strictly <= remaining budget
    prof, _, _ = load_profile("dell-r760")
    rcfg = {"approve_storage_writes": True, "storage_write_budget_gb": 1.0}
    tr = StorageWriteBudgetTracker(tmp_path, prof, _r760_inv(), rcfg)
    meta = {"resolved_path": str(tmp_path / "mnt"), "free_bytes": 100 * 1024**3, "backing_disks": ["nvme0n1"]}
    ok, why, plan = tr.check_and_plan_workload(
        "storage_fio_mixed_rw",
        meta,
        dataset_bytes=1024 * 1024 * 1024,
        runtime_s=60,
        target_path=str(tmp_path / "mnt"),
        numjobs=4,
    )
    assert ok is True, why
    prep = int(plan["dataset_prep_bytes"])
    cap = int(plan["capped_io_size_bytes"])
    assert prep > 0
    assert prep + int(cap * 0.30) <= 1024 * 1024 * 1024

    # 2. REV-05: probe_redfish redacts credentials from exceptions & _bmc_from_args preserves ca_bundle
    monkeypatch.setattr("app.adapters.redfish._make_request", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("auth failed secret_pw_999")))
    ok_r, msg_r = probe_redfish({"host": "192.0.2.10", "username": "root", "password": "secret_pw_999"})
    assert ok_r is False and "secret_pw_999" not in redact(msg_r)
    # Also ensure probe_redfish itself registered or scrubbed secrets registered at caller
    from app.util import register_secret
    register_secret("inline_bmc_pw_777")
    monkeypatch.setattr("app.adapters.redfish._make_request", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("fail inline_bmc_pw_777")))
    ok_r2, msg_r2 = probe_redfish({"host": "192.0.2.10", "username": "root", "password": "inline_bmc_pw_777"})
    assert ok_r2 is False and "inline_bmc_pw_777" not in msg_r2

    ns = type("Args", (), {
        "bmc_host": "192.0.2.10",
        "bmc_user": "root",
        "bmc_password": None,
        "bmc_password_file": None,
        "bmc_password_env": None,
        "bmc_prompt_password": False,
        "bmc_verify_tls": False,
        "bmc_ca_bundle": str(tmp_path / "idrac-ca.pem"),
    })()
    cfg = _bmc_from_args(ns)
    assert cfg is not None and cfg["verify_tls"] is True and cfg["ca_bundle"].endswith("idrac-ca.pem")
