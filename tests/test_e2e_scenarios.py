"""End-to-end acceptance scenarios mapped to Section 33 (Scenarios C through L)."""
from __future__ import annotations

import sys
import time
import zipfile
from pathlib import Path

from app.discovery.health import collect_health_snapshot
from app.execution import manager
from app.execution.acceptance import compute_run_summary
from app.execution.engine import ExecutionEngine
from app.models import AcceptanceStatus, CommandPlan, ExecutionStatus, RunState, TestResult, TestSpec
from app.preparation.readiness import assess_environment
from app.profiles import load_profile
from app.reporting.compare import compare_runs
from app.reporting.generator import export_run_archive, generate_reports
from app.safety.guards import validate_storage_target
from app.util import read_json, write_json


def _stub_inv(tag="E2E001"):
    return {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": tag, "uuid": f"uuid-{tag}", "os_pretty": "Ubuntu 24.04", "kernel": "6.8"},
        "cpu": {"model_name": "Intel Xeon 8458P", "sockets": 2, "physical_cores": 88, "logical_cpus": 176, "numa_nodes": {"0": "0-87", "1": "88-175"}},
        "memory": {"total_installed_bytes": 256 * 1024**3, "dimm_slots_populated": 4, "dimm_slots_total": 32, "ecc_capability": "Multi-bit ECC", "dimms": []},
        "storage": {
            "controllers": [], "virtual_disks": [], "physical_disks": [],
            "os_disks": [{"name": "sda", "path": "/dev/sda", "type": "disk", "size_bytes": 10**12}],
            "block_tree": [{"name": "sda", "path": "/dev/sda", "type": "disk", "children": [{"name": "sda1", "pkname": "sda", "type": "part", "mountpoints": ["/"]}]}],
            "system_disks": ["sda"],
        },
        "network": {
            "interfaces": [{"ifname": "ens33", "is_physical": True, "operstate": "up", "is_management": True, "addrs": [{"family": "inet", "local": "192.0.2.10"}]}],
            "physical_ports": [{"ifname": "ens33", "is_physical": True, "operstate": "up", "is_management": True, "addrs": [{"family": "inet", "local": "192.0.2.10"}]}],
            "management_interfaces": ["ens33"],
        },
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": f"fp-{tag}",
    }


def test_scenario_c_d_e_i_optional_tool_peer_storage_and_incomplete_export(tmp_path, monkeypatch):
    """Scenarios C (optional tool missing), D (peer missing), E (unsafe storage), I (incomplete export)."""
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: _stub_inv("SCENCDEI"))
    # Scenario E: reject raw device and OS mount /
    inv = _stub_inv("SCENCDEI")
    ok_raw, _, _ = validate_storage_target("/dev/sda", ["/dev/sda"], inv)
    assert ok_raw is False
    ok_os, _, _ = validate_storage_target("/", ["/"], inv, mounts_text="/dev/sda1 / ext4 rw 0 0\n")
    assert ok_os is False

    # Scenario C + D + I: run quick + mlc + net_tcp_throughput + fio without peer/mlc/approved dir
    run_dir, state, prof, _ = manager.create_run_workspace(
        "quick",
        selected_tests=["cpu_spec_verify", "mem_latency_mlc", "net_tcp_throughput", "storage_fio_seq_read"],
        inventory=inv,
    )
    final = manager.run_worker_sync(run_dir)
    assert final.results["cpu_spec_verify"].execution_status == ExecutionStatus.COMPLETED
    assert final.results["mem_latency_mlc"].execution_status == ExecutionStatus.BLOCKED
    assert final.results["net_tcp_throughput"].execution_status == ExecutionStatus.BLOCKED
    assert final.results["storage_fio_seq_read"].execution_status == ExecutionStatus.BLOCKED

    summary = compute_run_summary(final, prof)
    assert summary["all_mandatory_completed"] is False
    assert summary["final_engineering_approval"] == "PENDING_HUMAN_REVIEW"

    zp = export_run_archive(run_dir, tmp_path)
    assert zipfile.ZipFile(zp).testzip() is None


def test_scenario_f_and_g_detached_worker_disconnect_and_resume(tmp_path, monkeypatch):
    """Scenarios F (SSH/UI disconnect -> detached worker keeps running) & G (interrupted -> resume)."""
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: _stub_inv("SCENFG"))
    monkeypatch.setattr(manager, "_systemd_available", lambda: False)
    run_dir, state, _, _ = manager.create_run_workspace("quick", selected_tests=["cpu_spec_verify", "mem_inventory_verify"])
    info = manager.start_background_run(run_dir)
    assert info["backend"] == "detached"

    # Wait up to 15s for detached worker to complete independently (including final report generation)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        st = read_json(run_dir / "run-state.json")
        if st and st.get("status") == "completed" and (run_dir / "report.html").is_file():
            break
        time.sleep(0.3)
    st = read_json(run_dir / "run-state.json")
    assert st["status"] == "completed"
    assert (run_dir / "report.html").is_file()

    # Scenario G: simulate interrupted test and resume
    st["results"]["mem_inventory_verify"]["execution_status"] = "interrupted"
    st["status"] = "stopped"
    write_json(run_dir / "run-state.json", st)
    resumed_state, queue, _ = manager.prepare_resume(run_dir)
    assert queue == ["mem_inventory_verify"]
    final = manager.run_worker_sync(run_dir, test_ids=queue)
    assert final.results["cpu_spec_verify"].execution_status == ExecutionStatus.COMPLETED
    assert final.results["mem_inventory_verify"].execution_status == ExecutionStatus.COMPLETED


def test_scenario_h_critical_hardware_error_aborts_stress_safely(tmp_path, monkeypatch):
    """Scenario H: critical hardware error during stress stops workload safely and preserves evidence."""
    prof, _, psha = load_profile("standard")
    env_rep = assess_environment()
    env_rep.environment_type = "bare_metal"
    env_rep.virtualization = "none"
    env_rep.os_name = "ubuntu"
    env_rep.os_version = "24.04"
    env_rep.arch = "x86_64"
    run_dir = tmp_path / "HWERR" / "HWERR_01"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="HWERR_01", service_tag="HWERR", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha, created_at="2026-12-04T12:00:00+00:00",
        updated_at="2026-12-04T12:00:00+00:00", boot_id="b1",
        selected_tests=["stress_1", "stress_2"],
        results={
            "stress_1": TestResult(test_id="stress_1", name="Stress 1", category="cpu"),
            "stress_2": TestResult(test_id="stress_2", name="Stress 2", category="memory"),
        },
        baseline_health={"label": "baseline", "collected_at": "2026-12-04T12:00:00+00:00",
                         "boot_id": "b1", "hardware_fingerprint": "fp", "ecc_ue_total": 0, "mce_count": 0},
    )
    reg = {
        "stress_1": TestSpec(
            test_id="stress_1", name="Stress 1", category="cpu", description="s1",
            risk_level="high", requires_thermal_monitoring=True,
            build_plan=lambda *_: CommandPlan(argv=[sys.executable, "-c", "import time; time.sleep(10)"], timeout_s=30),
        ),
        "stress_2": TestSpec(
            test_id="stress_2", name="Stress 2", category="memory", description="s2",
            risk_level="high", requires_thermal_monitoring=True,
            build_plan=lambda *_: CommandPlan(argv=[sys.executable, "-c", "print('should not run')"], timeout_s=10),
        ),
    }
    eng = ExecutionEngine(run_dir, state, prof, _stub_inv("HWERR"), env_rep, reg)
    # Provide healthy pre-test telemetry, then inject uncorrectable ECC error during live monitoring
    safe_tel = {
        "temperatures": [{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 50.0, "crit_c": 100.0}],
        "ecc_ue_total": 0,
        "mce_count": 0,
        "mem_available_mb": 16000.0,
        "mem_total_mb": 32000.0,
        "monotonic_s": time.monotonic(),
    }
    eng.telemetry.latest = dict(safe_tel)
    monkeypatch.setattr(eng.telemetry, "sample_once", lambda: {**safe_tel, "monotonic_s": time.monotonic()})
    calls = {"n": 0}
    def _mock_check(tel, requires_thermal=False):
        calls["n"] += 1
        if calls["n"] >= 2:
            return False, "Uncorrectable ECC errors detected during test (new=1)"
        return True, ""
    monkeypatch.setattr(eng.safety, "check_live", _mock_check)

    final = eng.run()
    assert final.global_safety_abort is True
    assert final.results["stress_1"].execution_status == ExecutionStatus.ABORTED
    assert final.results["stress_1"].acceptance_status == AcceptanceStatus.FAIL
    assert final.results["stress_2"].execution_status == ExecutionStatus.NOT_EXECUTED
    assert final.results["stress_2"].acceptance_status == AcceptanceStatus.NOT_EVALUATED
    assert "Uncorrectable ECC" in (run_dir / "report.html").read_text()

