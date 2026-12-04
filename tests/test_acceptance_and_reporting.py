"""Tests for acceptance separation, HTML/JSON/CSV generation, SHA256SUMS, and ZIP export."""
from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from app.execution.acceptance import compute_run_summary, evaluate_test_acceptance
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult
from app.profiles import load_profile
from app.reporting.generator import export_run_archive, generate_reports


def test_non_completed_and_null_threshold_never_auto_pass():
    prof, _, _ = load_profile("dell-r760")
    for bad_exec in (ExecutionStatus.BLOCKED, ExecutionStatus.SKIPPED, ExecutionStatus.INTERRUPTED, ExecutionStatus.NOT_APPLICABLE):
        r = TestResult(test_id="cpu_bench_single", name="Bench", category="cpu", execution_status=bad_exec)
        acc, _ = evaluate_test_acceptance(None, r, prof, {})
        assert acc == AcceptanceStatus.NOT_EVALUATED

    # Aborted/error -> FAIL
    r_abort = TestResult(test_id="cpu_stress", name="Stress", category="cpu", execution_status=ExecutionStatus.ABORTED)
    acc_a, _ = evaluate_test_acceptance(None, r_abort, prof, {})
    assert acc_a == AcceptanceStatus.FAIL

    # Completed with null threshold -> NOT_EVALUATED (not fake PASS!)
    from app.modules import REGISTRY
    r_null = TestResult(
        test_id="cpu_bench_single", name="Bench", category="cpu",
        execution_status=ExecutionStatus.COMPLETED, exit_code=0, metrics={"events_per_second": 50000.0},
    )
    acc_n, _ = evaluate_test_acceptance(REGISTRY["cpu_bench_single"], r_null, prof, {})
    assert acc_n == AcceptanceStatus.NOT_EVALUATED


def test_incomplete_report_generation_sha256_and_zip_export(tmp_path):
    prof, _, psha = load_profile("quick")
    state = RunState(
        run_id="DEMO001_20261204_120000",
        service_tag="DEMO001",
        system_uuid="uuid-1",
        hardware_fingerprint="fp-1",
        profile_name="quick",
        profile_sha256=psha,
        created_at="2026-12-04T12:00:00+00:00",
        updated_at="2026-12-04T12:01:00+00:00",
        boot_id="boot-1",
        status="stopped",
        selected_tests=["cpu_spec_verify", "net_tcp_throughput"],
        results={
            "cpu_spec_verify": TestResult(
                test_id="cpu_spec_verify", name="CPU Spec", category="cpu",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
                duration_s=1.2, metrics={"sockets": 2},
            ),
            "net_tcp_throughput": TestResult(
                test_id="net_tcp_throughput", name="Net TCP", category="network",
                execution_status=ExecutionStatus.BLOCKED, acceptance_status=AcceptanceStatus.NOT_EVALUATED,
                blocker_reason="No network test peer configured.",
            ),
        },
    )
    inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "DEMO001", "os_pretty": "Ubuntu 24.04", "kernel": "6.8"},
        "cpu": {"model_name": "Xeon 8458P", "sockets": 2, "physical_cores": 88, "logical_cpus": 176},
        "memory": {"total_installed_bytes": 512 * 1024**3, "ecc_capability": "Multi-bit ECC"},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
        "network": {"physical_ports": [], "management_interfaces": []},
        "hardware_fingerprint": "fp-1",
    }
    env = {"environment_type": "bare_metal", "virtualization": "none", "limitations": [], "tools": {}}
    run_dir = tmp_path / "DEMO001" / state.run_id
    run_dir.mkdir(parents=True)
    from app.util import write_json
    write_json(run_dir / "run-state.json", state.to_dict())

    summary = compute_run_summary(state, prof)
    assert summary["all_mandatory_completed"] is False
    assert summary["final_engineering_approval"] == "PENDING_HUMAN_REVIEW"

    out = generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=env)
    assert out["report_html"].is_file()
    assert out["summary_csv"].is_file()
    assert out["results_json"].is_file()
    assert "PENDING_HUMAN_REVIEW" in out["report_html"].read_text()

    # Verify every line in SHA256SUMS matches actual sha256
    for line in out["sha256sums"].read_text().splitlines():
        digest, rel = line.split("  ", 1)
        assert hashlib.sha256((run_dir / rel).read_bytes()).hexdigest() == digest

    zp = export_run_archive(run_dir, tmp_path)
    assert zp.name.startswith("ServerFAT_DEMO001_") and zp.suffix == ".zip"
    with zipfile.ZipFile(zp) as zf:
        names = zf.namelist()
        assert any(n.endswith("report.html") for n in names)
        assert any(n.endswith("SHA256SUMS") for n in names)

