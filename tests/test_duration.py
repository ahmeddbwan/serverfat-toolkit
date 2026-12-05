"""Tests for unified duration validation, normalization, timeout separation, early stop, resume, and reporting."""
from __future__ import annotations

import csv
import sys
import threading
import time
from pathlib import Path

import pytest

from app.duration import (
    compute_process_timeout,
    estimate_inspection_duration,
    parse_duration_input,
    parse_duration_token,
    resolve_test_duration,
    validate_duration_for_test,
)
from app.execution import manager
from app.execution.engine import ExecutionEngine
from app.models import AcceptanceStatus, CommandPlan, ExecutionStatus, RunState, TestResult, TestSpec
from app.modules import REGISTRY
from app.preparation.readiness import assess_environment
from app.profiles import load_profile
from app.util import read_json


def test_duration_parsing_normalization_and_rejection():
    ok, _, d_sec = parse_duration_input("45", "seconds")
    assert ok and d_sec.seconds == 45 and d_sec.unit == "seconds"

    ok, _, d_min = parse_duration_input("15", "minutes")
    assert ok and d_min.seconds == 900 and d_min.unit == "minutes"

    ok, _, d_hr = parse_duration_input("1.5", "hours")
    assert ok and d_hr.seconds == 5400 and d_hr.unit == "hours"

    ok_tok, _, d_tok = parse_duration_token("2h")
    assert ok_tok and d_tok.seconds == 7200

    for bad_val, unit in [("", "seconds"), ("0", "seconds"), ("-5", "minutes"), ("abc", "hours"), ("nan", "seconds")]:
        ok_bad, msg, res = parse_duration_input(bad_val, unit)
        assert ok_bad is False and res is None and msg

    ok_u, _, _ = parse_duration_input("10", "weeks")
    assert ok_u is False


def test_validate_duration_bounds_and_non_duration_tests():
    # Non-duration test rejected cleanly
    ok_nd, msg_nd, _ = validate_duration_for_test(REGISTRY["mem_integrity"], "10", "minutes")
    assert ok_nd is False and "native" in msg_nd.lower()

    # Out-of-bounds rejected without silent clamping
    ok_low, msg_low, _ = validate_duration_for_test(REGISTRY["storage_fio_sustained"], "5", "seconds")
    assert ok_low is False and "minimum" in msg_low.lower()

    ok_high, msg_high, _ = validate_duration_for_test(REGISTRY["power_cooling_load_check"], "5", "hours")
    assert ok_high is False and "maximum" in msg_high.lower()

    # Exact timeout separation
    assert compute_process_timeout(60) >= 180
    assert compute_process_timeout(3600) == 3960


def test_duration_argv_propagation_across_modules(tmp_path):
    prof, _, _ = load_profile("standard")
    inv = {
        "cpu": {"logical_cpus": 4, "numa_nodes": {}},
        "memory": {"total_installed_bytes": 16 * 1024**3},
        "storage": {
            "os_disks": [], "block_tree": [], "system_disks": ["sda"], "virtual_disks": [], "physical_disks": [],
        },
        "network": {
            "interfaces": [{"ifname": "lo", "is_physical": True, "operstate": "up", "addrs": [{"family": "inet", "local": "127.0.0.1"}]}],
            "physical_ports": [{"ifname": "lo", "is_physical": True, "operstate": "up", "addrs": [{"family": "inet", "local": "127.0.0.1"}]}],
            "management_interfaces": [],
        },
    }
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    rcfg = {
        "approved_storage_targets": [str(scratch)],
        "storage_target": str(scratch),
        "approve_storage_writes": True,
        "network_peer": "127.0.0.1",
        "allow_loopback_peer": True,
        "network_direction": "rx",
        "test_durations": {
            "cpu_bench_single": {"value": 12, "unit": "seconds", "seconds": 12, "source": "custom_override"},
            "cpu_stress": {"value": 2, "unit": "minutes", "seconds": 120, "source": "custom_override"},
            "storage_fio_sustained": {"value": 25, "unit": "seconds", "seconds": 25, "source": "custom_override"},
            "net_tcp_throughput": {"value": 1, "unit": "minutes", "seconds": 60, "source": "custom_override"},
        },
    }
    # Mock storage validator to accept tmp_path scratch in unit test
    import app.modules.storage as st_mod
    orig_val = st_mod.validate_storage_target
    st_mod.validate_storage_target = lambda *a, **kw: (True, "ok", {"resolved_path": str(scratch), "device": "/dev/sdb1", "fstype": "ext4"})
    try:
        p_cpu = REGISTRY["cpu_bench_single"].build_plan(prof, inv, rcfg, tmp_path)
        assert "--time=12" in p_cpu.argv
        assert p_cpu.configured_duration["seconds"] == 12
        assert p_cpu.timeout_s > 12

        p_stress = REGISTRY["cpu_stress"].build_plan(prof, inv, rcfg, tmp_path)
        assert "120s" in p_stress.argv
        assert p_stress.configured_duration["unit"] == "minutes"

        p_fio = REGISTRY["storage_fio_sustained"].build_plan(prof, inv, rcfg, tmp_path)
        job_txt = (tmp_path / "sustained.fio").read_text()
        assert "runtime=25" in job_txt  # honors user's 25s without silent 180s clamp

        p_net = REGISTRY["net_tcp_throughput"].build_plan(prof, inv, rcfg, tmp_path)
        assert "-t" in p_net.argv and "60" in p_net.argv
        assert "-R" in p_net.argv

        est = estimate_inspection_duration(
            ["cpu_bench_single", "cpu_stress", "storage_fio_sustained", "net_tcp_throughput"],
            prof, rcfg, REGISTRY,
        )
        assert est["total_selected_s"] == 12 + 120 + 25 + 60
    finally:
        st_mod.validate_storage_target = orig_val


def test_early_stop_deviation_resume_and_reporting(tmp_path, monkeypatch):
    prof, _, _ = load_profile("quick")
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: {
        "system_identity": {"service_tag": "DUR01", "uuid": "u-dur"},
        "cpu": {"model_name": "Xeon", "logical_cpus": 4},
        "memory": {"total_installed_bytes": 8 * 1024**3, "dimms": []},
        "storage": {"os_disks": [], "system_disks": [], "controllers": [], "virtual_disks": [], "physical_disks": []},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-dur",
    })

    rcfg = {
        "test_durations": {
            "cpu_bench_single": {"value": 1, "unit": "minutes", "seconds": 60, "source": "custom_override"}
        }
    }
    run_dir, state, _, _ = manager.create_run_workspace(
        "quick", selected_tests=["cpu_bench_single"], run_config=rcfg, profile_modified=True, profile_modifications=["1 custom duration(s)"]
    )

    plan_doc = read_json(run_dir / "execution-plan.json")
    assert plan_doc["configured_durations"]["cpu_bench_single"]["seconds"] == 60
    assert plan_doc["estimated_total_duration_s"] == 60
    assert plan_doc["profile_modified"] is True

    # Run a custom 30s sleep command and trigger stop.request after 0.6s
    env_rep = assess_environment()
    reg = {
        "cpu_bench_single": TestSpec(
            test_id="cpu_bench_single", name="CPU Bench", category="cpu", description="bench",
            supports_duration=True,
            build_plan=lambda *_: CommandPlan(
                argv=[sys.executable, "-c", "import time; time.sleep(30)"],
                timeout_s=120,
                configured_duration={"value": 30, "unit": "seconds", "seconds": 30, "source": "custom_override"},
            ),
        )
    }
    eng = ExecutionEngine(run_dir, state, prof, {"network": {}, "storage": {}}, env_rep, reg)

    def _trigger_stop():
        time.sleep(0.8)
        (run_dir / "stop.request").write_text("stop")

    t = threading.Thread(target=_trigger_stop, daemon=True)
    t.start()
    final = eng.run()
    t.join()

    r = final.results["cpu_bench_single"]
    assert r.execution_status == ExecutionStatus.INTERRUPTED
    assert r.acceptance_status != AcceptanceStatus.PASS
    assert r.configured_duration["seconds"] == 30
    assert r.duration_s < 10.0
    assert r.duration_deviation_s < 0.0

    # Report & CSV include configured vs actual duration
    res_json = read_json(run_dir / "results.json")
    assert res_json["tests"]["cpu_bench_single"]["configured_duration"]["seconds"] == 30
    assert res_json["tests"]["cpu_bench_single"]["duration_deviation_s"] < 0
    with open(run_dir / "summary.csv", newline="") as cf:
        rows = list(csv.DictReader(cf))
    assert rows[0]["configured_duration"] == "30 seconds"
    assert rows[0]["configured_duration_s"] == "30"
    assert "30 seconds" in (run_dir / "report.html").read_text()

    # Resume preserves custom duration overrides
    (run_dir / "stop.request").unlink(missing_ok=True)
    resumed_st, queue, _ = manager.prepare_resume(run_dir)
    assert queue == ["cpu_bench_single"]
    assert resumed_st.run_config["test_durations"]["cpu_bench_single"]["seconds"] == 60

