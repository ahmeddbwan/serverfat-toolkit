"""Synthetic tests for the minimum-time Rapid FAT inspection profile and optimizations.

NOTE: All hardware, memory, telemetry, and workload outputs in this file are synthetic test
fixtures for automated software validation only — NOT physical Dell PowerEdge R760 qualification.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Input, Select

from app import config
from app.duration import estimate_inspection_duration
from app.execution import manager
from app.execution.acceptance import compute_run_summary, determine_qualification_scope
from app.execution.engine import ExecutionEngine
from app.main import main as cli_main
from app.models import AcceptanceStatus, EnvironmentReport, ExecutionStatus, RunState, TestResult
from app.modules import (
    REGISTRY,
    burnin as burnin_mod,
    cpu as cpu_mod,
    memory as mem_mod,
    power as power_mod,
    storage as storage_mod,
)
from app.profiles import DEFAULT_PROFILE, list_profiles, load_profile
from app.reporting.generator import generate_reports
from app.safety.guards import calculate_safe_memory_bytes
from app.ui.app import ServerFATApp
from app.util import now_iso, read_json

_GIB = 1024 ** 3


def _r760_inv(dimm_count: int = 24, total_gb: int = 1536, with_audit: bool = False) -> dict[str, Any]:
    dimms = [
        {
            "locator": f"DIMM.Socket.{'A' if i < dimm_count // 2 else 'B'}{i % max(1, dimm_count // 2) + 1}",
            "populated": True,
            "size_bytes": 64 * _GIB,
            "type": "DDR5",
            "rated_speed_mts": 4800,
            "configured_speed_mts": 4800,
            "inferred_socket": 0 if i < dimm_count // 2 else 1,
        }
        for i in range(dimm_count)
    ]
    storage: dict[str, Any] = {
        "controllers": [{"controller_id": 0, "model": "PERC H965i Front"}],
        "virtual_disks": [],
        "physical_disks": [{"eid_slt": "252:0", "serial": "PD0", "model": "Micron 7450", "state": "UBad" if False else "UGood"}],
        "os_disks": [{"name": "nvme0n1", "path": "/dev/nvme0n1", "model": "Dell OS", "serial": "OS0", "tran": "nvme"}],
        "system_disks": ["nvme0n1"],
    }
    if with_audit:
        storage["physical_disk_audit"] = {
            "controllers": [{"controller_id": 0, "model": "PERC H965i Front"}],
            "virtual_disks": [],
            "physical_disks": [
                {
                    "eid_slt": "252:0",
                    "serial": "PD0",
                    "model": "Micron 7450",
                    "state": "UGood",
                    "smart_passed": True,
                    "health_indicators": {"smart_health_status": {"status": "AVAILABLE", "value": "PASSED"}},
                }
            ],
            "unconfigured_disk_count": 1,
            "faults": [],
            "review_items": [],
            "sources_used": ["perccli2"],
            "verification_domains": {},
        }
    return {
        "system_identity": {
            "manufacturer": "Dell Inc.",
            "model": "PowerEdge R760",
            "service_tag": "RAPID01",
            "uuid": "uuid-rapid-01",
            "provenance": "dmidecode",
            "os_pretty": "Ubuntu 24.04 LTS",
            "kernel": "6.8.0",
        },
        "cpu": {
            "model_name": "Intel(R) Xeon(R) Platinum 8458P",
            "sockets": 2,
            "physical_cores": 96,
            "logical_cpus": 192,
            "numa_nodes": {"0": "0-47,96-143", "1": "48-95,144-191"},
        },
        "memory": {
            "total_installed_bytes": total_gb * _GIB,
            "total_installed_source": "dmidecode",
            "os_visible_bytes": (total_gb - 12) * _GIB,
            "dimm_slots_total": 32,
            "dimm_slots_populated": dimm_count,
            "ecc_capability": "Multi-bit ECC",
            "dimms": dimms,
            "numa_nodes": {"0": {"mem_total_bytes": (total_gb // 2) * _GIB}, "1": {"mem_total_bytes": (total_gb // 2) * _GIB}},
        },
        "storage": storage,
        "network": {
            "interfaces": [{"ifname": "ens3f0", "operstate": "up", "is_management": False}],
            "physical_ports": [{"ifname": "ens3f0", "operstate": "up", "speed": "25000Mb/s", "is_management": False}],
            "management_interfaces": ["eno8303"],
        },
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-rapid-01",
    }


def _fake_meminfo_1536gb() -> dict[str, int]:
    return {
        "MemTotal": 1524 * _GIB,
        "MemAvailable": 1500 * _GIB,
    }


def test_rapid_fat_profile_defaults_aliases_and_existing_profiles():
    assert DEFAULT_PROFILE == "dell-r760-rapid-fat"
    prof, _, _ = load_profile(DEFAULT_PROFILE)
    assert prof["name"] == "dell-r760-rapid-fat"
    assert prof["inspection_scope"] == "rapid_screening"
    assert prof["exclude_storage_performance"] is True
    assert prof["recommended_for_r760"] is True
    assert prof["requires_extended_approval"] is False

    exp = prof["expected_hardware"]
    assert exp["expected_memory_gb"] == 1536
    assert exp["expected_dimm_count"] == 24
    assert exp["memory_type"] == "DDR5"
    assert exp["cpu_sockets"] == 2

    params = prof["tests"]["parameters"]
    assert params["cpu_bench_duration_s"] == 60
    assert params["cpu_per_socket_split_duration"] is True
    assert params["cpu_stress_duration_s"] == 300
    assert params["mem_alloc_pct"] == 0.80
    assert params["mem_integrity_time_budget_s"] == 300
    assert params["mem_numa_parallel"] is True
    assert params["mem_integrity_workers_per_node"] == 16
    assert params["mem_stress_duration_s"] == 300
    assert params["stream_iterations"] == 5
    assert params["stream_numa_iterations"] == 3
    assert params["mlc_cycles"] == 1
    assert params["iperf_duration_s"] == 30
    assert params["power_load_duration_s"] == 180
    assert params["reuse_workload_power_telemetry"] is True
    assert params["reuse_inventory_storage_audit"] is True
    assert params["burnin_duration_s"] == 600
    assert params["burnin_mem_alloc_pct"] == 0.80
    assert params["burnin_skip_redundant_warmup"] is True

    # Aliases & existing profiles preserved
    for alias in ("rapid", "rapid-fat", "rapid_screening"):
        p_a, _, _ = load_profile(alias)
        assert p_a["name"] == "dell-r760-rapid-fat"
    names = {p["name"] for p in list_profiles()}
    for required in ("quick", "standard", "dell-r760", "dell-r760-unconfigured-storage", "full-fat", "dell-r760-rapid-fat"):
        assert required in names


def test_rapid_fat_duration_target_and_parallel_collapse(monkeypatch):
    monkeypatch.setattr(mem_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr(mem_mod, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("numactl", "memtester", "stress-ng", "stream") else None)
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv()

    mandatory = list(prof["tests"]["mandatory"])
    est_mand = estimate_inspection_duration(mandatory, prof, {}, REGISTRY, inventory=inv)
    # 7 readonly_parallel checks collapse to max=15s, plus 3x60s CPU bench + 300s cpu_stress
    # + 60s stream + 300s mem_integrity + 300s mem_stress + 600s burnin + 5s power reuse = 1760s (~29.3 min)
    assert est_mand["total_selected_s"] <= 2400
    assert est_mand["total_selected_s"] >= 1600
    assert est_mand["per_test_kind"]["mem_integrity"] == "time_budgeted"
    assert est_mand["per_test_s"]["power_cooling_load_check"] == 15

    # Including optional MLC + Network + Storage FIO still fits under 45-60 min and keeps storage FIO at 0s (excluded)
    all_plus_opt = mandatory + ["mem_latency_mlc", "net_multiport_simultaneous", "net_tcp_throughput", "storage_fio_seq_read"]
    est_opt = estimate_inspection_duration(all_plus_opt, prof, {}, REGISTRY, inventory=inv)
    assert est_opt["per_test_kind"]["storage_fio_seq_read"] == "excluded"
    assert est_opt["per_test_s"]["storage_fio_seq_read"] == 0
    assert est_opt["total_selected_s"] <= 3600

    # Standalone power_cooling_load_check without stress tests uses full 180s
    est_pwr_only = estimate_inspection_duration(["power_cooling_load_check"], prof, {}, REGISTRY, inventory=inv)
    assert est_pwr_only["total_selected_s"] == 180


def test_safe_80pct_allocation_1536gb_and_dimm_count_verification():
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    pol = prof["safety_policies"]
    alloc_b, info = calculate_safe_memory_bytes(
        requested_pct=0.80,
        mem_info_map=_fake_meminfo_1536gb(),
        min_reserve_gb=float(pol["min_free_memory_reserve_gb"]),
    )
    assert not info.get("error")
    assert info["limiting_factor"] == "requested_pct_of_available"
    # 80% of 1500 GiB = 1200 GiB, leaving > 299 GiB reserve (> 15% + 512 MiB)
    assert 1190 <= alloc_b / _GIB <= 1210

    inv_ok = _r760_inv(dimm_count=24, total_gb=1536)
    m_ok = mem_mod._run_mem_inventory_verify(prof, inv_ok)
    st_ok, notes_ok = mem_mod._eval_mem_inventory(
        TestResult(test_id="mem_inventory_verify", name="MemInv", category="memory", metrics=m_ok), prof
    )
    assert st_ok == AcceptanceStatus.PASS

    inv_bad = _r760_inv(dimm_count=23, total_gb=1472)
    m_bad = mem_mod._run_mem_inventory_verify(prof, inv_bad)
    st_bad, notes_bad = mem_mod._eval_mem_inventory(
        TestResult(test_id="mem_inventory_verify", name="MemInv", category="memory", metrics=m_bad), prof
    )
    assert st_bad == AcceptanceStatus.FAIL
    assert any("24" in n and "23" in n for n in notes_bad)


def test_time_budgeted_numa_parallel_memtester_verdicts(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv()
    monkeypatch.setattr(mem_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr(mem_mod, "numa_node_available_bytes", lambda n: 700 * _GIB)
    monkeypatch.setattr(mem_mod, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("numactl", "memtester", "prlimit") else None)

    spawned_cmds: list[list[str]] = []

    class _FakeProc:
        def __init__(self, argv, fh, scenario: str):
            self.argv = argv
            self.fh = fh
            self.scenario = scenario
            self.pid = 10000 + len(spawned_cmds)
            self._polls = 0
            self.returncode = None
            fh.write("memtester version 4.6.0 (64-bit)\n")
            fh.write("pagesize is 4096\nwant 153600MB (161061273600 bytes)\ngot  153600MB (161061273600 bytes), trying mlock ...locked.\n")
            fh.write("Loop 1/1:\n  Stuck Address       : ok\n  Random Value        : ok\n")
            if scenario == "error":
                fh.write("  Compare XOR         : FAILURE: 0x1 != 0x2\n")
            elif scenario == "complete":
                fh.write("  Compare XOR         : ok\nDone.\n")
            fh.flush()

        def poll(self):
            self._polls += 1
            if self.scenario == "complete":
                self.returncode = 0
                return 0
            return None  # Still running when time budget expires

        def terminate(self):
            if self.returncode is None:
                self.returncode = -15

        def kill(self):
            if self.returncode is None:
                self.returncode = -9

        def wait(self, timeout=None):
            return self.returncode

    def _run_scenario(scenario: str, budget_s: int):
        spawned_cmds.clear()
        ev_dir = tmp_path / f"ev_{scenario}"
        ev_dir.mkdir(parents=True, exist_ok=True)
        # Advance monotonic clock cleanly once per loop tick so budget_expired triggers immediately for "budget"/"error"
        t_seq = [100.0]

        def _fake_mono():
            t_seq[0] += 0.6
            return t_seq[0]

        monkeypatch.setattr(mem_mod.time, "monotonic", _fake_mono)
        monkeypatch.setattr(mem_mod.time, "sleep", lambda _s: None)
        import subprocess
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda argv, stdin=None, stdout=None, stderr=None, start_new_session=True: (
                spawned_cmds.append(list(argv)),
                _FakeProc(argv, stdout, scenario),
            )[1],
        )
        monkeypatch.setattr(mem_mod, "terminate_process_group", lambda p, grace_s=3.0: p.terminate())

        metrics = mem_mod._run_memtester_workers(
            prof, inv, {"mem_integrity_time_budget_s": budget_s}, ev_dir, guard=None, bind_numa=True
        )
        res = TestResult(
            test_id="mem_integrity",
            name="Memory Integrity",
            category="memory",
            execution_status=ExecutionStatus.COMPLETED,
            exit_code=0,
            metrics=metrics,
        )
        status, notes = mem_mod._eval_memtester(res)
        return metrics, status, notes

    # 1. Partial run stopping at time budget with 0 errors -> REVIEW_REQUIRED (never PASS)
    m_b, st_b, notes_b = _run_scenario("budget", budget_s=1)
    assert len(spawned_cmds) == 32  # 2 NUMA nodes x 16 workers/node on 192-thread R760
    assert m_b["numa_parallel"] is True
    assert m_b["workers_per_node"] == 16
    assert m_b["time_budget_reached"] is True
    assert m_b["complete"] is False
    assert m_b["tested_mb"] == 0
    assert m_b["got_mb"] > 0
    assert m_b["coverage"]["allocated_pct_of_installed"] is not None
    assert "None%" not in m_b["coverage_disclosure"]
    assert "allocated_pct" not in m_b["coverage_disclosure"]
    assert "Stuck Address" in m_b["completed_patterns"]
    assert st_b == AcceptanceStatus.REVIEW_REQUIRED
    assert any("incomplete pass cannot be marked PASS" in n for n in notes_b)
    assert any("None%" not in n for n in notes_b)

    # 2. Failure detected during time-budgeted run -> FAIL
    m_e, st_e, _ = _run_scenario("error", budget_s=1)
    assert m_e["failures"]
    assert st_e == AcceptanceStatus.FAIL

    # 3. Full pass completed within budget -> PASS
    m_c, st_c, _ = _run_scenario("complete", budget_s=300)
    assert m_c["complete"] is True
    assert m_c["time_budget_reached"] is False
    assert m_c["tested_mb"] == m_c["got_mb"]
    assert st_c == AcceptanceStatus.PASS


def test_rapid_fat_plans_for_mem_stress_cpu_split_stream_and_burnin(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv()
    monkeypatch.setattr(mem_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr(burnin_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr(mem_mod, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("numactl", "stress-ng", "stream", "prlimit") else None)
    monkeypatch.setattr(cpu_mod, "which", lambda cmd: f"/usr/bin/{cmd}" if cmd in ("numactl", "sysbench") else None)

    # 1. NUMA-interleaved mem_stress up to 80% safe RAM
    p_ms = mem_mod._build_mem_stress_plan(prof, inv, {}, tmp_path)
    assert "--interleave=all" in p_ms.argv
    assert p_ms.parameters["numa_interleaved"] is True
    assert p_ms.parameters["duration_s"] == 300
    assert p_ms.parameters["effective_mem_alloc_pct"] == 0.80

    # 2. CPU per-socket split duration (60s total / 2 sockets = 30s per socket)
    p_cpu = cpu_mod._build_per_socket_plan(prof, inv, {}, tmp_path)
    assert p_cpu.parameters["duration_s"] == 60
    assert p_cpu.parameters["per_socket_duration_s"] == 30
    assert p_cpu.parameters["split_duration_across_sockets"] is True

    # 3. STREAM shortest valid iterations (global 5, numa 3)
    seen_stream_cmds: list[list[str]] = []
    monkeypatch.setattr(
        mem_mod,
        "_guarded_run",
        lambda guard, argv, timeout_s: (
            seen_stream_cmds.append(list(argv)),
            (0, "Function    Best Rate MB/s  Avg time     Min time     Max time\nCopy:           200000.0     0.01     0.01     0.01\nScale:          200000.0     0.01     0.01     0.01\nAdd:            210000.0     0.01     0.01     0.01\nTriad:          215000.0     0.01     0.01     0.01\nSolution Validates\n", ""),
        )[1],
    )
    res_stream = mem_mod._run_stream_numa(prof, inv, {})
    assert res_stream["triad_mb_s"] == 215000.0
    assert ["-t", "5"] == seen_stream_cmds[0][-2:]
    assert all(cmd[-2:] == ["-t", "3"] for cmd in seen_stream_cmds[1:])

    # 4. System burn-in respects max_mem_alloc_pct_without_extended_approval=0.80 and excludes storage
    p_burn = burnin_mod._build_burnin_plan(prof, inv, {}, tmp_path)
    assert p_burn.parameters["duration_s"] == 600
    assert p_burn.parameters["storage_performance_excluded"] is True
    assert pol_check(prof) == 0.80


def pol_check(prof: dict[str, Any]) -> float:
    return float(prof["safety_policies"]["max_mem_alloc_pct_without_extended_approval"])


def test_power_telemetry_reuse_and_storage_audit_reuse(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv_with_audit = _r760_inv(with_audit=True)

    # Storage health check persists raw storage_audit/ if absent on disk, then reuses cleanly once persisted
    called_collect = {"count": 0}

    def _fake_collect(**kw):
        called_collect["count"] += 1
        evd = kw.get("evidence_dir")
        if evd is not None:
            sdir = Path(evd) / "storage_audit"
            sdir.mkdir(parents=True, exist_ok=True)
            (sdir / "physical_disk_audit.json").write_text("{}", encoding="utf-8")
        return inv_with_audit["storage"]["physical_disk_audit"]

    monkeypatch.setattr(storage_mod, "collect_physical_disk_audit", _fake_collect)
    sh_first = storage_mod._run_storage_health(prof, inv_with_audit, tmp_path, run_config={})
    assert called_collect["count"] == 1
    assert sh_first["reused_inventory_storage_audit"] is False
    assert (tmp_path / "storage_audit" / "physical_disk_audit.json").is_file()

    sh_metrics = storage_mod._run_storage_health(prof, inv_with_audit, tmp_path, run_config={})
    assert called_collect["count"] == 1
    assert sh_metrics["reused_inventory_storage_audit"] is True
    assert len(sh_metrics["physical_disks"]) == 1

    # Power load check reuses completed cpu_stress/system_burnin telemetry instead of running 180s duplicate stress
    tel_dir = tmp_path / "telemetry"
    ev_dir = tmp_path / "evidence" / "tests"
    tel_dir.mkdir(parents=True)
    ev_dir.mkdir(parents=True)
    (tel_dir / "metrics.jsonl").write_text(
        json.dumps({"timestamp": "2026-12-08T10:01:00+00:00", "max_temp_c": 68.5, "thermal_throttle_events": 0, "cpu_util_pct": 74.2}) + "\n",
        encoding="utf-8",
    )
    rs = RunState(
        run_id="r-pwr",
        service_tag="RAPID01",
        system_uuid="uuid-rapid-01",
        hardware_fingerprint="fp-rapid-01",
        profile_name="dell-r760-rapid-fat",
        profile_sha256="sha-rapid",
        created_at="2026-12-08T10:00:00+00:00",
        updated_at="2026-12-08T10:05:00+00:00",
        boot_id="boot-1",
        baseline_health={"thermal_throttle_events": 2},
        results={
            "power_cooling_baseline": TestResult(
                test_id="power_cooling_baseline", name="Power Baseline", category="power",
                execution_status=ExecutionStatus.COMPLETED,
                metrics={"max_temp_c": 37.0, "power_scope": "unavailable"},
            ),
            "cpu_stress": TestResult(
                test_id="cpu_stress", name="CPU Stress", category="cpu",
                execution_status=ExecutionStatus.COMPLETED,
                started_at="2026-12-08T10:00:00+00:00", ended_at="2026-12-08T10:05:00+00:00",
            ),
        },
    )
    monkeypatch.setattr(power_mod, "sample_telemetry", lambda prev=None: ({"max_temp_c": 41.0, "thermal_throttle_events": 2}, None))
    monkeypatch.setattr(power_mod, "_measure_power_provenance", lambda *a, **kw: {"power_scope": "unavailable", "power_measurements": [], "limitations": []})
    monkeypatch.setattr(power_mod, "which", lambda _cmd: None)
    pwr_metrics = power_mod._run_power_load_check(prof, inv_with_audit, {}, ev_dir, run_state=rs)
    assert pwr_metrics["reused_workload_telemetry"] is True
    assert pwr_metrics["source_workloads"] == ["cpu_stress"]
    assert pwr_metrics["stress_executed"] is True
    assert pwr_metrics["idle_max_temp_c"] == 37.0
    assert pwr_metrics["load_max_temp_c"] == 68.5
    assert pwr_metrics["new_throttle_events"] == 0
    st_pwr, _ = power_mod._eval_power_load(
        TestResult(test_id="power_cooling_load_check", name="Power Load", category="power", metrics=pwr_metrics)
    )
    assert st_pwr == AcceptanceStatus.PASS

    # Critical hardening check: throttling during cpu_stress must NOT be masked by post-burnin idle_sample
    (tel_dir / "metrics.jsonl").write_text(
        json.dumps({"timestamp": "2026-12-08T10:01:00+00:00", "max_temp_c": 88.0, "thermal_throttle_events": 14, "cpu_util_pct": 99.0}) + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(power_mod, "sample_telemetry", lambda prev=None: ({"max_temp_c": 52.0, "thermal_throttle_events": 14}, None))
    pwr_thr = power_mod._run_power_load_check(prof, inv_with_audit, {}, ev_dir, run_state=rs)
    assert pwr_thr["new_throttle_events"] == 12
    st_thr, _ = power_mod._eval_power_load(
        TestResult(test_id="power_cooling_load_check", name="Power Load", category="power", metrics=pwr_thr)
    )
    assert st_thr == AcceptanceStatus.FAIL


def test_rapid_screening_reporting_and_acceptance_semantics(tmp_path):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv(with_audit=True)
    env = {
        "execution_class": "bare_metal_supported",
        "environment_type": "bare_metal",
        "virtualization": "none",
        "qualification_scope": "bare_metal_capable",
        "limitations": [],
    }
    rs = RunState(
        run_id="r-rapid-01",
        service_tag="RAPID01",
        system_uuid="uuid-rapid-01",
        hardware_fingerprint="fp-rapid-01",
        profile_name="dell-r760-rapid-fat",
        profile_sha256="sha-rapid",
        created_at="2026-12-08T10:00:00+00:00",
        updated_at="2026-12-08T10:42:00+00:00",
        boot_id="boot-1",
        status="completed",
        results={
            "mem_integrity": TestResult(
                test_id="mem_integrity", name="Memory Integrity", category="memory",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.REVIEW_REQUIRED,
                duration_s=300.0,
                metrics={"time_budget_reached": True, "complete": False, "got_mb": 1200000, "tested_mb": 0, "effective_mem_alloc_pct": 0.80},
            ),
            "system_burnin": TestResult(
                test_id="system_burnin", name="Combined System Burn-in", category="burnin",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.REVIEW_REQUIRED,
                duration_s=600.0, configured_duration={"seconds": 600, "source": "profile_default"},
                metrics={"reduced_scope": True},
            ),
        },
        health_diff={"critical_findings": [], "metric_status": {"ecc_ue": "available"}},
    )
    qscope, qdetail = determine_qualification_scope(rs, prof, inventory=inv, env_dict=env)
    assert qscope == "rapid_screening"
    assert qdetail["is_rapid_screening"] is True

    summary = compute_run_summary(rs, prof, env_dict=env, inventory=inv)
    assert summary["is_rapid_screening"] is True
    assert summary["actual_total_duration_s"] == 2520.0
    assert summary["all_applicable_criteria_satisfied"] is False
    assert any("memory integrity" in r.lower() for r in summary["outstanding_verification_requirements"])
    assert any("storage performance" in r.lower() for r in summary["outstanding_verification_requirements"])
    assert any("burn-in" in r.lower() for r in summary["outstanding_verification_requirements"])

    rdir = tmp_path / "run_rapid"
    rdir.mkdir()
    outs = generate_reports(rdir, rs, prof, inv, env)
    rjson = read_json(outs["results_json"])
    assert rjson["is_rapid_screening"] is True
    assert rjson["actual_total_duration_s"] == 2520.0
    assert rjson["safety_compliance"]["is_rapid_screening"] is True
    assert rjson["safety_compliance"]["approved_workload_limits"]["mem_integrity_time_budget_s"] == 300
    assert rjson["safety_compliance"]["approved_workload_limits"]["max_mem_alloc_pct_without_extended_approval"] == 0.80
    html = outs["report_html"].read_text(encoding="utf-8")
    assert "Rapid FAT Screening" in html
    assert "2520.0s" in html


@pytest.mark.asyncio
async def test_cli_default_and_tui_rapid_fat_startup(tmp_path, monkeypatch, capsys):
    inv = _r760_inv(with_audit=True)
    env = EnvironmentReport(
        checked_at=now_iso(),
        os_name="ubuntu",
        os_version="24.04",
        kernel="6.8.0",
        arch="x86_64",
        is_root=True,
        environment_type="bare_metal",
        virtualization="none",
        is_live_os=False,
        persistent_storage_ok=True,
        results_root=str(tmp_path),
        results_mount_fstype="ext4",
        tools={t: {"status": "ready", "version": "1.0"} for t in ("dmidecode", "lscpu", "lsblk", "ip", "ethtool", "lspci", "sysbench", "stress-ng", "memtester", "stream", "numactl", "sensors", "smartctl", "nvme", "iperf3")},
        checks=[],
    )
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(mem_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr(burnin_mod, "meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr("app.ui.app.meminfo", _fake_meminfo_1536gb)
    monkeypatch.setattr("app.main.discover_hardware", lambda **kw: inv)
    monkeypatch.setattr("app.main.assess_environment", lambda **kw: env)
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **kw: inv)
    monkeypatch.setattr("app.ui.app.assess_environment", lambda *a, **kw: env)
    monkeypatch.setattr("app.ui.app.collect_health_snapshot", lambda *a, **kw: None)

    rc = cli_main(["run", "--plan-only", "--mem-integrity-budget", "300"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "dell-r760-rapid-fat" in out
    assert "Rapid FAT Screening" in out
    assert "assist_psu_redundancy" not in out  # mandatory-only by default (aligned with TUI)
    assert cli_main(["run", "--plan-only", "--mem-integrity-budget", "0"]) == 2

    # --include-optional brings in optional + assisted checks; --net-pair configures multiport_targets
    rc_opt = cli_main(["run", "--plan-only", "--include-optional"])
    assert rc_opt == 0
    assert "assist_psu_redundancy" in capsys.readouterr().out

    rc_mp = cli_main(["run", "--plan-only", "--net-pair", "ens3f0:198.51.100.10:198.51.100.2:5201", "--net-pair", "ens3f1:198.51.101.10:198.51.101.2:5202"])
    assert rc_mp == 0
    mp_out = capsys.readouterr().out
    assert "MultiPort=2 pair(s)" in mp_out
    assert "net_multiport_simultaneous" in mp_out
    assert cli_main(["run", "--plan-only", "--net-pair", "badpair"]) == 2

    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 38)) as pilot:
        await pilot.pause()
        assert app.selected_profile == "dell-r760-rapid-fat"
        await pilot.press("4")
        await pilot.pause()
        await app.navigate_to("components", subtab="memory")
        await pilot.pause()
        sel_pct = app.query_one("#sel-mem-pct", Select)
        assert sel_pct.value == "0.80"
        await app.navigate_to("components", subtab="network")
        await pilot.pause()
        app.query_one("#in-net-multiport", Input).value = "ens3f0:198.51.100.10:198.51.100.2:5201"
        await pilot.click("#btn-save-net")
        await pilot.pause()
        assert app.run_config["multiport_targets"][0]["ifname"] == "ens3f0"
        await app.navigate_to("components", subtab="storage")
        await pilot.pause()
        sel_fio = app.query_one("#sel-fio-size", Select)
        assert sel_fio.disabled is True


def test_category_diff_skips_redundant_storage_deep_when_excluded(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv(with_audit=True)
    rs = RunState(
        run_id="r-cat",
        service_tag="RAPID01",
        system_uuid="uuid-rapid-01",
        hardware_fingerprint="fp-rapid-01",
        profile_name="dell-r760-rapid-fat",
        profile_sha256="sha-rapid",
        created_at="2026-12-08T10:00:00+00:00",
        updated_at="2026-12-08T10:05:00+00:00",
        boot_id="boot-1",
        baseline_health={"collected_at": now_iso(), "boot_id": "boot-1", "hardware_fingerprint": "fp-rapid-01"},
    )
    calls: list[bool] = []
    import app.execution.engine as eng_mod
    from app.discovery.health import HealthSnapshot
    monkeypatch.setattr(
        eng_mod,
        "collect_health_snapshot",
        lambda _inv, _ev, label="post", bmc_cfg=None, refresh_fingerprint=False, include_storage_deep=True: (
            calls.append(include_storage_deep),
            HealthSnapshot(label=label, collected_at=now_iso(), boot_id="boot-1", hardware_fingerprint="fp-rapid-01"),
        )[1],
    )
    env = EnvironmentReport(
        checked_at=now_iso(), os_name="ubuntu", os_version="24.04", kernel="6.8.0", arch="x86_64",
        is_root=True, environment_type="bare_metal", virtualization="none", is_live_os=False,
        persistent_storage_ok=True, results_root=str(tmp_path), results_mount_fstype="ext4",
        tools={}, checks=[],
    )
    engine = ExecutionEngine(tmp_path, rs, prof, inv, env, REGISTRY)
    engine._record_category_diff("cpu")
    assert calls == [False]

