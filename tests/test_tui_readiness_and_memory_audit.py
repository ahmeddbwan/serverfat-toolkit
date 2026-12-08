"""Regression tests for v0.9.5 Full Inspection TUI crash & nullable memory/readiness audit."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from textual.widgets import DataTable, Select, Static

from app.execution.engine import ExecutionEngine
from app.models import (
    AcceptanceStatus,
    EnvironmentReport,
    ExecutionStatus,
    RunState,
    TestReadinessState,
    TestResult,
)
from app.modules import REGISTRY, resolve_test_readiness
from app.modules import burnin as burnin_mod
from app.modules import memory as mem_mod
from app.profiles import load_profile
from app.reporting.generator import generate_reports
from app.safety.guards import InsufficientMemory, calculate_safe_memory_bytes, evaluate_pre_test_safety_gate
from app.ui.app import ExecutionPreviewModal, ServerFATApp

_GIB = 1024 ** 3
_MIB = 1024 ** 2


def _bm_env_with_tools() -> EnvironmentReport:
    return EnvironmentReport(
        checked_at="2026-12-05T20:30:00Z",
        os_name="ubuntu",
        os_version="24.04.3",
        kernel="6.8.0",
        arch="x86_64",
        is_root=True,
        environment_type="bare_metal",
        virtualization="none",
        is_live_os=False,
        persistent_storage_ok=True,
        results_root="/tmp",
        results_mount_fstype="ext4",
        tools={
            "lscpu": {"status": "ready", "version": "2.39"},
            "sysbench": {"status": "ready", "version": "1.0.20"},
            "stress-ng": {"status": "ready", "version": "0.17.06"},
            "memtester": {"status": "ready", "version": "4.6"},
            "stream": {"status": "ready", "version": "1.0"},
            "fio": {"status": "ready", "version": "3.36"},
            "iperf3": {"status": "ready", "version": "3.16"},
            "lspci": {"status": "ready", "version": "3.10"},
            "sensors": {"status": "ready", "version": "3.6"},
        },
    )


def _bm_inv(numa_nodes: dict[str, str] | None = None, mem_dict: dict | None = None) -> dict:
    return {
        "system_identity": {
            "manufacturer": "Dell Inc.",
            "model": "PowerEdge R760",
            "service_tag": "R760MEM1",
            "uuid": "u-r760-mem",
            "os_pretty": "Ubuntu 24.04.3 LTS",
            "kernel": "6.8.0",
        },
        "cpu": {
            "model_name": "Intel(R) Xeon(R) Gold 6430",
            "sockets": len(numa_nodes or {"0": "0-7"}),
            "physical_cores": 32,
            "logical_cpus": 64,
            "numa_nodes": numa_nodes if numa_nodes is not None else {"0": "0-31", "1": "32-63"},
        },
        "memory": mem_dict if mem_dict is not None else {
            "total_installed_bytes": 16 * _GIB,
            "dimm_slots_populated": 4,
            "dimm_slots_total": 16,
            "ecc_capability": "Multi-bit ECC",
            "dimms": [],
        },
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": ["ens33"]},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {
            "psus": [{"label": "PSU1", "status": "ok"}],
            "fans": [{"label": "Fan1", "status": "ok", "rpm": 6000}],
            "temperatures": [{"id": "coretemp/temp1", "chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 45.0, "crit_c": 100.0}],
        },
        "hardware_fingerprint": "fp-r760-mem",
    }


def _healthy_thermal_read(*a, **kw):
    return [{"id": "coretemp/temp1", "chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 45.0, "crit_c": 100.0}]


def test_memory_precheck_percentage_custom_clamped_missing_insufficient_and_numa(tmp_path, monkeypatch):
    prof, _, psha = load_profile("standard")
    inv_multi = _bm_inv(numa_nodes={"0": "0-31", "1": "32-63"})
    inv_single = _bm_inv(numa_nodes={"0": "0-7"})

    # 1. Profile-based percentage allocation (0.50) within budget
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})
    pre_ok = mem_mod._mem_alloc_precheck(prof, inv_single, {"_current_precheck_test_id": "mem_integrity"})
    assert pre_ok.ready is True
    assert pre_ok.target_meta["allocated_mb"] == 12288
    assert pre_ok.target_meta["effective_requested_bytes"] == 12 * _GIB
    assert pre_ok.warnings == []

    # 2. Profile-based percentage allocation where 50% of MemAvailable EXCEEDS safe budget (MemAvailable - reserve)
    #    16 GiB RAM, 8 GiB MemAvailable -> reserve = 4.5 GiB -> max_safe = 3.5 GiB (3584 MiB) < 4096 MiB requested
    #    Before fix: crashed with TypeError: unsupported operand type(s) for //: 'NoneType' and 'int'!
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 16 * _GIB, "MemAvailable": 8 * _GIB})
    pre_clamped = mem_mod._mem_alloc_precheck(prof, inv_single, {"_current_precheck_test_id": "mem_integrity"})
    assert pre_clamped.ready is True
    assert pre_clamped.target_meta["allocated_mb"] == 3584
    assert pre_clamped.warnings and "4096 MiB" in pre_clamped.warnings[0] and "3584 MiB" in pre_clamped.warnings[0]

    # 3. Explicit custom MiB allocation: within budget vs exceeding safe budget (clamped cleanly)
    pre_cust_ok = mem_mod._mem_alloc_precheck(prof, inv_single, {"mem_custom_mib": 1024})
    assert pre_cust_ok.ready is True and pre_cust_ok.target_meta["allocated_mb"] == 1024 and not pre_cust_ok.warnings

    pre_cust_clamp = mem_mod._mem_alloc_precheck(prof, inv_single, {"mem_custom_mib": 6000})
    assert pre_cust_clamp.ready is True and pre_cust_clamp.target_meta["allocated_mb"] == 3584
    assert pre_cust_clamp.warnings and "6000 MiB" in pre_cust_clamp.warnings[0]

    # 4. Missing optional inventory memory metadata & missing mem_alloc_pct in profile
    prof_nopct = {**prof, "tests": {**(prof.get("tests") or {}), "parameters": {}}}
    pre_missing_opt = mem_mod._mem_alloc_precheck(prof_nopct, {"cpu": {}, "memory": {}}, {})
    assert pre_missing_opt.ready is True
    plan_missing_inv = mem_mod._build_mem_stress_plan(prof_nopct, {"cpu": {}, "memory": {}}, {}, tmp_path)
    assert plan_missing_inv.parameters["total_mb"] > 0

    # 5. Missing mandatory /proc/meminfo fields -> fail closed explicitly, NEVER unhandled exception
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 16 * _GIB})  # MemAvailable missing
    pre_no_avail = mem_mod._mem_alloc_precheck(prof, inv_single, {})
    assert pre_no_avail.ready is False
    assert pre_no_avail.execution_status == ExecutionStatus.BLOCKED
    est_no_avail = mem_mod._memtester_estimate_range(prof, inv_single, {})
    assert est_no_avail["known"] is False and "unable" in est_no_avail["basis"].lower()

    alloc0, info0 = calculate_safe_memory_bytes(requested_pct=0.50, mem_info_map={})
    assert alloc0 == 0 and info0.get("error") and info0["allocated_mb"] == 0

    # 6. Insufficient available memory (< 64 MiB safe) -> explicitly blocked
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 16 * _GIB, "MemAvailable": int(4.51 * _GIB)})
    pre_low = mem_mod._mem_alloc_precheck(prof, inv_single, {})
    assert pre_low.ready is False
    assert pre_low.execution_status == ExecutionStatus.BLOCKED
    assert "64 MiB" in pre_low.reason

    # 7. Single-node vs multi-node NUMA configurations + unreadable NUMA node
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 64 * _GIB, "MemAvailable": 48 * _GIB})
    monkeypatch.setattr(mem_mod, "numa_node_available_bytes", lambda n: 20 * _GIB if str(n) in ("0", "1") else None)
    monkeypatch.setattr(mem_mod, "which", lambda b: f"/usr/bin/{b}" if b in ("numactl", "stress-ng", "memtester") else None)

    pre_n0 = mem_mod._mem_alloc_precheck(prof, inv_single, {"mem_numa_node": "0"})
    assert pre_n0.ready is True and pre_n0.target_meta["allocated_mb"] > 64

    nplan = mem_mod._plan_numa_parallel_memtester(prof, inv_multi, {"mem_numa_parallel": True})
    assert len(nplan) == 2

    pre_nbad = mem_mod._mem_alloc_precheck(prof, inv_multi, {"mem_numa_node": "99"})
    assert pre_nbad.ready is False and pre_nbad.execution_status == ExecutionStatus.BLOCKED

    gate = evaluate_pre_test_safety_gate(
        prof, inv_multi, _bm_env_with_tools(), {"ecc_ue_total": 0},
        {"mem_available_mb": 49152.0, "temperatures": _healthy_thermal_read()},
        {"mem_custom_mib": "invalid"},
    )
    assert any(b["name"] == "safe_memory_budget" and b["severity"] == "component_blocker" for b in gate["component_blockers"])

    # 8. report.html rendering when custom MiB leaves effective_mem_alloc_pct=None -> no TypeError
    rdir = tmp_path / "cust_report"
    (rdir / "evidence").mkdir(parents=True)
    st = RunState(
        run_id="C1", service_tag="CUST", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha, created_at="t0", updated_at="t1", boot_id="b1", status="completed",
        run_config={"mem_custom_mib": 1024},
        results={"mem_integrity": TestResult(
            test_id="mem_integrity", name="Mem", category="memory",
            execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
            parameters={"effective_mem_alloc_pct": None},
            metrics={"effective_mem_alloc_pct": None},
        )},
    )
    paths = generate_reports(rdir, st, prof, inv_single, _bm_env_with_tools().to_dict())
    assert paths["report_html"].is_file()


@pytest.mark.asyncio
async def test_unexpected_precheck_exception_blocks_safely_without_crashing_tui_or_engine(tmp_path, monkeypatch):
    prof, _, psha = load_profile("standard")
    inv = _bm_inv()
    env = _bm_env_with_tools()

    orig_spec = REGISTRY["mem_integrity"]
    def _boom_precheck(*a, **kw):
        raise RuntimeError("simulated unexpected preflight failure")
    monkeypatch.setattr(orig_spec, "precheck", _boom_precheck)

    # 1. resolve_test_readiness isolates unexpected error and fails closed (BLOCKED)
    pre = resolve_test_readiness(orig_spec, env, inv, prof, {})
    assert pre.ready is False
    assert pre.execution_status == ExecutionStatus.BLOCKED
    assert pre.effective_readiness() == TestReadinessState.BLOCKED
    assert "preflight" in pre.reason.lower()

    # 2. ExecutionEngine records BLOCKED / NOT_EVALUATED cleanly without crashing run loop
    rdir = tmp_path / "fail_closed_eng"
    (rdir / "evidence" / "tests").mkdir(parents=True)
    (rdir / "telemetry").mkdir(parents=True)
    st = RunState(
        run_id="FC1", service_tag="R760MEM1", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha, created_at="t0", updated_at="t1", boot_id="b1",
        selected_tests=["cpu_spec_verify", "mem_integrity"],
        results={
            "cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU Spec", category="cpu"),
            "mem_integrity": TestResult(test_id="mem_integrity", name="Mem", category="memory"),
        },
    )
    eng = ExecutionEngine(rdir, st, prof, inv, env, REGISTRY)
    monkeypatch.setattr(eng.telemetry, "start", lambda: None)
    monkeypatch.setattr(eng.telemetry, "stop", lambda: None)
    monkeypatch.setattr(
        eng.telemetry, "sample_once",
        lambda: {"monotonic_s": __import__("time").monotonic(), "mem_available_mb": 8192.0, "temperatures": _healthy_thermal_read(), "ecc_ue_total": 0},
    )
    eng.telemetry.latest = eng.telemetry.sample_once()
    final = eng.run()
    assert final.results["cpu_spec_verify"].execution_status == ExecutionStatus.COMPLETED
    assert final.results["mem_integrity"].execution_status == ExecutionStatus.BLOCKED
    assert final.results["mem_integrity"].acceptance_status == AcceptanceStatus.NOT_EVALUATED

    # 3. Full Inspection TUI screen opens & renders cleanly while isolating that failing precheck
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **kw: inv)
    monkeypatch.setattr("app.ui.app.assess_environment", lambda *a, **kw: env)
    monkeypatch.setattr("app.ui.app.collect_health_snapshot", lambda *a, **kw: None)
    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 38)) as pilot:
        await pilot.pause()
        await pilot.press("7")
        await pilot.pause()
        dt = app.query_one("#insp-table", DataTable)
        assert dt.row_count == len(REGISTRY)


@pytest.mark.asyncio
@pytest.mark.parametrize("numa_cfg", [{"0": "0-7"}, {"0": "0-31", "1": "32-63"}], ids=["single_numa", "multi_numa"])
async def test_tui_pilot_full_inspection_profiles_preview_components_and_stability(monkeypatch, numa_cfg):
    """Exercise actual TUI navigation paths under clamped profile percentage allocation (the v0.9.5 crash path)."""
    inv = _bm_inv(numa_nodes=numa_cfg)
    env = _bm_env_with_tools()
    clamped_mi = lambda: {"MemTotal": 16 * _GIB, "MemAvailable": 8 * _GIB}

    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **kw: inv)
    monkeypatch.setattr("app.ui.app.assess_environment", lambda *a, **kw: env)
    monkeypatch.setattr("app.ui.app.collect_health_snapshot", lambda *a, **kw: None)
    monkeypatch.setattr("app.ui.app.meminfo", clamped_mi)
    monkeypatch.setattr(mem_mod, "meminfo", clamped_mi)
    monkeypatch.setattr(burnin_mod, "meminfo", clamped_mi)

    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 38)) as pilot:
        await pilot.pause()

        # 1. Open Full Inspection with default Rapid FAT profile (mem_alloc_pct=0.80 safe target)
        await pilot.press("7")
        await pilot.pause()
        assert app.current_section == "inspection"
        assert app.selected_profile == "dell-r760-rapid-fat"
        dt = app.query_one("#insp-table", DataTable)
        assert dt.row_count == len(REGISTRY)

        # 2. Switch profile to Dell R760, Quick, Full-FAT, and back to Standard
        for target_prof in ("dell-r760", "quick", "full-fat", "standard"):
            app.query_one("#sel-profile", Select).value = target_prof
            await pilot.pause()
            await pilot.pause()
            assert app.selected_profile == target_prof
            assert app.query_one("#insp-table", DataTable).row_count == len(REGISTRY)

        # 3. Restore profile defaults
        app.run_config["test_durations"] = {"cpu_bench_single": {"value": 90, "unit": "seconds", "seconds": 90}}
        app.run_config["mem_alloc_pct"] = 0.75
        await pilot.click("#btn-restore-profile")
        await pilot.pause()
        assert app.run_config.get("test_durations") == {}
        assert "mem_alloc_pct" not in app.run_config

        # 4. Switch to Dell R760 and open Execution Preview modal cleanly
        app.query_one("#sel-profile", Select).value = "dell-r760"
        await pilot.pause()
        await pilot.pause()
        btn_prev = app.query_one("#btn-insp-preview")
        btn_prev.scroll_visible(animate=False)
        await pilot.pause()
        await pilot.click("#btn-insp-preview")
        await pilot.pause()
        assert isinstance(app.screen, ExecutionPreviewModal)
        await pilot.click("#preview-cancel")
        await pilot.pause()

        # 5. Open Component Testing and verify Memory & all component tabs render cleanly
        await pilot.press("4")
        await pilot.pause()
        assert app.current_section == "components"
        for cid in ("comptab-memory", "comptab-storage", "comptab-network", "comptab-pcie", "comptab-power", "comptab-cpu"):
            await pilot.click(f"#{cid}")
            await pilot.pause()

        # 6. Open System Stability cleanly
        await pilot.press("5")
        await pilot.pause()
        assert app.current_section == "stability"
