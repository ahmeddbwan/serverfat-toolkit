"""Regression tests for SF-033 through SF-041 (v0.9.5 evidence-driven safety & reporting fixes)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.adapters.parsers import parse_lspci_vvv, parse_numactl_hardware, parse_smartctl_json
from app.discovery.health import collect_health_snapshot, diff_health
from app.discovery.inventory import _discover_cpu_topology, _discover_pcie_topology
from app.execution.acceptance import compute_run_summary
from app.execution.engine import ExecutionEngine
from app.main import main as cli_main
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
from app.modules import REGISTRY
from app.modules import burnin as burnin_mod
from app.modules import memory as mem_mod
from app.modules import pcie as pcie_mod
from app.modules import power as power_mod
from app.modules import storage as st_mod
from app.monitoring.collector import collect_swap_process_attribution
from app.profiles import load_profile
from app.reporting.generator import generate_reports
from app.safety.guards import SafetyMonitor, SafetyResponseLevel
from app.safety.storage_budget import StorageWriteBudgetTracker
from app.ui.app import ServerFATApp


def _tel(ts: float, **kw):
    base = {
        "monotonic_s": ts,
        "epoch_s": 1765000000.0 + ts,
        "mem_total_mb": 32768.0,
        "mem_available_mb": 8256.8,
        "swap_total_mb": 8192.0,
        "swap_free_mb": 7000.0,
        "swap_used_mb": 1192.0,
        "ecc_ce_total": 0,
        "ecc_ue_total": 0,
        "mce_count": 0,
        "pcie_aer_fatal_total": 0,
        "thermal_throttle_events": 0,
        "swap_out_pages": 1000,
        "swap_in_pages": 0,
        "oom_kill_total": 0,
        "psi_memory_full_avg10": 0.0,
        "psi_memory_some_avg10": 0.0,
        "temperatures": [{"id": "coretemp/temp1", "chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 62.0, "crit_c": 100.0}],
    }
    base.update(kw)
    return base


def _env_bm() -> EnvironmentReport:
    return EnvironmentReport(
        checked_at="2026-12-05T19:00:00Z",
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
            "fio": {"status": "ready", "version": "3.36"},
            "stress-ng": {"status": "ready", "version": "0.17.06"},
            "memtester": {"status": "ready", "version": "4.6"},
            "lspci": {"status": "ready", "version": "3.10"},
        },
    )


# =====================================================================
# SF-033: Combined Burn-in VM Flags, Core Coordination & Swap Attribution
# =====================================================================

def test_sf033_swap_reclaim_burst_attribution_and_burnin_hardening(tmp_path, monkeypatch):
    prof, _, _ = load_profile("standard")
    now = {"t": 100.0}

    # 1. Simulate ZBook observed burst: +371,111 pages in 5.17s, MemAvailable=8256.8 MiB, PSI=0, OOM=0, workload VmSwap=0
    attr_seq = iter([
        {"available": True, "workload_vmswap_kb": 0, "other_top_vmswap": [{"pid": 999, "comm": "browser", "vmswap_kb": 524288}]},
        {"available": True, "workload_vmswap_kb": 131072, "other_top_vmswap": []},
    ])
    mon = SafetyMonitor(prof, baseline_health={}, clock=lambda: now["t"], swap_attribution_fn=lambda: next(attr_seq, {}))
    mon.begin_workload(_tel(100.0, swap_out_pages=10000), test_id="system_burnin")

    now["t"] = 105.17
    ok1, msg1 = mon.check_live(
        _tel(105.17, swap_out_pages=10000 + 371111, swap_in_pages=0, mem_available_mb=8256.8, psi_memory_full_avg10=0.0, psi_memory_some_avg10=0.0),
        requires_thermal=True,
    )
    assert ok1 is True and msg1 == ""
    assert mon.last_swap_diag["swap_classification"] == "uncorroborated_reclaim_burst"
    assert mon.last_swap_diag["workload_vmswap_delta_kb"] == 0
    assert mon.last_swap_diag["other_top_vmswap"][0]["comm"] == "browser"
    assert mon.current_response_level == SafetyResponseLevel.WARNING
    assert mon.swap_warnings

    # 2. A second consecutive sample OR workload VmSwap growth still aborts conservatively
    now["t"] = 110.34
    ok2, msg2 = mon.check_live(
        _tel(110.34, swap_out_pages=10000 + 371111 + 40000, swap_in_pages=0, mem_available_mb=8256.8),
        requires_thermal=True,
    )
    assert ok2 is False and "swap" in msg2.lower()
    assert mon.highest_response_level == SafetyResponseLevel.CRITICAL_ABORT

    # 3. Single burst where ServerFAT workload itself swaps (>= 64 MiB VmSwap) aborts IMMEDIATELY
    mon_wl = SafetyMonitor(
        prof, baseline_health={}, clock=lambda: now["t"],
        swap_attribution_fn=lambda: {"available": True, "workload_vmswap_kb": 131072, "other_top_vmswap": []},
    )
    now["t"] = 200.0
    mon_wl.begin_workload(_tel(200.0, swap_out_pages=1000), test_id="system_burnin")
    now["t"] = 205.0
    ok_wl, msg_wl = mon_wl.check_live(_tel(205.0, swap_out_pages=1000 + 35000), requires_thermal=True)
    assert ok_wl is False and "workload_vmswap_delta=" in msg_wl

    # 4. On-demand /proc parser correctly attributes descendant processes
    p_root = tmp_path / "proc"
    (p_root / "100").mkdir(parents=True)
    (p_root / "101").mkdir(parents=True)
    (p_root / "200").mkdir(parents=True)
    (p_root / "100" / "status").write_text("Name:\tstress-ng\nPPid:\t1\nVmSwap:\t0 kB\nVmRSS:\t2048 kB\n")
    (p_root / "101" / "status").write_text("Name:\tstress-ng-vm\nPPid:\t100\nVmSwap:\t1024 kB\nVmRSS:\t65536 kB\n")
    (p_root / "200" / "status").write_text("Name:\tchrome\nPPid:\t1\nVmSwap:\t4096 kB\nVmRSS:\t131072 kB\n")
    wreg = tmp_path / "workloads.json"
    wreg.write_text(json.dumps({"pids": [{"pid": 100, "name": "burnin"}]}))
    attr = collect_swap_process_attribution(wreg, proc_root=str(p_root))
    assert attr["workload_vmswap_kb"] == 1024
    assert attr["other_top_vmswap"][0]["comm"] == "chrome"

    # 5. Burn-in passes --vm-keep + --vm-madvise normal and keeps cpu_workers + vm_workers <= os.cpu_count()
    seen_cmds: list[list[str]] = []
    ev_dir = tmp_path / "run1" / "evidence" / "tests"
    ev_dir.mkdir(parents=True)

    class _FakeProc:
        pid = 999999
        returncode = 0
        def poll(self):
            return 0

    class _FakeGuard:
        safety = SafetyMonitor(prof, {}, bare_metal=True)
        def spawn(self, argv, out, err, name=""):
            seen_cmds.append(list(argv))
            (ev_dir / "burnin_stressng.log").write_text("stress-ng: info: [1] successful run completed in 10.0 secs\n")
            return _FakeProc()
        def check(self):
            return "ok", ""
        def reap(self):
            return []

    monkeypatch.setattr(burnin_mod, "terminate_process_group", lambda *a, **k: None)
    monkeypatch.setattr(burnin_mod.os, "cpu_count", lambda: 8)
    monkeypatch.setattr(burnin_mod, "which", lambda b: f"/usr/bin/{b}" if b in ("stress-ng", "prlimit") else None)
    monkeypatch.setattr(burnin_mod, "meminfo", lambda: {"MemTotal": 16 * 1024**3, "MemAvailable": 12 * 1024**3})
    monkeypatch.setattr(burnin_mod, "sample_telemetry", lambda: (_tel(1.0), None))
    res = burnin_mod._run_system_burnin(
        prof, {"memory": {"total_installed_bytes": 16 * 1024**3}},
        {"test_durations": {"system_burnin": {"value": 10, "unit": "seconds", "seconds": 10}}},
        ev_dir, guard=_FakeGuard(),
    )
    assert any("--vm-keep" in c and "--vm-madvise" in c and "normal" in c for c in seen_cmds)
    assert res["cpu_workers"] + res["vm_workers"] <= 8


# =====================================================================
# SF-034: Effective Memory Policy Default & Reporting Separation
# =====================================================================

def test_sf034_effective_memory_policy_tui_and_reports(tmp_path):
    app = ServerFATApp(sync_execution=True)
    assert "mem_alloc_pct" not in app.run_config  # Never silently injected as 0.65

    prof, _, psha = load_profile("standard")
    assert prof["tests"]["parameters"]["mem_alloc_pct"] == 0.50

    run_dir = tmp_path / "SF034" / "R1"
    (run_dir / "evidence" / "tests").mkdir(parents=True)
    st = RunState(
        run_id="R1", service_tag="SF034", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha,
        created_at="2026-12-05T12:00:00Z", updated_at="2026-12-05T12:10:00Z",
        boot_id="b1", status="completed", selected_tests=["mem_integrity", "mem_stress"],
        run_config={},
        results={
            "mem_integrity": TestResult(
                test_id="mem_integrity", name="Memtest", category="memory",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
                parameters={"effective_mem_alloc_pct": 0.50},
                metrics={
                    "effective_mem_alloc_pct": 0.50,
                    "coverage": {
                        "installed_mib": 16384.0, "os_visible_mib": 16000.0,
                        "requested_mib": 4096.0, "approved_safe_mib": 4096.0,
                        "actual_allocated_mib": 4096.0, "locked_mib": 4096.0, "tested_mib": 4096.0,
                    },
                },
            ),
            "mem_stress": TestResult(
                test_id="mem_stress", name="MemStress", category="memory",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
                parameters={"effective_mem_alloc_pct": 0.50},
                metrics={
                    "effective_mem_alloc_pct": 0.50,
                    "coverage": {
                        "installed_mib": 16384.0, "os_visible_mib": 16000.0,
                        "requested_mib": 4500.0, "approved_safe_mib": 4096.0,
                        "actual_allocated_mib": 4096.0, "locked_mib": None, "tested_mib": None,
                    },
                },
            ),
        },
    )
    paths = generate_reports(run_dir, st, prof, {"system_identity": {"service_tag": "SF034"}}, _env_bm().to_dict())
    rj = json.loads(paths["results_json"].read_text())
    awl = rj["safety_compliance"]["approved_workload_limits"]
    assert awl["profile_default_mem_alloc_pct"] == 0.50
    assert awl["operator_override_mem_alloc_pct"] is None
    assert awl["effective_mem_alloc_pct"] == 0.50
    assert awl["default_mem_alloc_pct"] == 0.50
    cov = rj["safety_compliance"]["memory_allocation_and_coverage"]
    assert cov["mem_integrity"]["tested_mib"] == 4096.0
    assert cov["mem_stress"]["actual_allocated_mib"] == 4096.0 and cov["mem_stress"]["tested_mib"] is None


# =====================================================================
# SF-035: Mandatory Storage Write Approval & Budget Non-Bypass
# =====================================================================

def test_sf035_storage_write_approval_and_interrupt_resume_persistence(tmp_path, monkeypatch):
    prof, _, psha = load_profile("standard")
    assert prof["safety_policies"]["require_storage_write_approval"] is True
    assert prof["safety_policies"]["storage_write_budget_gb"] == 32.0

    scratch = tmp_path / "fat_data"
    scratch.mkdir()
    inv = {"system_identity": {"service_tag": "SF035"}, "storage": {"os_disks": [{"name": "sdb", "model": "TestSSD", "size_bytes": 100 * 1024**3}]}}
    monkeypatch.setattr(
        st_mod, "validate_storage_target",
        lambda *a, **k: (True, "ok", {"resolved_path": str(scratch), "device": "/dev/sdb1", "fstype": "ext4", "backing_disks": ["sdb"], "free_bytes": 100 * 1024**3}),
    )

    # 1. Predefined 32 GiB policy OR --storage-write-budget-gb alone NEVER grants write approval
    for tid in ("storage_fio_seq_read", "storage_fio_seq_write", "storage_fio_verify"):
        pre = st_mod._fio_precheck(
            prof, inv,
            {"approved_storage_targets": [str(scratch)], "storage_write_budget_gb": 2.0, "_current_precheck_test_id": tid},
        )
        assert pre.ready is False
        assert "explicit" in pre.reason.lower()

    # 2. Simulate CLI without --approve-storage-writes even with --storage-write-budget-gb
    assert REGISTRY["storage_fio_seq_write"].precheck(
        prof, inv, {"approved_storage_targets": [str(scratch)], "storage_write_budget_gb": 1.0, "_current_precheck_test_id": "storage_fio_seq_write"}
    ).ready is False

    # 3. With explicit approve_storage_writes + 1.0 GiB budget: interrupted write run persists partial writes BEFORE cleanup,
    #    and a resumed tracker sees remaining budget accurately across retry / verify!
    run_dir = tmp_path / "run_sf035"
    (run_dir / "evidence" / "tests").mkdir(parents=True)
    (run_dir / "telemetry").mkdir(parents=True)
    rcfg = {
        "approved_storage_targets": [str(scratch)],
        "storage_target": str(scratch),
        "approve_storage_writes": True,
        "storage_write_budget_gb": 1.0,  # 1024 MiB
        "fio_size_gb": 0.5,              # 512 MiB
        "test_durations": {"storage_fio_seq_write": {"value": 60, "unit": "seconds", "seconds": 60}},
    }

    # Pre-consume 512 MiB on disk via seq_read dataset prep
    t1 = StorageWriteBudgetTracker(run_dir, prof, inv, rcfg)
    t1.record_actual_writes(
        "storage_fio_seq_read", {"resolved_path": str(scratch), "backing_disks": ["sdb"]},
        dataset_prep_bytes=512 * 1024**2, fio_write_bytes=0, actual_runtime_s=5.0,
        runtime_limit_s=60, capped_io_size_bytes=None, target_path=str(scratch),
    )

    # Now launch storage_fio_seq_write inside ExecutionEngine and interrupt it after creating a 400 MiB partial scratch file
    st = RunState(
        run_id="S35", service_tag="SF035", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha,
        created_at="2026-12-05T12:00:00Z", updated_at="2026-12-05T12:00:00Z", boot_id="b1",
        selected_tests=["storage_fio_seq_write"],
        run_config=rcfg,
        results={"storage_fio_seq_write": TestResult(test_id="storage_fio_seq_write", name="SeqWrite", category="storage")},
    )
    import time
    fresh_tel = lambda: _tel(time.monotonic())
    eng = ExecutionEngine(run_dir, st, prof, inv, _env_bm(), REGISTRY)
    monkeypatch.setattr(eng.telemetry, "start", lambda: None)
    monkeypatch.setattr(eng.telemetry, "stop", lambda: None)
    monkeypatch.setattr(eng.telemetry, "sample_once", fresh_tel)
    eng.telemetry.latest = fresh_tel()
    monkeypatch.setattr("app.execution.engine.which", lambda b: f"/usr/bin/{b}")

    def _fake_spawn_interrupt(argv, stdout, stderr, env=None, cwd=None, name=""):
        # Find filename= from generated .fio file and write 400 MiB sparse/real bytes before returning interrupted
        job_p = Path(argv[-1])
        mfile = next(l.split("=", 1)[1] for l in job_p.read_text().splitlines() if l.startswith("filename="))
        with open(mfile, "wb") as mf:
            mf.truncate(400 * 1024**2)
        eng.stop_flag_file.write_text("stop")
        return SimpleNamespace(poll=lambda: None, returncode=-15, pid=12345)

    monkeypatch.setattr("app.execution.guard.WorkloadGuard.spawn", lambda self, argv, out, err, env=None, cwd=None, name="": _fake_spawn_interrupt(argv, out, err))
    monkeypatch.setattr("app.execution.guard.terminate_process_group", lambda *a, **k: None)
    final = eng.run()
    assert final.results["storage_fio_seq_write"].execution_status == ExecutionStatus.INTERRUPTED

    # Interrupted partial file must be cleaned up, YET budget persisted 512 + 400 = 912 MiB on disk across resume!
    resumed_tracker = StorageWriteBudgetTracker(run_dir, prof, inv, rcfg)
    snap = resumed_tracker.snapshot()["targets"][str(scratch)]
    assert snap["actual_logical_write_bytes"] == (512 + 400) * 1024**2
    assert snap["remaining_budget_bytes"] == 112 * 1024**2
    # Retry of 512 MiB storage_fio_verify is now BLOCKED cleanly because remaining = 112 MiB < 512 MiB!
    ok_ver, why_ver, _ = resumed_tracker.check_and_plan_workload(
        "storage_fio_verify", {"resolved_path": str(scratch), "backing_disks": ["sdb"]},
        dataset_bytes=512 * 1024**2, runtime_s=0, target_path=str(scratch),
    )
    assert ok_ver is False and "exhausted" in why_ver.lower()
    # Burn-in storage child (256 MiB dataset, 0.3 write fraction -> min_needed=76 MiB) respects remaining 112 MiB cleanly
    ok_bi, _, plan_bi = resumed_tracker.check_and_plan_workload(
        "system_burnin_storage", {"resolved_path": str(scratch), "backing_disks": ["sdb"]},
        dataset_bytes=256 * 1024**2, runtime_s=60, target_path=str(scratch),
    )
    assert ok_bi is True and int(plan_bi["planned_write_bytes"]) <= 112 * 1024**2


# =====================================================================
# SF-036: SMART Counter Provenance & Non-Fabricated ATA Units
# =====================================================================

def test_sf036_smart_counter_accuracy_ata_sas_nvme():
    # 1. Generic ATA SMART attribute 241 without reliable unit -> raw preserved, bytes stays None
    ata_ambig = json.dumps({
        "model_name": "Vendor SATA SSD",
        "device": {"protocol": "ATA"},
        "logical_block_size": 512,
        "smart_status": {"passed": True},
        "ata_smart_attributes": {"table": [
            {"id": 241, "name": "Total_LBAs_Written", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 98765, "string": "98765"}},
            {"id": 242, "name": "Unknown_Attribute", "value": 100, "worst": 100, "thresh": 0, "raw": {"value": 12345, "string": "12345"}},
        ]},
    })
    p_ambig = parse_smartctl_json(ata_ambig)
    assert p_ambig["host_bytes_written"] is None
    assert p_ambig["host_bytes_read"] is None
    assert p_ambig["io_counters"]["write"]["raw_value"] == 98765
    assert p_ambig["io_counters"]["write"]["unit_reliable"] is False
    assert p_ambig["io_counters"]["write"]["unit"] == "vendor_specific_unknown"

    # 2. ATA SMART explicit 32MiB unit OR ATA GP Log 0x04 logical sectors -> reliably converted with formula
    ata_32m = json.dumps({
        "model_name": "Samsung SSD 870",
        "device": {"protocol": "ATA"},
        "smart_status": {"passed": True},
        "ata_smart_attributes": {"table": [
            {"id": 241, "name": "Host_Writes_32MiB", "value": 99, "worst": 99, "thresh": 0, "raw": {"value": 10, "string": "10"}},
        ]},
    })
    p_32m = parse_smartctl_json(ata_32m)
    assert p_32m["host_bytes_written"] == 10 * 33554432
    assert p_32m["io_counters"]["write"]["unit_reliable"] is True
    assert p_32m["io_counters"]["write"]["unit"] == "32MiB"

    # 3. SAS gigabytes_processed & NVMe data_units_written
    sas_json = json.dumps({
        "model_name": "DELL Enterprise SAS",
        "device": {"protocol": "SCSI"},
        "smart_status": {"passed": True},
        "scsi_error_counter_log": {"write": {"gigabytes_processed": "12.5"}, "read": {"gigabytes_processed": "4.0"}},
    })
    p_sas = parse_smartctl_json(sas_json)
    assert p_sas["host_bytes_written"] == 12_500_000_000
    assert p_sas["io_counters"]["write"]["provenance"] == "scsi_error_counter_log"

    nvme_json = json.dumps({
        "model_name": "Dell NVMe",
        "device": {"protocol": "NVMe"},
        "smart_status": {"passed": True},
        "nvme_smart_health_information_log": {"data_units_written": 100, "data_units_read": 200},
    })
    p_nvme = parse_smartctl_json(nvme_json)
    assert p_nvme["host_bytes_written"] == 100 * 512000
    assert p_nvme["io_counters"]["write"]["provenance"] == "nvme_spec_standard"

    # 4. diff_health reports raw_only_unreliable_unit instead of 0
    hd = diff_health(
        HealthSnapshot("base", "t0", "b1", "fp", storage_health={"sda": p_ambig}),
        HealthSnapshot("post", "t1", "b1", "fp", storage_health={"sda": p_ambig}),
    )
    assert hd.storage_endurance_deltas["sda"]["host_bytes_written_status"] == "raw_only_unreliable_unit"
    assert hd.storage_endurance_deltas["sda"]["host_bytes_written_raw_post"] == 98765


# =====================================================================
# SF-037: CPU, NUMA & PCIe Topology Discovery (No Unsupported Inference)
# =====================================================================

def test_sf037_cpu_and_pcie_topology_discovery_and_reports(tmp_path):
    sys_cpu = tmp_path / "sys_cpu"
    for c, sock, core in ((0, 0, 0), (1, 0, 0), (2, 1, 0), (3, 1, 0)):
        t = sys_cpu / f"cpu{c}" / "topology"
        t.mkdir(parents=True)
        (t / "physical_package_id").write_text(str(sock))
        (t / "core_id").write_text(str(core))
    cache0 = sys_cpu / "cpu0" / "cache" / "index0"
    cache0.mkdir(parents=True)
    (cache0 / "level").write_text("1")
    (cache0 / "type").write_text("Data")
    (cache0 / "size").write_text("48K")
    (cache0 / "shared_cpu_list").write_text("0-1")
    (cache0 / "coherency_line_size").write_text("64")

    numactl_txt = (
        "available: 2 nodes (0-1)\n"
        "node 0 cpus: 0 1\nnode 0 size: 65536 MB\nnode 0 free: 60000 MB\n"
        "node 1 cpus: 2 3\nnode 1 size: 65536 MB\nnode 1 free: 61000 MB\n"
        "node distances:\nnode   0   1\n  0:  10  21\n  1:  21  10\n"
    )
    cpu_topo = _discover_cpu_topology(
        {"caches": {}}, numactl_text=numactl_txt, sys_cpu_root=str(sys_cpu), sys_node_root=str(tmp_path / "no_sys_node")
    )
    assert len(cpu_topo["sockets"]) == 2
    assert cpu_topo["numa_distance_matrix"]["0"]["1"] == 21
    assert cpu_topo["numa_to_socket"] == {"0": 0, "1": 1}
    assert cpu_topo["cache_hierarchy"][0]["size"] == "48K"

    # Simulated sysfs PCIe symlink chain: root port 0000:17:00.0 -> endpoint 0000:18:00.0
    pci_root = tmp_path / "pci"
    pci_root.mkdir()
    dev_real = tmp_path / "devices" / "pci0000:17" / "0000:17:00.0" / "0000:18:00.0"
    (dev_real / "net" / "ens3f0").mkdir(parents=True)
    (dev_real / "numa_node").write_text("1")
    (pci_root / "0000:18:00.0").symlink_to(dev_real)

    lspci_txt = (
        "0000:17:00.0 PCI bridge: Intel Corp Root Port\n"
        "\tCapabilities: [40] Express (v2) Root Port (Slot+), MSI 00\n"
        "\t\tLnkCap:\tPort #1, Speed 16GT/s, Width x16\n"
        "\t\tLnkSta:\tSpeed 16GT/s, Width x16\n\n"
        "0000:18:00.0 Ethernet controller: Mellanox ConnectX-6\n"
        "\tCapabilities: [40] Express (v2) Endpoint, MSI 00\n"
        "\t\tLnkCap:\tPort #0, Speed 16GT/s, Width x16\n"
        "\t\tLnkSta:\tSpeed 16GT/s, Width x16\n"
    )
    pci_devs = parse_lspci_vvv(lspci_txt)
    pcie_topo = _discover_pcie_topology(
        pci_devs,
        [{"designation": "PCIe Slot 2 Riser 1", "bus_address": "0000:17:00.0"}],
        cpu_topo,
        [{"ifname": "ens3f0", "is_physical": True, "pci_address": "0000:18:00.0"}],
        {"raid_controllers_detected": []},
        sysfs_pci_root=str(pci_root),
    )
    ep = next(d for d in pcie_topo["devices"] if d["bdf"] == "0000:18:00.0")
    assert ep["root_port_bdf"] == "0000:17:00.0"
    assert ep["cpu_socket"] == 1
    assert ep["physical_slot"] == "PCIe Slot 2 Riser 1"
    assert ep["riser"] == "Riser 1"
    assert ep["associated_nics"] == ["ens3f0"]

    # Render into JSON + HTML without inventing missing slot on unmapped bridge
    prof, _, psha = load_profile("dell-r760")
    run_dir = tmp_path / "SF037" / "R1"
    run_dir.mkdir(parents=True)
    st = RunState(run_id="R1", service_tag="SF037", system_uuid="u", hardware_fingerprint="fp",
                  profile_name="dell-r760", profile_sha256=psha, created_at="t0", updated_at="t1", boot_id="b1", status="completed")
    inv = {"system_identity": {"service_tag": "SF037"}, "cpu": {"topology": cpu_topo}, "pcie": {"pcie_devices": pci_devs, "topology": pcie_topo}}
    paths = generate_reports(run_dir, st, prof, inv, _env_bm().to_dict())
    rj = json.loads(paths["results_json"].read_text())
    assert rj["topology"]["cpu_topology"]["numa_distance_matrix"]["0"]["1"] == 21
    assert "PCIe Slot 2 Riser 1" in paths["report_html"].read_text()


# =====================================================================
# SF-038 & SF-039: Incident Persistence + Accurate Status Semantics
# =====================================================================

def test_sf038_039_incident_persistence_and_aborted_status_semantics(tmp_path):
    prof, _, psha = load_profile("standard")
    mon = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0}, clock=lambda: 25.0)
    mon.begin_workload(_tel(10.0), test_id="system_burnin")
    ok, _ = mon.check_live(_tel(15.0, mem_available_mb=100.0), requires_thermal=True)
    assert ok is False

    # Subsequent normal telemetry or post-run finalize MUST NOT erase the recorded abort incident!
    mon.begin_workload(_tel(20.0), test_id="post_check")
    mon.check_live(_tel(25.0, mem_available_mb=12000.0), requires_thermal=False)
    assert mon.current_response_level == SafetyResponseLevel.NORMAL
    assert mon.highest_response_level == SafetyResponseLevel.CRITICAL_ABORT

    # Build 24-test distribution matching ZBook evidence: 14 completed, 8 blocked, 1 aborted, 1 not_applicable
    results: dict[str, TestResult] = {}
    for i in range(14):
        tid = f"t_ok_{i}"
        results[tid] = TestResult(test_id=tid, name=tid, category="cpu", execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS)
    for i in range(8):
        tid = f"t_blk_{i}"
        results[tid] = TestResult(test_id=tid, name=tid, category="storage", execution_status=ExecutionStatus.BLOCKED, acceptance_status=AcceptanceStatus.NOT_EVALUATED)
    results["system_burnin"] = TestResult(
        test_id="system_burnin", name="Burnin", category="burnin",
        execution_status=ExecutionStatus.ABORTED, acceptance_status=AcceptanceStatus.FAIL,
        blocker_reason="Critical safety abort during burn-in",
    )
    results["pcie_aer_check"] = TestResult(
        test_id="pcie_aer_check", name="AER", category="pcie",
        execution_status=ExecutionStatus.NOT_APPLICABLE, acceptance_status=AcceptanceStatus.NOT_EVALUATED,
    )

    state = RunState(
        run_id="R3839", service_tag="ZBOOK", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha, created_at="t0", updated_at="t1", boot_id="b1",
        status="aborted", global_safety_abort=True, global_safety_abort_test_id="system_burnin",
        global_safety_reason="Critical safety abort during burn-in",
        selected_tests=list(results.keys()), results=results,
    )
    tel_sum = mon.build_telemetry_summary("aborted_by_safety_policy", state)
    assert tel_sum["current_safety_state"]["response_level"] == "normal"
    assert tel_sum["historical_incident_state"]["had_safety_abort"] is True
    assert tel_sum["historical_incident_state"]["highest_severity_observed"] == "critical_abort"
    assert "system_burnin" in tel_sum["historical_incident_state"]["affected_workloads"]
    assert tel_sum["final_inspection_disposition"] == "aborted_by_safety_policy"

    summary = compute_run_summary(state, prof, env_dict=_env_bm().to_dict(), inventory={"system_identity": {"manufacturer": "HP", "model": "ZBook"}})
    assert summary["execution_finalized"] is True
    assert summary["safety_aborted"] is True
    assert summary["all_selected_tests_completed"] is False
    assert summary["execution_completed"] is False
    assert summary["execution_outcome"] == "safety_aborted"
    assert summary["engineering_acceptance_status"] == "REJECTED_SAFETY_ABORT"

    run_dir = tmp_path / "SF038" / "R1"
    (run_dir / "evidence").mkdir(parents=True)
    (run_dir / "evidence" / "safety_telemetry_summary.json").write_text(json.dumps(tel_sum))
    paths = generate_reports(run_dir, state, prof, {"system_identity": {"service_tag": "ZBOOK"}}, _env_bm().to_dict())
    html_txt = paths["report_html"].read_text()
    assert "SAFETY ABORTED" in html_txt
    assert ">COMPLETE<" not in html_txt


# =====================================================================
# SF-040: Power Measurement Timing Strictly During Active Load
# =====================================================================

def test_sf040_power_measurement_during_active_load_only(monkeypatch):
    prof, _, _ = load_profile("dell-r760")
    now = {"t": 100.0}
    energy_uj = {"pkg": 10_000_000}
    proc_state = {"polls": 0, "exited": False}

    def _fake_sleep(dt: float):
        now["t"] += dt
        watts = 8.0 if proc_state["exited"] else (42.0 if proc_state["polls"] > 0 else 9.0)
        energy_uj["pkg"] += int(watts * dt * 1_000_000)

    def _fake_poll():
        proc_state["polls"] += 1
        if proc_state["polls"] > 20:
            proc_state["exited"] = True
            return 0
        return None

    fake_proc = SimpleNamespace(poll=_fake_poll, returncode=0, pid=9999)
    monkeypatch.setattr(power_mod.time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(power_mod.time, "sleep", _fake_sleep)
    monkeypatch.setattr(power_mod, "which", lambda b: "/usr/bin/stress-ng" if b == "stress-ng" else None)
    monkeypatch.setattr(power_mod, "_read_rapl_domains_uj", lambda: {"intel-rapl:0:package-0": ("cpu_package_power", energy_uj["pkg"], None)})
    monkeypatch.setattr(power_mod, "sample_telemetry", lambda prev=None: (_tel(now["t"], cpu_util_pct=95.0 if not proc_state["exited"] else 2.0), (100, 10)))
    monkeypatch.setattr(power_mod.subprocess, "Popen", lambda *a, **k: fake_proc)
    monkeypatch.setattr(power_mod, "terminate_process_group", lambda *a, **k: None)

    m = power_mod._run_power_load_check(
        prof, {"power_cooling": {}},
        run_config={"test_durations": {"power_cooling_load_check": {"value": 5, "unit": "seconds", "seconds": 5}}},
    )
    assert m["stress_executed"] is True
    assert m["idle_cpu_package_watts"] == 9.0
    assert m["load_cpu_package_watts"] >= 35.0
    assert m["load_cpu_package_peak_watts"] >= m["load_cpu_package_watts"]
    assert m["load_total_system_watts"] is None
    assert m["sustained_load_measurement"]["measured_during_active_load"] is True
    assert m["sustained_load_measurement"]["sample_count"] >= 1


# =====================================================================
# SF-041: PCIe AER & Error Evidence Coverage Distinction
# =====================================================================

def test_sf041_aer_coverage_partial_vs_full_and_unavailable(tmp_path, monkeypatch):
    pci_dir = tmp_path / "sys_pci"
    # 3 AER-capable PCIe devices in inventory, but ONLY 1 exposes readable sysfs AER counters -> PARTIAL + REVIEW_REQUIRED
    d1 = pci_dir / "0000:17:00.0"
    d2 = pci_dir / "0000:18:00.0"
    d1.mkdir(parents=True)
    d2.mkdir(parents=True)
    for k in ("aer_dev_correctable", "aer_dev_nonfatal", "aer_dev_fatal"):
        (d1 / k).write_text("TOTAL_ERR_COR 0\n" if "cor" in k else "TOTAL_ERR_FATAL 0\n")

    inv = {"pcie": {"pcie_devices": [
        {"bdf": "0000:17:00.0", "aer_cesta": "RxErr-", "aer_uesta": "DLP-"},
        {"bdf": "0000:18:00.0", "aer_cesta": "RxErr-", "aer_uesta": "DLP-"},
        {"bdf": "0000:19:00.0", "aer_cesta": "RxErr-", "aer_uesta": "DLP-"},
    ]}}
    from app.discovery import health as health_mod
    monkeypatch.setattr(pcie_mod, "_inspect_pcie_aer_evidence", lambda inv_arg=None: health_mod._inspect_pcie_aer_evidence(inv_arg, pci_root=str(pci_dir)))

    m_part = pcie_mod._run_pcie_aer(inv)
    assert m_part["aer_sysfs_devices"] == 1
    assert m_part["total_pcie_devices"] == 3
    assert m_part["aer_coverage_status"] == "partial"
    acc_part, notes_part = pcie_mod._eval_pcie_aer(
        TestResult(test_id="pcie_aer_check", name="AER", category="pcie", metrics=m_part)
    )
    assert acc_part == AcceptanceStatus.REVIEW_REQUIRED
    assert "1/3" in notes_part[0]

    # When all AER-capable devices are readable (even if uncore/RCiEP functions lack AER) -> PASS with verified 1/1 count
    inv_full = {"pcie": {"pcie_devices": [
        {"bdf": "0000:17:00.0", "aer_cesta": "RxErr-", "aer_uesta": "DLP-"},
        {"bdf": "0000:00:00.0", "aer_cesta": None, "aer_uesta": None},
    ]}}
    m_full = pcie_mod._run_pcie_aer(inv_full)
    assert m_full["aer_coverage_status"] == "full"
    acc_full, _ = pcie_mod._eval_pcie_aer(TestResult(test_id="pcie_aer_check", name="AER", category="pcie", metrics=m_full))
    assert acc_full == AcceptanceStatus.PASS

    # HealthDiff marks partial AER clearly
    _, meta_part = health_mod._inspect_pcie_aer_evidence(inv, pci_root=str(pci_dir))
    hd = diff_health(
        HealthSnapshot("b", "t0", "b1", "fp", pcie_aer_counts={"0000:17:00.0": {"aer_dev_fatal": 0, "aer_dev_nonfatal": 0, "aer_dev_correctable": 0}}, error_monitoring_coverage={"pcie_aer": meta_part}),
        HealthSnapshot("p", "t1", "b1", "fp", pcie_aer_counts={"0000:17:00.0": {"aer_dev_fatal": 0, "aer_dev_nonfatal": 0, "aer_dev_correctable": 0}}, error_monitoring_coverage={"pcie_aer": meta_part}),
    )
    assert hd.metric_status["pcie_aer"] == "measured_zero_partial"
    assert any("partial" in w.lower() for w in hd.warnings)
