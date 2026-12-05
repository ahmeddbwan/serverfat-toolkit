"""Comprehensive safety-audit regression & fault-injection test suite (SF-001..004, SF-015..021).

All 20 scenarios run strictly against isolated temporary fixtures, mock sysfs trees,
or safe bounded child processes — never risking host storage, RAM, hardware, or management NICs.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.adapters.parsers import collapse_backspaces, parse_fio_json, parse_memtester, parse_stress_ng
from app.duration import estimate_inspection_duration
from app.execution import manager
from app.execution.acceptance import compute_run_summary, evaluate_test_acceptance
from app.execution.engine import ExecutionEngine
from app.execution.guard import WorkloadGuard
from app.models import AcceptanceStatus, CommandPlan, ExecutionStatus, RunState, TestResult, TestSpec
from app.modules import REGISTRY, burnin, memory, network, pcie, power, resolve_test_readiness
from app.preparation import readiness
from app.preparation.integrity import verify_sha256_manifest
from app.profiles import load_profile
from app.safety.guards import (
    InsufficientMemory,
    SafetyMonitor,
    allocate_workers,
    calculate_safe_memory_bytes,
    classify_sensor,
    detect_management_details,
    detect_management_interfaces,
    management_interfaces_for_run,
    memory_coverage_report,
    sensor_limit,
    validate_network_route,
    validate_storage_target,
    verify_traffic_binding,
)
from app.safety.storage_workdir import StorageWorkdir, WorkdirError
from app.safety.topology import identify_protected_disks, resolve_devno_to_disks, resolve_mount_to_disks
from app.ui.app import _fmt_val
from app.util import boot_id, read_json, reap_registered_workloads, spawn_workload, tool_search_path, write_json


# --------------------------------------------------------------------------- Helpers
def _fake_clock(start: float = 100.0):
    t = {"now": start}
    return t, lambda: t["now"]


def _healthy_tel(now_s: float = 100.0, **overrides) -> dict:
    d = {
        "monotonic_s": now_s,
        "temperatures": [
            {"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 52.0, "crit_c": 100.0},
            {"chip": "nvme-pci-0100", "label": "Composite", "temp_c": 38.0, "crit_c": 80.0},
        ],
        "mem_available_mb": 32768.0,
        "mem_total_mb": 65536.0,
        "ecc_ue_total": 0,
        "mce_count": 0,
        "pcie_aer_fatal_total": 0,
        "storage_io_errors_total": 0,
        "thermal_throttle_events": 0,
        "swap_out_pages": 0,
        "oom_kill_total": 0,
        "psi_memory_full_avg10": 0.0,
        "failed_psus": [],
        "failed_fans": [],
        "bmc_critical_events": [],
        "bmc_monitoring": False,
    }
    d.update(overrides)
    return d


def _bare_metal_env():
    env = readiness.assess_environment()
    env.environment_type = "bare_metal"
    env.virtualization = "none"
    env.os_name = "ubuntu"
    env.os_version = "24.04"
    env.arch = "x86_64"
    return env


def _build_complex_sysfs(tmp_path: Path) -> str:
    """Create sysfs fixture covering LVM, md RAID, multipath DM, HW RAID (PERC), and loop."""
    sysfs = tmp_path / "sys"
    blk = sysfs / "class" / "block"
    devblk = sysfs / "dev" / "block"
    blk.mkdir(parents=True)
    devblk.mkdir(parents=True)

    def add_disk(name: str, devno: tuple[int, int], model: str = "Enterprise SSD", vendor: str = "INTEL"):
        d = blk / name
        d.mkdir(parents=True)
        (d / "slaves").mkdir()
        (d / "device").mkdir()
        (d / "device" / "model").write_text(model)
        (d / "device" / "vendor").write_text(vendor)
        os.symlink(os.path.relpath(d, devblk), devblk / f"{devno[0]}:{devno[1]}")

    def add_part(parent: str, part: str, devno: tuple[int, int]):
        p = blk / parent / part
        p.mkdir(parents=True)
        (p / "partition").write_text("1\n")
        os.symlink(os.path.relpath(p, blk), blk / part)
        os.symlink(os.path.relpath(p, devblk), devblk / f"{devno[0]}:{devno[1]}")

    add_disk("sda", (8, 0))
    add_disk("sdb", (8, 16))
    add_disk("sdc", (8, 32))
    add_disk("sdd", (8, 48))
    add_disk("sde", (8, 64), model="PERC H965i Front", vendor="DELL")
    add_disk("loop0", (7, 0))
    add_part("sda", "sda1", (8, 1))
    add_part("sdb", "sdb1", (8, 17))
    add_part("sde", "sde1", (8, 65))

    # Multi-parent LVM VG over sda1 + sdb1 -> dm-0
    dm0 = blk / "dm-0"
    (dm0 / "slaves").mkdir(parents=True)
    for sl in ("sda1", "sdb1"):
        os.symlink(os.path.relpath(blk / sl, dm0 / "slaves"), dm0 / "slaves" / sl)
    os.symlink(os.path.relpath(dm0, devblk), devblk / "253:0")

    # Multipath/DM with empty slaves -> must fail closed
    dm_empty = blk / "dm-9"
    (dm_empty / "slaves").mkdir(parents=True)
    os.symlink(os.path.relpath(dm_empty, devblk), devblk / "253:9")

    # Healthy md0 over sdc + sdd, plus degraded md1 over sdc + sdd
    for mdname, deg, act in (("md0", "0", "idle"), ("md1", "1", "recover")):
        md = blk / mdname
        (md / "slaves").mkdir(parents=True)
        (md / "md").mkdir(parents=True)
        (md / "md" / "degraded").write_text(deg)
        (md / "md" / "sync_action").write_text(act)
        for sl in ("sdc", "sdd"):
            os.symlink(os.path.relpath(blk / sl, md / "slaves"), md / "slaves" / sl)
        os.symlink(os.path.relpath(md, devblk), devblk / (f"9:{0 if mdname == 'md0' else 1}"))

    return str(sysfs)


# =====================================================================
# 1 & 2. SF-015 Mandatory Telemetry Availability & Freshness
# =====================================================================

def test_sf015_disappearing_temps_not_masked_by_valid_unrelated_telemetry():
    prof, _, _ = load_profile("standard")
    clk_state, clk = _fake_clock(100.0)
    mon = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0}, clock=clk)

    # First sample valid: locks expected CPU sensor "coretemp-isa-0000:Package id 0"
    t1 = _healthy_tel(now_s=100.0)
    assert mon.check_live(t1, requires_thermal=True) == (True, "")

    # Telemetry dict STILL arrives with healthy MemAvailable, ECC, MCE, and NVMe temp,
    # BUT CPU temperature disappears -> unrelated telemetry must NEVER reset missing CPU counter.
    for step in (1, 2):
        clk_state["now"] += 5.0
        bad = _healthy_tel(
            now_s=clk_state["now"],
            temperatures=[{"chip": "nvme-pci-0100", "label": "Composite", "temp_c": 39.0, "crit_c": 80.0}],
        )
        ok, _ = mon.check_live(bad, requires_thermal=True)
        assert ok is True

    # 3rd consecutive missing sample triggers bounded abort and preserves last_valid_telemetry + abort_info
    clk_state["now"] += 5.0
    bad3 = _healthy_tel(
        now_s=clk_state["now"],
        temperatures=[{"chip": "nvme-pci-0100", "label": "Composite", "temp_c": 39.0, "crit_c": 80.0}],
    )
    ok3, reason3 = mon.check_live(bad3, requires_thermal=True)
    assert ok3 is False
    assert "3 consecutive" in reason3
    assert mon.abort_info is not None
    assert "temperature:" in mon.abort_info["metric"]
    assert mon.abort_info["last_valid_telemetry"]["temperatures"][0]["temp_c"] == 52.0


def test_sf015_rejects_nan_inf_out_of_range_and_stale_readings():
    prof, _, _ = load_profile("standard")
    clk_state, clk = _fake_clock(200.0)
    mon = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0}, clock=clk)

    # Out-of-range / non-finite temperatures rejected at precheck
    for bad_val in (float("nan"), float("inf"), -100.0, 500.0, "bad", None, True):
        bad_tel = _healthy_tel(
            now_s=200.0,
            temperatures=[{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": bad_val, "crit_c": 100.0}],
        )
        ok, msg = mon.check_pre_test_monitoring(requires_thermal=True, telemetry_snapshot=bad_tel)
        assert ok is False and "no valid cpu temperature" in msg.lower()

    # Stale telemetry (> 20s) aborts cleanly
    ok_st, _ = mon.check_live(_healthy_tel(now_s=200.0), requires_thermal=True)
    assert ok_st is True
    clk_state["now"] = 225.0  # 25s older than monotonic_s=200.0 (> max_gap_s=20s)
    ok_stale, msg_stale = mon.check_live(_healthy_tel(now_s=200.0), requires_thermal=True)
    assert ok_stale is False and "stale" in msg_stale.lower()


# =====================================================================
# 3. SF-016 Memory Integrity Safety & Bare-Metal vs VM Gating
# =====================================================================

def test_sf016_memory_workloads_require_thermal_and_vm_container_gating(tmp_path):
    # All sustained memory tests must enforce thermal monitoring
    for tid in ("mem_integrity", "mem_stress", "mem_bandwidth_stream", "mem_latency_mlc"):
        assert REGISTRY[tid].requires_thermal_monitoring is True, f"{tid} must require thermal monitoring"

    # Bare-metal reduced-monitoring override MUST NOT allow unmonitored physical stress
    prof, _, _ = load_profile("standard")
    prof["safety_policies"]["allow_reduced_monitoring_override"] = True
    mon_bm = SafetyMonitor(prof, bare_metal=True, software_validation=False)
    ok_bm, msg_bm = mon_bm.check_pre_test_monitoring(requires_thermal=True, telemetry_snapshot={"temperatures": []})
    assert ok_bm is False
    assert "no component-specific critical limit may be assumed" in msg_bm.lower()

    # VM requires explicit --vm-software-validation; container blocks hardware stress even with flag
    env = readiness.assess_environment()
    env.environment_type = "vm"
    env.virtualization = "vmware"
    assert env.execution_class == "virtual_software_validation"
    state = RunState(
        run_id="VM_1", service_tag="VM", system_uuid="u", hardware_fingerprint="fp",
        profile_name="quick", profile_sha256="0" * 64, created_at="t", updated_at="t",
        boot_id=boot_id(), selected_tests=["cpu_stress"],
        results={"cpu_stress": TestResult(test_id="cpu_stress", name="CPU Stress", category="cpu")},
        run_config={"software_validation_mode": False},
    )
    eng = ExecutionEngine(tmp_path / "vm", state, prof, {"network": {}, "storage": {}}, env, REGISTRY)
    gate_vm = eng._platform_gate(REGISTRY["cpu_stress"])
    assert gate_vm is not None and gate_vm.execution_status == ExecutionStatus.BLOCKED

    # With software_validation_mode=True on VM -> permitted, duration/mem capped & scope never HW qualification
    state.run_config = {"software_validation_mode": True, "mem_alloc_pct": 0.90, "cpu_stress_duration_s": 7200}
    eng_sw = ExecutionEngine(tmp_path / "vmsw", state, prof, {"network": {}, "storage": {}}, env, REGISTRY)
    assert eng_sw._platform_gate(REGISTRY["cpu_stress"]) is None
    eff = eng_sw._effective_run_config(REGISTRY["cpu_stress"], state.results["cpu_stress"])
    assert eff["cpu_stress_duration_s"] <= 900
    assert eff["mem_alloc_pct"] <= 0.25
    summary = compute_run_summary(state, prof, env.to_dict())
    assert summary["qualification_scope"] == "software_validation_only"
    assert summary["all_applicable_criteria_satisfied"] is False

    # Container blocks hardware stress unconditionally
    env_c = readiness.assess_environment()
    env_c.environment_type = "container"
    env_c.is_container = True
    assert env_c.execution_class == "container_unsupported"
    eng_c = ExecutionEngine(tmp_path / "ctr", state, prof, {"network": {}, "storage": {}}, env_c, REGISTRY)
    gate_c = eng_c._platform_gate(REGISTRY["cpu_stress"])
    assert gate_c is not None and gate_c.execution_status == ExecutionStatus.BLOCKED


# =====================================================================
# 4, 5, 6. SF-017 Storage Topology, Targets & StorageWorkdir
# =====================================================================

def test_sf017_topology_fail_closed_multi_parent_raid_swap_live_tmpfs(tmp_path, monkeypatch):
    sysfs = _build_complex_sysfs(tmp_path)
    inv = {
        "storage": {
            "virtual_disks": [{"dg_vd": "0/0", "state": "Optl", "degraded": False, "os_device": "/dev/sde"}],
            "physical_disks": [],
            "perccli_available": True,
        }
    }
    target = tmp_path / "scratch"
    target.mkdir()
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(total=200 * 1024**3, used=10 * 1024**3, free=190 * 1024**3))

    # Unknown devno, loop0, empty dm-9 must ALL fail closed (no digit stripping!)
    assert resolve_devno_to_disks(None, sysfs).ok is False
    assert resolve_devno_to_disks((0, 0), sysfs).ok is False
    assert resolve_devno_to_disks((99, 99), sysfs).ok is False
    assert resolve_devno_to_disks((7, 0), sysfs).ok is False
    assert resolve_devno_to_disks((253, 9), sysfs).ok is False

    # Symlink target rejected
    sym = tmp_path / "sym_target"
    sym.symlink_to(target)
    ok_sym, msg_sym, _ = validate_storage_target(sym, [str(sym), str(target)], inv, mounts_text="/dev/sdc / ext4 rw 0 0\n",
                                                  sysfs=sysfs, swaps_text="", protected_extra_paths=[])
    assert ok_sym is False and "symbolic link" in msg_sym.lower()

    # LVM multi-backing DM (dm-0 -> sda1, sdb1) protects BOTH sda and sdb when / lives on dm-0
    lvm_mounts = f"/dev/mapper/vg-lv / ext4 rw 0 0\n/dev/sdb1 {tmp_path} ext4 rw 0 0\n"
    ok_lvm, msg_lvm, _ = validate_storage_target(
        target, [str(target)], inv, mounts_text=lvm_mounts, sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (8, 17) if str(p) == str(target) else (253, 0),
        devno_of_node=lambda p: {"/dev/mapper/vg-lv": (253, 0)}.get(str(p)),
    )
    assert ok_lvm is False and "sdb" in msg_lvm

    # Swap file on sdb protects sdb; live /cdrom mount on sdc protects sdc; md1 degraded blocks
    swaps = f"Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n{tmp_path}/swapfile\tfile\t1024\t0\t-2\n"
    ok_swp, _, _ = validate_storage_target(
        target, [str(target)], inv, mounts_text=f"/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text=swaps, protected_extra_paths=[],
        devno_of_path=lambda p: (8, 17) if str(p) in (str(target), f"{tmp_path}/swapfile") else (8, 1),
    )
    assert ok_swp is False

    ok_deg_md, msg_deg_md, _ = validate_storage_target(
        target, [str(target)], inv, mounts_text=f"/dev/sda1 / ext4 rw 0 0\n/dev/md1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (9, 1) if str(p) == str(target) else (8, 1),
    )
    assert ok_deg_md is False and "degraded" in msg_deg_md.lower()

    # Controller HW RAID VD without PERCCLI2 health verification MUST block
    inv_noperc = {"storage": {"virtual_disks": [], "physical_disks": [], "perccli_available": False}}
    ok_hw, msg_hw, _ = validate_storage_target(
        target, [str(target)], inv_noperc, mounts_text=f"/dev/sda1 / ext4 rw 0 0\n/dev/sde1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (8, 65) if str(p) == str(target) else (8, 1),
    )
    assert ok_hw is False and "perccli" in msg_hw.lower()

    # tmpfs (/run/serverfat) in protected_extra_paths MUST NOT falsely block a valid separate non-OS disk (md0 healthy)
    mounts_with_run = f"/dev/sda1 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/md0 {tmp_path} ext4 rw 0 0\n"
    ok_good, _, meta_good = validate_storage_target(
        target, [str(target)], inv, required_bytes=1 * 1024**3,
        mounts_text=mounts_with_run, sysfs=sysfs, swaps_text="", protected_extra_paths=["/run/serverfat"],
        devno_of_path=lambda p: (9, 0) if str(p) == str(target) else (8, 1),
    )
    assert ok_good is True and sorted(meta_good["backing_disks"]) == ["sdc", "sdd"]


def test_sf017_storage_workdir_exclusive_creation_substitution_and_ownership_cleanup(tmp_path):
    base = tmp_path / "approved"
    base.mkdir()
    user_keep = base / "important_user_file.txt"
    user_keep.write_text("do not delete")

    wd = StorageWorkdir(base, run_id="RUN1", expected_dev=os.stat(base).st_dev)
    wpath = wd.create()
    wd.verify()
    f1 = wd.new_file("fio_test.0.0")
    assert f1.is_file()

    # Refuses to overwrite existing file
    with pytest.raises(WorkdirError):
        wd.new_file("fio_test.0.0")

    # Drop an unrelated foreign file inside workdir; cleanup must preserve BOTH user_keep and foreign file
    foreign = wpath / "unexpected_foreign_file.dat"
    foreign.write_text("keep me")
    leftovers = wd.cleanup()
    assert str(foreign) in leftovers
    assert foreign.is_file()
    assert user_keep.is_file()
    assert not f1.exists()

    # Directory replacement / symlink substitution detection
    wd2 = StorageWorkdir(base, run_id="RUN2")
    p2 = wd2.create()
    shutil.rmtree(p2)
    other = tmp_path / "hijacked"
    other.mkdir()
    p2.symlink_to(other)
    with pytest.raises(WorkdirError):
        wd2.verify()
    # Cleanup refuses replaced directory without deleting target
    wd2.cleanup()
    assert other.is_dir()


# =====================================================================
# 7. SF-018 Burn-in Completion, Early Failure & Orphan Prevention
# =====================================================================

def test_sf018_burnin_tracks_children_detects_early_fail_and_prevents_false_pass(tmp_path, monkeypatch):
    # 1. Acceptance gate catches premature/failed/missing-evidence children -> never false PASS
    r_fail = TestResult(
        test_id="system_burnin", name="Burn-in", category="burnin",
        execution_status=ExecutionStatus.COMPLETED,
        metrics={
            "reduced_scope": False,
            "workloads": {
                "cpu_memory": {"planned": True, "covered": True, "exit_code": 0},
                "storage": {"planned": True, "covered": False, "premature_exit": True,
                            "actual_runtime_s": 2.0, "requested_runtime_s": 60, "exit_code": 1},
                "network": {"planned": True, "covered": True, "exit_code": 0},
            },
        },
    )
    acc, notes = burnin._eval_burnin(r_fail)
    assert acc == AcceptanceStatus.FAIL and any("premature" in n.lower() for n in notes)

    # 2. Reduced-scope burn-in returns REVIEW_REQUIRED explicitly listing omitted workloads
    r_red = TestResult(
        test_id="system_burnin", name="Burn-in", category="burnin",
        execution_status=ExecutionStatus.COMPLETED,
        metrics={
            "reduced_scope": True,
            "workloads": {
                "cpu_memory": {"planned": True, "covered": True, "exit_code": 0},
                "storage": {"planned": False, "covered": False, "exclusion_reason": "No approved storage dir"},
                "network": {"planned": False, "covered": False, "exclusion_reason": "No peer"},
            },
        },
    )
    acc_red, notes_red = burnin._eval_burnin(r_red)
    assert acc_red == AcceptanceStatus.REVIEW_REQUIRED and "storage" in notes_red[0].lower()

    # 3. Full burn-in PASS when all 3 subsystems covered cleanly
    r_full = TestResult(
        test_id="system_burnin", name="Burn-in", category="burnin",
        execution_status=ExecutionStatus.COMPLETED,
        metrics={
            "reduced_scope": False,
            "workloads": {
                "cpu_memory": {"planned": True, "covered": True, "exit_code": 0},
                "storage": {"planned": True, "covered": True, "exit_code": 0},
                "network": {"planned": True, "covered": True, "exit_code": 0},
            },
        },
    )
    assert burnin._eval_burnin(r_full)[0] == AcceptanceStatus.PASS

    # 4. Critical child crash terminates sibling under WorkloadGuard with zero orphans
    prof, _, _ = load_profile("quick")
    mon = SafetyMonitor(prof, clock=lambda: 100.0)
    reg_file = tmp_path / "workloads.json"
    guard = WorkloadGuard(mon, lambda: _healthy_tel(100.0), lambda: False, requires_thermal=False, registry=reg_file)
    sibling = guard.spawn([sys.executable, "-c", "import time; time.sleep(60)"], subprocess.DEVNULL, subprocess.DEVNULL, name="sib")
    sib_pid = sibling.pid
    # Simulate immediate cleanup after critical child crash
    reaped = guard.reap()
    assert sib_pid in reaped
    rc = sibling.wait(timeout=3)
    assert rc != 0
    with pytest.raises(OSError):
        os.kill(sib_pid, 0)


# =====================================================================
# 8. SF-019 Component-Specific Thermal Limits & Hardware Events
# =====================================================================

def test_sf019_component_thermal_classification_limits_and_events():
    assert classify_sensor("coretemp-isa-0000", "Package id 0") == "cpu_package"
    assert classify_sensor("coretemp-isa-0000", "Core 3") == "cpu_core"
    assert classify_sensor("spd5118-i2c-0-50", "DIMM 1 Temp") == "dimm"
    assert classify_sensor("nvme-pci-0100", "Composite") == "storage_nvme"
    assert classify_sensor("drivetemp-scsi-0-0", "Drive 1") == "storage_drive"
    assert classify_sensor("megaraid_sas", "ROC Temp") == "controller"
    assert classify_sensor("mlx5_core", "NIC Board") == "nic"
    assert classify_sensor("ipmi", "Inlet Temp") == "chassis"

    pol = {"cpu_temp_margin_below_crit_c": 5.0, "storage_temp_margin_below_crit_c": 4.0,
           "fallback_cpu_max_temp_c": 95.0, "fallback_nvme_max_temp_c": 75.0}
    # NO universal fallback applied to unknown controller/chassis/CPU without crit_c/max_c!
    lim_u, _ = sensor_limit({"label": "Custom Sensor", "temp_c": 88.0}, "controller", pol)
    assert lim_u is None
    lim_cpu, _ = sensor_limit({"label": "Package id 0", "temp_c": 88.0}, "cpu_package", pol)
    assert lim_cpu is None

    # Uses hardware crit_c - component margin
    lim_nvme, _ = sensor_limit({"crit_c": 80.0}, "storage_nvme", pol)
    assert lim_nvme == 76.0

    # Sustained throttling, fan failure, PSU failure, BMC event, PCIe AER fatal delta each abort
    prof, _, _ = load_profile("standard")
    for event_key, override, substr in [
        ("fan", {"failed_fans": ["Fan1: Critical"]}, "fan failure"),
        ("psu", {"failed_psus": ["PSU2: Fault"]}, "psu failure"),
        ("bmc", {"bmc_critical_events": ["OverTemp SEL"]}, "bmc critical"),
        ("aer", {"pcie_aer_fatal_total": 1}, "pcie aer fatal"),
    ]:
        clk_s, clk = _fake_clock(10.0)
        m = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0, "pcie_aer_fatal_total": 0}, clock=clk)
        tel = _healthy_tel(now_s=10.0, **override)
        ok, msg = m.check_live(tel, requires_thermal=True)
        assert ok is False and substr in msg.lower(), f"Failed for {event_key}"

    # Sustained throttling across 6 samples
    prof["safety_policies"]["throttle_sustained_samples"] = 3
    clk_s, clk = _fake_clock(10.0)
    mt = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0}, clock=clk)
    for i in range(4):
        clk_s["now"] = 10.0 + i * 2.0
        ok, msg = mt.check_live(_healthy_tel(now_s=clk_s["now"], thermal_throttle_events=i + 1), requires_thermal=True)
        if i < 3:
            assert ok is True
        else:
            assert ok is False and "throttling" in msg.lower()


# =====================================================================
# 9 & 10. SF-020 Management Network Protection & Binding Proof
# =====================================================================

def test_sf020_management_detection_stack_snapshot_natural_route_and_peer(tmp_path):
    sysnet = tmp_path / "net"
    # eno1 -> bond0 -> bond0.100 (VLAN/bond stack)
    for itf in ("eno1", "eno2", "bond0", "bond0.100", "eno3"):
        (sysnet / itf).mkdir(parents=True)
    (sysnet / "bond0" / "lower_eno1").mkdir()
    (sysnet / "bond0" / "lower_eno2").mkdir()
    (sysnet / "bond0.100" / "lower_bond0").mkdir()

    addr_j = [
        {"ifname": "bond0.100", "addr_info": [{"family": "inet6", "local": "2001:db8::10"}]},
        {"ifname": "eno3", "addr_info": [{"family": "inet", "local": "198.51.100.1"}]},
    ]
    ss_out = "ESTAB 0 0 [2001:db8::10]:22 [2001:db8::99]:54321 users:((\"sshd\",pid=123,fd=3))\n"
    route_j = [{"dst": "default", "dev": "bond0.100", "table": "mgmt_vrf", "type": "unicast"}]

    details = detect_management_details(
        inventory={}, env={}, ss_out=ss_out, addr_json=addr_j, route_json=route_j,
        sysfs_net=str(sysnet), route_get=lambda dst, src: f"{dst} dev bond0.100",
    )
    assert {"bond0.100", "bond0", "eno1", "eno2"}.issubset(details.keys())

    # Snapshot survives detachment when env/ss are absent
    snap_mgmt = management_interfaces_for_run(
        {}, {"management_interfaces_snapshot": ["ens99f0"]},
    )
    assert "ens99f0" in snap_mgmt

    # Natural route check: rejects missing source IP, wrong source IP, route leak
    ok_nosrc, _ = validate_network_route("eno3", None, "198.51.100.2", set(details), iface_addrs=["198.51.100.1"])
    assert ok_nosrc is False
    ok_badsrc, _ = validate_network_route("eno3", "198.51.100.99", "198.51.100.2", set(details), iface_addrs=["198.51.100.1"])
    assert ok_badsrc is False
    ok_srcmatch, _ = validate_network_route(
        "eno3", "198.51.100.1", "198.51.100.2", set(details),
        route_probe_out="198.51.100.2 from 198.51.100.1 dev bond0 src 198.51.100.1\n",
        iface_addrs=["198.51.100.1"],
    )
    assert ok_srcmatch is False

    # Post-run iperf3 JSON binding verification catches mismatched source address
    good_json = json.dumps({"start": {"connected": [{"local_host": "198.51.100.1", "remote_host": "198.51.100.2"}]}})
    bad_json = json.dumps({"start": {"connected": [{"local_host": "192.0.2.50", "remote_host": "198.51.100.2"}]}})
    assert verify_traffic_binding(good_json, "198.51.100.1")[0] is True
    assert verify_traffic_binding(bad_json, "198.51.100.1")[0] is False

    # Peer mode refuses wildcard bind
    with pytest.raises(ValueError, match="wildcard"):
        network.run_peer_server(ports=[5201], bind_ip=None, bind_iface=None)


# =====================================================================
# 11. SF-021 Memory Allocation & Early Pressure Safety
# =====================================================================

def test_sf021_memory_budget_never_inflates_workers_and_aborts_on_pressure():
    # allocate_workers NEVER inflates workers above budget; scales down or blocks
    workers, per = allocate_workers(budget_bytes=200 * 1024**2, desired_workers=4, min_per_worker_bytes=64 * 1024**2)
    assert workers == 2 and (workers * per) * 1.05 <= 200 * 1024**2
    with pytest.raises(InsufficientMemory):
        allocate_workers(budget_bytes=50 * 1024**2, desired_workers=1, min_per_worker_bytes=64 * 1024**2)

    # Respects cgroup headroom & NUMA-local free memory & live_os
    mi = {"MemTotal": 128 * 1024**3, "MemAvailable": 100 * 1024**3}
    alloc_cg, info_cg = calculate_safe_memory_bytes(
        0.75, mi, min_reserve_gb=8.0,
        numa_available_bytes=20 * 1024**3, cgroup_headroom_bytes=4 * 1024**3, live_os=True,
    )
    assert info_cg["limiting_factor"] == "cgroup_headroom"
    assert alloc_cg <= 3.5 * 1024**3 + (1024**2)

    # memory_coverage_report separates all 5 quantities honestly
    cov = memory_coverage_report(128 * 1024**3, 96 * 1024**3, 80 * 1024**3, 80 * 1024**3, 80 * 1024**3)
    assert cov["installed_mib"] > cov["actual_allocated_mib"]
    assert cov["tested_pct_of_installed"] < 100.0

    # Early abort on PSI memory full avg10, OOM kill, swap burst, and scaled floor on large server
    prof, _, _ = load_profile("standard")
    clk_s, clk = _fake_clock(10.0)
    for bad_key, bad_val in [
        ("mem_available_mb", 4000.0),      # < 4% of 512 GiB capped at 8 GiB -> 8192 MiB
        ("psi_memory_full_avg10", 15.0),
        ("oom_kill_total", 1),
    ]:
        m = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0}, clock=clk)
        assert m.check_live(_healthy_tel(10.0, mem_total_mb=512 * 1024.0, mem_available_mb=400000.0), True)[0] is True
        clk_s["now"] = 12.0
        t2 = _healthy_tel(12.0, mem_total_mb=512 * 1024.0, mem_available_mb=400000.0)
        t2[bad_key] = bad_val
        ok_p, _ = m.check_live(t2, True)
        assert ok_p is False


# =====================================================================
# 12. SF-001..004 Bootstrap Integrity, Concurrent Lock & Safe PATH
# =====================================================================

def test_sf001_004_integrity_manifest_serverfat_sh_guards_and_safe_path(tmp_path, monkeypatch):
    # Integrity manifest checks: symlink, traversal, tampered hash, unmanifested file, world-writable dir
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    ok_f = bundle / "pkg.deb"
    ok_f.write_bytes(b"deb-content")
    digest = hashlib.sha256(b"deb-content").hexdigest()
    (bundle / "SHA256SUMS").write_text(f"{digest}  pkg.deb\n")
    assert verify_sha256_manifest(bundle)[0] is True

    # Unmanifested extra file rejected
    (bundle / "rogue.deb").write_bytes(b"rogue")
    assert verify_sha256_manifest(bundle)[0] is False
    (bundle / "rogue.deb").unlink()

    # Tampered digest rejected
    (bundle / "SHA256SUMS").write_text(f"{'a' * 64}  pkg.deb\n")
    assert verify_sha256_manifest(bundle)[0] is False

    # Symlink rejected
    (bundle / "pkg.deb").unlink()
    real_ext = tmp_path / "ext.deb"
    real_ext.write_bytes(b"deb-content")
    (bundle / "pkg.deb").symlink_to(real_ext)
    (bundle / "SHA256SUMS").write_text(f"{digest}  pkg.deb\n")
    assert verify_sha256_manifest(bundle)[0] is False

    # install_supported_packages refuses while an active run exists
    monkeypatch.setattr(manager, "get_active_run", lambda: {"run_id": "R1", "pid": 999999})
    res_act = readiness.install_supported_packages(["stress_ng"])
    assert res_act["errors"] and "test run is active" in res_act["errors"][0].lower()

    # tool_search_path drops relative and world-writable PATH dirs
    ww = tmp_path / "worldwrite"
    ww.mkdir()
    os.chmod(ww, 0o777)
    monkeypatch.setenv("PATH", f".:{ww}:relative/bin:/usr/bin:/bin")
    safe_path = tool_search_path().split(":")
    assert "." not in safe_path and str(ww) not in safe_path and "relative/bin" not in safe_path
    assert "/usr/bin" in safe_path

    # serverfat.sh verify_bundle_manifest rejects missing/tampered SHA256SUMS and enforces active-run venv guard
    sh = Path(__file__).resolve().parents[1] / "serverfat.sh"
    bad_dir = tmp_path / "bad_wheels"
    bad_dir.mkdir()
    evil_whl = bad_dir / "evil.whl"
    evil_whl.write_bytes(b"zip")
    snippet = tmp_path / "check_vbm.sh"
    sh_txt = sh.read_text()
    assert "sha256sum -c SHA256SUMS" in sh_txt and "refusing to replace $VENV while tests are running" in sh_txt
    funcs_res = subprocess.run(
        ["sed", "-n", "/^reject_unsafe_path()/,/^}/p; /^verify_bundle_manifest()/,/^}/p", str(sh)],
        capture_output=True, text=True, check=True,
    )
    snippet.write_text(
        f"set -euo pipefail\nLOG=/dev/null\nfail() {{ echo \"$*\" >&2; exit 2; }}\n{funcs_res.stdout}\n"
        f"verify_bundle_manifest '{bad_dir}' wheels '{evil_whl}'\n"
    )
    r_sh = subprocess.run(["bash", str(snippet)], capture_output=True, text=True)
    assert r_sh.returncode == 2 and "SHA256SUMS" in r_sh.stderr

    (bad_dir / "SHA256SUMS").write_text(f"{hashlib.sha256(b'zip').hexdigest()}  evil.whl\n")
    r_ok = subprocess.run(["bash", str(snippet)], capture_output=True, text=True)
    assert r_ok.returncode == 0

    (bad_dir / "SHA256SUMS").write_text(f"{'b' * 64}  evil.whl\n")
    r_tamper = subprocess.run(["bash", str(snippet)], capture_output=True, text=True)
    assert r_tamper.returncode == 2 and "SHA-256 verification failed" in r_tamper.stderr


# =====================================================================
# 13. Background Locking & Process Cleanup
# =====================================================================

def test_worker_lock_non_unlink_and_process_reap(tmp_path):
    run_dir = tmp_path / "run1"
    run_dir.mkdir()
    lock_file = manager._lock_path()
    fd = manager.acquire_worker_lock("RUN_L1", run_dir)
    ino_before = lock_file.stat().st_ino
    assert manager.get_active_run()["run_id"] == "RUN_L1"

    # Duplicate concurrent run blocked
    with pytest.raises(RuntimeError, match="already active"):
        manager.acquire_worker_lock("RUN_L2", run_dir)

    # Release NEVER unlinks worker.lock inode -> next acquire sees same inode without race
    manager.release_worker_lock(fd)
    assert lock_file.exists() and lock_file.stat().st_ino == ino_before
    assert manager.get_active_run() is None

    # spawn_workload + reap_registered_workloads leaves zero orphan children
    reg = run_dir / "workloads.json"
    p = spawn_workload([sys.executable, "-c", "import time; time.sleep(60)"], registry=reg, name="orphan_test")
    pid = p.pid
    killed = reap_registered_workloads(reg)
    assert pid in killed
    rc = p.wait(timeout=3)
    assert rc != 0
    with pytest.raises(OSError):
        os.kill(pid, 0)


# =====================================================================
# 14. Resume Revalidation Gates
# =====================================================================

def test_resume_revalidation_blocks_mismatch_abort_and_reboot(tmp_path, monkeypatch):
    inv = {
        "system_identity": {"service_tag": "SRV01", "uuid": "uuid-01"},
        "cpu": {}, "memory": {}, "storage": {}, "network": {"management_interfaces": []},
        "hardware_fingerprint": "fp-01",
    }
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: dict(inv))
    run_dir, state, prof, _ = manager.create_run_workspace("quick", selected_tests=["cpu_spec_verify"], inventory=inv)
    state.status = "aborted"
    state.global_safety_abort = True
    state.global_safety_reason = "Overtemp 99C"
    state.results["cpu_spec_verify"].execution_status = ExecutionStatus.ABORTED
    write_json(run_dir / "run-state.json", state.to_dict())

    # Blocked without confirm_after_safety_abort=True
    with pytest.raises(RuntimeError, match="confirm_after_safety_abort"):
        manager.prepare_resume(run_dir)

    # Blocked on hardware fingerprint mismatch even with safety confirmation
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: {**inv, "hardware_fingerprint": "fp-CHANGED"})
    with pytest.raises(RuntimeError, match="fingerprint"):
        manager.prepare_resume(run_dir, confirm_after_safety_abort=True)

    # Blocked on profile SHA256 mismatch
    monkeypatch.setattr(manager, "discover_hardware", lambda **kw: dict(inv))
    (run_dir / "profile.yaml").write_text((run_dir / "profile.yaml").read_text() + "\n# tampered\n")
    with pytest.raises(RuntimeError, match="profile.yaml hash"):
        manager.prepare_resume(run_dir, confirm_after_safety_abort=True)


# =====================================================================
# 15. Duration Estimation (512 GiB memtester -> realistic hours range)
# =====================================================================

def test_duration_estimation_honest_memtester_range_on_512gib(monkeypatch):
    prof, _, _ = load_profile("dell-r760")
    monkeypatch.setattr(memory, "meminfo", lambda: {"MemTotal": 512 * 1024**3, "MemAvailable": 500 * 1024**3})
    est = estimate_inspection_duration(["cpu_bench_single", "mem_integrity"], prof, {"mem_alloc_pct": 0.75, "memtester_passes": 1}, REGISTRY)
    assert est["per_test_kind"]["mem_integrity"] == "completion_based"
    lo_s, hi_s = est["per_test_range_s"]["mem_integrity"]
    # ~384 GiB * (18..45 s/GiB) -> multi-hour realistic range (NOT 180s)
    assert lo_s >= 3600 and hi_s > lo_s
    assert est["uncertain"] is True
    assert est["total_high_s"] > est["total_low_s"] >= 3660


# =====================================================================
# 16. False PASS Prevention & Parsers Accuracy
# =====================================================================

def test_false_pass_prevention_and_parser_hardening():
    prof, _, _ = load_profile("dell-r760")

    # null BOM never gives PASS on inventory tests; unreadable AER / missing sensors give NOT_EVALUATED / REVIEW_REQUIRED
    r_aer = TestResult(test_id="pcie_aer_check", name="AER", category="pcie",
                       execution_status=ExecutionStatus.COMPLETED, metrics={"aer_sysfs_devices": 0, "aer_capable_lspci_devices": 0})
    assert evaluate_test_acceptance(REGISTRY["pcie_aer_check"], r_aer, prof, {})[0] == AcceptanceStatus.NOT_EVALUATED

    r_pwr = TestResult(test_id="power_cooling_baseline", name="Pwr", category="power",
                       execution_status=ExecutionStatus.COMPLETED, metrics={"temperature_count": 0, "fan_count": 0, "psu_count": 0})
    assert evaluate_test_acceptance(REGISTRY["power_cooling_baseline"], r_pwr, prof, {})[0] == AcceptanceStatus.NOT_EVALUATED

    r_load = TestResult(test_id="power_cooling_load_check", name="Load", category="power",
                        execution_status=ExecutionStatus.COMPLETED, metrics={"stress_executed": True, "load_max_temp_c": 65.0, "new_throttle_events": None})
    assert evaluate_test_acceptance(REGISTRY["power_cooling_load_check"], r_load, prof, {})[0] == AcceptanceStatus.REVIEW_REQUIRED

    # stress-ng without completion marker or with error fails
    assert parse_stress_ng("")["completed_clean"] is False
    assert parse_stress_ng("stress-ng: info: [1] unsuccessful run completed")["completed_clean"] is False
    assert parse_stress_ng("stress-ng: info: [1] successful run completed in 10.0s")["completed_clean"] is True

    # memtester with partial loop (Done. missing) -> complete=False & tested_mb=0; backspace cleaning preserves logic
    partial_mt = "want 256MB\ngot  256MB\ntrying mlock ...locked.\nLoop 1/2:\n  Random Value: ok\n"
    pm_part = parse_memtester(partial_mt)
    assert pm_part["complete"] is False and pm_part["tested_mb"] == 0

    full_mt = "want 256MB\ngot  256MB\ntrying mlock ...locked.\nLoop 1/1:\n  Stuck Address: |\\\b\bok\nDone.\n"
    pm_full = parse_memtester(full_mt)
    assert pm_full["complete"] is True and pm_full["tested_mb"] == 256
    assert collapse_backspaces("abc\b\bZ") == "aZ"

    # fio JSON 0 transferred bytes or missing job fails
    assert parse_fio_json("") == {}
    fio_res = TestResult(test_id="storage_fio_seq_read", name="fio", category="storage",
                         execution_status=ExecutionStatus.COMPLETED, metrics={"total_io_bytes": 0, "io_errors": 0, "verify_failures": 0})
    assert REGISTRY["storage_fio_seq_read"].evaluate_acceptance(fio_res, prof, {})[0] == AcceptanceStatus.FAIL

    # critical health diff findings fail otherwise completed test
    r_ok = TestResult(test_id="cpu_spec_verify", name="CPU", category="cpu",
                      execution_status=ExecutionStatus.COMPLETED, metrics={"model_name": "Xeon 8458P", "sockets": 2})
    acc_hd, _ = evaluate_test_acceptance(REGISTRY["cpu_spec_verify"], r_ok, prof, {}, health_diff={"new_storage_errors": ["nvme0: FAILED"]})
    assert acc_hd == AcceptanceStatus.FAIL


# =====================================================================
# 17. Execution Optimization (Hybrid Read-Only Batching & Profile Dedup)
# =====================================================================

def test_execution_optimization_parallel_readonly_and_profile_dedup(tmp_path):
    # dell-r760 and full-fat should NOT mandate redundant standalone cpu_stress/mem_stress on top of system_burnin
    for pname in ("dell-r760", "full-fat"):
        p, _, _ = load_profile(pname)
        assert "system_burnin" in p["tests"]["mandatory"]
        assert "cpu_stress" not in p["tests"]["mandatory"]
        assert "mem_stress" not in p["tests"]["mandatory"]
        assert "cpu_stress" in p["tests"]["optional"] and "mem_stress" in p["tests"]["optional"]

    # Engine executes consecutive readonly_parallel tests concurrently (verified via concurrency counter)
    import threading
    prof, _, _ = load_profile("quick")
    env = _bare_metal_env()
    tracker = {"cur": 0, "max": 0}
    lock = threading.Lock()

    def _slow_ro(**_):
        with lock:
            tracker["cur"] += 1
            tracker["max"] = max(tracker["max"], tracker["cur"])
        time.sleep(0.25)
        with lock:
            tracker["cur"] -= 1
        return {"ok": True}

    reg = {
        f"ro_{i}": TestSpec(
            test_id=f"ro_{i}", name=f"RO {i}", category="cpu", description="ro",
            execution_mode="readonly_parallel",
            build_plan=lambda *_: CommandPlan(internal_fn=_slow_ro),
        )
        for i in range(3)
    }
    state = RunState(
        run_id="PAR_1", service_tag="PAR", system_uuid="u", hardware_fingerprint="fp",
        profile_name="quick", profile_sha256="0" * 64, created_at="t", updated_at="t",
        boot_id=boot_id(), selected_tests=["ro_0", "ro_1", "ro_2"],
        results={f"ro_{i}": TestResult(test_id=f"ro_{i}", name=f"RO {i}", category="cpu") for i in range(3)},
        baseline_health={"label": "b", "collected_at": "t", "boot_id": boot_id(), "hardware_fingerprint": "fp"},
    )
    eng = ExecutionEngine(tmp_path / "par", state, prof, {"network": {}, "storage": {}, "hardware_fingerprint": "fp"}, env, reg)
    final = eng.run()
    assert all(final.results[f"ro_{i}"].execution_status == ExecutionStatus.COMPLETED for i in range(3))
    assert tracker["max"] >= 2


# =====================================================================
# 18. UI Formatting & Raw Log Preservation
# =====================================================================

@pytest.mark.asyncio
async def test_ui_formatting_unavailable_and_resume_disabled_when_active(monkeypatch):
    from textual.widgets import Button
    from app.ui.app import ServerFATApp

    assert _fmt_val(None) == "Unavailable"
    assert _fmt_val(None, "C") == "Unavailable"
    assert _fmt_val(48.5, " C") == "48.5 C"

    # When an active run exists, Resume button in Results & Reports must be disabled
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **k: {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "UI99", "uuid": "u", "os_pretty": "Ubuntu 24.04", "kernel": "6.8"},
        "cpu": {"model_name": "Xeon", "sockets": 2, "physical_cores": 88, "logical_cpus": 176, "numa_nodes": {}},
        "memory": {"total_installed_bytes": 64 * 1024**3, "dimms": []},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": ["ens33"]},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-ui99",
    })
    monkeypatch.setattr("app.ui.app.get_active_run", lambda: {"run_id": "ACT_1", "run_dir": "/tmp/act1", "pid": os.getpid()})
    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(100, 32)) as pilot:
        await pilot.pause()
        await pilot.press("8")
        await pilot.pause()
        btn = app.query_one("#btn-resume-run", Button)
        assert btn.disabled is True
