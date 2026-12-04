"""Tests for storage safety, system disk protection, mgmt NIC protection, memory safety, and thermal guard."""
from __future__ import annotations

import shutil
from types import SimpleNamespace

from app.adapters.parsers import parse_lsblk
from app.profiles import load_profile
from app.safety.guards import (
    SafetyMonitor,
    calculate_safe_memory_bytes,
    detect_management_interfaces,
    identify_system_disks,
    validate_network_route,
    validate_storage_target,
)
from tests.fixtures.sample_outputs import LSBLK_R760_JSON


def _inv_with_disks(degraded_vd: bool = False):
    blk = parse_lsblk(LSBLK_R760_JSON)
    mounts = "/dev/nvme0n1p2 / ext4 rw 0 0\n/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n/dev/sda1 /mnt/fat_data ext4 rw 0 0\n"
    sys_disks = identify_system_disks(blk, mounts)
    return {
        "storage": {
            "block_tree": blk["blockdevices"],
            "os_disks": [d for d in blk["blockdevices"] if d["type"] == "disk"],
            "system_disks": sorted(sys_disks),
            "virtual_disks": [{"dg_vd": "0/0", "state": "Dgrd" if degraded_vd else "Optl", "degraded": degraded_vd, "os_device": "/dev/sda"}],
            "physical_disks": [],
        }
    }, mounts


def test_identify_system_disks_resolves_lvm_and_partitions():
    blk = parse_lsblk(LSBLK_R760_JSON)
    mounts = "/dev/nvme0n1p2 / ext4 rw 0 0\n/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n"
    sys_disks = identify_system_disks(blk, mounts)
    assert sys_disks == {"nvme0n1"}


def test_storage_guard_rejects_raw_device_unapproved_and_os_disk(tmp_path, monkeypatch):
    inv, mounts = _inv_with_disks()
    d = tmp_path / "scratch"
    d.mkdir()

    # 1. Raw block device rejected
    ok, msg, _ = validate_storage_target("/dev/sda", ["/dev/sda"], inv, mounts_text=mounts)
    assert ok is False and "Raw block device" in msg

    # 2. Unapproved directory rejected
    ok, msg, _ = validate_storage_target(d, [], inv, mounts_text=mounts)
    assert ok is False and "approved" in msg.lower()

    # 3. Directory on OS disk rejected
    ok, msg, _ = validate_storage_target(d, [str(d)], inv, mounts_text=f"/dev/nvme0n1p2 {tmp_path} ext4 rw 0 0\n")
    assert ok is False and "system disk" in msg.lower()

    # 4. Degraded RAID rejected
    inv_deg, _ = _inv_with_disks(degraded_vd=True)
    ok, msg, _ = validate_storage_target(d, [str(d)], inv_deg, mounts_text=f"/dev/sda1 {tmp_path} ext4 rw 0 0\n")
    assert ok is False and "Dgrd" in msg

    # 5. Approved non-OS target with plenty of free space accepted
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(total=100 * 1024**3, used=10 * 1024**3, free=90 * 1024**3))
    ok, msg, meta = validate_storage_target(d, [str(d)], inv, required_bytes=2 * 1024**3,
                                           mounts_text=f"/dev/sda1 {tmp_path} ext4 rw 0 0\n")
    assert ok is True
    assert meta["backing_disks"] == ["sda"]

    # 6. Revalidation catches mount/device drift
    ok2, msg2, _ = validate_storage_target(d, [str(d)], inv, revalidate_meta={**meta, "real_device": "/dev/sdb1"},
                                             mounts_text=f"/dev/sda1 {tmp_path} ext4 rw 0 0\n")
    assert ok2 is False and "changed before execution" in msg2


def test_management_nic_detection_and_route_protection():
    mgmt = detect_management_interfaces({}, env={}, route_out="default via 192.0.2.1 dev ens33 proto dhcp\n")
    assert "ens33" in mgmt

    ok, msg = validate_network_route("ens33", "192.0.2.10", "198.51.100.2", mgmt)
    assert ok is False and "management" in msg.lower()

    ok_good, _ = validate_network_route("ens1f0", "198.51.100.1", "198.51.100.2", mgmt,
                                        route_probe_out="198.51.100.2 from 198.51.100.1 dev ens1f0 src 198.51.100.1\n")
    assert ok_good is True

    # Route resolving via management NIC instead of intended high-speed port rejected
    ok_leak, msg_leak = validate_network_route("ens1f0", "198.51.100.1", "192.0.2.99", mgmt,
                                               route_probe_out="192.0.2.99 dev ens33 src 192.0.2.10\n")
    assert ok_leak is False


def test_safe_memory_allocation_prevents_oom():
    mi = {"MemTotal": 64 * 1024**3, "MemAvailable": 60 * 1024**3}
    alloc, info = calculate_safe_memory_bytes(requested_pct=0.90, mem_info_map=mi, min_reserve_gb=4.0)
    # 15% of 64 GiB = 9.6 GiB reserved -> max safe <= 50.4 GiB
    assert alloc <= (60 - 9.6) * 1024**3 + (1024**2)
    assert 0 < info["coverage_pct"] < 100.0
    assert "reserved" in info["limitation"].lower()


def test_safety_monitor_blocks_missing_monitoring_and_aborts_on_thermal_or_ecc():
    prof, _, _ = load_profile("standard")
    mon = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0})

    ok_pre, msg_pre = mon.check_pre_test_monitoring(requires_thermal=True, telemetry_snapshot={"temperatures": []})
    assert ok_pre is False and "thermal monitoring" in msg_pre.lower()

    # Over hardware crit - margin (100 - 5 = 95)
    ok_t, msg_t = mon.check_live({"temperatures": [{"label": "Package id 0", "temp_c": 96.0, "crit_c": 100.0}]}, True)
    assert ok_t is False and "Critical thermal" in msg_t

    # New uncorrectable ECC
    ok_e, msg_e = mon.check_live({"temperatures": [{"label": "CPU", "temp_c": 50.0, "crit_c": 100.0}], "ecc_ue_total": 1}, True)
    assert ok_e is False and "Uncorrectable ECC" in msg_e

    # 3 consecutive monitoring failures abort
    assert mon.check_live(None, True)[0] is True
    assert mon.check_live(None, True)[0] is True
    ok_m, msg_m = mon.check_live(None, True)
    assert ok_m is False and "3 consecutive" in msg_m

