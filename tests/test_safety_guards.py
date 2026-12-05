"""Tests for storage safety, system disk protection, mgmt NIC protection, memory safety, and thermal guard."""
from __future__ import annotations

import os
import shutil
from pathlib import Path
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


def _build_r760_sysfs(tmp_path: Path) -> str:
    """Create a realistic sysfs block-device topology fixture (nvme0n1 LVM OS + sda/sdb data)."""
    sysfs = tmp_path / "sys"
    blk = sysfs / "class" / "block"
    devblk = sysfs / "dev" / "block"
    blk.mkdir(parents=True)
    devblk.mkdir(parents=True)

    # Whole disks
    for name, devno in [("nvme0n1", (259, 0)), ("sda", (8, 0)), ("sdb", (8, 16))]:
        d = blk / name
        d.mkdir(parents=True)
        (d / "slaves").mkdir()
        (d / "device").mkdir()
        (d / "device" / "model").write_text("NVMe SSD" if "nvme" in name else "PERC H965i Front")
        os.symlink(os.path.relpath(d, devblk), devblk / f"{devno[0]}:{devno[1]}")

    # Partitions under nvme0n1 and sda/sdb
    parts = [
        ("nvme0n1", "nvme0n1p1", (259, 1)),
        ("nvme0n1", "nvme0n1p2", (259, 2)),
        ("nvme0n1", "nvme0n1p3", (259, 3)),
        ("sda", "sda1", (8, 1)),
        ("sdb", "sdb1", (8, 17)),
    ]
    for parent, pname, devno in parts:
        p = blk / parent / pname
        p.mkdir(parents=True)
        (p / "partition").write_text("1\n")
        os.symlink(os.path.relpath(p, blk), blk / pname)
        os.symlink(os.path.relpath(p, devblk), devblk / f"{devno[0]}:{devno[1]}")

    # LVM DM device over nvme0n1p3
    dm = blk / "dm-0"
    (dm / "slaves").mkdir(parents=True)
    os.symlink(os.path.relpath(blk / "nvme0n1p3", dm / "slaves"), dm / "slaves" / "nvme0n1p3")
    os.symlink(os.path.relpath(dm, devblk), devblk / "253:0")
    return str(sysfs)


def _node_devno_map(nodes: dict[str, tuple[int, int]]):
    return lambda p: nodes.get(str(p))


def _inv_with_disks(sysfs_dir: str, degraded_vd: bool = False):
    blk = parse_lsblk(LSBLK_R760_JSON)
    mounts = (
        "/dev/mapper/ubuntu--vg-ubuntu--lv / ext4 rw 0 0\n"
        "/dev/nvme0n1p2 /boot ext4 rw 0 0\n"
        "/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n"
        "/dev/sda1 /mnt/fat_data ext4 rw 0 0\n"
    )
    dev_map = _node_devno_map({
        "/dev/mapper/ubuntu--vg-ubuntu--lv": (253, 0),
        "/dev/nvme0n1p1": (259, 1),
        "/dev/nvme0n1p2": (259, 2),
        "/dev/nvme0n1p3": (259, 3),
        "/dev/sda1": (8, 1),
        "/dev/sdb1": (8, 17),
    })
    path_map = _node_devno_map({
        "/": (253, 0),
        "/boot": (259, 2),
        "/boot/efi": (259, 1),
        "/mnt/fat_data": (8, 1),
    })
    sys_disks = identify_system_disks(
        blk, mounts, sysfs=sysfs_dir, swaps_text="", extra_paths=[],
        devno_of_path=path_map, devno_of_node=dev_map,
    )
    inv = {
        "storage": {
            "block_tree": blk["blockdevices"],
            "os_disks": [d for d in blk["blockdevices"] if d["type"] == "disk"],
            "system_disks": sorted(sys_disks),
            "virtual_disks": [{"dg_vd": "0/0", "state": "Dgrd" if degraded_vd else "Optl", "degraded": degraded_vd, "os_device": "/dev/sda"}],
            "physical_disks": [],
            "perccli_available": True,
        }
    }
    return inv, mounts, dev_map


def test_identify_system_disks_resolves_lvm_and_partitions(tmp_path):
    sysfs = _build_r760_sysfs(tmp_path)
    mounts = (
        "/dev/mapper/ubuntu--vg-ubuntu--lv / ext4 rw 0 0\n"
        "/dev/nvme0n1p2 /boot ext4 rw 0 0\n"
        "/dev/nvme0n1p1 /boot/efi vfat rw 0 0\n"
    )
    dev_map = _node_devno_map({
        "/dev/mapper/ubuntu--vg-ubuntu--lv": (253, 0),
        "/dev/nvme0n1p1": (259, 1),
        "/dev/nvme0n1p2": (259, 2),
    })
    sys_disks = identify_system_disks(
        None, mounts, sysfs=sysfs, swaps_text="", extra_paths=[],
        devno_of_path=_node_devno_map({"/": (253, 0), "/boot": (259, 2), "/boot/efi": (259, 1)}),
        devno_of_node=dev_map,
    )
    assert sys_disks == {"nvme0n1"}


def test_storage_guard_rejects_raw_device_unapproved_and_os_disk(tmp_path, monkeypatch):
    sysfs = _build_r760_sysfs(tmp_path)
    inv, mounts, dev_map = _inv_with_disks(sysfs)
    d = tmp_path / "scratch"
    d.mkdir()

    # 1. Raw block device rejected
    ok, msg, _ = validate_storage_target(
        "/dev/sda", ["/dev/sda"], inv, mounts_text=mounts, sysfs=sysfs, swaps_text="", protected_extra_paths=[],
    )
    assert ok is False and "Raw block device" in msg

    # 2. Unapproved directory rejected
    ok, msg, _ = validate_storage_target(
        d, [], inv, mounts_text=mounts, sysfs=sysfs, swaps_text="", protected_extra_paths=[],
    )
    assert ok is False and "approved" in msg.lower()

    # 3. Directory on OS disk rejected (uses DM over nvme0n1p3)
    os_mounts = f"/dev/mapper/ubuntu--vg-ubuntu--lv / ext4 rw 0 0\n/dev/nvme0n1p2 {tmp_path} ext4 rw 0 0\n"
    ok, msg, _ = validate_storage_target(
        d, [str(d)], inv, mounts_text=os_mounts, sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (259, 2) if str(p) == str(d) else (253, 0),
        devno_of_node=dev_map,
    )
    assert ok is False and "os/boot/system/evidence disk" in msg.lower()

    # 4. Degraded RAID rejected
    inv_deg, _, _ = _inv_with_disks(sysfs, degraded_vd=True)
    ok, msg, _ = validate_storage_target(
        d, [str(d)], inv_deg, mounts_text=f"{mounts}/dev/sda1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (8, 1) if str(p) == str(d) else (253, 0),
        devno_of_node=dev_map,
    )
    assert ok is False and "Dgrd" in msg

    # 5. Approved non-OS target with plenty of free space accepted
    monkeypatch.setattr(shutil, "disk_usage", lambda _: SimpleNamespace(total=100 * 1024**3, used=10 * 1024**3, free=90 * 1024**3))
    ok, msg, meta = validate_storage_target(
        d, [str(d)], inv, required_bytes=2 * 1024**3,
        mounts_text=f"{mounts}/dev/sda1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (8, 1) if str(p) == str(d) else (253, 0),
        devno_of_node=dev_map,
    )
    assert ok is True
    assert meta["backing_disks"] == ["sda"]

    # 6. Revalidation catches mount/device drift
    ok2, msg2, _ = validate_storage_target(
        d, [str(d)], inv, revalidate_meta={**meta, "real_device": "/dev/sdb1"},
        mounts_text=f"{mounts}/dev/sda1 {tmp_path} ext4 rw 0 0\n",
        sysfs=sysfs, swaps_text="", protected_extra_paths=[],
        devno_of_path=lambda p: (8, 1) if str(p) == str(d) else (253, 0),
        devno_of_node=dev_map,
    )
    assert ok2 is False and "changed before execution" in msg2


def test_management_nic_detection_and_route_protection():
    mgmt = detect_management_interfaces({}, env={}, ss_out="", addr_json=[], route_out="default via 192.0.2.1 dev ens33 proto dhcp\n")
    assert "ens33" in mgmt

    ok, msg = validate_network_route("ens33", "192.0.2.10", "198.51.100.2", mgmt, iface_addrs=["192.0.2.10"])
    assert ok is False and "management" in msg.lower()

    ok_good, _ = validate_network_route(
        "ens1f0", "198.51.100.1", "198.51.100.2", mgmt,
        route_probe_out="198.51.100.2 from 198.51.100.1 dev ens1f0 src 198.51.100.1\n",
        iface_addrs=["198.51.100.1"],
    )
    assert ok_good is True

    # Route resolving via management NIC instead of intended high-speed port rejected
    ok_leak, _ = validate_network_route(
        "ens1f0", "198.51.100.1", "192.0.2.99", mgmt,
        route_probe_out="192.0.2.99 dev ens33 src 192.0.2.10\n",
        iface_addrs=["198.51.100.1"],
    )
    assert ok_leak is False


def test_safe_memory_allocation_prevents_oom():
    mi = {"MemTotal": 64 * 1024**3, "MemAvailable": 60 * 1024**3}
    alloc, info = calculate_safe_memory_bytes(requested_pct=0.90, mem_info_map=mi, min_reserve_gb=4.0)
    # 15% of 64 GiB = 9.6 GiB reserved -> max safe <= 50.4 GiB
    assert alloc <= (60 - 9.6) * 1024**3 + (1024**2)
    assert 0 < info["coverage_pct"] < 100.0
    assert "reserved" in info["limitation"].lower()


def test_safety_monitor_blocks_missing_monitoring_and_aborts_on_thermal_or_ecc():
    import time as _t
    prof, _, _ = load_profile("standard")
    mon = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0})

    ok_pre, msg_pre = mon.check_pre_test_monitoring(requires_thermal=True, telemetry_snapshot={"temperatures": []})
    assert ok_pre is False and "thermal" in msg_pre.lower()

    # Over hardware crit - margin (100 - 5 = 95)
    ok_t, msg_t = mon.check_live({
        "temperatures": [{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 96.0, "crit_c": 100.0}],
        "mem_available_mb": 16000.0, "ecc_ue_total": 0, "mce_count": 0, "monotonic_s": _t.monotonic(),
    }, True)
    assert ok_t is False and "Critical thermal" in msg_t

    # New uncorrectable ECC
    ok_e, msg_e = mon.check_live({
        "temperatures": [{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 50.0, "crit_c": 100.0}],
        "mem_available_mb": 16000.0, "ecc_ue_total": 1, "mce_count": 0, "monotonic_s": _t.monotonic(),
    }, True)
    assert ok_e is False and "Uncorrectable ECC" in msg_e

    # 3 consecutive monitoring failures abort (tested cleanly on a dedicated monitor)
    mon2 = SafetyMonitor(prof, baseline_health={"ecc_ue_total": 0, "mce_count": 0})
    assert mon2.check_live(None, True)[0] is True
    assert mon2.check_live(None, True)[0] is True
    ok_m, msg_m = mon2.check_live(None, True)
    assert ok_m is False and "3 consecutive" in msg_m

