"""Kernel-backed block-device topology (sysfs) and protected-disk identification.

Design rules (SF-017):
  * Identity comes from kernel device numbers (major:minor via ``stat``) and the
    sysfs graph (``/sys/dev/block``, ``partition``, ``slaves``), never from
    stripping digits off device names and never from ``lsblk`` parent guesses.
  * Every parent is followed (LVM / Device Mapper / md RAID / multipath can have
    several backing devices).
  * If a device cannot be mapped to whole backing disks with confidence the
    result is ``ok=False`` and callers MUST block the storage workload.

All filesystem roots are injectable so the logic can be exercised against safe
fixture trees without touching real devices.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

SYSFS = "/sys"

# Filesystems that are not backed by one identifiable block device we can validate.
PSEUDO_FS = {
    "rootfs", "overlay", "tmpfs", "ramfs", "squashfs", "devtmpfs", "proc", "sysfs", "cgroup", "cgroup2",
    "devpts", "securityfs", "debugfs", "tracefs", "configfs", "fusectl", "mqueue", "hugetlbfs",
    "pstore", "bpf", "autofs", "binfmt_misc", "efivarfs", "nsfs", "rpc_pipefs", "fuse.lxcfs",
}
NETWORK_FS = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "ceph", "glusterfs", "lustre", "9p", "afs", "fuse.sshfs"}

# Hardware RAID controllers present virtual disks with these identifiers.
_HW_RAID_MARKERS = ("PERC", "MEGARAID", "LSI", "AVAGO", "BROADCOM", "SMART ARRAY", "ADAPTEC")

DevnoResolver = Callable[[str], "tuple[int, int] | None"]


@dataclass
class Topology:
    """Result of resolving one block device to its whole backing disks."""

    disks: set[str] = field(default_factory=set)
    visited: set[str] = field(default_factory=set)
    ok: bool = True
    reasons: list[str] = field(default_factory=list)
    unhealthy: list[str] = field(default_factory=list)      # degraded / resyncing md arrays
    hw_raid_disks: list[str] = field(default_factory=list)  # backing disks that are RAID controller VDs

    def fail(self, why: str) -> None:
        self.ok = False
        self.reasons.append(why)


def _read(path: str | Path) -> str:
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return ""


def default_devno(path: str) -> "tuple[int, int] | None":
    """(major, minor) of the filesystem containing ``path`` (``st_dev``)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return os.major(st.st_dev), os.minor(st.st_dev)


def node_devno(path: str) -> "tuple[int, int] | None":
    """(major, minor) of a block *device node* (``st_rdev``)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if not (st.st_mode & 0o170000) == 0o060000:
        return None
    return os.major(st.st_rdev), os.minor(st.st_rdev)


def block_name_from_devno(major: int, minor: int, sysfs: str = SYSFS) -> str | None:
    link = os.path.join(sysfs, "dev", "block", f"{major}:{minor}")
    if not os.path.exists(link):
        return None
    return os.path.basename(os.path.realpath(link))


def _resolve(name: str, sysfs: str, topo: Topology, depth: int) -> None:
    if depth > 16:
        topo.fail(f"{name}: block device stack deeper than 16 levels")
        return
    if name in topo.visited:
        return
    topo.visited.add(name)
    d = os.path.realpath(os.path.join(sysfs, "class", "block", name))
    if not os.path.isdir(d):
        topo.fail(f"{name}: no kernel sysfs entry")
        return

    # Partition -> parent whole disk
    if os.path.exists(os.path.join(d, "partition")):
        parent = os.path.basename(os.path.dirname(d))
        if not parent or parent == name:
            topo.fail(f"{name}: cannot determine partition parent")
            return
        _resolve(parent, sysfs, topo, depth + 1)
        return

    # md RAID health (degraded / resync / rebuild)
    md = os.path.join(d, "md")
    if os.path.isdir(md):
        degraded = _read(os.path.join(md, "degraded"))
        action = _read(os.path.join(md, "sync_action"))
        if degraded not in ("", "0"):
            topo.unhealthy.append(f"{name}: md array degraded={degraded}")
        if action not in ("", "idle", "frozen"):
            topo.unhealthy.append(f"{name}: md sync_action={action}")
        if degraded == "" and action == "":
            topo.fail(f"{name}: md health state unreadable")

    # Stacked device (device-mapper, md, multipath): follow EVERY slave
    slaves_dir = os.path.join(d, "slaves")
    slaves = sorted(os.listdir(slaves_dir)) if os.path.isdir(slaves_dir) else []
    if slaves:
        for s in slaves:
            _resolve(s, sysfs, topo, depth + 1)
        return
    if name.startswith("dm-") or os.path.isdir(os.path.join(d, "dm")) or os.path.isdir(md):
        topo.fail(f"{name}: stacked device without readable backing devices")
        return

    # Memory / file backed devices are not physical disks we can reason about
    if name.startswith(("loop", "ram", "zram", "nbd")):
        topo.fail(f"{name}: loop/RAM/network-backed block device cannot be validated as physical storage")
        return

    # Whole physical (or controller-virtual) disk
    topo.disks.add(name)
    vendor = _read(os.path.join(d, "device", "vendor")).upper()
    model = _read(os.path.join(d, "device", "model")).upper()
    ident = f"{vendor} {model}"
    if any(m in ident for m in _HW_RAID_MARKERS):
        topo.hw_raid_disks.append(name)


def resolve_backing_disks(name: str, sysfs: str = SYSFS) -> Topology:
    topo = Topology()
    _resolve(name, sysfs, topo, 0)
    if topo.ok and not topo.disks:
        topo.fail(f"{name}: no backing disk identified")
    return topo


def resolve_devno_to_disks(devno: "tuple[int, int] | None", sysfs: str = SYSFS) -> Topology:
    topo = Topology()
    if not devno or devno[0] == 0:
        topo.fail("anonymous or unknown device number (btrfs/zfs/network/virtual filesystem?)")
        return topo
    name = block_name_from_devno(devno[0], devno[1], sysfs)
    if not name:
        topo.fail(f"device {devno[0]}:{devno[1]} not present in sysfs")
        return topo
    return resolve_backing_disks(name, sysfs)


def resolve_mount_to_disks(
    mnt: dict[str, str],
    devno: "tuple[int, int] | None",
    sysfs: str = SYSFS,
    devno_of_node: DevnoResolver | None = None,
) -> Topology:
    """Resolve a mount entry to its backing whole disks, handling btrfs multi-device and dev-node fallbacks."""
    if devno and devno[0] != 0:
        return resolve_devno_to_disks(devno, sysfs)

    dev = mnt.get("device") or ""
    fs = mnt.get("fstype") or ""
    devno_of_node = devno_of_node or node_devno

    # Multi-device btrfs: inspect /sys/fs/btrfs/*/devices if available
    if fs == "btrfs" and dev.startswith("/dev/"):
        node_dn = devno_of_node(dev)
        btrfs_root = os.path.join(sysfs, "fs", "btrfs")
        if os.path.isdir(btrfs_root) and node_dn:
            node_name = block_name_from_devno(node_dn[0], node_dn[1], sysfs)
            for uuid_dir in sorted(os.listdir(btrfs_root)):
                devs_dir = os.path.join(btrfs_root, uuid_dir, "devices")
                if not os.path.isdir(devs_dir):
                    continue
                members = sorted(os.listdir(devs_dir))
                if node_name and node_name in members:
                    agg = Topology()
                    for mname in members:
                        sub = resolve_backing_disks(mname, sysfs)
                        agg.disks.update(sub.disks)
                        agg.unhealthy.extend(sub.unhealthy)
                        agg.hw_raid_disks.extend(sub.hw_raid_disks)
                        if not sub.ok:
                            agg.ok = False
                            agg.reasons.extend(sub.reasons)
                    if agg.ok and not agg.disks:
                        agg.fail(f"btrfs {dev}: no backing disk identified")
                    return agg

    if dev.startswith("/dev/"):
        node_dn = devno_of_node(dev)
        if node_dn and node_dn[0] != 0:
            return resolve_devno_to_disks(node_dn, sysfs)

    return resolve_devno_to_disks(devno, sysfs)


# --------------------------------------------------------------------------- mounts

def parse_mounts(mounts_text: str) -> list[dict[str, str]]:
    out = []
    for line in mounts_text.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            out.append({
                "device": parts[0],
                "mountpoint": parts[1].replace("\\040", " "),
                "fstype": parts[2],
            })
    return out


def mount_for_path(resolved: str, mounts_text: str) -> dict[str, str]:
    best = {"device": "", "mountpoint": "/", "fstype": ""}
    best_len = -1
    for m in parse_mounts(mounts_text):
        mp = m["mountpoint"]
        if resolved == mp or mp == "/" or resolved.startswith(mp.rstrip("/") + "/"):
            if len(mp) > best_len:
                best_len, best = len(mp), m
    return best


# ----------------------------------------------------------------- protected disks

@dataclass
class ProtectedDisks:
    disks: set[str] = field(default_factory=set)
    unresolved: list[str] = field(default_factory=list)   # protected things we could not map -> fail closed
    sources: dict[str, list[str]] = field(default_factory=dict)  # disk -> why protected

    def add(self, topo: Topology, why: str) -> None:
        for d in topo.disks:
            self.disks.add(d)
            self.sources.setdefault(d, []).append(why)
        if not topo.ok:
            self.unresolved.append(f"{why}: {'; '.join(topo.reasons)}")


PROTECTED_MOUNTS = ("/", "/boot", "/boot/efi", "/cdrom", "/isodevice", "/var", "/var/log", "/home", "/usr", "/opt")
PROTECTED_PREFIXES = ("/lib/live", "/run/live", "/run/initramfs", "/media/cdrom")


def identify_protected_disks(
    mounts_text: str,
    swaps_text: str = "",
    extra_paths: "list[str] | None" = None,
    sysfs: str = SYSFS,
    devno_of_path: DevnoResolver | None = None,
    devno_of_node: DevnoResolver | None = None,
) -> ProtectedDisks:
    """Disks that must never receive test I/O: OS, boot/EFI, live media, swap, evidence/state/toolkit."""
    devno_of_path = devno_of_path or default_devno
    devno_of_node = devno_of_node or node_devno
    prot = ProtectedDisks()

    # Keep the LAST (top-most) mount entry per mountpoint so stacked mounts (e.g. rootfs -> real root) resolve properly.
    top_mounts: dict[str, dict[str, str]] = {}
    for m in parse_mounts(mounts_text):
        mp = m["mountpoint"]
        if mp in PROTECTED_MOUNTS or mp.startswith(PROTECTED_PREFIXES):
            top_mounts[mp] = m

    for mp, m in top_mounts.items():
        fs = m["fstype"]
        if fs in PSEUDO_FS:
            continue  # memory-backed (live overlay, tmpfs, rootfs): not a disk; live *media* is a separate mount
        topo = resolve_mount_to_disks(m, devno_of_path(mp), sysfs, devno_of_node=devno_of_node)
        prot.add(topo, f"mount {mp} ({fs})")

    for line in swaps_text.splitlines()[1:]:
        parts = line.split()
        if not parts:
            continue
        path = parts[0]
        kind = parts[1] if len(parts) > 1 else "partition"
        if os.path.basename(path).startswith(("zram", "ram")):
            continue
        devno = devno_of_node(path) if kind == "partition" else devno_of_path(path)
        prot.add(resolve_devno_to_disks(devno, sysfs), f"swap {path}")

    for p in extra_paths or []:
        if not p:
            continue
        try:
            rp = os.path.realpath(p)
        except OSError:
            rp = p
        mnt = mount_for_path(rp, mounts_text)
        if mnt.get("fstype") in PSEUDO_FS:
            continue  # e.g. /run/serverfat on tmpfs or Live OS overlay: RAM-backed, no block disk
        topo = resolve_mount_to_disks(mnt, devno_of_path(p), sysfs, devno_of_node=devno_of_node)
        prot.add(topo, f"toolkit path {p}")
    return prot

