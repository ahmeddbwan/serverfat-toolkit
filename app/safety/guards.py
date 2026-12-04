"""Safety guards and live hardware abort monitor."""
from __future__ import annotations

import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any

from app import config
from app.util import capture, meminfo, read_text


def _parse_mounts(mounts_text: str) -> list[dict[str, str]]:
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


def _root_disk_for_node(name: str, flat: dict[str, dict[str, Any]]) -> set[str]:
    roots: set[str] = set()
    visited: set[str] = set()
    cur = name
    while cur and cur not in visited:
        visited.add(cur)
        node = flat.get(cur)
        if not node:
            break
        pk = node.get("pkname")
        if pk:
            cur = pk
        else:
            if node.get("type") == "disk":
                roots.add(cur)
            else:
                roots.add(cur)
            break
    # Fallback: strip partition suffix (sda1 -> sda, nvme0n1p1 -> nvme0n1)
    if not roots and name:
        base = re.sub(r"p?\d+$", "", name)
        roots.add(base or name)
    return roots


def identify_system_disks(lsblk_data: dict[str, Any], mounts_text: str) -> set[str]:
    """Trace /, /boot, /boot/efi, swap, live media, and evidence mounts back to root disks."""
    flat = lsblk_data.get("flat") or {}
    protected_mounts = {"/", "/boot", "/boot/efi", "/cdrom", "/isodevice", "/lib/live/mount"}
    protected_devs: set[str] = set()

    for m in _parse_mounts(mounts_text):
        mp = m["mountpoint"]
        if mp in protected_mounts or mp.startswith("/lib/live") or mp.startswith("/run/live"):
            if m["device"].startswith("/dev/"):
                protected_devs.add(m["device"])

    for line in read_text("/proc/swaps").splitlines()[1:]:
        parts = line.split()
        if parts and parts[0].startswith("/dev/"):
            protected_devs.add(parts[0])

    # Also match nodes inside lsblk that have protected mountpoints directly
    for name, node in flat.items():
        for mp in node.get("mountpoints") or []:
            if mp in protected_mounts or mp == "[SWAP]" or mp.startswith(("/lib/live", "/run/live")):
                protected_devs.add(node.get("path") or f"/dev/{name}")

    disks: set[str] = set()
    for dev_path in protected_devs:
        real = dev_path
        try:
            if os.path.exists(dev_path):
                real = os.path.realpath(dev_path)
        except OSError:
            pass
        bname = os.path.basename(real)
        if bname in flat:
            disks.update(_root_disk_for_node(bname, flat))
        else:
            # Handle /dev/mapper/ubuntu--vg-ubuntu--lv by checking flat matching or stripping
            matched = False
            for k, node in flat.items():
                if node.get("path") == dev_path or node.get("kname") == bname:
                    disks.update(_root_disk_for_node(k, flat))
                    matched = True
            if not matched:
                # Try resolving /sys/block/*/slaves for dm-* devices
                slaves_dir = Path(f"/sys/class/block/{bname}/slaves")
                if slaves_dir.is_dir():
                    for sl in slaves_dir.iterdir():
                        disks.update(_root_disk_for_node(sl.name, flat))
                else:
                    disks.add(re.sub(r"p?\d+$", "", bname))
    return disks


def _mount_info_for_path(target_path: Path, mounts_text: str) -> dict[str, str]:
    resolved = str(target_path.resolve())
    best = {"device": "", "mountpoint": "/", "fstype": ""}
    best_len = -1
    for m in _parse_mounts(mounts_text):
        mp = m["mountpoint"]
        if resolved == mp or mp == "/" or resolved.startswith(mp.rstrip("/") + "/"):
            if len(mp) > best_len:
                best_len = len(mp)
                best = m
    return best


def validate_storage_target(
    path: str | Path | None,
    approved_targets: list[str] | None,
    inventory: dict[str, Any],
    required_bytes: int = 0,
    policy: dict[str, Any] | None = None,
    revalidate_meta: dict[str, Any] | None = None,
    mounts_text: str | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Strict non-destructive storage target guard.

    Rejects raw block devices, unapproved paths, OS/boot/swap/live disks,
    evidence storage mounts, degraded RAID volumes, and low disk space.
    """
    if not path:
        return False, "No approved storage test directory configured.", {}

    raw_str = str(path).strip()
    if raw_str.startswith("/dev/"):
        return False, f"Raw block device '{raw_str}' is forbidden. Only approved mounted directories are permitted.", {}

    p = Path(raw_str)
    if p.exists():
        try:
            st = p.stat()
            if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
                return False, f"Block/character special path '{p}' is forbidden.", {}
        except OSError as exc:
            return False, f"Cannot stat target '{p}': {exc}", {}

    try:
        resolved = p.resolve()
    except OSError as exc:
        return False, f"Cannot resolve target '{p}': {exc}", {}

    # Check symlink to block device
    if resolved.exists() and stat.S_ISBLK(resolved.stat().st_mode):
        return False, f"Resolved target '{resolved}' is a block device (forbidden).", {}

    # Must be explicitly approved
    approved_resolved = {str(Path(a).resolve()) for a in (approved_targets or []) if a}
    if str(resolved) not in approved_resolved:
        return False, f"Storage target '{resolved}' has not been explicitly approved by the engineer.", {}

    if not resolved.is_dir():
        return False, f"Approved target '{resolved}' does not exist or is not a directory.", {}
    if not os.access(resolved, os.W_OK | os.R_OK):
        return False, f"Approved target '{resolved}' is not readable/writable.", {}

    mtxt = mounts_text if mounts_text is not None else read_text("/proc/mounts")
    mnt = _mount_info_for_path(resolved, mtxt)
    if not mnt["device"]:
        return False, f"Unable to determine underlying mount/device for '{resolved}'.", {}

    # Protect evidence directory
    try:
        ev_root = config.results_root().resolve()
        if resolved == ev_root or str(resolved).startswith(str(ev_root) + os.sep) or str(ev_root).startswith(str(resolved) + os.sep):
            return False, f"Target '{resolved}' overlaps ServerFAT evidence storage '{ev_root}'.", {}
    except OSError:
        pass

    # Trace backing disk
    storage = inventory.get("storage") or {}
    system_disks = set(storage.get("system_disks") or [])
    dev = mnt["device"]
    real_dev = os.path.realpath(dev) if os.path.exists(dev) else dev
    dev_base = os.path.basename(real_dev)
    flat_tree: dict[str, dict[str, Any]] = {}

    def _index_tree(nodes: list[dict[str, Any]], parent: str | None = None) -> None:
        for n in nodes:
            n_copy = dict(n)
            if not n_copy.get("pkname") and parent:
                n_copy["pkname"] = parent
            flat_tree[n_copy.get("name", "")] = n_copy
            _index_tree(n.get("children") or [], n.get("name"))

    _index_tree(storage.get("block_tree") or storage.get("os_disks") or [])
    backing_disks = _root_disk_for_node(dev_base, flat_tree) if dev_base in flat_tree else {re.sub(r"p?\d+$", "", dev_base)}

    if mnt["mountpoint"] in ("/", "/boot", "/boot/efi", "/cdrom") or (backing_disks & system_disks):
        return (
            False,
            f"Target '{resolved}' resides on protected OS/boot/system disk ({sorted(backing_disks & system_disks) or mnt['mountpoint']}).",
            {},
        )

    # Check RAID degraded/rebuilding state
    for vd in storage.get("virtual_disks") or []:
        if vd.get("degraded"):
            os_dev = vd.get("os_device") or ""
            if not os_dev or os.path.basename(os_dev) in backing_disks or dev == os_dev:
                return False, f"RAID virtual disk {vd.get('dg_vd')} is {vd.get('state')}; write/stress tests blocked.", {}
    for pd in storage.get("physical_disks") or []:
        if pd.get("rebuilding"):
            return False, f"Physical disk {pd.get('eid_slt')} is currently rebuilding ({pd.get('state')}); storage stress blocked.", {}

    # Space & reserve check
    pol = policy or {}
    min_gb = float(pol.get("min_free_disk_reserve_gb", 2.0))
    min_pct = float(pol.get("min_free_disk_reserve_pct", 10.0))
    du = shutil.disk_usage(resolved)
    reserve_bytes = max(int(min_gb * (1024 ** 3)), int(du.total * (min_pct / 100.0)))
    if du.free - required_bytes < reserve_bytes:
        return (
            False,
            f"Insufficient free space on '{resolved}': free={du.free / (1024**3):.2f} GiB, "
            f"required={required_bytes / (1024**3):.2f} GiB + reserve={reserve_bytes / (1024**3):.2f} GiB.",
            {},
        )

    meta = {
        "resolved_path": str(resolved),
        "mountpoint": mnt["mountpoint"],
        "device": dev,
        "real_device": real_dev,
        "fstype": mnt["fstype"],
        "backing_disks": sorted(backing_disks),
        "free_bytes": du.free,
        "total_bytes": du.total,
    }
    if revalidate_meta:
        for k in ("mountpoint", "real_device", "fstype"):
            if revalidate_meta.get(k) != meta.get(k):
                return False, f"Storage target changed before execution ({k}: {revalidate_meta.get(k)} -> {meta.get(k)}).", meta

    return True, "Approved non-OS storage target verified.", meta


def detect_management_interfaces(inventory: dict[str, Any], env: dict[str, str] | None = None,
                                 route_out: str | None = None) -> set[str]:
    """Identify network interfaces used by active SSH sessions or the default management route."""
    env = dict(os.environ) if env is None else env
    mgmt: set[str] = set()

    ssh_conn = env.get("SSH_CONNECTION") or env.get("SSH_CLIENT") or ""
    if ssh_conn:
        parts = ssh_conn.split()
        client_ip = parts[0] if parts else ""
        if client_ip:
            res = capture(["ip", "route", "get", client_ip], timeout=5)
            txt = res.stdout if res.ok else ""
            m = re.search(r"\bdev\s+(\S+)", txt)
            if m:
                mgmt.add(m.group(1))

    if route_out is None:
        r = capture(["ip", "route", "show", "default"], timeout=5)
        route_out = r.stdout if r.ok else ""
    for line in route_out.splitlines():
        m = re.search(r"\bdev\s+(\S+)", line)
        if m:
            mgmt.add(m.group(1))

    return mgmt


def validate_network_route(local_iface: str, local_ip: str | None, peer_ip: str,
                           mgmt_ifaces: set[str], route_probe_out: str | None = None) -> tuple[bool, str]:
    """Verify test traffic routes via intended physical port and NOT a management interface."""
    if not peer_ip:
        return False, "No network test peer IP configured."
    if not local_iface:
        return False, "No local network interface selected."
    if local_iface in mgmt_ifaces:
        return False, f"Interface '{local_iface}' is a protected management/SSH interface; select a dedicated test port."

    if route_probe_out is None:
        cmd = ["ip", "route", "get", peer_ip, "oif", local_iface]
        if local_ip:
            cmd = ["ip", "route", "get", peer_ip, "from", local_ip, "oif", local_iface]
        res = capture(cmd, timeout=5)
        if not res.ok:
            return False, f"No valid route to peer {peer_ip} via {local_iface}: {res.stderr.strip() or res.error}"
        route_probe_out = res.stdout

    m = re.search(r"\bdev\s+(\S+)", route_probe_out)
    routed_dev = m.group(1) if m else local_iface
    if routed_dev != local_iface:
        return False, f"Route to {peer_ip} resolves to '{routed_dev}' instead of selected '{local_iface}'."
    if routed_dev in mgmt_ifaces:
        return False, f"Route to {peer_ip} would traverse management interface '{routed_dev}'."
    return True, f"Verified route to {peer_ip} via {local_iface}"


def calculate_safe_memory_bytes(requested_pct: float = 0.75, mem_info_map: dict[str, int] | None = None,
                                min_reserve_gb: float = 4.0) -> tuple[int, dict[str, Any]]:
    """Calculate safe test memory allocation without risking OOM."""
    mi = mem_info_map if mem_info_map is not None else meminfo()
    total = int(mi.get("MemTotal", 0))
    avail = int(mi.get("MemAvailable", total))
    if total <= 0:
        return 0, {"error": "Unable to read MemTotal", "coverage_pct": 0.0}

    # On small hosts/VMs (<8 GiB), reserve max(1 GiB, 25%); on servers reserve max(min_reserve_gb, 15%)
    if total < 8 * (1024 ** 3):
        reserve = max(1 * (1024 ** 3), int(total * 0.25))
    else:
        reserve = max(int(min_reserve_gb * (1024 ** 3)), int(total * 0.15))

    max_safe = max(0, avail - reserve)
    desired = int(avail * max(0.05, min(requested_pct, 0.90)))
    alloc = min(desired, max_safe)
    alloc_mb = max(0, alloc // (1024 * 1024))
    alloc_bytes = alloc_mb * 1024 * 1024
    coverage_pct = round((alloc_bytes / total) * 100.0, 2) if total else 0.0
    limitation = (
        f"OS userspace memory testing allocates {alloc_mb} MiB ({coverage_pct}% of {total / (1024**3):.1f} GiB total); "
        f"{reserve / (1024**3):.1f} GiB reserved for OS/SSH/ServerFAT/monitoring."
    )
    return alloc_bytes, {
        "total_bytes": total,
        "available_bytes": avail,
        "reserved_bytes": reserve,
        "allocated_bytes": alloc_bytes,
        "allocated_mb": alloc_mb,
        "coverage_pct": coverage_pct,
        "limitation": limitation,
    }


class SafetyMonitor:
    """Evaluates pre-test monitoring requirements and live execution abort conditions."""

    def __init__(self, profile: dict[str, Any], baseline_health: dict[str, Any] | None = None):
        self.profile = profile
        self.policy = profile.get("safety_policies") or {}
        self.baseline = baseline_health or {}
        self._consecutive_mon_failures = 0

    def check_pre_test_monitoring(self, requires_thermal: bool, telemetry_snapshot: dict[str, Any] | None) -> tuple[bool, str]:
        if not requires_thermal:
            return True, ""
        require = bool(self.policy.get("require_thermal_monitoring", True))
        override = bool(self.policy.get("allow_reduced_monitoring_override", False))
        temps = (telemetry_snapshot or {}).get("temperatures") or []
        if temps:
            return True, ""
        if not require or override:
            return True, "WARNING: Thermal sensors unavailable; proceeding under explicit reduced-monitoring policy."
        return False, (
            "Required thermal monitoring is unavailable (no CPU/chassis temperature sensors readable). "
            "Stress test blocked by safety policy."
        )

    def check_live(self, telemetry: dict[str, Any] | None, requires_thermal: bool = False) -> tuple[bool, str]:
        """Return (safe_to_continue, abort_reason)."""
        if not telemetry:
            self._consecutive_mon_failures += 1
            if requires_thermal and self._consecutive_mon_failures >= 3:
                return False, "Required hardware telemetry failed 3 consecutive samples."
            return True, ""

        self._consecutive_mon_failures = 0
        margin = float(self.policy.get("cpu_temp_margin_below_crit_c", 5.0))
        fallback_cpu = float(self.policy.get("fallback_cpu_max_temp_c", 95.0))
        fallback_nvme = float(self.policy.get("fallback_nvme_max_temp_c", 75.0))

        for t in telemetry.get("temperatures") or []:
            val = t.get("temp_c")
            if val is None:
                continue
            label = str(t.get("label") or "")
            crit = t.get("crit_c")
            if crit is not None:
                limit = float(crit) - margin
                src = f"hardware crit {crit}C - {margin}C margin"
            elif "nvme" in label.lower() or "composite" in label.lower():
                limit = fallback_nvme
                src = f"documented NVMe limit {limit}C"
            else:
                limit = fallback_cpu
                src = f"documented fallback thermal limit {limit}C"
            if float(val) >= limit:
                return False, f"Critical thermal condition: {label} at {val}C >= {limit}C ({src})"

        # New uncorrectable ECC / MCE
        b_ue = self.baseline.get("ecc_ue_total")
        c_ue = telemetry.get("ecc_ue_total")
        if b_ue is not None and c_ue is not None:
            new_ue = c_ue - b_ue
            if new_ue > int(self.policy.get("max_new_uncorrectable_ecc", 0)):
                return False, f"Uncorrectable ECC errors detected during test (new={new_ue})"

        b_mce = self.baseline.get("mce_count")
        c_mce = telemetry.get("mce_count")
        if b_mce is not None and c_mce is not None:
            new_mce = c_mce - b_mce
            if new_mce > int(self.policy.get("max_new_mce", 0)):
                return False, f"Machine Check Exceptions detected during test (new={new_mce})"

        # Emergency low RAM (< 256 MiB available)
        avail_mb = telemetry.get("mem_available_mb")
        if avail_mb is not None and avail_mb < 256:
            return False, f"Unsafe memory exhaustion: only {avail_mb} MiB available"

        # Critical PSU / fan failure reported by Redfish/IPMI if present
        for psu in telemetry.get("failed_psus") or []:
            return False, f"Critical PSU failure reported: {psu}"

        return True, ""

