"""Safety guards: storage-target protection, management-network protection,
memory budgeting and the live hardware abort monitor.

Public API is kept stable (``validate_storage_target``, ``identify_system_disks``,
``detect_management_interfaces``, ``validate_network_route``,
``calculate_safe_memory_bytes``, ``SafetyMonitor``) while the internals are
fail-closed: anything that cannot be established with confidence blocks the
affected workload instead of being guessed.
"""
from __future__ import annotations

import copy
import json
import math
import os
import re
import shutil
import stat
import time
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from app import config
from app.safety import topology as topo_mod
from app.safety.topology import (  # noqa: F401  (re-exported)
    NETWORK_FS,
    PSEUDO_FS,
    ProtectedDisks,
    identify_protected_disks,
    mount_for_path,
    parse_mounts,
    resolve_devno_to_disks,
)
from app.util import capture, meminfo, now_iso, read_text

# ============================================================================ storage

_parse_mounts = parse_mounts
_mount_info_for_path = lambda target, mtxt: mount_for_path(str(Path(target).resolve()), mtxt)  # noqa: E731


def _protected_extra_paths() -> list[str]:
    paths = []
    for fn in (config.results_root, config.state_dir, config.toolkit_dir, config.runtime_dir):
        try:
            paths.append(str(fn()))
        except Exception:
            pass
    return paths


def identify_system_disks(lsblk_data: dict[str, Any] | None, mounts_text: str, *, sysfs: str = topo_mod.SYSFS,
                          swaps_text: str | None = None, extra_paths: list[str] | None = None,
                          devno_of_path: topo_mod.DevnoResolver | None = None,
                          devno_of_node: topo_mod.DevnoResolver | None = None) -> set[str]:
    """Whole disks backing /, /boot, EFI, live media, swap and ServerFAT evidence/state.

    ``lsblk_data`` is accepted for backward compatibility but is no longer trusted for ancestry.
    Use :func:`identify_protected_disks` to also obtain unresolved (fail-closed) items.
    """
    prot = identify_protected_disks(
        mounts_text,
        swaps_text if swaps_text is not None else read_text("/proc/swaps"),
        extra_paths if extra_paths is not None else _protected_extra_paths(),
        sysfs=sysfs, devno_of_path=devno_of_path, devno_of_node=devno_of_node,
    )
    return prot.disks


def _hw_raid_health_block(inv_storage: dict[str, Any], backing: set[str], hw_raid: list[str]) -> str | None:
    """Return a blocking reason if hardware-RAID health is bad or cannot be verified."""
    vds = inv_storage.get("virtual_disks") or []
    pds = inv_storage.get("physical_disks") or []
    ctrls = inv_storage.get("controllers") or []
    perc_ok = bool(inv_storage.get("perccli_available")) or bool(vds)
    if hw_raid and not perc_ok:
        return (f"Target is on controller-virtual disk(s) {sorted(hw_raid)} but controller/RAID health could not be "
                "verified (PERCCLI data unavailable); storage workload blocked.")
    for c in ctrls:
        st = str(c.get("overall_status") or "").strip().lower()
        if st and st not in ("ok", "optimal", "optl", "good", "healthy", "online", "ready", "normal"):
            return f"RAID controller {c.get('controller_id', '')} reports unhealthy status '{c.get('overall_status')}'; write/stress tests blocked."
    for vd in vds:
        if vd.get("degraded") or str(vd.get("state", "")).lower() in ("dgrd", "pdgd", "degraded", "partially degraded", "ofln", "offline"):
            os_dev = os.path.basename(str(vd.get("os_device") or ""))
            if not os_dev or os_dev in backing or not hw_raid:
                return f"RAID virtual disk {vd.get('dg_vd')} is {vd.get('state')}; write/stress tests blocked."
    for pd in pds:
        if pd.get("rebuilding") or str(pd.get("state", "")).lower() in ("rbld", "rebuild", "rebuilding", "copyback"):
            return f"Physical disk {pd.get('eid_slt')} is currently rebuilding ({pd.get('state')}); storage stress blocked."
    return None


def validate_storage_target(
    path: str | Path | None,
    approved_targets: list[str] | None,
    inventory: dict[str, Any],
    required_bytes: int = 0,
    policy: dict[str, Any] | None = None,
    revalidate_meta: dict[str, Any] | None = None,
    mounts_text: str | None = None,
    *,
    sysfs: str = topo_mod.SYSFS,
    swaps_text: str | None = None,
    devno_of_path: topo_mod.DevnoResolver | None = None,
    devno_of_node: topo_mod.DevnoResolver | None = None,
    protected_extra_paths: list[str] | None = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Strict, fail-closed, non-destructive storage target guard.

    A target is accepted only when ALL hold: explicitly approved real directory (no symlink
    components), on a local filesystem whose kernel device number maps through sysfs to whole
    backing disks, none of which back the OS/boot/EFI/live-media/swap/evidence/state/toolkit
    locations, with healthy md/hardware RAID, and enough free capacity above the safety reserve.
    """
    devno_of_path = devno_of_path or topo_mod.default_devno
    pol = policy or {}
    if not path:
        return False, "No approved storage test directory configured.", {}

    raw_str = str(path).strip()
    if raw_str.startswith("/dev/"):
        return False, f"Raw block device '{raw_str}' is forbidden. Only approved mounted directories are permitted.", {}
    if not os.path.isabs(raw_str):
        return False, f"Storage target '{raw_str}' must be an absolute path.", {}

    p = Path(raw_str)
    try:
        if p.exists():
            st0 = p.stat()
            if stat.S_ISBLK(st0.st_mode) or stat.S_ISCHR(st0.st_mode):
                return False, f"Block/character special path '{p}' is forbidden.", {}
        resolved = Path(os.path.realpath(raw_str))
    except OSError as exc:
        return False, f"Cannot resolve target '{p}': {exc}", {}

    if os.path.abspath(raw_str) != str(resolved):
        return False, (f"Storage target '{raw_str}' contains a symbolic link (resolves to '{resolved}'); "
                       "approve the real directory path instead."), {}

    approved = {os.path.realpath(a) for a in (approved_targets or []) if a}
    if str(resolved) not in approved:
        return False, f"Storage target '{resolved}' has not been explicitly approved by the engineer.", {}

    if not resolved.is_dir():
        return False, f"Approved target '{resolved}' does not exist or is not a directory.", {}
    if not os.access(resolved, os.W_OK | os.R_OK | os.X_OK):
        return False, f"Approved target '{resolved}' is not readable/writable.", {}

    mtxt = mounts_text if mounts_text is not None else read_text("/proc/mounts")
    mnt = mount_for_path(str(resolved), mtxt)
    fstype = mnt.get("fstype", "")
    if not mnt.get("device") and not mnt.get("fstype"):
        return False, f"Unable to determine underlying mount/device for '{resolved}'.", {}
    if fstype in PSEUDO_FS or fstype in NETWORK_FS or fstype.startswith("fuse"):
        return False, f"Target '{resolved}' is on a {fstype} filesystem (memory/network/virtual); not a validated local disk.", {}

    # Evidence / state / toolkit overlap by path (disk overlap is checked below)
    protected_paths = protected_extra_paths if protected_extra_paths is not None else _protected_extra_paths()
    for ep in protected_paths:
        try:
            er = os.path.realpath(ep)
        except OSError:
            continue
        if resolved == Path(er) or str(resolved).startswith(er + os.sep) or er.startswith(str(resolved) + os.sep):
            return False, f"Target '{resolved}' overlaps ServerFAT evidence/state/toolkit storage '{er}'.", {}

    # Kernel-backed identity of the target filesystem
    dev_no = devno_of_path(str(resolved))
    topo = topo_mod.resolve_mount_to_disks(mnt, dev_no, sysfs, devno_of_node=devno_of_node)
    if not topo.ok:
        return False, (f"Backing-device identity for '{resolved}' cannot be established confidently "
                       f"({'; '.join(topo.reasons)}); storage workload blocked."), {}
    backing = set(topo.disks)
    if topo.unhealthy:
        return False, f"Backing md RAID unhealthy ({'; '.join(topo.unhealthy)}); storage workload blocked.", {}

    prot = identify_protected_disks(
        mtxt, swaps_text if swaps_text is not None else read_text("/proc/swaps"), protected_paths,
        sysfs=sysfs, devno_of_path=devno_of_path, devno_of_node=devno_of_node,
    )
    if prot.unresolved:
        return False, ("Cannot confirm which disks hold the OS/boot/evidence/swap locations "
                       f"({'; '.join(prot.unresolved[:3])}); storage workload blocked."), {}
    storage = inventory.get("storage") or {}
    inv_system = set(storage.get("system_disks") or [])
    hit = backing & (prot.disks | inv_system)
    if hit:
        why = "; ".join(f"{d}: {', '.join(prot.sources.get(d, ['inventory system disk']))}" for d in sorted(hit))
        return False, f"Target '{resolved}' resides on protected OS/boot/system/evidence disk(s) ({why}).", {}
    if mnt["mountpoint"] in ("/", "/boot", "/boot/efi", "/cdrom"):
        return False, f"Target '{resolved}' is on protected mount {mnt['mountpoint']}.", {}

    # RAID / controller health
    raid_msg = _hw_raid_health_block(storage, backing, topo.hw_raid_disks)
    if raid_msg and not pol.get("allow_unverified_raid_health_override_for_tests_only"):
        return False, raid_msg, {}

    # Space & reserves (prevent uncontrolled filling)
    min_gb = float(pol.get("min_free_disk_reserve_gb", 2.0))
    min_pct = float(pol.get("min_free_disk_reserve_pct", 10.0))
    max_frac = float(pol.get("max_storage_test_fraction_of_free", 0.5))
    du = shutil.disk_usage(resolved)
    reserve_bytes = max(int(min_gb * (1024 ** 3)), int(du.total * (min_pct / 100.0)))
    if du.free - required_bytes < reserve_bytes:
        return False, (f"Insufficient free space on '{resolved}': free={du.free / (1024**3):.2f} GiB, "
                       f"required={required_bytes / (1024**3):.2f} GiB + reserve={reserve_bytes / (1024**3):.2f} GiB."), {}
    if required_bytes > du.free * max_frac:
        return False, (f"Requested test size {required_bytes / (1024**3):.2f} GiB exceeds {int(max_frac * 100)}% of free space "
                       f"({du.free / (1024**3):.2f} GiB); reduce the dataset size."), {}

    try:
        dir_ino = os.stat(resolved).st_ino
    except OSError:
        dir_ino = None
    meta = {
        "resolved_path": str(resolved),
        "mountpoint": mnt["mountpoint"],
        "device": mnt["device"],
        "real_device": os.path.realpath(mnt["device"]) if mnt["device"].startswith("/") and os.path.exists(mnt["device"]) else mnt["device"],
        "fstype": fstype,
        "devno": list(dev_no) if dev_no else None,
        "backing_disks": sorted(backing),
        "hw_raid_disks": sorted(topo.hw_raid_disks),
        "dir_inode": dir_ino,
        "free_bytes": du.free,
        "total_bytes": du.total,
    }
    if revalidate_meta:
        for k in ("mountpoint", "fstype", "devno", "backing_disks", "dir_inode"):
            if k in revalidate_meta and revalidate_meta.get(k) != meta.get(k):
                return False, f"Storage target changed before execution ({k}: {revalidate_meta.get(k)} -> {meta.get(k)}).", meta
        if "real_device" in revalidate_meta and revalidate_meta["real_device"] != meta["real_device"]:
            return False, f"Storage target changed before execution (real_device: {revalidate_meta['real_device']} -> {meta['real_device']}).", meta
    return True, "Approved non-OS storage target verified.", meta


# ============================================================================ network

def _ip_json(args: list[str]) -> Any:
    r = capture(["ip", "-j", *args], timeout=5)
    if not r.ok or not r.stdout.strip():
        return None
    try:
        return json.loads(r.stdout)
    except ValueError:
        return None


def _strip_addr(host: str) -> str:
    """Normalise a host string from ``ss``: drop brackets, IPv6 zone and IPv4-mapped prefix."""
    host = host.strip().strip("[]").split("%", 1)[0]
    if host.lower().startswith("::ffff:") and "." in host:
        host = host[7:]
    return host


def _owner_ifaces(addr_json: list[dict[str, Any]] | None, ip: str) -> set[str]:
    out: set[str] = set()
    for itf in addr_json or []:
        for ai in itf.get("addr_info") or []:
            if ai.get("local") == ip:
                out.add(itf.get("ifname", ""))
    out.discard("")
    return out


def parse_ssh_connections(ss_out: str, ssh_ports: set[str] | None = None) -> list[tuple[str, str]]:
    """(local_ip, peer_ip) for established sshd connections from ``ss -H -tnp state established`` output."""
    conns: list[tuple[str, str]] = []
    fallback: list[tuple[str, str]] = []
    ports = ssh_ports or {"22"}
    for line in ss_out.splitlines():
        cols = line.split()
        addrs = [c for c in cols if re.match(r"^\[?[0-9a-fA-F:.%\w]+\]?:\d+$", c)]
        if len(addrs) < 2:
            continue
        local, peer = addrs[0], addrs[1]
        lhost, lport = local.rsplit(":", 1)
        phost, _ = peer.rsplit(":", 1)
        pair = (_strip_addr(lhost), _strip_addr(phost))
        if "sshd" in line:
            conns.append(pair)
        elif lport in ports:
            fallback.append(pair)
    return conns or fallback


def _expand_stack(ifaces: set[str], sysfs_net: str) -> dict[str, list[str]]:
    """Add bond/bridge/VLAN lower and upper devices so physical ports under a logical management NIC are protected."""
    reasons: dict[str, list[str]] = {}
    work = list(ifaces)
    seen = set(ifaces)
    while work:
        cur = work.pop()
        base = os.path.join(sysfs_net, cur)
        if not os.path.isdir(base):
            continue
        for entry in os.listdir(base):
            if entry.startswith(("lower_", "upper_")):
                other = entry.split("_", 1)[1]
                reasons.setdefault(other, []).append(f"{entry.split('_')[0]} device of {cur}")
                if other not in seen:
                    seen.add(other)
                    work.append(other)
        for sub in ("bonding/slaves", "bridge/brif"):
            fp = os.path.join(base, sub)
            if os.path.isdir(fp):
                for o in os.listdir(fp):
                    reasons.setdefault(o, []).append(f"member of {cur}")
                    if o not in seen:
                        seen.add(o)
                        work.append(o)
            elif sub == "bonding/slaves" and os.path.isfile(os.path.join(base, "bonding", "slaves")):
                for o in read_text(os.path.join(base, "bonding", "slaves")).split():
                    reasons.setdefault(o, []).append(f"bond member of {cur}")
                    if o not in seen:
                        seen.add(o)
                        work.append(o)
        master = os.path.join(base, "master")
        if os.path.islink(master):
            m = os.path.basename(os.path.realpath(master))
            reasons.setdefault(m, []).append(f"master of {cur}")
            if m not in seen:
                seen.add(m)
                work.append(m)
    return reasons


def detect_management_details(
    inventory: dict[str, Any] | None = None,
    env: dict[str, str] | None = None,
    route_out: str | None = None,
    *,
    ss_out: str | None = None,
    addr_json: list[dict[str, Any]] | None = None,
    route_json: list[dict[str, Any]] | None = None,
    sysfs_net: str = "/sys/class/net",
    snapshot: list[str] | None = None,
    route_get: Callable[[str, str | None], str] | None = None,
) -> dict[str, list[str]]:
    """Management/protected interfaces -> reasons. Combines every available signal:

    active sshd connections (local address owner + route to client), SSH_* env, default routes in
    EVERY routing table for IPv4 and IPv6 (policy routing), bond/bridge/VLAN stack expansion, and a
    preserved snapshot taken before systemd detachment.
    """
    env = dict(os.environ) if env is None else env
    why: dict[str, list[str]] = {}

    def add(i: str, reason: str) -> None:
        if i:
            why.setdefault(i, []).append(reason)

    if addr_json is None:
        addr_json = _ip_json(["addr", "show"]) or []
    if ss_out is None:
        r = capture(["ss", "-H", "-t", "-n", "-p", "state", "established"], timeout=5)
        ss_out = r.stdout if r.ok else ""

    def _route_dev(dst: str, src: str | None) -> str | None:
        if route_get is not None:
            txt = route_get(dst, src)
        else:
            cmd = ["ip", "route", "get", dst] + (["from", src] if src else [])
            res = capture(cmd, timeout=5)
            txt = res.stdout if res.ok else ""
        m = re.search(r"\bdev\s+(\S+)", txt or "")
        return m.group(1) if m else None

    ssh_conn = env.get("SSH_CONNECTION") or env.get("SSH_CLIENT") or ""
    ssh_ports = {"22"}
    if ssh_conn:
        cparts = ssh_conn.split()
        if len(cparts) >= 4 and cparts[3].isdigit():
            ssh_ports.add(cparts[3])

    for local_ip, peer_ip in parse_ssh_connections(ss_out, ssh_ports=ssh_ports):
        for i in _owner_ifaces(addr_json, local_ip):
            add(i, f"active SSH session local address {local_ip}")
        d = _route_dev(peer_ip, local_ip)
        if d:
            add(d, f"route to active SSH client {peer_ip}")

    if ssh_conn:
        parts = ssh_conn.split()
        if len(parts) >= 3:
            for i in _owner_ifaces(addr_json, parts[2]):
                add(i, "SSH_CONNECTION server address")
        if parts:
            d = _route_dev(parts[0], parts[2] if len(parts) >= 3 else None)
            if d:
                add(d, "route to SSH_CONNECTION client")

    # Default routes in every table / both families (policy routing & multiple management paths)
    if route_out is not None:
        for line in route_out.splitlines():
            m = re.search(r"\bdev\s+(\S+)", line)
            if m and (line.startswith("default") or " default " in line or not line.strip().startswith(("local", "broadcast"))):
                add(m.group(1), "default route")
    else:
        rj = route_json
        if rj is None:
            rj = []
            for fam in (["-4"], ["-6"]):
                rj += _ip_json([*fam, "route", "show", "table", "all"]) or []
        for r_ in rj:
            if r_.get("dst") == "default" and r_.get("dev") and r_.get("type", "unicast") == "unicast":
                add(r_["dev"], f"default route (table {r_.get('table', 'main')})")
            for nh in r_.get("nexthops") or []:
                if r_.get("dst") == "default" and nh.get("dev"):
                    add(nh["dev"], f"default multipath route (table {r_.get('table', 'main')})")

    for s in (snapshot or []):
        add(s, "management interface snapshot preserved before detach")
    for s in ((inventory or {}).get("network") or {}).get("management_interfaces") or []:
        add(s, "inventory management interface")

    for other, rs in _expand_stack(set(why), sysfs_net).items():
        for rsn in rs:
            add(other, f"stack: {rsn}")
    return why


def detect_management_interfaces(inventory: dict[str, Any] | None = None, env: dict[str, str] | None = None,
                                 route_out: str | None = None, **kw: Any) -> set[str]:
    """Set of interfaces that must not carry test traffic (see :func:`detect_management_details`)."""
    return set(detect_management_details(inventory, env, route_out, **kw))


def management_interfaces_for_run(inventory: dict[str, Any] | None, run_config: dict[str, Any] | None) -> set[str]:
    """Live detection UNION the snapshot taken at run creation (detached workers have no SSH environment)."""
    snap = list((run_config or {}).get("management_interfaces_snapshot") or [])
    return detect_management_interfaces(inventory, snapshot=snap)


def validate_network_route(local_iface: str, local_ip: str | None, peer_ip: str,
                           mgmt_ifaces: set[str], route_probe_out: str | None = None, *,
                           iface_addrs: list[str] | None = None) -> tuple[bool, str]:
    """Verify test traffic will use the explicitly selected, non-management interface.

    Requirements: explicit interface + explicit source address owned by that interface; the *natural*
    kernel route for (source, peer) must leave via that interface (a forced ``oif`` lookup proves
    nothing about real traffic).  The test tool must additionally bind with SO_BINDTODEVICE and the
    result is verified from the tool's own report (see ``verify_traffic_binding``).
    """
    if not peer_ip:
        return False, "No network test peer IP configured."
    if not local_iface:
        return False, "No local network interface explicitly selected."
    if local_iface in mgmt_ifaces:
        return False, f"Interface '{local_iface}' is a protected management/SSH interface; select a dedicated test port."
    if not local_ip:
        return False, f"No source IP address selected on '{local_iface}'; an explicit source address is required."

    if iface_addrs is None:
        aj = _ip_json(["addr", "show", "dev", local_iface]) or []
        iface_addrs = [ai.get("local") for itf in aj for ai in itf.get("addr_info") or []]
    if local_ip not in (iface_addrs or []):
        return False, f"Source address {local_ip} is not configured on '{local_iface}'."

    if route_probe_out is None:
        fam = ["-6"] if ":" in peer_ip else []
        res = capture(["ip", *fam, "route", "get", peer_ip, "from", local_ip], timeout=5)
        if not res.ok:
            return False, f"No valid route from {local_ip} to peer {peer_ip}: {res.stderr.strip() or res.error}"
        route_probe_out = res.stdout

    m = re.search(r"\bdev\s+(\S+)", route_probe_out)
    if not m:
        return False, f"Cannot determine egress interface for {peer_ip} from route lookup."
    routed_dev = m.group(1)
    if routed_dev in mgmt_ifaces:
        return False, f"Route to {peer_ip} would traverse management interface '{routed_dev}'."
    if routed_dev != local_iface:
        return False, f"Route to {peer_ip} resolves to '{routed_dev}' instead of selected '{local_iface}'."
    m_src = re.search(r"\bsrc\s+(\S+)", route_probe_out)
    if m_src and m_src.group(1) != local_ip:
        return False, f"Route source address '{m_src.group(1)}' does not match selected source '{local_ip}'."
    return True, f"Verified natural route to {peer_ip} from {local_ip} via {local_iface}"


def verify_traffic_binding(iperf_json_text: str, expected_src_ip: str | None) -> tuple[bool, str]:
    """Post-run proof from the tool's own report: connections used the intended local address."""
    try:
        d = json.loads(iperf_json_text)
    except ValueError:
        return False, "iperf3 JSON unavailable; interface binding could not be verified."
    conns = ((d.get("start") or {}).get("connected")) or []
    if not conns:
        return False, "iperf3 reported no connected streams; interface binding could not be verified."
    if not expected_src_ip:
        return False, "No expected source address recorded."
    bad = sorted({c.get("local_host") for c in conns if c.get("local_host") != expected_src_ip})
    if bad:
        return False, f"iperf3 used local address(es) {bad} instead of {expected_src_ip}."
    return True, f"All {len(conns)} stream(s) used source address {expected_src_ip}."


# ============================================================================ memory

def _cgroup_headroom_bytes() -> int | None:
    """Remaining memory under our cgroup limit, if one is set."""
    try:
        rel = ""
        for line in read_text("/proc/self/cgroup").splitlines():
            if line.startswith("0::"):
                rel = line[3:].strip()
        base = Path("/sys/fs/cgroup") / rel.lstrip("/")
        mx = read_text(base / "memory.max").strip()
        if not mx or mx == "max":
            return None
        cur = int(read_text(base / "memory.current").strip() or 0)
        return max(0, int(mx) - cur)
    except (OSError, ValueError):
        return None


def numa_node_available_bytes(node: int | str, sysfs_node: str = "/sys/devices/system/node") -> int | None:
    txt = read_text(Path(sysfs_node) / f"node{node}" / "meminfo")
    for line in txt.splitlines():
        m = re.search(r"MemFree:\s+(\d+)\s*kB", line)
        if m:
            return int(m.group(1)) * 1024
    return None


class InsufficientMemory(RuntimeError):
    pass


def _coerce_nonneg_int(v: Any) -> int | None:
    if v is None or isinstance(v, bool):
        return None
    try:
        iv = int(v)
    except (TypeError, ValueError):
        return None
    return iv if iv >= 0 else None


def calculate_safe_memory_bytes(requested_pct: float = 0.75, mem_info_map: dict[str, int] | None = None,
                                min_reserve_gb: float = 4.0, *, requested_bytes: int | None = None,
                                numa_available_bytes: int | None = None, cgroup_headroom_bytes: int | None = None,
                                extra_reserve_bytes: int = 0, software_validation: bool = False,
                                live_os: bool = False) -> tuple[int, dict[str, Any]]:
    """Safe test-memory budget (bytes) and a full accounting dict.

    Budget = min(request, MemAvailable - reserve, NUMA-local free, cgroup headroom).  The reserve covers
    the OS, SSH/management services, the telemetry monitor and allocator overhead (>= min_reserve_gb,
    15 % of installed RAM, +512 MiB service allowance, and 25 % of RAM on live/VM small hosts).
    """
    mi = mem_info_map if isinstance(mem_info_map, dict) else meminfo()
    total = _coerce_nonneg_int(mi.get("MemTotal")) or 0
    avail = _coerce_nonneg_int(mi.get("MemAvailable"))
    if total <= 0 or avail is None:
        err = "Unable to read MemTotal" if total <= 0 else "Unable to read MemAvailable"
        return 0, {
            "error": err,
            "total_bytes": total,
            "available_bytes": 0,
            "reserved_bytes": 0,
            "requested_bytes": requested_bytes,
            "effective_requested_bytes": requested_bytes,
            "allocated_bytes": 0,
            "allocated_mb": 0,
            "coverage_pct": 0.0,
            "limiting_factor": "telemetry_unavailable",
            "limits": {},
            "limitation": f"{err}; memory workloads blocked.",
        }
    gib = 1024 ** 3
    if total < 8 * gib:
        reserve = max(1 * gib, int(total * 0.25))
    else:
        reserve = max(int(min_reserve_gb * gib), int(total * 0.15))
    reserve += 512 * 1024 * 1024 + int(extra_reserve_bytes)
    if live_os:
        reserve = max(reserve, int(total * 0.25))

    max_safe = max(0, avail - reserve)
    limits: dict[str, int] = {"available_minus_reserve": max_safe}
    if requested_bytes is not None:
        desired = max(0, int(requested_bytes))
        limits["requested_bytes"] = desired
    else:
        pct_val = 0.50 if requested_pct is None else float(requested_pct)
        desired = int(avail * max(0.01, min(pct_val, 0.90)))
        limits["requested_pct_of_available"] = desired
    if numa_available_bytes is not None:
        limits["numa_local_free"] = max(0, int(numa_available_bytes) - reserve // 4)
    ch = cgroup_headroom_bytes if cgroup_headroom_bytes is not None else _cgroup_headroom_bytes()
    if ch is not None:
        limits["cgroup_headroom"] = max(0, int(ch) - 512 * 1024 * 1024)
    alloc = min(limits.values())
    limiting = min(limits, key=lambda k: limits[k])
    alloc_mb = max(0, alloc // (1024 * 1024))
    alloc_bytes = alloc_mb * 1024 * 1024
    coverage_pct = round((alloc_bytes / total) * 100.0, 2) if total else 0.0
    limitation = (
        f"OS userspace memory testing plans {alloc_mb} MiB ({coverage_pct}% of {total / gib:.1f} GiB installed; "
        f"limited by {limiting}); {reserve / gib:.1f} GiB reserved for OS/SSH/ServerFAT/monitoring. "
        "Userspace testing can never cover kernel-reserved or firmware-reserved RAM."
    )
    return alloc_bytes, {
        "total_bytes": total,
        "available_bytes": avail,
        "reserved_bytes": reserve,
        "requested_bytes": requested_bytes,
        "effective_requested_bytes": desired,
        "allocated_bytes": alloc_bytes,
        "allocated_mb": alloc_mb,
        "coverage_pct": coverage_pct,
        "limiting_factor": limiting,
        "limits": limits,
        "limitation": limitation,
    }


def allocate_workers(budget_bytes: int, desired_workers: int, min_per_worker_bytes: int = 32 * 1024 * 1024,
                     overhead_factor: float = 1.05) -> tuple[int, int]:
    """Split ``budget_bytes`` over workers so sum(allocations) * overhead <= budget.

    Never inflates a worker above the budget share: when the share is below the per-worker minimum, workers
    are REDUCED; if even one worker cannot be satisfied the workload is blocked (InsufficientMemory).
    """
    workers = max(1, int(desired_workers))
    usable = int(budget_bytes / overhead_factor)
    while workers >= 1:
        per = (usable // workers) // (1024 * 1024) * (1024 * 1024)
        if per >= min_per_worker_bytes:
            return workers, per
        workers -= 1
    raise InsufficientMemory(
        f"Safe memory budget {budget_bytes // (1024 * 1024)} MiB cannot satisfy the minimum "
        f"{min_per_worker_bytes // (1024 * 1024)} MiB per worker; workload blocked."
    )


def memory_coverage_report(
    total_bytes: int,
    requested_bytes: int | None,
    actual_bytes: int | None,
    locked_bytes: int | None,
    tested_bytes: int | None,
    *,
    os_visible_bytes: int | None = None,
    available_bytes: int | None = None,
    reserved_bytes: int | None = None,
    approved_safe_bytes: int | None = None,
    installed_source: str = "unknown",
    passes_requested: int | None = None,
    passes_completed: int | None = None,
) -> dict[str, Any]:
    """Distinguish installed, OS-visible, available, reserved, requested, safe-approved, locked, and tested RAM."""
    mib = 1024 * 1024

    def m(v: int | None) -> float | None:
        return None if v is None else round(v / mib, 1)

    os_vis = int(os_visible_bytes) if os_visible_bytes is not None else int(total_bytes)
    alloc_pct_inst = round(100.0 * actual_bytes / total_bytes, 2) if actual_bytes is not None and total_bytes else None
    alloc_pct_os = round(100.0 * actual_bytes / os_vis, 2) if actual_bytes is not None and os_vis else None
    pct_inst = round(100.0 * tested_bytes / total_bytes, 2) if tested_bytes is not None and total_bytes else None
    pct_os = round(100.0 * tested_bytes / os_vis, 2) if tested_bytes is not None and os_vis else None
    return {
        "installed_mib": m(total_bytes),
        "physically_installed_mib": m(total_bytes),
        "installed_source": installed_source,
        "os_visible_mib": m(os_vis),
        "available_at_start_mib": m(available_bytes),
        "reserved_mib": m(reserved_bytes),
        "requested_mib": m(requested_bytes),
        "approved_safe_mib": m(approved_safe_bytes),
        "actual_allocated_mib": m(actual_bytes),
        "locked_mib": m(locked_bytes),
        "tested_mib": m(tested_bytes),
        "passes_requested": passes_requested,
        "passes_completed": passes_completed,
        "allocated_pct_of_installed": alloc_pct_inst,
        "allocated_pct_of_os_visible": alloc_pct_os,
        "tested_pct_of_installed": pct_inst,
        "tested_pct_of_os_visible": pct_os,
        "note": (
            "Userspace memory tests exclude firmware/kernel-reserved RAM; "
            "coverage is reported against both physically installed and OS-visible capacity and is never 100% physical RAM."
        ),
    }


# ============================================================================ thermal / telemetry

MAX_PLAUSIBLE_TEMP_C = 150.0
MIN_PLAUSIBLE_TEMP_C = -40.0


def valid_temp(v: Any) -> float | None:
    """A reading is valid only if it is a real, finite, physically plausible number."""
    if v is None or isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(f) or f < MIN_PLAUSIBLE_TEMP_C or f > MAX_PLAUSIBLE_TEMP_C:
        return None
    return f


def classify_sensor(chip: str | None, label: str | None) -> str:
    c, l = (chip or "").lower(), (label or "").lower()
    if "nvme" in c or "composite" in l:
        return "storage_nvme"
    if c.startswith("drivetemp") or "hdd" in l or "ssd" in l:
        return "storage_drive"
    if any(k in c for k in ("jc42", "spd5118", "ddr", "dimm")) or "dimm" in l or "memory" in l:
        return "dimm"
    if c.startswith(("coretemp", "k10temp", "zenpower")):
        return "cpu_core" if re.search(r"\bcore\s*\d+", l) else "cpu_package"
    if re.search(r"\bcpu\s*\d*\b", l) or "package" in l or "tctl" in l or "tdie" in l or "processor" in l:
        return "cpu_core" if re.search(r"\bcore\s*\d+", l) else "cpu_package"
    if any(k in c for k in ("megaraid", "mpi3mr", "mpt3sas", "smartpqi", "hpsa", "perc")) or "raid" in l or "controller" in l:
        return "controller"
    if any(k in c for k in ("ixgbe", "i40e", "ice", "mlx", "bnxt", "igc", "tg3", "bnx", "nic")) or "nic" in l:
        return "nic"
    if any(k in l for k in ("inlet", "exhaust", "ambient", "chassis", "system board", "board", "pch")) or c.startswith("acpitz"):
        return "chassis"
    return "other"


_CATEGORY_GROUPS = {"cpu": ("cpu_package", "cpu_core"), "storage": ("storage_nvme", "storage_drive"),
                    "dimm": ("dimm",), "controller": ("controller",)}


def sensor_limit(sensor: dict[str, Any], category: str, policy: dict[str, Any]) -> tuple[float | None, str]:
    """Component-specific stop limit. NO universal fallback: unknown stays unknown."""
    margin_key = {"cpu_package": "cpu_temp_margin_below_crit_c", "cpu_core": "cpu_temp_margin_below_crit_c",
                  "storage_nvme": "storage_temp_margin_below_crit_c", "storage_drive": "storage_temp_margin_below_crit_c",
                  "dimm": "dimm_temp_margin_below_crit_c"}.get(category, "other_temp_margin_below_crit_c")
    margin = float(policy.get(margin_key, policy.get("cpu_temp_margin_below_crit_c", 5.0)))
    crit = valid_temp(sensor.get("crit_c"))
    if crit is not None:
        return crit - margin, f"hardware critical {crit}C - {margin}C margin"
    mx = valid_temp(sensor.get("max_c"))
    if mx is not None and category in ("cpu_package", "cpu_core", "storage_nvme", "storage_drive", "dimm"):
        return mx, f"hardware-reported maximum {mx}C"
    vl = (policy.get("validated_thermal_limits_c") or {})
    if category in vl and policy.get("validated_thermal_limits_source"):
        try:
            return float(vl[category]), f"validated policy limit {vl[category]}C ({policy['validated_thermal_limits_source']})"
        except (TypeError, ValueError):
            pass
    return None, "no manufacturer or validated critical limit available"


def _sid(t: dict[str, Any]) -> str:
    return str(t.get("id") or f"{t.get('chip', '')}:{t.get('label', '')}")


class SafetyResponseLevel(str, Enum):
    NORMAL = "normal"
    WARNING = "warning"
    CONTROLLED_STOP = "controlled_stop"
    CRITICAL_ABORT = "critical_abort"
    TELEMETRY_UNAVAILABLE = "telemetry_unavailable"


_SAFETY_SEVERITY_RANK: dict[str, int] = {
    SafetyResponseLevel.NORMAL.value: 0,
    SafetyResponseLevel.WARNING.value: 1,
    SafetyResponseLevel.CONTROLLED_STOP.value: 2,
    SafetyResponseLevel.TELEMETRY_UNAVAILABLE.value: 3,
    SafetyResponseLevel.CRITICAL_ABORT.value: 4,
}


class _Tracker:
    """Per-metric failure tracking. Counts failures once per distinct sample (not per poll)."""

    def __init__(self, name: str, now: float):
        self.name = name
        self.first_seen = now
        self.last_ok_at: float | None = None
        self.last_ok_value: Any = None
        self.consecutive_failures = 0
        self.last_key: Any = None
        self.last_reason = ""

    def observe(self, ok: bool, now: float, key: Any, value: Any = None, reason: str = "") -> None:
        if ok:
            self.last_ok_at, self.last_ok_value = now, value
            self.consecutive_failures = 0
            self.last_key = key
            self.last_reason = ""
        else:
            if key is None or key != self.last_key or self.consecutive_failures == 0:
                self.consecutive_failures += 1
            self.last_key = key
            self.last_reason = reason

    def gap_s(self, now: float) -> float:
        return now - (self.last_ok_at if self.last_ok_at is not None else self.first_seen)


class SafetyMonitor:
    """Pre-test monitoring gate and live abort monitor.

    Bounded loss-of-telemetry policy (documented in docs/SAFETY_AND_OPERATIONS.md): a mandatory metric
    aborts the affected workload after ``telemetry_max_failed_samples`` consecutive invalid/missing/stale
    samples (default 3, i.e. ~15 s at the 5 s sampling interval) OR ``telemetry_max_gap_s`` (default 20 s)
    since its last valid reading, whichever comes first.  Each metric is tracked independently;
    valid unrelated telemetry never resets another metric's counter.
    """

    def __init__(self, profile: dict[str, Any], baseline_health: dict[str, Any] | None = None,
                 clock: Callable[[], float] = time.monotonic, bare_metal: bool = True,
                 software_validation: bool = False,
                 swap_attribution_fn: Callable[[], dict[str, Any]] | None = None,
                 storage_io_corroboration_fn: Callable[[], dict[str, Any]] | None = None):
        from app.contracts import normalize_health_baseline
        self.profile = profile
        self.policy = profile.get("safety_policies") or {}
        self.baseline = normalize_health_baseline(baseline_health)
        self._clock = clock
        self.bare_metal = bare_metal
        self.software_validation = software_validation
        self.swap_attribution_fn = swap_attribution_fn
        self.storage_io_corroboration_fn = storage_io_corroboration_fn
        self._trackers: dict[str, _Tracker] = {}
        self._expected_temps: dict[str, str] = {}      # sensor id -> category (mandatory sensors)
        self._memory_floor_mb: float = 0.0
        self._prev_throttle: int | None = None
        self._throttle_streak = 0
        self._throttle_key: Any = None
        self._prev_swapout: int | None = None
        self._prev_swapin: int | None = None
        self._prev_swap_ts: float | None = None
        self._prev_workload_vmswap_kb: int | None = None
        self._swap_pressure_streak = 0
        self.swap_warnings: list[str] = []
        self.storage_io_warnings: list[str] = []
        b_st_io = self.baseline.get("storage_io_errors_total")
        self._storage_io_baseline: int | None = (
            int(b_st_io) if isinstance(b_st_io, int) and not isinstance(b_st_io, bool) else None
        )
        self._prev_storage_io_by_dev: dict[str, int] = {}
        self.last_swap_diag: dict[str, Any] = {}
        self._prev_oom: int | None = None
        self._prev_key: Any = None
        self.last_valid_telemetry: dict[str, Any] | None = None
        self.abort_info: dict[str, Any] | None = None
        self.warnings_log: list[dict[str, Any]] = []
        self.incidents_log: list[dict[str, Any]] = []
        self.max_observed_temps_c: dict[str, float] = {}
        self.observed_power_watts: list[dict[str, Any]] = []
        self.current_test_id: str | None = None
        self.current_response_level: SafetyResponseLevel = SafetyResponseLevel.NORMAL
        self.current_response_detail: str = ""
        self.highest_response_level: SafetyResponseLevel = SafetyResponseLevel.NORMAL
        self.last_response_level: SafetyResponseLevel = SafetyResponseLevel.NORMAL
        self.last_response_detail: str = ""
        self.telemetry_availability_summary: dict[str, Any] = {}
        self.max_failed_samples = int(self.policy.get("telemetry_max_failed_samples", 3))
        self.max_gap_s = float(self.policy.get("telemetry_max_gap_s", 20.0))
        self.max_age_s = float(self.policy.get("telemetry_max_age_s", 20.0))
        self.warning_temp_margin_c = float(self.policy.get("warning_temp_margin_below_abort_c", 5.0))
        self._warned_keys: set[str] = set()
        self._prev_ecc_ce: int | None = (
            self.baseline.get("ecc_ce_total") if isinstance(self.baseline.get("ecc_ce_total"), int) else None
        )

    def _set_current_state(self, level: SafetyResponseLevel, detail: str = "") -> None:
        self.current_response_level = level
        self.current_response_detail = detail
        self.last_response_level = level
        self.last_response_detail = detail

    def _escalate_highest(self, level: SafetyResponseLevel) -> None:
        if _SAFETY_SEVERITY_RANK.get(level.value, 0) > _SAFETY_SEVERITY_RANK.get(self.highest_response_level.value, 0):
            self.highest_response_level = level

    def record_incident(
        self,
        severity: SafetyResponseLevel | str,
        reason: str,
        *,
        test_id: str | None = None,
        metric: str = "",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record an immutable safety incident (preserving severity/timestamps across later normal samples)."""
        lvl = severity if isinstance(severity, SafetyResponseLevel) else SafetyResponseLevel(str(severity))
        self._escalate_highest(lvl)
        wid = test_id if test_id is not None else self.current_test_id
        for existing in self.incidents_log:
            if existing.get("severity") == lvl.value and existing.get("test_id") == wid and existing.get("reason") == reason:
                return existing
        entry = {
            "timestamp": now_iso(),
            "severity": lvl.value,
            "test_id": wid,
            "metric": metric,
            "reason": reason,
            "details": copy.deepcopy(details) if details else {},
        }
        self.incidents_log.append(entry)
        return entry

    # ----------------------------------------------------------------- helpers
    def begin_workload(self, telemetry: dict[str, Any] | None = None, *, test_id: str | None = None) -> None:
        """Reset per-workload delta baselines right before launching a child workload.

        Historical incident logs, warnings_log, and highest_response_level are preserved across workloads.
        """
        if test_id is not None:
            self.current_test_id = test_id
        self._throttle_streak = 0
        self._swap_pressure_streak = 0
        self.swap_warnings = []
        self.storage_io_warnings = []
        self.last_swap_diag = {}
        self._prev_workload_vmswap_kb = None
        self._prev_key = None
        self._warned_keys.clear()
        self._set_current_state(SafetyResponseLevel.NORMAL, "")
        tel = telemetry if isinstance(telemetry, dict) else {}
        so = tel.get("swap_out_pages")
        si = tel.get("swap_in_pages")
        oom = tel.get("oom_kill_total")
        thr = tel.get("thermal_throttle_events")
        ce = tel.get("ecc_ce_total")
        self._prev_swapout = so if (isinstance(so, int) and not isinstance(so, bool)) else None
        self._prev_swapin = si if (isinstance(si, int) and not isinstance(si, bool)) else None
        mono = tel.get("monotonic_s")
        self._prev_swap_ts = float(mono) if isinstance(mono, (int, float)) and not isinstance(mono, bool) else self._clock()
        self._prev_oom = oom if (isinstance(oom, int) and not isinstance(oom, bool)) else None
        self._prev_throttle = thr if (isinstance(thr, int) and not isinstance(thr, bool)) else None
        if isinstance(ce, int) and not isinstance(ce, bool):
            self._prev_ecc_ce = ce

    def _record_warning(self, component: str, metric: str, reason: str, value: Any = None, limit: Any = None) -> None:
        self._escalate_highest(SafetyResponseLevel.WARNING)
        wkey = f"{self.current_test_id or ''}:{component}:{metric}:{reason[:48]}"
        if wkey in self._warned_keys:
            return
        self._warned_keys.add(wkey)
        self.warnings_log.append({
            "timestamp": now_iso(),
            "test_id": self.current_test_id,
            "level": SafetyResponseLevel.WARNING.value,
            "component": component,
            "metric": metric,
            "value": value,
            "limit": limit,
            "reason": reason,
        })
    def _t(self, name: str) -> _Tracker:
        if name not in self._trackers:
            self._trackers[name] = _Tracker(name, self._clock())
        return self._trackers[name]

    def set_memory_floor_mb(self, mb: float) -> None:
        self._memory_floor_mb = max(0.0, float(mb))

    def memory_abort_threshold_mb(self, total_mb: float | None) -> float:
        pol = self.policy.get("min_available_memory_abort_mb")
        if pol is not None:
            base = float(pol)
        else:
            base = max(256.0, min(8192.0, 0.04 * float(total_mb or 0.0)))
        return max(base, self._memory_floor_mb)

    def _sample_age(self, tel: dict[str, Any]) -> float | None:
        mono = tel.get("monotonic_s")
        if isinstance(mono, (int, float)) and not isinstance(mono, bool):
            return self._clock() - float(mono)
        ep = tel.get("epoch_s")
        if isinstance(ep, (int, float)) and not isinstance(ep, bool):
            return time.time() - float(ep)
        return None  # unknown age (legacy sample) -> not treated as stale

    @staticmethod
    def _sample_key(tel: dict[str, Any]) -> Any:
        return tel.get("monotonic_s") or tel.get("epoch_s") or tel.get("timestamp")

    @staticmethod
    def _temps(tel: dict[str, Any] | None) -> list[dict[str, Any]]:
        out = []
        for t in (tel or {}).get("temperatures") or []:
            if isinstance(t, dict):
                out.append(t)
        return out

    def _classify(self, t: dict[str, Any]) -> str:
        return t.get("category") or classify_sensor(t.get("chip"), t.get("label"))

    @staticmethod
    def components_for(category: str) -> tuple[str, ...]:
        return {"memory": ("cpu", "dimm"), "storage": ("cpu", "storage")}.get(category, ("cpu",))

    # -------------------------------------------------------------- pre-test gate
    def check_pre_test_monitoring(self, requires_thermal: bool, telemetry_snapshot: dict[str, Any] | None,
                                  components: tuple[str, ...] = ("cpu",), risk_level: str = "high",
                                  bmc_ok: bool | None = None) -> tuple[bool, str]:
        if not requires_thermal:
            return True, ""
        require = bool(self.policy.get("require_thermal_monitoring", True))
        override = bool(self.policy.get("allow_reduced_monitoring_override", False))
        # A reduced-monitoring override is honoured ONLY for non-bare-metal software validation.
        if not require and self.bare_metal:
            require = True
        reduced_ok = (not require or override or self.software_validation) and not self.bare_metal

        tel = telemetry_snapshot or {}
        age = self._sample_age(tel) if tel else None
        stale = age is not None and age > self.max_age_s
        temps = [] if stale else self._temps(tel)
        problems: list[str] = []
        limits_missing_all: list[str] = []
        have: dict[str, int] = {}
        have_with_limit: dict[str, int] = {}
        for t in temps:
            v = valid_temp(t.get("temp_c"))
            if v is None:
                continue
            cat = self._classify(t)
            have[cat] = have.get(cat, 0) + 1
            lim, _src = sensor_limit(t, cat, self.policy)
            if lim is not None:
                have_with_limit[cat] = have_with_limit.get(cat, 0) + 1
            elif any(cat in _CATEGORY_GROUPS.get(c, ()) for c in components):
                limits_missing_all.append(f"{t.get('label') or _sid(t)} ({cat})")
        unblocked_limit_warnings: list[str] = []
        for comp in components:
            cats = _CATEGORY_GROUPS.get(comp, (comp,))
            if comp == "cpu" and not any(have.get(c) for c in cats):
                problems.append("no valid CPU temperature reading" + (" (telemetry stale)" if stale else ""))
            elif any(have.get(c) for c in cats) and not any(have_with_limit.get(c) for c in cats):
                comp_missing = [
                    f"{t.get('label') or _sid(t)} ({self._classify(t)})"
                    for t in temps
                    if valid_temp(t.get("temp_c")) is not None and self._classify(t) in cats
                ]
                problems.append("no manufacturer/validated critical limit for: " + ", ".join(sorted(set(comp_missing))[:4]))
        if limits_missing_all and not any("no manufacturer/validated critical limit" in p for p in problems):
            unblocked_limit_warnings.append(
                "Auxiliary sensor(s) lack validated limits (covered by component crit/max sensors): "
                + ", ".join(sorted(set(limits_missing_all))[:4])
            )
        if self.policy.get("require_bmc_monitoring") and bmc_ok is False and self.bare_metal:
            problems.append("BMC health/fan/PSU monitoring is required but unavailable")

        mi_ok = valid_nonneg(tel.get("mem_available_mb")) if tel else False
        if tel and not mi_ok and not stale:
            problems.append("MemAvailable reading unavailable")

        if not problems:
            # remember mandatory sensors at the moment monitoring is proven available
            for t in temps:
                if valid_temp(t.get("temp_c")) is not None:
                    cat = self._classify(t)
                    lim, _ = sensor_limit(t, cat, self.policy)
                    if lim is not None and (any(cat in _CATEGORY_GROUPS.get(c, ()) for c in components) or cat in ("cpu_package", "cpu_core")):
                        self._expected_temps[_sid(t)] = cat
            if unblocked_limit_warnings:
                return True, "; ".join(unblocked_limit_warnings)
            return True, ""
        if reduced_ok:
            return True, ("WARNING: mandatory monitoring incomplete (" + "; ".join(problems) +
                          "); proceeding under explicit reduced-monitoring policy (software validation only, NOT hardware qualification).")
        return False, ("Required thermal/safety monitoring is unavailable: " + "; ".join(problems) +
                       ". Stress test blocked by safety policy; no component-specific critical limit may be assumed.")

    # ------------------------------------------------------------------- live
    def _abort(self, reason: str, metric: str = "", extra: dict[str, Any] | None = None) -> tuple[bool, str]:
        sev = (
            SafetyResponseLevel.TELEMETRY_UNAVAILABLE
            if ("telemetry" in metric or reason.startswith("Mandatory monitoring"))
            else SafetyResponseLevel.CRITICAL_ABORT
        )
        self._set_current_state(sev, reason)
        inc = self.record_incident(sev, reason, test_id=self.current_test_id, metric=metric, details=extra)
        self.abort_info = {
            "reason": reason, "metric": metric, "severity": sev.value,
            "test_id": self.current_test_id, "recorded_at": inc["timestamp"],
            "bare_metal": self.bare_metal,
            "evaluated_at_monotonic": self._clock(),
            "max_failed_samples": self.max_failed_samples, "max_gap_s": self.max_gap_s,
            "trackers": {n: {"consecutive_failures": t.consecutive_failures, "gap_s": round(t.gap_s(self._clock()), 1),
                             "last_valid_value": t.last_ok_value, "last_reason": t.last_reason}
                         for n, t in self._trackers.items()},
            "last_valid_telemetry": copy.deepcopy(self.last_valid_telemetry),
            **(extra or {}),
        }
        return False, reason

    def build_telemetry_summary(self, final_disposition: str = "completed", run_state: Any = None) -> dict[str, Any]:
        """Export current live state separately from immutable historical safety incidents."""
        incidents = copy.deepcopy(self.incidents_log)
        highest = self.highest_response_level.value
        if run_state is not None and getattr(run_state, "global_safety_abort", False):
            rs_tid = getattr(run_state, "global_safety_abort_test_id", None)
            rs_why = str(getattr(run_state, "global_safety_reason", "") or "Safety abort triggered.")
            if not any(i.get("severity") == SafetyResponseLevel.CRITICAL_ABORT.value for i in incidents):
                incidents.append({
                    "timestamp": getattr(run_state, "updated_at", None) or now_iso(),
                    "severity": SafetyResponseLevel.CRITICAL_ABORT.value,
                    "test_id": rs_tid,
                    "metric": "global_safety_abort",
                    "reason": rs_why,
                    "details": {},
                })
            if _SAFETY_SEVERITY_RANK.get(SafetyResponseLevel.CRITICAL_ABORT.value, 0) > _SAFETY_SEVERITY_RANK.get(highest, 0):
                highest = SafetyResponseLevel.CRITICAL_ABORT.value

        if run_state is not None and getattr(run_state, "status", "") == "stopped":
            if _SAFETY_SEVERITY_RANK.get(SafetyResponseLevel.CONTROLLED_STOP.value, 0) > _SAFETY_SEVERITY_RANK.get(highest, 0):
                highest = SafetyResponseLevel.CONTROLLED_STOP.value

        affected = list(dict.fromkeys([i["test_id"] for i in incidents if i.get("test_id")]))
        abort_reasons = [
            {"timestamp": i.get("timestamp"), "test_id": i.get("test_id"), "reason": i.get("reason")}
            for i in incidents if i.get("severity") in (SafetyResponseLevel.CRITICAL_ABORT.value, SafetyResponseLevel.TELEMETRY_UNAVAILABLE.value)
        ]
        return {
            "recorded_at": now_iso(),
            "max_observed_temps_c": dict(self.max_observed_temps_c),
            "observed_power_watts": list(self.observed_power_watts)[-20:],
            "warnings_log": list(self.warnings_log),
            "current_safety_state": {
                "response_level": self.current_response_level.value,
                "detail": self.current_response_detail,
            },
            "last_response_level": self.current_response_level.value,
            "last_response_detail": self.current_response_detail,
            "historical_incident_state": {
                "had_safety_incident": bool(incidents or self.warnings_log or highest != SafetyResponseLevel.NORMAL.value),
                "had_safety_abort": bool(abort_reasons or (run_state is not None and getattr(run_state, "global_safety_abort", False))),
                "highest_severity_observed": highest,
                "incident_count": len(incidents),
                "affected_workloads": affected,
                "abort_reasons": abort_reasons,
                "incidents": incidents,
            },
            "final_inspection_disposition": final_disposition,
        }

    def _check_trackers(self) -> tuple[bool, str] | None:
        now = self._clock()
        for n, t in self._trackers.items():
            if t.consecutive_failures >= self.max_failed_samples or (t.consecutive_failures > 0 and t.gap_s(now) >= self.max_gap_s):
                return self._abort(
                    f"Mandatory monitoring lost: {n} unavailable for {t.consecutive_failures} consecutive sample(s) / "
                    f"{t.gap_s(now):.0f}s ({t.last_reason or 'no valid reading'}); {t.consecutive_failures} consecutive failure(s) "
                    f"exceeded the {self.max_failed_samples}-sample / {self.max_gap_s:.0f}s bound.", n)
        return None

    def evaluate_live_status(self, telemetry: dict[str, Any] | None, requires_thermal: bool = False) -> tuple[SafetyResponseLevel, str]:
        """Classify live state into 5 explicit levels: normal, warning, controlled_stop, critical_abort, telemetry_unavailable."""
        safe, reason = self.check_live(telemetry, requires_thermal=requires_thermal)
        if not safe:
            metric = (self.abort_info or {}).get("metric", "")
            if "telemetry" in metric or reason.startswith("Mandatory monitoring"):
                self._set_current_state(SafetyResponseLevel.TELEMETRY_UNAVAILABLE, reason)
            else:
                self._set_current_state(SafetyResponseLevel.CRITICAL_ABORT, reason)
            return self.current_response_level, reason
        if self.current_response_level == SafetyResponseLevel.WARNING and self.current_response_detail:
            return SafetyResponseLevel.WARNING, self.current_response_detail
        self._set_current_state(SafetyResponseLevel.NORMAL, "")
        return SafetyResponseLevel.NORMAL, ""

    def check_live(self, telemetry: dict[str, Any] | None, requires_thermal: bool = False) -> tuple[bool, str]:
        """Return (safe_to_continue, abort_reason). Missing data is never treated as healthy."""
        now = self._clock()
        tel = telemetry if isinstance(telemetry, dict) else None
        if tel is not None and not tel:
            tel = None
        key = self._sample_key(tel) if tel else None

        age = self._sample_age(tel) if tel else None
        stale = tel is not None and age is not None and age > self.max_age_s
        if stale:
            key = ("stale", key)

        all_valid = True
        if requires_thermal:
            if stale and age is not None and age > self.max_gap_s:
                return self._abort(
                    f"Mandatory monitoring stale for {age:.1f}s (> {self.max_gap_s:.0f}s bound).",
                    "telemetry_stale",
                )
            # --- mandatory CPU / component temperatures, tracked per sensor
            by_id = {}
            if tel is not None and not stale:
                for t in self._temps(tel):
                    by_id[_sid(t)] = t
                    cat = self._classify(t)
                    if valid_temp(t.get("temp_c")) is not None and cat in ("cpu_package", "cpu_core") and _sid(t) not in self._expected_temps:
                        self._expected_temps[_sid(t)] = cat
            if not self._expected_temps:
                tr = self._t("temperature:cpu")
                cpu_ok = any(valid_temp(t.get("temp_c")) is not None and self._classify(t) in ("cpu_package", "cpu_core")
                             for t in by_id.values())
                tr.observe(cpu_ok, now, key, None, "no valid CPU temperature reading" + (" (stale)" if stale else ""))
                all_valid &= cpu_ok
            for sid, cat in list(self._expected_temps.items()):
                tr = self._t(f"temperature:{sid}")
                t = by_id.get(sid)
                v = valid_temp(t.get("temp_c")) if t else None
                reason = ("sensor missing from telemetry" if t is None else "invalid/non-finite reading") if not stale else "telemetry stale"
                tr.observe(v is not None, now, key, v, reason)
                all_valid &= v is not None

            # --- mandatory MemAvailable
            ma = tel.get("mem_available_mb") if (tel is not None and not stale) else None
            ok_m = valid_nonneg(ma)
            self._t("mem_available").observe(ok_m, now, key, ma, "MemAvailable unavailable" + (" (stale)" if stale else ""))
            all_valid &= ok_m

            # --- ECC / MCE counters: had a baseline -> must stay readable
            for metric, bkey in (("ecc_ue_total", "ecc_ue_total"), ("mce_count", "mce_count")):
                if self.baseline.get(bkey) is not None:
                    cur = tel.get(metric) if (tel is not None and not stale) else None
                    okc = isinstance(cur, int) and not isinstance(cur, bool)
                    self._t(metric).observe(okc, now, key, cur, f"{metric} unreadable (had baseline)")
                    all_valid &= okc

            if tel is not None and all_valid and not stale:
                self.last_valid_telemetry = copy.deepcopy(tel)
            lost = self._check_trackers()
            if lost:
                return lost
        elif tel is not None and not stale:
            self.last_valid_telemetry = copy.deepcopy(tel)

        if tel is None or stale:
            return True, ""   # non-mandatory path: no data -> no evidence of health, but nothing to evaluate

        new_sample = key != self._prev_key
        self._prev_key = key

        # Reset live current state for this fresh evaluation pass (warnings_log & incidents_log stay cumulative)
        if new_sample and self.current_response_level == SafetyResponseLevel.WARNING:
            self._set_current_state(SafetyResponseLevel.NORMAL, "")

        # Track peak observed temperatures & power samples for compliance reporting
        for pwr in tel.get("power") or []:
            if isinstance(pwr, dict) and valid_nonneg(pwr.get("watts")):
                self.observed_power_watts.append({
                    "label": pwr.get("label") or pwr.get("chip") or "power",
                    "watts": float(pwr["watts"]),
                    "scope": pwr.get("scope") or "unknown",
                })

        # --- component-specific thermal limits (warning margin + critical abort)
        for t in self._temps(tel):
            val = valid_temp(t.get("temp_c"))
            if val is None:
                continue
            cat = self._classify(t)
            sid = _sid(t)
            if cat not in self.max_observed_temps_c or val > self.max_observed_temps_c[cat]:
                self.max_observed_temps_c[cat] = val
            lim, src = sensor_limit(t, cat, self.policy)
            if lim is not None:
                if val >= lim:
                    return self._abort(f"Critical thermal condition: {t.get('label') or sid} [{cat}] at {val}C >= {lim}C ({src})",
                                       f"temperature:{sid}")
                warn_thr = lim - self.warning_temp_margin_c
                if val >= warn_thr:
                    wmsg = f"Approaching thermal limit: {t.get('label') or sid} [{cat}] at {val}C (warn >= {warn_thr:.1f}C, abort={lim:.1f}C)"
                    self._record_warning(cat, f"temperature:{sid}", wmsg, value=val, limit=lim)
                    self._set_current_state(SafetyResponseLevel.WARNING, wmsg)

        # --- thermal throttling (warning on initial increase, critical abort when sustained)
        thr = tel.get("thermal_throttle_events")
        if isinstance(thr, int) and not isinstance(thr, bool) and new_sample:
            if self._prev_throttle is not None and thr > self._prev_throttle:
                self._throttle_streak += 1
                wmsg = f"Thermal throttling counter increased ({self._prev_throttle} -> {thr}; streak={self._throttle_streak})"
                self._record_warning("cpu", "thermal_throttle", wmsg, value=thr)
                self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
            elif self._prev_throttle is not None:
                self._throttle_streak = 0
            self._prev_throttle = thr
            need = int(self.policy.get("throttle_sustained_samples", 6))
            if self._throttle_streak >= need:
                return self._abort(f"Sustained thermal throttling: throttle counter rose in {self._throttle_streak} consecutive samples", "thermal_throttle")

        # --- correctable ECC delta warning (halts progressive escalation without immediate crash)
        c_ce = tel.get("ecc_ce_total")
        if isinstance(c_ce, int) and not isinstance(c_ce, bool):
            if self._prev_ecc_ce is not None and c_ce > self._prev_ecc_ce:
                wmsg = f"New correctable ECC error(s) observed during workload ({self._prev_ecc_ce} -> {c_ce})"
                self._record_warning("memory", "ecc_ce_total", wmsg, value=c_ce)
                self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
            self._prev_ecc_ce = c_ce

        # --- new uncorrectable ECC / MCE
        b_ue, c_ue = self.baseline.get("ecc_ue_total"), tel.get("ecc_ue_total")
        if b_ue is not None and c_ue is not None:
            new_ue = c_ue - b_ue
            if new_ue > int(self.policy.get("max_new_uncorrectable_ecc", 0)):
                return self._abort(f"Uncorrectable ECC errors detected during test (new={new_ue})", "ecc_ue_total")
        b_mce, c_mce = self.baseline.get("mce_count"), tel.get("mce_count")
        if b_mce is not None and c_mce is not None:
            new_mce = c_mce - b_mce
            if new_mce > int(self.policy.get("max_new_mce", 0)):
                return self._abort(f"Machine Check Exceptions detected during test (new={new_mce})", "mce_count")

        # --- PCIe / storage critical errors
        b_aer, c_aer = self.baseline.get("pcie_aer_fatal_total"), tel.get("pcie_aer_fatal_total")
        if b_aer is not None and c_aer is not None and c_aer - b_aer > int(self.policy.get("max_new_aer_fatal", 0)):
            return self._abort(f"PCIe AER fatal errors detected during test (new={c_aer - b_aer})", "pcie_aer_fatal_total")

        kern_st_errs = tel.get("kernel_storage_io_errors")
        if isinstance(kern_st_errs, list) and kern_st_errs:
            return self._abort(
                f"storage I/O errors detected in kernel log ({kern_st_errs[0]})",
                "storage_io_errors_total",
            )

        max_st = int(self.policy.get("max_new_storage_io_errors", 0))
        c_st = tel.get("storage_io_errors_total")
        by_dev = tel.get("storage_io_errors_by_device")
        if self._storage_io_baseline is not None and isinstance(c_st, int) and not isinstance(c_st, bool):
            if c_st < self._storage_io_baseline:
                wmsg = f"Kernel storage ioerr_cnt counter reset ({self._storage_io_baseline} -> {c_st}); re-baselined safely."
                self._storage_io_baseline = c_st
                self.storage_io_warnings.append(wmsg)
                self._record_warning("storage", "storage_io_errors_total", wmsg, value=c_st)
            elif c_st - self._storage_io_baseline > max_st:
                delta = c_st - self._storage_io_baseline
                changed_devs: list[str] = []
                if isinstance(by_dev, dict):
                    for dname, dval in sorted(by_dev.items()):
                        if isinstance(dval, int) and not isinstance(dval, bool) and dval > self._prev_storage_io_by_dev.get(dname, 0):
                            changed_devs.append(f"{dname}(+{dval - self._prev_storage_io_by_dev.get(dname, 0)})")
                dev_txt = f" on {', '.join(changed_devs)}" if changed_devs else ""
                if self.storage_io_corroboration_fn is not None and not tel.get("storage_io_corroborated"):
                    try:
                        corr = self.storage_io_corroboration_fn() or {"dmesg_ok": False}
                    except Exception:
                        corr = {"dmesg_ok": False}
                    if corr.get("dmesg_ok"):
                        if int(corr.get("new_error_count") or 0) > 0:
                            sample_line = str((corr.get("new_errors") or [""])[0])[:160]
                            return self._abort(
                                f"storage I/O errors detected during test (new={delta}{dev_txt}; kernel={sample_line})",
                                "storage_io_errors_total",
                            )
                        wmsg = (
                            f"SCSI ioerr_cnt incremented by {delta}{dev_txt} with zero new kernel storage I/O errors "
                            "(benign ATA PASS-THROUGH / diagnostic completion); re-baselined safely."
                        )
                        self.storage_io_warnings.append(wmsg)
                        self._record_warning("storage", "storage_io_errors_total", wmsg, value=delta)
                        self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
                        self._storage_io_baseline = c_st
                    else:
                        if (self.current_test_id or "").startswith("storage_fio_"):
                            return self._abort(
                                f"storage I/O errors detected during storage workload (new={delta}{dev_txt}; dmesg unreadable)",
                                "storage_io_errors_total",
                            )
                        wmsg = (
                            f"SCSI ioerr_cnt incremented by {delta}{dev_txt} outside storage workload while dmesg was unreadable; "
                            "monitoring and re-baselining safely."
                        )
                        self.storage_io_warnings.append(wmsg)
                        self._record_warning("storage", "storage_io_errors_total", wmsg, value=delta)
                        self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
                        self._storage_io_baseline = c_st
                else:
                    return self._abort(f"storage I/O errors detected during test (new={delta}{dev_txt})", "storage_io_errors_total")
        if isinstance(by_dev, dict):
            self._prev_storage_io_by_dev = {
                str(k): int(v) for k, v in by_dev.items() if isinstance(v, int) and not isinstance(v, bool)
            }

        # --- memory pressure (early, scaled to installed RAM, never 256 MiB on big servers)
        avail_mb = tel.get("mem_available_mb")
        if valid_nonneg(avail_mb):
            thr_mb = self.memory_abort_threshold_mb(tel.get("mem_total_mb"))
            if float(avail_mb) < thr_mb:
                return self._abort(f"Unsafe memory pressure: only {avail_mb} MiB available (< {thr_mb:.0f} MiB safety floor)", "mem_available")
        if new_sample:
            so = tel.get("swap_out_pages")
            si = tel.get("swap_in_pages")
            mono_val = tel.get("monotonic_s")
            sample_ts = float(mono_val) if isinstance(mono_val, (int, float)) and not isinstance(mono_val, bool) else now
            psi_some = tel.get("psi_memory_some_avg10")
            psi_full_val = tel.get("psi_memory_full_avg10")
            if isinstance(so, int) and not isinstance(so, bool):
                if self._prev_swapout is None:
                    self._prev_swapout = so
                    self._prev_swapin = si if (isinstance(si, int) and not isinstance(si, bool)) else self._prev_swapin
                    self._prev_swap_ts = sample_ts
                elif so < self._prev_swapout:
                    # Counter reset: re-baseline without false abort
                    self._prev_swapout = so
                    self._prev_swapin = si if (isinstance(si, int) and not isinstance(si, bool)) else self._prev_swapin
                    self._prev_swap_ts = sample_ts
                    self._swap_pressure_streak = 0
                    self.swap_warnings.append("Kernel pswpout counter reset observed; re-baselined safely.")
                else:
                    delta_out = so - self._prev_swapout
                    dt_s = max(1.0, sample_ts - (self._prev_swap_ts or sample_ts))
                    rate_s = round(delta_out / dt_s, 1)
                    delta_in = (si - self._prev_swapin) if (
                        isinstance(si, int) and not isinstance(si, bool) and self._prev_swapin is not None and si >= self._prev_swapin
                    ) else 0
                    thr_mb_eff = self.memory_abort_threshold_mb(tel.get("mem_total_mb"))
                    avail_f = float(avail_mb) if valid_nonneg(avail_mb) else None
                    psi_f = float(psi_full_val) if isinstance(psi_full_val, (int, float)) and math.isfinite(psi_full_val) else 0.0
                    psi_s = float(psi_some) if isinstance(psi_some, (int, float)) and math.isfinite(psi_some) else 0.0
                    corroborated = (
                        (avail_f is not None and avail_f < 2.0 * thr_mb_eff)
                        or psi_f >= 1.0
                        or psi_s >= 10.0
                        or delta_in >= 5000
                    )
                    max_sample = int(self.policy.get("max_swap_out_pages_per_sample", 25000))
                    extreme_sample = int(self.policy.get("max_swap_out_extreme_pages", 131072))
                    max_rate = float(self.policy.get("max_swap_out_pages_per_s", 5000.0))
                    sustained_need = int(self.policy.get("swap_sustained_samples", 2))

                    wl_swap_kb: int | None = None
                    wl_swap_delta_kb: int | None = None
                    other_top_swap: list[dict[str, Any]] = []
                    if delta_out > max_sample or rate_s >= max_rate:
                        attr: dict[str, Any] = {}
                        if self.swap_attribution_fn is not None:
                            try:
                                attr = self.swap_attribution_fn() or {}
                            except Exception:
                                attr = {}
                        elif isinstance(tel.get("swap_attribution"), dict):
                            attr = tel["swap_attribution"]
                        if isinstance(attr.get("workload_vmswap_kb"), int):
                            wl_swap_kb = int(attr["workload_vmswap_kb"])
                            if self._prev_workload_vmswap_kb is not None:
                                wl_swap_delta_kb = max(0, wl_swap_kb - self._prev_workload_vmswap_kb)
                            else:
                                wl_swap_delta_kb = wl_swap_kb
                            self._prev_workload_vmswap_kb = wl_swap_kb
                        other_top_swap = list(attr.get("other_top_vmswap") or [])[:5]

                    workload_swapping = wl_swap_delta_kb is not None and wl_swap_delta_kb >= 65536
                    corroborated = bool(corroborated or workload_swapping)
                    ample_headroom_no_pressure = bool(
                        avail_f is not None
                        and avail_f >= 4.0 * thr_mb_eff
                        and psi_f == 0.0
                        and psi_s < 1.0
                        and delta_in < 1000
                        and not workload_swapping
                    )
                    swap_class = (
                        "corroborated_memory_pressure"
                        if corroborated
                        else (
                            "uncorroborated_reclaim_burst"
                            if (delta_out >= extreme_sample and ample_headroom_no_pressure)
                            else ("transient_uncorroborated_swap" if (delta_out > max_sample or rate_s >= max_rate) else "normal")
                        )
                    )
                    diag = {
                        "prev_pswpout": self._prev_swapout, "cur_pswpout": so,
                        "delta_swap_out_pages": delta_out, "delta_swap_in_pages": delta_in,
                        "interval_s": round(dt_s, 2), "swap_out_pages_per_s": rate_s,
                        "mem_available_mb": avail_f, "mem_abort_floor_mb": round(thr_mb_eff, 1),
                        "swap_used_mb": tel.get("swap_used_mb"),
                        "swap_total_mb": tel.get("swap_total_mb"),
                        "psi_full_avg10": psi_f, "psi_some_avg10": psi_s,
                        "workload_vmswap_kb": wl_swap_kb,
                        "workload_vmswap_delta_kb": wl_swap_delta_kb,
                        "other_top_vmswap": other_top_swap,
                        "corroborated_pressure": corroborated,
                        "ample_headroom_no_pressure": ample_headroom_no_pressure,
                        "swap_classification": swap_class,
                    }
                    self.last_swap_diag = diag
                    self._prev_swapout = so
                    self._prev_swapin = si if (isinstance(si, int) and not isinstance(si, bool)) else self._prev_swapin
                    self._prev_swap_ts = sample_ts

                    # Immediate abort when an extreme burst lacks ample headroom OR pressure/workload swapping is corroborated
                    if delta_out >= extreme_sample and (corroborated or not ample_headroom_no_pressure):
                        return self._abort(
                            f"Extreme swapping burst ({delta_out} pages swapped out in {dt_s:.1f}s, {rate_s} pages/s; "
                            f"MemAvail={avail_f} MiB, PSI full={psi_f}% some={psi_s}%, workload_vmswap_delta={wl_swap_delta_kb} kB)",
                            "swap", extra={"swap_evidence": diag},
                        )
                    if (delta_out > max_sample or rate_s >= max_rate) and corroborated:
                        return self._abort(
                            f"Swapping under corroborated memory pressure (+{delta_out} pages / {rate_s} pages/s; "
                            f"MemAvail={avail_f} MiB, PSI full={psi_f}% some={psi_s}%, workload_vmswap_delta={wl_swap_delta_kb} kB)",
                            "swap", extra={"swap_evidence": diag},
                        )
                    if delta_out > max_sample or rate_s >= max_rate:
                        self._swap_pressure_streak += 1
                        if self._swap_pressure_streak >= sustained_need:
                            return self._abort(
                                f"Sustained swapping across {self._swap_pressure_streak} consecutive samples "
                                f"(last=+{delta_out} pages / {rate_s} pages/s; MemAvail={avail_f} MiB, class={swap_class})",
                                "swap", extra={"swap_evidence": diag},
                            )
                        wmsg = (
                            f"Uncorroborated page swap-out burst (+{delta_out} pages in {dt_s:.1f}s, {rate_s} pages/s; "
                            f"MemAvail={avail_f} MiB >= 4x floor={thr_mb_eff:.0f} MiB, PSI full={psi_f}%, some={psi_s}%, "
                            f"OOM=0, workload_vmswap_delta={wl_swap_delta_kb} kB); monitoring for sustained pressure."
                        )
                        self.swap_warnings.append(wmsg)
                        self._record_warning("memory", "swap", wmsg, value=delta_out, limit=max_sample)
                        self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
                    else:
                        self._swap_pressure_streak = 0
            oom = tel.get("oom_kill_total")
            if isinstance(oom, int) and not isinstance(oom, bool):
                if self._prev_oom is not None and oom > self._prev_oom:
                    return self._abort(f"Kernel OOM kill detected during test (+{oom - self._prev_oom})", "oom_kill")
                self._prev_oom = oom
        psi = tel.get("psi_memory_full_avg10")
        if isinstance(psi, (int, float)) and not isinstance(psi, bool) and math.isfinite(psi) and psi > float(self.policy.get("max_memory_psi_full_avg10", 10.0)):
            return self._abort(f"Severe memory pressure (PSI full avg10={psi}%)", "psi_memory")

        # --- BMC / cooling / power events
        for bw in tel.get("bmc_warnings") or []:
            wmsg = str(bw)
            self._record_warning("bmc", "bmc_warning", wmsg)
            if self.current_response_level == SafetyResponseLevel.NORMAL:
                self._set_current_state(SafetyResponseLevel.WARNING, wmsg)
        for psu in tel.get("failed_psus") or []:
            return self._abort(f"Critical PSU failure reported: {psu}", "psu")
        for fan in tel.get("failed_fans") or []:
            return self._abort(f"Fan failure / cooling degradation reported: {fan}", "fan")
        for ev in tel.get("bmc_critical_events") or []:
            return self._abort(f"BMC critical thermal/power event: {ev}", "bmc")
        return True, ""


def _read_loadavg_1m() -> float | None:
    try:
        return float(read_text("/proc/loadavg").split()[0])
    except Exception:
        return None


def evaluate_pre_test_safety_gate(
    profile: dict[str, Any],
    inventory: dict[str, Any],
    env_report: Any,
    baseline_health: dict[str, Any] | None,
    telemetry_snapshot: dict[str, Any] | None,
    run_config: dict[str, Any],
    *,
    selected_tests: list[str] | None = None,
    external_evidence: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Mandatory pre-test safety gate classifying blockers by component and severity.

    Critical platform-wide conditions block stress workloads while leaving safe read-only checks allowed.
    Unknown mandatory monitoring conditions are never treated as healthy.
    """
    pol = profile.get("safety_policies") or {}
    checks: list[dict[str, Any]] = []
    platform_critical: list[dict[str, Any]] = []
    component_blockers: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    unverified: list[str] = []

    def _add(component: str, name: str, severity: str, detail: str, remediation: str = "") -> None:
        item = {
            "component": component,
            "name": name,
            "severity": severity,  # normal | warning | component_blocker | platform_critical
            "detail": detail,
            "remediation": remediation,
        }
        checks.append(item)
        if severity == "platform_critical":
            platform_critical.append(item)
        elif severity == "component_blocker":
            component_blockers.append(item)
        elif severity == "warning":
            warnings.append(item)

    # 1. Platform & hardware identity
    exec_cls = getattr(env_report, "execution_class", "unknown")
    sw_val = bool(run_config.get("software_validation_mode"))
    if exec_cls in ("container_unsupported", "bare_metal_unsupported"):
        _add("platform", "environment_support", "platform_critical", f"Unsupported execution environment ({exec_cls}).")
    elif exec_cls == "virtual_software_validation" and not sw_val:
        _add("platform", "environment_support", "platform_critical", "Virtualized environment without explicit software-validation opt-in.")
    else:
        _add("platform", "environment_support", "normal", f"Verified environment class: {exec_cls}")

    # 2. Mandatory CPU/memory monitoring & thermal limits
    bare_metal = str(exec_cls).startswith("bare_metal")
    mon = SafetyMonitor(profile, baseline_health, bare_metal=bare_metal, software_validation=sw_val)
    tel = telemetry_snapshot or {}
    mon_ok, mon_why = mon.check_pre_test_monitoring(
        True,
        tel,
        components=("cpu",),
        bmc_ok=bool(tel.get("bmc_monitoring")) if tel else False,
    )
    if not mon_ok:
        _add("platform", "mandatory_monitoring", "platform_critical", mon_why, "Ensure lm-sensors/hwmon or IPMI thermal limits are readable.")
    elif mon_why:
        _add("platform", "mandatory_monitoring", "warning", mon_why)
    else:
        _add("platform", "mandatory_monitoring", "normal", "CPU thermal & MemAvailable telemetry active with manufacturer limits.")

    # 3. Cooling fans & PSU health (live telemetry + inventory baseline)
    failed_fans = list(tel.get("failed_fans") or [])
    failed_psus = list(tel.get("failed_psus") or [])
    hard_fault_psus: list[str] = []
    absent_or_unplugged_psus: list[str] = []
    healthy_psus = 0
    pc = inventory.get("power_cooling") or {}
    for fan in pc.get("fans") or []:
        st = str(fan.get("status") or fan.get("health") or fan.get("state") or "").lower()
        if st in ("critical", "failed", "nr", "nc", "fault"):
            failed_fans.append(str(fan.get("label") or fan.get("name") or "fan"))
    for psu in pc.get("psus") or []:
        st = str(psu.get("status") or psu.get("health") or psu.get("state") or "").lower()
        pname = str(psu.get("label") or psu.get("name") or "psu")
        if st in ("critical", "failed", "fault"):
            hard_fault_psus.append(pname)
        elif st in ("absent", "lost", "ac lost"):
            absent_or_unplugged_psus.append(f"{pname} ({st})")
        elif st in ("ok", "good", "normal", "enabled", "presence detected") or st:
            healthy_psus += 1
    failed_psus.extend(hard_fault_psus)
    if healthy_psus == 0:
        failed_psus.extend(absent_or_unplugged_psus)
    if failed_fans:
        _add("cooling", "fan_health", "platform_critical", f"Failed/critical fan(s) detected: {', '.join(sorted(set(failed_fans)))}")
    elif pc.get("fans") or tel.get("bmc_monitoring"):
        _add("cooling", "fan_health", "normal", "Cooling fans report healthy status.")
    else:
        _add("cooling", "fan_health", "warning", "Fan telemetry unavailable (ipmitool/Redfish not reporting fans).")
        unverified.append("Cooling fan speed/health unverified")

    if failed_psus:
        _add("power", "psu_health", "platform_critical", f"Failed/critical PSU(s) detected: {', '.join(sorted(set(failed_psus)))}")
    elif absent_or_unplugged_psus:
        _add("power", "psu_health", "warning", f"PSU redundancy unavailable / single PSU active on bench: {', '.join(sorted(set(absent_or_unplugged_psus)))}")
        unverified.append("PSU full N+1 redundancy unverified (single PSU / unplugged bay)")
    elif pc.get("psus") or tel.get("bmc_monitoring"):
        _add("power", "psu_health", "normal", "Power supplies report healthy status.")
    else:
        _add("power", "psu_health", "warning", "PSU redundancy/capacity telemetry unavailable.")
        unverified.append("PSU health & input power margin unverified")

    # 4. Dell diagnostic / BMC evidence gate when explicitly required
    if pol.get("require_dell_diag_evidence"):
        ext = external_evidence or []
        has_diag = any(str(e.get("kind") or "").lower() in ("tsr", "epsa", "supportassist", "hw_inventory_csv") for e in ext)
        if not has_diag:
            _add("platform", "dell_diagnostic_evidence", "platform_critical", "Required Dell TSR/ePSA diagnostic evidence not attached.")
    if pol.get("require_bmc_monitoring") and not tel.get("bmc_monitoring"):
        _add("platform", "bmc_monitoring", "platform_critical", "BMC/iDRAC telemetry required by policy but unavailable.")

    # 5. Baseline ECC/MCE/AER health errors
    base_h = baseline_health or {}
    if (base_h.get("ecc_ue_total") or 0) > 0:
        _add("memory", "baseline_ecc_ue", "platform_critical", f"Pre-existing uncorrectable ECC errors: {base_h.get('ecc_ue_total')}")
    if base_h.get("ecc_ce_total") is None and base_h.get("mce_count") is None:
        unverified.append("EDAC/MCE counters unavailable prior to test")

    # 6. Storage controller/RAID & physical disk health + approved target
    inv_st = inventory.get("storage") or {}
    st_bad = [v.get("dg_vd") for v in inv_st.get("virtual_disks") or [] if v.get("degraded")]
    pd_bad = [p.get("eid_slt") for p in inv_st.get("physical_disks") or [] if p.get("degraded") or p.get("smart_alert") == "Yes"]
    if st_bad or pd_bad:
        _add("storage", "raid_disk_health", "component_blocker", f"Degraded RAID VD={st_bad} / PD={pd_bad}; storage write stress blocked.")
    else:
        _add("storage", "raid_disk_health", "normal", "No degraded RAID virtual or physical disks detected.")

    approved_st = run_config.get("approved_storage_targets") or []
    st_tgt = run_config.get("storage_target") or (approved_st[0] if approved_st else None)
    if st_tgt:
        ok_st, why_st, _ = validate_storage_target(st_tgt, approved_st, inventory, policy=pol)
        if not ok_st:
            _add("storage", "storage_target", "component_blocker", why_st)
        elif pol.get("require_storage_write_approval") and not run_config.get("approve_storage_writes"):
            _add("storage", "storage_write_budget", "warning", "Storage write/init tests await explicit operator approval (--approve-storage-writes).")
        else:
            _add("storage", "storage_target", "normal", f"Approved safe non-OS storage target: {st_tgt}")
    else:
        _add("storage", "storage_target", "warning", "No approved non-OS storage target configured (storage fio tests remain blocked).")

    # 7. Safe memory allocation
    try:
        params = (profile.get("tests") or {}).get("parameters") or {}
        mem_kw: dict[str, Any] = {
            "mem_info_map": meminfo(),
            "min_reserve_gb": float(pol.get("min_free_memory_reserve_gb", 4.0)),
            "live_os": bool(getattr(env_report, "is_live_os", False)),
        }
        if run_config.get("mem_custom_mib") is not None:
            try:
                cust_mib = int(float(run_config["mem_custom_mib"]))
            except (TypeError, ValueError) as exc:
                raise InsufficientMemory(f"Invalid custom memory size '{run_config['mem_custom_mib']}': {exc}") from exc
            if cust_mib <= 0:
                raise InsufficientMemory("Custom memory size must be positive.")
            mem_kw["requested_bytes"] = cust_mib * 1024 * 1024
        else:
            raw_pct = run_config.get("mem_alloc_pct")
            if raw_pct is None:
                raw_pct = params.get("mem_alloc_pct")
            mem_kw["requested_pct"] = float(raw_pct) if raw_pct is not None else 0.50
        _, mem_info = calculate_safe_memory_bytes(**mem_kw)
        if mem_info.get("error"):
            _add("memory", "safe_memory_budget", "component_blocker", f"Memory telemetry unavailable: {mem_info['error']}.")
        elif (mem_info.get("allocated_mb") or 0) < 64:
            _add("memory", "safe_memory_budget", "component_blocker", "Insufficient free memory above safety reserve (>= 64 MiB required).")
        else:
            _add("memory", "safe_memory_budget", "normal", f"Approved safe memory budget: {mem_info['allocated_mb']} MiB")
    except (InsufficientMemory, TypeError, ValueError) as exc:
        _add("memory", "safe_memory_budget", "component_blocker", str(exc))

    # 8. Network dedicated NIC & management connectivity protection
    mgmt = management_interfaces_for_run(inventory, run_config)
    nif = run_config.get("network_interface")
    npeer = run_config.get("network_peer")
    if npeer:
        if nif:
            iobj = next((i for i in (inventory.get("network") or {}).get("interfaces") or [] if i.get("ifname") == nif), None)
            src_ip = run_config.get("network_source_ip") or next((a.get("local") for a in (iobj or {}).get("addrs") or [] if a.get("local")), None)
            ok_net, why_net = validate_network_route(nif, src_ip, str(npeer), mgmt)
            if ok_net:
                _add("network", "dedicated_network_path", "normal", f"Dedicated link {nif} -> {npeer} verified (mgmt protected: {sorted(mgmt)}).")
            else:
                _add("network", "dedicated_network_path", "component_blocker", why_net)
        elif not (run_config.get("allow_loopback_peer") and str(npeer) in ("127.0.0.1", "::1")):
            _add("network", "dedicated_network_path", "component_blocker", "Peer configured without explicit non-management interface.")
    else:
        _add("network", "dedicated_network_path", "warning", f"No network test peer configured (mgmt protected: {sorted(mgmt)}).")

    # 9. Evidence storage & supervision/stop readiness
    persist_ok = bool(getattr(env_report, "persistent_storage_ok", True))
    if not persist_ok:
        _add("evidence", "evidence_storage", "warning", "Evidence storage appears volatile/tmpfs; configure persistent storage before long runs.")
    else:
        _add("evidence", "evidence_storage", "normal", f"Evidence storage ready at {getattr(env_report, 'results_root', config.results_root())}")

    try:
        rdir = config.runtime_dir()
        rdir.mkdir(parents=True, exist_ok=True)
        _add("supervision", "process_supervision", "normal", f"Process group supervision & emergency stop ready ({rdir}).")
    except OSError as exc:
        _add("supervision", "process_supervision", "platform_critical", f"Runtime supervision directory unwritable: {exc}")

    # 10. Pre-existing host contention (active loadavg check)
    la = _read_loadavg_1m()
    cpus = max(1, int((inventory.get("cpu") or {}).get("logical_cpus") or os.cpu_count() or 1))
    max_load_ratio = float(pol.get("max_host_load_per_cpu_pretest", 0.75))
    if la is not None and (la / cpus) > max_load_ratio:
        _add("platform", "host_contention", "warning", f"Elevated pre-test host 1m load average ({la:.2f} across {cpus} CPUs).")

    # 11. Extended stability approval check
    if profile.get("requires_extended_approval") and not run_config.get("allow_extended_stability"):
        _add(
            "approval",
            "extended_stability_approval",
            "component_blocker",
            f"Profile '{profile.get('name')}' requires explicit extended stability approval (--approve-extended-stability).",
        )

    return {
        "evaluated_at": now_iso(),
        "passed_for_stress": len(platform_critical) == 0,
        "platform_critical_blockers": platform_critical,
        "component_blockers": component_blockers,
        "warnings": warnings,
        "unverified_conditions": unverified,
        "checks": checks,
    }


def valid_nonneg(v: Any) -> bool:
    if v is None or isinstance(v, bool):
        return False
    try:
        f = float(v)
    except (TypeError, ValueError):
        return False
    return math.isfinite(f) and f >= 0
