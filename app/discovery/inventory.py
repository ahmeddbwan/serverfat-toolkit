"""Automatic hardware discovery and normalization across all 7 hardware domains."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from app.adapters.parsers import (
    parse_dmidecode,
    parse_ethtool,
    parse_ip_addr_json,
    parse_ipmitool_sdr,
    parse_lsblk,
    parse_lscpu,
    parse_lspci_vvv,
    parse_numactl_hardware,
    parse_sensors_json,
)
from app.adapters.perccli import collect_perccli
from app.adapters.redfish import collect_redfish
from app.models import Provenance
from app.util import capture, meminfo, now_iso, read_text, safe_name, which, write_text


def _save_raw(evidence_dir: Path | None, name: str, text: str) -> None:
    if evidence_dir and text:
        write_text(evidence_dir / "discovery" / name, text)


_BDF_RE = re.compile(r"([0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])$")


def _norm_bdf(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip().lower()
    if re.match(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f]$", s):
        return s
    if re.match(r"^[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f]$", s):
        return f"0000:{s}"
    return None


def _expand_cpulist(spec: str | None) -> list[int]:
    cpus: list[int] = []
    if not spec:
        return cpus
    for part in str(spec).split(","):
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            a, b = p.split("-", 1)
            if a.isdigit() and b.isdigit():
                cpus.extend(range(int(a), int(b) + 1))
        elif p.isdigit():
            cpus.append(int(p))
    return cpus


def _extract_riser_label(*texts: str | None) -> tuple[str | None, str]:
    for src, txt in (("smbios_or_redfish", t) for t in texts if t):
        m = re.search(r"\b(?:PCIe\s*)?Riser\s*([A-Z0-9-]+)\b", str(txt), re.I)
        if m:
            return f"Riser {m.group(1)}", "explicit_firmware_or_bmc_label"
    return None, "unverified"


def _discover_cpu_topology(
    cpu_info: dict[str, Any],
    *,
    numactl_text: str = "",
    sys_cpu_root: str = "/sys/devices/system/cpu",
    sys_node_root: str = "/sys/devices/system/node",
) -> dict[str, Any]:
    """Build socket->core->thread map, NUMA node capacities & distances, and cache hierarchy from read-only sysfs/numactl."""
    logical_map: list[dict[str, Any]] = []
    sockets_tmp: dict[int, dict[str, Any]] = {}
    cpu_to_node: dict[int, int] = {}

    numa_parsed = parse_numactl_hardware(numactl_text) if numactl_text else {"nodes": {}, "distance_matrix": {}}
    numa_topology: dict[str, Any] = {}
    node_root = Path(sys_node_root)
    if node_root.is_dir():
        for ndir in sorted(node_root.glob("node[0-9]*"), key=lambda p: int(p.name[4:]) if p.name[4:].isdigit() else 9999):
            nid = ndir.name[4:]
            cpulist_txt = read_text(ndir / "cpulist").strip()
            cpus = _expand_cpulist(cpulist_txt)
            for c in cpus:
                cpu_to_node[c] = int(nid) if nid.isdigit() else nid  # type: ignore[assignment]
            mi_txt = read_text(ndir / "meminfo")
            tot_b = free_b = None
            m_tot = re.search(r"MemTotal:\s+(\d+)\s*kB", mi_txt)
            m_fr = re.search(r"MemFree:\s+(\d+)\s*kB", mi_txt)
            if m_tot:
                tot_b = int(m_tot.group(1)) * 1024
            if m_fr:
                free_b = int(m_fr.group(1)) * 1024
            dist_txt = read_text(ndir / "distance").strip()
            dists = [int(x) for x in dist_txt.split() if x.isdigit()] if dist_txt else []
            numa_topology[nid] = {
                "node_id": int(nid) if nid.isdigit() else nid,
                "cpulist": cpulist_txt or None,
                "cpus": cpus,
                "mem_total_bytes": tot_b,
                "mem_free_bytes": free_b,
                "distances": {str(i): v for i, v in enumerate(dists)} if dists else numa_parsed.get("distance_matrix", {}).get(nid, {}),
            }

    if not numa_topology and numa_parsed.get("nodes"):
        for nid, nd in numa_parsed["nodes"].items():
            for c in nd.get("cpus") or []:
                cpu_to_node[int(c)] = int(nid) if str(nid).isdigit() else nid  # type: ignore[assignment]
            numa_topology[str(nid)] = {
                "node_id": int(nid) if str(nid).isdigit() else nid,
                "cpulist": nd.get("cpulist") or None,
                "cpus": list(nd.get("cpus") or []),
                "mem_total_bytes": (int(nd["mem_total_mb"]) * 1024 * 1024) if nd.get("mem_total_mb") is not None else None,
                "mem_free_bytes": (int(nd["mem_free_mb"]) * 1024 * 1024) if nd.get("mem_free_mb") is not None else None,
                "distances": nd.get("distances") or {},
            }
    elif not numa_topology and (cpu_info.get("numa_nodes") or {}):
        for nid, cspec in (cpu_info.get("numa_nodes") or {}).items():
            cpus = _expand_cpulist(str(cspec))
            for c in cpus:
                cpu_to_node[c] = int(nid) if str(nid).isdigit() else nid  # type: ignore[assignment]
            numa_topology[str(nid)] = {
                "node_id": int(nid) if str(nid).isdigit() else nid,
                "cpulist": str(cspec),
                "cpus": cpus,
                "mem_total_bytes": None,
                "mem_free_bytes": None,
                "distances": {},
            }

    cpu_root = Path(sys_cpu_root)
    if cpu_root.is_dir():
        cpu_dirs = [p for p in cpu_root.glob("cpu[0-9]*") if p.name[3:].isdigit()]
        for cdir in sorted(cpu_dirs, key=lambda p: int(p.name[3:])):
            cid = int(cdir.name[3:])
            on_f = cdir / "online"
            if on_f.is_file() and read_text(on_f).strip() == "0":
                continue
            topo = cdir / "topology"
            if not topo.is_dir():
                continue
            pkg_raw = read_text(topo / "physical_package_id").strip()
            core_raw = read_text(topo / "core_id").strip()
            sock = int(pkg_raw) if pkg_raw.lstrip("-").isdigit() else 0
            core = int(core_raw) if core_raw.lstrip("-").isdigit() else cid
            nnode = cpu_to_node.get(cid)
            logical_map.append({"cpu": cid, "socket": sock, "core": core, "numa_node": nnode})
            sd = sockets_tmp.setdefault(sock, {"socket_id": sock, "cores": {}, "logical_cpus": []})
            sd["logical_cpus"].append(cid)
            sd["cores"].setdefault(core, []).append(cid)

    sockets: list[dict[str, Any]] = []
    for sock_id in sorted(sockets_tmp):
        sd = sockets_tmp[sock_id]
        cmap = {str(c): sorted(lcpus) for c, lcpus in sorted(sd["cores"].items())}
        sockets.append({
            "socket_id": sock_id,
            "core_count": len(cmap),
            "logical_cpu_count": len(sd["logical_cpus"]),
            "core_ids": sorted(sd["cores"].keys()),
            "logical_cpus": sorted(sd["logical_cpus"]),
            "core_to_logical_cpus": cmap,
        })

    cache_hierarchy: list[dict[str, Any]] = []
    idx_root = cpu_root / "cpu0" / "cache"
    if idx_root.is_dir():
        for idir in sorted(idx_root.glob("index[0-9]*"), key=lambda p: int(p.name[5:]) if p.name[5:].isdigit() else 99):
            lvl = read_text(idir / "level").strip()
            ctype = read_text(idir / "type").strip()
            csize = read_text(idir / "size").strip()
            shared = read_text(idir / "shared_cpu_list").strip()
            line_sz = read_text(idir / "coherency_line_size").strip()
            if lvl or csize:
                cache_hierarchy.append({
                    "index": idir.name,
                    "level": f"L{lvl}" if lvl else None,
                    "type": ctype or None,
                    "size": csize or None,
                    "shared_cpu_list": shared or None,
                    "coherency_line_bytes": int(line_sz) if line_sz.isdigit() else None,
                })
    elif cpu_info.get("caches"):
        for k, v in (cpu_info.get("caches") or {}).items():
            cache_hierarchy.append({"index": k, "level": k.split()[0], "type": None, "size": str(v), "shared_cpu_list": None, "coherency_line_bytes": None})

    # Derive reliable NUMA -> CPU socket mapping ONLY if every CPU in a NUMA node maps to the same socket
    cpu_to_sock = {e["cpu"]: e["socket"] for e in logical_map}
    numa_to_socket: dict[str, int] = {}
    for nid, nd in numa_topology.items():
        socks_in_node = {cpu_to_sock[c] for c in (nd.get("cpus") or []) if c in cpu_to_sock}
        if len(socks_in_node) == 1:
            only_sock = next(iter(socks_in_node))
            nd["cpu_socket"] = only_sock
            numa_to_socket[str(nid)] = only_sock
        else:
            nd["cpu_socket"] = None

    dist_matrix = {str(k): v.get("distances") or {} for k, v in numa_topology.items() if v.get("distances")}
    return {
        "sockets": sockets,
        "logical_cpu_map": logical_map,
        "numa_topology": numa_topology,
        "numa_distance_matrix": dist_matrix,
        "numa_to_socket": numa_to_socket,
        "cache_hierarchy": cache_hierarchy,
        "provenance": "linux_sysfs_and_lscpu",
    }


def _discover_pcie_topology(
    pci_devs: list[dict[str, Any]],
    smbios_slots: list[dict[str, Any]],
    cpu_topology: dict[str, Any],
    interfaces: list[dict[str, Any]],
    storage_info: dict[str, Any],
    *,
    redfish_slots: list[dict[str, Any]] | None = None,
    sysfs_pci_root: str = "/sys/bus/pci/devices",
) -> dict[str, Any]:
    """Assemble read-only PCIe topology (root port -> bridge -> endpoint), slots, risers, and NIC/storage ownership."""
    pci_root = Path(sysfs_pci_root)
    slot_by_bdf: dict[str, dict[str, Any]] = {}
    for sl in smbios_slots or []:
        nb = _norm_bdf(sl.get("bus_address"))
        if nb:
            slot_by_bdf[nb] = sl

    nic_by_bdf: dict[str, list[str]] = {}
    for iface in interfaces or []:
        if not iface.get("is_physical"):
            continue
        nb = _norm_bdf(iface.get("pci_address"))
        if nb and iface.get("ifname"):
            nic_by_bdf.setdefault(nb, []).append(str(iface["ifname"]))

    raid_by_bdf: dict[str, list[str]] = {}
    for rc in (storage_info or {}).get("raid_controllers_detected") or []:
        nb = _norm_bdf(rc.get("bdf"))
        if nb:
            raid_by_bdf.setdefault(nb, []).append(str(rc.get("name") or "RAID controller"))

    numa_to_socket = cpu_topology.get("numa_to_socket") or {}
    dev_map: dict[str, dict[str, Any]] = {}
    for d in pci_devs:
        nb = _norm_bdf(d.get("bdf")) or str(d.get("bdf") or "").lower()
        if nb:
            dev_map[nb] = d

    enriched: list[dict[str, Any]] = []
    tree_roots: dict[str, dict[str, Any]] = {}

    for d in pci_devs:
        bdf = _norm_bdf(d.get("bdf")) or str(d.get("bdf") or "").lower()
        dom, bus, dev_fn = (bdf.split(":", 2) + ["", "", ""])[:3]
        dev_no, func_no = (dev_fn.split(".", 1) + [""])[:2]

        upstream_path: list[str] = []
        parent_bdf: str | None = None
        root_port_bdf: str | None = None
        sys_numa: int | None = d.get("numa_node")
        sys_nics: list[str] = list(nic_by_bdf.get(bdf, []))
        sys_storage: list[str] = list(raid_by_bdf.get(bdf, []))

        dpath = pci_root / bdf
        if dpath.exists():
            try:
                resolved = dpath.resolve()
                anc_bdfs = []
                for part in resolved.parts:
                    if re.match(r"^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]$", part):
                        anc_bdfs.append(part.lower())
                if len(anc_bdfs) > 1:
                    upstream_path = anc_bdfs[:-1]
                    parent_bdf = upstream_path[-1]
                    root_port_bdf = upstream_path[0]
                if sys_numa is None and (resolved / "numa_node").is_file():
                    nv = read_text(resolved / "numa_node").strip()
                    if nv.lstrip("-").isdigit() and int(nv) >= 0:
                        sys_numa = int(nv)
                if not d.get("cur_link_speed") and (resolved / "current_link_speed").is_file():
                    cls_s = read_text(resolved / "current_link_speed").strip()
                    if cls_s and "unknown" not in cls_s.lower():
                        d["cur_link_speed"] = cls_s.split()[0] + "GT/s" if "GT/s" not in cls_s else cls_s.replace(" GT/s", "GT/s")
                if not d.get("cur_link_width") and (resolved / "current_link_width").is_file():
                    clw = read_text(resolved / "current_link_width").strip()
                    if clw.isdigit():
                        d["cur_link_width"] = f"x{clw}"
                if not d.get("max_link_speed") and (resolved / "max_link_speed").is_file():
                    mls = read_text(resolved / "max_link_speed").strip()
                    if mls and "unknown" not in mls.lower():
                        d["max_link_speed"] = mls.split()[0] + "GT/s" if "GT/s" not in mls else mls.replace(" GT/s", "GT/s")
                if not d.get("max_link_width") and (resolved / "max_link_width").is_file():
                    mlw = read_text(resolved / "max_link_width").strip()
                    if mlw.isdigit():
                        d["max_link_width"] = f"x{mlw}"
                if (resolved / "net").is_dir():
                    for n in sorted((resolved / "net").iterdir()):
                        if n.name not in sys_nics:
                            sys_nics.append(n.name)
                if (resolved / "nvme").is_dir():
                    for nv in sorted((resolved / "nvme").iterdir()):
                        if nv.name not in sys_storage:
                            sys_storage.append(nv.name)
                for hdir in sorted(resolved.glob("host[0-9]*")):
                    if f"scsi:{hdir.name}" not in sys_storage:
                        sys_storage.append(f"scsi:{hdir.name}")
            except OSError:
                pass

        # Slot & Dell riser mapping: strictly from verified SMBIOS Type 9 / lspci / Redfish metadata (never guessed)
        slot_label = d.get("physical_slot")
        slot_prov = "lspci_physical_slot" if slot_label else "unverified"
        sm_match = slot_by_bdf.get(bdf) or (slot_by_bdf.get(parent_bdf) if parent_bdf else None) or (slot_by_bdf.get(root_port_bdf) if root_port_bdf else None)
        sm_desig = sm_match.get("designation") if sm_match else None
        if not slot_label and sm_desig:
            slot_label = sm_desig
            slot_prov = "smbios_type9"
        riser_label, riser_prov = _extract_riser_label(slot_label, sm_desig)
        if riser_label is None and redfish_slots:
            for rf_sl in redfish_slots:
                rfl = str(rf_sl.get("slot_label") or "")
                if slot_label and slot_label.lower() in rfl.lower():
                    riser_label, riser_prov = _extract_riser_label(rfl, rf_sl.get("location"))
                    if riser_label:
                        break

        # CPU socket attribution ONLY when unambiguous NUMA -> socket evidence exists
        cpu_sock = numa_to_socket.get(str(sys_numa)) if sys_numa is not None else None
        cpu_sock_prov = "sysfs_numa_to_socket_unambiguous" if cpu_sock is not None else "unverified"

        d["domain"] = d.get("domain") or dom
        d["bus"] = d.get("bus") or bus
        d["device"] = d.get("device") or dev_no
        d["function"] = d.get("function") or func_no
        d["parent_bridge_bdf"] = parent_bdf
        d["root_port_bdf"] = root_port_bdf
        d["upstream_path"] = upstream_path
        d["numa_node"] = sys_numa
        d["cpu_socket"] = cpu_sock
        d["cpu_socket_provenance"] = cpu_sock_prov
        d["physical_slot"] = slot_label
        d["physical_slot_provenance"] = slot_prov
        d["riser"] = riser_label
        d["riser_provenance"] = riser_prov
        d["associated_nics"] = sorted(set(sys_nics))
        d["associated_storage"] = sorted(set(sys_storage))

        rec = {
            "bdf": bdf,
            "domain": d["domain"],
            "bus": d["bus"],
            "device": d["device"],
            "function": d["function"],
            "class": d.get("class"),
            "name": d.get("name"),
            "pcie_port_type": d.get("pcie_port_type"),
            "parent_bridge_bdf": parent_bdf,
            "root_port_bdf": root_port_bdf,
            "upstream_path": upstream_path,
            "max_link_speed": d.get("max_link_speed"),
            "max_link_width": d.get("max_link_width"),
            "cur_link_speed": d.get("cur_link_speed"),
            "cur_link_width": d.get("cur_link_width"),
            "numa_node": sys_numa,
            "cpu_socket": cpu_sock,
            "cpu_socket_provenance": cpu_sock_prov,
            "physical_slot": slot_label,
            "physical_slot_provenance": slot_prov,
            "riser": riser_label,
            "riser_provenance": riser_prov,
            "driver": d.get("driver"),
            "associated_nics": d["associated_nics"],
            "associated_storage": d["associated_storage"],
        }
        enriched.append(rec)

        root_key = root_port_bdf or f"{dom}:{bus}"
        rp_info = dev_map.get(root_port_bdf or "") or {}
        rnode = tree_roots.setdefault(root_key, {
            "root_bdf": root_key,
            "root_name": rp_info.get("name") or f"PCI Root {dom}:{bus}",
            "numa_node": rp_info.get("numa_node") if rp_info else sys_numa,
            "cpu_socket": numa_to_socket.get(str(rp_info.get("numa_node"))) if rp_info and rp_info.get("numa_node") is not None else cpu_sock,
            "children": [],
        })
        if bdf != root_key:
            rnode["children"].append(rec)

    return {
        "devices": enriched,
        "topology_tree": list(tree_roots.values()),
        "limitations": [
            "Physical PCIe slot, riser, and CPU socket attribution is reported only where explicitly verified by SMBIOS Type 9, lspci, Redfish, or unambiguous NUMA-to-socket sysfs topology; unverified mappings stay None."
        ],
    }


def _sysfs_nic_details(ifname: str) -> dict[str, Any]:
    base = Path(f"/sys/class/net/{ifname}")
    is_physical = (base / "device").exists()
    pci_bdf = None
    if is_physical:
        try:
            pci_bdf = (base / "device").resolve().name
        except OSError:
            pass
    numa_node = None
    if (base / "device/numa_node").is_file():
        try:
            v = int(read_text(base / "device/numa_node").strip())
            if v >= 0:
                numa_node = v
        except ValueError:
            pass
    sriov_totalvfs = None
    if (base / "device/sriov_totalvfs").is_file():
        try:
            sriov_totalvfs = int(read_text(base / "device/sriov_totalvfs").strip())
        except ValueError:
            pass
    rdma_devices: list[str] = []
    inf_dir = base / "device/infiniband"
    if inf_dir.is_dir():
        rdma_devices = sorted(p.name for p in inf_dir.iterdir())
    stats_dir = base / "statistics"
    sysfs_stats: dict[str, int] = {}
    for stat_name in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped", "rx_crc_errors"):
        p = stats_dir / stat_name
        if p.is_file():
            try:
                sysfs_stats[stat_name] = int(read_text(p).strip())
            except ValueError:
                pass
    carrier: bool | None = None
    c_path = base / "carrier"
    if c_path.is_file():
        c_raw = read_text(c_path).strip()
        if c_raw in ("0", "1"):
            carrier = (c_raw == "1")
    is_wireless = (base / "wireless").exists() or (base / "phy80211").exists() or ifname.startswith(("wl", "wlan"))
    iface_type = "wireless" if is_wireless else ("ethernet" if is_physical else "virtual")
    return {
        "is_physical": is_physical,
        "interface_type": iface_type,
        "carrier": carrier,
        "pci_address": pci_bdf,
        "numa_node": numa_node,
        "sriov_totalvfs": sriov_totalvfs,
        "rdma_devices": rdma_devices,
        "rdma_capable": bool(rdma_devices),
        "sysfs_stats": sysfs_stats,
    }


def _discover_boot_devices() -> list[str]:
    """Identify physical/partition devices backing /, /boot, /boot/efi, and swap."""
    boot_devs: set[str] = set()
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] in ("/", "/boot", "/boot/efi"):
            if parts[0].startswith("/dev/"):
                boot_devs.add(parts[0])
    for line in read_text("/proc/swaps").splitlines()[1:]:
        parts = line.split()
        if parts and parts[0].startswith("/dev/"):
            boot_devs.add(parts[0])
    return sorted(boot_devs)


def _detect_raid_controllers(pci_devs: list[dict[str, Any]], os_disks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Detect compatible Dell PERC / MegaRAID / hardware RAID controllers from PCIe and disk metadata."""
    markers = ("perc", "megaraid", "lsi", "broadcom", "avago", "smart array", "adaptec")
    found: list[dict[str, Any]] = []
    seen_bdf: set[str] = set()
    for d in pci_devs:
        cls = str(d.get("class") or "").lower()
        txt = f"{d.get('class') or ''} {d.get('name') or ''} {d.get('vendor') or ''} {d.get('device') or ''}".lower()
        is_raid_cls = "raid bus controller" in cls or "raid controller" in cls
        if is_raid_cls or ("sas" in cls and any(m in txt for m in markers)) or any(m in txt for m in ("perc ", "megaraid")):
            bdf = str(d.get("bdf") or d.get("name") or "")
            if bdf and bdf not in seen_bdf:
                seen_bdf.add(bdf)
                found.append({"bdf": bdf, "name": d.get("name") or cls, "vendor": d.get("vendor")})
    if not found:
        for d in os_disks:
            ident = f"{d.get('vendor') or ''} {d.get('model') or ''}".lower()
            if any(m in ident for m in markers):
                found.append({"device": d.get("path") or d.get("name"), "name": ident.strip()})
    return found


def compute_hardware_fingerprint(inv: dict[str, Any]) -> str:
    """Stable hash of core hardware identity (CPU, RAM capacity, DIMM count, NIC MACs, disks)."""
    sig = {
        "service_tag": (inv.get("system_identity") or {}).get("service_tag"),
        "uuid": (inv.get("system_identity") or {}).get("uuid"),
        "cpu_model": (inv.get("cpu") or {}).get("model_name"),
        "logical_cpus": (inv.get("cpu") or {}).get("logical_cpus"),
        "mem_bytes": (inv.get("memory") or {}).get("total_installed_bytes"),
        "nics": sorted(
            n.get("permanent_mac") or n.get("mac") or n.get("ifname") or ""
            for n in (inv.get("network") or {}).get("interfaces", []) if n.get("is_physical")
        ),
        "disks": sorted(
            f"{d.get('name')}:{d.get('serial') or d.get('size_bytes')}"
            for d in (inv.get("storage") or {}).get("os_disks", [])
        ),
    }
    raw = json.dumps(sig, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def discover_hardware(evidence_dir: Path | None = None, bmc_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """Collect and normalize hardware inventory across all 7 required domains."""
    os_release = read_text("/etc/os-release")
    pretty_os = next((l.split("=", 1)[1].strip().strip('"') for l in os_release.splitlines() if l.startswith("PRETTY_NAME=")), "Linux")

    # Bounded parallel read-only OS discovery probes (PERCCLI and IPMI/Redfish remain serialized)
    def _cap_nvme():
        return capture(["nvme", "list", "-o", "json"], timeout=15) if which("nvme") else None

    def _cap_sensors():
        return capture(["sensors", "-j"], timeout=10) if which("sensors") else None

    def _cap_lshw():
        return capture(["lshw", "-json"], timeout=30) if which("lshw") else None

    def _cap_numactl():
        return capture(["numactl", "--hardware"], timeout=10) if which("numactl") else None

    def _cap_lspci_tree():
        return capture(["lspci", "-tvnn"], timeout=10) if which("lspci") else None

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_dmi = pool.submit(capture, ["dmidecode"], 20)
        f_lscpu = pool.submit(capture, ["lscpu", "-J"], 15)
        f_lsblk = pool.submit(
            capture,
            ["lsblk", "-J", "-b", "-o", "NAME,KNAME,PKNAME,PATH,TYPE,SIZE,MODEL,SERIAL,VENDOR,TRAN,ROTA,FSTYPE,UUID,MOUNTPOINT,MOUNTPOINTS"],
            15,
        )
        f_ip = pool.submit(capture, ["ip", "-j", "addr", "show"], 10)
        f_lspci = pool.submit(capture, ["lspci", "-vvv", "-D"], 20)
        f_nvme = pool.submit(_cap_nvme)
        f_sensors = pool.submit(_cap_sensors)
        f_lshw = pool.submit(_cap_lshw)
        f_numa = pool.submit(_cap_numactl)
        f_pcitree = pool.submit(_cap_lspci_tree)

        dmi_res = f_dmi.result()
        lscpu_res = f_lscpu.result()
        lsblk_res = f_lsblk.result()
        ip_res = f_ip.result()
        lspci_res = f_lspci.result()
        nv = f_nvme.result()
        sres = f_sensors.result()
        lshw_res = f_lshw.result()
        numa_res = f_numa.result()
        pcitree_res = f_pcitree.result()

    # 1. SMBIOS / dmidecode
    dmi = parse_dmidecode(dmi_res.stdout) if dmi_res.ok else {
        "system": {}, "bios": {}, "baseboard": {}, "memory_arrays": [], "dimms": [], "pci_slots": [], "psus": []
    }
    _save_raw(evidence_dir, "dmidecode.txt", dmi_res.stdout)

    # Fallback system identity from DMI sysfs / hostname when dmidecode is unavailable
    sys_id = dict(dmi.get("system") or {})
    if not sys_id.get("manufacturer"):
        sys_id["manufacturer"] = read_text("/sys/class/dmi/id/sys_vendor").strip() or None
    if not sys_id.get("model"):
        sys_id["model"] = read_text("/sys/class/dmi/id/product_name").strip() or None
    if not sys_id.get("serial_number"):
        sn = read_text("/sys/class/dmi/id/product_serial").strip()
        if sn:
            sys_id["serial_number"] = sn
            sys_id["service_tag"] = sn
    if not sys_id.get("uuid"):
        sys_id["uuid"] = read_text("/sys/class/dmi/id/product_uuid").strip() or None
    if not sys_id.get("service_tag"):
        sys_id["service_tag"] = sys_id.get("serial_number") or safe_name(platform.node(), "UNKNOWN")
        sys_id.setdefault("provenance", Provenance.INFERRED.value)

    sys_id.update({
        "hostname": platform.node(),
        "os_pretty": pretty_os,
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "bios": dmi.get("bios") or {"version": read_text("/sys/class/dmi/id/bios_version").strip() or None, "provenance": Provenance.OS.value},
        "baseboard": dmi.get("baseboard") or {},
    })

    # 2. CPU via lscpu
    _save_raw(evidence_dir, "lscpu.json", lscpu_res.stdout)
    cpu_info = parse_lscpu(lscpu_res.stdout) if lscpu_res.ok else {}
    if not cpu_info:
        cpu_info = {
            "logical_cpus": os.cpu_count(),
            "architecture": platform.machine(),
            "provenance": Provenance.OS.value,
        }
    numa_txt = ""
    if numa_res is not None:
        _save_raw(evidence_dir, "numactl_hardware.txt", numa_res.stdout)
        if numa_res.ok:
            numa_txt = numa_res.stdout
    cpu_topology = _discover_cpu_topology(cpu_info, numactl_text=numa_txt)
    cpu_info["topology"] = cpu_topology

    # 3. Memory
    mi = meminfo()
    dimms = dmi.get("dimms") or []
    populated_dimms = [d for d in dimms if d.get("populated")]
    dmi_total_mb = sum(d["size_mb"] for d in populated_dimms if d.get("size_mb"))
    os_total_bytes = mi.get("MemTotal", 0)
    os_avail_bytes = mi.get("MemAvailable", 0)
    ecc_types = [m.get("ecc") for m in dmi.get("memory_arrays", []) if m.get("ecc")]
    memory_info = {
        "total_installed_bytes": (dmi_total_mb * 1024 * 1024) if dmi_total_mb else os_total_bytes,
        "total_installed_source": Provenance.FIRMWARE.value if dmi_total_mb else Provenance.OS.value,
        "os_visible_bytes": os_total_bytes,
        "os_available_bytes": os_avail_bytes,
        "dimm_slots_total": len(dimms) if dimms else None,
        "dimm_slots_populated": len(populated_dimms) if dimms else None,
        "ecc_capability": ecc_types[0] if ecc_types else (Provenance.UNKNOWN.value),
        "dimms": dimms,
        "numa_nodes": cpu_info.get("numa_nodes", {}),
    }

    # 4. Storage: lsblk + PERCCLI2 + nvme list
    _save_raw(evidence_dir, "lsblk.json", lsblk_res.stdout)
    blk = parse_lsblk(lsblk_res.stdout) if lsblk_res.ok else {"blockdevices": [], "flat": {}}
    os_disks = [n for n in blk["blockdevices"] if n.get("type") == "disk"]

    # System disk tracing (kernel-backed topology)
    from app.safety.guards import _protected_extra_paths, identify_protected_disks
    prot = identify_protected_disks(
        read_text("/proc/mounts"),
        read_text("/proc/swaps"),
        _protected_extra_paths(),
    )
    system_disks = prot.disks

    # 6. PCIe (parse before storage assembly so HW RAID controller applicability is accurate)
    _save_raw(evidence_dir, "lspci_vvv.txt", lspci_res.stdout)
    pci_devs = parse_lspci_vvv(lspci_res.stdout) if lspci_res.ok else []

    perc = collect_perccli()
    if perc.get("available"):
        for k, txt in perc.get("raw", {}).items():
            _save_raw(evidence_dir, f"perccli_{k}.json", txt)

    nvme_list = []
    if nv is not None:
        _save_raw(evidence_dir, "nvme_list.json", nv.stdout)
        if nv.ok:
            try:
                nvme_list = json.loads(nv.stdout).get("Devices", [])
            except ValueError:
                pass

    raid_ctrls = _detect_raid_controllers(pci_devs, os_disks)
    from app.discovery.storage_disks import collect_physical_disk_audit
    audit_ev_dir = evidence_dir
    if audit_ev_dir is not None and str(audit_ev_dir) in ("", "."):
        audit_ev_dir = None
    pd_audit = collect_physical_disk_audit(
        lsblk_data=blk,
        perccli_data=perc,
        bmc_cfg=bmc_cfg,
        evidence_dir=audit_ev_dir,
        probe_passthrough=True,
    )
    storage_info = {
        "controllers": pd_audit.get("controllers") or perc.get("controllers", []),
        "raid_controllers_detected": raid_ctrls,
        "perccli_applicable": bool(raid_ctrls or perc.get("controllers") or perc.get("virtual_disks")),
        "perccli_available": perc.get("available", False),
        "perccli_binary": perc.get("binary"),
        "virtual_disks": perc.get("virtual_disks", []),
        "physical_disks": pd_audit.get("physical_disks") or perc.get("physical_disks", []),
        "physical_disk_audit": pd_audit,
        "nvme_devices": nvme_list,
        "os_disks": os_disks,
        "block_tree": blk["blockdevices"],
        "system_disks": sorted(system_disks),
        "protected_disk_unresolved": list(prot.unresolved),
        "boot_mounts": _discover_boot_devices(),
        "provenance": Provenance.FIRMWARE.value if perc.get("available") else Provenance.OS.value,
    }

    # 5. Network (parallelize ethtool reads per physical NIC)
    _save_raw(evidence_dir, "ip_addr.json", ip_res.stdout)
    ip_ifaces = parse_ip_addr_json(ip_res.stdout) if ip_res.ok else []

    def _inspect_iface(iface: dict[str, Any]) -> dict[str, Any]:
        ifname = iface.get("ifname") or ""
        sys_net = _sysfs_nic_details(ifname)
        et = {}
        if sys_net["is_physical"] and which("ethtool"):
            e_info = capture(["ethtool", ifname], timeout=8)
            e_drv = capture(["ethtool", "-i", ifname], timeout=8)
            e_perm = capture(["ethtool", "-P", ifname], timeout=8)
            e_stat = capture(["ethtool", "-S", ifname], timeout=8)
            e_mod = capture(["ethtool", "-m", ifname], timeout=8)
            et = parse_ethtool(e_info.stdout, e_drv.stdout, e_perm.stdout, e_stat.stdout, e_mod.stdout)
            _save_raw(evidence_dir, f"ethtool_{safe_name(ifname)}.txt",
                      e_info.stdout + "\n" + e_drv.stdout + "\n" + e_perm.stdout)
        op_norm = str(iface.get("operstate") or "unknown").lower()
        link_det = et.get("link_detected")
        carrier = sys_net.get("carrier")
        link_up = bool(op_norm == "up" or carrier is True or (link_det is True and op_norm != "down"))
        iface_type = sys_net["interface_type"]
        if str(iface.get("link_type") or "").lower() == "infiniband":
            iface_type = "infiniband"
        return {
            **iface,
            **sys_net,
            "operstate": op_norm,
            "interface_type": iface_type,
            "link_up": link_up,
            "driver": et.get("driver"),
            "firmware_version": et.get("firmware_version"),
            "speed": et.get("speed"),
            "speed_mbps": et.get("speed_mbps"),
            "duplex": et.get("duplex"),
            "link_detected": link_det,
            "supported_modes": et.get("supported_modes", []),
            "permanent_mac": et.get("permanent_mac") or iface.get("mac"),
            "transceiver": et.get("transceiver", {}),
            "error_counters": et.get("error_counters") or sys_net["sysfs_stats"],
            "provenance": Provenance.DETECTED.value,
        }

    non_lo = [i for i in ip_ifaces if (i.get("ifname") or "") != "lo"]
    with ThreadPoolExecutor(max_workers=min(4, max(1, len(non_lo)))) as pool:
        interfaces = list(pool.map(_inspect_iface, non_lo))

    pci_by_bdf: dict[str, dict[str, Any]] = {}
    for pd_item in pci_devs:
        bdf = str(pd_item.get("bdf") or "").lower()
        if bdf:
            pci_by_bdf[bdf] = pd_item
            if bdf.startswith("0000:"):
                pci_by_bdf[bdf[5:]] = pd_item

    from app.safety.guards import detect_management_interfaces
    mgmt_ifaces = detect_management_interfaces({"network": {"interfaces": interfaces}})
    for iface in interfaces:
        iface["is_management"] = iface["ifname"] in mgmt_ifaces
        pbdf = str(iface.get("pci_address") or "").lower()
        pdev = pci_by_bdf.get(pbdf)
        if pdev:
            pname = str(pdev.get("name") or "")
            iface.setdefault("pci_name", pname)
            if pname and not iface.get("model"):
                iface["model"] = pname
            iface.setdefault("pcie_link_speed", pdev.get("cur_link_speed"))
            iface.setdefault("pcie_link_width", pdev.get("cur_link_width"))

    network_info = {
        "interfaces": interfaces,
        "physical_ports": [i for i in interfaces if i.get("is_physical")],
        "management_interfaces": sorted(mgmt_ifaces),
    }

    # 7. Power & Cooling (collected before finalizing PCIe topology so Redfish slot labels can corroborate risers)
    sensors_data: dict[str, Any] = {"temperatures": [], "fans": [], "power": []}
    if sres is not None:
        _save_raw(evidence_dir, "sensors.json", sres.stdout)
        if sres.ok:
            sensors_data = parse_sensors_json(sres.stdout)

    ipmi_sdr: dict[str, Any] = {"temperatures": [], "fans": [], "psus": [], "power": []}
    if which("ipmitool"):
        ires = capture(["ipmitool", "sdr", "list"], timeout=15)
        _save_raw(evidence_dir, "ipmitool_sdr.txt", ires.stdout)
        if ires.ok:
            ipmi_sdr = parse_ipmitool_sdr(ires.stdout)

    rf = collect_redfish(bmc_cfg) if bmc_cfg else {"available": False}
    psus = rf.get("psus") or ipmi_sdr.get("psus") or dmi.get("psus") or []
    power_info = {
        "psus": psus,
        "fans": rf.get("fans") or ipmi_sdr.get("fans") or sensors_data.get("fans") or [],
        "temperatures": sensors_data.get("temperatures") or rf.get("temperatures") or ipmi_sdr.get("temperatures") or [],
        "power_watts": rf.get("power_watts"),
        "power_redundancy": rf.get("power_redundancy") or [],
        "redfish_available": bool(rf.get("available")),
    }

    if pcitree_res is not None:
        _save_raw(evidence_dir, "lspci_tree.txt", pcitree_res.stdout)
    pcie_topo = _discover_pcie_topology(
        pci_devs,
        dmi.get("pci_slots", []),
        cpu_topology,
        interfaces,
        storage_info,
        redfish_slots=rf.get("pcie_slots"),
    )
    pcie_info = {
        "devices": pci_devs,
        "pcie_devices": [d for d in pci_devs if d.get("is_pcie")],
        "smbios_slots": dmi.get("pci_slots", []),
        "topology": pcie_topo,
    }

    # Optional lshw raw capture
    if lshw_res is not None:
        _save_raw(evidence_dir, "lshw.json", lshw_res.stdout)

    inv = {
        "discovered_at": now_iso(),
        "live_discovered": True,
        "system_identity": sys_id,
        "cpu": cpu_info,
        "memory": memory_info,
        "storage": storage_info,
        "network": network_info,
        "pcie": pcie_info,
        "power_cooling": power_info,
    }
    inv["hardware_fingerprint"] = compute_hardware_fingerprint(inv)
    return inv

