"""Automatic hardware discovery and normalization across all 7 hardware domains."""
from __future__ import annotations

import hashlib
import json
import os
import platform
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
    parse_sensors_json,
)
from app.adapters.perccli import collect_perccli
from app.adapters.redfish import collect_redfish
from app.models import Provenance
from app.util import capture, meminfo, now_iso, read_text, safe_name, which, write_text


def _save_raw(evidence_dir: Path | None, name: str, text: str) -> None:
    if evidence_dir and text:
        write_text(evidence_dir / "discovery" / name, text)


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

        dmi_res = f_dmi.result()
        lscpu_res = f_lscpu.result()
        lsblk_res = f_lsblk.result()
        ip_res = f_ip.result()
        lspci_res = f_lspci.result()
        nv = f_nvme.result()
        sres = f_sensors.result()
        lshw_res = f_lshw.result()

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
    storage_info = {
        "controllers": perc.get("controllers", []),
        "raid_controllers_detected": raid_ctrls,
        "perccli_applicable": bool(raid_ctrls or perc.get("controllers") or perc.get("virtual_disks")),
        "perccli_available": perc.get("available", False),
        "perccli_binary": perc.get("binary"),
        "virtual_disks": perc.get("virtual_disks", []),
        "physical_disks": perc.get("physical_disks", []),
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

    from app.safety.guards import detect_management_interfaces
    mgmt_ifaces = detect_management_interfaces({"network": {"interfaces": interfaces}})
    for iface in interfaces:
        iface["is_management"] = iface["ifname"] in mgmt_ifaces

    network_info = {
        "interfaces": interfaces,
        "physical_ports": [i for i in interfaces if i.get("is_physical")],
        "management_interfaces": sorted(mgmt_ifaces),
    }

    pcie_info = {
        "devices": pci_devs,
        "pcie_devices": [d for d in pci_devs if d.get("is_pcie")],
        "smbios_slots": dmi.get("pci_slots", []),
    }

    # 7. Power & Cooling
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

    # Optional lshw raw capture
    if lshw_res is not None:
        _save_raw(evidence_dir, "lshw.json", lshw_res.stdout)

    inv = {
        "discovered_at": now_iso(),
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

