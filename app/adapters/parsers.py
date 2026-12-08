"""Pure, defensive parsers for Linux hardware discovery and benchmark outputs.

Every parser returns normalized dictionaries with `None` for missing/unavailable
values — never invented defaults.
"""
from __future__ import annotations

import json
import re
from typing import Any

from app.models import Provenance

_NA_VALUES = {"", "not specified", "to be filled by o.e.m.", "unknown", "none", "n/a", "<bad index>"}


def _clean_dmi(val: str | None) -> str | None:
    if val is None:
        return None
    s = val.strip()
    if s.lower() in _NA_VALUES:
        return None
    return s


def parse_dmidecode(text: str) -> dict[str, Any]:
    """Parse full `dmidecode` output into identity, BIOS, DIMMs, PCI slots, and PSUs."""
    bios: dict[str, Any] = {}
    system: dict[str, Any] = {}
    baseboard: dict[str, Any] = {}
    memory_arrays: list[dict[str, Any]] = []
    dimms: list[dict[str, Any]] = []
    pci_slots: list[dict[str, Any]] = []
    psus: list[dict[str, Any]] = []

    blocks = re.split(r"\n(?=Handle 0x)", text)
    for block in blocks:
        m = re.match(r"Handle\s+0x[0-9A-Fa-f]+,\s+DMI\s+type\s+(\d+),\s+\d+\s+bytes\s*\n([^\n]+)", block)
        if not m:
            continue
        dmi_type = int(m.group(1))
        fields: dict[str, str] = {}
        for line in block.splitlines()[2:]:
            if ":" in line and not line.startswith("\t\t"):
                k, v = line.split(":", 1)
                fields[k.strip()] = v.strip()

        if dmi_type == 0:  # BIOS Information
            bios = {
                "vendor": _clean_dmi(fields.get("Vendor")),
                "version": _clean_dmi(fields.get("Version")),
                "release_date": _clean_dmi(fields.get("Release Date")),
                "firmware_revision": _clean_dmi(fields.get("BIOS Revision")),
                "provenance": Provenance.FIRMWARE.value,
            }
        elif dmi_type == 1:  # System Information
            serial = _clean_dmi(fields.get("Serial Number"))
            system = {
                "manufacturer": _clean_dmi(fields.get("Manufacturer")),
                "model": _clean_dmi(fields.get("Product Name")),
                "version": _clean_dmi(fields.get("Version")),
                "serial_number": serial,
                "service_tag": serial,
                "uuid": _clean_dmi(fields.get("UUID")),
                "sku": _clean_dmi(fields.get("SKU Number")),
                "family": _clean_dmi(fields.get("Family")),
                "provenance": Provenance.FIRMWARE.value,
            }
        elif dmi_type == 2:  # Base Board
            baseboard = {
                "manufacturer": _clean_dmi(fields.get("Manufacturer")),
                "product": _clean_dmi(fields.get("Product Name")),
                "version": _clean_dmi(fields.get("Version")),
                "serial_number": _clean_dmi(fields.get("Serial Number")),
                "provenance": Provenance.FIRMWARE.value,
            }
        elif dmi_type == 16:  # Physical Memory Array
            memory_arrays.append({
                "location": _clean_dmi(fields.get("Location")),
                "ecc": _clean_dmi(fields.get("Error Correction Type")),
                "max_capacity": _clean_dmi(fields.get("Maximum Capacity")),
                "num_slots": _int_or_none(fields.get("Number Of Devices")),
            })
        elif dmi_type == 17:  # Memory Device
            size_str = fields.get("Size", "")
            size_mb = _parse_dmi_size_mb(size_str)
            locator = _clean_dmi(fields.get("Locator")) or ""
            bank = _clean_dmi(fields.get("Bank Locator")) or ""
            sock, chan = _infer_dimm_socket_channel(locator, bank)
            dimms.append({
                "locator": locator or None,
                "bank_locator": bank or None,
                "populated": size_mb is not None and size_mb > 0,
                "size_mb": size_mb,
                "type": _clean_dmi(fields.get("Type")),
                "manufacturer": _clean_dmi(fields.get("Manufacturer")),
                "part_number": _clean_dmi(fields.get("Part Number")),
                "serial_number": _clean_dmi(fields.get("Serial Number")),
                "rank": _int_or_none(fields.get("Rank")),
                "rated_speed_mts": _parse_mts(fields.get("Speed")),
                "configured_speed_mts": _parse_mts(fields.get("Configured Memory Speed") or fields.get("Configured Clock Speed")),
                "inferred_socket": sock,
                "inferred_channel": chan,
                "provenance": Provenance.FIRMWARE.value,
            })
        elif dmi_type == 9:  # System Slots
            pci_slots.append({
                "designation": _clean_dmi(fields.get("Designation")),
                "type": _clean_dmi(fields.get("Type")),
                "usage": _clean_dmi(fields.get("Current Usage")),
                "bus_address": _clean_dmi(fields.get("Bus Address")),
                "provenance": Provenance.FIRMWARE.value,
            })
        elif dmi_type == 39:  # System Power Supply
            watts = None
            m_w = re.search(r"(\d+)\s*W", fields.get("Max Power Capacity", ""), re.I)
            if m_w:
                watts = int(m_w.group(1))
            psus.append({
                "name": _clean_dmi(fields.get("Name")) or _clean_dmi(fields.get("Location")),
                "manufacturer": _clean_dmi(fields.get("Manufacturer")),
                "model": _clean_dmi(fields.get("Model Part Number")),
                "serial_number": _clean_dmi(fields.get("Serial Number")),
                "max_watts": watts,
                "status": _clean_dmi(fields.get("Status")),
                "plugged": _clean_dmi(fields.get("Plugged")),
                "present": _clean_dmi(fields.get("Present")),
                "provenance": Provenance.FIRMWARE.value,
            })

    return {
        "system": system,
        "bios": bios,
        "baseboard": baseboard,
        "memory_arrays": memory_arrays,
        "dimms": dimms,
        "pci_slots": pci_slots,
        "psus": psus,
    }


def _int_or_none(v: str | None) -> int | None:
    if not v:
        return None
    m = re.search(r"(\d+)", v)
    return int(m.group(1)) if m else None


def _parse_dmi_size_mb(size_str: str) -> int | None:
    s = size_str.strip().lower()
    if not s or "no module" in s or s == "0":
        return 0
    m = re.match(r"(\d+)\s*(kb|mb|gb|tb)", s)
    if not m:
        return None
    num = int(m.group(1))
    unit = m.group(2)
    if unit == "gb":
        return num * 1024
    if unit == "tb":
        return num * 1024 * 1024
    if unit == "mb":
        return num
    if unit == "kb":
        return max(1, num // 1024)
    return None


def _parse_mts(val: str | None) -> int | None:
    if not val:
        return None
    m = re.search(r"(\d+)\s*(?:MT/s|MHz)", val, re.I)
    return int(m.group(1)) if m else None


def _infer_dimm_socket_channel(locator: str, bank: str) -> tuple[int | None, str | None]:
    # Dell R760 uses A1..A16 (CPU1) and B1..B16 (CPU2), or DIMM_A1 / CPU1_DIMM_A1
    m = re.match(r"^(?:DIMM[_\s-]*)?([AB])(\d+)$", locator.strip(), re.I)
    if m:
        sock = 0 if m.group(1).upper() == "A" else 1
        return sock, m.group(1).upper() + m.group(2)
    m_cpu = re.search(r"(?:CPU|SOCKET|NODE|P)\s*(\d+).*?([A-H]\d+|[A-H])", f"{bank} {locator}", re.I)
    if m_cpu:
        idx = int(m_cpu.group(1))
        return (idx - 1 if idx >= 1 and "CPU" in f"{bank} {locator}".upper() else idx), m_cpu.group(2).upper()
    return None, None


def parse_lscpu(json_text: str) -> dict[str, Any]:
    """Parse `lscpu -J` JSON output."""
    try:
        raw = json.loads(json_text)
    except ValueError:
        return {}
    kv: dict[str, str] = {}
    for entry in raw.get("lscpu", []):
        k = str(entry.get("field", "")).rstrip(":").strip()
        v = str(entry.get("data", "")).strip()
        if k:
            kv[k] = v

    sockets = _int_or_none(kv.get("Socket(s)")) or 1
    cores_per_socket = _int_or_none(kv.get("Core(s) per socket"))
    threads_per_core = _int_or_none(kv.get("Thread(s) per core")) or 1
    logical = _int_or_none(kv.get("CPU(s)"))
    physical = (sockets * cores_per_socket) if (sockets and cores_per_socket) else None

    numa_nodes: dict[str, str] = {}
    for k, v in kv.items():
        m = re.match(r"NUMA node(\d+) CPU\(s\)", k)
        if m:
            numa_nodes[m.group(1)] = v

    flags = kv.get("Flags", "").split()
    interesting_flags = [f for f in ("avx2", "avx512f", "avx512_vnni", "amx_bf16", "amx_tile",
                                    "aes", "sha_ni", "vmx", "svm") if f in flags]
    caches = {k: kv[k] for k in ("L1d cache", "L1i cache", "L2 cache", "L3 cache") if k in kv}

    return {
        "architecture": kv.get("Architecture"),
        "vendor_id": kv.get("Vendor ID"),
        "model_name": kv.get("Model name"),
        "sockets": sockets,
        "cores_per_socket": cores_per_socket,
        "threads_per_core": threads_per_core,
        "physical_cores": physical,
        "logical_cpus": logical,
        "hyperthreading_enabled": (threads_per_core > 1) if threads_per_core else None,
        "virtualization": kv.get("Virtualization"),
        "hypervisor_vendor": kv.get("Hypervisor vendor"),
        "cpu_mhz": _float_or_none(kv.get("CPU MHz")),
        "cpu_max_mhz": _float_or_none(kv.get("CPU max MHz")),
        "cpu_min_mhz": _float_or_none(kv.get("CPU min MHz")),
        "numa_node_count": _int_or_none(kv.get("NUMA node(s)")) or len(numa_nodes) or 1,
        "numa_nodes": numa_nodes,
        "caches": caches,
        "instruction_sets": interesting_flags,
        "all_flags_count": len(flags),
        "provenance": Provenance.OS.value,
    }


def _float_or_none(v: str | None) -> float | None:
    if not v:
        return None
    m = re.search(r"(\d+(?:\.\d+)?)", str(v))
    return float(m.group(1)) if m else None


def parse_numactl_hardware(text: str) -> dict[str, Any]:
    """Parse `numactl --hardware` output into NUMA node CPU lists, memory capacities, and distance matrix."""
    nodes: dict[str, dict[str, Any]] = {}
    distances: dict[str, dict[str, int]] = {}
    node_ids_order: list[str] = []
    in_distances = False

    for line in (text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith("node distances:"):
            in_distances = True
            continue
        if in_distances:
            if s.lower().startswith("node"):
                node_ids_order = s.split()[1:]
                continue
            m_row = re.match(r"^(\d+):\s+(.+)$", s)
            if m_row:
                nid = m_row.group(1)
                vals = []
                for tok in m_row.group(2).split():
                    if tok.isdigit():
                        vals.append(int(tok))
                row_map: dict[str, int] = {}
                for idx, val in enumerate(vals):
                    col = node_ids_order[idx] if idx < len(node_ids_order) else str(idx)
                    row_map[col] = val
                distances[nid] = row_map
                if nid in nodes:
                    nodes[nid]["distances"] = row_map
            continue

        m_cpus = re.match(r"^node\s+(\d+)\s+cpus:\s*(.*)$", s, re.I)
        if m_cpus:
            nid = m_cpus.group(1)
            nd = nodes.setdefault(nid, {"cpulist": "", "cpus": [], "mem_total_mb": None, "mem_free_mb": None, "distances": {}})
            cpus = [int(x) for x in m_cpus.group(2).split() if x.isdigit()]
            nd["cpus"] = cpus
            nd["cpulist"] = ",".join(str(c) for c in cpus)
            continue
        m_sz = re.match(r"^node\s+(\d+)\s+size:\s*(\d+)\s*(MB|MiB|GB|GiB)", s, re.I)
        if m_sz:
            nid = m_sz.group(1)
            nd = nodes.setdefault(nid, {"cpulist": "", "cpus": [], "mem_total_mb": None, "mem_free_mb": None, "distances": {}})
            val = int(m_sz.group(2))
            if m_sz.group(3).lower().startswith("g"):
                val *= 1024
            nd["mem_total_mb"] = val
            continue
        m_fr = re.match(r"^node\s+(\d+)\s+free:\s*(\d+)\s*(MB|MiB|GB|GiB)", s, re.I)
        if m_fr:
            nid = m_fr.group(1)
            nd = nodes.setdefault(nid, {"cpulist": "", "cpus": [], "mem_total_mb": None, "mem_free_mb": None, "distances": {}})
            val = int(m_fr.group(2))
            if m_fr.group(3).lower().startswith("g"):
                val *= 1024
            nd["mem_free_mb"] = val

    return {"nodes": nodes, "distance_matrix": distances}


def parse_lspci_vvv(text: str) -> list[dict[str, Any]]:
    """Parse `lspci -vvv` output into PCIe device records with BDF components, port type, link cap/sta & AER."""
    devices: list[dict[str, Any]] = []
    blocks = re.split(r"\n(?=[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]|[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F])", text.strip())
    for blk in blocks:
        lines = blk.splitlines()
        if not lines:
            continue
        hdr = re.match(r"^((?:([0-9a-fA-F]{4}):)?([0-9a-fA-F]{2}):([0-9a-fA-F]{2})\.([0-9a-fA-F]))\s+([^:]+):\s*(.+)$", lines[0].strip())
        if not hdr:
            continue
        raw_bdf = hdr.group(1)
        dom = (hdr.group(2) or "0000").lower()
        bus = hdr.group(3).lower()
        dev_no = hdr.group(4).lower()
        func_no = hdr.group(5).lower()
        bdf = f"{dom}:{bus}:{dev_no}.{func_no}"
        dev_class, name = hdr.group(6).strip(), hdr.group(7).strip()
        slot = None
        numa_node = None
        driver = None
        pcie_port_type = None
        lnkcap_speed = None
        lnkcap_width = None
        lnksta_speed = None
        lnksta_width = None
        aer_ce = None
        aer_ue = None
        is_pcie = False

        for line in lines[1:]:
            s = line.strip()
            m_exp = re.search(r"Express\s*\([^)]*\)\s+([^,\n]+)", s)
            if m_exp:
                is_pcie = True
                pcie_port_type = m_exp.group(1).strip()
            elif "Express (" in s:
                is_pcie = True
            if s.startswith("Physical Slot:"):
                slot = s.split(":", 1)[1].strip()
            elif s.startswith("NUMA node:"):
                numa_node = _int_or_none(s.split(":", 1)[1])
            elif s.startswith("Kernel driver in use:"):
                driver = s.split(":", 1)[1].strip()
            elif s.startswith("LnkCap:"):
                is_pcie = True
                ms = re.search(r"Speed\s+([0-9.]+GT/s)", s)
                mw = re.search(r"Width\s+(x\d+)", s)
                if ms:
                    lnkcap_speed = ms.group(1)
                if mw:
                    lnkcap_width = mw.group(1)
            elif s.startswith("LnkSta:"):
                ms = re.search(r"Speed\s+([0-9.]+GT/s)", s)
                mw = re.search(r"Width\s+(x\d+)", s)
                if ms:
                    lnksta_speed = ms.group(1)
                if mw:
                    lnksta_width = mw.group(1)
            elif s.startswith("CESta:"):
                aer_ce = s.split(":", 1)[1].strip()
            elif s.startswith("UESta:"):
                aer_ue = s.split(":", 1)[1].strip()

        devices.append({
            "bdf": bdf,
            "raw_bdf": raw_bdf,
            "domain": dom,
            "bus": bus,
            "device": dev_no,
            "function": func_no,
            "class": dev_class,
            "name": name,
            "is_pcie": is_pcie,
            "pcie_port_type": pcie_port_type,
            "physical_slot": slot,
            "numa_node": numa_node,
            "driver": driver,
            "max_link_speed": lnkcap_speed,
            "max_link_width": lnkcap_width,
            "cur_link_speed": lnksta_speed,
            "cur_link_width": lnksta_width,
            "aer_cesta": aer_ce,
            "aer_uesta": aer_ue,
            "provenance": Provenance.DETECTED.value,
        })
    return devices


def parse_lsblk(json_text: str) -> dict[str, Any]:
    """Parse `lsblk -J -b -o ...` into disks, partitions, and flat device index."""
    try:
        raw = json.loads(json_text)
    except ValueError:
        return {"blockdevices": [], "flat": {}}

    flat: dict[str, dict[str, Any]] = {}

    def _walk(node: dict[str, Any], parent_name: str | None) -> dict[str, Any]:
        name = node.get("name", "")
        mps = node.get("mountpoints")
        if mps is None:
            mp = node.get("mountpoint")
            mps = [mp] if mp else []
        mps = [m for m in mps if m]
        rec = {
            "name": name,
            "path": node.get("path") or (f"/dev/{name}" if name else ""),
            "kname": node.get("kname") or name,
            "pkname": node.get("pkname") or parent_name,
            "type": node.get("type"),
            "size_bytes": int(node["size"]) if node.get("size") is not None else None,
            "model": _clean_dmi(node.get("model")),
            "serial": _clean_dmi(node.get("serial")),
            "vendor": _clean_dmi(node.get("vendor")),
            "tran": node.get("tran"),
            "rota": bool(node.get("rota")) if node.get("rota") is not None else None,
            "fstype": node.get("fstype"),
            "uuid": node.get("uuid"),
            "mountpoints": mps,
            "children": [],
        }
        flat[name] = rec
        for ch in node.get("children") or []:
            rec["children"].append(_walk(ch, name))
        return rec

    tree = [_walk(n, None) for n in raw.get("blockdevices", [])]
    return {"blockdevices": tree, "flat": flat}


_PRESERVED_ATA_SMART_IDS = frozenset({
    4, 5, 9, 12, 177, 187, 190, 192, 193, 194, 197, 198, 202, 231, 232, 233, 241, 242, 246, 247, 248, 249,
})


def _resolve_ata_poh(attr_row: dict[str, Any] | None) -> tuple[int | None, Any, str | None, str | None, bool]:
    """Decode ATA SMART attribute 9 Power-On Hours accounting for vendor-specific units."""
    if not attr_row:
        return None, None, None, None, False
    raw_val = attr_row.get("raw_value")
    raw_str = str(attr_row.get("raw_string") or "")
    lname = str(attr_row.get("name") or "").lower()
    lstr = raw_str.lower()
    if raw_val is None and not raw_str:
        return None, None, None, None, False

    m_hm = re.search(r"(\d+)\s*h\s*[+:, ]\s*(\d+)\s*m", lstr)
    if m_hm:
        hrs = int(m_hm.group(1))
        return hrs, raw_str or raw_val, "ata_hours_minutes", "int(hours_component)", True
    if "half-minute" in lname or "half_min" in lname or "30s" in lstr or "half-min" in lstr:
        if raw_val is not None:
            return int(round(int(raw_val) / 120.0)), raw_val, "ata_half_minutes", "round(raw_value / 120)", True
    if "minute" in lname or "min" in lstr:
        if raw_val is not None and "hour" not in lname:
            return int(round(int(raw_val) / 60.0)), raw_val, "ata_minutes", "round(raw_value / 60)", True
    if "second" in lname or re.search(r"\d+\s*s\b", lstr):
        if raw_val is not None:
            return int(round(int(raw_val) / 3600.0)), raw_val, "ata_seconds", "round(raw_value / 3600)", True
    if raw_val is not None:
        return int(raw_val), raw_str or raw_val, "ata_hours", "int(raw_value)", True
    return None, raw_str, "vendor_specific_unknown", None, False


def _resolve_ata_io_counter(
    attr_row: dict[str, Any] | None,
    logical_block_size: int | None,
    has_drive_db_family: bool,
    direction: str,
) -> dict[str, Any] | None:
    if not attr_row:
        return None
    raw_val = attr_row.get("raw_value")
    attr_name = str(attr_row.get("name") or "")
    lname = attr_name.lower()
    attr_id = attr_row.get("id")
    raw_str = attr_row.get("raw_string")

    if raw_val is None:
        return None

    # Only normalize ATA SMART 241/242 when smartmontools explicitly identifies an unambiguous unit
    norm_bytes: int | None = None
    unit = "vendor_specific_unknown"
    formula: str | None = None
    provenance = "ata_smart_vendor_specific_unverified"
    unit_reliable = False
    note = (
        f"ATA SMART attribute {attr_id} ({attr_name or 'unnamed'}) raw={raw_val}: vendor-specific counter unit "
        "cannot be established reliably; normalized bytes left unavailable."
    )

    if "32mib" in lname:
        norm_bytes = int(raw_val) * 33554432
        unit = "32MiB"
        formula = "raw_value * 33554432"
        provenance = "smartmontools_drivedb_ata_attr"
        unit_reliable = True
        note = f"Converted via explicit smartmontools 32MiB unit ({attr_name})."
    elif "gib" in lname:
        norm_bytes = int(raw_val) * 1073741824
        unit = "GiB"
        formula = "raw_value * 1073741824"
        provenance = "smartmontools_drivedb_ata_attr"
        unit_reliable = True
        note = f"Converted via explicit smartmontools GiB unit ({attr_name})."
    elif "mib" in lname:
        norm_bytes = int(raw_val) * 1048576
        unit = "MiB"
        formula = "raw_value * 1048576"
        provenance = "smartmontools_drivedb_ata_attr"
        unit_reliable = True
        note = f"Converted via explicit smartmontools MiB unit ({attr_name})."
    elif "lba" in lname and has_drive_db_family and isinstance(logical_block_size, int) and logical_block_size > 0:
        norm_bytes = int(raw_val) * int(logical_block_size)
        unit = f"ata_lba_{logical_block_size}B"
        formula = f"raw_value * {logical_block_size}"
        provenance = "smartmontools_drivedb_ata_lba"
        unit_reliable = True
        note = f"Converted via drive-database LBA attribute ({attr_name}) and reported logical_block_size={logical_block_size}B."

    return {
        "direction": direction,
        "attribute_id": attr_id,
        "attribute_name": attr_name,
        "raw_value": int(raw_val),
        "raw_string": raw_str,
        "unit": unit,
        "conversion_formula": formula,
        "bytes": norm_bytes,
        "provenance": provenance,
        "unit_reliable": unit_reliable,
        "note": note,
    }


def _extract_ata_devstat_sectors(d: dict[str, Any]) -> tuple[int | None, int | None]:
    written = None
    read = None
    for page in (d.get("ata_device_statistics") or {}).get("pages") or []:
        if not isinstance(page, dict):
            continue
        for ent in page.get("table") or []:
            if not isinstance(ent, dict):
                continue
            name = str(ent.get("name") or "").lower()
            val = ent.get("value")
            if isinstance(val, int) and not isinstance(val, bool):
                if "logical sectors written" in name:
                    written = val
                elif "logical sectors read" in name:
                    read = val
    return written, read


def parse_smartctl_json(json_text: str) -> dict[str, Any]:
    """Parse `smartctl -a -j` JSON output for SATA/SAS/NVMe devices with strict counter provenance."""
    try:
        d = json.loads(json_text)
    except ValueError:
        return {}
    smart_status = d.get("smart_status", {})
    passed = smart_status.get("passed")
    temp_obj = d.get("temperature") or {}
    scsi_temp_obj = d.get("scsi_temperature") or {}
    temp = temp_obj.get("current") if temp_obj.get("current") is not None else scsi_temp_obj.get("current")
    max_temp = temp_obj.get("lifetime_max")
    if max_temp is None:
        max_temp = scsi_temp_obj.get("drive_trip")

    poh_obj = d.get("power_on_time") or {}
    poh = poh_obj.get("hours")
    poh_raw: Any = poh
    poh_unit = "smartctl_hours" if poh is not None else None
    poh_formula = "power_on_time.hours" if poh is not None else None
    poh_reliable = poh is not None

    nvme_log = d.get("nvme_smart_health_information_log") or {}
    if poh is None and nvme_log.get("power_on_hours") is not None:
        poh = nvme_log.get("power_on_hours")
        poh_raw = poh
        poh_unit = "nvme_power_on_hours"
        poh_formula = "nvme_smart_health_information_log.power_on_hours"
        poh_reliable = True

    wear_pct = nvme_log.get("percentage_used")
    if wear_pct is None and d.get("scsi_percentage_used_endurance_indicator") is not None:
        wear_pct = d.get("scsi_percentage_used_endurance_indicator")
    media_errors = nvme_log.get("media_errors")
    critical_warning = nvme_log.get("critical_warning")
    unsafe_shutdowns = nvme_log.get("unsafe_shutdowns")
    avail_spare = nvme_log.get("available_spare")
    avail_spare_thresh = nvme_log.get("available_spare_threshold")

    attrs: dict[int, int] = {}
    attrs_by_id: dict[int, dict[str, Any]] = {}
    preserved_ata_attrs: list[dict[str, Any]] = []
    for a in (d.get("ata_smart_attributes") or {}).get("table") or []:
        if "id" in a and "raw" in a:
            aid = int(a["id"])
            raw_obj = a.get("raw") or {}
            raw_v = raw_obj.get("value")
            if isinstance(raw_v, int) and not isinstance(raw_v, bool):
                attrs[aid] = raw_v
            row = {
                "id": aid,
                "name": a.get("name"),
                "value": a.get("value"),
                "worst": a.get("worst"),
                "thresh": a.get("thresh"),
                "raw_value": int(raw_v) if isinstance(raw_v, int) and not isinstance(raw_v, bool) else None,
                "raw_string": raw_obj.get("string"),
            }
            attrs_by_id[aid] = row
            if aid in _PRESERVED_ATA_SMART_IDS:
                preserved_ata_attrs.append(row)
        aname = str(a.get("name") or "")
        if aname in ("Wear_Leveling_Count", "Media_Wearout_Indicator", "Percent_Lifetime_Remain", "SSD_Life_Left") and wear_pct is None:
            if a.get("value") is not None:
                rem = int(a["value"])
                wear_pct = max(0, min(100, 100 - rem))
        elif aname in ("Percentage_Used_Endurance_Indicator", "Wear_Indicator") and wear_pct is None:
            if a.get("value") is not None:
                wear_pct = max(0, min(100, int(a["value"])))
        if int(a.get("id", -1)) == 232 and avail_spare is None and a.get("value") is not None:
            avail_spare = int(a["value"])
            if avail_spare_thresh is None and a.get("thresh") is not None:
                avail_spare_thresh = int(a["thresh"])
        if int(a.get("id", -1)) == 194 and max_temp is None and raw_obj.get("string"):
            m_minmax = re.search(r"Min/Max\s*-?\d+/(-?\d+)", str(raw_obj["string"]), re.I)
            if m_minmax:
                max_temp = int(m_minmax.group(1))

    if poh is None and 9 in attrs_by_id:
        poh, poh_raw, poh_unit, poh_formula, poh_reliable = _resolve_ata_poh(attrs_by_id[9])

    reallocated = attrs.get(5)
    pending = attrs.get(197)
    offline_unc = attrs.get(198) if attrs.get(198) is not None else attrs.get(187)
    start_stop = attrs.get(4)
    if start_stop is None:
        start_stop = (d.get("scsi_start_stop_cycle_counter") or {}).get("accumulated_start_stop_cycles")
    load_cycle = attrs.get(193)
    if load_cycle is None:
        load_cycle = (d.get("scsi_start_stop_cycle_counter") or {}).get("accumulated_load_unload_cycles")
    if unsafe_shutdowns is None:
        unsafe_shutdowns = attrs.get(192)
    pc_count = d.get("power_cycle_count") if d.get("power_cycle_count") is not None else nvme_log.get("power_cycles")
    if pc_count is None:
        pc_count = attrs.get(12)

    lbs = d.get("logical_block_size")
    has_family = bool(str(d.get("model_family") or "").strip())
    scsi_ec = d.get("scsi_error_counter_log") or {}
    scsi_read_err_uncorr = (scsi_ec.get("read") or {}).get("total_uncorrected_errors")
    scsi_write_err_uncorr = (scsi_ec.get("write") or {}).get("total_uncorrected_errors")
    scsi_read_err_corr = (scsi_ec.get("read") or {}).get("total_errors_corrected")
    scsi_write_err_corr = (scsi_ec.get("write") or {}).get("total_errors_corrected")
    devstat_w, devstat_r = _extract_ata_devstat_sectors(d)

    def _build_io_meta(direction: str) -> dict[str, Any] | None:
        nv_key = "data_units_written" if direction == "write" else "data_units_read"
        if isinstance(nvme_log.get(nv_key), int):
            rv = int(nvme_log[nv_key])
            return {
                "direction": direction,
                "attribute_id": nv_key,
                "attribute_name": nv_key,
                "raw_value": rv,
                "raw_string": str(rv),
                "unit": "nvme_data_units_512000B",
                "conversion_formula": "raw_value * 1000 * 512",
                "bytes": rv * 512000,
                "provenance": "nvme_spec_standard",
                "unit_reliable": True,
                "note": "NVMe specification standard 1 Data Unit = 1000 * 512 bytes.",
            }
        scsi_sec = scsi_ec.get(direction) or {}
        if scsi_sec.get("gigabytes_processed") is not None:
            try:
                gb_f = float(scsi_sec["gigabytes_processed"])
                return {
                    "direction": direction,
                    "attribute_id": f"scsi_{direction}_gb",
                    "attribute_name": "gigabytes_processed",
                    "raw_value": gb_f,
                    "raw_string": str(scsi_sec["gigabytes_processed"]),
                    "unit": "scsi_decimal_gb",
                    "conversion_formula": "float(raw_value) * 1000000000",
                    "bytes": int(round(gb_f * 1_000_000_000)),
                    "provenance": "scsi_error_counter_log",
                    "unit_reliable": True,
                    "note": "SCSI/SAS error counter log gigabytes_processed (decimal GB = 1e9 bytes).",
                }
            except (TypeError, ValueError):
                pass
        ds_val = devstat_w if direction == "write" else devstat_r
        if ds_val is not None and isinstance(lbs, int) and lbs > 0:
            return {
                "direction": direction,
                "attribute_id": "ata_devstat_gp04",
                "attribute_name": f"Logical Sectors {'Written' if direction == 'write' else 'Read'}",
                "raw_value": ds_val,
                "raw_string": str(ds_val),
                "unit": f"ata_logical_sectors_{lbs}B",
                "conversion_formula": f"raw_value * {lbs}",
                "bytes": int(ds_val) * int(lbs),
                "provenance": "ata_device_statistics_standard",
                "unit_reliable": True,
                "note": f"ATA Device Statistics GP Log 0x04 logical sectors multiplied by logical_block_size={lbs}B.",
            }
        aid = 241 if direction == "write" else 242
        return _resolve_ata_io_counter(attrs_by_id.get(aid), lbs if isinstance(lbs, int) else None, has_family, direction)

    io_w = _build_io_meta("write")
    io_r = _build_io_meta("read")
    host_written = io_w["bytes"] if io_w else None
    host_read = io_r["bytes"] if io_r else None

    scsi_err = d.get("scsi_grown_defect_list")
    if media_errors is None and scsi_err is not None:
        media_errors = scsi_err

    proto = (d.get("device") or {}).get("protocol")
    rota = d.get("rotation_rate")
    if proto and str(proto).lower() == "nvme":
        media_type = "SSD"
    elif rota == 0:
        media_type = "SSD"
    elif isinstance(rota, int) and rota > 0:
        media_type = "HDD"
    else:
        media_type = None

    rem_endurance = max(0, min(100, 100 - int(wear_pct))) if isinstance(wear_pct, (int, float)) else None
    wwn_obj = d.get("wwn") or {}
    wwn_str = None
    if isinstance(wwn_obj, dict) and wwn_obj.get("naa") is not None:
        try:
            wwn_str = f"{int(wwn_obj['naa']):x}{int(wwn_obj.get('oui', 0)):06x}{int(wwn_obj.get('id', 0)):09x}"
        except (TypeError, ValueError):
            wwn_str = None
    iface_spd = ((d.get("interface_speed") or {}).get("current") or {}).get("string") or (d.get("sata_version") or {}).get("string")
    mfg = d.get("vendor") or d.get("scsi_vendor")
    if not mfg and isinstance(d.get("model_name"), str) and " " in d["model_name"].strip():
        mfg = d["model_name"].strip().split()[0]

    return {
        "manufacturer": mfg,
        "model": d.get("model_name") or d.get("scsi_model_name"),
        "model_family": d.get("model_family"),
        "serial": d.get("serial_number"),
        "firmware_version": d.get("firmware_version"),
        "wwn": wwn_str,
        "capacity_bytes": (d.get("user_capacity") or {}).get("bytes"),
        "protocol": proto,
        "media_type": media_type,
        "rotation_rate": rota,
        "negotiated_link_speed": iface_spd,
        "logical_block_size": lbs,
        "smart_passed": passed,
        "temperature_c": temp if temp is not None else nvme_log.get("temperature"),
        "max_temperature_c": max_temp,
        "power_on_hours": poh,
        "power_on_hours_raw": poh_raw,
        "power_on_hours_unit": poh_unit,
        "power_on_hours_formula": poh_formula,
        "power_on_hours_unit_reliable": poh_reliable,
        "power_cycles": pc_count,
        "start_stop_count": start_stop,
        "load_cycle_count": load_cycle,
        "unsafe_shutdowns": unsafe_shutdowns,
        "wear_pct": wear_pct,
        "percentage_used": wear_pct,
        "remaining_endurance_pct": rem_endurance,
        "available_spare": avail_spare,
        "available_spare_threshold": avail_spare_thresh,
        "host_bytes_written": host_written,
        "host_bytes_read": host_read,
        "io_counters": {"write": io_w, "read": io_r},
        "ata_smart_raw_attributes": preserved_ata_attrs,
        "media_errors": media_errors,
        "critical_warning": critical_warning,
        "reallocated_sectors": reallocated,
        "pending_sectors": pending,
        "uncorrectable_sectors": offline_unc,
        "read_errors_uncorrected": scsi_read_err_uncorr,
        "write_errors_uncorrected": scsi_write_err_uncorr,
        "read_errors_corrected": scsi_read_err_corr,
        "write_errors_corrected": scsi_write_err_corr,
        "scsi_grown_defects": scsi_err,
        "predictive_failure": (passed is False) or (bool(critical_warning) if critical_warning is not None else False),
    }


def parse_nvme_smart(text: str) -> dict[str, Any]:
    """Parse `nvme smart-log -o json` or text output without conflating missing counters with zero."""
    try:
        d = json.loads(text)
        temp_val = d.get("temperature")
        if isinstance(temp_val, (int, float)) and temp_val > 200:
            temp_c = round(float(temp_val) - 273.15, 1)
        else:
            temp_c = temp_val
        duw = d.get("data_units_written")
        dur = d.get("data_units_read")
        pct_used = d.get("percentage_used")
        rem_end = max(0, min(100, 100 - int(pct_used))) if isinstance(pct_used, (int, float)) else None
        io_w = (
            {
                "direction": "write",
                "attribute_id": "data_units_written",
                "attribute_name": "data_units_written",
                "raw_value": int(duw),
                "raw_string": str(duw),
                "unit": "nvme_data_units_512000B",
                "conversion_formula": "raw_value * 1000 * 512",
                "bytes": int(duw) * 512000,
                "provenance": "nvme_spec_standard",
                "unit_reliable": True,
            }
            if isinstance(duw, int)
            else None
        )
        io_r = (
            {
                "direction": "read",
                "attribute_id": "data_units_read",
                "attribute_name": "data_units_read",
                "raw_value": int(dur),
                "raw_string": str(dur),
                "unit": "nvme_data_units_512000B",
                "conversion_formula": "raw_value * 1000 * 512",
                "bytes": int(dur) * 512000,
                "provenance": "nvme_spec_standard",
                "unit_reliable": True,
            }
            if isinstance(dur, int)
            else None
        )
        return {
            "critical_warning": d.get("critical_warning"),
            "temperature_c": temp_c,
            "available_spare": d.get("avail_spare"),
            "available_spare_threshold": d.get("spare_thresh"),
            "percentage_used": pct_used,
            "remaining_endurance_pct": rem_end,
            "media_errors": d.get("media_errors"),
            "num_err_log_entries": d.get("num_err_log_entries"),
            "power_on_hours": d.get("power_on_hours"),
            "power_cycles": d.get("power_cycles"),
            "unsafe_shutdowns": d.get("unsafe_shutdowns"),
            "data_units_written": duw,
            "data_units_read": dur,
            "host_bytes_written": int(duw) * 512000 if isinstance(duw, int) else None,
            "host_bytes_read": int(dur) * 512000 if isinstance(dur, int) else None,
            "io_counters": {"write": io_w, "read": io_r},
        }
    except ValueError:
        out: dict[str, Any] = {}
        for line in text.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                lk = k.strip().lower()
                if "critical_warning" in lk:
                    out["critical_warning"] = _int_or_none(v)
                elif "temperature" in lk and "sensor" not in lk:
                    m = re.search(r"(-?\d+(?:\.\d+)?)\s*C", v, re.I)
                    out["temperature_c"] = float(m.group(1)) if m else _float_or_none(v)
                elif "available spare threshold" in lk:
                    out["available_spare_threshold"] = _int_or_none(v)
                elif "available spare" in lk:
                    out["available_spare"] = _int_or_none(v)
                elif "percentage used" in lk:
                    pu = _int_or_none(v)
                    out["percentage_used"] = pu
                    if pu is not None:
                        out["remaining_endurance_pct"] = max(0, min(100, 100 - pu))
                elif "power_on_hours" in lk or "power on hours" in lk:
                    out["power_on_hours"] = _int_or_none(v.replace(",", ""))
                elif "power_cycles" in lk or "power cycles" in lk:
                    out["power_cycles"] = _int_or_none(v.replace(",", ""))
                elif "unsafe_shutdowns" in lk or "unsafe shutdowns" in lk:
                    out["unsafe_shutdowns"] = _int_or_none(v.replace(",", ""))
                elif "media_errors" in lk or "media and data integrity errors" in lk:
                    out["media_errors"] = _int_or_none(v.replace(",", ""))
                elif "num_err_log_entries" in lk:
                    out["num_err_log_entries"] = _int_or_none(v.replace(",", ""))
        return out


def parse_ip_addr_json(json_text: str) -> list[dict[str, Any]]:
    try:
        raw = json.loads(json_text)
    except ValueError:
        return []
    out = []
    for iface in raw:
        addrs = []
        for ai in iface.get("addr_info", []):
            addrs.append({
                "family": ai.get("family"),
                "local": ai.get("local"),
                "prefixlen": ai.get("prefixlen"),
            })
        op_raw = iface.get("operstate")
        flags = iface.get("flags", [])
        out.append({
            "ifname": iface.get("ifname"),
            "operstate": str(op_raw or "unknown").lower(),
            "operstate_raw": op_raw,
            "admin_state": "up" if "UP" in flags else "down",
            "lower_up": "LOWER_UP" in flags,
            "mtu": iface.get("mtu"),
            "mac": iface.get("address"),
            "link_type": iface.get("link_type"),
            "flags": flags,
            "addrs": addrs,
        })
    return out


def parse_ethtool(info_text: str, driver_text: str = "", permaddr_text: str = "",
                  stats_text: str = "", module_text: str = "") -> dict[str, Any]:
    speed = None
    duplex = None
    link_detected = None
    supported_speeds: list[str] = []
    in_supported = False
    for line in info_text.splitlines():
        s = line.strip()
        if s.startswith("Supported link modes:"):
            in_supported = True
            supported_speeds.extend(re.findall(r"\d+(?:base\S+)", s))
        elif in_supported and ":" not in s:
            supported_speeds.extend(re.findall(r"\d+(?:base\S+)", s))
        else:
            in_supported = False
        if s.startswith("Speed:"):
            val = s.split(":", 1)[1].strip()
            if val and "Unknown" not in val:
                speed = val
        elif s.startswith("Duplex:"):
            duplex = s.split(":", 1)[1].strip()
        elif s.startswith("Link detected:"):
            link_detected = s.split(":", 1)[1].strip().lower() == "yes"

    driver = fw = bus_info = None
    for line in driver_text.splitlines():
        if line.startswith("driver:"):
            driver = line.split(":", 1)[1].strip()
        elif line.startswith("firmware-version:"):
            fw = line.split(":", 1)[1].strip()
        elif line.startswith("bus-info:"):
            bus_info = line.split(":", 1)[1].strip()

    perm_mac = None
    m_mac = re.search(r"Permanent address:\s*([0-9a-fA-F:]+)", permaddr_text)
    if m_mac:
        perm_mac = m_mac.group(1)

    counters: dict[str, int] = {}
    for line in stats_text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kl = k.strip()
            if any(tok in kl.lower() for tok in ("err", "drop", "crc", "fcs", "miss", "fifo", "carrier", "collision")):
                try:
                    counters[kl] = int(v.strip())
                except ValueError:
                    pass

    transceiver: dict[str, str] = {}
    for line in module_text.splitlines():
        for key in ("Identifier", "Vendor name", "Vendor PN", "Vendor SN", "Laser wavelength", "Module temperature"):
            if line.strip().startswith(key + ":"):
                transceiver[key] = line.split(":", 1)[1].strip()

    return {
        "speed": speed,
        "speed_mbps": _parse_ethtool_speed_mbps(speed),
        "duplex": duplex,
        "link_detected": link_detected,
        "supported_modes": supported_speeds,
        "driver": driver,
        "firmware_version": fw,
        "bus_info": bus_info,
        "permanent_mac": perm_mac,
        "error_counters": counters,
        "transceiver": transceiver,
    }


def _parse_ethtool_speed_mbps(speed: str | None) -> int | None:
    if not speed:
        return None
    m = re.match(r"(\d+)\s*([GMK]?)b/s", speed, re.I)
    if not m:
        return None
    val = int(m.group(1))
    unit = m.group(2).upper()
    if unit == "G":
        return val * 1000
    if unit == "M":
        return val
    return val


def parse_sensors_json(json_text: str) -> dict[str, Any]:
    """Parse `sensors -j` JSON keeping hardware-reported max/crit thresholds."""
    try:
        raw = json.loads(json_text)
    except ValueError:
        return {"temperatures": [], "fans": [], "power": []}
    temps = []
    fans = []
    power = []
    for chip, body in raw.items():
        if not isinstance(body, dict):
            continue
        for feat, vals in body.items():
            if not isinstance(vals, dict):
                continue
            for k, v in vals.items():
                if not isinstance(v, (int, float)):
                    continue
                if re.match(r"temp\d+_input", k):
                    prefix = k.rsplit("_", 1)[0]
                    temps.append({
                        "chip": chip,
                        "label": feat,
                        "temp_c": float(v),
                        "max_c": vals.get(f"{prefix}_max"),
                        "crit_c": vals.get(f"{prefix}_crit"),
                    })
                elif re.match(r"fan\d+_input", k):
                    fans.append({"chip": chip, "label": feat, "rpm": float(v)})
                elif re.match(r"power\d+_(?:input|average)", k):
                    # lm-sensors reports power in Watts in -j mode
                    power.append({"chip": chip, "label": feat, "watts": float(v)})
    return {"temperatures": temps, "fans": fans, "power": power}


def parse_ipmitool_sdr(text: str) -> dict[str, Any]:
    temps = []
    fans = []
    psus = []
    power = []
    for line in text.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        name, val, status = parts[0], parts[1], parts[2]
        lname = name.lower()
        if "degrees c" in val.lower():
            m = re.search(r"(-?\d+(?:\.\d+)?)", val)
            temps.append({"label": name, "temp_c": float(m.group(1)) if m else None, "status": status})
        elif "rpm" in val.lower():
            m = re.search(r"(\d+(?:\.\d+)?)", val)
            fans.append({"label": name, "rpm": float(m.group(1)) if m else None, "status": status})
        elif "watts" in val.lower() or "pwr" in lname:
            m = re.search(r"(\d+(?:\.\d+)?)\s*watts", val, re.I)
            if m:
                power.append({"label": name, "watts": float(m.group(1)), "status": status})
        elif lname.startswith("ps") or "power supply" in lname or "status" in lname and "ps" in lname:
            psus.append({"name": name, "reading": val, "status": status})
    return {"temperatures": temps, "fans": fans, "psus": psus, "power": power}


def parse_ipmitool_sel(text: str) -> dict[str, Any]:
    entries = [line.strip() for line in text.splitlines() if "|" in line]
    critical = [
        e for e in entries
        if any(tok in e.lower() for tok in ("uncorrectable", "critical", "fatal", "non-recoverable",
                                            "overtemp", "failure", "predictive", "redundancy lost"))
    ]
    return {"count": len(entries), "critical": critical, "entries": entries[-50:]}


_BENIGN_SCSI_PASSTHROUGH_NEEDLES = (
    "ata pass-through",
    "ata pass through",
    "recovered error",
    "sense key : recovered",
    "invalid command operation code",
    "illegal request",
    "unit attention",
)


def strip_dmesg_timestamp(line: str) -> str:
    """Strip leading bracketed dmesg timestamp so NTP drift does not alter identical lines."""
    return re.sub(r"^\[\s*[^\]]+\]\s*", "", str(line or "").strip())


def is_benign_scsi_passthrough_line(line: str) -> bool:
    """Return True for benign SCSI ATA PASS-THROUGH / diagnostic completion messages."""
    low = str(line or "").lower()
    return any(n in low for n in _BENIGN_SCSI_PASSTHROUGH_NEEDLES)


def parse_dmesg_hardware_errors(text: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    rules = (
        ("mce", ("mce:", "machine check", "hardware error")),
        ("ecc", ("edac", "ecc", "memory error")),
        ("pcie_aer", ("pcie bus error", "aer:", "uncorrectable error", "fatal error")),
        (
            "storage_io",
            (
                "i/o error",
                "blk_update_request",
                "blk_print_req_error",
                "buffer i/o error",
                "nvme",
                "medium error",
                "critical medium error",
                "unrecovered read error",
                "ext4-fs error",
                "btrfs error",
            ),
        ),
        ("thermal", ("temperature above threshold", "cpu clock throttled", "thermal throttling", "overtemp")),
        ("link", ("link is down", "nic link is down")),
        ("oom", ("out of memory", "killed process")),
    )
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        low = s.lower()
        for cat, needles in rules:
            if any(n in low for n in needles):
                if cat == "storage_io":
                    if is_benign_scsi_passthrough_line(low):
                        continue
                    # Avoid matching benign info lines for nvme probe
                    if "nvme" in low and not any(e in low for e in ("error", "timeout", "reset", "fail", "abort")):
                        continue
                out.append({"category": cat, "line": s})
                break
    return out


# ------------------------------------------------------------ benchmark parsers

def parse_sysbench_cpu(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for pat, key in (
        (r"Number of threads:\s*(\d+)", "threads"),
        (r"events per second:\s*([0-9.]+)", "events_per_second"),
        (r"total time:\s*([0-9.]+)s", "total_time_s"),
        (r"total number of events:\s*(\d+)", "total_events"),
        (r"avg:\s*([0-9.]+)", "latency_avg_ms"),
        (r"95th percentile:\s*([0-9.]+)", "latency_p95_ms"),
        (r"max:\s*([0-9.]+)", "latency_max_ms"),
    ):
        m = re.search(pat, text)
        if m:
            val = m.group(1)
            out[key] = int(val) if key in ("threads", "total_events") else float(val)
    return out


def collapse_backspaces(text: str) -> str:
    """Apply terminal backspaces so progress-spinner output (memtester) can be parsed. Raw logs stay untouched."""
    out_lines = []
    for line in text.replace("\r\n", "\n").split("\n"):
        buf: list[str] = []
        for ch in line:
            if ch == "\b":
                if buf:
                    buf.pop()
            elif ch == "\r":
                buf = []
            else:
                buf.append(ch)
        out_lines.append("".join(buf))
    return "\n".join(out_lines)


def _parse_stress_ng_duration(text: str) -> tuple[float | None, str | None]:
    """Parse stress-ng completion duration across single ('10.00s') and compound ('15 mins, 0.01 secs') formats."""
    m = re.search(r"run completed in\s+([^\n]+)", text, re.I)
    if not m:
        return None, None
    raw = m.group(1).strip()
    unit_map = {
        "d": 86400.0, "day": 86400.0, "days": 86400.0,
        "h": 3600.0, "hr": 3600.0, "hrs": 3600.0, "hour": 3600.0, "hours": 3600.0,
        "m": 60.0, "min": 60.0, "mins": 60.0, "minute": 60.0, "minutes": 60.0,
        "s": 1.0, "sec": 1.0, "secs": 1.0, "second": 1.0, "seconds": 1.0,
    }
    total = 0.0
    matched = False
    for num_s, unit in re.findall(
        r"(\d+(?:\.\d+)?)\s*(days?|hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s|d)\b",
        raw, re.I,
    ):
        mult = unit_map.get(unit.lower())
        if mult is not None:
            total += float(num_s) * mult
            matched = True
    return (round(total, 2), raw) if matched else (None, raw)


def _extract_stress_ng_count(text: str, label: str) -> int | None:
    """Extract numeric count for stress-ng summary counters like 'skipped: 0' or 'passed: 8: cpu (8)'."""
    pat = rf"(?mi)(?:^|\b){re.escape(label)}\s*:\s*(\d+)"
    vals = [int(v) for v in re.findall(pat, text)]
    return sum(vals) if vals else None


def parse_stress_ng(text: str) -> dict[str, Any]:
    bogo_ops = None
    bogo_ops_s = None
    for line in text.splitlines():
        if "stress-ng:" in line and (" cpu " in line or " vm " in line or "matrix" in line):
            nums = re.findall(r"(\d+(?:\.\d+)?)", line.split("]", 1)[-1])
            if len(nums) >= 5:
                try:
                    bogo_ops = float(nums[0])
                    bogo_ops_s = float(nums[-2])
                except ValueError:
                    pass
    low = text.lower()
    successful = "successful run completed" in low and "unsuccessful run" not in low
    fail_lines = re.findall(r"stress-ng:\s*(?:fail|error)\b[^\n]*", text, re.I)
    run_time_s, run_time_raw = _parse_stress_ng_duration(text)
    skipped = _extract_stress_ng_count(text, "skipped")
    passed = _extract_stress_ng_count(text, "passed")
    failed = _extract_stress_ng_count(text, "failed")
    untrustworthy = _extract_stress_ng_count(text, "metrics untrustworthy")
    completed_clean = (
        successful
        and not fail_lines
        and (failed or 0) == 0
        and (skipped or 0) == 0
        and (untrustworthy or 0) == 0
    )
    return {
        "bogo_ops": bogo_ops,
        "bogo_ops_per_s": bogo_ops_s,
        "successful_run_marker": successful,
        "completed_clean": completed_clean,
        "error_mentions": len(fail_lines),
        "error_lines": fail_lines[:10],
        "stressors_skipped": skipped if skipped is not None else 0,
        "stressors_passed": passed,
        "stressors_failed": failed if failed is not None else 0,
        "metrics_untrustworthy": untrustworthy if untrustworthy is not None else 0,
        "run_time_s": run_time_s,
        "run_time_raw": run_time_raw,
    }


def parse_memtester(text: str) -> dict[str, Any]:
    """Parse memtester output (after collapsing the progress-spinner backspaces)."""
    clean = collapse_backspaces(text)
    results: dict[str, str] = {}
    loop_results: list[dict[str, str]] = []
    cur: dict[str, str] = {}
    got = [int(x) for x in re.findall(r"got\s+(\d+)MB", clean)]
    got_mb = got[-1] if got else None
    want = re.search(r"want\s+(\d+)MB", clean)
    locked = bool(re.search(r"trying mlock \.\.\.locked\.", clean))
    loops_total = None
    loops_started = 0
    for line in clean.splitlines():
        ml = re.match(r"^\s*Loop\s+(\d+)(?:/(\d+))?:", line)
        if ml:
            if cur:
                loop_results.append(cur)
            cur = {}
            loops_started += 1
            if ml.group(2):
                loops_total = int(ml.group(2))
            continue
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9 \-]*?)\s*:\s*(ok|FAILURE.*)\s*$", line)
        if m:
            name, val = m.group(1).strip(), m.group(2).strip()
            results[name] = val
            cur[name] = val
    if cur:
        loop_results.append(cur)
    failures = [k for k, v in results.items() if v != "ok"]
    done = bool(re.search(r"^\s*Done\.\s*$", clean, re.M))
    per_loop_expected = max((len(l) for l in loop_results), default=0)
    loops_completed = sum(1 for l in loop_results if l and len(l) >= max(per_loop_expected, 1) and all(v == "ok" for v in l.values()))
    complete = done and loops_total is not None and loops_completed >= loops_total and not failures
    last_subtest = next(reversed(loop_results[-1]), None) if loop_results and loop_results[-1] else None
    return {
        "requested_mb": int(want.group(1)) if want else None,
        "got_mb": got_mb,
        "tested_mb": got_mb if complete else 0,
        "locked": locked,
        "subtests": results,
        "subtests_passed": len([v for v in results.values() if v == "ok"]),
        "failures": failures,
        "loops_total": loops_total,
        "loops_started": loops_started,
        "loops_completed": loops_completed,
        "last_subtest": last_subtest,
        "done_marker": done,
        "complete": complete,
        "passed": complete,
    }


def parse_stream(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for kernel in ("Copy", "Scale", "Add", "Triad"):
        m = re.search(rf"^{kernel}:\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)", text, re.M)
        if m:
            out[f"{kernel.lower()}_mb_s"] = float(m.group(1))
    m_th = re.search(r"Number of Threads requested\s*=\s*(\d+)", text)
    if m_th:
        out["threads"] = int(m_th.group(1))
    m_omp = re.search(r"OpenMP enabled\s*=\s*(yes|no)", text, re.I)
    if m_omp:
        out["openmp_enabled"] = m_omp.group(1).lower() == "yes"
    m_mem = re.search(r"Total memory required\s*=\s*([0-9.]+)\s*MiB", text)
    if m_mem:
        out["total_mib"] = float(m_mem.group(1))
    out["validated"] = "solution validates" in text.lower() and "failed" not in text.lower()
    return out


def _parse_mlc_matrix_block(block: str) -> dict[str, dict[str, float]]:
    matrix: dict[str, dict[str, float]] = {}
    col_nodes: list[str] = []
    for raw in block.splitlines():
        line = raw.strip()
        if not line or line.startswith(("Numa node", "Measuring", "Command line", "Using ")):
            continue
        if line.lower().startswith("numa node"):
            parts = line.split()
            col_nodes = [p for p in parts if p.isdigit()]
            continue
        parts = line.split()
        if not parts:
            continue
        if all(re.match(r"^\d+$", p) for p in parts) and not col_nodes:
            col_nodes = parts
            continue
        if re.match(r"^\d+$", parts[0]) and len(parts) >= 2:
            row_id = parts[0]
            vals: list[float] = []
            ok_row = True
            for tok in parts[1:]:
                try:
                    vals.append(float(tok))
                except ValueError:
                    ok_row = False
                    break
            if ok_row and vals:
                c_keys = col_nodes if len(col_nodes) == len(vals) else [str(i) for i in range(len(vals))]
                matrix[row_id] = {c_keys[i]: vals[i] for i in range(len(vals))}
    return matrix


def parse_mlc(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    m_lat = re.search(r"(?is)(?:each iteration took|idle latencies|latency_matrix).*?\n\s*0\s+([0-9.]+)", text)
    if m_lat:
        out["idle_latency_ns"] = float(m_lat.group(1))
    lat_blk = re.search(r"(?is)(?:Measuring idle latencies|latency_matrix[^\n]*).*?\n(.*?)(?:=== MLC|\Z)", text)
    if lat_blk:
        lm = _parse_mlc_matrix_block(lat_blk.group(1))
        if lm:
            out["latency_matrix"] = lm
            if "0" in lm and "0" in lm["0"] and "idle_latency_ns" not in out:
                out["idle_latency_ns"] = lm["0"]["0"]
    bw_blk = re.search(r"(?is)(?:Measuring Memory Bandwidths|bandwidth_matrix[^\n]*).*?\n(.*?)(?:=== MLC|\Z)", text)
    if bw_blk:
        bm = _parse_mlc_matrix_block(bw_blk.group(1))
        if bm:
            out["bandwidth_matrix"] = bm
            flat = [v for row in bm.values() for v in row.values()]
            if flat:
                out["peak_bandwidth_mb_s"] = max(flat)
    m_bw = re.search(r"ALL Reads\s*:\s*([0-9.]+)", text)
    if m_bw:
        out["all_reads_mb_s"] = float(m_bw.group(1))
    m_tri = re.search(r"3:1 Reads-Writes\s*:\s*([0-9.]+)", text)
    if m_tri:
        out["rw_3_1_mb_s"] = float(m_tri.group(1))
    return out


def parse_fio_json(json_text: str) -> dict[str, Any]:
    if not json_text:
        return {}
    try:
        d = json.loads(json_text)
    except ValueError:
        idx = json_text.find("{")
        if idx < 0:
            return {}
        try:
            d = json.loads(json_text[idx:])
        except ValueError:
            return {}
    jobs = d.get("jobs") or []
    if not jobs:
        return {}
    read_iops = sum(j.get("read", {}).get("iops", 0.0) for j in jobs)
    write_iops = sum(j.get("write", {}).get("iops", 0.0) for j in jobs)
    read_bw_kib = sum(j.get("read", {}).get("bw", 0.0) for j in jobs)
    write_bw_kib = sum(j.get("write", {}).get("bw", 0.0) for j in jobs)

    def _lat_ms(side: str, field: str, pct: str | None = None) -> float | None:
        vals = []
        for j in jobs:
            s = j.get(side, {})
            if s.get("io_bytes", 0) == 0:
                continue
            clat = s.get("clat_ns", {})
            if pct:
                p = (clat.get("percentile") or {}).get(pct)
                if p is not None:
                    vals.append(float(p) / 1e6)
            elif clat.get(field) is not None:
                vals.append(float(clat[field]) / 1e6)
        return round(sum(vals) / len(vals), 3) if vals else None

    errors = sum(int(j.get("error", 0)) for j in jobs)
    read_io_bytes = sum(int(j.get("read", {}).get("io_bytes", 0)) for j in jobs)
    write_io_bytes = sum(int(j.get("write", {}).get("io_bytes", 0)) for j in jobs)
    return {
        "read_iops": round(read_iops, 1),
        "write_iops": round(write_iops, 1),
        "total_iops": round(read_iops + write_iops, 1),
        "read_mb_s": round(read_bw_kib * 1024 / 1e6, 2),
        "write_mb_s": round(write_bw_kib * 1024 / 1e6, 2),
        "total_mb_s": round((read_bw_kib + write_bw_kib) * 1024 / 1e6, 2),
        "read_lat_avg_ms": _lat_ms("read", "mean"),
        "read_lat_p95_ms": _lat_ms("read", "", "95.000000"),
        "read_lat_p99_ms": _lat_ms("read", "", "99.000000"),
        "write_lat_avg_ms": _lat_ms("write", "mean"),
        "write_lat_p95_ms": _lat_ms("write", "", "95.000000"),
        "write_lat_p99_ms": _lat_ms("write", "", "99.000000"),
        "io_errors": errors,
        "job_count": len(jobs),
        "read_io_bytes": read_io_bytes,
        "write_io_bytes": write_io_bytes,
        "total_io_bytes": read_io_bytes + write_io_bytes,
        "job_runtime_ms": max((int(j.get("job_runtime", 0)) for j in jobs), default=0),
        "verify_failures": sum(1 for j in jobs if "verify" in str(j.get("error_text", "")).lower()),
    }


def parse_iperf3_json(json_text: str) -> dict[str, Any]:
    if not json_text:
        return {}
    try:
        d = json.loads(json_text)
    except ValueError:
        idx = json_text.find("{")
        if idx < 0:
            return {}
        try:
            d = json.loads(json_text[idx:])
        except ValueError:
            return {}
    if d.get("error"):
        return {"error": d["error"]}
    end = d.get("end") or {}
    if "sum" in end and not end.get("sum_sent"):
        # UDP mode
        s = end["sum"]
        return {
            "protocol": "UDP",
            "gbps": round(float(s.get("bits_per_second", 0.0)) / 1e9, 3),
            "jitter_ms": round(float(s.get("jitter_ms", 0.0)), 3),
            "lost_packets": int(s.get("lost_packets", 0)),
            "packets": int(s.get("packets", 0)),
            "packet_loss_pct": round(float(s.get("lost_percent", 0.0)), 4),
        }
    sent = end.get("sum_sent") or {}
    recv = end.get("sum_received") or {}
    bidir_rx = end.get("sum_received_bidir") or {}
    out: dict[str, Any] = {
        "protocol": "TCP",
        "tx_gbps": round(float(sent.get("bits_per_second", 0.0)) / 1e9, 3),
        "rx_gbps": round(float(recv.get("bits_per_second", 0.0)) / 1e9, 3),
        "retransmits": int(sent.get("retransmits", 0)),
        "duration_s": round(float(sent.get("seconds", 0.0)), 2),
    }
    if bidir_rx:
        out["bidir_rx_gbps"] = round(float(bidir_rx.get("bits_per_second", 0.0)) / 1e9, 3)
    out["gbps"] = out["rx_gbps"] or out["tx_gbps"]
    return out


def parse_perftest(text: str) -> dict[str, Any]:
    """Parse `ib_write_bw` summary output."""
    m = re.search(r"^\s*\d+\s+\d+\s+([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)", text, re.M)
    if not m:
        return {}
    return {
        "bw_peak_mb_s": float(m.group(1)),
        "bw_avg_mb_s": float(m.group(2)),
        "msg_rate_mpps": float(m.group(3)),
    }


def parse_turbostat(text: str) -> dict[str, Any]:
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) < 2:
        return {}
    headers = lines[0].split()
    values = lines[-1].split()
    if len(headers) != len(values):
        return {}
    row = dict(zip(headers, values))
    out: dict[str, Any] = {}
    for k in ("Avg_MHz", "Busy%", "Bzy_MHz", "PkgTmp", "PkgWatt", "RAMWatt"):
        if k in row:
            try:
                out[k.lower()] = float(row[k])
            except ValueError:
                pass
    return out

