"""Read-only Physical Disk Inventory, Usage/Endurance, and Health Audit Engine.

Supports Dell PERC H965i (PERC 12 / mpi3mr) unconfigured physical disks (zero
Virtual Disks), RAID Virtual Disks, Non-RAID/JBOD disks, SAS/SATA HDDs/SSDs,
and NVMe SSDs across perccli2, smartctl passthrough, nvme-cli, iDRAC9 Redfish,
and Linux sysfs without executing any write or configuration-modifying operation.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_nvme_smart, parse_smartctl_json
from app.adapters.perccli import collect_perccli
from app.adapters.redfish import collect_storage_redfish
from app.profiles import (
    STORAGE_PERF_EXCLUSION_REASON,
    STORAGE_PERF_TEST_IDS,
    is_storage_performance_excluded,
)
from app.util import capture, human_bytes, now_iso, read_text, redact_obj, safe_name, which, write_json, write_text

COUNTER_STATUSES = (
    "AVAILABLE",
    "NOT_SUPPORTED",
    "NOT_AVAILABLE",
    "COLLECTION_FAILED",
    "CONFLICTING_DATA",
)

__all__ = [
    "COUNTER_STATUSES",
    "STORAGE_PERF_EXCLUSION_REASON",
    "STORAGE_PERF_TEST_IDS",
    "collect_physical_disk_audit",
    "is_storage_performance_excluded",
    "reconcile_physical_disks",
]


def _norm_serial(val: Any) -> str:
    s = str(val or "").strip().upper()
    s = re.sub(r"[^A-Z0-9_-]", "", s)
    if s in ("", "NONE", "UNKNOWN", "NA", "SERIAL", "N/A", "NOTSPECIFIED"):
        return ""
    return s


def _norm_wwn(val: Any) -> str:
    s = str(val or "").strip().lower().removeprefix("0x")
    return re.sub(r"[^a-f0-9]", "", s)


def _norm_slot(val: Any) -> str:
    s = str(val or "").strip()
    if ":" in s:
        s = s.split(":")[-1].strip()
    m = re.search(r"(\d+)$", s)
    return m.group(1).lstrip("0") or "0" if m else s.lower()


def _norm_media(val: Any, iface: Any = None, rota: bool | None = None, model: Any = None) -> str:
    sv = str(val or "").strip().upper()
    si = str(iface or "").strip().upper()
    sm = str(model or "").strip().upper()
    if sv in ("SSD", "SOLID STATE", "SOLID STATE DRIVE", "SOLID STATE DEVICE"):
        return "SSD"
    if sv in ("HDD", "ROTATIONAL", "HARD DISK DRIVE"):
        return "HDD"
    if "NVME" in si or "NVME" in sm or rota is False:
        return "SSD"
    if rota is True:
        return "HDD"
    return sv or "Unknown"


def _norm_iface(val: Any, model: Any = None, dev_path: Any = None) -> str:
    sv = str(val or "").strip().upper()
    sm = str(model or "").strip().upper()
    dp = str(dev_path or "").strip().lower()
    if "NVME" in sv or "PCIE" in sv or "/dev/nvme" in dp:
        return "NVMe"
    if "SAS" in sv:
        return "SAS"
    if "SATA" in sv or "ATA" in sv:
        return "SATA"
    if "SSD" in sm and "NVME" in sm:
        return "NVMe"
    return sv or "Unknown"


def _is_virtual_disk_os_device(dev_info: dict[str, Any], vd_os_devs: set[str]) -> bool:
    path = str(dev_info.get("path") or f"/dev/{dev_info.get('name', '')}")
    if path in vd_os_devs or str(dev_info.get("name") or "") in vd_os_devs:
        return True
    model = str(dev_info.get("model") or "").upper()
    vendor = str(dev_info.get("vendor") or "").upper()
    if any(tok in model for tok in ("PERC H", "VIRTUAL DISK", "MR9", "MEGARAID", "LOGICAL VOLUME")):
        return True
    if vendor == "DELL" and ("PERC" in model or "VD" in model):
        return True
    return False


def _discover_controller_sg_nodes(pci_bdf: str | None) -> list[str]:
    """Find read-only SCSI generic (/dev/sg*) or /dev/bus/* device nodes owned by a PCI controller BDF."""
    nodes: list[str] = []
    if pci_bdf:
        # PERCCLI PCI Address may look like '00:31:00:00' -> sysfs '0000:31:00.0'
        bdf = pci_bdf.strip()
        m = re.match(r"^(?:([0-9a-fA-F]{2,4}):)?([0-9a-fA-F]{2}):([0-9a-fA-F]{2})[:.]([0-9a-fA-F]+)$", bdf)
        if m:
            dom = (m.group(1) or "00").zfill(4)
            sys_bdf = f"{dom}:{m.group(2)}:{m.group(3)}.{m.group(4)}"
            pdir = Path(f"/sys/bus/pci/devices/{sys_bdf}")
            if pdir.is_dir():
                for sg in sorted(pdir.rglob("sg*")):
                    if sg.name.startswith("sg") and Path(f"/dev/{sg.name}").exists():
                        nodes.append(f"/dev/{sg.name}")
    return list(dict.fromkeys(nodes))


def _scan_smartctl_passthrough_targets() -> list[str]:
    """Ask `smartctl --scan-open -j` for safe controller device candidates (no writes)."""
    if not which("smartctl"):
        return []
    res = capture(["smartctl", "--scan-open", "-j"], timeout=15)
    if not res.stdout.strip():
        return []
    try:
        doc = json.loads(res.stdout)
    except ValueError:
        return []
    cands: list[str] = []
    for d in doc.get("devices") or []:
        if not isinstance(d, dict):
            continue
        name = str(d.get("name") or "")
        dtype = str(d.get("type") or "")
        if "megaraid" in dtype or "/dev/bus/" in name:
            cands.append(name)
    return list(dict.fromkeys(cands))


def _passthrough_drivers_for_pd(pd: dict[str, Any]) -> list[str]:
    intf = str(pd.get("interface_type") or pd.get("interface") or "").upper()
    if "SATA" in intf or "ATA" in intf:
        return ["sat+megaraid", "megaraid"]
    if "SAS" in intf or "SCSI" in intf:
        return ["scsi+megaraid", "megaraid"]
    return ["megaraid", "sat+megaraid", "scsi+megaraid"]


def _probe_perccli_pd_passthrough(
    perc: dict[str, Any],
    controller_devs: dict[Any, list[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Attempt strictly read-only smartctl passthrough for controller PDs (works with 0 VDs)."""
    records: list[dict[str, Any]] = []
    raw_captures: list[dict[str, Any]] = []
    if not which("smartctl"):
        return records, raw_captures

    scan_cands = _scan_smartctl_passthrough_targets()
    vd_by_ctrl: dict[Any, list[str]] = {}
    for vd in perc.get("virtual_disks") or []:
        os_dev = vd.get("os_device")
        if os_dev:
            vd_by_ctrl.setdefault(vd.get("controller_id", 0), []).append(str(os_dev))

    for pd in perc.get("physical_disks") or []:
        did = pd.get("did")
        if did is None:
            continue
        cid = pd.get("controller_id", 0)
        targets = list(controller_devs.get(cid) or []) + list(vd_by_ctrl.get(cid) or []) + list(scan_cands)
        bus_cand = f"/dev/bus/{cid}"
        if Path(bus_cand).exists() and bus_cand not in targets:
            targets.append(bus_cand)
        # De-duplicate while preserving order
        targets = list(dict.fromkeys(t for t in targets if t))
        if not targets:
            records.append({
                "source": "smartctl_passthrough",
                "controller_id": cid,
                "enclosure_id": pd.get("enclosure_id"),
                "slot": pd.get("slot") or pd.get("bay"),
                "did": did,
                "serial_number": pd.get("serial_number"),
                "collection_failed": True,
                "collection_error": (
                    "No controller passthrough device node (/dev/sg*, /dev/bus/*, or controller VD) "
                    "discovered for unconfigured PERC PD (mpi3mr/PERC 12 smartctl passthrough unavailable)."
                ),
                "collected_at": now_iso(),
            })
            continue

        matched = False
        last_err = ""
        for tdev in targets[:3]:
            for drv in _passthrough_drivers_for_pd(pd):
                argv = ["smartctl", "-a", "-j", "-d", f"{drv},{did}", tdev]
                ts = now_iso()
                res = capture(argv, timeout=15)
                raw_captures.append({
                    "tool": "smartctl",
                    "argv": argv,
                    "rc": getattr(res, "rc", None),
                    "stdout": res.stdout,
                    "stderr": res.stderr,
                    "collected_at": ts,
                })
                parsed = parse_smartctl_json(res.stdout) if res.stdout.strip() else {}
                # smartctl returns structured fields if device query succeeded even when SMART exit bitmask != 0
                if parsed and (parsed.get("serial") or parsed.get("model") or parsed.get("smart_passed") is not None):
                    parsed.update({
                        "source": "smartctl_passthrough",
                        "controller_id": cid,
                        "enclosure_id": pd.get("enclosure_id"),
                        "slot": pd.get("slot") or pd.get("bay"),
                        "did": did,
                        "serial_number": parsed.get("serial") or pd.get("serial_number"),
                        "passthrough_target": tdev,
                        "passthrough_driver": f"{drv},{did}",
                        "collected_at": ts,
                    })
                    records.append(parsed)
                    matched = True
                    break
                err_txt = (res.stderr or res.stdout or "").strip()
                if err_txt:
                    last_err = err_txt[:220]
            if matched:
                break

        if not matched:
            records.append({
                "source": "smartctl_passthrough",
                "controller_id": cid,
                "enclosure_id": pd.get("enclosure_id"),
                "slot": pd.get("slot") or pd.get("bay"),
                "did": did,
                "serial_number": pd.get("serial_number"),
                "collection_failed": True,
                "collection_error": last_err or "smartctl controller passthrough returned no drive telemetry.",
                "collected_at": now_iso(),
            })
    return records, raw_captures


def _probe_os_direct_disks(
    lsblk_data: dict[str, Any],
    vd_os_devs: set[str],
    *,
    run_smartctl: bool = True,
    run_nvme: bool = True,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Inspect OS-visible direct physical disks (NVMe/JBOD/SATA/SAS), excluding RAID Virtual Disks."""
    sysfs_recs: list[dict[str, Any]] = []
    smart_recs: list[dict[str, Any]] = []
    nvme_recs: list[str] | list[dict[str, Any]] = []
    raw_captures: list[dict[str, Any]] = []

    has_smartctl = bool(run_smartctl and which("smartctl"))
    has_nvme = bool(run_nvme and which("nvme"))

    for dev in (lsblk_data.get("blockdevices") or []):
        if dev.get("type") != "disk":
            continue
        if _is_virtual_disk_os_device(dev, vd_os_devs):
            continue
        name = str(dev.get("name") or "")
        path = str(dev.get("path") or (f"/dev/{name}" if name else ""))
        if not path:
            continue

        # Sysfs read-only hardware attributes
        sys_dir = Path(f"/sys/block/{name}/device")
        sys_model = read_text(sys_dir / "model").strip() if sys_dir.is_dir() else ""
        sys_vendor = read_text(sys_dir / "vendor").strip() if sys_dir.is_dir() else ""
        sys_rev = read_text(sys_dir / "rev").strip() if sys_dir.is_dir() else ""
        sys_serial = read_text(sys_dir / "serial").strip() if sys_dir.is_dir() else ""
        sys_wwid = read_text(sys_dir / "wwid").strip() if sys_dir.is_dir() else ""
        ts = now_iso()

        if any((dev.get("model"), dev.get("serial"), sys_model, sys_serial)):
            sysfs_recs.append({
                "source": "linux_sysfs",
                "os_device": path,
                "manufacturer": dev.get("vendor") or sys_vendor or None,
                "model": dev.get("model") or sys_model or None,
                "serial_number": dev.get("serial") or sys_serial or None,
                "firmware_version": sys_rev or None,
                "wwn": sys_wwid or None,
                "capacity_bytes": dev.get("size_bytes"),
                "interface_type": _norm_iface(dev.get("tran"), dev.get("model"), path),
                "media_type": _norm_media(None, dev.get("tran"), dev.get("rota"), dev.get("model")),
                "raid_configuration_state": "Direct OS / Non-RAID",
                "state": "Online (OS Direct)",
                "collected_at": ts,
            })

        if has_smartctl:
            argv = ["smartctl", "-a", "-j", path]
            res = capture(argv, timeout=15)
            ts_s = now_iso()
            raw_captures.append({
                "tool": "smartctl",
                "argv": argv,
                "rc": getattr(res, "rc", None),
                "stdout": res.stdout,
                "stderr": res.stderr,
                "collected_at": ts_s,
            })
            parsed = parse_smartctl_json(res.stdout) if res.stdout.strip() else {}
            if parsed:
                parsed.update({
                    "source": "smartctl_os",
                    "os_device": path,
                    "serial_number": parsed.get("serial") or dev.get("serial"),
                    "collected_at": ts_s,
                })
                smart_recs.append(parsed)
            else:
                smart_recs.append({
                    "source": "smartctl_os",
                    "os_device": path,
                    "serial_number": dev.get("serial"),
                    "model": dev.get("model"),
                    "collection_failed": True,
                    "collection_error": (res.stderr or res.stdout or "smartctl failed").strip()[:200],
                    "collected_at": ts_s,
                })

        if has_nvme and "nvme" in name.lower():
            ctrl_dev = re.sub(r"n\d+$", "", path) or path
            argv_sl = ["nvme", "smart-log", "-o", "json", ctrl_dev]
            res_sl = capture(argv_sl, timeout=15)
            ts_n = now_iso()
            raw_captures.append({
                "tool": "nvme",
                "argv": argv_sl,
                "rc": getattr(res_sl, "rc", None),
                "stdout": res_sl.stdout,
                "stderr": res_sl.stderr,
                "collected_at": ts_n,
            })
            parsed_n = parse_nvme_smart(res_sl.stdout) if res_sl.stdout.strip() else {}

            id_ctrl: dict[str, Any] = {}
            argv_id = ["nvme", "id-ctrl", "-o", "json", ctrl_dev]
            res_id = capture(argv_id, timeout=15)
            raw_captures.append({
                "tool": "nvme",
                "argv": argv_id,
                "rc": getattr(res_id, "rc", None),
                "stdout": res_id.stdout,
                "stderr": res_id.stderr,
                "collected_at": ts_n,
            })
            if res_id.stdout.strip():
                try:
                    id_ctrl = json.loads(res_id.stdout)
                except ValueError:
                    id_ctrl = {}

            if parsed_n or id_ctrl:
                nvme_recs.append({
                    "source": "nvme_cli",
                    "os_device": path,
                    "model": (str(id_ctrl.get("mn") or dev.get("model") or "").strip() or None),
                    "serial_number": (str(id_ctrl.get("sn") or dev.get("serial") or "").strip() or None),
                    "firmware_version": (str(id_ctrl.get("fr") or "").strip() or None),
                    "interface_type": "NVMe",
                    "media_type": "SSD",
                    **(parsed_n or {}),
                    "collected_at": ts_n,
                })
            elif not res_sl.ok:
                nvme_recs.append({
                    "source": "nvme_cli",
                    "os_device": path,
                    "serial_number": dev.get("serial"),
                    "collection_failed": True,
                    "collection_error": (res_sl.stderr or res_sl.stdout or "nvme smart-log failed").strip()[:200],
                    "collected_at": ts_n,
                })

    return sysfs_recs + smart_recs + nvme_recs, raw_captures, []


def _record_identity_match(bucket: dict[str, Any], rec: dict[str, Any]) -> bool:
    """Return True if `rec` refers to the same physical disk as `bucket`."""
    b_sn = _norm_serial(bucket.get("serial_number"))
    r_sn = _norm_serial(rec.get("serial_number"))
    if b_sn and r_sn:
        if b_sn == r_sn:
            return True
        # Distinct valid serial numbers are guaranteed to be different physical disks.
        return False

    b_wwn = _norm_wwn(bucket.get("wwn"))
    r_wwn = _norm_wwn(rec.get("wwn"))
    if b_wwn and r_wwn and b_wwn == r_wwn:
        return True

    b_slot = _norm_slot(bucket.get("slot") or bucket.get("bay"))
    r_slot = _norm_slot(rec.get("slot") or rec.get("bay"))
    b_enc = str(bucket.get("enclosure_id") or "").strip()
    r_enc = str(rec.get("enclosure_id") or "").strip()
    b_cid = bucket.get("controller_id")
    r_cid = rec.get("controller_id")
    if b_slot and r_slot and b_slot == r_slot:
        # Match enclosure+slot when both come from PERC/Redfish controller views
        if (b_enc and r_enc and (b_enc == r_enc or b_enc.endswith(r_enc) or r_enc.endswith(b_enc))) or (
            b_cid is not None and r_cid is not None and str(b_cid) == str(r_cid)
        ):
            return True

    b_dev = str(bucket.get("os_device") or "").strip()
    r_dev = str(rec.get("os_device") or "").strip()
    if b_dev and r_dev and b_dev == r_dev:
        return True
    return False


def _counter_envelope(
    readings: list[dict[str, Any]],
    *,
    normalized_unit: str,
    applicable: bool = True,
    not_supported_reason: str | None = None,
    tolerance: float = 0.0,
    had_collection_failure: bool = False,
    failure_note: str | None = None,
) -> dict[str, Any]:
    """Assemble standardized counter envelope distinguishing AVAILABLE/0/NOT_SUPPORTED/NOT_AVAILABLE/FAILED/CONFLICT."""
    if not applicable:
        return {
            "value": None,
            "raw_value": None,
            "raw_unit": None,
            "normalized_unit": normalized_unit,
            "status": "NOT_SUPPORTED",
            "source": None,
            "collected_at": None,
            "conversion_formula": None,
            "unit_reliable": True,
            "source_readings": readings,
            "conflict_details": None,
            "note": not_supported_reason or f"Counter does not apply to this disk media/protocol.",
        }

    # Check if any source specifically yielded a value whose unit was unreliable
    valid = [r for r in readings if r.get("value") is not None]
    unreliable = [r for r in readings if r.get("value") is None and r.get("raw_value") is not None and r.get("unit_reliable") is False]

    if not valid:
        if unreliable:
            u0 = unreliable[0]
            return {
                "value": None,
                "raw_value": u0.get("raw_value"),
                "raw_unit": u0.get("raw_unit"),
                "normalized_unit": normalized_unit,
                "status": "NOT_AVAILABLE",
                "source": u0.get("source"),
                "collected_at": u0.get("collected_at"),
                "conversion_formula": u0.get("conversion_formula"),
                "unit_reliable": False,
                "source_readings": readings,
                "conflict_details": None,
                "note": u0.get("note") or "Vendor-specific counter unit cannot be established reliably.",
            }
        status = "COLLECTION_FAILED" if had_collection_failure else "NOT_AVAILABLE"
        return {
            "value": None,
            "raw_value": None,
            "raw_unit": None,
            "normalized_unit": normalized_unit,
            "status": status,
            "source": readings[0].get("source") if readings else None,
            "collected_at": readings[0].get("collected_at") if readings else None,
            "conversion_formula": None,
            "unit_reliable": True,
            "source_readings": readings,
            "conflict_details": None,
            "note": failure_note if status == "COLLECTION_FAILED" else "Counter not reported by available read-only sources.",
        }

    # Cross-check values across sources
    conflict_details: str | None = None
    distinct_vals: list[Any] = []
    for r in valid:
        v = r["value"]
        if not distinct_vals:
            distinct_vals.append(v)
            continue
        if isinstance(v, (int, float)) and isinstance(distinct_vals[0], (int, float)) and not isinstance(v, bool):
            if any(abs(float(v) - float(dv)) > tolerance for dv in distinct_vals if isinstance(dv, (int, float))):
                distinct_vals.append(v)
        elif v not in distinct_vals:
            distinct_vals.append(v)

    if len(distinct_vals) > 1:
        summary_parts = [f"{r['source']}={r['value']} ({r.get('raw_unit') or normalized_unit})" for r in valid]
        conflict_details = "Conflicting values across sources: " + ", ".join(summary_parts)
        return {
            "value": None,
            "raw_value": [r.get("raw_value") for r in valid],
            "raw_unit": "multiple",
            "normalized_unit": normalized_unit,
            "status": "CONFLICTING_DATA",
            "source": "multiple",
            "collected_at": valid[0].get("collected_at"),
            "conversion_formula": None,
            "unit_reliable": False,
            "source_readings": readings,
            "conflict_details": conflict_details,
            "note": conflict_details,
        }

    primary = valid[0]
    return {
        "value": primary["value"],
        "raw_value": primary.get("raw_value", primary["value"]),
        "raw_unit": primary.get("raw_unit", normalized_unit),
        "normalized_unit": normalized_unit,
        "status": "AVAILABLE",
        "source": primary.get("source"),
        "collected_at": primary.get("collected_at"),
        "conversion_formula": primary.get("conversion_formula"),
        "unit_reliable": primary.get("unit_reliable", True),
        "source_readings": readings,
        "conflict_details": None,
        "note": primary.get("note"),
    }


def _reconcile_scalar_identity(recs: list[dict[str, Any]], key: str) -> tuple[Any, str | None]:
    vals: list[tuple[str, str]] = []
    for r in recs:
        v = r.get(key)
        if v is not None and str(v).strip() not in ("", "Unknown"):
            vals.append((str(r.get("source") or "unknown"), str(v).strip()))
    if not vals:
        return None, None
    uniq = list(dict.fromkeys(v for _, v in vals))
    if len(uniq) > 1:
        return vals[0][1], f"{key} mismatch across sources: " + ", ".join(f"{s}={v}" for s, v in vals)
    return vals[0][1], None


def _build_unified_disk(recs: list[dict[str, Any]]) -> dict[str, Any]:
    """Build complete physical disk inventory, usage, endurance & health record from correlated sources."""
    # Order preference: perccli2 -> smartctl_passthrough -> nvme_cli -> smartctl_os -> idrac_redfish -> linux_sysfs
    prio = {
        "perccli2": 0,
        "perccli": 0,
        "smartctl_passthrough": 1,
        "nvme_cli": 2,
        "smartctl_os": 3,
        "idrac_redfish": 4,
        "linux_sysfs": 5,
    }
    ordered = sorted(recs, key=lambda r: prio.get(str(r.get("source") or ""), 9))
    sources = list(dict.fromkeys(str(r.get("source") or "unknown") for r in ordered))
    collected_at = next((r.get("collected_at") for r in ordered if r.get("collected_at")), now_iso())

    identity_conflicts: list[str] = []
    mfg, mc = _reconcile_scalar_identity(ordered, "manufacturer")
    model, modc = _reconcile_scalar_identity(ordered, "model")
    sn, snc = _reconcile_scalar_identity(ordered, "serial_number")
    fw, fwc = _reconcile_scalar_identity(ordered, "firmware_version")
    for c in (mc, modc, snc, fwc):
        if c:
            identity_conflicts.append(c)

    first = lambda k: next((r.get(k) for r in ordered if r.get(k) is not None and str(r.get(k)).strip() != ""), None)
    ctrl_id = first("controller_id")
    ctrl_model = first("controller_model")
    enclosure_id = first("enclosure_id")
    slot = first("slot") or first("bay")
    bay = first("bay") or slot
    did = first("did")
    eid_slt = first("eid_slt") or (f"{enclosure_id}:{slot}" if enclosure_id and slot else (slot if slot else None))
    dell_pn = first("dell_part_number")
    mfg_date = first("manufacturing_date")
    wwn = first("wwn")
    os_dev = first("os_device")
    cap_bytes = first("capacity_bytes")
    cap_disp = first("capacity_display") or (human_bytes(cap_bytes) if cap_bytes is not None else None)
    iface = _norm_iface(first("interface_type") or first("interface") or first("protocol"), model, os_dev)
    media = _norm_media(first("media_type") or first("media"), iface, None, model)
    link_speed = first("negotiated_link_speed") or first("link_speed")
    pd_state = first("state") or "Unknown"
    raid_state = first("raid_configuration_state") or "Unknown"

    is_ssd = media == "SSD"
    is_nvme = iface == "NVMe"
    is_hdd = media == "HDD"

    failed_srcs = [r for r in ordered if r.get("collection_failed")]
    had_fail = bool(failed_srcs)
    fail_note = "; ".join(f"{r.get('source')}: {r.get('collection_error')}" for r in failed_srcs if r.get("collection_error"))

    def _collect_readings(getter) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in ordered:
            item = getter(r)
            if item is not None:
                out.append(item)
        return out

    # ---- Usage & Endurance Counters ----
    poh_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["power_on_hours"],
            "raw_value": r.get("power_on_hours_raw", r["power_on_hours"]),
            "raw_unit": r.get("power_on_hours_unit") or "hours",
            "conversion_formula": r.get("power_on_hours_formula") or "direct hours",
            "unit_reliable": r.get("power_on_hours_unit_reliable", True),
            "collected_at": r.get("collected_at"),
        } if r.get("power_on_hours") is not None else (
            {
                "source": r.get("source"),
                "value": None,
                "raw_value": r.get("power_on_hours_raw"),
                "raw_unit": r.get("power_on_hours_unit"),
                "unit_reliable": False,
                "collected_at": r.get("collected_at"),
                "note": "Vendor-specific Power-On counter unit cannot be established reliably.",
            } if r.get("power_on_hours_unit_reliable") is False and r.get("power_on_hours_raw") is not None else None
        )),
        normalized_unit="hours",
        tolerance=2.0,  # Minor clock skew across sequential command captures
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )
    poh_val = poh_env["value"]
    poh_env["days"] = round(float(poh_val) / 24.0, 2) if poh_val is not None else None
    poh_env["years"] = round(float(poh_val) / 8760.0, 2) if poh_val is not None else None

    pc_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["power_cycles"],
            "raw_value": r["power_cycles"],
            "raw_unit": "cycles",
            "collected_at": r.get("collected_at"),
        } if r.get("power_cycles") is not None else None),
        normalized_unit="cycles",
        tolerance=1.0,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    ssc_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["start_stop_count"],
            "raw_value": r["start_stop_count"],
            "raw_unit": "cycles",
            "collected_at": r.get("collected_at"),
        } if r.get("start_stop_count") is not None else None),
        normalized_unit="cycles",
        applicable=not is_nvme,
        not_supported_reason="Start/Stop Count is an ATA/SAS mechanical counter (not applicable to NVMe)." if is_nvme else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    def _io_readings(direction: str) -> list[dict[str, Any]]:
        key_bytes = "host_bytes_written" if direction == "write" else "host_bytes_read"
        out: list[dict[str, Any]] = []
        for r in ordered:
            meta = (r.get("io_counters") or {}).get(direction)
            val = r.get(key_bytes)
            if meta:
                out.append({
                    "source": r.get("source"),
                    "value": val if val is not None else meta.get("bytes"),
                    "raw_value": meta.get("raw_value"),
                    "raw_unit": meta.get("unit"),
                    "conversion_formula": meta.get("conversion_formula"),
                    "unit_reliable": meta.get("unit_reliable", True),
                    "note": meta.get("note"),
                    "collected_at": r.get("collected_at"),
                })
            elif val is not None:
                out.append({
                    "source": r.get("source"),
                    "value": val,
                    "raw_value": val,
                    "raw_unit": "bytes",
                    "unit_reliable": True,
                    "collected_at": r.get("collected_at"),
                })
        return out

    # Tolerance: allow tiny rounding delta between decimal GB / 512KB NVMe data units (<100 MiB or 1%)
    tbw_readings = _io_readings("write")
    tbr_readings = _io_readings("read")
    tbw_vals = [r["value"] for r in tbw_readings if r.get("value") is not None]
    tbw_tol = max(100_000_000.0, (max(tbw_vals) * 0.02) if tbw_vals else 0.0)
    tbr_vals = [r["value"] for r in tbr_readings if r.get("value") is not None]
    tbr_tol = max(100_000_000.0, (max(tbr_vals) * 0.02) if tbr_vals else 0.0)

    tbw_env = _counter_envelope(tbw_readings, normalized_unit="bytes", tolerance=tbw_tol, had_collection_failure=had_fail, failure_note=fail_note)
    tbr_env = _counter_envelope(tbr_readings, normalized_unit="bytes", tolerance=tbr_tol, had_collection_failure=had_fail, failure_note=fail_note)

    pct_used_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["percentage_used"] if r.get("percentage_used") is not None else r.get("wear_pct"),
            "raw_value": r["percentage_used"] if r.get("percentage_used") is not None else r.get("wear_pct"),
            "raw_unit": "%",
            "collected_at": r.get("collected_at"),
        } if (r.get("percentage_used") is not None or r.get("wear_pct") is not None) else None),
        normalized_unit="%",
        applicable=not is_hdd,
        not_supported_reason="SSD Percentage Used indicator is not applicable to rotational HDD media." if is_hdd else None,
        tolerance=1.0,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    rem_end_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": (
                r["remaining_endurance_pct"]
                if r.get("remaining_endurance_pct") is not None
                else r.get("remaining_rated_write_endurance_pct")
            ),
            "raw_value": (
                r["remaining_endurance_pct"]
                if r.get("remaining_endurance_pct") is not None
                else r.get("remaining_rated_write_endurance_pct")
            ),
            "raw_unit": "%",
            "collected_at": r.get("collected_at"),
        } if (r.get("remaining_endurance_pct") is not None or r.get("remaining_rated_write_endurance_pct") is not None) else None),
        normalized_unit="%",
        applicable=not is_hdd,
        not_supported_reason="Remaining SSD Endurance is not applicable to rotational HDD media." if is_hdd else None,
        tolerance=1.0,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    rem_rated_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["remaining_rated_write_endurance_pct"],
            "raw_value": r["remaining_rated_write_endurance_pct"],
            "raw_unit": "%",
            "collected_at": r.get("collected_at"),
        } if r.get("remaining_rated_write_endurance_pct") is not None else None),
        normalized_unit="%",
        applicable=not is_hdd,
        not_supported_reason="Remaining Rated Write Endurance is not applicable to HDD media." if is_hdd else None,
        tolerance=1.0,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    unsafe_sd_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["unsafe_shutdowns"],
            "raw_value": r["unsafe_shutdowns"],
            "raw_unit": "events",
            "collected_at": r.get("collected_at"),
        } if r.get("unsafe_shutdowns") is not None else None),
        normalized_unit="events",
        applicable=not is_hdd,
        not_supported_reason="Unsafe Shutdown Count is primarily an SSD/NVMe power-loss counter." if is_hdd else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    load_unload_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["load_cycle_count"],
            "raw_value": r["load_cycle_count"],
            "raw_unit": "cycles",
            "collected_at": r.get("collected_at"),
        } if r.get("load_cycle_count") is not None else None),
        normalized_unit="cycles",
        applicable=not is_nvme,
        not_supported_reason="Load/Unload Cycle Count is not applicable to solid-state NVMe drives." if is_nvme else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    spare_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["available_spare"],
            "raw_value": r["available_spare"],
            "raw_unit": "%",
            "collected_at": r.get("collected_at"),
        } if r.get("available_spare") is not None else None),
        normalized_unit="%",
        applicable=not is_hdd,
        not_supported_reason="Available Spare is an SSD/NVMe counter (not applicable to HDD)." if is_hdd else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    spare_thresh_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["available_spare_threshold"],
            "raw_value": r["available_spare_threshold"],
            "raw_unit": "%",
            "collected_at": r.get("collected_at"),
        } if r.get("available_spare_threshold") is not None else None),
        normalized_unit="%",
        applicable=not is_hdd,
        not_supported_reason="Available Spare Threshold is an SSD/NVMe counter (not applicable to HDD)." if is_hdd else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    # ---- Health Indicators ----
    def _smart_bool(r: dict[str, Any]) -> bool | None:
        if r.get("smart_passed") is not None:
            return bool(r["smart_passed"])
        sa = r.get("smart_alert_flagged")
        if sa is not None:
            return not bool(sa)
        raw_sa = r.get("smart_alert")
        if raw_sa is not None:
            s_l = str(raw_sa).strip().lower()
            if s_l in ("no", "false", "0"):
                return True
            if s_l in ("yes", "true", "1", "flagged"):
                return False
        if r.get("health"):
            hl = str(r["health"]).strip().lower()
            if hl in ("ok", "healthy", "optimal"):
                return True
            if hl in ("critical", "warning", "failed"):
                return False
        return None

    smart_health_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": ("PASSED" if _smart_bool(r) else "FAILED"),
            "raw_value": r.get("smart_passed") if r.get("smart_passed") is not None else (r.get("smart_alert") or r.get("health")),
            "raw_unit": "status",
            "collected_at": r.get("collected_at"),
        } if _smart_bool(r) is not None else None),
        normalized_unit="status",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    def _pred_fail(r: dict[str, Any]) -> bool | None:
        if isinstance(r.get("predictive_failure_flagged"), bool):
            return r["predictive_failure_flagged"]
        pf = r.get("predictive_failure")
        if isinstance(pf, bool):
            return pf
        if isinstance(pf, int):
            return pf > 0
        return None

    pred_fail_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": _pred_fail(r),
            "raw_value": r.get("predictive_failure"),
            "raw_unit": "flag",
            "collected_at": r.get("collected_at"),
        } if _pred_fail(r) is not None else None),
        normalized_unit="bool",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    media_err_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["media_errors"],
            "raw_value": r["media_errors"],
            "raw_unit": "count",
            "collected_at": r.get("collected_at"),
        } if r.get("media_errors") is not None else None),
        normalized_unit="count",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    other_err_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["other_errors"],
            "raw_value": r["other_errors"],
            "raw_unit": "count",
            "collected_at": r.get("collected_at"),
        } if r.get("other_errors") is not None else None),
        normalized_unit="count",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    reallocated_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["reallocated_sectors"],
            "raw_value": r["reallocated_sectors"],
            "raw_unit": "sectors",
            "collected_at": r.get("collected_at"),
        } if r.get("reallocated_sectors") is not None else None),
        normalized_unit="sectors",
        applicable=not is_nvme,
        not_supported_reason="Reallocated Sector Count is an ATA SMART attribute (not used on NVMe)." if is_nvme else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    pending_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["pending_sectors"],
            "raw_value": r["pending_sectors"],
            "raw_unit": "sectors",
            "collected_at": r.get("collected_at"),
        } if r.get("pending_sectors") is not None else None),
        normalized_unit="sectors",
        applicable=not is_nvme,
        not_supported_reason="Current Pending Sector Count is an ATA SMART attribute (not used on NVMe)." if is_nvme else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    unc_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["uncorrectable_sectors"],
            "raw_value": r["uncorrectable_sectors"],
            "raw_unit": "sectors",
            "collected_at": r.get("collected_at"),
        } if r.get("uncorrectable_sectors") is not None else None),
        normalized_unit="sectors",
        applicable=not is_nvme,
        not_supported_reason="Uncorrectable Sector Count is an ATA SMART attribute (not used on NVMe)." if is_nvme else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    read_err_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["read_errors_uncorrected"],
            "raw_value": r["read_errors_uncorrected"],
            "raw_unit": "errors",
            "collected_at": r.get("collected_at"),
        } if r.get("read_errors_uncorrected") is not None else None),
        normalized_unit="errors",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    write_err_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["write_errors_uncorrected"],
            "raw_value": r["write_errors_uncorrected"],
            "raw_unit": "errors",
            "collected_at": r.get("collected_at"),
        } if r.get("write_errors_uncorrected") is not None else None),
        normalized_unit="errors",
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    temp_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["temperature_c"],
            "raw_value": r["temperature_c"],
            "raw_unit": "C",
            "collected_at": r.get("collected_at"),
        } if r.get("temperature_c") is not None else None),
        normalized_unit="C",
        tolerance=3.0,  # Temperature can vary slightly between sequential probes
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    max_temp_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["max_temperature_c"],
            "raw_value": r["max_temperature_c"],
            "raw_unit": "C",
            "collected_at": r.get("collected_at"),
        } if r.get("max_temperature_c") is not None else None),
        normalized_unit="C",
        tolerance=2.0,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    crit_warn_env = _counter_envelope(
        _collect_readings(lambda r: {
            "source": r.get("source"),
            "value": r["critical_warning"],
            "raw_value": r["critical_warning"],
            "raw_unit": "bitmask",
            "collected_at": r.get("collected_at"),
        } if r.get("critical_warning") is not None else None),
        normalized_unit="bitmask",
        applicable=not is_hdd,
        not_supported_reason="Critical Warning bitmask is an NVMe/SSD indicator." if is_hdd else None,
        had_collection_failure=had_fail,
        failure_note=fail_note,
    )

    ctrl_faults: list[str] = []
    for r in ordered:
        for f_txt in r.get("controller_disk_faults") or []:
            if f_txt not in ctrl_faults:
                ctrl_faults.append(f_txt)

    # ---- Overall Physical Disk Health Classification (Never marks missing evidence Healthy) ----
    fault_reasons: list[str] = []
    review_reasons: list[str] = []

    if pd_state.lower() in ("offln", "offline", "failed", "ubad", "missing"):
        fault_reasons.append(f"Controller state={pd_state}")
    elif "rbld" in pd_state.lower() or "rebuild" in pd_state.lower():
        review_reasons.append(f"Disk is rebuilding (state={pd_state})")
    if smart_health_env["value"] == "FAILED":
        fault_reasons.append("SMART health FAILED")
    if pred_fail_env["value"] is True:
        fault_reasons.append("Predictive Failure flagged")
    if isinstance(media_err_env["value"], int) and media_err_env["value"] > 0:
        fault_reasons.append(f"Media errors={media_err_env['value']}")
    if isinstance(unc_env["value"], int) and unc_env["value"] > 0:
        fault_reasons.append(f"Uncorrectable sectors={unc_env['value']}")
    if isinstance(crit_warn_env["value"], int) and crit_warn_env["value"] > 0:
        fault_reasons.append(f"Critical warning flags={crit_warn_env['value']}")
    if ctrl_faults:
        for cf in ctrl_faults:
            if cf not in fault_reasons:
                fault_reasons.append(cf)

    # Check data conflicts across identity and usage/health counters
    all_counters = {
        "power_on_hours": poh_env,
        "power_cycle_count": pc_env,
        "start_stop_count": ssc_env,
        "total_bytes_written": tbw_env,
        "total_bytes_read": tbr_env,
        "percentage_used": pct_used_env,
        "remaining_ssd_endurance_pct": rem_end_env,
        "remaining_rated_write_endurance_pct": rem_rated_env,
        "unsafe_shutdown_count": unsafe_sd_env,
        "load_unload_cycle_count": load_unload_env,
        "available_spare_pct": spare_env,
        "available_spare_threshold_pct": spare_thresh_env,
    }
    health_counters = {
        "smart_health_status": smart_health_env,
        "predictive_failure_status": pred_fail_env,
        "media_error_count": media_err_env,
        "other_error_count": other_err_env,
        "reallocated_sector_count": reallocated_env,
        "current_pending_sector_count": pending_env,
        "uncorrectable_sector_count": unc_env,
        "read_error_counter": read_err_env,
        "write_error_counter": write_err_env,
        "current_temperature_c": temp_env,
        "max_recorded_temperature_c": max_temp_env,
        "critical_warning_flags": crit_warn_env,
    }
    conflicting_fields = list(identity_conflicts)
    for cname, cenv in {**all_counters, **health_counters}.items():
        if cenv["status"] == "CONFLICTING_DATA":
            conflicting_fields.append(f"{cname}: {cenv.get('conflict_details') or 'source mismatch'}")

    if conflicting_fields:
        review_reasons.append("Conflicting data across sources requires human verification")

    # Neutral human-review notes for usage evidence (NO automatic new/used classification!)
    disk_lbl = f"Bay {bay}" if bay is not None else (os_dev or sn or model or "Disk")
    sn_lbl = sn or "UnknownSN"
    informational_notes: list[str] = []
    if poh_env["status"] == "AVAILABLE":
        if isinstance(poh_val, (int, float)) and poh_val > 0:
            review_reasons.append(
                f"Previous operating time recorded: {poh_val} h ({poh_env['days']} days / {poh_env['years']} years) "
                f"— human review required (no automatic new/used classification applied)"
            )
    else:
        review_reasons.append(f"Power-On Hours {poh_env['status']}: previous operating time could not be verified")

    if isinstance(pc_env["value"], int) and pc_env["value"] > 0:
        informational_notes.append(f"Power Cycle Count recorded: {pc_env['value']}")

    if smart_health_env["status"] not in ("AVAILABLE",) and not fault_reasons:
        review_reasons.append(f"SMART Health Status {smart_health_env['status']}")

    if is_ssd and pct_used_env["status"] != "AVAILABLE" and rem_end_env["status"] != "AVAILABLE":
        review_reasons.append(f"SSD wear/endurance indicator {rem_end_env['status']}")

    if fault_reasons:
        overall_health = "CRITICAL"
    elif conflicting_fields or smart_health_env["status"] != "AVAILABLE" or poh_env["status"] != "AVAILABLE":
        overall_health = "REVIEW_REQUIRED"
    elif review_reasons:
        overall_health = "HEALTHY_REVIEW_USAGE"
    else:
        overall_health = "HEALTHY"

    return {
        "disk_id": f"{eid_slt or os_dev or sn or 'disk'}",
        "controller_id": ctrl_id,
        "controller_model": ctrl_model,
        "enclosure_id": enclosure_id,
        "slot": slot,
        "bay": bay if bay is not None else (slot or os_dev),
        "eid_slt": eid_slt,
        "did": did,
        "os_device": os_dev,
        "manufacturer": mfg,
        "model": model,
        "dell_part_number": dell_pn,
        "serial_number": sn,
        "manufacturing_date": mfg_date,
        "firmware_version": fw,
        "wwn": wwn,
        "capacity_bytes": cap_bytes,
        "capacity_display": cap_disp,
        "media_type": media,
        "interface_type": iface,
        "negotiated_link_speed": link_speed,
        "physical_disk_state": pd_state,
        "raid_configuration_state": raid_state,
        "usage_counters": all_counters,
        "health_indicators": {
            **health_counters,
            "media_and_data_integrity_errors": media_err_env,
            "ssd_wear_endurance_status": (
                f"Used={pct_used_env['value']}%, Remaining={rem_end_env['value']}%"
                if pct_used_env["value"] is not None or rem_end_env["value"] is not None
                else rem_end_env["status"]
            ),
            "controller_reported_disk_faults": ctrl_faults,
            "overall_physical_disk_health": overall_health,
        },
        # Convenient top-level fields for UI/CSV rendering without losing structured envelopes
        "power_on_hours": poh_env["value"],
        "operating_days": poh_env["days"],
        "operating_years": poh_env["years"],
        "power_on_hours_status": poh_env["status"],
        "power_cycle_count": pc_env["value"],
        "percentage_used": pct_used_env["value"],
        "remaining_endurance_pct": rem_end_env["value"],
        "media_errors": media_err_env["value"],
        "predictive_failure": pred_fail_env["value"],
        "temperature_c": temp_env["value"],
        "smart_passed": True if smart_health_env["value"] == "PASSED" else (False if smart_health_env["value"] == "FAILED" else None),
        "overall_health_status": overall_health,
        "faults": fault_reasons,
        "conflicts": conflicting_fields,
        "review_notes": [f"{disk_lbl} (SN={sn_lbl}): {msg}" for msg in review_reasons],
        "usage_observations": [f"{disk_lbl} (SN={sn_lbl}): {msg}" for msg in informational_notes],
        "sources": sources,
        "collected_at": collected_at,
    }


def reconcile_physical_disks(
    *,
    perccli_data: dict[str, Any] | None = None,
    redfish_storage: dict[str, Any] | None = None,
    os_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Correlate physical disks and controllers across multiple read-only sources."""
    perc = perccli_data or {}
    rf = redfish_storage or {}
    collected_at = now_iso()

    # Build controller records
    controllers: list[dict[str, Any]] = []
    for c in perc.get("controllers") or []:
        if not isinstance(c, dict):
            continue
        pd_cnt = c.get("physical_drives_count")
        controllers.append({
            "controller_id": c.get("controller_id"),
            "model": c.get("model"),
            "serial_number": c.get("serial_number"),
            "pci_address": c.get("pci_address"),
            "driver_name": c.get("driver_name"),
            "driver_version": c.get("driver_version"),
            "firmware_version": c.get("firmware_version"),
            "overall_status": c.get("overall_status") or "Unknown",
            "physical_drives_count": pd_cnt,
            "virtual_drives_count": c.get("virtual_drives_count"),
            "physical_disk_connectivity": (
                "Connected" if isinstance(pd_cnt, int) and pd_cnt > 0 else "No physical disks reported"
            ),
            "cache_size": c.get("cache_size"),
            "cachevault_status": c.get("cachevault_status"),
            "bbu_cachevault": c.get("bbu_cachevault") or {},
            "memory_correctable_errors": c.get("memory_correctable_errors"),
            "memory_uncorrectable_errors": c.get("memory_uncorrectable_errors"),
            "roc_temperature_c": c.get("roc_temperature_c"),
            "controller_errors": list(c.get("controller_errors") or []),
            "source": "perccli",
            "collected_at": c.get("collected_at") or collected_at,
        })
    if not controllers and rf.get("controllers"):
        for rc in rf["controllers"]:
            pd_cnt = rc.get("physical_drives_count")
            controllers.append({
                **rc,
                "physical_disk_connectivity": (
                    "Connected" if isinstance(pd_cnt, int) and pd_cnt > 0 else "No physical disks reported"
                ),
                "controller_errors": [],
                "bbu_cachevault": {"present": bool(rc.get("cachevault_status")), "state": rc.get("cachevault_status")},
            })

    ctrl_model_map = {str(c.get("controller_id")): c.get("model") for c in controllers if c.get("controller_id") is not None}

    raw_recs: list[dict[str, Any]] = []
    for p in perc.get("physical_disks") or []:
        if isinstance(p, dict):
            r = dict(p)
            r.setdefault("source", "perccli2")
            if r.get("controller_model") is None and r.get("controller_id") is not None:
                r["controller_model"] = ctrl_model_map.get(str(r["controller_id"]))
            raw_recs.append(r)

    for d in rf.get("drives") or []:
        if isinstance(d, dict):
            raw_recs.append(dict(d))

    for o in os_records or []:
        if isinstance(o, dict):
            raw_recs.append(dict(o))

    buckets: list[list[dict[str, Any]]] = []
    bucket_heads: list[dict[str, Any]] = []
    for rec in raw_recs:
        placed = False
        for idx, head in enumerate(bucket_heads):
            if _record_identity_match(head, rec):
                buckets[idx].append(rec)
                # Enrich bucket head metadata for subsequent matching (e.g., WWN / serial)
                for mk in ("serial_number", "wwn", "enclosure_id", "slot", "bay", "controller_id", "os_device"):
                    if not head.get(mk) and rec.get(mk):
                        head[mk] = rec[mk]
                placed = True
                break
        if not placed:
            buckets.append([rec])
            bucket_heads.append(dict(rec))

    disks = [_build_unified_disk(b) for b in buckets]
    # Deterministic bay/slot/device ordering
    disks.sort(key=lambda d: (
        str(d.get("controller_id") or ""),
        int(d["bay"]) if str(d.get("bay") or "").isdigit() else 9999,
        str(d.get("bay") or d.get("os_device") or ""),
    ))

    # Update controller connectivity/count if PDs were discovered
    for c in controllers:
        cid = c.get("controller_id")
        matched_pds = [d for d in disks if d.get("controller_id") == cid or cid is None]
        if c.get("physical_drives_count") is None:
            c["physical_drives_count"] = len(matched_pds)
        if matched_pds:
            c["physical_disk_connectivity"] = f"Connected ({len(matched_pds)} physical disk(s))"

    vds = list(perc.get("virtual_disks") or [])
    ssds = [d for d in disks if d.get("media_type") == "SSD"]

    review_items: list[str] = []
    fault_items: list[str] = []
    for c in controllers:
        ost = str(c.get("overall_status") or "").lower()
        if ost not in ("optimal", "ok", "healthy", "unknown"):
            fault_items.append(f"Controller {c.get('controller_id')} ({c.get('model')}) status={c.get('overall_status')}")
        for ce in c.get("controller_errors") or []:
            fault_items.append(f"Controller {c.get('controller_id')}: {ce}")
    for d in disks:
        fault_items.extend(f"{d.get('disk_id')}: {f}" for f in d.get("faults") or [])
        review_items.extend(d.get("review_notes") or [])

    # Build explicit 5-domain verification breakdown
    inv_ok = bool(disks)
    health_missing = [
        d["disk_id"] for d in disks
        if d["health_indicators"]["smart_health_status"]["status"] != "AVAILABLE"
    ]
    poh_missing = [
        d["disk_id"] for d in disks
        if d["usage_counters"]["power_on_hours"]["status"] != "AVAILABLE"
    ]
    ssd_missing = [
        d["disk_id"] for d in ssds
        if d["usage_counters"]["percentage_used"]["status"] != "AVAILABLE"
        and d["usage_counters"]["remaining_ssd_endurance_pct"]["status"] != "AVAILABLE"
    ]

    domains = {
        "physical_disk_inventory": {
            "status": "VERIFIED" if inv_ok else "NOT_AVAILABLE",
            "physical_disk_count": len(disks),
            "virtual_disk_count": len(vds),
            "detail": (
                f"Discovered {len(disks)} physical disk(s), {len(vds)} virtual disk(s) across {len(controllers)} controller(s)."
                if disks else "No physical disks discovered."
            ),
        },
        "physical_disk_health": {
            "status": "FAILED" if fault_items else ("VERIFIED" if disks and not health_missing else "REVIEW_REQUIRED"),
            "disks_verified": len(disks) - len(health_missing),
            "disks_missing_health": health_missing,
            "detail": (
                f"{len(fault_items)} fault(s) detected" if fault_items
                else ("All physical disks SMART/health verified" if disks and not health_missing
                      else f"SMART/health incomplete for: {', '.join(health_missing) or 'no disks'}")
            ),
        },
        "previous_usage_verification": {
            "status": (
                "REVIEW_REQUIRED"
                if (poh_missing or any(isinstance(d.get("power_on_hours"), (int, float)) and d["power_on_hours"] > 0 for d in disks))
                else ("VERIFIED" if disks else "NOT_AVAILABLE")
            ),
            "disks_with_power_on_hours": len(disks) - len(poh_missing),
            "disks_missing_power_on_hours": poh_missing,
            "detail": (
                f"Power-On Hours retrieved for {len(disks) - len(poh_missing)}/{len(disks)} physical disk(s)."
                if disks else "No physical disks to inspect."
            ),
        },
        "ssd_endurance_verification": {
            "status": (
                "NOT_APPLICABLE" if not ssds
                else ("REVIEW_REQUIRED" if ssd_missing else "VERIFIED")
            ),
            "ssd_count": len(ssds),
            "ssds_missing_endurance": ssd_missing,
            "detail": (
                "No SSDs present (HDD only)." if (disks and not ssds)
                else (f"SSD wear/endurance retrieved for {len(ssds) - len(ssd_missing)}/{len(ssds)} SSD(s)."
                      if ssds else "No SSD endurance data.")
            ),
        },
        "storage_performance_testing": {
            "status": "NOT_EVALUATED",
            "detail": "See test execution status for storage_fio_* benchmarks.",
        },
    }

    return {
        "collected_at": collected_at,
        "controllers": controllers,
        "physical_disks": disks,
        "virtual_disks": vds,
        "physical_disk_count": len(disks),
        "virtual_disk_count": len(vds),
        "unconfigured_disk_count": sum(
            1 for d in disks if "unconfigured" in str(d.get("raid_configuration_state") or "").lower()
        ),
        "sources_used": sorted({s for d in disks for s in d.get("sources") or []}),
        "faults": fault_items,
        "review_items": list(dict.fromkeys(review_items)),
        "verification_domains": domains,
    }


def collect_physical_disk_audit(
    *,
    lsblk_data: dict[str, Any] | None = None,
    perccli_data: dict[str, Any] | None = None,
    bmc_cfg: dict[str, Any] | None = None,
    evidence_dir: Path | None = None,
    profile: dict[str, Any] | None = None,
    run_config: dict[str, Any] | None = None,
    probe_passthrough: bool = True,
    probe_os_smartctl: bool = True,
    probe_os_nvme: bool = True,
) -> dict[str, Any]:
    """Perform read-only multi-source physical disk inventory, usage, endurance, and health audit."""
    lsblk = lsblk_data or {"blockdevices": [], "flat": {}}
    perc = perccli_data if perccli_data is not None else collect_perccli()
    raw_captures: list[dict[str, Any]] = list(perc.get("raw_captures") or [])

    vd_os_devs: set[str] = set()
    for vd in perc.get("virtual_disks") or []:
        if vd.get("os_device"):
            dev_s = str(vd["os_device"])
            vd_os_devs.add(dev_s)
            vd_os_devs.add(Path(dev_s).name)

    controller_devs: dict[Any, list[str]] = {}
    for c in perc.get("controllers") or []:
        cid = c.get("controller_id", 0)
        controller_devs[cid] = _discover_controller_sg_nodes(c.get("pci_address"))

    pt_records: list[dict[str, Any]] = []
    if probe_passthrough and probe_os_smartctl and (perc.get("physical_disks") or []):
        pt_records, pt_caps = _probe_perccli_pd_passthrough(perc, controller_devs)
        raw_captures.extend(pt_caps)

    os_records, os_caps, _ = _probe_os_direct_disks(
        lsblk, vd_os_devs, run_smartctl=probe_os_smartctl, run_nvme=probe_os_nvme
    )
    raw_captures.extend(os_caps)

    rf_storage = collect_storage_redfish(bmc_cfg) if bmc_cfg and bmc_cfg.get("host") else {"available": False, "controllers": [], "drives": [], "volumes": []}

    audit = reconcile_physical_disks(
        perccli_data=perc,
        redfish_storage=rf_storage,
        os_records=os_records + pt_records,
    )

    # Update storage performance verification domain if profile/run_config supplied
    excluded, excl_reason = is_storage_performance_excluded(profile, run_config)
    audit["verification_domains"]["storage_performance_testing"] = {
        "status": "EXCLUDED_FROM_SCOPE" if excluded else "ENABLED",
        "excluded": excluded,
        "reason": excl_reason if excluded else "Storage performance testing permitted when configured and approved.",
        "detail": excl_reason if excluded else "Storage performance workloads configured per selected profile.",
    }

    saved_files: list[str] = []
    if evidence_dir is not None:
        sdir = Path(evidence_dir) / "storage_audit"
        sdir.mkdir(parents=True, exist_ok=True)
        for idx, cap in enumerate(raw_captures, 1):
            tool_lbl = safe_name(Path(str(cap.get("tool") or "cmd")).name, "cmd")
            fname = f"{idx:02d}_{tool_lbl}.txt"
            header = (
                f"# timestamp: {cap.get('collected_at')}\n"
                f"# argv: {' '.join(str(a) for a in cap.get('argv') or [])}\n"
                f"# rc: {cap.get('rc')}\n\n"
            )
            body = (cap.get("stdout") or "") + (f"\n[STDERR]\n{cap['stderr']}" if cap.get("stderr") else "")
            fpath = sdir / fname
            write_text(fpath, header + body)
            saved_files.append(f"storage_audit/{fname}")
        if rf_storage.get("available"):
            rf_path = sdir / "idrac_redfish_storage.json"
            write_json(rf_path, redact_obj(rf_storage))
            saved_files.append("storage_audit/idrac_redfish_storage.json")
        audit_path = sdir / "physical_disk_audit.json"
        write_json(audit_path, audit)
        saved_files.append("storage_audit/physical_disk_audit.json")

    audit["raw_output_files"] = saved_files
    audit["raw_capture_count"] = len(raw_captures) + (1 if rf_storage.get("available") else 0)
    return audit
