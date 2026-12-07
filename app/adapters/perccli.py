"""Dell PERC / MegaRAID adapter (PERCCLI2 / PERCCLI64 / PERCCLI).

Detects binary, normalizes controllers, CacheVault/BBU, virtual disks,
physical drives (configured and unconfigured), usage/endurance counters,
and enclosures using strictly read-only queries.
"""
from __future__ import annotations

import json
import re
from typing import Any

from app.models import Provenance
from app.util import capture, now_iso, which


def find_perccli() -> str | None:
    for name in ("perccli2", "perccli64", "perccli"):
        p = which(name)
        if p:
            return p
    return None


def _parse_json_safe(text: str) -> dict[str, Any]:
    if not text:
        return {}
    try:
        return json.loads(text)
    except ValueError:
        idx = text.find("{")
        if idx >= 0:
            try:
                return json.loads(text[idx:])
            except ValueError:
                return {}
    return {}


def _first_not_none(*vals: Any) -> Any:
    for v in vals:
        if v is not None:
            return v
    return None


def _to_int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, (bool, list, dict, tuple, set)):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float):
        return int(val)
    s = str(val).strip()
    if not s or s.upper() in ("N/A", "NA", "NONE", "UNKNOWN", "-", "--"):
        return None
    m = re.search(r"(-?\d+)", s.replace(",", ""))
    return int(m.group(1)) if m else None


def _parse_capacity_to_bytes(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)) and val > 100_000_000:
        return int(val)
    s = str(val).strip()
    m = re.search(r"(\d+(?:\.\d+)?)\s*(TB|TiB|GB|GiB|MB|MiB|B)\b", s, re.I)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2).lower()
    mult = {
        "b": 1,
        "mb": 1000**2,
        "mib": 1024**2,
        "gb": 1000**3,
        "gib": 1024**3,
        "tb": 1000**4,
        "tib": 1024**4,
    }.get(unit)
    return int(round(num * mult)) if mult else None


def _extract_dell_part_number(pd: dict[str, Any]) -> str | None:
    for k in ("Dell Part Number", "Part Number", "PN", "Model Part Number"):
        v = pd.get(k)
        if v and str(v).strip() not in ("N/A", "-", "None"):
            return str(v).strip()
    ppid = str(pd.get("PPID") or "").strip()
    # Dell PPID format often starts with CC-0XXXXX-... where characters 3..8 hold the 5-char Dell DP/N.
    m = re.match(r"^[A-Z]{2}-0?([A-Z0-9]{5})-[A-Z0-9]+", ppid, re.I)
    if m:
        return m.group(1).upper()
    return None


def _parse_poh_raw(val: Any) -> tuple[int | None, Any, str | None, str | None]:
    """Return (hours, raw_val, raw_unit, formula) for PERCCLI Power-On Hours fields."""
    if val is None or isinstance(val, bool):
        return None, None, None, None
    if isinstance(val, (int, float)):
        iv = int(val)
        return iv, val, "hours", "raw_value (hours)"
    s = str(val).strip()
    if not s or s.upper() in ("N/A", "NA", "NONE", "UNKNOWN", "-", "--"):
        return None, val, None, None
    ls = s.lower()
    m_hm = re.search(r"(\d+)\s*h(?:ours?)?\s*[+,:\s]*(\d+)\s*m", ls)
    if m_hm:
        hrs = int(m_hm.group(1))
        return hrs, s, "hours+minutes", "int(hours_component)"
    m_min = re.search(r"(\d+)\s*(?:min|minutes?)\b", ls)
    if m_min and "hour" not in ls and "h" not in ls:
        mins = int(m_min.group(1))
        return int(round(mins / 60.0)), s, "minutes", "round(minutes / 60)"
    iv = _to_int_or_none(s)
    if iv is not None:
        return iv, s, "hours", "int(raw_string)"
    return None, s, None, None


def _parse_eid_slot(eid_slt: Any) -> tuple[str | None, str | None]:
    if not eid_slt:
        return None, None
    s = str(eid_slt).strip()
    if ":" in s:
        e_part, s_part = s.split(":", 1)
        return (e_part.strip() or None), (s_part.strip() or None)
    return None, s or None


def _derive_raid_config_state(state: str, dg: Any) -> str:
    st_l = (state or "").strip().lower()
    dg_s = "" if dg is None else str(dg).strip()
    if st_l in ("ugood", "ubad", "unconfigured", "unconfigured good", "unconfigured bad"):
        return "Unconfigured (Non-RAID)"
    if st_l in ("jbod", "non-raid", "nonraid"):
        return "Non-RAID / JBOD"
    if st_l in ("dhs", "ghs", "hs"):
        return "Hot Spare"
    if dg_s and dg_s not in ("-", "N/A", "None", "none"):
        return f"RAID Member (DG {dg_s})"
    if st_l in ("onln", "online", "rbld", "rebuild", "offln", "offline", "failed"):
        return "RAID Member"
    return "Unknown"


def parse_perccli_outputs(ctrl_json: str, pd_json: str = "", vd_json: str = "", bbu_json: str = "") -> dict[str, Any]:
    """Normalize PERCCLI2/PERCCLI JSON outputs into ServerFAT storage structures."""
    controllers: list[dict[str, Any]] = []
    virtual_disks: list[dict[str, Any]] = []
    physical_disks: list[dict[str, Any]] = []
    collected_at = now_iso()

    c_doc = _parse_json_safe(ctrl_json)
    for entry in c_doc.get("Controllers", []):
        cs = entry.get("Command Status") or {}
        if cs.get("Status") not in ("Success", None):
            continue
        cid = cs.get("Controller", 0)
        resp = entry.get("Response Data") or {}
        basics = resp.get("Basics") or resp.get("Controller Properties") or {}
        ver = resp.get("Version") or {}
        hwcfg = resp.get("HwCfg") or {}
        status = resp.get("Status") or {}
        cachevault = resp.get("Cachevault_Info") or resp.get("BBU_Info") or resp.get("Energy Pack") or []

        cv_item: dict[str, Any] = {}
        if isinstance(cachevault, list) and cachevault and isinstance(cachevault[0], dict):
            cv_item = cachevault[0]
        elif isinstance(cachevault, dict):
            cv_item = cachevault
        cv_state = cv_item.get("State") or cv_item.get("Status")
        cv_temp = _to_int_or_none(cv_item.get("Temp") or cv_item.get("Temperature"))
        cv_health = cv_state or ("Unknown" if not cv_item else "Present")

        vd_rows = resp.get("VD LIST") or resp.get("Virtual Drives") or []
        pd_rows = resp.get("PD LIST") or resp.get("Physical Drives") or []

        mem_ce = _to_int_or_none(_first_not_none(
            status.get("Memory Correctable Errors"),
            hwcfg.get("Memory Correctable Errors"),
        ))
        mem_ue = _to_int_or_none(_first_not_none(
            status.get("Memory Uncorrectable Errors"),
            hwcfg.get("Memory Uncorrectable Errors"),
        ))
        roc_temp = _to_int_or_none(_first_not_none(
            hwcfg.get("ROC temperature(Degree Celsius)"),
            hwcfg.get("ROC temperature(Degree Celcius)"),
            status.get("ROC Temperature"),
        ))

        ctrl_errors: list[str] = []
        ov_status = str(status.get("Controller Status") or "Unknown")
        if ov_status.lower() not in ("optimal", "ok", "healthy", "unknown"):
            ctrl_errors.append(f"Controller status: {ov_status}")
        if mem_ue is not None and mem_ue > 0:
            ctrl_errors.append(f"Controller NVRAM/DRAM uncorrectable ECC errors: {mem_ue}")
        if cv_state and str(cv_state).lower() not in ("optimal", "ok", "healthy", "charged"):
            ctrl_errors.append(f"CacheVault/BBU status: {cv_state}")

        pd_cnt = _to_int_or_none(_first_not_none(resp.get("Physical Drives"), hwcfg.get("Physical Drives")))
        vd_cnt = _to_int_or_none(_first_not_none(resp.get("Virtual Drives"), hwcfg.get("Virtual Drives")))
        if pd_cnt is None and isinstance(pd_rows, list):
            pd_cnt = len(pd_rows)
        if vd_cnt is None and isinstance(vd_rows, list):
            vd_cnt = len(vd_rows)

        controllers.append({
            "controller_id": cid,
            "model": basics.get("Model") or resp.get("Product Name"),
            "serial_number": basics.get("Serial Number") or basics.get("Controller Serial Number"),
            "pci_address": basics.get("PCI Address"),
            "firmware_version": ver.get("Firmware Version") or ver.get("FW Version") or ver.get("Package Version"),
            "bios_version": ver.get("Bios Version") or ver.get("NVDATA Version"),
            "driver_name": ver.get("Driver Name"),
            "driver_version": ver.get("Driver Version"),
            "cache_size": hwcfg.get("On Board Memory Size") or hwcfg.get("NVRAM Size"),
            "cachevault_status": cv_state,
            "bbu_cachevault": {
                "present": bool(cv_item),
                "model": cv_item.get("Model") or cv_item.get("Type"),
                "state": cv_state,
                "health": cv_health,
                "temperature_c": cv_temp,
                "replace_pack_required": cv_item.get("Replacement required"),
            },
            "physical_drives_count": pd_cnt,
            "virtual_drives_count": vd_cnt,
            "memory_correctable_errors": mem_ce,
            "memory_uncorrectable_errors": mem_ue,
            "roc_temperature_c": roc_temp,
            "controller_errors": ctrl_errors,
            "overall_status": ov_status,
            "collected_at": collected_at,
            "provenance": Provenance.FIRMWARE.value,
        })

        for vd in vd_rows if isinstance(vd_rows, list) else []:
            if isinstance(vd, dict):
                virtual_disks.append(_norm_vd(cid, vd))
        for pd in pd_rows if isinstance(pd_rows, list) else []:
            if isinstance(pd, dict):
                physical_disks.append(_norm_pd(cid, pd, collected_at=collected_at))

    if pd_json:
        pd_doc = _parse_json_safe(pd_json)
        pd_index: dict[tuple[Any, Any], dict[str, Any]] = {
            (p["controller_id"], p["eid_slt"]): p for p in physical_disks if p.get("eid_slt") is not None
        }
        for entry in pd_doc.get("Controllers", []):
            cs = entry.get("Command Status") or {}
            cid = cs.get("Controller", 0)
            resp = entry.get("Response Data") or {}
            for k, val in resp.items():
                if isinstance(val, list) and k.startswith(("Drive ", "PD LIST", "Physical Drives")):
                    for pd in val:
                        if isinstance(pd, dict) and ("EID:Slt" in pd or "DID" in pd):
                            norm = _norm_pd(cid, pd, collected_at=collected_at)
                            key = (cid, norm["eid_slt"])
                            if key not in pd_index:
                                physical_disks.append(norm)
                                pd_index[key] = norm
                            else:
                                _merge_pd_detail(pd_index[key], norm)
                elif isinstance(val, dict) and "detailed information" in k.lower():
                    m_eid = re.search(r"/e([^/\s]+)/s(\d+)", k, re.I) or re.search(r"/s(\d+)", k, re.I)
                    if m_eid:
                        eid_slt = f"{m_eid.group(1)}:{m_eid.group(2)}" if len(m_eid.groups()) == 2 else f"-:{m_eid.group(1)}"
                    else:
                        eid_slt = None
                    merged_detail = _parse_pd_detailed_section(cid, eid_slt, val, collected_at=collected_at)
                    dkey = (cid, merged_detail.get("eid_slt") or eid_slt)
                    if dkey in pd_index:
                        _merge_pd_detail(pd_index[dkey], merged_detail)
                    else:
                        pd_index[dkey] = merged_detail
                        physical_disks.append(merged_detail)

    if vd_json:
        vd_doc = _parse_json_safe(vd_json)
        seen_vd = {(v["controller_id"], v["dg_vd"]) for v in virtual_disks}
        for entry in vd_doc.get("Controllers", []):
            cs = entry.get("Command Status") or {}
            cid = cs.get("Controller", 0)
            resp = entry.get("Response Data") or {}
            for vd in resp.get("Virtual Drives") or resp.get("VD LIST") or []:
                norm = _norm_vd(cid, vd)
                if (cid, norm["dg_vd"]) not in seen_vd:
                    virtual_disks.append(norm)
                    seen_vd.add((cid, norm["dg_vd"]))

    if bbu_json:
        bbu_doc = _parse_json_safe(bbu_json)
        for entry in bbu_doc.get("Controllers", []):
            cid = (entry.get("Command Status") or {}).get("Controller", 0)
            resp = entry.get("Response Data") or {}
            info = resp.get("Cachevault_Info") or resp.get("BBU_Info") or resp.get("Energy Pack") or []
            cv_item = info[0] if isinstance(info, list) and info and isinstance(info[0], dict) else (info if isinstance(info, dict) else {})
            state = cv_item.get("State") or cv_item.get("Status")
            if state:
                for c in controllers:
                    if c["controller_id"] == cid:
                        if not c.get("cachevault_status"):
                            c["cachevault_status"] = state
                        if isinstance(c.get("bbu_cachevault"), dict) and not c["bbu_cachevault"].get("present"):
                            c["bbu_cachevault"].update({
                                "present": True,
                                "model": cv_item.get("Model") or cv_item.get("Type"),
                                "state": state,
                                "health": state,
                                "temperature_c": _to_int_or_none(cv_item.get("Temp") or cv_item.get("Temperature")),
                            })

    # Reconcile controller PD/VD counts accurately when controller response omitted summary count
    for c in controllers:
        cid = c["controller_id"]
        if c.get("physical_drives_count") is None:
            c["physical_drives_count"] = sum(1 for p in physical_disks if p.get("controller_id") == cid)
        if c.get("virtual_drives_count") is None:
            c["virtual_drives_count"] = sum(1 for v in virtual_disks if v.get("controller_id") == cid)

    return {
        "controllers": controllers,
        "virtual_disks": virtual_disks,
        "physical_disks": physical_disks,
        "collected_at": collected_at,
    }


def _parse_pd_detailed_section(
    cid: int,
    eid_slt: str | None,
    sec: dict[str, Any],
    *,
    collected_at: str | None = None,
) -> dict[str, Any]:
    """Flatten PERCCLI2/PERCCLI `Drive ... - Detailed Information` sub-dictionaries."""
    merged: dict[str, Any] = {"EID:Slt": eid_slt}
    for _sub_k, sub_v in sec.items():
        if isinstance(sub_v, dict):
            for fk, fv in sub_v.items():
                if fk not in merged or merged[fk] is None:
                    merged[fk] = fv
    norm = _norm_pd(cid, merged, collected_at=collected_at)
    norm["firmware_version"] = _first_not_none(
        norm.get("firmware_version"),
        merged.get("Firmware Revision"),
        merged.get("FW Version"),
    )
    norm["wwn"] = _first_not_none(norm.get("wwn"), merged.get("WWN"))
    norm["link_speed"] = _first_not_none(
        norm.get("link_speed"),
        merged.get("Link Speed"),
        merged.get("Device Speed"),
    )
    norm["negotiated_link_speed"] = norm["link_speed"]
    norm["shield_counter"] = merged.get("Shield Counter")
    return norm


def _merge_pd_detail(base: dict[str, Any], detail: dict[str, Any]) -> None:
    for k, v in detail.items():
        if k == "raw_counters" and isinstance(v, dict):
            base.setdefault("raw_counters", {}).update({rk: rv for rk, rv in v.items() if rv is not None})
            continue
        if v is not None and base.get(k) is None:
            base[k] = v


def _norm_vd(cid: int, vd: dict[str, Any]) -> dict[str, Any]:
    state = str(vd.get("State") or "Unknown")
    return {
        "controller_id": cid,
        "dg_vd": vd.get("DG/VD"),
        "raid_level": vd.get("TYPE") or vd.get("Type"),
        "state": state,
        "degraded": state.lower() not in ("optl", "optimal"),
        "access": vd.get("Access"),
        "cache_policy": vd.get("Cache"),
        "size": vd.get("Size"),
        "name": vd.get("Name"),
        "os_device": vd.get("OS Drive Name") or vd.get("Device Name"),
        "provenance": Provenance.FIRMWARE.value,
    }


def _norm_pd(cid: int, pd: dict[str, Any], *, collected_at: str | None = None) -> dict[str, Any]:
    state = str(pd.get("State") or "Unknown")
    temp_raw = _first_not_none(pd.get("Drive Temperature"), pd.get("Temp"))
    temp_str = str(temp_raw) if temp_raw is not None else ""
    m_t = re.search(r"(-?\d+)\s*C", temp_str, re.I)
    max_t = _to_int_or_none(_first_not_none(
        pd.get("Max Temperature"),
        pd.get("Maximum Temperature"),
        pd.get("Drive Max Temperature"),
    ))
    eid, slt = _parse_eid_slot(pd.get("EID:Slt"))
    dg = _first_not_none(pd.get("DG"), pd.get("Drive Group"))
    poh_raw = _first_not_none(
        pd.get("Power On Hours"),
        pd.get("Power-On Hours"),
        pd.get("PowerOnHours"),
        pd.get("POH"),
    )
    poh, poh_orig, poh_unit, poh_formula = _parse_poh_raw(poh_raw)
    pc = _to_int_or_none(_first_not_none(
        pd.get("Power Cycle Count"),
        pd.get("Power Cycles"),
        pd.get("PowerCycles"),
    ))
    rem_end = _to_int_or_none(_first_not_none(
        pd.get("Remaining Rated Write Endurance"),
        pd.get("Media Life Left"),
        pd.get("SSD Life Left"),
        pd.get("Predicted Media Life Left"),
    ))
    pct_used = _to_int_or_none(_first_not_none(
        pd.get("Percentage Used"),
        pd.get("Percent Life Used"),
    ))
    if pct_used is None and rem_end is not None and 0 <= rem_end <= 100:
        pct_used = 100 - rem_end
    if rem_end is None and pct_used is not None and 0 <= pct_used <= 100:
        rem_end = max(0, 100 - pct_used)

    media_err = _to_int_or_none(_first_not_none(pd.get("Media Error Count"), pd.get("MedErr")))
    other_err = _to_int_or_none(_first_not_none(pd.get("Other Error Count"), pd.get("OthErr")))
    pred_fail = _to_int_or_none(_first_not_none(pd.get("Predictive Failure Count"), pd.get("PredFail")))
    smart_alert = pd.get("S.M.A.R.T alert flagged by drive")
    smart_alert_bool = None if smart_alert is None else str(smart_alert).strip().lower() in ("yes", "true", "1", "flagged")

    link_spd = _first_not_none(pd.get("Link Speed"), pd.get("Device Speed"), pd.get("Negotiated Speed"))
    size_str = pd.get("Size")
    cap_bytes = _first_not_none(
        _to_int_or_none(pd.get("Raw Size (Bytes)") or pd.get("Capacity Bytes")),
        _parse_capacity_to_bytes(pd.get("Raw Size")),
        _parse_capacity_to_bytes(size_str),
    )
    mfg = _first_not_none(pd.get("Manufacturer Id"), pd.get("Vendor Id"), pd.get("Vendor"), pd.get("Manufacturer"))
    mfg_date = _first_not_none(pd.get("Drive Mfg Date"), pd.get("Manufacture Date"), pd.get("Manufacturing Date"))
    fw = _first_not_none(pd.get("Firmware Revision"), pd.get("FW Version"), pd.get("Firmware"))
    part_no = _extract_dell_part_number(pd)

    faults: list[str] = []
    if state.lower() in ("offln", "failed", "ubad", "missing"):
        faults.append(f"Controller PD state={state}")
    if smart_alert_bool:
        faults.append("S.M.A.R.T alert flagged by drive")
    if pred_fail is not None and pred_fail > 0:
        faults.append(f"Predictive Failure Count={pred_fail}")
    if media_err is not None and media_err > 0:
        faults.append(f"Media Error Count={media_err}")

    return {
        "controller_id": cid,
        "eid_slt": pd.get("EID:Slt"),
        "enclosure_id": eid,
        "slot": slt,
        "bay": slt,
        "did": pd.get("DID"),
        "dg": dg,
        "state": state,
        "raid_configuration_state": _derive_raid_config_state(state, dg),
        "degraded": state.lower() in ("offln", "failed", "rbld", "ubad"),
        "rebuilding": "rbld" in state.lower() or "rebuild" in state.lower(),
        "size": size_str,
        "capacity_bytes": cap_bytes,
        "capacity_display": str(size_str) if size_str else None,
        "interface": pd.get("Intf"),
        "interface_type": pd.get("Intf"),
        "media": pd.get("Med"),
        "media_type": pd.get("Med"),
        "manufacturer": str(mfg).strip() if mfg else None,
        "model": str(pd["Model"]).strip() if pd.get("Model") else None,
        "dell_part_number": part_no,
        "ppid": pd.get("PPID"),
        "serial_number": str(pd["SN"]).strip() if pd.get("SN") else None,
        "manufacturing_date": str(mfg_date).strip() if mfg_date else None,
        "firmware_version": str(fw).strip() if fw else None,
        "wwn": pd.get("WWN"),
        "link_speed": link_spd,
        "negotiated_link_speed": link_spd,
        "power_on_hours": poh,
        "power_on_hours_raw": poh_orig,
        "power_on_hours_unit": poh_unit,
        "power_on_hours_formula": poh_formula,
        "power_cycles": pc,
        "remaining_rated_write_endurance_pct": rem_end,
        "percentage_used": pct_used,
        "media_errors": media_err,
        "other_errors": other_err,
        "predictive_failure": pred_fail,
        "predictive_failure_flagged": (pred_fail > 0) if pred_fail is not None else None,
        "smart_alert": smart_alert,
        "smart_alert_flagged": smart_alert_bool,
        "temperature_c": int(m_t.group(1)) if m_t else _to_int_or_none(temp_raw),
        "max_temperature_c": max_t,
        "controller_disk_faults": faults,
        "raw_counters": {
            "Power On Hours": poh_orig,
            "Power Cycle Count": pd.get("Power Cycle Count") or pd.get("Power Cycles"),
            "Remaining Rated Write Endurance": _first_not_none(
                pd.get("Remaining Rated Write Endurance"), pd.get("Media Life Left"), pd.get("SSD Life Left")
            ),
            "Media Error Count": _first_not_none(pd.get("Media Error Count"), pd.get("MedErr")),
            "Other Error Count": _first_not_none(pd.get("Other Error Count"), pd.get("OthErr")),
            "Predictive Failure Count": _first_not_none(pd.get("Predictive Failure Count"), pd.get("PredFail")),
            "Drive Temperature": temp_raw,
        },
        "collected_at": collected_at,
        "provenance": Provenance.FIRMWARE.value,
    }


def collect_perccli() -> dict[str, Any]:
    """Query local PERCCLI2/PERCCLI utility using strictly read-only show commands."""
    exe = find_perccli()
    if not exe:
        return {
            "available": False,
            "binary": None,
            "controllers": [],
            "virtual_disks": [],
            "physical_disks": [],
            "raw": {},
            "raw_captures": [],
        }

    ts = now_iso()
    raw_captures: list[dict[str, Any]] = []

    def _run_ro(argv: list[str], timeout: int = 30):
        res = capture(argv, timeout=timeout)
        raw_captures.append({
            "tool": exe,
            "argv": list(argv),
            "rc": getattr(res, "rc", 0 if getattr(res, "ok", False) else None),
            "ok": bool(getattr(res, "ok", False)),
            "stdout": getattr(res, "stdout", "") or "",
            "stderr": getattr(res, "stderr", "") or "",
            "collected_at": ts,
        })
        return res

    c_res = _run_ro([exe, "/cALL", "show", "all", "J"], timeout=30)
    pd_res = _run_ro([exe, "/cALL/eall/sall", "show", "all", "J"], timeout=30)
    if not pd_res.ok or not pd_res.stdout.strip():
        pd_res = _run_ro([exe, "/cALL/sall", "show", "all", "J"], timeout=30)
    vd_res = _run_ro([exe, "/cALL/vall", "show", "all", "J"], timeout=30)
    cv_res = _run_ro([exe, "/cALL/cv", "show", "all", "J"], timeout=20)
    if not cv_res.ok:
        cv_res = _run_ro([exe, "/cALL/bbu", "show", "all", "J"], timeout=20)

    parsed = parse_perccli_outputs(c_res.stdout, pd_res.stdout, vd_res.stdout, cv_res.stdout)
    return {
        "available": True,
        "binary": exe,
        **parsed,
        "raw": {
            "ctrl": c_res.stdout,
            "pd": pd_res.stdout,
            "vd": vd_res.stdout,
            "cv": cv_res.stdout,
        },
        "raw_captures": raw_captures,
    }
