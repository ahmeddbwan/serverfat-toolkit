"""Optional BMC / Dell iDRAC Redfish read-only client.

Never stores plaintext credentials on disk and registers secrets with app.util.register_secret.
"""
from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from typing import Any

from app.util import now_iso, redact, register_secret


def _make_request(bmc: dict[str, Any], path: str, timeout: float = 10.0) -> dict[str, Any]:
    host = (bmc.get("host") or "").strip().rstrip("/")
    if not host:
        raise ValueError("BMC host not configured")
    if not host.startswith(("http://", "https://")):
        host = f"https://{host}"
    url = host + (path if path.startswith("/") else "/" + path)
    user = bmc.get("username") or ""
    pw = bmc.get("password") or ""
    if pw:
        register_secret(pw)

    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    if user or pw:
        token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
        register_secret(token)
        req.add_header("Authorization", f"Basic {token}")

    ctx = ssl.create_default_context(cafile=bmc.get("ca_bundle") or None)
    if not bmc.get("verify_tls", False):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def probe_redfish(bmc: dict[str, Any] | None) -> tuple[bool, str]:
    if not bmc or not bmc.get("host"):
        return False, "Redfish host not configured"
    if bmc.get("password"):
        register_secret(str(bmc["password"]))
    try:
        root = _make_request(bmc, "/redfish/v1/", timeout=6.0)
        ver = root.get("RedfishVersion", "unknown")
        return True, f"Connected to {bmc['host']} (Redfish {ver})"
    except Exception as exc:
        return False, f"Unreachable ({redact(str(exc))})"


def parse_redfish_payloads(system_doc: dict[str, Any], thermal_doc: dict[str, Any],
                           power_doc: dict[str, Any], sel_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Normalize Redfish System/Thermal/Power/SEL documents."""
    temps = []
    for t in thermal_doc.get("Temperatures") or []:
        if t.get("ReadingCelsius") is not None:
            temps.append({
                "label": t.get("Name"),
                "temp_c": t.get("ReadingCelsius"),
                "max_c": t.get("UpperThresholdNonCritical"),
                "crit_c": t.get("UpperThresholdCritical"),
                "health": (t.get("Status") or {}).get("Health"),
            })
    fans = []
    for f in thermal_doc.get("Fans") or []:
        fans.append({
            "label": f.get("Name") or f.get("FanName"),
            "rpm": f.get("Reading"),
            "units": f.get("ReadingUnits"),
            "health": (f.get("Status") or {}).get("Health"),
        })
    psus = []
    for p in power_doc.get("PowerSupplies") or []:
        psus.append({
            "name": p.get("Name"),
            "model": p.get("Model"),
            "serial_number": p.get("SerialNumber"),
            "capacity_watts": p.get("PowerCapacityWatts"),
            "input_watts": p.get("PowerInputWatts"),
            "output_watts": p.get("PowerOutputWatts"),
            "health": (p.get("Status") or {}).get("Health"),
            "state": (p.get("Status") or {}).get("State"),
        })
    pwr_ctrl = power_doc.get("PowerControl") or []
    total_watts = pwr_ctrl[0].get("PowerConsumedWatts") if pwr_ctrl else None
    redundancy = []
    for r in power_doc.get("Redundancy") or []:
        redundancy.append({
            "name": r.get("Name"),
            "mode": r.get("Mode"),
            "health": (r.get("Status") or {}).get("Health"),
        })

    sel_members = (sel_doc or {}).get("Members") or []
    sel_crit = [
        f"{m.get('Created', '')} [{m.get('Severity', '')}] {m.get('Message', '')}"
        for m in sel_members
        if str(m.get("Severity", "")).lower() in ("critical", "warning")
    ]

    return {
        "system": {
            "manufacturer": system_doc.get("Manufacturer"),
            "model": system_doc.get("Model"),
            "serial_number": system_doc.get("SerialNumber"),
            "sku": system_doc.get("SKU"),
            "bios_version": system_doc.get("BiosVersion"),
            "health": (system_doc.get("Status") or {}).get("Health"),
            "power_state": system_doc.get("PowerState"),
        },
        "temperatures": temps,
        "fans": fans,
        "psus": psus,
        "power_watts": total_watts,
        "power_redundancy": redundancy,
        "sel_count": (sel_doc or {}).get("Members@odata.count", len(sel_members)) if sel_doc else None,
        "sel_critical": sel_crit[:30],
    }


def _select_server_chassis_href(bmc: dict[str, Any], sys_doc: dict[str, Any]) -> str:
    """Resolve the server system chassis (e.g. System.Embedded.1) rather than blindly picking Chassis/Members[0]."""
    links = (sys_doc.get("Links") or {}).get("Chassis") or []
    for ch in links:
        if isinstance(ch, dict) and ch.get("@odata.id"):
            return str(ch["@odata.id"])
    ch_col = _make_request(bmc, "/redfish/v1/Chassis")
    members = [m.get("@odata.id") for m in (ch_col.get("Members") or []) if isinstance(m, dict) and m.get("@odata.id")]
    for href in members:
        if "system.embedded" in href.lower() or "self" in href.lower():
            return str(href)
    for href in members[:6]:
        try:
            doc = _make_request(bmc, str(href), timeout=5.0)
            if str(doc.get("ChassisType") or "").lower() in ("rackmount", "mainserverchassis"):
                return str(href)
        except Exception:
            pass
    return str(members[0]) if members else "/redfish/v1/Chassis/System.Embedded.1"


def _fetch_latest_sel(bmc: dict[str, Any], mgr_href: str, top_n: int = 50) -> dict[str, Any] | None:
    """Fetch the newest tail of Redfish SEL entries (handles logs exceeding 50 records)."""
    base_url = f"{mgr_href}/LogServices/Sel/Entries"
    head_doc = _make_request(bmc, f"{base_url}?$top={top_n}")
    total = head_doc.get("Members@odata.count")
    if isinstance(total, int) and total > top_n and not head_doc.get("@odata.nextLink"):
        skip = max(0, total - top_n)
        tail_doc = _make_request(bmc, f"{base_url}?$skip={skip}&$top={top_n}")
        if tail_doc.get("Members"):
            tail_doc.setdefault("Members@odata.count", total)
            return tail_doc
    if head_doc.get("@odata.nextLink"):
        # Walk up to 10 pages to capture recent entries when $skip isn't used
        cur = head_doc
        seen = 0
        all_members = list(cur.get("Members") or [])
        while cur.get("@odata.nextLink") and seen < 10:
            cur = _make_request(bmc, str(cur["@odata.nextLink"]))
            all_members.extend(cur.get("Members") or [])
            seen += 1
        head_doc = dict(head_doc, Members=all_members[-top_n:])
    return head_doc


def _normalize_redfish_drive(drive_doc: dict[str, Any], *, controller_id: str | None = None,
                             controller_model: str | None = None, collected_at: str | None = None) -> dict[str, Any]:
    """Normalize a Redfish Drive resource including Dell iDRAC9 Oem.Dell.DellPhysicalDisk metadata."""
    oem_dell = (drive_doc.get("Oem") or {}).get("Dell") or {}
    dell_pd = oem_dell.get("DellPhysicalDisk") or oem_dell.get("DellNVMeDisk") or {}
    loc = drive_doc.get("PhysicalLocation") or drive_doc.get("Location") or {}
    part_loc = (loc.get("PartLocation") or {}) if isinstance(loc, dict) else {}

    bay = dell_pd.get("Slot")
    if bay is None:
        bay = part_loc.get("LocationOrdinalValue")
    if bay is None and drive_doc.get("Id"):
        import re as _re
        m_bay = _re.search(r"Bay\.(\d+)", str(drive_doc.get("Id")), _re.I)
        if m_bay:
            bay = int(m_bay.group(1))

    enclosure_id = dell_pd.get("EnclosureId") or oem_dell.get("EnclosureId")
    if enclosure_id is None and isinstance(drive_doc.get("Id"), str) and "Enclosure" in drive_doc["Id"]:
        import re as _re
        m_enc = _re.search(r"(Enclosure\.[^:]+)", drive_doc["Id"])
        if m_enc:
            enclosure_id = m_enc.group(1)

    mfg_date = None
    yr = dell_pd.get("ManufacturingYear")
    wk = dell_pd.get("ManufacturingWeek")
    dy = dell_pd.get("ManufacturingDay")
    if yr is not None:
        mfg_date = f"{yr}" + (f"-W{int(wk):02d}" if wk is not None else "") + (f"-D{int(dy)}" if dy is not None else "")

    ppid = dell_pd.get("PPID")
    part_no = drive_doc.get("PartNumber") or dell_pd.get("PartNumber")
    if not part_no and isinstance(ppid, str) and len(ppid) >= 8:
        import re as _re
        m_pn = _re.match(r"^[A-Z]{2}-0?([A-Z0-9]{5})-[A-Z0-9]+", ppid.strip(), _re.I)
        if m_pn:
            part_no = m_pn.group(1).upper()

    rem_rated = dell_pd.get("RemainingRatedWriteEndurance")
    pred_life_left = drive_doc.get("PredictedMediaLifeLeftPercent")
    rem_endurance = rem_rated if rem_rated is not None else pred_life_left
    pct_used = max(0, min(100, 100 - int(rem_endurance))) if isinstance(rem_endurance, (int, float)) else None

    raid_status = str(dell_pd.get("RaidStatus") or "")
    rs_l = raid_status.lower()
    if "nonraid" in rs_l or "non-raid" in rs_l:
        cfg_state = "Non-RAID / JBOD"
    elif "ready" in rs_l or "unconfigured" in rs_l:
        cfg_state = "Unconfigured (Non-RAID)"
    elif "hotspare" in rs_l or "spare" in rs_l or dell_pd.get("HotspareStatus") not in (None, "No", "None"):
        cfg_state = "Hot Spare"
    elif "online" in rs_l or "raid" in rs_l:
        cfg_state = "RAID Member"
    else:
        cfg_state = raid_status or "Unknown"

    spd = drive_doc.get("NegotiatedSpeedGbs")
    link_speed = f"{spd} Gbps" if spd is not None else None
    status_obj = drive_doc.get("Status") or {}
    return {
        "odata_id": drive_doc.get("@odata.id"),
        "id": drive_doc.get("Id"),
        "name": drive_doc.get("Name"),
        "controller_id": controller_id,
        "controller_model": controller_model,
        "enclosure_id": str(enclosure_id) if enclosure_id is not None else None,
        "slot": str(bay) if bay is not None else None,
        "bay": str(bay) if bay is not None else None,
        "manufacturer": drive_doc.get("Manufacturer"),
        "model": drive_doc.get("Model"),
        "dell_part_number": part_no,
        "ppid": ppid,
        "serial_number": drive_doc.get("SerialNumber"),
        "manufacturing_date": mfg_date,
        "firmware_version": drive_doc.get("Revision"),
        "capacity_bytes": drive_doc.get("CapacityBytes"),
        "media_type": drive_doc.get("MediaType"),
        "interface_type": drive_doc.get("Protocol"),
        "negotiated_link_speed": link_speed,
        "state": raid_status or status_obj.get("State"),
        "raid_configuration_state": cfg_state,
        "health": status_obj.get("Health"),
        "predictive_failure": drive_doc.get("FailurePredicted"),
        "power_on_hours": dell_pd.get("PowerOnHours"),
        "remaining_rated_write_endurance_pct": rem_rated,
        "remaining_endurance_pct": rem_endurance,
        "percentage_used": pct_used,
        "media_errors": dell_pd.get("MediaErrorCount"),
        "other_errors": dell_pd.get("NonMediumErrorCount"),
        "temperature_c": dell_pd.get("DriveTemperatureCelsius") if dell_pd.get("DriveTemperatureCelsius") is not None else drive_doc.get("TemperatureCelsius"),
        "collected_at": collected_at,
        "source": "idrac_redfish",
    }


def collect_storage_redfish(bmc: dict[str, Any] | None) -> dict[str, Any]:
    """Read-only iDRAC9 Redfish Storage controllers, drives, and volume counts (no configuration changes)."""
    if not bmc or not bmc.get("host"):
        return {"available": False, "reason": "not configured", "controllers": [], "drives": [], "volumes": []}
    ts = now_iso()
    try:
        sys_col = _make_request(bmc, "/redfish/v1/Systems")
        sys_href = ((sys_col.get("Members") or [{}])[0]).get("@odata.id", "/redfish/v1/Systems/System.Embedded.1")
        st_col = _make_request(bmc, f"{sys_href}/Storage")
        controllers: list[dict[str, Any]] = []
        drives: list[dict[str, Any]] = []
        volumes: list[dict[str, Any]] = []
        raw_docs: list[dict[str, Any]] = []

        for m in st_col.get("Members") or []:
            st_href = m.get("@odata.id") if isinstance(m, dict) else None
            if not st_href:
                continue
            st_doc = _make_request(bmc, str(st_href))
            raw_docs.append({"path": st_href, "doc": st_doc, "collected_at": ts})
            ctrl_id = st_doc.get("Id")
            sc_list = st_doc.get("StorageControllers") or []
            sc0 = sc_list[0] if sc_list and isinstance(sc_list[0], dict) else {}
            ctrl_model = sc0.get("Model") or st_doc.get("Name") or ctrl_id
            ctrl_health = (sc0.get("Status") or st_doc.get("Status") or {}).get("Health")
            ctrl_oem_dell = ((st_doc.get("Oem") or {}).get("Dell") or {}).get("DellController") or ((sc0.get("Oem") or {}).get("Dell") or {}).get("DellController") or {}
            drv_links = st_doc.get("Drives") or []
            controllers.append({
                "controller_id": ctrl_id,
                "model": ctrl_model,
                "manufacturer": sc0.get("Manufacturer"),
                "firmware_version": sc0.get("FirmwareVersion"),
                "overall_status": ctrl_health or (st_doc.get("Status") or {}).get("State") or "Unknown",
                "physical_drives_count": len(drv_links),
                "cachevault_status": ctrl_oem_dell.get("CachevaultStatus") or ctrl_oem_dell.get("ControllerBatteryStatus"),
                "collected_at": ts,
                "source": "idrac_redfish",
            })
            for d_link in drv_links:
                d_href = d_link.get("@odata.id") if isinstance(d_link, dict) else None
                if not d_href:
                    continue
                try:
                    d_doc = _make_request(bmc, str(d_href))
                    raw_docs.append({"path": d_href, "doc": d_doc, "collected_at": ts})
                    drives.append(_normalize_redfish_drive(
                        d_doc, controller_id=str(ctrl_id), controller_model=str(ctrl_model), collected_at=ts
                    ))
                except Exception as exc:
                    drives.append({
                        "odata_id": d_href,
                        "controller_id": ctrl_id,
                        "controller_model": ctrl_model,
                        "collection_error": redact(str(exc)),
                        "collected_at": ts,
                        "source": "idrac_redfish",
                    })
            vol_href = (st_doc.get("Volumes") or {}).get("@odata.id")
            if vol_href:
                try:
                    vcol = _make_request(bmc, str(vol_href))
                    for vm in vcol.get("Members") or []:
                        if isinstance(vm, dict) and vm.get("@odata.id"):
                            volumes.append({"controller_id": ctrl_id, "odata_id": vm["@odata.id"], "source": "idrac_redfish"})
                except Exception:
                    pass

        return {
            "available": True,
            "controllers": controllers,
            "drives": drives,
            "volumes": volumes,
            "collected_at": ts,
            "raw": raw_docs,
        }
    except Exception as exc:
        return {
            "available": False,
            "reason": redact(str(exc)),
            "controllers": [],
            "drives": [],
            "volumes": [],
            "collected_at": ts,
        }


def collect_redfish(bmc: dict[str, Any] | None) -> dict[str, Any]:
    """Read-only telemetry and inventory from Redfish when configured."""
    if not bmc or not bmc.get("host"):
        return {"available": False, "reason": "not configured"}
    try:
        sys_col = _make_request(bmc, "/redfish/v1/Systems")
        sys_href = ((sys_col.get("Members") or [{}])[0]).get("@odata.id", "/redfish/v1/Systems/System.Embedded.1")
        sys_doc = _make_request(bmc, sys_href)

        ch_href = _select_server_chassis_href(bmc, sys_doc)
        thermal_doc: dict[str, Any] = {}
        power_doc: dict[str, Any] = {}
        pcie_slots_norm: list[dict[str, Any]] = []
        try:
            thermal_doc = _make_request(bmc, f"{ch_href}/Thermal")
        except Exception:
            pass
        try:
            power_doc = _make_request(bmc, f"{ch_href}/Power")
        except Exception:
            pass
        try:
            slots_doc = _make_request(bmc, f"{ch_href}/PCIeSlots")
            for sl in slots_doc.get("Slots") or []:
                if not isinstance(sl, dict):
                    continue
                loc = sl.get("Location") or {}
                part = (loc.get("PartLocation") or {}) if isinstance(loc, dict) else {}
                lbl = part.get("ServiceLabel") or sl.get("SlotType") or loc.get("Info")
                pcie_slots_norm.append({
                    "slot_label": lbl,
                    "location": part.get("LocationType") or loc.get("Info"),
                    "lanes": sl.get("Lanes"),
                    "pcie_type": sl.get("PCIeType"),
                    "links": [lnk.get("@odata.id") for lnk in ((sl.get("Links") or {}).get("PCIeDevice") or []) if isinstance(lnk, dict)],
                })
        except Exception:
            pass

        sel_doc = None
        try:
            mgr_col = _make_request(bmc, "/redfish/v1/Managers")
            mgr_href = ((mgr_col.get("Members") or [{}])[0]).get("@odata.id", "/redfish/v1/Managers/iDRAC.Embedded.1")
            sel_doc = _fetch_latest_sel(bmc, mgr_href, top_n=50)
        except Exception:
            pass

        norm = parse_redfish_payloads(sys_doc, thermal_doc, power_doc, sel_doc)
        norm["chassis_href"] = ch_href
        norm["tls_verified"] = bool(bmc.get("verify_tls", False))
        if pcie_slots_norm:
            norm["pcie_slots"] = pcie_slots_norm
        return {"available": True, **norm}
    except Exception as exc:
        return {"available": False, "reason": str(exc)}

