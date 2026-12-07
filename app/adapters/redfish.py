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

from app.util import redact, register_secret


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

