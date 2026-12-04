"""Dell PERC / MegaRAID adapter (PERCCLI2 / PERCCLI64 / PERCCLI).

Detects binary, normalizes controllers, CacheVault/BBU, virtual disks,
physical drives, and enclosures without hardcoding controller syntax.
"""
from __future__ import annotations

import json
import re
from typing import Any

from app.models import Provenance
from app.util import capture, which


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


def parse_perccli_outputs(ctrl_json: str, pd_json: str = "", vd_json: str = "", bbu_json: str = "") -> dict[str, Any]:
    """Normalize PERCCLI2/PERCCLI JSON outputs into ServerFAT storage structures."""
    controllers: list[dict[str, Any]] = []
    virtual_disks: list[dict[str, Any]] = []
    physical_disks: list[dict[str, Any]] = []

    c_doc = _parse_json_safe(ctrl_json)
    for entry in c_doc.get("Controllers", []):
        cs = entry.get("Command Status") or {}
        if cs.get("Status") not in ("Success", None):
            continue
        cid = cs.get("Controller", 0)
        resp = entry.get("Response Data") or {}
        basics = resp.get("Basics") or {}
        ver = resp.get("Version") or {}
        hwcfg = resp.get("HwCfg") or {}
        status = resp.get("Status") or {}
        cachevault = resp.get("Cachevault_Info") or resp.get("BBU_Info") or []

        cv_state = None
        if isinstance(cachevault, list) and cachevault:
            cv_state = cachevault[0].get("State") or cachevault[0].get("Status")
        elif isinstance(cachevault, dict):
            cv_state = cachevault.get("State") or cachevault.get("Status")

        controllers.append({
            "controller_id": cid,
            "model": basics.get("Model") or resp.get("Product Name"),
            "serial_number": basics.get("Serial Number"),
            "pci_address": basics.get("PCI Address"),
            "firmware_version": ver.get("Firmware Version") or ver.get("FW Version"),
            "driver_name": ver.get("Driver Name"),
            "driver_version": ver.get("Driver Version"),
            "cache_size": hwcfg.get("On Board Memory Size") or hwcfg.get("NVRAM Size"),
            "cachevault_status": cv_state,
            "overall_status": status.get("Controller Status") or "Unknown",
            "provenance": Provenance.FIRMWARE.value,
        })

        # Inline VD/PD lists if present in `show all J`
        for vd in resp.get("VD LIST") or []:
            virtual_disks.append(_norm_vd(cid, vd))
        for pd in resp.get("PD LIST") or []:
            physical_disks.append(_norm_pd(cid, pd))

    if pd_json:
        pd_doc = _parse_json_safe(pd_json)
        seen = {(p["controller_id"], p["eid_slt"]) for p in physical_disks}
        for entry in pd_doc.get("Controllers", []):
            cs = entry.get("Command Status") or {}
            cid = cs.get("Controller", 0)
            resp = entry.get("Response Data") or {}
            for k, val in resp.items():
                if isinstance(val, list) and k.startswith(("Drive ", "PD LIST")):
                    for pd in val:
                        if isinstance(pd, dict) and "EID:Slt" in pd:
                            norm = _norm_pd(cid, pd)
                            if (cid, norm["eid_slt"]) not in seen:
                                physical_disks.append(norm)
                                seen.add((cid, norm["eid_slt"]))
                elif isinstance(val, dict) and "Drive Detailed Information" in k:
                    pass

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
            info = resp.get("Cachevault_Info") or resp.get("BBU_Info") or []
            state = info[0].get("State") if isinstance(info, list) and info else None
            if state:
                for c in controllers:
                    if c["controller_id"] == cid and not c.get("cachevault_status"):
                        c["cachevault_status"] = state

    return {
        "controllers": controllers,
        "virtual_disks": virtual_disks,
        "physical_disks": physical_disks,
    }


def _norm_vd(cid: int, vd: dict[str, Any]) -> dict[str, Any]:
    state = vd.get("State") or "Unknown"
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


def _norm_pd(cid: int, pd: dict[str, Any]) -> dict[str, Any]:
    state = pd.get("State") or "Unknown"
    temp_raw = str(pd.get("Drive Temperature") or pd.get("Temp") or "")
    m_t = re.search(r"(-?\d+)\s*C", temp_raw, re.I)
    return {
        "controller_id": cid,
        "eid_slt": pd.get("EID:Slt"),
        "did": pd.get("DID"),
        "state": state,
        "degraded": state.lower() in ("offln", "failed", "rbld", "ubad"),
        "rebuilding": "rbld" in state.lower() or "rebuild" in state.lower(),
        "size": pd.get("Size"),
        "interface": pd.get("Intf"),
        "media": pd.get("Med"),
        "model": pd.get("Model"),
        "serial_number": pd.get("SN"),
        "media_errors": pd.get("Media Error Count") or pd.get("MedErr"),
        "other_errors": pd.get("Other Error Count") or pd.get("OthErr"),
        "predictive_failure": pd.get("Predictive Failure Count") or pd.get("PredFail"),
        "smart_alert": pd.get("S.M.A.R.T alert flagged by drive"),
        "temperature_c": int(m_t.group(1)) if m_t else None,
        "provenance": Provenance.FIRMWARE.value,
    }


def collect_perccli() -> dict[str, Any]:
    """Query local PERCCLI2/PERCCLI utility if installed."""
    exe = find_perccli()
    if not exe:
        return {"available": False, "binary": None, "controllers": [], "virtual_disks": [], "physical_disks": [], "raw": {}}

    c_res = capture([exe, "/cALL", "show", "all", "J"], timeout=30)
    pd_res = capture([exe, "/cALL/eall/sall", "show", "all", "J"], timeout=30)
    vd_res = capture([exe, "/cALL/vall", "show", "all", "J"], timeout=30)
    cv_res = capture([exe, "/cALL/cv", "show", "all", "J"], timeout=20)
    if not cv_res.ok:
        cv_res = capture([exe, "/cALL/bbu", "show", "all", "J"], timeout=20)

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
    }

