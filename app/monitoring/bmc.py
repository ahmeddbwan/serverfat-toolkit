"""Lightweight, read-only BMC health polling (fans, PSUs, temperatures, new critical SEL events).

Uses in-band ``ipmitool`` (or Redfish when configured). Failure to poll is reported as *unavailable*,
never as healthy.  Parsing is separated from execution so it can be tested with fixtures.
"""
from __future__ import annotations

from typing import Any

from app.adapters.parsers import parse_ipmitool_sdr
from app.adapters.redfish import collect_redfish
from app.util import capture, which

_OK_STATES = {"ok", "ns", "na", "nc?"}
_CRIT_STATES = {"cr", "nr", "lcr", "ucr", "lnr", "unr", "critical", "nonrecoverable", "non-recoverable"}


def parse_ipmi_sdr_failures(text: str) -> list[str]:
    """Return sensors whose status column is critical/non-recoverable or reports a failure."""
    out: list[str] = []
    for line in text.splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) < 3:
            continue
        name, status = cols[0], cols[2].lower()
        detail = " ".join(cols[3:]).lower()
        if status in _CRIT_STATES or "failure detected" in detail or "ac lost" in detail or "power supply ac lost" in detail:
            out.append(f"{name}: {status} {cols[-1] if cols[-1] else ''}".strip())
    return out


def parse_sel_critical_count(text: str) -> int:
    n = 0
    for line in text.splitlines():
        l = line.lower()
        if any(k in l for k in ("critical", "non-recoverable", "uncorrectable", "thermal trip", "processor hot", "power unit", "power supply failure", "fan failure")):
            if "deasserted" not in l:
                n += 1
    return n


def poll_bmc(baseline_sel_critical: int | None = None, bmc_cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    """One read-only BMC poll (Redfish if configured, else in-band ipmitool).

    ``available`` False when no BMC path works (not an error, but cannot be relied on).
    """
    if bmc_cfg and bmc_cfg.get("host"):
        rf = collect_redfish(bmc_cfg)
        if rf.get("available"):
            failed_fans = [
                f"{f.get('label') or 'Fan'}: {f.get('health')}"
                for f in (rf.get("fans") or [])
                if str(f.get("health") or "").lower() in ("critical", "warning", "failed", "fault")
            ]
            failed_psus = [
                f"{p.get('name') or 'PSU'}: {p.get('health') or p.get('state')}"
                for p in (rf.get("psus") or [])
                if str(p.get("health") or p.get("state") or "").lower() in ("critical", "failed", "fault", "absent")
            ]
            temps = [
                {
                    "id": f"bmc:{t.get('label') or idx}",
                    "chip": "bmc",
                    "label": str(t.get("label") or f"BMC Temp {idx}"),
                    "temp_c": t.get("temp_c"),
                    "max_c": t.get("max_c"),
                    "crit_c": t.get("crit_c"),
                }
                for idx, t in enumerate(rf.get("temperatures") or [])
                if t.get("temp_c") is not None
            ]
            pwr_entries: list[dict[str, Any]] = []
            if rf.get("power_watts") is not None:
                pwr_entries.append({
                    "label": "System Power",
                    "watts": float(rf["power_watts"]),
                    "scope": "total_system_power",
                    "source": "redfish_bmc",
                })
            sel_crit = len(rf.get("sel_critical") or []) if rf.get("sel_critical") is not None else None
            new_events: list[str] = []
            if sel_crit is not None and baseline_sel_critical is not None and sel_crit > baseline_sel_critical:
                new_events.append(f"{sel_crit - baseline_sel_critical} new critical/warning Redfish SEL event(s)")
            for t in rf.get("temperatures") or []:
                if str(t.get("health") or "").lower() == "critical":
                    new_events.append(f"Redfish thermal critical: {t.get('label')}")
            return {
                "available": True,
                "source": "redfish",
                "failed_fans": failed_fans,
                "failed_psus": failed_psus,
                "bmc_critical_events": new_events,
                "temperatures": temps,
                "power_watts": rf.get("power_watts"),
                "power": pwr_entries,
                "sel_critical_count": sel_crit,
            }

    if not which("ipmitool"):
        return {"available": False, "reason": "ipmitool not installed"}
    fan = capture(["ipmitool", "sdr", "type", "Fan"], timeout=15)
    psu = capture(["ipmitool", "sdr", "type", "Power Supply"], timeout=15)
    if not (fan.ok or psu.ok):
        return {"available": False, "reason": (fan.stderr or psu.stderr or fan.error or "ipmitool failed").strip()[:200]}
    temp = capture(["ipmitool", "sdr", "type", "Temperature"], timeout=15)
    sel = capture(["ipmitool", "sel", "list"], timeout=20)
    sel_crit = parse_sel_critical_count(sel.stdout) if sel.ok else None
    new_events = []
    if sel_crit is not None and baseline_sel_critical is not None and sel_crit > baseline_sel_critical:
        new_events.append(f"{sel_crit - baseline_sel_critical} new critical SEL event(s)")
    temps: list[dict[str, Any]] = []
    if temp.ok:
        parsed_t = parse_ipmitool_sdr(temp.stdout).get("temperatures") or []
        for idx, t in enumerate(parsed_t):
            if t.get("temp_c") is not None:
                temps.append({
                    "id": f"ipmi:{t.get('label') or idx}",
                    "chip": "bmc",
                    "label": str(t.get("label") or f"IPMI Temp {idx}"),
                    "temp_c": t.get("temp_c"),
                    "max_c": t.get("max_c"),
                    "crit_c": t.get("crit_c"),
                })
    return {
        "available": True,
        "source": "ipmitool",
        "failed_fans": parse_ipmi_sdr_failures(fan.stdout) if fan.ok else [],
        "failed_psus": parse_ipmi_sdr_failures(psu.stdout) if psu.ok else [],
        "bmc_critical_events": parse_ipmi_sdr_failures(temp.stdout) + new_events if temp.ok else new_events,
        "temperatures": temps,
        "power_watts": None,
        "power": [],
        "sel_critical_count": sel_crit,
    }

