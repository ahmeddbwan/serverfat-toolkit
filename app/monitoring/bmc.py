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


def parse_ipmi_psu_status(text: str) -> tuple[list[str], dict[str, str], int]:
    """Classify IPMI PSU SDR lines into (critical_failures, ac_lost_by_name, healthy_count)."""
    critical_failures: list[str] = []
    ac_lost_by_name: dict[str, str] = {}
    healthy_count = 0
    for line in text.splitlines():
        cols = [c.strip() for c in line.split("|")]
        if len(cols) < 3:
            continue
        name, reading, status = cols[0], cols[1], cols[2].lower()
        detail = " ".join(cols[3:]).lower()
        formatted = f"{name}: {status} {cols[-1] if cols[-1] else ''}".strip()
        if status in _CRIT_STATES or "failure detected" in detail or "predictive failure" in detail:
            critical_failures.append(formatted)
        elif "ac lost" in detail or "power supply ac lost" in detail:
            ac_lost_by_name[name] = formatted
        elif status == "ok" and "absent" not in detail and (reading or "presence detected" in detail):
            healthy_count += 1
    return critical_failures, ac_lost_by_name, healthy_count


def parse_sel_critical_count(text: str) -> int:
    n = 0
    for line in text.splitlines():
        l = line.lower()
        if any(k in l for k in ("critical", "non-recoverable", "uncorrectable", "thermal trip", "processor hot", "power unit", "power supply failure", "fan failure")):
            if "deasserted" not in l:
                n += 1
    return n


def poll_bmc(
    baseline_sel_critical: int | None = None,
    bmc_cfg: dict[str, Any] | None = None,
    baseline_psu_ac_lost: set[str] | None = None,
) -> dict[str, Any]:
    """One read-only BMC poll (Redfish if configured, else in-band ipmitool).

    ``available`` False when no BMC path works (not an error, but cannot be relied on).
    """
    if bmc_cfg and bmc_cfg.get("host"):
        rf = collect_redfish(bmc_cfg)
        if rf.get("available"):
            bmc_warnings: list[str] = []
            failed_fans: list[str] = []
            for f in rf.get("fans") or []:
                fhealth = str(f.get("health") or "").lower()
                flabel = f.get("label") or "Fan"
                if fhealth in ("critical", "failed", "fault"):
                    failed_fans.append(f"{flabel}: {f.get('health')}")
                elif fhealth == "warning":
                    bmc_warnings.append(f"Fan warning: {flabel}: {f.get('health')}")

            rf_psus = rf.get("psus") or []
            healthy_psus = sum(
                1
                for p in rf_psus
                if str(p.get("health") or "").lower() == "ok"
                and str(p.get("state") or "").lower() != "absent"
            )
            failed_psus: list[str] = []
            absent_psus: list[str] = []
            for p in rf_psus:
                phealth = str(p.get("health") or "").lower()
                pstate = str(p.get("state") or "").lower()
                pname = p.get("name") or "PSU"
                status_val = p.get("health") or p.get("state")
                if phealth in ("critical", "failed", "fault"):
                    failed_psus.append(f"{pname}: {status_val}")
                elif phealth == "absent" or pstate == "absent":
                    absent_psus.append(f"{pname}: {status_val}")
                elif phealth == "warning":
                    bmc_warnings.append(f"PSU warning: {pname}: {status_val}")
            if absent_psus:
                if healthy_psus > 0:
                    for ap in absent_psus:
                        bmc_warnings.append(f"PSU absent/unplugged on bench ({ap})")
                else:
                    failed_psus.extend(absent_psus)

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
            rf_sel_raw = rf.get("sel_critical")
            if rf_sel_raw is not None:
                rf_sel_crit = [m for m in rf_sel_raw if "[critical]" in str(m).lower()]
                rf_sel_warn = [m for m in rf_sel_raw if "[warning]" in str(m).lower()]
                sel_crit: int | None = len(rf_sel_crit)
            else:
                rf_sel_warn = []
                sel_crit = None
            new_events: list[str] = []
            if sel_crit is not None and baseline_sel_critical is not None and sel_crit > baseline_sel_critical:
                new_events.append(f"{sel_crit - baseline_sel_critical} new critical Redfish SEL event(s)")
            if rf_sel_warn:
                bmc_warnings.append(f"{len(rf_sel_warn)} Redfish SEL warning event(s)")
            for t in rf.get("temperatures") or []:
                if str(t.get("health") or "").lower() == "critical":
                    new_events.append(f"Redfish thermal critical: {t.get('label')}")
            return {
                "available": True,
                "source": "redfish",
                "failed_fans": failed_fans,
                "failed_psus": failed_psus,
                "bmc_critical_events": new_events,
                "bmc_warnings": bmc_warnings,
                "psu_ac_lost": [],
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
    bmc_warnings_ipmi: list[str] = []
    failed_psus_ipmi: list[str] = []
    psu_ac_lost_names: list[str] = []
    if psu.ok:
        crit_psus, ac_lost_map, healthy_psus_ipmi = parse_ipmi_psu_status(psu.stdout)
        failed_psus_ipmi.extend(crit_psus)
        psu_ac_lost_names = sorted(ac_lost_map.keys())
        for pname, pentry in ac_lost_map.items():
            if healthy_psus_ipmi == 0 or (baseline_psu_ac_lost is not None and pname not in baseline_psu_ac_lost):
                failed_psus_ipmi.append(pentry)
            else:
                bmc_warnings_ipmi.append(f"PSU redundancy degraded at baseline ({pentry})")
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
        "failed_psus": failed_psus_ipmi,
        "bmc_critical_events": parse_ipmi_sdr_failures(temp.stdout) + new_events if temp.ok else new_events,
        "bmc_warnings": bmc_warnings_ipmi,
        "psu_ac_lost": psu_ac_lost_names,
        "temperatures": temps,
        "power_watts": None,
        "power": [],
        "sel_critical_count": sel_crit,
    }

