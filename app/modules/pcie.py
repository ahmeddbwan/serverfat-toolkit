"""PCIe verification module: link speed/width vs capabilities and AER error check."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from app.discovery.health import _inspect_pcie_aer_evidence, _read_pcie_aer_counts
from app.models import AcceptanceStatus, CommandPlan, TestResult, TestSpec


def _speed_num(s: str | None) -> float | None:
    if not s:
        return None
    m = re.search(r"([0-9.]+)\s*GT/s", s)
    return float(m.group(1)) if m else None


def _width_num(w: str | None) -> int | None:
    if not w:
        return None
    m = re.search(r"x(\d+)", w)
    return int(m.group(1)) if m else None


def _run_pcie_link_verify(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    pcie_devs = (inventory.get("pcie") or {}).get("pcie_devices") or []
    degraded: list[dict[str, Any]] = []
    power_managed_notes: list[str] = []
    inspected: list[dict[str, Any]] = []

    for d in pcie_devs:
        max_s = _speed_num(d.get("max_link_speed"))
        cur_s = _speed_num(d.get("cur_link_speed"))
        max_w = _width_num(d.get("max_link_width"))
        cur_w = _width_num(d.get("cur_link_width"))
        dev_class = str(d.get("class") or "").lower()
        # Focus on high-speed endpoints (NICs, storage, accelerators) and bridges
        is_endpoint = any(k in dev_class for k in ("ethernet", "network", "raid", "sas", "sata", "non-volatile", "nvme", "vga", "3d", "infiniband"))

        item = {
            "bdf": d.get("bdf"),
            "name": d.get("name"),
            "class": d.get("class"),
            "physical_slot": d.get("physical_slot"),
            "numa_node": d.get("numa_node"),
            "max": f"{d.get('max_link_speed')} {d.get('max_link_width')}",
            "cur": f"{d.get('cur_link_speed')} {d.get('cur_link_width')}",
        }
        inspected.append(item)

        if max_w and cur_w and cur_w < max_w:
            if is_endpoint:
                degraded.append({**item, "reason": f"Width negotiated {cur_w}x < device capability {max_w}x"})
        elif max_s and cur_s and cur_s < max_s and is_endpoint:
            # Idle ASPM/power management often lowers GT/s when link is idle; flag for review, not hard fail
            power_managed_notes.append(
                f"{d.get('bdf')} ({d.get('name')}): speed {d.get('cur_link_speed')} < max {d.get('max_link_speed')} "
                "(may be idle power management or upstream slot limit; verify under load)."
            )

    missing_slots = any(not d.get("physical_slot") for d in pcie_devs if "bridge" not in str(d.get("class", "")).lower())
    limitations = []
    if missing_slots:
        limitations.append("Physical riser/slot labels could not be determined electronically for all devices; physical verification recommended.")

    return {
        "pcie_device_count": len(pcie_devs),
        "degraded_width_devices": degraded,
        "speed_scaling_notes": power_managed_notes,
        "limitations": limitations,
        "_stdout_log": f"PCIe devices inspected={len(pcie_devs)} | width_degraded={len(degraded)} | speed_notes={len(power_managed_notes)}\n",
    }


def _eval_pcie_link(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if (res.metrics.get("pcie_device_count") or 0) == 0:
        return AcceptanceStatus.NOT_EVALUATED, ["No PCIe endpoints discovered in this environment."]
    deg = res.metrics.get("degraded_width_devices") or []
    if deg:
        return AcceptanceStatus.FAIL, [f"{d['bdf']}: {d['reason']}" for d in deg]
    notes = res.metrics.get("speed_scaling_notes") or []
    if notes:
        return AcceptanceStatus.REVIEW_REQUIRED, notes
    return AcceptanceStatus.PASS, ["All inspected PCIe endpoints negotiate expected link width and speed."]


def _run_pcie_aer(inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    aer_sysfs, aer_meta = _inspect_pcie_aer_evidence(inventory)
    lspci_aer = []
    aer_capable_lspci = 0
    pcie_devs = (inventory.get("pcie") or {}).get("pcie_devices") or []
    for d in pcie_devs:
        ce = d.get("aer_cesta") or ""
        ue = d.get("aer_uesta") or ""
        if ce or ue:
            aer_capable_lspci += 1
        # lspci marks active error flags with '+' (without '-')
        if any(tok.endswith("+") for tok in ue.split()):
            lspci_aer.append({"bdf": d.get("bdf"), "type": "uncorrectable", "flags": ue})
        elif any(tok.endswith("+") for tok in ce.split()):
            lspci_aer.append({"bdf": d.get("bdf"), "type": "correctable", "flags": ce})

    fatal_total = sum(v.get("aer_dev_fatal", 0) for v in aer_sysfs.values())
    nonfatal_total = sum(v.get("aer_dev_nonfatal", 0) for v in aer_sysfs.values())
    corr_total = sum(v.get("aer_dev_correctable", 0) for v in aer_sysfs.values())
    total_pcie = max(len(pcie_devs), int(aer_meta.get("total_pcie_devices") or 0))
    cov_status = aer_meta.get("coverage_status") or ("unavailable" if (len(aer_sysfs) == 0 and aer_capable_lspci == 0) else "partial")
    limitations: list[str] = []
    if cov_status == "partial":
        limitations.append(
            f"Partial PCIe AER evidence: sysfs AER readable on {len(aer_sysfs)}/{total_pcie} PCIe device(s) "
            f"(lspci AER={aer_capable_lspci}, sysfs unreadable={aer_meta.get('aer_sysfs_unreadable_devices', 0)}); "
            "complete PCIe error-free validation cannot be claimed."
        )
    elif cov_status == "unavailable":
        limitations.append("PCIe AER counters/registers are unavailable in this environment.")

    return {
        "total_pci_devices": aer_meta.get("total_pci_devices", 0),
        "total_pcie_devices": total_pcie,
        "aer_sysfs_devices": len(aer_sysfs),
        "aer_sysfs_unreadable_devices": aer_meta.get("aer_sysfs_unreadable_devices", 0),
        "aer_capable_lspci_devices": aer_capable_lspci,
        "aer_coverage_status": cov_status,
        "verified_zero_devices": len(aer_sysfs) if (fatal_total == 0 and nonfatal_total == 0 and corr_total == 0) else 0,
        "fatal_total": fatal_total,
        "nonfatal_total": nonfatal_total,
        "correctable_total": corr_total,
        "active_lspci_aer": lspci_aer,
        "limitations": limitations,
        "_stdout_log": (
            f"PCIe AER: coverage={cov_status} sysfs_readable={len(aer_sysfs)}/{total_pcie} "
            f"lspci_aer_devs={aer_capable_lspci} fatal={fatal_total} nonfatal={nonfatal_total} correctable={corr_total}\n"
        ),
    }


def _eval_pcie_aer(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    sysfs_cnt = int(res.metrics.get("aer_sysfs_devices") or 0)
    lspci_cnt = int(res.metrics.get("aer_capable_lspci_devices") or 0)
    total_pcie = int(res.metrics.get("total_pcie_devices") or 0)
    if sysfs_cnt == 0 and lspci_cnt == 0:
        return AcceptanceStatus.NOT_EVALUATED, ["PCIe AER counters/registers unavailable in this environment."]
    if (res.metrics.get("fatal_total") or 0) > 0 or (res.metrics.get("nonfatal_total") or 0) > 0 or any(
        e.get("type") == "uncorrectable" for e in (res.metrics.get("active_lspci_aer") or [])
    ):
        return AcceptanceStatus.FAIL, [
            f"PCIe AER fatal={res.metrics.get('fatal_total')} nonfatal={res.metrics.get('nonfatal_total')}"
        ]
    if (res.metrics.get("correctable_total") or 0) > 0 or res.metrics.get("active_lspci_aer"):
        return AcceptanceStatus.REVIEW_REQUIRED, ["PCIe AER correctable/historical flags observed; review baseline vs post-test diff."]
    cov = res.metrics.get("aer_coverage_status") or ("full" if (sysfs_cnt > 0 and (total_pcie == 0 or sysfs_cnt >= total_pcie)) else "partial")
    if cov == "partial" or sysfs_cnt == 0:
        return AcceptanceStatus.REVIEW_REQUIRED, [
            f"Partial PCIe AER monitoring: verified 0 errors on {sysfs_cnt}/{total_pcie or lspci_cnt} PCIe device(s) "
            f"(sysfs={sysfs_cnt}, lspci={lspci_cnt}); complete PCIe error-free validation not proven."
        ]
    return AcceptanceStatus.PASS, [f"Verified zero PCIe AER errors across all {sysfs_cnt}/{total_pcie or sysfs_cnt} readable PCIe device(s)."]


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="pcie_link_verify",
            name="PCIe Topology & Link Speed/Width Verification",
            category="pcie",
            description="Compare negotiated PCIe link speed/width against device capabilities and detect degradation.",
            required_tools=("lspci",),
            risk_level="low",
            estimated_duration_s=10,
            native_control_label="Topology scan",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_pcie_link_verify, target="all_pcie"),
            evaluate_acceptance=_eval_pcie_link,
        ),
        TestSpec(
            test_id="pcie_aer_check",
            name="PCIe Advanced Error Reporting (AER) Check",
            category="pcie",
            description="Inspect kernel sysfs AER counters and lspci CESta/UESta flags.",
            required_tools=("lspci",),
            risk_level="low",
            estimated_duration_s=5,
            native_control_label="AER register scan",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_pcie_aer, target="all_pcie"),
            evaluate_acceptance=_eval_pcie_aer,
        ),
    ]

