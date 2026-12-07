"""Canonical producer-consumer data contracts shared across execution, safety, and monitoring."""
from __future__ import annotations

import fcntl
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from app.util import read_json, write_json


@dataclass
class WorkloadEntry:
    pid: int
    pgid: int
    starttime: str | None = None
    argv0: str = ""
    name: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_workload_entries(raw: Any) -> list[dict[str, Any]]:
    """Decode workloads.json across canonical dict, legacy list, and pids-dict shapes."""
    items: list[Any]
    if isinstance(raw, dict):
        items = raw.get("entries") or raw.get("pids") or []
    elif isinstance(raw, list):
        items = raw
    else:
        items = []

    out: list[dict[str, Any]] = []
    for ent in items:
        if isinstance(ent, dict) and isinstance(ent.get("pid"), int) and not isinstance(ent.get("pid"), bool):
            pid = int(ent["pid"])
            pgid = int(ent["pgid"]) if isinstance(ent.get("pgid"), int) else pid
            out.append({
                "pid": pid,
                "pgid": pgid,
                "starttime": ent.get("starttime"),
                "argv0": str(ent.get("argv0") or ""),
                "name": str(ent.get("name") or ""),
            })
        elif isinstance(ent, int) and not isinstance(ent, bool):
            out.append({"pid": int(ent), "pgid": int(ent), "starttime": None, "argv0": "", "name": ""})
    return out


def read_workload_entries(registry_path: Path) -> list[dict[str, Any]]:
    """Read workload entries safely from disk."""
    raw = read_json(Path(registry_path), {})
    return parse_workload_entries(raw)


def append_workload_entry(registry_path: Path, entry: WorkloadEntry) -> None:
    """Append a workload entry under an exclusive sibling flock with atomic commit."""
    reg = Path(registry_path)
    reg.parent.mkdir(parents=True, exist_ok=True)
    lock_path = reg.parent / f"{reg.name}.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        existing = read_workload_entries(reg)
        existing.append(entry.to_dict())
        write_json(reg, {"schema_version": 1, "entries": existing})
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def compute_pcie_aer_fatal_total(aer_counts: dict[str, dict[str, Any]] | None) -> int | None:
    """Return total fatal AER count across readable PCIe devices, or None when unavailable."""
    if not aer_counts or not isinstance(aer_counts, dict):
        return None
    total = 0
    saw_readable = False
    for entry in aer_counts.values():
        if isinstance(entry, dict) and isinstance(entry.get("aer_dev_fatal"), int) and not isinstance(entry.get("aer_dev_fatal"), bool):
            total += int(entry["aer_dev_fatal"])
            saw_readable = True
    return total if saw_readable else None


def normalize_health_baseline(baseline: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize a HealthSnapshot dict or synthetic baseline so SafetyMonitor reads consistent totals."""
    if not isinstance(baseline, dict) or not baseline:
        return {}
    norm = dict(baseline)
    if norm.get("pcie_aer_fatal_total") is None:
        aer_total = compute_pcie_aer_fatal_total(norm.get("pcie_aer_counts"))
        if aer_total is not None:
            norm["pcie_aer_fatal_total"] = aer_total
    if norm.get("storage_io_errors_total") is None:
        sh = norm.get("storage_health")
        if isinstance(sh, dict):
            total = 0
            found = False
            for dent in sh.values():
                if not isinstance(dent, dict):
                    continue
                for k in ("media_errors", "uncorrected_errors", "nvme_media_errors"):
                    v = dent.get(k)
                    if isinstance(v, int) and not isinstance(v, bool):
                        total += v
                        found = True
            if found:
                norm["storage_io_errors_total"] = total
    return norm

