"""Standalone HTML, JSON, CSV report generator, SHA256SUMS, and ZIP exporter."""
from __future__ import annotations

import csv
import datetime as _dt
import json
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import config
from app.execution.acceptance import compute_run_summary
from app.models import RunState
from app.profiles import dump_profile_yaml, load_profile
from app.util import now_iso, read_json, redact, redact_obj, safe_name, sha256_file, write_json, write_text


_DELIVERY_EXCLUDED_FILES = frozenset({
    "upload-state.json",
    "upload-receipt.json",
    "upload-manifest.json",
    "upload.lock",
    "stop.request",
})


def _is_evidence_artifact(p: Path, run_dir: Path) -> bool:
    """Return True if p is a hardware evidence file included in SHA256SUMS and ZIP."""
    if not p.is_file():
        return False
    if p.name == "SHA256SUMS" or p.name in _DELIVERY_EXCLUDED_FILES or p.name.startswith(".") or p.suffix == ".zip":
        return False
    return True


def write_sha256sums(run_dir: Path) -> Path:
    """Write SHA256SUMS for every artifact file in run_dir (verifiable via `sha256sum -c`)."""
    run_dir = Path(run_dir)
    sums_path = run_dir / "SHA256SUMS"
    lines: list[str] = []
    for p in sorted(run_dir.rglob("*")):
        if not _is_evidence_artifact(p, run_dir):
            continue
        rel = p.relative_to(run_dir).as_posix()
        lines.append(f"{sha256_file(p)}  {rel}")
    sums_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return sums_path


def verify_sha256sums(run_dir: Path) -> tuple[bool, list[str]]:
    """Verify every file listed in SHA256SUMS inside run_dir cleanly."""
    run_dir = Path(run_dir).resolve()
    sums_path = run_dir / "SHA256SUMS"
    if not sums_path.is_file():
        return False, ["Missing SHA256SUMS manifest in run directory."]
    errors: list[str] = []
    count = 0
    for idx, line in enumerate(sums_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        raw = line.strip()
        if not raw:
            continue
        parts = raw.split("  ", 1)
        if len(parts) != 2:
            errors.append(f"Malformed SHA256SUMS entry at line {idx}")
            continue
        expected_hex, rel = parts[0].strip().lower(), parts[1].strip()
        if not rel or rel.startswith("/") or ".." in Path(rel).parts:
            errors.append(f"Unsafe path in SHA256SUMS at line {idx}: {rel}")
            continue
        target = (run_dir / rel).resolve()
        try:
            target.relative_to(run_dir)
        except ValueError:
            errors.append(f"Path escapes run directory in SHA256SUMS: {rel}")
            continue
        if not target.is_file():
            errors.append(f"Missing artifact listed in SHA256SUMS: {rel}")
            continue
        actual_hex = sha256_file(target).lower()
        if actual_hex != expected_hex:
            errors.append(f"SHA-256 mismatch for {rel}: expected {expected_hex}, got {actual_hex}")
        count += 1
    if count == 0 and not errors:
        return False, ["SHA256SUMS contains no entries."]
    return len(errors) == 0, errors


def generate_reports(
    run_dir: Path,
    state: RunState | None = None,
    profile: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    env_dict: dict[str, Any] | None = None,
) -> dict[str, Path]:
    """Generate results.json, summary.csv, report.html, and SHA256SUMS."""
    run_dir = Path(run_dir)
    if state is None:
        raw = read_json(run_dir / "run-state.json")
        if not raw:
            raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
        state = RunState.from_dict(raw)
    if profile is None:
        pyaml = run_dir / "profile.yaml"
        profile, _, _ = load_profile(pyaml if pyaml.is_file() else state.profile_name)
    if inventory is None:
        inventory = read_json(run_dir / "inventory.json", {})
    if env_dict is None:
        env_dict = read_json(run_dir / "environment.json", {})

    if not (run_dir / "profile.yaml").exists():
        dump_profile_yaml(profile, run_dir / "profile.yaml")
    if not (run_dir / "inventory.json").exists():
        write_json(run_dir / "inventory.json", inventory)
    if not (run_dir / "environment.json").exists():
        write_json(run_dir / "environment.json", env_dict)

    inv_safe = {
        "system_identity": {},
        "cpu": {},
        "memory": {},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
        "network": {"physical_ports": [], "management_interfaces": []},
        "hardware_fingerprint": "",
        **(inventory or {}),
    }
    env_safe = {"environment_type": "unknown", "virtualization": "unknown", "limitations": [], "tools": {}, **(env_dict or {})}

    summary = compute_run_summary(state, profile, env_dict=env_safe, inventory=inv_safe)
    generated_at = now_iso()
    mon_selftest = read_json(run_dir / "evidence" / "monitoring_selftest.json", None)

    def _metric_summary(m: dict[str, Any]) -> str:
        skip_k = {"temperatures", "ports", "os_disks_health", "controllers", "virtual_disks", "physical_disks", "power_measurements"}
        return "; ".join(f"{k}={v}" for k, v in m.items() if k not in skip_k and not isinstance(v, (list, dict)))[:240]

    sys_id = inv_safe.get("system_identity") or {}
    hw_model = f"{sys_id.get('manufacturer') or 'Unknown'} {sys_id.get('model') or ''}".strip()
    thresholds_map = profile.get("acceptance_thresholds") or {}
    assessment_rows: list[dict[str, Any]] = []
    for tid, r in state.results.items():
        crit_note = thresholds_map.get(tid) or ("; ".join(r.acceptance_notes) if r.acceptance_notes else "Functional/profile rule")
        assessment_rows.append({
            "service_tag": state.service_tag,
            "run_id": state.run_id,
            "hardware_model": hw_model,
            "qualification_scope": summary.get("qualification_scope"),
            "test_id": tid,
            "name": r.name,
            "category": r.category,
            "target": r.hardware_target,
            "verification_type": (summary.get("verification_types") or {}).get(tid),
            "acceptance_criterion": crit_note,
            "actual_measurements": _metric_summary(redact_obj(r.metrics)),
            "configured_duration_s": (r.configured_duration or {}).get("seconds"),
            "actual_duration_s": r.duration_s,
            "execution_status": r.execution_status.value,
            "tool_verdict": r.acceptance_status.value,
            "engineer_verdict": (state.human_approval or {}).get("status", "PENDING_HUMAN_REVIEW"),
            "safety_incident": r.execution_status.value == "aborted" or r.blocker_scope == "safety_abort",
            "evidence_files": list(r.evidence_files),
            "findings": redact(r.blocker_reason or "; ".join(r.acceptance_notes)),
        })

    # 1. results.json
    results_payload = {
        "generated_at": generated_at,
        "run_id": state.run_id,
        "service_tag": state.service_tag,
        "hardware_model": hw_model,
        "profile_name": state.profile_name,
        "profile_modified": state.profile_modified,
        "profile_modifications": state.profile_modifications,
        "execution_class": env_safe.get("execution_class", "unknown"),
        "qualification_scope": summary.get("qualification_scope"),
        "status": state.status,
        "summary": summary,
        "monitoring_selftest": mon_selftest,
        "global_safety_abort": state.global_safety_abort,
        "global_safety_abort_test_id": state.global_safety_abort_test_id,
        "global_safety_reason": state.global_safety_reason,
        "health_diff": state.health_diff,
        "tests": {k: v.to_dict() for k, v in state.results.items()},
        "engineering_assessment_rows": assessment_rows,
        "external_evidence": state.external_evidence,
        "human_approval": state.human_approval,
        "integrity_note": "SHA256SUMS provides SHA-256 file integrity checksums (not cryptographic digital signatures).",
    }
    results_json_path = run_dir / "results.json"
    write_json(results_json_path, results_payload)

    # 2. summary.csv (preserving existing columns cleanly while adding structured assessment fields)
    csv_path = run_dir / "summary.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow([
            "service_tag", "run_id", "test_id", "name", "category", "target",
            "execution_status", "acceptance_status",
            "configured_duration", "configured_duration_s", "duration_s", "duration_deviation_s",
            "started_at", "ended_at", "exit_code",
            "blocker_reason", "metrics_json", "acceptance_notes",
            "hardware_model", "qualification_scope", "verification_type",
            "tool_verdict", "engineer_verdict", "safety_incident", "evidence_files",
        ])
        for row, (tid, r) in zip(assessment_rows, state.results.items()):
            cd = r.configured_duration or {}
            cd_str = f"{cd.get('value')} {cd.get('unit')}" if cd else ""
            writer.writerow([
                state.service_tag,
                state.run_id,
                tid,
                r.name,
                r.category,
                r.hardware_target,
                r.execution_status.value,
                r.acceptance_status.value,
                cd_str,
                cd.get("seconds", ""),
                r.duration_s,
                r.duration_deviation_s if r.duration_deviation_s is not None else "",
                r.started_at or "",
                r.ended_at or "",
                r.exit_code if r.exit_code is not None else "",
                redact(r.blocker_reason),
                json.dumps(redact_obj(r.metrics), sort_keys=True),
                redact("; ".join(r.acceptance_notes)),
                row["hardware_model"],
                row["qualification_scope"],
                row["verification_type"] or "",
                row["tool_verdict"],
                row["engineer_verdict"],
                row["safety_incident"],
                ";".join(r.evidence_files),
            ])

    # 3. report.html (standalone, autoescaped, redacted)
    jenv = Environment(
        loader=FileSystemLoader(str(config.templates_dir())),
        autoescape=select_autoescape(["html", "xml"]),
    )
    tpl = jenv.get_template("report.html.j2")
    html = tpl.render(
        state=state,
        summary=summary,
        inventory=redact_obj(inv_safe),
        env=redact_obj(env_safe),
        profile=redact_obj(profile),
        generated_at=generated_at,
    )
    html_path = run_dir / "report.html"
    write_text(html_path, html)

    sums_path = write_sha256sums(run_dir)
    return {
        "results_json": results_json_path,
        "summary_csv": csv_path,
        "report_html": html_path,
        "sha256sums": sums_path,
    }


def export_run_archive(
    run_dir: Path,
    out_dir: Path | None = None,
    *,
    regenerate_reports: bool = True,
    zip_filename: str | None = None,
) -> Path:
    """Create a verified portable ZIP archive e.g. ServerFAT_<SERVICE-TAG>_<YYYYMMDD>.zip."""
    run_dir = Path(run_dir).resolve()
    raw = read_json(run_dir / "run-state.json")
    if not raw:
        raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
    state = RunState.from_dict(raw)
    req_files = ("results.json", "inventory.json", "summary.csv", "report.html", "SHA256SUMS")
    if regenerate_reports or not all((run_dir / fn).is_file() for fn in req_files):
        generate_reports(run_dir, state=state)

    stag = safe_name(state.service_tag, "UNKNOWN")
    date_str = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d")
    dest_dir = Path(out_dir).resolve() if out_dir else run_dir.parent
    dest_dir.mkdir(parents=True, exist_ok=True)
    if zip_filename:
        zip_path = dest_dir / safe_name(zip_filename, f"ServerFAT_{stag}_{state.run_id}.zip")
    else:
        zip_path = dest_dir / f"ServerFAT_{stag}_{date_str}.zip"
        if zip_path.exists():
            zip_path = dest_dir / f"ServerFAT_{stag}_{state.run_id}.zip"

    prefix = f"ServerFAT_{stag}_{state.run_id}"
    fd, tmp_name = tempfile.mkstemp(dir=dest_dir, prefix=f".{zip_path.name}.", suffix=".tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(tmp_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(run_dir.rglob("*")):
                if not p.is_file() or p.name.startswith(".") or p.name in _DELIVERY_EXCLUDED_FILES or p.suffix == ".zip":
                    continue
                arcname = f"{prefix}/{p.relative_to(run_dir).as_posix()}"
                zf.write(p, arcname)
        with zipfile.ZipFile(tmp_path, "r") as zf:
            bad = zf.testzip()
            if bad is not None:
                raise zipfile.BadZipFile(f"Corrupted ZIP entry during verification: {bad}")
        os.replace(tmp_path, zip_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return zip_path

