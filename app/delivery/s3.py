"""Secure presigned-URL AWS S3 evidence uploader with bounded retry, receipts, and state."""
from __future__ import annotations

import base64
import datetime as _dt
import fcntl
import http.client
import socket
import ssl
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from app import __version__, config
from app.delivery.auth import parse_presigned_expiry
from app.delivery.models import (
    EVIDENCE_CONTENT_TYPES,
    UPLOAD_STATUS_LABELS,
    ObjectUploadState,
    UploadAuthExpiredError,
    UploadBlockedError,
    UploadConfigError,
    UploadIntegrityError,
    UploadReceipt,
    UploadState,
    UploadStatus,
)
from app.execution.acceptance import determine_qualification_scope
from app.models import RunState
from app.reporting.generator import export_run_archive, generate_reports, verify_sha256sums
from app.util import now_iso, read_json, redact, register_secret, safe_name, sha256_file_hex_and_b64, write_json

_CHUNK_BYTES = 262144  # 256 KiB streaming chunks


def upload_state_path(run_dir: Path) -> Path:
    return Path(run_dir) / "upload-state.json"


def upload_receipt_path(run_dir: Path) -> Path:
    return Path(run_dir) / "upload-receipt.json"


def upload_manifest_path(run_dir: Path) -> Path:
    return Path(run_dir) / "upload-manifest.json"


def read_upload_state(run_dir: Path) -> dict[str, Any] | None:
    raw = read_json(upload_state_path(run_dir))
    return raw if isinstance(raw, dict) else None


def read_upload_receipt(run_dir: Path) -> dict[str, Any] | None:
    raw = read_json(upload_receipt_path(run_dir))
    return raw if isinstance(raw, dict) else None


def get_run_delivery_summary(run_dir: Path) -> dict[str, Any]:
    """Return compact non-sensitive upload status summary for a run directory."""
    st = read_upload_state(run_dir)
    if not st:
        code = UploadStatus.LOCAL_ONLY.value
        return {
            "status": code,
            "status_label": UPLOAD_STATUS_LABELS[code],
            "destination": "local_only",
            "transferred_bytes": 0,
            "total_bytes": 0,
            "attempt_count": 0,
            "remote_verification_status": "not_started",
            "last_error": "",
        }
    code = str(st.get("status") or UploadStatus.LOCAL_ONLY.value)
    return {
        "status": code,
        "status_label": UPLOAD_STATUS_LABELS.get(code, code),
        "destination": str(st.get("destination") or "local_and_s3"),
        "transferred_bytes": int(st.get("transferred_bytes") or 0),
        "total_bytes": int(st.get("total_bytes") or 0),
        "attempt_count": int(st.get("attempt_count") or 0),
        "remote_verification_status": str(st.get("remote_verification_status") or "not_started"),
        "last_error": redact(str(st.get("last_error") or "")),
    }


def _acquire_upload_lock(run_dir: Path) -> int:
    lp = Path(run_dir) / "upload.lock"
    import os
    fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise UploadBlockedError(f"Another evidence upload is already in progress for {run_dir.name}.") from exc
    return fd


def _release_upload_lock(fd: int | None) -> None:
    if fd is None:
        return
    import os
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _ensure_no_active_workload(run_dir: Path, state: RunState, *, is_post_run_hook: bool = False) -> None:
    """Prevent S3 uploads while hardware benchmarks/stress workloads are running."""
    if state.status == "running" or state.current_test_id:
        raise UploadBlockedError(
            f"Upload blocked while inspection '{state.run_id}' is active "
            f"(status={state.status}, current_test={state.current_test_id or 'idle'})."
        )
    from app.execution.manager import get_active_run
    active = get_active_run()
    if active:
        active_id = str(active.get("run_id") or "")
        # During the post-run hook, ExecutionEngine calls us cleanly inside finally() right before
        # run_worker_sync releases worker.lock, after telemetry & workloads have stopped and state != running.
        if not (is_post_run_hook and active_id == state.run_id):
            raise UploadBlockedError(
                f"Upload blocked while active workload lock is held by run '{active_id or 'unknown'}'."
            )


def _artifact_paths_for_run(run_dir: Path, state: RunState) -> tuple[dict[str, Path], Path]:
    """Verify finalized hardware evidence exists, validates against SHA256SUMS, and produce verified evidence.zip."""
    run_dir = Path(run_dir).resolve()
    required = {
        "results.json": run_dir / "results.json",
        "inventory.json": run_dir / "inventory.json",
        "summary.csv": run_dir / "summary.csv",
        "report.html": run_dir / "report.html",
        "SHA256SUMS": run_dir / "SHA256SUMS",
    }
    if not all(p.is_file() for p in required.values()):
        generate_reports(run_dir, state=state)

    sums_ok, sums_errs = verify_sha256sums(run_dir)
    if not sums_ok:
        raise UploadIntegrityError("Local SHA256SUMS verification failed: " + "; ".join(sums_errs[:4]))

    zip_name = f"ServerFAT_{safe_name(state.service_tag, 'UNKNOWN')}_{state.run_id}.zip"
    candidate_zip = run_dir.parent / zip_name
    if candidate_zip.is_file() and candidate_zip.stat().st_mtime >= required["SHA256SUMS"].stat().st_mtime:
        zip_path = candidate_zip
    else:
        zip_path = export_run_archive(
            run_dir,
            out_dir=run_dir.parent,
            regenerate_reports=False,
            zip_filename=zip_name,
        )
    return {**required, "evidence.zip": zip_path}, zip_path


def _parse_s3_error_xml(body: bytes) -> tuple[str, str]:
    if not body:
        return "", ""
    try:
        root = ET.fromstring(body.decode("utf-8", errors="replace"))
        code = (root.findtext("Code") or "").strip()
        msg = (root.findtext("Message") or "").strip()
        return code, redact(msg)
    except ET.ParseError:
        snippet = redact(body.decode("utf-8", errors="replace").strip()[:240])
        return "", snippet


def _classify_failure(
    *,
    exc: Exception | None = None,
    http_status: int | None = None,
    s3_code: str = "",
    s3_message: str = "",
) -> tuple[str, bool, str]:
    """Return (category, retryable, user_message)."""
    code_l = s3_code.lower()
    msg_l = s3_message.lower()

    if isinstance(exc, UploadAuthExpiredError):
        return "auth_expired", False, redact(str(exc))
    if isinstance(exc, UploadIntegrityError):
        return "checksum_mismatch", False, redact(str(exc))
    if isinstance(exc, UploadConfigError):
        return "invalid_config", False, redact(str(exc))
    if isinstance(exc, socket.gaierror):
        return "dns", True, f"DNS resolution failure: {redact(str(exc))}"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timeout", True, f"Connection or transfer timed out: {redact(str(exc))}"
    if isinstance(exc, ssl.SSLError):
        return "tls_error", False, f"TLS verification failed: {redact(str(exc))}"
    if isinstance(exc, (ConnectionError, http.client.HTTPException, OSError)):
        return "transient_network", True, f"Network transfer error: {redact(str(exc))}"

    if http_status is not None:
        if "expired" in code_l or "request has expired" in msg_l or code_l in ("expiredtoken", "tokenrefreshrequired"):
            return "auth_expired", False, f"S3 HTTP {http_status} ({s3_code or 'Expired'}): {s3_message or 'Authorization expired.'}"
        if http_status in (401, 403):
            return "access_denied", False, f"S3 HTTP {http_status} ({s3_code or 'AccessDenied'}): {s3_message or 'Access denied.'}"
        if http_status == 400 and (
            "digest" in code_l
            or "checksum" in code_l
            or "sha256" in code_l
            or "signaturedoesnotmatch" in code_l
        ):
            cat = "checksum_mismatch" if ("digest" in code_l or "checksum" in code_l or "sha256" in code_l) else "invalid_config"
            return cat, False, f"S3 HTTP 400 ({s3_code}): {s3_message}"
        if http_status == 408 or code_l == "requesttimeout":
            return "timeout", True, f"S3 HTTP {http_status} ({s3_code or 'RequestTimeout'}): {s3_message}"
        if http_status in (429, 500, 502, 503, 504) or code_l in ("slowdown", "serviceunavailable", "internalerror"):
            return "aws_service", True, f"Transient S3 service error HTTP {http_status} ({s3_code or 'ServiceError'}): {s3_message}"
        if 400 <= http_status < 500:
            return "invalid_config", False, f"S3 client error HTTP {http_status} ({s3_code}): {s3_message}"
        return "aws_service", True, f"S3 HTTP {http_status} ({s3_code}): {s3_message}"

    return "unknown", False, redact(str(exc) if exc else "Unknown upload failure")


def _build_receipt(ustate: UploadState) -> UploadReceipt:
    return UploadReceipt(
        generated_at=now_iso(),
        project_id=ustate.project_id,
        service_tag=ustate.service_tag,
        run_id=ustate.run_id,
        bucket=ustate.bucket,
        region=ustate.region,
        key_prefix=ustate.key_prefix,
        destination=ustate.destination,
        delivery_status=ustate.status,
        delivery_status_label=UPLOAD_STATUS_LABELS.get(ustate.status, ustate.status),
        remote_verification_status=ustate.remote_verification_status,
        remote_verification_note=ustate.remote_verification_note,
        attempt_count=ustate.attempt_count,
        started_at=ustate.started_at,
        completed_at=ustate.completed_at,
        total_bytes=ustate.total_bytes,
        transferred_bytes=ustate.transferred_bytes,
        last_error=ustate.last_error,
        local_evidence_preserved=True,
        inspection_status_independent=True,
        installation_id=ustate.installation_id,
        session_id=ustate.session_id,
        delivery_mode=ustate.delivery_mode,
        server_receipt=dict(ustate.server_receipt or {}),
        objects={k: v.to_dict() for k, v in ustate.objects.items()},
    )


def _persist_state_and_receipt(run_dir: Path, ustate: UploadState) -> tuple[Path, Path, UploadReceipt]:
    ustate.updated_at = now_iso()
    ustate.status_label = UPLOAD_STATUS_LABELS.get(ustate.status, ustate.status)
    spath = upload_state_path(run_dir)
    rpath = upload_receipt_path(run_dir)
    receipt = _build_receipt(ustate)
    write_json(spath, ustate.to_dict())
    write_json(rpath, receipt.to_dict())
    return spath, rpath, receipt


def _compute_file_parts(fpath: Path, part_size_bytes: int) -> tuple[list[dict[str, Any]], str]:
    """Slice file into part digests for S3 multipart SHA-256 composite verification."""
    import hashlib

    parts: list[dict[str, Any]] = []
    raw_digests: list[bytes] = []
    offset = 0
    part_num = 1
    with open(fpath, "rb") as fh:
        while True:
            chunk = fh.read(part_size_bytes)
            if not chunk:
                break
            digest = hashlib.sha256(chunk).digest()
            raw_digests.append(digest)
            parts.append({
                "part_number": part_num,
                "offset": offset,
                "size_bytes": len(chunk),
                "sha256_base64": base64.b64encode(digest).decode("ascii"),
            })
            offset += len(chunk)
            part_num += 1
    from app.delivery.signing import compute_multipart_composite_sha256
    return parts, compute_multipart_composite_sha256(raw_digests)


def _write_enrolled_upload_manifest(
    run_dir: Path,
    state: RunState,
    *,
    project_id: str,
    installation_id: str,
    key_prefix: str,
    artifacts_meta: dict[str, dict[str, Any]],
) -> Path:
    results_data = read_json(run_dir / "results.json", {}) or {}
    env_data = read_json(run_dir / "environment.json", {}) or {}
    inv_data = read_json(run_dir / "inventory.json", {}) or {}
    qual_scope = results_data.get("qualification_scope")
    if not qual_scope:
        prof_path = run_dir / "profile.yaml"
        prof_data: dict[str, Any] = {}
        if prof_path.is_file():
            try:
                from app.profiles import load_profile
                prof_data, _, _ = load_profile(prof_path)
            except Exception:
                prof_data = {}
        else:
            prof_data = {"name": state.profile_name}
        qual_scope, _ = determine_qualification_scope(state, prof_data, inventory=inv_data, env_dict=env_data)

    mpath = upload_manifest_path(run_dir)
    artifacts_dict: dict[str, Any] = {}
    for name, meta in sorted(artifacts_meta.items()):
        entry: dict[str, Any] = {
            "key": f"{key_prefix}{name}",
            "size_bytes": meta["size_bytes"],
            "sha256_hex": meta["sha256_hex"],
            "sha256_base64": meta["sha256_base64"],
            "multipart": bool(meta.get("multipart")),
        }
        if meta.get("composite_checksum_sha256"):
            entry["composite_checksum_sha256"] = meta["composite_checksum_sha256"]
            entry["part_count"] = len(meta.get("parts") or [])
        artifacts_dict[name] = entry

    existing = read_json(mpath)
    if (
        isinstance(existing, dict)
        and existing.get("project_id") == project_id
        and existing.get("installation_id") == installation_id
        and existing.get("service_tag") == state.service_tag
        and existing.get("run_id") == state.run_id
        and existing.get("key_prefix") == key_prefix
        and existing.get("inspection_status") == state.status
        and existing.get("artifacts") == artifacts_dict
    ):
        return mpath

    payload = {
        "schema_version": "2.0",
        "generated_at": now_iso(),
        "toolkit_version": __version__,
        "installation_id": installation_id,
        "installation_identity": dict(state.installation_identity or {}),
        "project_id": project_id,
        "service_tag": state.service_tag,
        "system_uuid": state.system_uuid,
        "hardware_fingerprint": state.hardware_fingerprint,
        "run_id": state.run_id,
        "profile_name": state.profile_name,
        "inspection_status": state.status,
        "qualification_scope": qual_scope,
        "global_safety_abort": state.global_safety_abort,
        "global_safety_reason": redact(state.global_safety_reason),
        "key_prefix": key_prefix,
        "artifacts": artifacts_dict,
        "note": "Delivery manifest only; hardware inspection & acceptance remain governed by results.json.",
    }
    write_json(mpath, payload)
    return mpath


def upload_run_via_enrollment(
    run_dir: Path,
    *,
    project_id: str | None = None,
    force: bool = False,
    max_retries: int | None = None,
    base_delay_s: float = 0.5,
    max_delay_s: float = 15.0,
    connect_timeout_s: float | None = None,
    read_timeout_s: float | None = None,
    bandwidth_limit_kbps: int | None = None,
    multipart_threshold_bytes: int | None = None,
    multipart_part_size_bytes: int | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    sleep_fn: Callable[[float], Any] = time.sleep,
    is_post_run_hook: bool = False,
    check_permissions: bool = True,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    """Sealed evidence -> signed session request -> single/multipart S3 upload -> server HeadObject receipt."""
    import json as _json
    from app.delivery.auth import build_object_prefix, validate_project_id
    from app.delivery.enrollment import load_installation_identity
    from app.delivery.http_client import request_json, stream_put_file
    from app.delivery.signing import load_private_key, sign_request

    run_dir = Path(run_dir).resolve()
    raw_state = read_json(run_dir / "run-state.json")
    if not raw_state:
        raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
    state = RunState.from_dict(raw_state)

    _ensure_no_active_workload(run_dir, state, is_post_run_hook=is_post_run_hook)
    lock_fd = _acquire_upload_lock(run_dir)

    try:
        settings = config.get_delivery_settings()
        prior_raw = read_upload_state(run_dir)
        ident = load_installation_identity()
        eff_project = str(
            project_id
            or (state.run_config or {}).get("project_id")
            or (prior_raw or {}).get("project_id")
            or settings.get("project_id")
            or ((ident.get("allowed_projects") or [""])[0] if ident and len(ident.get("allowed_projects") or []) == 1 else "")
            or ""
        ).strip()

        eff_retries = settings["max_retries"] if max_retries is None else max(0, int(max_retries))
        eff_conn_to = float(settings["connect_timeout_s"] if connect_timeout_s is None else connect_timeout_s)
        eff_read_to = float(settings["read_timeout_s"] if read_timeout_s is None else read_timeout_s)
        eff_bw = (
            bandwidth_limit_kbps
            if bandwidth_limit_kbps is not None
            else ((state.run_config or {}).get("upload_bandwidth_kbps") or settings.get("bandwidth_limit_kbps"))
        )
        eff_mp_thresh = int(
            multipart_threshold_bytes
            if multipart_threshold_bytes is not None
            else int(settings.get("multipart_threshold_mb", 64)) * 1024 * 1024
        )
        eff_mp_part = int(
            multipart_part_size_bytes
            if multipart_part_size_bytes is not None
            else int(settings.get("multipart_part_size_mb", 16)) * 1024 * 1024
        )

        ustate = UploadState.from_dict(prior_raw) if prior_raw else UploadState(
            project_id=eff_project,
            service_tag=state.service_tag,
            run_id=state.run_id,
            destination="local_and_s3",
            delivery_mode="enrolled",
            created_at=now_iso(),
        )
        ustate.project_id = eff_project
        ustate.service_tag = state.service_tag
        ustate.run_id = state.run_id
        ustate.destination = "local_and_s3"
        ustate.delivery_mode = "enrolled"
        if not ustate.created_at:
            ustate.created_at = now_iso()

        if not ident:
            ustate.status = UploadStatus.AUTH_REQUIRED.value
            ustate.error_category = "not_enrolled"
            ustate.last_error = "Workstation is not enrolled for automatic S3 delivery."
            ustate.retryable = False
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        inst_id = str(ident["installation_id"])
        key_id = str(ident["key_id"])
        api_base = str(ident.get("api_base_url") or settings.get("api_base_url") or "").strip().rstrip("/")
        ca_bundle = str(ident.get("ca_bundle") or settings.get("ca_bundle") or "").strip() or None
        ustate.installation_id = inst_id

        try:
            priv_key = load_private_key(config.workstation_key_file(), check_permissions=check_permissions)
        except Exception as exc:
            ustate.status = UploadStatus.AUTH_REQUIRED.value
            ustate.error_category = "key_error"
            ustate.last_error = redact(str(exc))
            ustate.retryable = False
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        if not eff_project:
            ustate.status = UploadStatus.UPLOAD_FAILED.value
            ustate.error_category = "invalid_config"
            ustate.last_error = "project_id is required for automatic S3 delivery."
            ustate.retryable = False
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        try:
            validate_project_id(eff_project)
            key_prefix = build_object_prefix(eff_project, state.service_tag, state.run_id)
        except Exception as exc:
            ustate.status = UploadStatus.UPLOAD_FAILED.value
            ustate.error_category = "invalid_config"
            ustate.last_error = redact(str(exc))
            ustate.retryable = False
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        ustate.key_prefix = key_prefix
        ustate.started_at = now_iso()
        ustate.completed_at = None
        ustate.attempt_count += 1
        ustate.last_error = ""
        ustate.error_category = ""
        ustate.interrupted = False

        try:
            artifact_paths, zip_path = _artifact_paths_for_run(run_dir, state)
        except Exception as exc:
            cat, _, msg = _classify_failure(exc=exc)
            ustate.status = UploadStatus.UPLOAD_FAILED.value
            ustate.error_category = cat if isinstance(exc, UploadIntegrityError) else "prepare_failed"
            ustate.last_error = msg
            ustate.retryable = False
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        obj_meta: dict[str, dict[str, Any]] = {}
        for name, fpath in artifact_paths.items():
            h_hex, h_b64, sz = sha256_file_hex_and_b64(fpath)
            meta: dict[str, Any] = {
                "path": fpath,
                "sha256_hex": h_hex,
                "sha256_base64": h_b64,
                "size_bytes": sz,
                "content_type": EVIDENCE_CONTENT_TYPES.get(name, "application/octet-stream"),
                "multipart": False,
            }
            if sz > eff_mp_thresh:
                parts, comp_b64 = _compute_file_parts(fpath, eff_mp_part)
                if len(parts) > 1:
                    meta["multipart"] = True
                    meta["part_size_bytes"] = eff_mp_part
                    meta["parts"] = parts
                    meta["composite_checksum_sha256"] = comp_b64
            obj_meta[name] = meta

        mpath = _write_enrolled_upload_manifest(
            run_dir,
            state,
            project_id=eff_project,
            installation_id=inst_id,
            key_prefix=key_prefix,
            artifacts_meta=obj_meta,
        )
        mh_hex, mh_b64, msz = sha256_file_hex_and_b64(mpath)
        obj_meta["upload-manifest.json"] = {
            "path": mpath,
            "sha256_hex": mh_hex,
            "sha256_base64": mh_b64,
            "size_bytes": msz,
            "content_type": EVIDENCE_CONTENT_TYPES.get("upload-manifest.json", "application/json"),
            "multipart": False,
        }

        ordered_names = [n for n in obj_meta if n != "upload-manifest.json"] + ["upload-manifest.json"]
        total_bytes = sum(int(obj_meta[n]["size_bytes"]) for n in ordered_names)
        ustate.total_bytes = total_bytes

        for name in ordered_names:
            meta = obj_meta[name]
            expected_key = f"{key_prefix}{name}"
            prev_obj = ustate.objects.get(name)
            if (
                not force
                and prev_obj is not None
                and prev_obj.key == expected_key
                and prev_obj.sha256_hex == meta["sha256_hex"]
                and prev_obj.status == UploadStatus.UPLOADED_VERIFIED.value
            ):
                continue
            keep_parts = (
                dict(prev_obj.completed_parts)
                if (
                    not force
                    and prev_obj is not None
                    and prev_obj.key == expected_key
                    and prev_obj.sha256_hex == meta["sha256_hex"]
                    and prev_obj.multipart == bool(meta.get("multipart"))
                )
                else {}
            )
            ustate.objects[name] = ObjectUploadState(
                name=name,
                key=expected_key,
                size_bytes=meta["size_bytes"],
                sha256_hex=meta["sha256_hex"],
                sha256_base64=meta["sha256_base64"],
                status=UploadStatus.PENDING_UPLOAD.value,
                attempts=prev_obj.attempts if prev_obj else 0,
                multipart=bool(meta.get("multipart")),
                upload_id=prev_obj.upload_id if (prev_obj and not force) else None,
                part_size_bytes=meta.get("part_size_bytes"),
                part_count=len(meta.get("parts") or []) if meta.get("multipart") else 1,
                completed_parts=keep_parts,
                composite_checksum_sha256=meta.get("composite_checksum_sha256"),
            )

        def _recalc_transferred(active_name: str | None = None, active_sent: int = 0) -> int:
            done_bytes = 0
            for n in ordered_names:
                ost = ustate.objects[n]
                if ost.status == UploadStatus.UPLOADED_VERIFIED.value:
                    done_bytes += ost.size_bytes
                elif ost.multipart and ost.completed_parts:
                    done_bytes += sum(int(p.get("size_bytes") or 0) for p in ost.completed_parts.values())
            return min(total_bytes, done_bytes + max(0, active_sent))

        def _signed_api(method: str, path_q: str, payload_obj: Any) -> dict[str, Any]:
            body_bytes = _json.dumps(payload_obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
            hdrs = sign_request(
                priv_key,
                installation_id=inst_id,
                key_id=key_id,
                method=method,
                path_and_query=path_q,
                body=body_bytes,
            )
            hdrs["Content-Type"] = "application/json"
            return request_json(
                method,
                f"{api_base}{path_q}",
                headers=hdrs,
                body_bytes=body_bytes,
                connect_timeout_s=eff_conn_to,
                read_timeout_s=eff_read_to,
                ca_bundle=ca_bundle,
                allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
            )

        session_req_objects = []
        for name in ordered_names:
            meta = obj_meta[name]
            item: dict[str, Any] = {
                "name": name,
                "size_bytes": meta["size_bytes"],
                "sha256_hex": meta["sha256_hex"],
                "sha256_base64": meta["sha256_base64"],
                "content_type": meta["content_type"],
                "multipart": bool(meta.get("multipart")),
            }
            if meta.get("multipart"):
                item["part_size_bytes"] = meta["part_size_bytes"]
                item["composite_checksum_sha256"] = meta["composite_checksum_sha256"]
                item["parts"] = [
                    {
                        "part_number": p["part_number"],
                        "size_bytes": p["size_bytes"],
                        "sha256_base64": p["sha256_base64"],
                    }
                    for p in meta["parts"]
                ]
            session_req_objects.append(item)

        session_req_payload = {
            "project_id": eff_project,
            "service_tag": state.service_tag,
            "run_id": state.run_id,
            "hardware_fingerprint": state.hardware_fingerprint,
            "objects": session_req_objects,
        }

        def _obtain_session() -> tuple[dict[str, Any] | None, str | None, str | None, bool]:
            try:
                sresp = _signed_api("POST", "/v1/uploads/sessions", session_req_payload)
            except Exception as exc:
                cat, retryable, msg = _classify_failure(exc=exc)
                return None, cat, msg, retryable

            status_code = sresp["status"]
            j = sresp.get("json") if isinstance(sresp.get("json"), dict) else {}
            err_msg = redact(str(j.get("error") or j.get("message") or f"HTTP {status_code}"))
            if status_code in (200, 201):
                for _on, _ov in (j.get("objects") or {}).items():
                    if isinstance(_ov, dict):
                        for _u in (_ov.get("put_url"),):
                            if _u:
                                register_secret(_u)
                        for _pv in _ov.get("part_urls") or []:
                            if isinstance(_pv, dict) and _pv.get("put_url"):
                                register_secret(_pv["put_url"])
                return j, None, None, False
            if status_code == 409:
                return None, "conflict", err_msg, False
            if status_code in (401, 403):
                return None, "unauthorized", err_msg, False
            if status_code >= 500 or status_code == 429:
                return None, "transient", err_msg, True
            return None, "invalid_config", err_msg, False

        ustate.status = UploadStatus.UPLOADING.value
        ustate.transferred_bytes = _recalc_transferred()
        _persist_state_and_receipt(run_dir, ustate)

        session_data: dict[str, Any] | None = None
        last_cat, last_err, last_retryable = "", "", False
        for s_try in range(1, eff_retries + 2):
            session_data, last_cat, last_err, last_retryable = _obtain_session()
            if session_data is not None or not last_retryable or s_try > eff_retries:
                break
            sleep_fn(min(max_delay_s, base_delay_s * (2 ** (s_try - 1))))

        if session_data is None:
            ustate.status = UploadStatus.AUTH_REQUIRED.value if last_cat == "unauthorized" else UploadStatus.UPLOAD_FAILED.value
            ustate.error_category = last_cat or "session_failed"
            ustate.last_error = redact(last_err or "Failed to obtain upload session.")
            ustate.retryable = last_retryable
            spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
            return {
                "ok": False,
                "status": ustate.status,
                "status_label": UPLOAD_STATUS_LABELS[ustate.status],
                "error": ustate.last_error,
                "zip_path": str(zip_path),
                "state_path": str(spath),
                "receipt_path": str(rpath),
                "state": ustate.to_dict(),
                "receipt": receipt.to_dict(),
            }

        ustate.session_id = str(session_data.get("session_id") or "")
        ustate.bucket = str(session_data.get("bucket") or "")
        ustate.region = str(session_data.get("region") or "")
        ustate.auth_expires_at = session_data.get("expires_at")

        # Execute uploads (with bounded session refresh if a presigned URL expires mid-flight).
        max_refreshes = 2
        refreshes_used = 0
        upload_aborted = False

        for name in ordered_names:
            if upload_aborted:
                break
            ost = ustate.objects[name]
            meta = obj_meta[name]
            fpath = meta["path"]

            if ost.status == UploadStatus.UPLOADED_VERIFIED.value and not force:
                continue

            obj_finished = False
            obj_err_cat = ""
            obj_err_msg = ""
            obj_retryable = False

            attempt = 0
            while attempt <= eff_retries:
                attempt += 1
                obj_sess = (session_data.get("objects") or {}).get(name) or {}
                if not obj_sess:
                    obj_err_cat, obj_retryable, obj_err_msg = "invalid_config", False, f"Server session omitted object '{name}'."
                    break

                if obj_sess.get("already_verified"):
                    ost.status = UploadStatus.UPLOADED_VERIFIED.value
                    ost.remote_verification_status = "verified_existing"
                    ost.uploaded_at = now_iso()
                    obj_finished = True
                    break

                ost.attempts += 1
                ost.status = UploadStatus.UPLOADING.value

                try:
                    if not meta.get("multipart"):
                        put_url = str(obj_sess.get("put_url") or "")
                        url_exp = parse_presigned_expiry(put_url)
                        if url_exp and _dt.datetime.now(_dt.timezone.utc) >= url_exp:
                            raise UploadAuthExpiredError(f"Presigned URL expired before uploading {name}.")
                        headers = dict(obj_sess.get("required_headers") or {})
                        headers.setdefault("Content-Type", meta["content_type"])
                        headers["If-None-Match"] = "*"
                        headers["x-amz-sdk-checksum-algorithm"] = "SHA256"
                        headers["x-amz-checksum-sha256"] = ost.sha256_base64

                        def _on_single(sent: int) -> None:
                            ustate.transferred_bytes = _recalc_transferred(name, sent)
                            if progress_cb:
                                progress_cb({
                                    "object": name,
                                    "object_sent": sent,
                                    "object_size": ost.size_bytes,
                                    "transferred_bytes": ustate.transferred_bytes,
                                    "total_bytes": total_bytes,
                                })

                        resp = stream_put_file(
                            put_url,
                            fpath,
                            headers=headers,
                            size_bytes=ost.size_bytes,
                            connect_timeout_s=eff_conn_to,
                            read_timeout_s=eff_read_to,
                            bandwidth_limit_kbps=eff_bw,
                            progress_cb=_on_single,
                            ca_bundle=ca_bundle,
                            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
                        )
                        ost.http_status = int(resp["status"])
                        if 200 <= resp["status"] < 300:
                            ost.etag = (resp["headers"].get("etag") or "").strip('"') or None
                            ost.version_id = resp["headers"].get("x-amz-version-id")
                            ost.uploaded_at = now_iso()
                            ost.last_error = None
                            ost.error_category = None
                            ost.status = UploadStatus.UPLOADED_UNVERIFIED.value
                            obj_finished = True
                            break
                        s3_code, s3_msg = _parse_s3_error_xml(resp.get("body") or b"")
                        if resp["status"] == 412 or "preconditionfailed" in s3_code.lower():
                            obj_err_cat, obj_retryable, obj_err_msg = (
                                "conflict",
                                False,
                                f"Remote object {ost.key} already exists (If-None-Match: * blocked overwrite).",
                            )
                            break
                        cat, retr, msg = _classify_failure(http_status=resp["status"], s3_code=s3_code, s3_message=s3_msg)
                        if cat == "auth_expired" and refreshes_used < max_refreshes:
                            raise UploadAuthExpiredError(msg)
                        obj_err_cat, obj_retryable, obj_err_msg = cat, retr, msg
                    else:
                        srv_uid = str(obj_sess.get("upload_id") or "")
                        if ost.upload_id != srv_uid:
                            ost.completed_parts = {}
                            ost.upload_id = srv_uid
                        part_urls_map = {
                            int(pu["part_number"]): pu
                            for pu in (obj_sess.get("part_urls") or [])
                        }
                        all_parts_ok = True
                        for part_spec in meta["parts"]:
                            pno = int(part_spec["part_number"])
                            p_key = str(pno)
                            if p_key in ost.completed_parts and ost.completed_parts[p_key].get("etag"):
                                continue
                            pu = part_urls_map.get(pno)
                            if not pu or not pu.get("put_url"):
                                raise UploadConfigError(f"Server omitted presigned URL for {name} part {pno}.")
                            put_url = str(pu["put_url"])
                            url_exp = parse_presigned_expiry(put_url)
                            if url_exp and _dt.datetime.now(_dt.timezone.utc) >= url_exp:
                                raise UploadAuthExpiredError(f"Part {pno} URL expired for {name}.")
                            p_headers = dict(pu.get("required_headers") or {})
                            p_headers["x-amz-sdk-checksum-algorithm"] = "SHA256"
                            p_headers["x-amz-checksum-sha256"] = part_spec["sha256_base64"]

                            def _on_part(sent: int, _n: str = name) -> None:
                                ustate.transferred_bytes = _recalc_transferred(_n, sent)
                                if progress_cb:
                                    progress_cb({
                                        "object": _n,
                                        "object_sent": sent,
                                        "object_size": ost.size_bytes,
                                        "transferred_bytes": ustate.transferred_bytes,
                                        "total_bytes": total_bytes,
                                    })

                            presp = stream_put_file(
                                put_url,
                                fpath,
                                headers=p_headers,
                                size_bytes=int(part_spec["size_bytes"]),
                                offset=int(part_spec["offset"]),
                                length=int(part_spec["size_bytes"]),
                                connect_timeout_s=eff_conn_to,
                                read_timeout_s=eff_read_to,
                                bandwidth_limit_kbps=eff_bw,
                                progress_cb=_on_part,
                                ca_bundle=ca_bundle,
                                allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
                            )
                            ost.http_status = int(presp["status"])
                            if 200 <= presp["status"] < 300:
                                p_etag = (presp["headers"].get("etag") or "").strip('"')
                                p_sha = presp["headers"].get("x-amz-checksum-sha256") or part_spec["sha256_base64"]
                                ost.completed_parts[p_key] = {
                                    "part_number": pno,
                                    "etag": p_etag,
                                    "checksum_sha256": p_sha,
                                    "size_bytes": int(part_spec["size_bytes"]),
                                }
                                ustate.transferred_bytes = _recalc_transferred()
                                _persist_state_and_receipt(run_dir, ustate)
                                continue
                            all_parts_ok = False
                            s3_code, s3_msg = _parse_s3_error_xml(presp.get("body") or b"")
                            cat, retr, msg = _classify_failure(http_status=presp["status"], s3_code=s3_code, s3_message=s3_msg)
                            if cat == "auth_expired" and refreshes_used < max_refreshes:
                                raise UploadAuthExpiredError(msg)
                            obj_err_cat, obj_retryable, obj_err_msg = cat, retr, msg
                            break

                        if all_parts_ok:
                            ost.uploaded_at = now_iso()
                            ost.last_error = None
                            ost.error_category = None
                            ost.status = UploadStatus.UPLOADED_UNVERIFIED.value
                            obj_finished = True
                            break

                except UploadAuthExpiredError as exc:
                    if refreshes_used < max_refreshes:
                        refreshes_used += 1
                        new_sess, r_cat, r_err, r_retr = _obtain_session()
                        if new_sess is not None:
                            session_data = new_sess
                            ustate.session_id = str(session_data.get("session_id") or ustate.session_id)
                            ustate.auth_expires_at = session_data.get("expires_at")
                            attempt -= 1  # refreshed session does not burn transport retry
                            continue
                        obj_err_cat, obj_retryable, obj_err_msg = (r_cat or "auth_expired"), r_retr, (r_err or str(exc))
                        break
                    obj_err_cat, obj_retryable, obj_err_msg = "auth_expired", True, redact(str(exc))
                    break
                except Exception as exc:
                    obj_err_cat, obj_retryable, obj_err_msg = _classify_failure(exc=exc)

                if not obj_retryable or attempt > eff_retries:
                    break
                sleep_fn(min(max_delay_s, base_delay_s * (2 ** (attempt - 1))))

            ustate.transferred_bytes = _recalc_transferred()
            _persist_state_and_receipt(run_dir, ustate)
            if not obj_finished:
                ost.last_error = redact(obj_err_msg)
                ost.error_category = obj_err_cat
                ost.status = UploadStatus.AUTH_EXPIRED.value if obj_err_cat == "auth_expired" else UploadStatus.UPLOAD_FAILED.value
                ustate.error_category = obj_err_cat or "upload_failed"
                ustate.last_error = redact(obj_err_msg or f"Failed uploading {name}")
                ustate.retryable = obj_retryable
                ustate.status = ost.status
                upload_aborted = True

        if not upload_aborted:
            # Finalize & verify checksums server-side via /complete
            completed_parts_payload = {
                name: sorted(
                    list(ost.completed_parts.values()),
                    key=lambda p: int(p["part_number"]),
                )
                for name, ost in ustate.objects.items()
                if ost.multipart and ost.completed_parts
            }
            comp_resp = None
            comp_err = ""
            comp_cat = ""
            comp_retr = False
            for c_try in range(1, eff_retries + 2):
                try:
                    comp_resp = _signed_api(
                        "POST",
                        f"/v1/uploads/sessions/{ustate.session_id}/complete",
                        {"completed_parts": completed_parts_payload},
                    )
                    if comp_resp["status"] == 200 and isinstance(comp_resp.get("json"), dict):
                        break
                    j = comp_resp.get("json") if isinstance(comp_resp.get("json"), dict) else {}
                    comp_err = redact(str(j.get("error") or j.get("message") or f"HTTP {comp_resp['status']}"))
                    if comp_resp["status"] == 409:
                        comp_cat, comp_retr = "conflict", False
                        break
                    if comp_resp["status"] == 422:
                        comp_cat, comp_retr = "server_verification_failed", False
                        break
                    if comp_resp["status"] in (401, 403):
                        comp_cat, comp_retr = "unauthorized", False
                        break
                    comp_cat, comp_retr = "transient", comp_resp["status"] >= 500
                    comp_resp = None
                except Exception as exc:
                    comp_cat, comp_retr, comp_err = _classify_failure(exc=exc)
                    comp_resp = None
                if not comp_retr or c_try > eff_retries:
                    break
                sleep_fn(min(max_delay_s, base_delay_s * (2 ** (c_try - 1))))

            if comp_resp and isinstance(comp_resp.get("json"), dict) and comp_resp["json"].get("verified") is True:
                srv_rcpt = comp_resp["json"].get("receipt") or {}
                srv_objs = srv_rcpt.get("objects") or {}
                for name, ost in ustate.objects.items():
                    so = srv_objs.get(name) or {}
                    ost.etag = so.get("etag") or ost.etag
                    ost.version_id = so.get("version_id") or ost.version_id
                    ost.remote_checksum_sha256 = so.get("checksum_sha256") or ost.remote_checksum_sha256
                    ost.remote_verification_status = so.get("verification_status") or "verified_server_head_sha256"
                    ost.status = UploadStatus.UPLOADED_VERIFIED.value
                ustate.server_receipt = srv_rcpt
                ustate.status = UploadStatus.UPLOADED_VERIFIED.value
                ustate.remote_verification_status = "verified_sha256"
                ustate.remote_verification_note = (
                    "All uploaded objects verified server-side via S3 HeadObject ChecksumMode=ENABLED."
                )
                ustate.completed_at = srv_rcpt.get("verified_at") or now_iso()
                ustate.retryable = False
            else:
                ustate.status = UploadStatus.UPLOAD_FAILED.value
                ustate.error_category = comp_cat or "server_verification_failed"
                ustate.last_error = comp_err or "Server verification did not succeed."
                ustate.remote_verification_status = "verification_failed"
                ustate.remote_verification_note = ustate.last_error
                ustate.retryable = comp_retr

        ustate.transferred_bytes = _recalc_transferred()
        spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
        return {
            "ok": ustate.status == UploadStatus.UPLOADED_VERIFIED.value,
            "status": ustate.status,
            "status_label": UPLOAD_STATUS_LABELS.get(ustate.status, ustate.status),
            "error": ustate.last_error,
            "zip_path": str(zip_path),
            "state_path": str(spath),
            "receipt_path": str(rpath),
            "state": ustate.to_dict(),
            "receipt": receipt.to_dict(),
        }
    finally:
        _release_upload_lock(lock_fd)


def run_automatic_upload_if_configured(run_dir: Path, state: RunState) -> dict[str, Any] | None:
    """Enqueue & invoke finalized evidence upload strictly post-run if configured."""
    rcfg = dict(state.run_config or {})
    settings = config.get_delivery_settings()
    dest = rcfg.get("evidence_destination") or settings.get("destination") or "local_only"
    auto = rcfg.get("auto_upload") if "auto_upload" in rcfg else settings.get("auto_upload", False)
    if dest != "local_and_s3":
        return None

    from app.delivery.queue import enqueue_run, mark_queue_entry

    eff_pid = rcfg.get("project_id") or settings.get("project_id")
    enqueue_run(run_dir, project_id=eff_pid)
    if not auto:
        return None
    try:
        res = upload_run_via_enrollment(
            run_dir,
            project_id=eff_pid,
            bandwidth_limit_kbps=rcfg.get("upload_bandwidth_kbps") or settings.get("bandwidth_limit_kbps"),
            is_post_run_hook=True,
            allow_insecure_loopback_for_tests=bool(rcfg.get("allow_insecure_loopback_for_tests")),
        )
        if res.get("ok") and res.get("status") == UploadStatus.UPLOADED_VERIFIED.value:
            mark_queue_entry(state.run_id, status="completed", error="", increment_attempt=True)
        else:
            q_stat = "pending_retry" if (res.get("state") or {}).get("retryable", True) else "non_retryable"
            mark_queue_entry(state.run_id, status=q_stat, error=str(res.get("error") or ""), increment_attempt=True)
        return res
    except Exception as exc:
        err = redact(str(exc))
        mark_queue_entry(state.run_id, status="pending_retry", error=err, increment_attempt=True)
        ustate = UploadState(
            project_id=str(eff_pid or ""),
            service_tag=state.service_tag,
            run_id=state.run_id,
            destination="local_and_s3",
            delivery_mode="enrolled",
            status=UploadStatus.UPLOAD_FAILED.value,
            created_at=now_iso(),
            started_at=now_iso(),
            last_error=err,
            error_category="auto_upload_error",
            retryable=True,
        )
        spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
        return {
            "ok": False,
            "status": ustate.status,
            "status_label": UPLOAD_STATUS_LABELS[ustate.status],
            "error": err,
            "state_path": str(spath),
            "receipt_path": str(rpath),
            "state": ustate.to_dict(),
            "receipt": receipt.to_dict(),
        }
