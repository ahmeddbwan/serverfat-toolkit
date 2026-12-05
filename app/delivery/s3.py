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
from urllib.parse import urlsplit

from app import __version__, config
from app.delivery.auth import load_and_validate_upload_auth, parse_presigned_expiry, parse_signed_headers
from app.delivery.models import (
    EVIDENCE_CONTENT_TYPES,
    UPLOAD_STATUS_LABELS,
    AuthorizedObject,
    ObjectUploadState,
    UploadAuthConfig,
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
from app.util import now_iso, parse_iso, read_json, redact, safe_name, sha256_file_hex_and_b64, write_json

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
    zip_path = export_run_archive(
        run_dir,
        out_dir=run_dir.parent,
        regenerate_reports=False,
        zip_filename=zip_name,
    )
    return {**required, "evidence.zip": zip_path}, zip_path


def _write_upload_manifest(
    run_dir: Path,
    state: RunState,
    auth: UploadAuthConfig,
    artifacts_meta: dict[str, dict[str, Any]],
) -> Path:
    results_data = read_json(run_dir / "results.json", {}) or {}
    env_data = read_json(run_dir / "environment.json", {}) or {}
    inv_data = read_json(run_dir / "inventory.json", {}) or {}
    mpath = upload_manifest_path(run_dir)
    artifacts_dict = {
        name: {
            "key": auth.objects[name].key if name in auth.objects else f"{auth.key_prefix}{name}",
            "size_bytes": meta["size_bytes"],
            "sha256_hex": meta["sha256_hex"],
            "sha256_base64": meta["sha256_base64"],
        }
        for name, meta in sorted(artifacts_meta.items())
    }
    existing = read_json(mpath)
    if (
        isinstance(existing, dict)
        and existing.get("project_id") == auth.project_id
        and existing.get("service_tag") == state.service_tag
        and existing.get("run_id") == state.run_id
        and existing.get("bucket") == auth.bucket
        and existing.get("key_prefix") == auth.key_prefix
        and existing.get("inspection_status") == state.status
        and existing.get("artifacts") == artifacts_dict
    ):
        return mpath
    payload = {
        "schema_version": "1.0",
        "generated_at": now_iso(),
        "toolkit_version": __version__,
        "project_id": auth.project_id,
        "service_tag": state.service_tag,
        "system_uuid": state.system_uuid,
        "hardware_fingerprint": state.hardware_fingerprint,
        "run_id": state.run_id,
        "profile_name": state.profile_name,
        "inspection_status": state.status,
        "qualification_scope": results_data.get("qualification_scope") or determine_qualification_scope(env_data, inv_data),
        "global_safety_abort": state.global_safety_abort,
        "global_safety_reason": redact(state.global_safety_reason),
        "bucket": auth.bucket,
        "region": auth.region,
        "key_prefix": auth.key_prefix,
        "artifacts": artifacts_dict,
        "note": "Delivery manifest only; hardware inspection & acceptance remain governed by results.json.",
    }
    write_json(mpath, payload)
    return mpath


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


def _open_http_connection(
    url: str,
    *,
    connect_timeout_s: float,
    read_timeout_s: float,
    allow_insecure_loopback_for_tests: bool = False,
) -> tuple[http.client.HTTPConnection, str]:
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    scheme = parts.scheme.lower()
    if scheme == "https":
        ctx = ssl.create_default_context()
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port=port or 443, timeout=connect_timeout_s, context=ctx
        )
    elif allow_insecure_loopback_for_tests and scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        conn = http.client.HTTPConnection(host, port=port or 80, timeout=connect_timeout_s)
    else:
        raise UploadConfigError(f"Refusing insecure non-HTTPS upload endpoint: {scheme}")
    return conn, target


def _put_object_stream(
    put_url: str,
    file_path: Path,
    headers: dict[str, str],
    size_bytes: int,
    *,
    connect_timeout_s: float,
    read_timeout_s: float,
    bandwidth_limit_kbps: int | None = None,
    progress_cb: Callable[[int], None] | None = None,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    conn, request_target = _open_http_connection(
        put_url,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    rate_bps = (bandwidth_limit_kbps * 1024 / 8.0) if (bandwidth_limit_kbps and bandwidth_limit_kbps > 0) else None
    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(read_timeout_s)
        conn.putrequest("PUT", request_target)
        for hk, hv in headers.items():
            conn.putheader(hk, str(hv))
        conn.putheader("Content-Length", str(size_bytes))
        conn.endheaders()

        sent = 0
        start_t = time.monotonic()
        with open(file_path, "rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_BYTES)
                if not chunk:
                    break
                conn.send(chunk)
                sent += len(chunk)
                if progress_cb:
                    progress_cb(sent)
                if rate_bps:
                    expected_elapsed = sent / rate_bps
                    actual_elapsed = time.monotonic() - start_t
                    if expected_elapsed > actual_elapsed:
                        time.sleep(min(2.0, expected_elapsed - actual_elapsed))

        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return {
            "status": resp.status,
            "headers": resp_headers,
            "body": resp_body,
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _head_object(
    head_url: str,
    *,
    connect_timeout_s: float,
    read_timeout_s: float,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    conn, request_target = _open_http_connection(
        head_url,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    try:
        conn.connect()
        if conn.sock is not None:
            conn.sock.settimeout(read_timeout_s)
        conn.request("HEAD", request_target)
        resp = conn.getresponse()
        resp.read()
        return {
            "status": resp.status,
            "headers": {k.lower(): v for k, v in resp.getheaders()},
        }
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _build_put_headers(
    auth: UploadAuthConfig,
    auth_obj: AuthorizedObject,
    sha256_b64: str,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    signed = parse_signed_headers(auth_obj.put_url)
    # Apply explicit required_headers first (SSE, KMS, custom signed headers).
    for hk, hv in auth_obj.required_headers.items():
        headers[hk] = str(hv)
    lower_keys = {k.lower(): k for k in headers}

    # Content-Type: honor exact signed/configured content-type if required or safe.
    ct = auth_obj.content_type or EVIDENCE_CONTENT_TYPES.get(auth_obj.name)
    if ct and ("content-type" in signed or "content-type" in lower_keys or auth_obj.content_type):
        if "content-type" not in lower_keys:
            headers["Content-Type"] = ct

    # SSE header when configured in auth doc and compatible with signed headers.
    if auth.sse_algorithm in ("AES256", "aws:kms") and "x-amz-server-side-encryption" not in lower_keys:
        if not signed or "x-amz-server-side-encryption" in signed:
            headers["x-amz-server-side-encryption"] = auth.sse_algorithm
    if auth.sse_algorithm == "aws:kms" and auth.kms_key_id and "x-amz-server-side-encryption-aws-kms-key-id" not in lower_keys:
        if not signed or "x-amz-server-side-encryption-aws-kms-key-id" in signed:
            headers["x-amz-server-side-encryption-aws-kms-key-id"] = auth.kms_key_id

    # SHA-256 integrity header alignment.
    if auth.checksum_mode != "none":
        if "x-amz-checksum-sha256" in lower_keys:
            existing_val = headers[lower_keys["x-amz-checksum-sha256"]]
            if existing_val != sha256_b64:
                raise UploadIntegrityError(
                    f"Local SHA-256 ({sha256_b64}) disagrees with authorization required header checksum for {auth_obj.name}."
                )
        elif "x-amz-checksum-sha256" in signed or auth.checksum_mode == "sha256":
            headers["x-amz-sdk-checksum-algorithm"] = "SHA256"
            headers["x-amz-checksum-sha256"] = sha256_b64
    return headers


def _verify_remote_object(
    auth_obj: AuthorizedObject,
    size_bytes: int,
    expected_sha256_b64: str,
    put_headers: dict[str, str],
    *,
    connect_timeout_s: float,
    read_timeout_s: float,
    allow_insecure_loopback_for_tests: bool = False,
) -> tuple[str, str | None, str | None]:
    """Return (verification_status, remote_checksum_sha256, etag)."""
    etag_raw = put_headers.get("etag")
    etag = etag_raw.strip('"') if etag_raw else None
    remote_sha = put_headers.get("x-amz-checksum-sha256")
    if remote_sha is not None:
        if remote_sha.strip() == expected_sha256_b64:
            return "verified_put_response_sha256", remote_sha.strip(), etag
        raise UploadIntegrityError(
            f"Remote S3 PUT response SHA-256 mismatch for {auth_obj.name}: "
            f"expected {expected_sha256_b64}, got {remote_sha.strip()}"
        )

    if auth_obj.head_url:
        hres = _head_object(
            auth_obj.head_url,
            connect_timeout_s=connect_timeout_s,
            read_timeout_s=read_timeout_s,
            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        )
        if 200 <= hres["status"] < 300:
            hh = hres["headers"]
            head_etag = hh.get("etag", etag_raw or "").strip('"') or etag
            cl = hh.get("content-length")
            if cl is not None:
                try:
                    if int(cl) != size_bytes:
                        raise UploadIntegrityError(
                            f"Remote HEAD Content-Length mismatch for {auth_obj.name}: expected {size_bytes}, got {cl}"
                        )
                except ValueError:
                    pass
            h_sha = hh.get("x-amz-checksum-sha256")
            if h_sha is not None:
                if h_sha.strip() == expected_sha256_b64:
                    return "verified_head_sha256", h_sha.strip(), head_etag
                raise UploadIntegrityError(
                    f"Remote HEAD SHA-256 mismatch for {auth_obj.name}: expected {expected_sha256_b64}, got {h_sha.strip()}"
                )
            return "acknowledged_unverified", None, head_etag

    return "acknowledged_unverified", None, etag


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


def upload_run_evidence(
    run_dir: Path,
    *,
    auth_path: str | Path | None = None,
    project_id: str | None = None,
    force: bool = False,
    max_retries: int | None = None,
    base_delay_s: float = 1.0,
    max_delay_s: float = 30.0,
    connect_timeout_s: float | None = None,
    read_timeout_s: float | None = None,
    bandwidth_limit_kbps: int | None = None,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
    sleep_fn: Callable[[float], Any] = time.sleep,
    is_post_run_hook: bool = False,
    check_permissions: bool = True,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    """Finalized evidence -> presigned S3 upload -> receipt + persistent state (never deletes local evidence)."""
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
        eff_auth = str(
            auth_path
            or (state.run_config or {}).get("upload_auth_path")
            or (prior_raw or {}).get("auth_path")
            or settings.get("upload_auth_path")
            or ""
        ).strip()
        eff_project = (
            project_id
            or (state.run_config or {}).get("project_id")
            or (prior_raw or {}).get("project_id")
            or settings.get("project_id")
            or ""
        ).strip() or None
        eff_retries = settings["max_retries"] if max_retries is None else max(0, int(max_retries))
        eff_conn_to = float(settings["connect_timeout_s"] if connect_timeout_s is None else connect_timeout_s)
        eff_read_to = float(settings["read_timeout_s"] if read_timeout_s is None else read_timeout_s)
        eff_bw = (
            bandwidth_limit_kbps
            if bandwidth_limit_kbps is not None
            else ((state.run_config or {}).get("upload_bandwidth_kbps") or settings.get("bandwidth_limit_kbps"))
        )

        ustate = UploadState.from_dict(prior_raw) if prior_raw else UploadState(
            project_id=eff_project or "",
            service_tag=state.service_tag,
            run_id=state.run_id,
            destination="local_and_s3",
            created_at=now_iso(),
        )
        ustate.service_tag = state.service_tag
        ustate.run_id = state.run_id
        ustate.destination = "local_and_s3"
        ustate.auth_path = eff_auth
        if not ustate.created_at:
            ustate.created_at = now_iso()

        if not eff_auth:
            ustate.status = UploadStatus.AUTH_REQUIRED.value
            ustate.last_error = "Upload authorization file is missing or not configured."
            ustate.error_category = "auth_missing"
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

        val = load_and_validate_upload_auth(
            eff_auth,
            expected_project_id=eff_project,
            expected_service_tag=state.service_tag,
            expected_run_id=state.run_id,
            check_permissions=check_permissions,
            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        )
        if not val.valid or val.config is None:
            if val.expired:
                ustate.status = UploadStatus.AUTH_EXPIRED.value
                ustate.error_category = "auth_expired"
            elif val.auth_missing or val.permission_error:
                ustate.status = UploadStatus.AUTH_REQUIRED.value
                ustate.error_category = "auth_missing" if val.auth_missing else "permission_error"
            else:
                ustate.status = UploadStatus.UPLOAD_FAILED.value
                ustate.error_category = "invalid_config"
            ustate.last_error = redact("; ".join(val.errors))
            ustate.retryable = False
            if val.config:
                ustate.project_id = val.config.project_id
                ustate.bucket = val.config.bucket
                ustate.region = val.config.region
                ustate.key_prefix = val.config.key_prefix
                ustate.auth_expires_at = val.effective_expires_at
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

        auth = val.config
        if ustate.key_prefix and ustate.key_prefix != auth.key_prefix and ustate.attempt_count > 0:
            raise UploadConfigError(
                f"Existing upload state prefix '{ustate.key_prefix}' disagrees with authorization prefix '{auth.key_prefix}'."
            )

        ustate.project_id = auth.project_id
        ustate.bucket = auth.bucket
        ustate.region = auth.region
        ustate.key_prefix = auth.key_prefix
        ustate.auth_expires_at = val.effective_expires_at
        ustate.started_at = now_iso()
        ustate.completed_at = None
        ustate.attempt_count += 1
        ustate.last_error = ""
        ustate.error_category = ""
        ustate.interrupted = False

        try:
            artifact_paths, zip_path = _artifact_paths_for_run(run_dir, state)
        except Exception as exc:
            cat, retryable, msg = _classify_failure(exc=exc)
            ustate.status = UploadStatus.UPLOAD_FAILED.value
            ustate.last_error = msg
            ustate.error_category = cat if isinstance(exc, UploadIntegrityError) else "prepare_failed"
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

        # Prepare metadata & hashes for non-manifest authorized objects first.
        non_manifest_names = [n for n in auth.objects if n != "upload-manifest.json"]
        obj_meta: dict[str, dict[str, Any]] = {}
        for name in non_manifest_names:
            fpath = artifact_paths.get(name)
            if fpath is None or not fpath.is_file():
                ustate.status = UploadStatus.UPLOAD_FAILED.value
                ustate.last_error = f"Authorized evidence file '{name}' does not exist in {run_dir}."
                ustate.error_category = "missing_artifact"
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
            h_hex, h_b64, sz = sha256_file_hex_and_b64(fpath)
            obj_meta[name] = {"path": fpath, "sha256_hex": h_hex, "sha256_base64": h_b64, "size_bytes": sz}

        # Generate upload-manifest.json last so its checksums describe the exact payload.
        if "upload-manifest.json" in auth.objects:
            mpath = _write_upload_manifest(run_dir, state, auth, obj_meta)
            mh_hex, mh_b64, msz = sha256_file_hex_and_b64(mpath)
            obj_meta["upload-manifest.json"] = {
                "path": mpath,
                "sha256_hex": mh_hex,
                "sha256_base64": mh_b64,
                "size_bytes": msz,
            }

        ordered_names = non_manifest_names + (["upload-manifest.json"] if "upload-manifest.json" in auth.objects else [])
        total_bytes = sum(int(obj_meta[n]["size_bytes"]) for n in ordered_names)
        ustate.total_bytes = total_bytes

        # Pre-populate object states while keeping prior uploaded status when hash matches.
        for name in ordered_names:
            auth_obj = auth.objects[name]
            meta = obj_meta[name]
            prev_obj = ustate.objects.get(name)
            if (
                not force
                and prev_obj is not None
                and prev_obj.key == auth_obj.key
                and prev_obj.sha256_hex == meta["sha256_hex"]
                and prev_obj.status in (UploadStatus.UPLOADED_VERIFIED.value, UploadStatus.UPLOADED_UNVERIFIED.value)
            ):
                continue
            ustate.objects[name] = ObjectUploadState(
                name=name,
                key=auth_obj.key,
                size_bytes=meta["size_bytes"],
                sha256_hex=meta["sha256_hex"],
                sha256_base64=meta["sha256_base64"],
                status=UploadStatus.PENDING_UPLOAD.value,
                attempts=prev_obj.attempts if prev_obj else 0,
            )

        def _recalc_transferred(active_name: str | None = None, active_sent: int = 0) -> int:
            done_bytes = sum(
                ustate.objects[n].size_bytes
                for n in ordered_names
                if ustate.objects[n].status in (UploadStatus.UPLOADED_VERIFIED.value, UploadStatus.UPLOADED_UNVERIFIED.value)
            )
            return min(total_bytes, done_bytes + max(0, active_sent))

        ustate.status = UploadStatus.UPLOADING.value
        ustate.transferred_bytes = _recalc_transferred()
        _persist_state_and_receipt(run_dir, ustate)

        for name in ordered_names:
            auth_obj = auth.objects[name]
            ost = ustate.objects[name]
            if (
                not force
                and ost.status in (UploadStatus.UPLOADED_VERIFIED.value, UploadStatus.UPLOADED_UNVERIFIED.value)
            ):
                continue

            if auth_obj.expected_sha256_base64 and auth_obj.expected_sha256_base64 != ost.sha256_base64:
                ost.status = UploadStatus.UPLOAD_FAILED.value
                ost.error_category = "checksum_mismatch"
                ost.last_error = (
                    f"Local file SHA-256 ({ost.sha256_base64}) does not match expected_sha256_base64 "
                    f"({auth_obj.expected_sha256_base64}) in upload authorization."
                )
                ustate.status = UploadStatus.UPLOAD_FAILED.value
                ustate.error_category = "checksum_mismatch"
                ustate.last_error = ost.last_error
                ustate.retryable = False
                break

            fpath = obj_meta[name]["path"]
            obj_done = False
            last_cat = ""
            last_err = ""
            last_retryable = False

            for attempt in range(1, eff_retries + 2):
                # Enforce bounded pre-attempt expiry check.
                now_utc = _dt.datetime.now(_dt.timezone.utc)
                url_exp = parse_presigned_expiry(auth_obj.put_url)
                cfg_exp = parse_iso(auth_obj.expires_at or auth.expires_at)
                if cfg_exp and cfg_exp.tzinfo is None:
                    cfg_exp = cfg_exp.replace(tzinfo=_dt.timezone.utc)
                if (url_exp and now_utc >= url_exp) or (cfg_exp and now_utc >= cfg_exp):
                    last_cat, last_retryable, last_err = (
                        "auth_expired",
                        False,
                        f"Presigned upload authorization expired before uploading {name}.",
                    )
                    break

                ost.attempts += 1
                ost.status = UploadStatus.UPLOADING.value
                try:
                    put_headers = _build_put_headers(auth, auth_obj, ost.sha256_base64)

                    def _on_chunk(sent: int) -> None:
                        cur_total = _recalc_transferred(name, sent)
                        ustate.transferred_bytes = cur_total
                        if progress_cb:
                            progress_cb({
                                "object": name,
                                "object_sent": sent,
                                "object_size": ost.size_bytes,
                                "transferred_bytes": cur_total,
                                "total_bytes": total_bytes,
                                "attempt": attempt,
                            })

                    resp = _put_object_stream(
                        auth_obj.put_url,
                        fpath,
                        put_headers,
                        ost.size_bytes,
                        connect_timeout_s=eff_conn_to,
                        read_timeout_s=eff_read_to,
                        bandwidth_limit_kbps=eff_bw,
                        progress_cb=_on_chunk,
                        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
                    )
                    ost.http_status = int(resp["status"])
                    if 200 <= resp["status"] < 300:
                        ver_status, remote_sha, etag = _verify_remote_object(
                            auth_obj,
                            ost.size_bytes,
                            ost.sha256_base64,
                            resp["headers"],
                            connect_timeout_s=eff_conn_to,
                            read_timeout_s=eff_read_to,
                            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
                        )
                        ost.etag = etag
                        ost.version_id = resp["headers"].get("x-amz-version-id")
                        ost.remote_checksum_sha256 = remote_sha
                        ost.remote_verification_status = ver_status
                        ost.uploaded_at = now_iso()
                        ost.last_error = None
                        ost.error_category = None
                        ost.status = (
                            UploadStatus.UPLOADED_VERIFIED.value
                            if ver_status.startswith("verified_")
                            else UploadStatus.UPLOADED_UNVERIFIED.value
                        )
                        obj_done = True
                        break

                    s3_code, s3_msg = _parse_s3_error_xml(resp.get("body") or b"")
                    last_cat, last_retryable, last_err = _classify_failure(
                        http_status=resp["status"],
                        s3_code=s3_code,
                        s3_message=s3_msg,
                    )
                except KeyboardInterrupt:
                    ost.status = UploadStatus.UPLOAD_FAILED.value
                    ost.error_category = "interrupted"
                    ost.last_error = f"Upload interrupted by operator during {name}."
                    ustate.status = UploadStatus.UPLOAD_FAILED.value
                    ustate.error_category = "interrupted"
                    ustate.last_error = ost.last_error
                    ustate.interrupted = True
                    ustate.retryable = True
                    ustate.transferred_bytes = _recalc_transferred()
                    _persist_state_and_receipt(run_dir, ustate)
                    raise
                except Exception as exc:
                    last_cat, last_retryable, last_err = _classify_failure(exc=exc)

                ost.last_error = redact(last_err)
                ost.error_category = last_cat
                if not last_retryable or attempt > eff_retries:
                    ost.status = (
                        UploadStatus.AUTH_EXPIRED.value
                        if last_cat == "auth_expired"
                        else UploadStatus.UPLOAD_FAILED.value
                    )
                    break

                delay = min(max_delay_s, base_delay_s * (2 ** (attempt - 1)))
                sleep_fn(delay)

            ustate.transferred_bytes = _recalc_transferred()
            _persist_state_and_receipt(run_dir, ustate)
            if not obj_done:
                ustate.error_category = last_cat or "upload_failed"
                ustate.last_error = redact(last_err or f"Failed uploading {name}")
                ustate.retryable = last_retryable
                ustate.status = (
                    UploadStatus.AUTH_EXPIRED.value
                    if last_cat == "auth_expired"
                    else UploadStatus.UPLOAD_FAILED.value
                )
                break

        # Determine final state & verification summary across all authorized objects.
        obj_statuses = [ustate.objects[n].status for n in ordered_names]
        if all(s == UploadStatus.UPLOADED_VERIFIED.value for s in obj_statuses):
            ustate.status = UploadStatus.UPLOADED_VERIFIED.value
            ustate.remote_verification_status = "verified_sha256"
            ustate.remote_verification_note = (
                "All uploaded evidence objects verified against SHA-256 remote checksum headers."
            )
            ustate.completed_at = now_iso()
            ustate.retryable = False
        elif all(s in (UploadStatus.UPLOADED_VERIFIED.value, UploadStatus.UPLOADED_UNVERIFIED.value) for s in obj_statuses):
            ustate.status = UploadStatus.UPLOADED_UNVERIFIED.value
            ustate.remote_verification_status = "acknowledged_unverified"
            ustate.remote_verification_note = (
                "S3 acknowledged upload HTTP 200 OK, but at least one object lacked remote "
                "x-amz-checksum-sha256 confirmation (ETag is never assumed to be MD5)."
            )
            ustate.completed_at = now_iso()
            ustate.retryable = False
        else:
            ustate.remote_verification_status = "incomplete"
            ustate.remote_verification_note = ustate.last_error or "Not all evidence objects were uploaded."

        ustate.transferred_bytes = _recalc_transferred()
        spath, rpath, receipt = _persist_state_and_receipt(run_dir, ustate)
        return {
            "ok": ustate.status in (UploadStatus.UPLOADED_VERIFIED.value, UploadStatus.UPLOADED_UNVERIFIED.value),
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
    """Invoke finalized evidence upload strictly post-run if automatic upload is enabled."""
    rcfg = dict(state.run_config or {})
    settings = config.get_delivery_settings()
    dest = rcfg.get("evidence_destination") or settings.get("destination") or "local_only"
    auto = rcfg.get("auto_upload") if "auto_upload" in rcfg else settings.get("auto_upload", False)
    if dest != "local_and_s3" or not auto:
        return None
    try:
        return upload_run_evidence(
            run_dir,
            auth_path=rcfg.get("upload_auth_path") or settings.get("upload_auth_path"),
            project_id=rcfg.get("project_id") or settings.get("project_id"),
            bandwidth_limit_kbps=rcfg.get("upload_bandwidth_kbps") or settings.get("bandwidth_limit_kbps"),
            is_post_run_hook=True,
        )
    except Exception as exc:
        err = redact(str(exc))
        ustate = UploadState(
            project_id=str(rcfg.get("project_id") or settings.get("project_id") or ""),
            service_tag=state.service_tag,
            run_id=state.run_id,
            destination="local_and_s3",
            status=UploadStatus.UPLOAD_FAILED.value,
            auth_path=str(rcfg.get("upload_auth_path") or settings.get("upload_auth_path") or ""),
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
