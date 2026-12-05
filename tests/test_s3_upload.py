"""Comprehensive tests for secure presigned AWS S3 evidence upload integration."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import socket
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import jsonschema
import pytest

from app import config
from app.delivery import (
    ALLOWED_EVIDENCE_OBJECTS,
    UPLOAD_STATUS_LABELS,
    UploadBlockedError,
    UploadStatus,
    build_object_prefix,
    load_and_validate_upload_auth,
    read_upload_receipt,
    read_upload_state,
    upload_run_evidence,
)
from app.delivery.auth_gen import generate_upload_auth_document, presign_s3_url_stdlib, write_upload_auth_file
from app.execution.manager import acquire_worker_lock, create_run_workspace, release_worker_lock, run_worker_sync
from app.main import main as cli_main
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult
from app.profiles import load_profile
from app.reporting.generator import export_run_archive, generate_reports, verify_sha256sums
from app.util import read_json, redact, redact_obj, sanitize_url_for_display, sha256_file, write_json, write_text


class _MockS3State:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.objects: dict[str, dict[str, Any]] = {}
        self.requests: list[dict[str, Any]] = []
        self.mode: str = "verified"  # verified | unverified_etag_only | head_verified | mismatch_put_header
        self.fail_rules: dict[str, list[dict[str, Any]]] = {}
        self.fail_after_uploads: int | None = None
        self.put_count: int = 0

    def queue_response(self, obj_name: str, status: int, code: str = "", message: str = "", count: int = 1) -> None:
        with self.lock:
            lst = self.fail_rules.setdefault(obj_name, [])
            for _ in range(count):
                lst.append({"status": status, "code": code, "message": message})


class _MockS3Server:
    def __init__(self) -> None:
        self.state = _MockS3State()
        state_ref = self.state

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_PUT(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = parsed.path.lstrip("/")
                obj_name = key.rsplit("/", 1)[-1]
                cl = int(self.headers.get("Content-Length") or "0")
                body = self.rfile.read(cl) if cl > 0 else b""
                hdrs = {k.lower(): v for k, v in self.headers.items()}

                with state_ref.lock:
                    state_ref.requests.append({"method": "PUT", "key": key, "object": obj_name, "headers": hdrs, "size": len(body)})
                    rules = state_ref.fail_rules.get(obj_name)
                    if rules:
                        rule = rules.pop(0)
                        if rule["status"] == -1:
                            # Abrupt connection reset simulation
                            self.connection.close()
                            return
                        xml = (
                            f"<Error><Code>{rule['code']}</Code><Message>{rule['message']}</Message></Error>"
                        ).encode("utf-8")
                        self.send_response(rule["status"])
                        self.send_header("Content-Type", "application/xml")
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return

                    if state_ref.fail_after_uploads is not None and state_ref.put_count >= state_ref.fail_after_uploads:
                        xml = b"<Error><Code>ServiceUnavailable</Code><Message>Simulated outage</Message></Error>"
                        self.send_response(503)
                        self.send_header("Content-Type", "application/xml")
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return

                    digest_b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
                    req_sha = hdrs.get("x-amz-checksum-sha256")
                    if req_sha and req_sha != digest_b64:
                        xml = b"<Error><Code>XAmzContentSHA256Mismatch</Code><Message>Checksum mismatch</Message></Error>"
                        self.send_response(400)
                        self.send_header("Content-Type", "application/xml")
                        self.send_header("Content-Length", str(len(xml)))
                        self.end_headers()
                        self.wfile.write(xml)
                        return

                    state_ref.put_count += 1
                    etag = f'"multipart-{hashlib.md5(body).hexdigest()}-1"'
                    state_ref.objects[key] = {"body": body, "sha256_b64": digest_b64, "etag": etag, "size": len(body)}

                self.send_response(200)
                self.send_header("ETag", etag)
                self.send_header("x-amz-version-id", "ver-001")
                if state_ref.mode == "verified":
                    self.send_header("x-amz-checksum-sha256", digest_b64)
                elif state_ref.mode == "mismatch_put_header":
                    self.send_header("x-amz-checksum-sha256", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_HEAD(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                key = parsed.path.lstrip("/")
                with state_ref.lock:
                    state_ref.requests.append({"method": "HEAD", "key": key})
                    rec = state_ref.objects.get(key)
                if not rec:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(rec["size"]))
                self.send_header("ETag", rec["etag"])
                if state_ref.mode in ("verified", "head_verified"):
                    self.send_header("x-amz-checksum-sha256", rec["sha256_b64"])
                self.end_headers()

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_MockS3Server":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def url_for(
        self,
        key: str,
        *,
        sig: str = "deadbeefcafebabe",
        expires_s: int = 3600,
        now: _dt.datetime | None = None,
        signed_headers: str = "content-type%3Bhost%3Bx-amz-server-side-encryption",
    ) -> str:
        t = now or _dt.datetime.now(_dt.timezone.utc)
        amz_date = t.strftime("%Y%m%dT%H%M%SZ")
        datestamp = t.strftime("%Y%m%d")
        return (
            f"http://127.0.0.1:{self.port}/{key}"
            f"?X-Amz-Algorithm=AWS4-HMAC-SHA256"
            f"&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F{datestamp}%2Fus-east-1%2Fs3%2Faws4_request"
            f"&X-Amz-Date={amz_date}"
            f"&X-Amz-Expires={expires_s}"
            f"&X-Amz-SignedHeaders={signed_headers}"
            f"&X-Amz-Signature={sig}"
        )


def _make_sample_run(root: Path, service_tag: str = "R760TAG01", run_id: str = "R760TAG01_20261205_120000", status: str = "completed") -> Path:
    run_dir = root / service_tag / run_id
    (run_dir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
    (run_dir / "telemetry").mkdir(parents=True, exist_ok=True)
    prof, _, psha = load_profile("quick")
    state = RunState(
        run_id=run_id,
        service_tag=service_tag,
        system_uuid="uuid-1111",
        hardware_fingerprint="fp-1111",
        profile_name="quick",
        profile_sha256=psha,
        created_at="2026-12-05T12:00:00+00:00",
        updated_at="2026-12-05T12:15:00+00:00",
        boot_id="boot-1111",
        status=status,
        selected_tests=["cpu_spec_verify"],
        results={
            "cpu_spec_verify": TestResult(
                test_id="cpu_spec_verify",
                name="CPU Spec",
                category="cpu",
                execution_status=ExecutionStatus.COMPLETED,
                acceptance_status=AcceptanceStatus.PASS if status == "completed" else AcceptanceStatus.FAIL,
                metrics={"cores": 88},
            )
        },
    )
    inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": service_tag},
        "cpu": {"model_name": "Xeon 8458P", "physical_cores": 88},
        "memory": {"total_installed_bytes": 512 * 1024**3},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
        "network": {"physical_ports": [], "management_interfaces": ["ens33"]},
    }
    env = {"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "virtualization": "none", "limitations": [], "tools": {}}
    write_json(run_dir / "run-state.json", state.to_dict())
    write_json(run_dir / "inventory.json", inv)
    write_json(run_dir / "environment.json", env)
    write_text(run_dir / "evidence" / "tests" / "cpu_spec_verify_attempt1.stdout.log", "cpu ok\n")
    generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=env)
    return run_dir


def _write_server_auth(
    auth_path: Path,
    srv: _MockS3Server,
    *,
    project_id: str = "dell-r760-batch1",
    service_tag: str = "R760TAG01",
    run_id: str = "R760TAG01_20261205_120000",
    bucket: str = "private-fat-bucket",
    region: str = "us-east-1",
    expires_s: int = 3600,
    now_utc: _dt.datetime | None = None,
    include_head: bool = False,
    objects: tuple[str, ...] = ALLOWED_EVIDENCE_OBJECTS,
    mode_chmod: int = 0o600,
) -> Path:
    t = now_utc or _dt.datetime.now(_dt.timezone.utc)
    exp = t + _dt.timedelta(seconds=expires_s)
    prefix = build_object_prefix(project_id, service_tag, run_id)
    doc: dict[str, Any] = {
        "schema_version": "1.0",
        "auth_type": "s3_presigned_urls",
        "generated_at": t.isoformat(),
        "expires_at": exp.isoformat(),
        "region": region,
        "bucket": bucket,
        "project_id": project_id,
        "service_tag": service_tag,
        "run_id": run_id,
        "key_prefix": prefix,
        "checksum_mode": "sha256",
        "sse_algorithm": "AES256",
        "kms_key_id": None,
        "objects": {},
    }
    for name in objects:
        key = prefix + name
        entry: dict[str, Any] = {
            "key": key,
            "put_url": srv.url_for(key, expires_s=max(1, expires_s), now=t),
            "expires_at": exp.isoformat(),
            "required_headers": {"x-amz-server-side-encryption": "AES256"},
        }
        if include_head:
            entry["head_url"] = srv.url_for(
                key, sig="headsig1234567890", expires_s=max(1, expires_s), now=t, signed_headers="host"
            )
        doc["objects"][name] = entry
    write_upload_auth_file(auth_path, doc)
    os.chmod(auth_path, mode_chmod)
    return auth_path


def test_auth_example_schema_and_valid_https_config(tmp_path):
    schema = json.loads((config.schemas_dir() / "upload-auth.schema.json").read_text())
    ex = json.loads((config.toolkit_dir() / "docs" / "examples" / "upload-auth.example.json").read_text())
    jsonschema.validate(instance=ex, schema=schema)

    ex_val = load_and_validate_upload_auth(
        config.toolkit_dir() / "docs" / "examples" / "upload-auth.example.json",
        now=_dt.datetime(2026, 12, 5, 13, 0, tzinfo=_dt.timezone.utc),
        check_permissions=False,
    )
    assert ex_val.valid, ex_val.errors
    assert "0000000000000000" not in json.dumps(ex_val.to_dict())

    # Valid admin-generated authorization with strict 0600 permissions passes HTTPS validation
    doc = generate_upload_auth_document(
        region="me-central-1",
        bucket="priv-r760-evidence",
        project_id="proj-r760",
        service_tag="TAG760A",
        run_id="TAG760A_20261205_120000",
        signer="stdlib",
        access_key="AKIAIOSFODNN7EXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        expires_in=3600,
    )
    ap = write_upload_auth_file(tmp_path / "auth.json", doc)
    assert (ap.stat().st_mode & 0o777) == 0o600
    res = load_and_validate_upload_auth(ap, expected_project_id="proj-r760", expected_service_tag="TAG760A")
    assert res.valid, res.errors
    assert "wJalrXUtnFEMI" not in json.dumps(res.to_dict())
    assert "X-Amz-Signature=" not in json.dumps(res.to_dict())


def test_invalid_expired_key_substitution_and_permissions(tmp_path):
    doc = generate_upload_auth_document(
        region="us-east-1",
        bucket="priv-r760-evidence",
        project_id="proj-r760",
        service_tag="TAG760A",
        run_id="TAG760A_20261205_120000",
        signer="stdlib",
        access_key="AKIAIOSFODNN7EXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        expires_in=120,
        now_utc=_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(hours=2),
    )
    ap = write_upload_auth_file(tmp_path / "expired-auth.json", doc)
    # 1. Expired auth detected clearly
    res_exp = load_and_validate_upload_auth(ap)
    assert not res_exp.valid and res_exp.expired

    # 2. Loose permissions (0644) and symlink rejected
    fresh_doc = generate_upload_auth_document(
        region="us-east-1",
        bucket="priv-r760-evidence",
        project_id="proj-r760",
        service_tag="TAG760A",
        run_id="TAG760A_20261205_120000",
        signer="stdlib",
        access_key="AKIAIOSFODNN7EXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        expires_in=3600,
    )
    loose = write_upload_auth_file(tmp_path / "loose.json", fresh_doc)
    os.chmod(loose, 0o644)
    res_perm = load_and_validate_upload_auth(loose, check_permissions=True)
    assert not res_perm.valid and res_perm.permission_error

    sym = tmp_path / "sym-auth.json"
    sym.symlink_to(ap)
    res_sym = load_and_validate_upload_auth(sym)
    assert not res_sym.valid and res_sym.permission_error

    # 3. Unauthorized object key substitution & plain HTTP rejected
    tampered = json.loads(json.dumps(fresh_doc))
    tampered["objects"]["results.json"]["put_url"] = fresh_doc["objects"]["evidence.zip"]["put_url"]
    tampered_p = write_upload_auth_file(tmp_path / "tampered.json", tampered)
    res_sub = load_and_validate_upload_auth(tampered_p)
    assert not res_sub.valid
    assert any("does not match authorized key" in e for e in res_sub.errors)

    http_tampered = json.loads(json.dumps(fresh_doc))
    http_tampered["objects"]["results.json"]["put_url"] = fresh_doc["objects"]["results.json"]["put_url"].replace("https://", "http://", 1)
    http_p = write_upload_auth_file(tmp_path / "http.json", http_tampered)
    res_http = load_and_validate_upload_auth(http_p)
    assert not res_http.valid and any("HTTPS" in e for e in res_http.errors)

    # 4. Path traversal in project/run/service_tag rejected
    with pytest.raises(ValueError):
        build_object_prefix("../evil", "TAG1", "RUN1")


def test_presigned_url_and_aws_credential_redaction(tmp_path):
    secret_sig = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    url = (
        f"https://priv.s3.us-east-1.amazonaws.com/projects/p/servers/s/runs/r/results.json"
        f"?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261205%2Fus-east-1%2Fs3%2Faws4_request"
        f"&X-Amz-Date=20261205T120000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature={secret_sig}"
    )
    red = redact(f"Upload error reaching {url} with AKIAIOSFODNN7EXAMPLE")
    assert secret_sig not in red
    assert "AKIAIOSFODNN7EXAMPLE" not in red
    assert "<REDACTED_PRESIGNED_QUERY>" in red
    assert "<REDACTED_PRESIGNED_QUERY>" in sanitize_url_for_display(url)
    obj_red = redact_obj({"put_url": url, "nested": {"head_url": url}})
    assert secret_sig not in json.dumps(obj_red)


def test_successful_upload_sha256_verified_order_and_redaction(tmp_path):
    rdir = _make_sample_run(tmp_path)
    with _MockS3Server() as srv:
        auth_p = _write_server_auth(tmp_path / "auth.json", srv)
        res = upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)

        assert res["ok"] is True
        assert res["status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert res["status_label"] == "Uploaded — Verified"

        # Verify exact S3 object layout and upload-manifest.json uploaded strictly LAST
        put_objs = [r["object"] for r in srv.state.requests if r["method"] == "PUT"]
        assert set(put_objs) == set(ALLOWED_EVIDENCE_OBJECTS)
        assert put_objs[-1] == "upload-manifest.json"
        expected_prefix = "projects/dell-r760-batch1/servers/R760TAG01/runs/R760TAG01_20261205_120000/"
        for o in ALLOWED_EVIDENCE_OBJECTS:
            assert expected_prefix + o in srv.state.objects

        # Local hardware SHA256SUMS and evidence.zip remain completely valid and uncontaminated
        ok_s, errs_s = verify_sha256sums(rdir)
        assert ok_s, errs_s
        zp = Path(res["zip_path"])
        assert zp.is_file()
        with zipfile.ZipFile(zp) as zf:
            assert zf.testzip() is None
            names = zf.namelist()
            assert any(n.endswith("/SHA256SUMS") for n in names)
            assert not any("upload-state" in n or "upload-receipt" in n for n in names)

        # Receipt & state contain zero presigned query secrets
        rcpt = read_upload_receipt(rdir)
        st = read_upload_state(rdir)
        assert rcpt is not None and st is not None
        assert rcpt["delivery_status_label"] == "Uploaded — Verified"
        assert rcpt["local_evidence_preserved"] is True
        assert rcpt["inspection_status_independent"] is True
        dumped = json.dumps({"rcpt": rcpt, "st": st})
        assert "X-Amz-Signature" not in dumped
        assert "deadbeefcafebabe" not in dumped


def test_remote_verification_unavailable_vs_head_verified(tmp_path):
    rdir = _make_sample_run(tmp_path)
    with _MockS3Server() as srv:
        srv.state.mode = "unverified_etag_only"
        auth_p = _write_server_auth(tmp_path / "auth.json", srv, include_head=False)
        res = upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)
        assert res["ok"] is True
        assert res["status"] == UploadStatus.UPLOADED_UNVERIFIED.value
        assert res["status_label"] == "Uploaded — Verification Pending"
        assert "ETag is never assumed" in res["receipt"]["remote_verification_note"]

        # With head_url fallback verification enabled on S3, retry/force verifies via HEAD
        srv.state.mode = "head_verified"
        auth_head = _write_server_auth(tmp_path / "auth-head.json", srv, include_head=True)
        res2 = upload_run_evidence(rdir, auth_path=auth_head, force=True, allow_insecure_loopback_for_tests=True)
        assert res2["status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert any(r["method"] == "HEAD" for r in srv.state.requests)


def test_checksum_mismatch_400_and_header_mismatch_and_403_expiry(tmp_path):
    rdir = _make_sample_run(tmp_path)
    with _MockS3Server() as srv:
        # 1. Remote PUT returns mismatched x-amz-checksum-sha256 -> non-retryable failure
        srv.state.mode = "mismatch_put_header"
        auth_p = _write_server_auth(tmp_path / "auth.json", srv)
        sleeps: list[float] = []
        res = upload_run_evidence(
            rdir, auth_path=auth_p, sleep_fn=sleeps.append, max_retries=3, allow_insecure_loopback_for_tests=True
        )
        assert res["ok"] is False
        assert res["status"] == UploadStatus.UPLOAD_FAILED.value
        assert res["state"]["error_category"] == "checksum_mismatch"
        assert sleeps == []  # Non-retryable

        # 2. HTTP 400 BadDigest from S3 -> non-retryable failure
        srv.state.mode = "verified"
        srv.state.queue_response("evidence.zip", 400, "BadDigest", "Content-MD5 or SHA256 mismatch")
        res2 = upload_run_evidence(rdir, auth_path=auth_p, force=True, sleep_fn=sleeps.append, allow_insecure_loopback_for_tests=True)
        assert res2["status"] == UploadStatus.UPLOAD_FAILED.value
        assert res2["state"]["error_category"] == "checksum_mismatch"

        # 3. HTTP 403 ExpiredToken from S3 -> Authorization Expired, zero retries
        srv.state.queue_response("evidence.zip", 403, "AccessDenied", "Request has expired")
        res3 = upload_run_evidence(rdir, auth_path=auth_p, force=True, sleep_fn=sleeps.append, allow_insecure_loopback_for_tests=True)
        assert res3["status"] == UploadStatus.AUTH_EXPIRED.value
        assert res3["status_label"] == "Authorization Expired"
        assert sleeps == []


def test_transient_retry_exponential_backoff_and_interrupted_recovery(tmp_path):
    rdir = _make_sample_run(tmp_path)
    with _MockS3Server() as srv:
        # Queue two transient 503 errors on results.json -> succeeds on 3rd attempt with backoff 1s, 2s
        srv.state.queue_response("results.json", 503, "SlowDown", "Please reduce request rate", count=2)
        auth_p = _write_server_auth(tmp_path / "auth.json", srv)
        sleeps: list[float] = []
        res = upload_run_evidence(
            rdir, auth_path=auth_p, sleep_fn=sleeps.append, base_delay_s=1.0, max_retries=3, allow_insecure_loopback_for_tests=True
        )
        assert res["ok"] is True
        assert sleeps == [1.0, 2.0]

        # Partial upload recovery: reset state, fail after 3 objects, then retry and verify only 4 remaining upload
    rdir2 = _make_sample_run(tmp_path / "partial", service_tag="R760PART", run_id="R760PART_20261205_120000")
    with _MockS3Server() as srv2:
        srv2.state.fail_after_uploads = 3
        auth2 = _write_server_auth(
            tmp_path / "auth2.json", srv2, service_tag="R760PART", run_id="R760PART_20261205_120000"
        )
        res_part = upload_run_evidence(
            rdir2, auth_path=auth2, max_retries=0, allow_insecure_loopback_for_tests=True
        )
        assert res_part["ok"] is False
        assert res_part["status"] == UploadStatus.UPLOAD_FAILED.value
        uploaded_before = [k for k, v in res_part["state"]["objects"].items() if v["status"] == UploadStatus.UPLOADED_VERIFIED.value]
        assert len(uploaded_before) == 3

        # Duplicate/retry run skips the 3 already-verified objects and uploads only remaining 4
        srv2.state.fail_after_uploads = None
        srv2.state.requests.clear()
        res_retry = upload_run_evidence(rdir2, auth_path=auth2, allow_insecure_loopback_for_tests=True)
        assert res_retry["ok"] is True
        assert res_retry["status"] == UploadStatus.UPLOADED_VERIFIED.value
        retried_puts = [r["object"] for r in srv2.state.requests if r["method"] == "PUT"]
        assert len(retried_puts) == 4
        assert set(retried_puts).isdisjoint(set(uploaded_before))


def test_duplicate_upload_skips_reupload_and_preserves_local_evidence_on_failure(tmp_path, monkeypatch):
    rdir = _make_sample_run(tmp_path)
    with _MockS3Server() as srv:
        auth_p = _write_server_auth(tmp_path / "auth.json", srv)
        res1 = upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)
        assert res1["ok"] is True
        srv.state.requests.clear()

        # Re-running without --force skips identical verified objects cleanly
        res2 = upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)
        assert res2["ok"] is True
        assert srv.state.requests == []

    # Simulate DNS failure during upload -> fails cleanly without touching local evidence or results.json
    def _boom_conn(*args: Any, **kwargs: Any) -> Any:
        raise socket.gaierror(-2, "Name or service not known")

    rdir_fail = _make_sample_run(tmp_path / "dnsfail", service_tag="R760DNS", run_id="R760DNS_20261205_120000")
    before_sha = sha256_file(rdir_fail / "results.json")
    monkeypatch.setattr("app.delivery.s3._put_object_stream", _boom_conn)
    with _MockS3Server() as srv:
        auth_dns = _write_server_auth(tmp_path / "auth-dns.json", srv, service_tag="R760DNS", run_id="R760DNS_20261205_120000")
        sleeps: list[float] = []
        res_dns = upload_run_evidence(
            rdir_fail, auth_path=auth_dns, max_retries=2, sleep_fn=sleeps.append, allow_insecure_loopback_for_tests=True
        )
        assert res_dns["ok"] is False
        assert res_dns["status"] == UploadStatus.UPLOAD_FAILED.value
        assert res_dns["state"]["error_category"] == "dns"
        assert sleeps == [1.0, 2.0]
        assert sha256_file(rdir_fail / "results.json") == before_sha
        assert (rdir_fail / "SHA256SUMS").is_file()


def test_upload_blocked_during_active_workload(tmp_path):
    rdir = _make_sample_run(tmp_path, status="running")
    with _MockS3Server() as srv:
        auth_p = _write_server_auth(tmp_path / "auth.json", srv)
        with pytest.raises(UploadBlockedError):
            upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)

    # Even if run-state isn't running, an active worker.lock blocks upload unless post-run hook for same run
    rdir_done = _make_sample_run(tmp_path / "done", service_tag="R760LOCK", run_id="R760LOCK_20261205_120000")
    fd = acquire_worker_lock("OTHER_RUN", tmp_path)
    try:
        with _MockS3Server() as srv:
            auth_l = _write_server_auth(tmp_path / "auth-lock.json", srv, service_tag="R760LOCK", run_id="R760LOCK_20261205_120000")
            with pytest.raises(UploadBlockedError):
                upload_run_evidence(rdir_done, auth_path=auth_l, allow_insecure_loopback_for_tests=True)
    finally:
        release_worker_lock(fd)


@pytest.mark.parametrize("scenario", ["completed_pass", "completed_fail", "safety_abort", "operator_stop"])
def test_automatic_upload_after_completed_failed_abort_or_stop(tmp_path, monkeypatch, scenario):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))

    fake_inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "AUTO760", "uuid": "u-auto"},
        "cpu": {"model_name": "Xeon", "sockets": 1, "physical_cores": 8, "logical_cpus": 8, "numa_nodes": {"0": "0-7"}},
        "memory": {"total_installed_bytes": 64 * 1024**3},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-auto",
    }
    monkeypatch.setattr("app.execution.manager.discover_hardware", lambda *a, **k: fake_inv)

    with _MockS3Server() as srv:
        run_id = f"AUTO760_{scenario}"
        auth_p = _write_server_auth(
            tmp_path / f"auth-{scenario}.json",
            srv,
            project_id="proj-auto",
            service_tag="AUTO760",
            run_id=run_id,
        )

        # Allow loopback only inside test auto-upload call
        real_upload = upload_run_evidence

        def _test_upload(*a: Any, **kw: Any) -> dict[str, Any]:
            kw["allow_insecure_loopback_for_tests"] = True
            return real_upload(*a, **kw)

        monkeypatch.setattr("app.delivery.s3.upload_run_evidence", _test_upload)

        rcfg = {
            "evidence_destination": "local_and_s3",
            "project_id": "proj-auto",
            "upload_auth_path": str(auth_p),
            "auto_upload": True,
            "authorized_run_id": run_id,
        }
        rdir, _, _, _ = create_run_workspace("quick", selected_tests=["cpu_spec_verify"], run_config=rcfg, inventory=fake_inv)

        if scenario == "completed_fail":
            monkeypatch.setattr(
                "app.execution.engine.evaluate_test_acceptance",
                lambda *a, **k: (AcceptanceStatus.FAIL, ["Simulated hardware fail"]),
            )
        elif scenario == "safety_abort":
            from app.models import CommandPlan, SafetyAbortError
            from app.modules import REGISTRY

            def _abort_spec(*a: Any, **k: Any) -> dict[str, Any]:
                raise SafetyAbortError("Simulated thermal abort")

            monkeypatch.setattr(REGISTRY["cpu_spec_verify"], "build_plan", lambda *a, **k: CommandPlan(internal_fn=_abort_spec))
        elif scenario == "operator_stop":
            from app.models import CommandPlan, RunInterruptedError
            from app.modules import REGISTRY

            def _stop_spec(*a: Any, **k: Any) -> dict[str, Any]:
                (rdir / "stop.request").write_text("stop\n")
                raise RunInterruptedError("Stopped by engineer.")

            monkeypatch.setattr(REGISTRY["cpu_spec_verify"], "build_plan", lambda *a, **k: CommandPlan(internal_fn=_stop_spec))

        final_st = run_worker_sync(rdir)
        rcpt = read_upload_receipt(rdir)
        assert rcpt is not None
        assert rcpt["delivery_status"] == UploadStatus.UPLOADED_VERIFIED.value
        # Hardware inspection status preserved independently of successful upload
        if scenario == "safety_abort":
            assert final_st.status == "aborted"
        elif scenario == "operator_stop":
            assert final_st.status == "stopped"
        elif scenario == "completed_fail":
            assert final_st.status == "completed"
            assert final_st.results["cpu_spec_verify"].acceptance_status == AcceptanceStatus.FAIL
        else:
            assert final_st.status == "completed"


def test_cli_upload_configure_validate_status_receipt_and_export(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))
    rdir = _make_sample_run(tmp_path / "results")

    doc = generate_upload_auth_document(
        region="us-east-1",
        bucket="priv-r760-evidence",
        project_id="dell-r760-batch1",
        service_tag="R760TAG01",
        run_id="R760TAG01_20261205_120000",
        signer="stdlib",
        access_key="AKIAIOSFODNN7EXAMPLE",
        secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        expires_in=3600,
    )
    auth_p = write_upload_auth_file(tmp_path / "cli-auth.json", doc)

    assert cli_main([
        "upload", "--configure", "--destination", "local_and_s3",
        "--project-id", "dell-r760-batch1", "--auth", str(auth_p), "--auto-upload", "on", "--json",
    ]) == 0
    cfg_out = json.loads(capsys.readouterr().out)
    assert cfg_out["destination"] == "local_and_s3" and cfg_out["auto_upload"] is True

    assert cli_main(["upload", "--validate-config", "--run-dir", str(rdir), "--json"]) == 0
    val_out = json.loads(capsys.readouterr().out)
    assert val_out["valid"] is True
    assert "wJalrXUtnFEMI" not in json.dumps(val_out)

    # Check status before upload (Local Only)
    assert cli_main(["upload", "--status", "--run-dir", str(rdir), "--json"]) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["status"] == "local_only"


def test_admin_script_checksum_pinning_mismatch_and_optional_boto3(tmp_path, monkeypatch):
    import subprocess
    import sys

    rdir = _make_sample_run(tmp_path / "pin", service_tag="PIN760", run_id="PIN760_20261205_120000")
    # Build evidence.zip cleanly before signing
    export_run_archive(rdir, out_dir=rdir.parent, regenerate_reports=False, zip_filename=f"ServerFAT_PIN760_{rdir.name}.zip")
    out_auth = tmp_path / "pinned-auth.json"
    env = dict(os.environ, AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE", AWS_SECRET_ACCESS_KEY="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    proc = subprocess.run(
        [
            sys.executable,
            str(config.toolkit_dir() / "scripts" / "generate_s3_upload_auth.py"),
            "--region", "us-east-1",
            "--bucket", "priv-r760-evidence",
            "--project-id", "proj-pin",
            "--service-tag", "PIN760",
            "--run-id", "PIN760_20261205_120000",
            "--checksums-from-dir", str(rdir),
            "--sign-checksums",
            "--signer", "stdlib",
            "--out", str(out_auth),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "chmod 600" in proc.stdout
    assert (out_auth.stat().st_mode & 0o777) == 0o600
    val = load_and_validate_upload_auth(out_auth, expected_project_id="proj-pin", expected_service_tag="PIN760", expected_run_id="PIN760_20261205_120000")
    assert val.valid and val.config is not None
    assert "x-amz-checksum-sha256" in val.config.objects["results.json"].required_headers

    # Local tampering after pinning triggers checksum_mismatch cleanly
    pinned_doc = json.loads(out_auth.read_text())
    pinned_doc["objects"]["results.json"]["expected_sha256_base64"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    pinned_doc["objects"]["results.json"]["required_headers"]["x-amz-checksum-sha256"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    tampered_p = write_upload_auth_file(tmp_path / "pinned-mismatch.json", pinned_doc)
    with _MockS3Server() as srv:
        # Redirect put_url to loopback with identical key/headers to test local digest gate before upload
        pdoc = json.loads(tampered_p.read_text())
        for name, ent in pdoc["objects"].items():
            ent["put_url"] = srv.url_for(ent["key"])
        tampered_loop = write_upload_auth_file(tmp_path / "pinned-loop.json", pdoc)
        res_mis = upload_run_evidence(rdir, auth_path=tampered_loop, allow_insecure_loopback_for_tests=True)
        assert res_mis["ok"] is False
        assert res_mis["state"]["error_category"] == "checksum_mismatch"


def test_boto3_signer_helper_and_optional_live_parity():
    from app.delivery.auth_gen import presign_s3_url_boto3

    calls: list[tuple[str, dict[str, Any], int]] = []

    class _FakeClient:
        def generate_presigned_url(self, *, ClientMethod: str, Params: dict[str, Any], ExpiresIn: int) -> str:
            calls.append((ClientMethod, Params, ExpiresIn))
            return f"https://{Params['Bucket']}.s3.amazonaws.com/{Params['Key']}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=deadbeef"

    url = presign_s3_url_boto3(
        client=_FakeClient(),
        operation="put_object",
        params={"Bucket": "priv-r760-evidence", "Key": "projects/p/servers/s/runs/r/results.json"},
        expires_in=3600,
    )
    assert calls[0][0] == "put_object" and "X-Amz-Signature=" in url

    try:
        import boto3  # noqa: F401
        doc = generate_upload_auth_document(
            region="us-east-1",
            bucket="priv-r760-evidence",
            project_id="proj-boto",
            service_tag="BOTO760",
            run_id="BOTO760_20261205_120000",
            signer="boto3",
            access_key="AKIAIOSFODNN7EXAMPLE",
            secret_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            expires_in=3600,
        )
        assert "X-Amz-Signature=" in doc["objects"]["results.json"]["put_url"]
    except ImportError:
        pass


def test_interrupted_upload_keyboard_interrupt_and_cli_e2e_retry_receipt(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))
    rdir = _make_sample_run(tmp_path / "results", service_tag="INT760", run_id="INT760_20261205_120000")

    from app.delivery import s3 as s3_mod
    real_put = s3_mod._put_object_stream
    calls = {"n": 0}

    def _interrupt_on_second(*args: Any, **kwargs: Any) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 2:
            raise KeyboardInterrupt("Simulated operator Ctrl-C")
        return real_put(*args, **kwargs)

    with _MockS3Server() as srv:
        auth_p = _write_server_auth(
            tmp_path / "int-auth.json",
            srv,
            project_id="proj-int",
            service_tag="INT760",
            run_id="INT760_20261205_120000",
        )
        monkeypatch.setattr(s3_mod, "_put_object_stream", _interrupt_on_second)
        with pytest.raises(KeyboardInterrupt):
            upload_run_evidence(rdir, auth_path=auth_p, allow_insecure_loopback_for_tests=True)

        st_int = read_upload_state(rdir)
        assert st_int is not None
        assert st_int["interrupted"] is True
        assert st_int["status"] == UploadStatus.UPLOAD_FAILED.value
        done_objs = [k for k, v in st_int["objects"].items() if v["status"] == UploadStatus.UPLOADED_VERIFIED.value]
        assert len(done_objs) == 1

        # Restore normal streaming and invoke CLI upload --retry / --receipt / export --upload / run --plan-only
        monkeypatch.setattr(s3_mod, "_put_object_stream", real_put)
        real_upload = s3_mod.upload_run_evidence

        def _loop_upload(*a: Any, **kw: Any) -> dict[str, Any]:
            kw["allow_insecure_loopback_for_tests"] = True
            return real_upload(*a, **kw)

        monkeypatch.setattr("app.main.upload_run_evidence", _loop_upload)
        srv.state.requests.clear()
        assert cli_main(["upload", "--run-dir", str(rdir), "--auth", str(auth_p), "--retry", "--json"]) == 0
        retry_out = json.loads(capsys.readouterr().out)
        assert retry_out["ok"] is True
        assert retry_out["status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert len([r for r in srv.state.requests if r["method"] == "PUT"]) == 6  # Skipped the 1 completed object

        assert cli_main(["upload", "--run-dir", str(rdir), "--receipt"]) == 0
        rcpt_out = json.loads(capsys.readouterr().out)
        assert rcpt_out["delivery_status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert "deadbeefcafebabe" not in json.dumps(rcpt_out)

        assert cli_main(["export", "--run-dir", str(rdir), "--upload", "--auth", str(auth_p)]) == 0
        exp_txt = capsys.readouterr().out
        assert "Uploaded — Verified" in exp_txt

        assert cli_main([
            "run", "--profile", "quick", "--tests", "cpu_spec_verify",
            "--evidence-destination", "local_and_s3", "--project-id", "proj-int", "--plan-only",
        ]) == 0
        plan_txt = capsys.readouterr().out
        assert "Evidence Delivery: local_and_s3 | Project=proj-int" in plan_txt
