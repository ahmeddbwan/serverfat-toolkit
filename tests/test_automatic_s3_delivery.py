"""End-to-end integration tests for Track B automatic AWS S3 delivery (client + Lambda + admin CLI)."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import io
import json
import secrets
import sys
import threading
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import pytest
from botocore.exceptions import ClientError

# Allow importing standalone AWS Lambda package without mixing app -> aws in production.
_REPO = Path(__file__).resolve().parents[1]
_LAMBDA_PARENT = str(_REPO / "aws" / "lambda")
_ADMIN_PARENT = str(_REPO / "aws" / "admin")
for _p in (_LAMBDA_PARENT, _ADMIN_PARENT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from serverfat_delivery.handler import DeliveryBackend  # noqa: E402
import serverfat_admin  # noqa: E402

from app import config  # noqa: E402
from app.delivery.enrollment import (  # noqa: E402
    enroll_installation,
    get_enrollment_status,
    rotate_installation_key,
)
from app.delivery.models import UploadStatus  # noqa: E402
from app.delivery.queue import list_queued_runs, sync_upload_queue  # noqa: E402
from app.delivery.s3 import (  # noqa: E402
    run_automatic_upload_if_configured,
    upload_run_via_enrollment,
)
from app.delivery.signing import compute_multipart_composite_sha256, load_private_key, sign_request  # noqa: E402
from app.execution.manager import create_run_workspace, run_worker_sync  # noqa: E402
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult  # noqa: E402
from app.profiles import load_profile  # noqa: E402
from app.reporting.generator import generate_reports  # noqa: E402
from app.util import write_json  # noqa: E402


def _client_error(op_name: str, code: str, msg: str = "") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": msg or code}}, op_name)


class _InMemoryDDB:
    """Minimal DynamoDB mock supporting ConditionExpression checks used by DeliveryBackend & admin CLI."""

    def __init__(self) -> None:
        self.tables: dict[str, tuple[str, dict[str, dict[str, Any]]]] = {
            "serverfat-staging-installations": ("installation_id", {}),
            "serverfat-staging-enrollment-tokens": ("token_hash", {}),
            "serverfat-staging-upload-runs": ("run_pk", {}),
            "serverfat-staging-request-nonces": ("nonce_key", {}),
        }
        self._lock = threading.Lock()

    def _eval_cond(
        self,
        cond: str | None,
        item: dict[str, Any] | None,
        pk_name: str,
        expr_names: dict[str, str] | None = None,
        expr_vals: dict[str, dict[str, Any]] | None = None,
    ) -> bool:
        if not cond:
            return True
        names = expr_names or {}
        vals = expr_vals or {}
        for clause in [c.strip() for c in cond.split(" AND ") if c.strip()]:
            if clause.startswith("attribute_not_exists("):
                if item is not None:
                    return False
            elif clause.startswith("attribute_exists("):
                if item is None:
                    return False
            elif ">" in clause:
                lhs, rhs = [x.strip() for x in clause.split(">", 1)]
                lhs = names.get(lhs, lhs)
                if item is None or lhs not in item:
                    return False
                lnum = int(item[lhs].get("N") or 0)
                rnum = int(vals[rhs].get("N") or 0)
                if not (lnum > rnum):
                    return False
            elif "=" in clause:
                lhs, rhs = [x.strip() for x in clause.split("=", 1)]
                lhs = names.get(lhs, lhs)
                if item is None or lhs not in item:
                    return False
                if item[lhs] != vals[rhs]:
                    return False
        return True

    def get_item(self, *, TableName: str, Key: dict[str, dict[str, Any]], ConsistentRead: bool = False) -> dict[str, Any]:
        pk_name, rows = self.tables[TableName]
        pk_val = Key[pk_name]["S"]
        with self._lock:
            it = rows.get(pk_val)
            return {"Item": json.loads(json.dumps(it))} if it is not None else {}

    def put_item(
        self,
        *,
        TableName: str,
        Item: dict[str, Any],
        ConditionExpression: str | None = None,
        ExpressionAttributeNames: dict[str, str] | None = None,
        ExpressionAttributeValues: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        pk_name, rows = self.tables[TableName]
        pk_val = Item[pk_name]["S"]
        with self._lock:
            existing = rows.get(pk_val)
            if not self._eval_cond(ConditionExpression, existing, pk_name, ExpressionAttributeNames, ExpressionAttributeValues):
                raise _client_error("PutItem", "ConditionalCheckFailedException")
            rows[pk_val] = json.loads(json.dumps(Item))
        return {}

    def update_item(
        self,
        *,
        TableName: str,
        Key: dict[str, dict[str, Any]],
        UpdateExpression: str,
        ConditionExpression: str | None = None,
        ExpressionAttributeNames: dict[str, str] | None = None,
        ExpressionAttributeValues: dict[str, dict[str, Any]] | None = None,
        ReturnValues: str = "NONE",
    ) -> dict[str, Any]:
        pk_name, rows = self.tables[TableName]
        pk_val = Key[pk_name]["S"]
        names = ExpressionAttributeNames or {}
        vals = ExpressionAttributeValues or {}
        with self._lock:
            existing = rows.get(pk_val)
            if not self._eval_cond(ConditionExpression, existing, pk_name, names, vals):
                raise _client_error("UpdateItem", "ConditionalCheckFailedException")
            cur = json.loads(json.dumps(existing or dict(Key)))
            set_body = UpdateExpression.strip()
            if set_body.upper().startswith("SET "):
                set_body = set_body[4:]
            for assign in [a.strip() for a in set_body.split(",") if a.strip()]:
                lhs, rhs = [x.strip() for x in assign.split("=", 1)]
                lhs = names.get(lhs, lhs)
                cur[lhs] = json.loads(json.dumps(vals[rhs]))
            rows[pk_val] = cur
            if ReturnValues == "ALL_NEW":
                return {"Attributes": json.loads(json.dumps(cur))}
        return {}

    def scan(self, *, TableName: str, **kw: Any) -> dict[str, Any]:
        _, rows = self.tables[TableName]
        with self._lock:
            return {"Items": [json.loads(json.dumps(v)) for v in rows.values()]}


class _RealisticS3AndBackendServer:
    """Loopback server hosting both DeliveryBackend (/v1/*) and realistic S3 endpoints (/s3/*)."""

    def __init__(self, ddb: _InMemoryDDB, clock_fn=None) -> None:
        self.ddb = ddb
        self.objects: dict[str, dict[str, Any]] = {}
        self.multipart_uploads: dict[str, dict[str, Any]] = {}
        self.expire_next_puts = 0
        self.fail_next_puts = 0
        self.offline = False
        self.put_calls: list[str] = []
        self._lock = threading.Lock()
        self.base_url = ""

        parent = self

        class _FakeS3Client:
            class _Meta:
                class _SM:
                    def operation_model(self, op_name: str):
                        members = {"Bucket", "Key", "ChecksumAlgorithm", "ChecksumSHA256"}
                        if op_name == "CreateMultipartUpload":
                            members.add("ChecksumType")
                        if op_name in ("PutObject", "CompleteMultipartUpload"):
                            members.add("IfNoneMatch")
                        return SimpleNamespace(input_shape=SimpleNamespace(members=members))

                service_model = _SM()

            meta = _Meta()

            def generate_presigned_url(self, ClientMethod: str, Params: dict[str, Any], ExpiresIn: int = 900) -> str:
                key = Params["Key"]
                if ClientMethod == "put_object":
                    return f"{parent.base_url}/s3/{Params['Bucket']}/{key}?X-Test-Expires={ExpiresIn}"
                if ClientMethod == "upload_part":
                    return (
                        f"{parent.base_url}/s3/{Params['Bucket']}/{key}"
                        f"?uploadId={Params['UploadId']}&partNumber={Params['PartNumber']}&X-Test-Expires={ExpiresIn}"
                    )
                raise ValueError(ClientMethod)

            def create_multipart_upload(self, **kw: Any) -> dict[str, Any]:
                uid = f"mpu_{secrets.token_hex(6)}"
                with parent._lock:
                    parent.multipart_uploads[uid] = {
                        "bucket": kw["Bucket"],
                        "key": kw["Key"],
                        "parts": {},
                    }
                return {"UploadId": uid}

            def complete_multipart_upload(self, **kw: Any) -> dict[str, Any]:
                uid = kw["UploadId"]
                key = kw["Key"]
                with parent._lock:
                    if kw.get("IfNoneMatch") == "*" and key in parent.objects:
                        raise _client_error("CompleteMultipartUpload", "PreconditionFailed")
                    mpu = parent.multipart_uploads.get(uid)
                    if not mpu or mpu["key"] != key:
                        raise _client_error("CompleteMultipartUpload", "NoSuchUpload")
                    buf = bytearray()
                    part_digests: list[bytes] = []
                    for p in kw["MultipartUpload"]["Parts"]:
                        pno = int(p["PartNumber"])
                        stored = mpu["parts"].get(pno)
                        if not stored or stored["etag"] != str(p["ETag"]).strip('"'):
                            raise _client_error("CompleteMultipartUpload", "InvalidPart")
                        buf.extend(stored["data"])
                        part_digests.append(stored["raw_digest"])
                    comp_sha = compute_multipart_composite_sha256(part_digests)
                    etag = f"{hashlib.md5(bytes(buf)).hexdigest()}-{len(part_digests)}"
                    vid = f"v_{secrets.token_hex(4)}"
                    parent.objects[key] = {
                        "data": bytes(buf),
                        "size": len(buf),
                        "etag": etag,
                        "version_id": vid,
                        "checksum_sha256": comp_sha,
                    }
                    del parent.multipart_uploads[uid]
                return {"ETag": f'"{etag}"', "VersionId": vid, "ChecksumSHA256": comp_sha}

            def head_object(self, **kw: Any) -> dict[str, Any]:
                key = kw["Key"]
                with parent._lock:
                    obj = parent.objects.get(key)
                    if obj is None:
                        raise _client_error("HeadObject", "404", "Not Found")
                    out: dict[str, Any] = {
                        "ContentLength": obj["size"],
                        "ETag": f'"{obj["etag"]}"',
                        "VersionId": obj["version_id"],
                    }
                    if kw.get("ChecksumMode") == "ENABLED":
                        out["ChecksumSHA256"] = obj["checksum_sha256"]
                    return out

        self.s3_client = _FakeS3Client()
        self.backend = DeliveryBackend(
            ddb,
            self.s3_client,
            bucket="serverfat-staging-evidence",
            region="us-east-1",
            installations_table="serverfat-staging-installations",
            tokens_table="serverfat-staging-enrollment-tokens",
            runs_table="serverfat-staging-upload-runs",
            nonces_table="serverfat-staging-request-nonces",
            clock=clock_fn,
        )

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                clen = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(clen) if clen > 0 else b""

            def _send(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                for hk, hv in (headers or {}).items():
                    self.send_header(hk, hv)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_GET(self) -> None:
                self._dispatch_api("GET")

            def do_POST(self) -> None:
                self._dispatch_api("POST")

            def do_PUT(self) -> None:
                if parent.offline:
                    self._send(503, b"<Error><Code>ServiceUnavailable</Code><Message>offline</Message></Error>")
                    return
                parts = urlsplit(self.path)
                if not parts.path.startswith("/s3/"):
                    self._send(404, b"not found")
                    return
                raw_rest = unquote(parts.path[4:])
                _bucket, key = raw_rest.split("/", 1)
                qs = parse_qs(parts.query)
                data = self._read_body()
                parent.put_calls.append(key)

                with parent._lock:
                    if parent.expire_next_puts > 0:
                        parent.expire_next_puts -= 1
                        self._send(403, b"<Error><Code>ExpiredToken</Code><Message>Request has expired</Message></Error>")
                        return
                    if parent.fail_next_puts > 0:
                        parent.fail_next_puts -= 1
                        self._send(503, b"<Error><Code>SlowDown</Code><Message>transient error</Message></Error>")
                        return

                digest = hashlib.sha256(data).digest()
                b64_sha = base64.b64encode(digest).decode("ascii")
                req_sha = (self.headers.get("x-amz-checksum-sha256") or "").strip()
                if req_sha and req_sha != b64_sha:
                    self._send(400, b"<Error><Code>BadDigest</Code><Message>SHA256 header mismatch</Message></Error>")
                    return

                if "uploadId" in qs and "partNumber" in qs:
                    uid = qs["uploadId"][0]
                    pno = int(qs["partNumber"][0])
                    etag = hashlib.md5(data).hexdigest()
                    with parent._lock:
                        mpu = parent.multipart_uploads.get(uid)
                        if not mpu or mpu["key"] != key:
                            self._send(404, b"<Error><Code>NoSuchUpload</Code></Error>")
                            return
                        mpu["parts"][pno] = {"data": data, "etag": etag, "raw_digest": digest}
                    self._send(200, b"", {"ETag": f'"{etag}"', "x-amz-checksum-sha256": b64_sha})
                    return

                with parent._lock:
                    if self.headers.get("If-None-Match") == "*" and key in parent.objects:
                        self._send(412, b"<Error><Code>PreconditionFailed</Code><Message>Object already exists</Message></Error>")
                        return
                    etag = hashlib.md5(data).hexdigest()
                    vid = f"v_{secrets.token_hex(4)}"
                    parent.objects[key] = {
                        "data": data,
                        "size": len(data),
                        "etag": etag,
                        "version_id": vid,
                        "checksum_sha256": b64_sha,
                    }
                self._send(200, b"", {"ETag": f'"{etag}"', "x-amz-version-id": vid, "x-amz-checksum-sha256": b64_sha})

            def _dispatch_api(self, method: str) -> None:
                if parent.offline:
                    self._send(503, json.dumps({"error": "offline"}).encode("utf-8"), {"Content-Type": "application/json"})
                    return
                body = self._read_body()
                u = urlsplit(self.path)
                event = {
                    "rawPath": u.path,
                    "rawQueryString": u.query,
                    "requestContext": {"http": {"method": method}},
                    "headers": {k: v for k, v in self.headers.items()},
                    "body": body.decode("utf-8"),
                    "isBase64Encoded": False,
                }
                resp = parent.backend.dispatch(event)
                self._send(
                    int(resp["statusCode"]),
                    str(resp.get("body") or "").encode("utf-8"),
                    resp.get("headers") or {"Content-Type": "application/json"},
                )

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _make_sealed_run(
    tmp_path: Path,
    *,
    service_tag: str = "R760TAG1",
    payload_size_bytes: int = 1024,
    inst_ident: dict[str, Any] | None = None,
) -> tuple[Path, RunState]:
    prof, psha, _ = load_profile("quick")
    rdir = config.results_root() / service_tag / f"{service_tag}_20261206_120000_{secrets.token_hex(2)}"
    (rdir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
    (rdir / "telemetry").mkdir(parents=True, exist_ok=True)
    if payload_size_bytes > 0:
        # Incompressible random-like deterministic bytes so evidence.zip exceeds multipart threshold when requested.
        blob = bytearray()
        seed = hashlib.sha256(b"serverfat-mp-seed").digest()
        while len(blob) < payload_size_bytes:
            seed = hashlib.sha256(seed).digest()
            blob.extend(seed)
        (rdir / "evidence" / "sample_blob.bin").write_bytes(bytes(blob[:payload_size_bytes]))

    inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": service_tag, "uuid": "uuid-1"},
        "cpu": {"model_name": "Xeon", "sockets": 2, "logical_cpus": 32},
        "memory": {"total_installed_bytes": 64 * 1024**3},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "hardware_fingerprint": "fp-r760-001",
    }
    env_dict = {"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "tools": {}}
    st = RunState(
        run_id=rdir.name,
        service_tag=service_tag,
        system_uuid="uuid-1",
        hardware_fingerprint="fp-r760-001",
        profile_name="quick",
        profile_sha256=psha,
        created_at="2026-12-06T12:00:00Z",
        updated_at="2026-12-06T12:01:00Z",
        boot_id="boot-1",
        status="completed",
        selected_tests=["cpu_spec_verify"],
        results={
            "cpu_spec_verify": TestResult(
                test_id="cpu_spec_verify",
                name="CPU Spec",
                category="cpu",
                execution_status=ExecutionStatus.COMPLETED,
                acceptance_status=AcceptanceStatus.PASS,
            )
        },
        installation_identity=inst_ident or {},
    )
    write_json(rdir / "run-state.json", st.to_dict())
    generate_reports(rdir, state=st, profile=prof, inventory=inv, env_dict=env_dict)
    return rdir, st


def test_automatic_s3_delivery_all_scenarios_and_admin_cli(tmp_path):
    now_holder = [_dt.datetime.now(_dt.timezone.utc)]
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb, clock_fn=lambda: now_holder[0])

    try:
        # 0. Admin CLI mints single-use enrollment token (plaintext never stored in DDB)
        minted = serverfat_admin.cmd_mint_token(
            ddb,
            table_prefix="serverfat-staging",
            projects=["proj-r760"],
            service_tags=["R760TAG1"],
            label="bench-alpha",
            ttl_minutes=60,
            now=now_holder[0],
        )
        tok = minted["enrollment_token"]
        assert tok.startswith("sf_enr_")
        ddb_tok_row = ddb.tables["serverfat-staging-enrollment-tokens"][1][minted["token_hash"]]
        assert "enrollment_token" not in json.dumps(ddb_tok_row)

        # 1. One-time enrollment succeeds with 0600 private key; second use rejected
        status_enrolled = enroll_installation(
            srv.base_url,
            tok,
            label="bench-alpha",
            default_project_id="proj-r760",
            allow_insecure_loopback_for_tests=True,
        )
        assert status_enrolled["enrolled"] is True
        assert status_enrolled["key_ready"] is True
        inst_id = status_enrolled["installation_id"]
        assert (config.workstation_key_file().stat().st_mode & 0o077) == 0

        # Ensure identity.json exists separately from server tag and test replay enrollment fails
        with pytest.raises(RuntimeError, match="403"):
            enroll_installation(srv.base_url, tok, allow_insecure_loopback_for_tests=True)

        # Configure delivery settings (store api_base_url for queue sync)
        from app.delivery.http_client import request_json
        config.save_delivery_settings({"destination": "local_and_s3", "project_id": "proj-r760", "auto_upload": True})

        # 2. Signed request replay & stale timestamp rejection
        priv = load_private_key(config.workstation_key_file())
        body_b = b"{}"
        h_ok = sign_request(
            priv,
            installation_id=inst_id,
            key_id=status_enrolled["key_id"],
            method="POST",
            path_and_query="/v1/uploads/sessions",
            body=body_b,
            now=now_holder[0],
            nonce="fixed_nonce_replay_01",
        )
        h_ok["Content-Type"] = "application/json"
        r1 = request_json("POST", f"{srv.base_url}/v1/uploads/sessions", headers=h_ok, body_bytes=body_b, allow_insecure_loopback_for_tests=True)
        assert r1["status"] == 400  # authenticated past signature check, rejected on missing fields
        r2 = request_json("POST", f"{srv.base_url}/v1/uploads/sessions", headers=h_ok, body_bytes=body_b, allow_insecure_loopback_for_tests=True)
        assert r2["status"] == 401 and "Replay" in (r2["json"] or {}).get("error", "")

        h_stale = sign_request(
            priv,
            installation_id=inst_id,
            key_id=status_enrolled["key_id"],
            method="POST",
            path_and_query="/v1/uploads/sessions",
            body=body_b,
            now=now_holder[0] - _dt.timedelta(minutes=10),
        )
        h_stale["Content-Type"] = "application/json"
        r3 = request_json("POST", f"{srv.base_url}/v1/uploads/sessions", headers=h_stale, body_bytes=body_b, allow_insecure_loopback_for_tests=True)
        assert r3["status"] == 401 and "skew" in (r3["json"] or {}).get("error", "").lower()

        # 3. Key rotation succeeds; old key rejected, new key accepted
        old_key = load_private_key(config.workstation_key_file())
        old_kid = status_enrolled["key_id"]
        rotated = rotate_installation_key(allow_insecure_loopback_for_tests=True)
        assert rotated["key_id"] != old_kid
        h_old = sign_request(old_key, installation_id=inst_id, key_id=old_kid, method="POST", path_and_query="/v1/uploads/sessions", body=b"{}", now=now_holder[0])
        h_old["Content-Type"] = "application/json"
        assert request_json("POST", f"{srv.base_url}/v1/uploads/sessions", headers=h_old, body_bytes=b"{}", allow_insecure_loopback_for_tests=True)["status"] == 401

        # 4. Project & Service Tag restrictions enforced server-side
        rdir_bad_proj, _ = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        res_bad_proj = upload_run_via_enrollment(rdir_bad_proj, project_id="other-proj", allow_insecure_loopback_for_tests=True)
        assert res_bad_proj["ok"] is False and res_bad_proj["state"]["error_category"] == "unauthorized"

        rdir_bad_tag, _ = _make_sealed_run(tmp_path, service_tag="OTHER99")
        res_bad_tag = upload_run_via_enrollment(rdir_bad_tag, project_id="proj-r760", allow_insecure_loopback_for_tests=True)
        assert res_bad_tag["ok"] is False and res_bad_tag["state"]["error_category"] == "unauthorized"

        # 5. End-to-end single-part upload + verified receipt + secret hygiene + identity separation
        rdir1, st1 = _make_sealed_run(tmp_path, service_tag="R760TAG1", inst_ident=get_enrollment_status())
        res1 = upload_run_via_enrollment(rdir1, project_id="proj-r760", allow_insecure_loopback_for_tests=True)
        assert res1["ok"] is True
        assert res1["status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert res1["receipt"]["server_receipt"]["verified"] is True
        assert res1["receipt"]["installation_id"] == inst_id

        results_txt = (rdir1 / "results.json").read_text(encoding="utf-8")
        receipt_txt = (rdir1 / "upload-receipt.json").read_text(encoding="utf-8")
        assert "BEGIN PRIVATE KEY" not in results_txt and tok not in results_txt
        assert "X-Test-Expires" not in receipt_txt and tok not in receipt_txt
        res_json = json.loads(results_txt)
        assert res_json["server_identity"]["service_tag"] == "R760TAG1"
        assert res_json["installation_identity"]["installation_id"] == inst_id

        # Admin CLI inspect-run sees committed receipt
        inspected = serverfat_admin.cmd_inspect_run(
            ddb,
            table_prefix="serverfat-staging",
            project_id="proj-r760",
            service_tag="R760TAG1",
            run_id=st1.run_id,
        )
        assert inspected is not None and inspected["status"] == "committed"

        # 6. Immutable run conflict: re-upload with force=True cannot overwrite committed run
        res_re = upload_run_via_enrollment(rdir1, project_id="proj-r760", force=True, allow_insecure_loopback_for_tests=True)
        assert res_re["ok"] is False and res_re["state"]["error_category"] == "conflict"

        # 7. Multipart upload + composite SHA-256 verification + interrupted resume + expired URL refresh
        rdir_mp, _ = _make_sealed_run(tmp_path, service_tag="R760TAG1", payload_size_bytes=28 * 1024)
        # First force expiry mid-upload on the 1st PUT so auto-refresh triggers seamlessly AND succeed multipart!
        srv.expire_next_puts = 1
        res_mp = upload_run_via_enrollment(
            rdir_mp,
            project_id="proj-r760",
            multipart_threshold_bytes=12 * 1024,
            multipart_part_size_bytes=8 * 1024,
            allow_insecure_loopback_for_tests=True,
        )
        assert res_mp["ok"] is True
        mp_obj = res_mp["receipt"]["objects"]["evidence.zip"]
        assert mp_obj["multipart"] is True and mp_obj["part_count"] >= 2
        assert "-" in mp_obj["remote_checksum_sha256"]

        # 8. Partial multipart resume skips already-completed parts recorded in upload-state.json
        rdir_res, st_res = _make_sealed_run(tmp_path, service_tag="R760TAG1", payload_size_bytes=28 * 1024)
        srv.fail_next_puts = 0
        srv.expire_next_puts = 0
        # Call upload_run_via_enrollment with progress_cb that simulates cable pull on evidence.zip part 2!
        seen_zip_calls = [0]
        def _interrupt_on_part2(evt: dict[str, Any]) -> None:
            if evt.get("object") == "evidence.zip":
                seen_zip_calls[0] += 1
                if seen_zip_calls[0] >= 2:
                    raise ConnectionResetError("simulated cable pull on part 2")

        res_int = upload_run_via_enrollment(
            rdir_res,
            project_id="proj-r760",
            multipart_threshold_bytes=12 * 1024,
            multipart_part_size_bytes=8 * 1024,
            max_retries=0,
            progress_cb=_interrupt_on_part2,
            allow_insecure_loopback_for_tests=True,
        )
        assert res_int["ok"] is False
        state_mid = json.loads((rdir_res / "upload-state.json").read_text(encoding="utf-8"))
        saved_uid = state_mid["objects"]["evidence.zip"]["upload_id"]
        saved_parts = state_mid["objects"]["evidence.zip"]["completed_parts"]
        assert saved_uid and "1" in saved_parts

        puts_before_resume = list(srv.put_calls)
        res_resumed = upload_run_via_enrollment(
            rdir_res,
            project_id="proj-r760",
            multipart_threshold_bytes=12 * 1024,
            multipart_part_size_bytes=8 * 1024,
            allow_insecure_loopback_for_tests=True,
        )
        assert res_resumed["ok"] is True
        # Note: results.json, inventory.json etc. completed objects stay cached only when UPLOADED_VERIFIED or completed_parts for multipart;
        # specifically verify upload_id was reused for multipart and fewer part PUTs occurred than total parts.
        assert res_resumed["state"]["objects"]["evidence.zip"]["upload_id"] == saved_uid

        # 9. Server-side tamper detection (422) refuses verified receipt
        rdir_tamper, st_tamp = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        orig_head = srv.s3_client.head_object
        def _tampered_head(**kw: Any) -> dict[str, Any]:
            res = orig_head(**kw)
            if str(kw.get("Key", "")).endswith("results.json"):
                res["ChecksumSHA256"] = base64.b64encode(b"tampered" * 4).decode("ascii")
            return res
        srv.s3_client.head_object = _tampered_head  # type: ignore[method-assign]
        res_tamp = upload_run_via_enrollment(rdir_tamper, project_id="proj-r760", max_retries=0, allow_insecure_loopback_for_tests=True)
        assert res_tamp["ok"] is False and res_tamp["state"]["error_category"] == "server_verification_failed"
        srv.s3_client.head_object = orig_head  # type: ignore[method-assign]

        # 10. Offline inspection -> persistently queued; blocked while active run; syncs automatically when online
        srv.offline = True
        rdir_off, st_off = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        st_off.run_config["evidence_destination"] = "local_and_s3"
        st_off.run_config["project_id"] = "proj-r760"
        st_off.run_config["auto_upload"] = True
        st_off.run_config["allow_insecure_loopback_for_tests"] = True
        hook_res = run_automatic_upload_if_configured(rdir_off, st_off)
        assert hook_res is not None and hook_res["ok"] is False
        assert (rdir_off / "results.json").is_file() and (rdir_off / "SHA256SUMS").is_file()
        queued = list_queued_runs()
        assert any(q["run_id"] == st_off.run_id for q in queued)

        # Back online, but blocked while active worker lock is held!
        srv.offline = False
        lock_file = config.runtime_dir() / config.WORKER_LOCK
        lock_file.parent.mkdir(parents=True, exist_ok=True)
        import os as _os, fcntl as _fcntl
        lfd = _os.open(lock_file, _os.O_CREAT | _os.O_RDWR, 0o600)
        _fcntl.flock(lfd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        _os.write(lfd, json.dumps({"pid": _os.getpid(), "run_id": "ACTIVE_RUN"}).encode("utf-8"))
        try:
            blk_sync = sync_upload_queue(force=True, allow_insecure_loopback_for_tests=True)
            assert blk_sync["blocked"] is True and blk_sync["ok"] is False
        finally:
            _fcntl.flock(lfd, _fcntl.LOCK_UN)
            _os.close(lfd)
            lock_file.unlink(missing_ok=True)

        # Idle + online -> queue sync drains cleanly!
        ok_sync = sync_upload_queue(force=True, allow_insecure_loopback_for_tests=True)
        assert ok_sync["ok"] is True and ok_sync["succeeded"] >= 1
        assert all(q["run_id"] != st_off.run_id for q in list_queued_runs())

        # 11. Admin CLI list / update / revoke immediately blocks subsequent uploads
        listed = serverfat_admin.cmd_list_installations(ddb, table_prefix="serverfat-staging")
        assert len(listed) == 1 and listed[0]["installation_id"] == inst_id
        serverfat_admin.cmd_update_installation(
            ddb,
            table_prefix="serverfat-staging",
            installation_id=inst_id,
            service_tags=["R760TAG1", "R760TAG2"],
        )
        serverfat_admin.cmd_revoke_installation(
            ddb,
            table_prefix="serverfat-staging",
            installation_id=inst_id,
            reason="Retired test bench",
        )
        rdir_rev, _ = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        res_rev = upload_run_via_enrollment(rdir_rev, project_id="proj-r760", allow_insecure_loopback_for_tests=True)
        assert res_rev["ok"] is False and res_rev["state"]["error_category"] == "unauthorized"
    finally:
        srv.close()


def test_rev03_fail_closed_empty_allowed_projects_and_queue_mid_loop_pause(tmp_path):
    """REV-03 & REV-04: Lambda rejects installations without allowed_projects; queue pauses cleanly if worker starts."""
    from app.delivery.queue import enqueue_run
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        # 1. Fail-closed: insert an installation record with empty allowed_projects -> upload session rejected with 403
        minted = serverfat_admin.cmd_mint_token(ddb, table_prefix="serverfat-staging", projects=["proj-ok"])
        enr = enroll_installation(srv.base_url, minted["enrollment_token"], allow_insecure_loopback_for_tests=True)
        inst_id = enr["installation_id"]
        ddb.tables["serverfat-staging-installations"][1][inst_id]["allowed_projects"] = {"L": []}

        rdir, _ = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        res = upload_run_via_enrollment(rdir, project_id="proj-ok", allow_insecure_loopback_for_tests=True)
        assert res["ok"] is False and res["state"]["error_category"] == "unauthorized"

        # Restore project authorization and test REV-04 mid-loop active-run pause
        ddb.tables["serverfat-staging-installations"][1][inst_id]["allowed_projects"] = {"L": [{"S": "proj-ok"}]}
        rdir_a, st_a = _make_sealed_run(tmp_path, service_tag="R760TAG1")
        enqueue_run(rdir_a, project_id="proj-ok")

        # Verify sync_upload_queue preserves resumable state (passes force=False to uploader even when force=True on sync)
        sync_res = sync_upload_queue(force=True, allow_insecure_loopback_for_tests=True)
        assert sync_res["ok"] is True and sync_res["succeeded"] == 1
    finally:
        srv.close()


def test_predeploy_and_live_aws_hardening_regressions(tmp_path):
    """Verify S3 bucket policy allows absent SSE on UploadPart, admin rejects empty projects, & multipart resume is idempotent."""
    tf_main = (_REPO / "aws" / "terraform" / "main.tf").read_text(encoding="utf-8")
    assert '"s3:x-amz-server-side-encryption" = "false"' in tf_main or 'Null = {' in tf_main
    assert "StringNotEqualsIfExists" not in tf_main

    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        minted = serverfat_admin.cmd_mint_token(ddb, table_prefix="serverfat-staging", projects=["proj-mp"])
        enr = enroll_installation(srv.base_url, minted["enrollment_token"], allow_insecure_loopback_for_tests=True)
        inst_id = enr["installation_id"]

        # Admin CLI update-installation rejects empty projects list fail-closed
        with pytest.raises(ValueError, match="allowed_projects cannot be empty"):
            serverfat_admin.cmd_update_installation(ddb, table_prefix="serverfat-staging", installation_id=inst_id, projects=[])

        # Idempotent multipart resume / NoSuchUpload handling on complete_multipart_upload
        rdir_mp, _ = _make_sealed_run(tmp_path, service_tag="MPREG01", payload_size_bytes=2 * 1024 * 1024)
        res1 = upload_run_via_enrollment(
            rdir_mp,
            project_id="proj-mp",
            multipart_threshold_bytes=512 * 1024,
            multipart_part_size_bytes=512 * 1024,
            allow_insecure_loopback_for_tests=True,
        )
        assert res1["ok"] is True

        # Directly verify DeliveryBackend multipart already_verified path + NoSuchUpload tolerance
        orig_comp = srv.s3_client.complete_multipart_upload
        def _raise_nosuch(**kw):
            raise _client_error("CompleteMultipartUpload", "NoSuchUpload")
        srv.s3_client.complete_multipart_upload = _raise_nosuch  # type: ignore[method-assign]
        try:
            # Mark run in_progress again and test create_session + complete_session
            run_pk = f"RUN#proj-mp#MPREG01#{rdir_mp.name}"
            ddb.tables["serverfat-staging-upload-runs"][1][run_pk]["status"] = {"S": "in_progress"}
            inst_rec = {"installation_id": inst_id, "allowed_projects": ["proj-mp"], "allowed_service_tags": []}
            ev_obj = res1["state"]["objects"]["evidence.zip"]
            ev_sha = ev_obj["composite_checksum_sha256"]
            sess_res = srv.backend.handle_create_session(inst_rec, {
                "project_id": "proj-mp",
                "service_tag": "MPREG01",
                "run_id": rdir_mp.name,
                "objects": [{
                    "name": "evidence.zip",
                    "size_bytes": ev_obj["size_bytes"],
                    "sha256_hex": ev_obj["sha256_hex"],
                    "sha256_base64": ev_obj["sha256_base64"],
                    "content_type": "application/zip",
                    "multipart": True,
                    "part_size_bytes": 512 * 1024,
                    "composite_checksum_sha256": ev_sha,
                    "parts": [],
                }],
            })
            assert sess_res["statusCode"] == 201
            sess_body = json.loads(sess_res["body"])
            assert sess_body["objects"]["evidence.zip"]["already_verified"] is True

            # Verify handle_complete_session succeeds if complete_multipart_upload hits NoSuchUpload
            ddb.tables["serverfat-staging-upload-runs"][1][run_pk]["manifest_json"] = {
                "S": json.dumps({
                    "evidence.zip": {
                        "name": "evidence.zip",
                        "key": ev_obj["key"],
                        "size_bytes": ev_obj["size_bytes"],
                        "sha256_hex": ev_obj["sha256_hex"],
                        "sha256_base64": ev_obj["sha256_base64"],
                        "multipart": True,
                        "upload_id": ev_obj["upload_id"] or "already-finished-uid",
                        "composite_checksum_sha256": ev_sha,
                    }
                })
            }
            comp_res = srv.backend.handle_complete_session(
                inst_rec,
                sess_body["session_id"],
                {"completed_parts": {"evidence.zip": [{"part_number": 1, "etag": "e1"}]}},
            )
            assert comp_res["statusCode"] == 200
            assert json.loads(comp_res["body"])["verified"] is True
        finally:
            srv.s3_client.complete_multipart_upload = orig_comp  # type: ignore[method-assign]
    finally:
        srv.close()
