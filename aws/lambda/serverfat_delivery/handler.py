"""AWS API Gateway HTTP API v2 / Lambda handler for ServerFAT S3 delivery."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import re
import secrets
from typing import Any, Callable

from botocore.exceptions import ClientError

from .common import (
    ALLOWED_EVIDENCE_OBJECTS,
    build_object_prefix,
    hash_token,
    header_ci,
    validate_identifier,
    verify_signed_request,
)

_DEFAULT_MAX_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
_DEFAULT_MAX_RUN_BYTES = 4 * 1024 * 1024 * 1024       # 4 GiB
_DEFAULT_URL_TTL_S = 900


def _ddb_error_code(exc: ClientError) -> str:
    return str(((exc.response or {}).get("Error") or {}).get("Code") or "")


def _s3_supports_if_none_match(s3_client: Any, op_name: str) -> bool:
    try:
        shape = s3_client.meta.service_model.operation_model(op_name).input_shape
        return "IfNoneMatch" in shape.members
    except Exception:
        return False


def _json_response(status: int, payload: dict[str, Any]) -> dict[str, Any]:
    return {
        "statusCode": status,
        "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
        "body": json.dumps(payload, separators=(",", ":"), sort_keys=True),
    }


class DeliveryBackend:
    """Testable delivery control-plane logic backed by DynamoDB and S3 clients."""

    def __init__(
        self,
        ddb_client: Any,
        s3_client: Any,
        *,
        bucket: str,
        region: str,
        installations_table: str,
        tokens_table: str,
        runs_table: str,
        nonces_table: str,
        sse_algorithm: str = "AES256",
        kms_key_id: str | None = None,
        max_artifact_bytes: int = _DEFAULT_MAX_ARTIFACT_BYTES,
        max_run_total_bytes: int = _DEFAULT_MAX_RUN_BYTES,
        url_ttl_seconds: int = _DEFAULT_URL_TTL_S,
        clock: Callable[[], _dt.datetime] | None = None,
    ):
        self.ddb = ddb_client
        self.s3 = s3_client
        self.bucket = bucket
        self.region = region
        self.installations_table = installations_table
        self.tokens_table = tokens_table
        self.runs_table = runs_table
        self.nonces_table = nonces_table
        self.sse_algorithm = sse_algorithm
        self.kms_key_id = kms_key_id or None
        self.max_artifact_bytes = int(max_artifact_bytes)
        self.max_run_total_bytes = int(max_run_total_bytes)
        self.url_ttl_seconds = max(60, min(3600, int(url_ttl_seconds)))
        self.clock = clock or (lambda: _dt.datetime.now(_dt.timezone.utc))

    def _now(self) -> _dt.datetime:
        dt = self.clock()
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt.astimezone(_dt.timezone.utc)

    def _sse_params(self) -> tuple[dict[str, Any], dict[str, str]]:
        s3_params: dict[str, Any] = {}
        req_hdrs: dict[str, str] = {}
        if self.sse_algorithm in ("AES256", "aws:kms"):
            s3_params["ServerSideEncryption"] = self.sse_algorithm
            req_hdrs["x-amz-server-side-encryption"] = self.sse_algorithm
            if self.sse_algorithm == "aws:kms" and self.kms_key_id:
                s3_params["SSEKMSKeyId"] = self.kms_key_id
                req_hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = self.kms_key_id
        return s3_params, req_hdrs

    def _authenticate(
        self,
        *,
        method: str,
        path_and_query: str,
        headers: dict[str, str],
        body_bytes: bytes,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        inst_id = header_ci(headers, "X-ServerFAT-Installation-Id").strip()
        key_id = header_ci(headers, "X-ServerFAT-Key-Id").strip()
        nonce = header_ci(headers, "X-ServerFAT-Nonce").strip()
        if not inst_id or not key_id or not nonce:
            return None, _json_response(401, {"error": "Missing installation authentication headers."})

        got = self.ddb.get_item(
            TableName=self.installations_table,
            Key={"installation_id": {"S": inst_id}},
            ConsistentRead=True,
        )
        item = got.get("Item")
        if not item:
            return None, _json_response(401, {"error": "Unknown installation_id."})

        status = item.get("status", {}).get("S", "")
        if status != "active":
            return None, _json_response(403, {"error": f"Installation is {status or 'disabled'}."})

        if item.get("key_id", {}).get("S", "") != key_id:
            return None, _json_response(401, {"error": "Key ID mismatch for installation."})

        pub_b64 = item.get("public_key_b64", {}).get("S", "")
        now = self._now()
        ok, sig_err = verify_signed_request(
            pub_b64,
            method=method,
            path_and_query=path_and_query,
            body=body_bytes,
            headers=headers,
            now=now,
        )
        if not ok:
            return None, _json_response(401, {"error": sig_err})

        nonce_pk = f"{inst_id}#{nonce}"
        ttl_epoch = int(now.timestamp()) + 900
        try:
            self.ddb.put_item(
                TableName=self.nonces_table,
                Item={
                    "nonce_key": {"S": nonce_pk},
                    "ttl_epoch": {"N": str(ttl_epoch)},
                },
                ConditionExpression="attribute_not_exists(nonce_key)",
            )
        except ClientError as exc:
            if _ddb_error_code(exc) == "ConditionalCheckFailedException":
                return None, _json_response(401, {"error": "Replay nonce already used."})
            raise

        inst = {
            "installation_id": inst_id,
            "key_id": key_id,
            "label": item.get("label", {}).get("S", ""),
            "allowed_projects": [x.get("S", "") for x in (item.get("allowed_projects", {}).get("L") or []) if x.get("S")],
            "allowed_service_tags": [x.get("S", "") for x in (item.get("allowed_service_tags", {}).get("L") or []) if x.get("S")],
        }
        return inst, None

    def handle_enroll(self, body_obj: dict[str, Any]) -> dict[str, Any]:
        token = str(body_obj.get("enrollment_token") or "").strip()
        pub_b64 = str(body_obj.get("public_key_b64") or "").strip()
        key_id = str(body_obj.get("key_id") or "").strip()
        label = str(body_obj.get("label") or "").strip()[:128]
        hostname = str(body_obj.get("hostname") or "").strip()[:128]
        tk_ver = str(body_obj.get("toolkit_version") or "").strip()[:32]
        if not token or not pub_b64 or not key_id:
            return _json_response(400, {"error": "enrollment_token, public_key_b64, and key_id are required."})

        try:
            pub_raw = base64.b64decode(pub_b64.encode("ascii"), validate=True)
            if len(pub_raw) != 32:
                raise ValueError("Ed25519 raw public key must be 32 bytes.")
            if hashlib.sha256(pub_raw).hexdigest()[:16] != key_id:
                raise ValueError("key_id does not match public_key_b64.")
        except Exception as exc:
            return _json_response(400, {"error": f"Invalid Ed25519 public key: {exc}"})

        now = self._now()
        now_epoch = int(now.timestamp())
        tok_hash = hash_token(token)
        inst_id = f"inst_{secrets.token_hex(8)}"

        try:
            burn = self.ddb.update_item(
                TableName=self.tokens_table,
                Key={"token_hash": {"S": tok_hash}},
                UpdateExpression="SET #s = :used, used_at = :ts, used_by_installation_id = :iid",
                ConditionExpression="attribute_exists(token_hash) AND #s = :unused AND expires_at_epoch > :now",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":unused": {"S": "unused"},
                    ":used": {"S": "used"},
                    ":ts": {"S": now.isoformat()},
                    ":iid": {"S": inst_id},
                    ":now": {"N": str(now_epoch)},
                },
                ReturnValues="ALL_NEW",
            )
        except ClientError as exc:
            if _ddb_error_code(exc) == "ConditionalCheckFailedException":
                return _json_response(403, {"error": "Enrollment token is invalid, expired, or already used."})
            raise

        attrs = burn.get("Attributes") or {}
        allowed_projects = attrs.get("allowed_projects", {}).get("L") or []
        if not [x.get("S", "") for x in allowed_projects if x.get("S")]:
            return _json_response(403, {"error": "Enrollment token has no authorized allowed_projects."})
        allowed_tags = attrs.get("allowed_service_tags", {}).get("L") or []
        eff_label = label or attrs.get("label", {}).get("S", "") or hostname or inst_id
        enrolled_at = now.isoformat()

        self.ddb.put_item(
            TableName=self.installations_table,
            Item={
                "installation_id": {"S": inst_id},
                "status": {"S": "active"},
                "public_key_b64": {"S": pub_b64},
                "key_id": {"S": key_id},
                "label": {"S": eff_label},
                "hostname": {"S": hostname},
                "toolkit_version": {"S": tk_ver},
                "allowed_projects": {"L": allowed_projects},
                "allowed_service_tags": {"L": allowed_tags},
                "enrolled_at": {"S": enrolled_at},
            },
            ConditionExpression="attribute_not_exists(installation_id)",
        )
        return _json_response(201, {
            "installation_id": inst_id,
            "label": eff_label,
            "allowed_projects": [x.get("S", "") for x in allowed_projects if x.get("S")],
            "allowed_service_tags": [x.get("S", "") for x in allowed_tags if x.get("S")],
            "enrolled_at": enrolled_at,
        })

    def handle_rotate_key(self, inst: dict[str, Any], target_inst_id: str, body_obj: dict[str, Any]) -> dict[str, Any]:
        if inst["installation_id"] != target_inst_id:
            return _json_response(403, {"error": "Cannot rotate key for another installation."})
        new_pub = str(body_obj.get("new_public_key_b64") or "").strip()
        new_kid = str(body_obj.get("new_key_id") or "").strip()
        try:
            pub_raw = base64.b64decode(new_pub.encode("ascii"), validate=True)
            if len(pub_raw) != 32 or hashlib.sha256(pub_raw).hexdigest()[:16] != new_kid:
                raise ValueError("new_key_id does not match new_public_key_b64")
        except Exception as exc:
            return _json_response(400, {"error": f"Invalid new Ed25519 key: {exc}"})

        rotated_at = self._now().isoformat()
        self.ddb.update_item(
            TableName=self.installations_table,
            Key={"installation_id": {"S": target_inst_id}},
            UpdateExpression="SET public_key_b64 = :pk, key_id = :kid, rotated_at = :ts",
            ConditionExpression="#s = :active",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":pk": {"S": new_pub},
                ":kid": {"S": new_kid},
                ":ts": {"S": rotated_at},
                ":active": {"S": "active"},
            },
        )
        return _json_response(200, {
            "installation_id": target_inst_id,
            "key_id": new_kid,
            "rotated_at": rotated_at,
        })

    def handle_create_session(self, inst: dict[str, Any], body_obj: dict[str, Any]) -> dict[str, Any]:
        try:
            project_id = validate_identifier(body_obj.get("project_id"), "project_id", 64)
            service_tag = validate_identifier(body_obj.get("service_tag"), "service_tag", 64)
            run_id = validate_identifier(body_obj.get("run_id"), "run_id", 128)
        except ValueError as exc:
            return _json_response(400, {"error": str(exc)})

        if not inst["allowed_projects"] or project_id not in inst["allowed_projects"]:
            return _json_response(403, {"error": f"Installation is not authorized for project '{project_id}'."})
        if inst["allowed_service_tags"] and service_tag not in inst["allowed_service_tags"]:
            return _json_response(403, {"error": f"Installation is not authorized for server '{service_tag}'."})

        req_objs = body_obj.get("objects")
        if not isinstance(req_objs, list) or not req_objs:
            return _json_response(400, {"error": "objects list is required."})

        prefix = build_object_prefix(project_id, service_tag, run_id)
        total_bytes = 0
        manifest: dict[str, dict[str, Any]] = {}
        for item in req_objs:
            if not isinstance(item, dict):
                return _json_response(400, {"error": "Invalid object entry."})
            name = str(item.get("name") or "").strip()
            if name not in ALLOWED_EVIDENCE_OBJECTS:
                return _json_response(400, {"error": f"Unauthorized evidence object '{name}'."})
            sz = int(item.get("size_bytes") or 0)
            if sz <= 0 or sz > self.max_artifact_bytes:
                return _json_response(400, {"error": f"Object '{name}' size {sz} violates configured limits."})
            total_bytes += sz
            if total_bytes > self.max_run_total_bytes:
                return _json_response(400, {"error": f"Total run size exceeds limit ({self.max_run_total_bytes} bytes)."})
            manifest[name] = {
                "name": name,
                "key": f"{prefix}{name}",
                "size_bytes": sz,
                "sha256_hex": str(item.get("sha256_hex") or ""),
                "sha256_base64": str(item.get("sha256_base64") or ""),
                "content_type": str(item.get("content_type") or "application/octet-stream"),
                "multipart": bool(item.get("multipart")),
                "part_size_bytes": int(item.get("part_size_bytes") or 0) if item.get("multipart") else 0,
                "composite_checksum_sha256": str(item.get("composite_checksum_sha256") or ""),
                "parts": list(item.get("parts") or []),
            }

        run_pk = f"RUN#{project_id}#{service_tag}#{run_id}"
        now = self._now()
        exp_dt = now + _dt.timedelta(seconds=self.url_ttl_seconds)
        session_id = f"sess_{secrets.token_hex(12)}"

        existing = self.ddb.get_item(
            TableName=self.runs_table,
            Key={"run_pk": {"S": run_pk}},
            ConsistentRead=True,
        ).get("Item")

        prev_manifest: dict[str, Any] = {}
        if existing:
            r_stat = existing.get("status", {}).get("S", "")
            owner = existing.get("owner_installation_id", {}).get("S", "")
            if r_stat == "committed":
                return _json_response(409, {"error": f"Run '{run_id}' is already committed and immutable."})
            if owner != inst["installation_id"]:
                return _json_response(409, {"error": f"Run '{run_id}' is locked by another installation ({owner})."})
            prev_manifest = json.loads(existing.get("manifest_json", {}).get("S", "{}") or "{}")
            for name, m in manifest.items():
                pm = prev_manifest.get(name)
                if pm and pm.get("sha256_hex") != m["sha256_hex"]:
                    return _json_response(409, {"error": f"Object '{name}' digest disagrees with existing in-progress run manifest."})

        sse_params, sse_headers = self._sse_params()
        use_if_none_match = _s3_supports_if_none_match(self.s3, "PutObject")
        resp_objects: dict[str, dict[str, Any]] = {}

        for name, m in manifest.items():
            key = m["key"]
            if not m["multipart"]:
                if existing:
                    try:
                        h_exist = self.s3.head_object(Bucket=self.bucket, Key=key, ChecksumMode="ENABLED")
                        if (
                            int(h_exist.get("ContentLength") or -1) == int(m["size_bytes"])
                            and str(h_exist.get("ChecksumSHA256") or "").strip() == m["sha256_base64"]
                        ):
                            resp_objects[name] = {
                                "key": key,
                                "multipart": False,
                                "already_verified": True,
                            }
                            continue
                    except ClientError:
                        pass
                put_params: dict[str, Any] = {
                    "Bucket": self.bucket,
                    "Key": key,
                    "ContentType": m["content_type"],
                    "ChecksumAlgorithm": "SHA256",
                    "ChecksumSHA256": m["sha256_base64"],
                    **sse_params,
                }
                if use_if_none_match:
                    put_params["IfNoneMatch"] = "*"
                put_url = self.s3.generate_presigned_url("put_object", Params=put_params, ExpiresIn=self.url_ttl_seconds)
                req_h = {
                    "Content-Type": m["content_type"],
                    "If-None-Match": "*",
                    "x-amz-sdk-checksum-algorithm": "SHA256",
                    "x-amz-checksum-sha256": m["sha256_base64"],
                    **sse_headers,
                }
                resp_objects[name] = {
                    "key": key,
                    "multipart": False,
                    "put_url": put_url,
                    "required_headers": req_h,
                }
            else:
                if existing:
                    try:
                        h_exist = self.s3.head_object(Bucket=self.bucket, Key=key, ChecksumMode="ENABLED")
                        if (
                            int(h_exist.get("ContentLength") or -1) == int(m["size_bytes"])
                            and str(h_exist.get("ChecksumSHA256") or "").strip() == m["composite_checksum_sha256"]
                        ):
                            resp_objects[name] = {
                                "key": key,
                                "multipart": True,
                                "already_verified": True,
                            }
                            continue
                    except ClientError:
                        pass
                prev_obj = prev_manifest.get(name) or {}
                uid = prev_obj.get("upload_id") if prev_obj.get("multipart") else None
                if not uid:
                    cmu_params: dict[str, Any] = {
                        "Bucket": self.bucket,
                        "Key": key,
                        "ContentType": m["content_type"],
                        "ChecksumAlgorithm": "SHA256",
                        **sse_params,
                    }
                    try:
                        cmu_shape = self.s3.meta.service_model.operation_model("CreateMultipartUpload").input_shape
                        if "ChecksumType" in cmu_shape.members:
                            cmu_params["ChecksumType"] = "COMPOSITE"
                    except Exception:
                        pass
                    cmu = self.s3.create_multipart_upload(**cmu_params)
                    uid = cmu["UploadId"]
                m["upload_id"] = uid
                part_urls = []
                for p in m["parts"]:
                    pno = int(p["part_number"])
                    up_url = self.s3.generate_presigned_url(
                        "upload_part",
                        Params={
                            "Bucket": self.bucket,
                            "Key": key,
                            "UploadId": uid,
                            "PartNumber": pno,
                            "ChecksumAlgorithm": "SHA256",
                            "ChecksumSHA256": p["sha256_base64"],
                        },
                        ExpiresIn=self.url_ttl_seconds,
                    )
                    part_urls.append({
                        "part_number": pno,
                        "size_bytes": int(p["size_bytes"]),
                        "put_url": up_url,
                        "required_headers": {
                            "x-amz-sdk-checksum-algorithm": "SHA256",
                            "x-amz-checksum-sha256": p["sha256_base64"],
                        },
                    })
                resp_objects[name] = {
                    "key": key,
                    "multipart": True,
                    "upload_id": uid,
                    "part_urls": part_urls,
                }

        manifest_json = json.dumps(manifest, separators=(",", ":"), sort_keys=True)
        if not existing:
            try:
                self.ddb.put_item(
                    TableName=self.runs_table,
                    Item={
                        "run_pk": {"S": run_pk},
                        "project_id": {"S": project_id},
                        "service_tag": {"S": service_tag},
                        "run_id": {"S": run_id},
                        "key_prefix": {"S": prefix},
                        "status": {"S": "in_progress"},
                        "owner_installation_id": {"S": inst["installation_id"]},
                        "active_session_id": {"S": session_id},
                        "manifest_json": {"S": manifest_json},
                        "created_at": {"S": now.isoformat()},
                        "updated_at": {"S": now.isoformat()},
                    },
                    ConditionExpression="attribute_not_exists(run_pk)",
                )
            except ClientError as exc:
                if _ddb_error_code(exc) == "ConditionalCheckFailedException":
                    return _json_response(409, {"error": f"Concurrent upload conflict for run '{run_id}'."})
                raise
        else:
            self.ddb.update_item(
                TableName=self.runs_table,
                Key={"run_pk": {"S": run_pk}},
                UpdateExpression="SET active_session_id = :sid, manifest_json = :mj, updated_at = :ts",
                ConditionExpression="#s = :ip AND owner_installation_id = :iid",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":sid": {"S": session_id},
                    ":mj": {"S": manifest_json},
                    ":ts": {"S": now.isoformat()},
                    ":ip": {"S": "in_progress"},
                    ":iid": {"S": inst["installation_id"]},
                },
            )

        self.ddb.put_item(
            TableName=self.runs_table,
            Item={
                "run_pk": {"S": f"SESSION#{session_id}"},
                "target_run_pk": {"S": run_pk},
                "owner_installation_id": {"S": inst["installation_id"]},
                "ttl_epoch": {"N": str(int(exp_dt.timestamp()) + 3600)},
            },
        )

        return _json_response(201, {
            "session_id": session_id,
            "bucket": self.bucket,
            "region": self.region,
            "project_id": project_id,
            "service_tag": service_tag,
            "run_id": run_id,
            "key_prefix": prefix,
            "expires_at": exp_dt.isoformat(),
            "objects": resp_objects,
        })

    def handle_complete_session(
        self,
        inst: dict[str, Any],
        session_id: str,
        body_obj: dict[str, Any],
    ) -> dict[str, Any]:
        sess_item = self.ddb.get_item(
            TableName=self.runs_table,
            Key={"run_pk": {"S": f"SESSION#{session_id}"}},
            ConsistentRead=True,
        ).get("Item")
        if not sess_item:
            return _json_response(404, {"error": f"Unknown upload session '{session_id}'."})
        if sess_item.get("owner_installation_id", {}).get("S", "") != inst["installation_id"]:
            return _json_response(403, {"error": "Session belongs to another installation."})

        run_pk = sess_item.get("target_run_pk", {}).get("S", "")
        run_item = self.ddb.get_item(
            TableName=self.runs_table,
            Key={"run_pk": {"S": run_pk}},
            ConsistentRead=True,
        ).get("Item")
        if not run_item:
            return _json_response(404, {"error": "Run record not found."})

        r_stat = run_item.get("status", {}).get("S", "")
        if r_stat == "committed":
            if run_item.get("active_session_id", {}).get("S", "") == session_id:
                stored_rcpt = json.loads(run_item.get("receipt_json", {}).get("S", "{}") or "{}")
                return _json_response(200, {"verified": True, "receipt": stored_rcpt})
            return _json_response(409, {"error": "Run is already committed by another session."})

        if run_item.get("owner_installation_id", {}).get("S", "") != inst["installation_id"]:
            return _json_response(409, {"error": "Run locked by another installation."})

        manifest = json.loads(run_item.get("manifest_json", {}).get("S", "{}") or "{}")
        completed_parts_in = body_obj.get("completed_parts") or {}

        # Complete multipart uploads before HeadObject verification.
        use_complete_if_none = _s3_supports_if_none_match(self.s3, "CompleteMultipartUpload")
        for name, m in manifest.items():
            if not m.get("multipart"):
                continue
            uid = m.get("upload_id")
            raw_parts = completed_parts_in.get(name) or []
            if not uid or not raw_parts:
                return _json_response(422, {"error": f"Missing completed parts for multipart object '{name}'."})
            parts_arg = [
                {
                    "PartNumber": int(p["part_number"]),
                    "ETag": str(p["etag"]),
                    **({"ChecksumSHA256": str(p["checksum_sha256"])} if p.get("checksum_sha256") else {}),
                }
                for p in sorted(raw_parts, key=lambda x: int(x["part_number"]))
            ]
            comp_kw: dict[str, Any] = {
                "Bucket": self.bucket,
                "Key": m["key"],
                "UploadId": uid,
                "MultipartUpload": {"Parts": parts_arg},
            }
            if use_complete_if_none:
                comp_kw["IfNoneMatch"] = "*"
            try:
                self.s3.complete_multipart_upload(**comp_kw)
            except ClientError as exc:
                code = _ddb_error_code(exc)
                if code == "PreconditionFailed":
                    return _json_response(409, {"error": f"Object '{name}' already exists in S3."})
                if code != "NoSuchUpload":
                    return _json_response(422, {"error": f"Failed completing multipart upload for '{name}': {exc}"})

        # Verify every object via HeadObject(ChecksumMode='ENABLED').
        verified_objs: dict[str, dict[str, Any]] = {}
        for name, m in manifest.items():
            try:
                head = self.s3.head_object(Bucket=self.bucket, Key=m["key"], ChecksumMode="ENABLED")
            except ClientError as exc:
                return _json_response(422, {"error": f"Object '{name}' missing or unreadable in S3 ({_ddb_error_code(exc)})."})

            clen = int(head.get("ContentLength") or -1)
            if clen != int(m["size_bytes"]):
                return _json_response(422, {"error": f"Size mismatch for '{name}': expected {m['size_bytes']}, got {clen}."})

            expected_cs = m["composite_checksum_sha256"] if m.get("multipart") else m["sha256_base64"]
            remote_cs = str(head.get("ChecksumSHA256") or "").strip()
            if not remote_cs or remote_cs != expected_cs:
                return _json_response(422, {
                    "error": f"ChecksumSHA256 mismatch for '{name}': expected {expected_cs}, got {remote_cs or 'none'}.",
                })

            verified_objs[name] = {
                "key": m["key"],
                "size_bytes": clen,
                "etag": str(head.get("ETag") or "").strip('"'),
                "version_id": head.get("VersionId"),
                "checksum_sha256": remote_cs,
                "checksum_type": "composite_sha256" if m.get("multipart") else "sha256",
                "verification_status": "verified_server_head_sha256",
            }

        verified_at = self._now().isoformat()
        receipt = {
            "receipt_id": f"rcpt_{secrets.token_hex(8)}",
            "verified": True,
            "verified_at": verified_at,
            "session_id": session_id,
            "installation_id": inst["installation_id"],
            "project_id": run_item.get("project_id", {}).get("S", ""),
            "service_tag": run_item.get("service_tag", {}).get("S", ""),
            "run_id": run_item.get("run_id", {}).get("S", ""),
            "bucket": self.bucket,
            "region": self.region,
            "key_prefix": run_item.get("key_prefix", {}).get("S", ""),
            "objects": verified_objs,
        }
        receipt_json = json.dumps(receipt, separators=(",", ":"), sort_keys=True)

        try:
            self.ddb.update_item(
                TableName=self.runs_table,
                Key={"run_pk": {"S": run_pk}},
                UpdateExpression="SET #s = :comm, receipt_json = :rc, verified_at = :ts, updated_at = :ts",
                ConditionExpression="#s = :ip AND owner_installation_id = :iid",
                ExpressionAttributeNames={"#s": "status"},
                ExpressionAttributeValues={
                    ":comm": {"S": "committed"},
                    ":rc": {"S": receipt_json},
                    ":ts": {"S": verified_at},
                    ":ip": {"S": "in_progress"},
                    ":iid": {"S": inst["installation_id"]},
                },
            )
        except ClientError as exc:
            if _ddb_error_code(exc) == "ConditionalCheckFailedException":
                return _json_response(409, {"error": "Run state changed concurrently before commit."})
            raise

        return _json_response(200, {"verified": True, "receipt": receipt})

    def dispatch(self, event: dict[str, Any]) -> dict[str, Any]:
        req_ctx = event.get("requestContext") or {}
        http_info = req_ctx.get("http") or {}
        method = str(http_info.get("method") or event.get("httpMethod") or "GET").upper()
        raw_path = str(event.get("rawPath") or event.get("path") or "/")
        raw_qs = str(event.get("rawQueryString") or "").strip()
        path_and_query = f"{raw_path}?{raw_qs}" if raw_qs else raw_path
        headers = {str(k): str(v) for k, v in (event.get("headers") or {}).items()}

        raw_body = event.get("body") or ""
        if event.get("isBase64Encoded") and isinstance(raw_body, str):
            body_bytes = base64.b64decode(raw_body.encode("ascii"))
        elif isinstance(raw_body, bytes):
            body_bytes = raw_body
        else:
            body_bytes = str(raw_body).encode("utf-8")

        if method == "GET" and raw_path == "/v1/health":
            return _json_response(200, {"ok": True, "service": "serverfat-delivery", "region": self.region})

        body_obj: dict[str, Any] = {}
        if body_bytes:
            try:
                parsed = json.loads(body_bytes.decode("utf-8"))
                if not isinstance(parsed, dict):
                    return _json_response(400, {"error": "JSON body must be an object."})
                body_obj = parsed
            except ValueError:
                return _json_response(400, {"error": "Malformed JSON body."})

        if method == "POST" and raw_path == "/v1/enroll":
            return self.handle_enroll(body_obj)

        inst, auth_err = self._authenticate(
            method=method,
            path_and_query=path_and_query,
            headers=headers,
            body_bytes=body_bytes,
        )
        if auth_err is not None or inst is None:
            return auth_err or _json_response(401, {"error": "Unauthorized"})

        m_rot = re.fullmatch(r"/v1/installations/([A-Za-z0-9_-]+)/rotate-key", raw_path)
        if method == "POST" and m_rot:
            return self.handle_rotate_key(inst, m_rot.group(1), body_obj)

        if method == "POST" and raw_path == "/v1/uploads/sessions":
            return self.handle_create_session(inst, body_obj)

        m_comp = re.fullmatch(r"/v1/uploads/sessions/([A-Za-z0-9_-]+)/complete", raw_path)
        if method == "POST" and m_comp:
            return self.handle_complete_session(inst, m_comp.group(1), body_obj)

        return _json_response(404, {"error": f"Unknown route: {method} {raw_path}"})


_DEFAULT_BACKEND: DeliveryBackend | None = None


def _get_default_backend() -> DeliveryBackend:
    global _DEFAULT_BACKEND
    if _DEFAULT_BACKEND is None:
        import boto3
        from botocore.config import Config
        region = os.environ.get("SERVERFAT_AWS_REGION") or os.environ.get("AWS_REGION") or "eu-central-1"
        s3_cfg = Config(signature_version="s3v4", s3={"addressing_style": "virtual"})
        _DEFAULT_BACKEND = DeliveryBackend(
            boto3.client("dynamodb", region_name=region),
            boto3.client(
                "s3",
                region_name=region,
                endpoint_url=f"https://s3.{region}.amazonaws.com",
                config=s3_cfg,
            ),
            bucket=os.environ["SERVERFAT_EVIDENCE_BUCKET"],
            region=region,
            installations_table=os.environ["SERVERFAT_INSTALLATIONS_TABLE"],
            tokens_table=os.environ["SERVERFAT_TOKENS_TABLE"],
            runs_table=os.environ["SERVERFAT_RUNS_TABLE"],
            nonces_table=os.environ["SERVERFAT_NONCES_TABLE"],
            sse_algorithm=os.environ.get("SERVERFAT_SSE_ALGORITHM", "AES256"),
            kms_key_id=os.environ.get("SERVERFAT_KMS_KEY_ID"),
            max_artifact_bytes=int(os.environ.get("SERVERFAT_MAX_ARTIFACT_BYTES", _DEFAULT_MAX_ARTIFACT_BYTES)),
            max_run_total_bytes=int(os.environ.get("SERVERFAT_MAX_RUN_TOTAL_BYTES", _DEFAULT_MAX_RUN_BYTES)),
            url_ttl_seconds=int(os.environ.get("SERVERFAT_URL_TTL_SECONDS", _DEFAULT_URL_TTL_S)),
        )
    return _DEFAULT_BACKEND


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    return _get_default_backend().dispatch(event)
