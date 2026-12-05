"""Administrator-side utility logic to generate scoped AWS S3 presigned upload authorizations."""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.delivery.auth import (
    build_object_key,
    build_object_prefix,
    validate_aws_region,
    validate_bucket_name,
    validate_object_name,
    validate_project_id,
    validate_run_id,
    validate_service_tag,
)
from app.delivery.models import ALLOWED_EVIDENCE_OBJECTS, EVIDENCE_CONTENT_TYPES
from app.util import now_iso, sha256_file_hex_and_b64


def _sign_hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_signing_key(secret_key: str, date_stamp: str, region: str, service: str = "s3") -> bytes:
    k_date = _sign_hmac(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign_hmac(k_date, region)
    k_service = _sign_hmac(k_region, service)
    return _sign_hmac(k_service, "aws4_request")


def presign_s3_url_stdlib(
    *,
    method: str,
    bucket: str,
    key: str,
    region: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    expires_in: int = 86400,
    signed_headers: dict[str, str] | None = None,
    now_utc: _dt.datetime | None = None,
) -> str:
    """Generate an AWS SigV4 presigned S3 URL using only the Python standard library."""
    t = now_utc or _dt.datetime.now(_dt.timezone.utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.timezone.utc)
    amz_date = t.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = t.strftime("%Y%m%d")

    host = f"{bucket}.s3.{region}.amazonaws.com"
    canonical_uri = "/" + quote(key, safe="/-_.~")

    hdrs: dict[str, str] = {"host": host}
    for hk, hv in (signed_headers or {}).items():
        hdrs[hk.strip().lower()] = str(hv).strip()
    sorted_keys = sorted(hdrs.keys())
    signed_headers_str = ";".join(sorted_keys)
    canonical_headers = "".join(f"{k}:{hdrs[k]}\n" for k in sorted_keys)

    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    query_params: list[tuple[str, str]] = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", f"{access_key}/{credential_scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(int(expires_in))),
        ("X-Amz-SignedHeaders", signed_headers_str),
    ]
    if session_token:
        query_params.append(("X-Amz-Security-Token", session_token))
    query_params.sort(key=lambda kv: kv[0])
    canonical_qs = "&".join(f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in query_params)

    canonical_req = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_qs,
        canonical_headers,
        signed_headers_str,
        "UNSIGNED-PAYLOAD",
    ])
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
    ])
    signing_key = _sigv4_signing_key(secret_key, date_stamp, region, "s3")
    signature = hmac.new(signing_key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"https://{host}{canonical_uri}?{canonical_qs}&X-Amz-Signature={signature}"


def presign_s3_url_boto3(
    *,
    client: Any,
    operation: str,
    params: dict[str, Any],
    expires_in: int,
) -> str:
    return str(client.generate_presigned_url(ClientMethod=operation, Params=params, ExpiresIn=int(expires_in)))


def generate_upload_auth_document(
    *,
    region: str,
    bucket: str,
    project_id: str,
    service_tag: str,
    run_id: str,
    expires_in: int = 86400,
    objects: list[str] | tuple[str, ...] | None = None,
    sse_algorithm: str | None = "AES256",
    kms_key_id: str | None = None,
    checksum_mode: str = "sha256",
    checksums_from_dir: Path | None = None,
    sign_checksums: bool = False,
    include_head_urls: bool = False,
    signer: str = "auto",
    aws_profile: str | None = None,
    access_key: str | None = None,
    secret_key: str | None = None,
    session_token: str | None = None,
    now_utc: _dt.datetime | None = None,
) -> dict[str, Any]:
    """Build a scoped ServerFAT S3 Upload Authorization document."""
    reg = validate_aws_region(region)
    bkt = validate_bucket_name(bucket)
    pid = validate_project_id(project_id)
    stag = validate_service_tag(service_tag)
    rid = validate_run_id(run_id)
    prefix = build_object_prefix(pid, stag, rid)

    exp_s = int(expires_in)
    if not (60 <= exp_s <= 604800):
        raise ValueError("expires_in must be between 60 seconds and 604800 seconds (7 days, SigV4 maximum).")
    if checksum_mode not in ("sha256", "none"):
        raise ValueError("checksum_mode must be 'sha256' or 'none'.")
    if sse_algorithm not in ("AES256", "aws:kms", "none", None):
        raise ValueError("sse_algorithm must be 'AES256', 'aws:kms', or 'none'.")

    obj_names = [validate_object_name(o) for o in (objects or ALLOWED_EVIDENCE_OBJECTS)]
    # Preserve deterministic order without duplicates.
    dedup_objs: list[str] = []
    for o in obj_names:
        if o not in dedup_objs:
            dedup_objs.append(o)

    # Resolve credentials from explicit parameters or administrator AWS environment/profile.
    boto_client = None
    use_boto = signer in ("auto", "boto3")
    ak = access_key or os.environ.get("AWS_ACCESS_KEY_ID")
    sk = secret_key or os.environ.get("AWS_SECRET_ACCESS_KEY")
    st = session_token or os.environ.get("AWS_SESSION_TOKEN")

    if use_boto and not (ak and sk):
        try:
            import boto3
            from botocore.config import Config

            sess = boto3.Session(profile_name=aws_profile) if aws_profile else boto3.Session()
            creds = sess.get_credentials()
            if creds is not None:
                frozen = creds.get_frozen_credentials()
                ak = frozen.access_key
                sk = frozen.secret_key
                st = frozen.token
            boto_client = sess.client(
                "s3",
                region_name=reg,
                config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}),
            )
        except ImportError:
            if signer == "boto3":
                raise RuntimeError("boto3 requested but not installed. Use --signer stdlib or install boto3 on admin host.")
            boto_client = None

    if boto_client is None and not (ak and sk):
        raise RuntimeError(
            "AWS signing credentials not found on administrator workstation. "
            "Configure AWS CLI profile, export AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY, or install boto3."
        )

    # Compute local digests if admin supplied a completed run directory (refreshed post-run workflow).
    local_b64: dict[str, str] = {}
    if checksums_from_dir is not None:
        rdir = Path(checksums_from_dir).resolve()
        for oname in dedup_objs:
            if oname == "evidence.zip":
                cands = sorted(rdir.parent.glob(f"ServerFAT_{stag}_{rid}.zip")) + sorted(rdir.parent.glob(f"ServerFAT_{stag}_*.zip"))
                fpath = cands[0] if cands else (rdir / "evidence.zip")
            else:
                fpath = rdir / oname
            if fpath.is_file():
                _, b64, _ = sha256_file_hex_and_b64(fpath)
                local_b64[oname] = b64

    t = now_utc or _dt.datetime.now(_dt.timezone.utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=_dt.timezone.utc)
    exp_dt = t + _dt.timedelta(seconds=exp_s)

    auth_objects: dict[str, Any] = {}
    for oname in dedup_objs:
        key = build_object_key(pid, stag, rid, oname)
        ct = EVIDENCE_CONTENT_TYPES[oname]
        req_headers: dict[str, str] = {}
        boto_params: dict[str, Any] = {"Bucket": bkt, "Key": key, "ContentType": ct}

        if sse_algorithm in ("AES256", "aws:kms"):
            req_headers["x-amz-server-side-encryption"] = sse_algorithm
            boto_params["ServerSideEncryption"] = sse_algorithm
            if sse_algorithm == "aws:kms" and kms_key_id:
                req_headers["x-amz-server-side-encryption-aws-kms-key-id"] = kms_key_id
                boto_params["SSEKMSKeyId"] = kms_key_id

        expected_b64 = local_b64.get(oname)
        if sign_checksums and checksum_mode == "sha256" and expected_b64:
            req_headers["x-amz-sdk-checksum-algorithm"] = "SHA256"
            req_headers["x-amz-checksum-sha256"] = expected_b64
            boto_params["ChecksumAlgorithm"] = "SHA256"
            boto_params["ChecksumSHA256"] = expected_b64

        if signer == "boto3" or (signer == "auto" and boto_client is not None and now_utc is None):
            put_url = presign_s3_url_boto3(client=boto_client, operation="put_object", params=boto_params, expires_in=exp_s)
        else:
            sign_hdrs = {"content-type": ct, **req_headers}
            put_url = presign_s3_url_stdlib(
                method="PUT",
                bucket=bkt,
                key=key,
                region=reg,
                access_key=ak or "",
                secret_key=sk or "",
                session_token=st,
                expires_in=exp_s,
                signed_headers=sign_hdrs,
                now_utc=t,
            )

        head_url = None
        if include_head_urls:
            if signer == "boto3" or (signer == "auto" and boto_client is not None and now_utc is None):
                head_url = presign_s3_url_boto3(
                    client=boto_client,
                    operation="head_object",
                    params={"Bucket": bkt, "Key": key},
                    expires_in=exp_s,
                )
            else:
                head_url = presign_s3_url_stdlib(
                    method="HEAD",
                    bucket=bkt,
                    key=key,
                    region=reg,
                    access_key=ak or "",
                    secret_key=sk or "",
                    session_token=st,
                    expires_in=exp_s,
                    now_utc=t,
                )

        obj_entry: dict[str, Any] = {
            "key": key,
            "put_url": put_url,
            "content_type": ct,
            "expires_at": exp_dt.isoformat(),
            "required_headers": req_headers,
        }
        if head_url:
            obj_entry["head_url"] = head_url
        if expected_b64:
            obj_entry["expected_sha256_base64"] = expected_b64
        auth_objects[oname] = obj_entry

    return {
        "schema_version": "1.0",
        "auth_type": "s3_presigned_urls",
        "generated_at": t.isoformat() if now_utc else now_iso(),
        "expires_at": exp_dt.isoformat(),
        "region": reg,
        "bucket": bkt,
        "project_id": pid,
        "service_tag": stag,
        "run_id": rid,
        "key_prefix": prefix,
        "checksum_mode": checksum_mode,
        "sse_algorithm": sse_algorithm,
        "kms_key_id": kms_key_id,
        "notes": "Scoped presigned S3 upload authorization for a single ServerFAT inspection run. Keep chmod 600.",
        "objects": auth_objects,
    }


def write_upload_auth_file(path: str | Path, doc: dict[str, Any]) -> Path:
    """Write upload authorization JSON atomically with strict 0600 permissions (raw URLs intact)."""
    dest = Path(path).expanduser().resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".tmp")
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
        os.chmod(dest, 0o600)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return dest

