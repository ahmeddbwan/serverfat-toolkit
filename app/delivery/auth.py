"""Strict validation for AWS S3 presigned upload authorizations and endpoints."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import socket
import ssl
import stat
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import jsonschema

from app import config
from app.delivery.models import (
    ALLOWED_EVIDENCE_OBJECTS,
    AuthorizedObject,
    UploadAuthConfig,
    UploadValidationResult,
)
from app.util import parse_iso, redact, register_secret

_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}[A-Za-z0-9]?$")
_SERVICE_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}[A-Za-z0-9]?$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}[A-Za-z0-9]?$")
_BUCKET_RE = re.compile(r"^(?!\d+\.\d+\.\d+\.\d+$)(?![.-])[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION_RE = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-\d+$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _check_safe_identifier(value: str | None, pattern: re.Pattern[str], label: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise ValueError(f"{label} must not be empty.")
    if any(tok in raw for tok in ("/", "\\", "..", "\x00")) or "%" in raw:
        raise ValueError(f"Unsafe characters or path traversal rejected in {label}: {raw!r}")
    if not pattern.fullmatch(raw):
        raise ValueError(
            f"Invalid {label} {raw!r}: allowed characters are alphanumeric, '.', '_', '-' (no whitespace or slashes)."
        )
    return raw


def validate_project_id(value: str | None) -> str:
    return _check_safe_identifier(value, _PROJECT_ID_RE, "project_id")


def validate_service_tag(value: str | None) -> str:
    return _check_safe_identifier(value, _SERVICE_TAG_RE, "service_tag")


def validate_run_id(value: str | None) -> str:
    return _check_safe_identifier(value, _RUN_ID_RE, "run_id")


def validate_bucket_name(value: str | None) -> str:
    raw = (value or "").strip()
    if not _BUCKET_RE.fullmatch(raw) or ".." in raw or ".-" in raw or "-." in raw:
        raise ValueError(f"Invalid S3 bucket name: {raw!r}")
    return raw


def validate_aws_region(value: str | None) -> str:
    raw = (value or "").strip()
    if not _REGION_RE.fullmatch(raw):
        raise ValueError(f"Invalid AWS region: {raw!r}")
    return raw


def validate_object_name(name: str | None) -> str:
    raw = (name or "").strip()
    if raw not in ALLOWED_EVIDENCE_OBJECTS:
        raise ValueError(f"Unauthorized evidence object name: {raw!r}. Allowed: {', '.join(ALLOWED_EVIDENCE_OBJECTS)}")
    return raw


def build_object_prefix(project_id: str, service_tag: str, run_id: str) -> str:
    pid = validate_project_id(project_id)
    stag = validate_service_tag(service_tag)
    rid = validate_run_id(run_id)
    return f"projects/{pid}/servers/{stag}/runs/{rid}/"


def build_object_key(project_id: str, service_tag: str, run_id: str, object_name: str) -> str:
    obj = validate_object_name(object_name)
    return build_object_prefix(project_id, service_tag, run_id) + obj


def _allowed_s3_hosts(bucket: str, region: str) -> set[str]:
    return {
        f"{bucket}.s3.{region}.amazonaws.com",
        f"{bucket}.s3.amazonaws.com",
        f"{bucket}.s3.dualstack.{region}.amazonaws.com",
        f"{bucket}.s3-fips.{region}.amazonaws.com",
        f"s3.{region}.amazonaws.com",
        "s3.amazonaws.com",
        f"s3.dualstack.{region}.amazonaws.com",
    }


def _parse_amz_datetime(token: str) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(token, "%Y%m%dT%H%M%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def parse_presigned_expiry(url: str) -> _dt.datetime | None:
    try:
        qs = parse_qs(urlsplit(url).query, keep_blank_values=False)
        amz_date = (qs.get("X-Amz-Date") or [None])[0]
        amz_exp = (qs.get("X-Amz-Expires") or [None])[0]
        if amz_date and amz_exp is not None:
            dt = _parse_amz_datetime(amz_date)
            if dt is not None:
                return dt + _dt.timedelta(seconds=int(amz_exp))
        exp_epoch = (qs.get("Expires") or [None])[0]
        if exp_epoch is not None:
            return _dt.datetime.fromtimestamp(int(exp_epoch), tz=_dt.timezone.utc)
    except (ValueError, OverflowError):
        return None
    return None


def parse_signed_headers(url: str) -> set[str]:
    try:
        qs = parse_qs(urlsplit(url).query, keep_blank_values=False)
        raw = (qs.get("X-Amz-SignedHeaders") or [""])[0]
        return {h.strip().lower() for h in raw.split(";") if h.strip()}
    except Exception:
        return set()


def validate_presigned_url_target(
    url: str,
    bucket: str,
    region: str,
    expected_key: str,
    *,
    required_headers: dict[str, str] | None = None,
    checksum_mode: str = "sha256",
    expected_sha256_base64: str | None = None,
    allow_insecure_loopback_for_tests: bool = False,
) -> tuple[bool, str | None, _dt.datetime | None]:
    """Verify URL uses HTTPS (or explicit test loopback), targets the exact S3 bucket/key, and header-signs consistently."""
    try:
        parts = urlsplit(str(url or "").strip())
    except Exception:
        return False, "Malformed presigned URL.", None

    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    is_loopback = host in _LOOPBACK_HOSTS
    if scheme != "https":
        if not (allow_insecure_loopback_for_tests and scheme == "http" and is_loopback):
            return False, f"Presigned URL must use HTTPS (got scheme '{parts.scheme or 'none'}').", None
    if parts.username or parts.password:
        return False, "Presigned URL must not contain embedded userinfo credentials.", None
    if parts.fragment:
        return False, "Presigned URL must not contain URL fragments.", None
    if not host:
        return False, "Presigned URL is missing hostname.", None

    if not (allow_insecure_loopback_for_tests and is_loopback):
        if host not in _allowed_s3_hosts(bucket, region):
            return False, f"Presigned URL host '{host}' does not match AWS S3 bucket '{bucket}' in region '{region}'.", None

    raw_path = parts.path or ""
    decoded_path = unquote(raw_path)
    if ".." in decoded_path.split("/") or "\\" in decoded_path or "\x00" in decoded_path:
        return False, "Presigned URL path contains unsafe traversal characters.", None

    virtual_path = f"/{expected_key}"
    path_style = f"/{bucket}/{expected_key}"
    if host.startswith(f"{bucket}.") and not is_loopback:
        path_ok = decoded_path == virtual_path
    else:
        path_ok = decoded_path in (virtual_path, path_style)
    if not path_ok:
        return False, f"Presigned URL path '{decoded_path}' does not match authorized key '{expected_key}'.", None

    qs = parse_qs(parts.query, keep_blank_values=False)
    is_v4 = all(k in qs for k in ("X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date", "X-Amz-Expires", "X-Amz-SignedHeaders", "X-Amz-Signature"))
    if not is_v4 and not (allow_insecure_loopback_for_tests and is_loopback):
        return False, "Presigned URL is missing required AWS SigV4 query parameters.", None

    if is_v4:
        cred_val = (qs.get("X-Amz-Credential") or [""])[0]
        cred_parts = cred_val.split("/")
        if len(cred_parts) >= 5 and not (allow_insecure_loopback_for_tests and is_loopback):
            if cred_parts[2] != region or cred_parts[3] != "s3":
                return False, f"Presigned URL credential scope does not match region '{region}' / service 's3'.", None
        signed = parse_signed_headers(url)
        req_lower = {str(k).lower(): str(v) for k, v in (required_headers or {}).items()}
        for sh in signed:
            if sh in ("host", "content-type"):
                continue
            if sh == "x-amz-checksum-sha256":
                if checksum_mode == "none":
                    return False, "Presigned URL signs x-amz-checksum-sha256 while checksum_mode is 'none'.", None
                if not expected_sha256_base64 and "x-amz-checksum-sha256" not in req_lower:
                    return False, "Presigned URL signs x-amz-checksum-sha256 without expected_sha256_base64.", None
                continue
            if sh == "x-amz-sdk-checksum-algorithm":
                if checksum_mode == "none":
                    return False, "Presigned URL signs x-amz-sdk-checksum-algorithm while checksum_mode is 'none'.", None
                continue
            if sh not in req_lower:
                return False, f"Presigned URL signed header '{sh}' is missing from object required_headers.", None
        if "x-amz-server-side-encryption" in req_lower and "x-amz-server-side-encryption" not in signed and not (allow_insecure_loopback_for_tests and is_loopback):
            return False, "required_headers includes x-amz-server-side-encryption but URL does not sign it.", None

    exp_dt = parse_presigned_expiry(url)
    return True, None, exp_dt


def _load_schema() -> dict[str, Any]:
    return json.loads((config.schemas_dir() / "upload-auth.schema.json").read_text(encoding="utf-8"))


def _check_auth_file_security(path: Path, *, check_permissions: bool = True) -> tuple[bool, bool, str | None]:
    """Return (exists_ok, perm_ok, error_message)."""
    try:
        st = path.lstat()
    except OSError:
        return False, False, f"Upload authorization file not found: {path}"
    if stat.S_ISLNK(st.st_mode):
        return True, False, f"Refusing symlink for upload authorization file: {path}"
    if not stat.S_ISREG(st.st_mode):
        return True, False, f"Upload authorization path must be a regular file: {path}"
    mode = stat.S_IMODE(st.st_mode)
    if check_permissions and (mode & 0o077) != 0:
        return True, False, (
            f"Upload authorization file {path} has overly permissive mode {oct(mode)}; "
            f"restrict permissions with: chmod 600 {path}"
        )
    if mode & stat.S_IWOTH:
        return True, False, f"Upload authorization file {path} is world-writable."
    return True, True, None


def load_and_validate_upload_auth(
    auth_path: str | Path | None,
    *,
    expected_project_id: str | None = None,
    expected_service_tag: str | None = None,
    expected_run_id: str | None = None,
    now: _dt.datetime | None = None,
    check_permissions: bool = True,
    allow_insecure_loopback_for_tests: bool = False,
) -> UploadValidationResult:
    """Load, permission-check, schema-validate, and scope-check an S3 upload authorization JSON file."""
    if not auth_path or not str(auth_path).strip():
        return UploadValidationResult(valid=False, auth_missing=True, errors=["No upload authorization file configured."])

    p = Path(str(auth_path).strip()).expanduser()
    exists_ok, perm_ok, sec_err = _check_auth_file_security(p, check_permissions=check_permissions)
    if not exists_ok:
        return UploadValidationResult(valid=False, auth_missing=True, errors=[sec_err or "Upload authorization file not found."])
    if not perm_ok:
        return UploadValidationResult(valid=False, permission_error=True, errors=[sec_err or "Unsafe file permissions on upload authorization file."])

    try:
        raw_text = p.read_text(encoding="utf-8")
        raw = json.loads(raw_text)
    except (OSError, ValueError) as exc:
        return UploadValidationResult(valid=False, errors=[f"Unable to parse upload authorization JSON: {exc}"])

    if not isinstance(raw, dict):
        return UploadValidationResult(valid=False, errors=["Upload authorization JSON root must be an object."])

    # Immediately register every URL/header secret before any error formatting occurs.
    raw_objects = raw.get("objects")
    if isinstance(raw_objects, dict):
        for entry in raw_objects.values():
            if isinstance(entry, dict):
                for ufield in ("put_url", "head_url"):
                    uval = entry.get(ufield)
                    if isinstance(uval, str) and uval:
                        register_secret(uval)
                        if "?" in uval:
                            register_secret(uval.split("?", 1)[1])

    errors: list[str] = []
    warnings: list[str] = []
    try:
        jsonschema.validate(instance=raw, schema=_load_schema())
    except jsonschema.ValidationError as exc:
        errors.append(f"Authorization schema error: {redact(exc.message)}")
        return UploadValidationResult(valid=False, errors=errors)

    try:
        region = validate_aws_region(raw.get("region"))
        bucket = validate_bucket_name(raw.get("bucket"))
        project_id = validate_project_id(raw.get("project_id"))
        service_tag = validate_service_tag(raw.get("service_tag"))
        run_id = validate_run_id(raw.get("run_id"))
    except ValueError as exc:
        errors.append(str(exc))
        return UploadValidationResult(valid=False, errors=errors)

    expected_prefix = build_object_prefix(project_id, service_tag, run_id)
    if raw.get("key_prefix") != expected_prefix:
        errors.append(f"key_prefix '{raw.get('key_prefix')}' must equal '{expected_prefix}'.")

    if expected_project_id:
        try:
            exp_pid = validate_project_id(expected_project_id)
            if pid_mismatch := (project_id != exp_pid):
                _ = pid_mismatch
                errors.append(f"Authorization project_id '{project_id}' does not match configured project '{exp_pid}'.")
        except ValueError as exc:
            errors.append(str(exc))

    if expected_service_tag:
        exp_stag = str(expected_service_tag).strip()
        if exp_stag and exp_stag != "UNKNOWN" and service_tag != exp_stag:
            errors.append(f"Authorization service_tag '{service_tag}' does not match server Service Tag '{exp_stag}'.")

    if expected_run_id and run_id != str(expected_run_id).strip():
        errors.append(f"Authorization run_id '{run_id}' does not match run '{expected_run_id}'.")

    now_utc = (now or _dt.datetime.now(_dt.timezone.utc))
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=_dt.timezone.utc)

    cfg_exp = parse_iso(raw.get("expires_at"))
    if cfg_exp is None:
        errors.append("Invalid ISO-8601 expires_at timestamp in upload authorization.")
    elif cfg_exp.tzinfo is None:
        cfg_exp = cfg_exp.replace(tzinfo=_dt.timezone.utc)

    expired = bool(cfg_exp is not None and now_utc >= cfg_exp)
    earliest_exp = cfg_exp

    checksum_mode = str(raw.get("checksum_mode") or "sha256")
    parsed_objs: dict[str, AuthorizedObject] = {}
    for obj_name, entry in (raw_objects or {}).items():
        try:
            validate_object_name(obj_name)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        expected_key = expected_prefix + obj_name
        if entry.get("key") != expected_key:
            errors.append(f"Object '{obj_name}' key '{entry.get('key')}' does not match deterministic key '{expected_key}'.")
            continue

        req_headers = dict(entry.get("required_headers") or {})
        put_ok, put_err, url_exp = validate_presigned_url_target(
            entry["put_url"],
            bucket,
            region,
            expected_key,
            required_headers=req_headers,
            checksum_mode=checksum_mode,
            expected_sha256_base64=entry.get("expected_sha256_base64"),
            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        )
        if not put_ok:
            errors.append(f"Object '{obj_name}' put_url invalid: {redact(put_err or '')}")

        head_url = entry.get("head_url")
        if head_url:
            head_ok, head_err, _ = validate_presigned_url_target(
                head_url,
                bucket,
                region,
                expected_key,
                required_headers={},
                checksum_mode="none",
                allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
            )
            if not head_ok:
                errors.append(f"Object '{obj_name}' head_url invalid: {redact(head_err or '')}")

        obj_exp = parse_iso(entry.get("expires_at")) if entry.get("expires_at") else None
        if obj_exp and obj_exp.tzinfo is None:
            obj_exp = obj_exp.replace(tzinfo=_dt.timezone.utc)
        for cand_exp in (url_exp, obj_exp):
            if cand_exp is not None:
                if earliest_exp is None or cand_exp < earliest_exp:
                    earliest_exp = cand_exp
                if now_utc >= cand_exp:
                    expired = True

        parsed_objs[obj_name] = AuthorizedObject(
            name=obj_name,
            key=expected_key,
            put_url=entry["put_url"],
            head_url=head_url,
            content_type=entry.get("content_type"),
            expires_at=entry.get("expires_at") or (url_exp.isoformat() if url_exp else raw.get("expires_at")),
            expected_sha256_base64=entry.get("expected_sha256_base64"),
            required_headers=req_headers,
        )

    if "upload-manifest.json" not in parsed_objs and not errors:
        warnings.append("upload-manifest.json is not in authorized objects list.")
    if "evidence.zip" not in parsed_objs and not errors:
        warnings.append("evidence.zip is not in authorized objects list.")

    if expired:
        exp_str = earliest_exp.isoformat() if earliest_exp else str(raw.get("expires_at"))
        errors.append(f"Upload authorization has expired (expired_at={exp_str}). Request a refreshed upload authorization.")

    cfg = UploadAuthConfig(
        schema_version=str(raw["schema_version"]),
        auth_type=str(raw["auth_type"]),
        generated_at=str(raw["generated_at"]),
        expires_at=str(raw["expires_at"]),
        region=region,
        bucket=bucket,
        project_id=project_id,
        service_tag=service_tag,
        run_id=run_id,
        key_prefix=expected_prefix,
        checksum_mode=checksum_mode,
        sse_algorithm=raw.get("sse_algorithm"),
        kms_key_id=raw.get("kms_key_id"),
        notes=raw.get("notes"),
        objects=parsed_objs,
        source_path=str(p.resolve()),
    )

    return UploadValidationResult(
        valid=len(errors) == 0,
        expired=expired,
        errors=errors,
        warnings=warnings,
        config=cfg,
        effective_expires_at=earliest_exp.isoformat() if earliest_exp else cfg.expires_at,
    )


def check_s3_endpoint_connectivity(bucket: str, region: str, timeout_s: float = 5.0) -> tuple[bool, str]:
    """Perform a lightweight read-only TLS handshake check to S3 endpoint (modifies nothing)."""
    try:
        b = validate_bucket_name(bucket)
        r = validate_aws_region(region)
    except ValueError as exc:
        return False, str(exc)

    host = f"{b}.s3.{r}.amazonaws.com"
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher()
                proto = ssock.version()
                return True, f"TLS handshake to {host}:443 succeeded ({proto}, {cipher[0] if cipher else 'tls'})."
    except OSError as exc:
        return False, f"S3 connectivity check to {host}:443 failed: {redact(str(exc))}"

