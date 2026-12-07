"""Strict validation for AWS S3 presigned upload authorizations and endpoints."""
from __future__ import annotations

import datetime as _dt
import re
import socket
import ssl
from urllib.parse import parse_qs, unquote, urlsplit

from app.delivery.models import ALLOWED_EVIDENCE_OBJECTS
from app.util import redact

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

