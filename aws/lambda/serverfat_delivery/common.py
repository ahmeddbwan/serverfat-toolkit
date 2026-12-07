"""Shared validation, Ed25519 signature verification, and canonical helpers for ServerFAT Lambda."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import re
from collections.abc import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ALLOWED_EVIDENCE_OBJECTS = (
    "evidence.zip",
    "results.json",
    "inventory.json",
    "summary.csv",
    "report.html",
    "SHA256SUMS",
    "upload-manifest.json",
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,126}[A-Za-z0-9]?$")


def validate_identifier(value: str | None, label: str, max_len: int = 64) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > max_len:
        raise ValueError(f"{label} must be non-empty and <= {max_len} characters.")
    if any(tok in raw for tok in ("/", "\\", "..", "\x00", "%")):
        raise ValueError(f"Unsafe path characters rejected in {label}.")
    if not _ID_RE.fullmatch(raw):
        raise ValueError(f"Invalid {label}: {raw!r}.")
    return raw


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def build_object_prefix(project_id: str, service_tag: str, run_id: str) -> str:
    pid = validate_identifier(project_id, "project_id", 64)
    stag = validate_identifier(service_tag, "service_tag", 64)
    rid = validate_identifier(run_id, "run_id", 128)
    return f"projects/{pid}/servers/{stag}/runs/{rid}/"


def parse_iso_utc(value: str | None) -> _dt.datetime | None:
    if not value or not isinstance(value, str):
        return None
    s = value.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


def build_canonical_request(
    method: str,
    path_and_query: str,
    timestamp: str,
    nonce: str,
    body_sha256_hex: str,
) -> bytes:
    canonical = "\n".join([
        method.strip().upper(),
        path_and_query.strip() or "/",
        timestamp.strip(),
        nonce.strip(),
        body_sha256_hex.strip().lower(),
    ])
    return canonical.encode("utf-8")


def header_ci(headers: Mapping[str, str], name: str) -> str:
    low = name.lower()
    for k, v in headers.items():
        if str(k).lower() == low:
            return str(v)
    return ""


def verify_signed_request(
    public_key_b64: str,
    *,
    method: str,
    path_and_query: str,
    body: bytes,
    headers: Mapping[str, str],
    now: _dt.datetime | None = None,
    max_skew_seconds: int = 300,
) -> tuple[bool, str]:
    ts_str = header_ci(headers, "X-ServerFAT-Timestamp").strip()
    nonce_val = header_ci(headers, "X-ServerFAT-Nonce").strip()
    content_hash = header_ci(headers, "X-ServerFAT-Content-SHA256").strip().lower()
    sig_b64 = header_ci(headers, "X-ServerFAT-Signature").strip()
    if not (ts_str and nonce_val and content_hash and sig_b64):
        return False, "Missing required authentication headers."

    ts_dt = parse_iso_utc(ts_str)
    if ts_dt is None:
        return False, "Invalid X-ServerFAT-Timestamp."
    now_dt = now or _dt.datetime.now(_dt.timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=_dt.timezone.utc)
    if abs((now_dt - ts_dt).total_seconds()) > max_skew_seconds:
        return False, f"Request timestamp skew exceeded +/-{max_skew_seconds}s."

    if content_hash != hashlib.sha256(body or b"").hexdigest():
        return False, "Content SHA-256 mismatch."

    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64.encode("ascii"), validate=True))
        sig = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception:
        return False, "Malformed key or signature encoding."

    msg = build_canonical_request(method, path_and_query, ts_str, nonce_val, content_hash)
    try:
        pub.verify(sig, msg)
    except InvalidSignature:
        return False, "Invalid Ed25519 signature."
    return True, "ok"

