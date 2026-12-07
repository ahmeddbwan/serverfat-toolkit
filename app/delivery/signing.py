"""Ed25519 request signing, verification, and S3 composite checksum helpers."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import os
import secrets
import stat
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from app.util import parse_iso, register_secret


def compute_key_id(public_key_b64: str) -> str:
    raw = base64.b64decode(public_key_b64.encode("ascii"))
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_ed25519_keypair() -> tuple[bytes, str, str]:
    """Return (private_pem_bytes, public_key_b64_raw32, key_id_sha256_prefix16)."""
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
    register_secret(priv_pem.decode("utf-8", errors="ignore"))
    return priv_pem, pub_b64, key_id


def save_private_key(path: Path, private_pem: bytes) -> Path:
    """Atomically write an Ed25519 private key PEM file with strict 0600 permissions."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    register_secret(private_pem.decode("utf-8", errors="ignore"))
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.chmod(tmp, 0o600)
        os.write(fd, private_pem)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def load_private_key(path: Path, *, check_permissions: bool = True) -> Ed25519PrivateKey:
    """Load an Ed25519 private key PEM file, rejecting symlinks and overly permissive modes."""
    p = Path(path)
    try:
        st = p.lstat()
    except OSError as exc:
        raise FileNotFoundError(f"Workstation private key not found: {p}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlink for workstation private key: {p}")
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Workstation private key must be a regular file: {p}")
    mode = stat.S_IMODE(st.st_mode)
    if check_permissions and (mode & 0o077) != 0:
        raise PermissionError(
            f"Workstation private key {p} has overly permissive mode {oct(mode)}; run: chmod 600 {p}"
        )
    raw = p.read_bytes()
    register_secret(raw.decode("utf-8", errors="ignore"))
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"Workstation key {p} is not an Ed25519 private key.")
    return key


def build_canonical_request(
    method: str,
    path_and_query: str,
    timestamp: str,
    nonce: str,
    body_sha256_hex: str,
) -> bytes:
    """Canonical string-to-sign shared verbatim with the AWS Lambda backend."""
    canonical = "\n".join([
        method.strip().upper(),
        path_and_query.strip() or "/",
        timestamp.strip(),
        nonce.strip(),
        body_sha256_hex.strip().lower(),
    ])
    return canonical.encode("utf-8")


def sign_request(
    private_key: Ed25519PrivateKey,
    *,
    installation_id: str,
    key_id: str,
    method: str,
    path_and_query: str,
    body: bytes = b"",
    now: _dt.datetime | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Produce Ed25519 authentication headers for ServerFAT delivery API requests."""
    ts_dt = (now or _dt.datetime.now(_dt.timezone.utc))
    if ts_dt.tzinfo is None:
        ts_dt = ts_dt.replace(tzinfo=_dt.timezone.utc)
    ts_str = ts_dt.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce_val = nonce or secrets.token_hex(16)
    body_hash = hashlib.sha256(body or b"").hexdigest()
    msg = build_canonical_request(method, path_and_query, ts_str, nonce_val, body_hash)
    sig_b64 = base64.b64encode(private_key.sign(msg)).decode("ascii")
    register_secret(sig_b64)
    return {
        "X-ServerFAT-Installation-Id": str(installation_id),
        "X-ServerFAT-Key-Id": str(key_id),
        "X-ServerFAT-Timestamp": ts_str,
        "X-ServerFAT-Nonce": nonce_val,
        "X-ServerFAT-Content-SHA256": body_hash,
        "X-ServerFAT-Signature": sig_b64,
    }


def _header_ci(headers: Mapping[str, str], name: str) -> str:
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
    """Verify Ed25519 signature, body SHA-256 digest, and timestamp skew."""
    ts_str = _header_ci(headers, "X-ServerFAT-Timestamp").strip()
    nonce_val = _header_ci(headers, "X-ServerFAT-Nonce").strip()
    content_hash = _header_ci(headers, "X-ServerFAT-Content-SHA256").strip().lower()
    sig_b64 = _header_ci(headers, "X-ServerFAT-Signature").strip()
    if not (ts_str and nonce_val and content_hash and sig_b64):
        return False, "Missing required ServerFAT authentication headers."

    ts_dt = parse_iso(ts_str)
    if ts_dt is None:
        return False, "Invalid X-ServerFAT-Timestamp header."
    if ts_dt.tzinfo is None:
        ts_dt = ts_dt.replace(tzinfo=_dt.timezone.utc)
    now_dt = now or _dt.datetime.now(_dt.timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=_dt.timezone.utc)
    if abs((now_dt - ts_dt).total_seconds()) > max_skew_seconds:
        return False, f"Request timestamp skew exceeded +/-{max_skew_seconds}s."

    expected_hash = hashlib.sha256(body or b"").hexdigest()
    if content_hash != expected_hash:
        return False, "X-ServerFAT-Content-SHA256 mismatch."

    try:
        pub_raw = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
        pub = Ed25519PublicKey.from_public_bytes(pub_raw)
        sig_raw = base64.b64decode(sig_b64.encode("ascii"), validate=True)
    except Exception:
        return False, "Malformed public key or signature encoding."

    msg = build_canonical_request(method, path_and_query, ts_str, nonce_val, content_hash)
    try:
        pub.verify(sig_raw, msg)
    except InvalidSignature:
        return False, "Invalid Ed25519 request signature."
    return True, "ok"


def compute_multipart_composite_sha256(part_raw_digests: list[bytes]) -> str:
    """Compute AWS S3 composite SHA-256 checksum string (`base64(sha256(concat))-<part_count>`)."""
    if not part_raw_digests:
        raise ValueError("Multipart composite checksum requires at least one part digest.")
    combined = hashlib.sha256(b"".join(part_raw_digests)).digest()
    return f"{base64.b64encode(combined).decode('ascii')}-{len(part_raw_digests)}"

