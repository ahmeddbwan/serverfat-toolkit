"""One-time workstation enrollment, identity storage, and key rotation for ServerFAT."""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from app import __version__, config
from app.delivery.http_client import request_json
from app.delivery.signing import (
    generate_ed25519_keypair,
    load_private_key,
    save_private_key,
    sign_request,
)
from app.util import now_iso, read_json, redact, register_secret


def _write_identity_file(path: Path, data: dict[str, Any]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.chmod(tmp, 0o600)
        os.write(fd, (json.dumps(data, indent=2) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    os.chmod(path, 0o600)
    return path


def load_installation_identity() -> dict[str, Any] | None:
    """Return enrolled workstation identity metadata, or None if not enrolled."""
    p = config.workstation_identity_file()
    if not p.is_file():
        return None
    raw = read_json(p, None)
    if not isinstance(raw, dict) or not raw.get("installation_id"):
        return None
    return raw


def get_public_installation_identity() -> dict[str, Any]:
    """Return non-secret workstation identity summary safe for reports and run-state.json."""
    ident = load_installation_identity()
    if not ident:
        return {
            "enrolled": False,
            "installation_id": "",
            "label": "",
            "key_id": "",
            "hostname": socket.gethostname(),
        }
    return {
        "enrolled": True,
        "installation_id": str(ident.get("installation_id") or ""),
        "label": str(ident.get("label") or ""),
        "key_id": str(ident.get("key_id") or ""),
        "hostname": str(ident.get("hostname") or socket.gethostname()),
        "allowed_projects": list(ident.get("allowed_projects") or []),
        "enrolled_at": str(ident.get("enrolled_at") or ""),
    }


def get_enrollment_status(*, check_permissions: bool = True) -> dict[str, Any]:
    """Inspect local workstation enrollment files and private-key readiness."""
    ident = load_installation_identity()
    key_path = config.workstation_key_file()
    dcfg = config.get_delivery_settings()
    if not ident:
        return {
            "enrolled": False,
            "key_ready": False,
            "installation_id": "",
            "key_id": "",
            "label": "",
            "api_base_url": dcfg.get("api_base_url") or "",
            "allowed_projects": [],
            "allowed_service_tags": [],
            "error": "Workstation is not enrolled.",
        }
    key_ready = False
    key_err = ""
    try:
        load_private_key(key_path, check_permissions=check_permissions)
        key_ready = True
    except Exception as exc:
        key_err = redact(str(exc))

    return {
        "enrolled": True,
        "key_ready": key_ready,
        "installation_id": str(ident.get("installation_id") or ""),
        "key_id": str(ident.get("key_id") or ""),
        "label": str(ident.get("label") or ""),
        "hostname": str(ident.get("hostname") or ""),
        "api_base_url": str(ident.get("api_base_url") or dcfg.get("api_base_url") or ""),
        "ca_bundle": str(ident.get("ca_bundle") or dcfg.get("ca_bundle") or ""),
        "allowed_projects": list(ident.get("allowed_projects") or []),
        "allowed_service_tags": list(ident.get("allowed_service_tags") or []),
        "enrolled_at": str(ident.get("enrolled_at") or ""),
        "rotated_at": str(ident.get("rotated_at") or ""),
        "key_path": str(key_path),
        "identity_path": str(config.workstation_identity_file()),
        "error": key_err,
    }


def _normalize_api_url(api_base_url: str, *, allow_insecure_loopback_for_tests: bool = False) -> str:
    raw = str(api_base_url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("api_base_url is required.")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme != "https" and not (allow_insecure_loopback_for_tests and scheme == "http" and host in ("127.0.0.1", "localhost", "::1")):
        raise ValueError(f"Delivery control-plane URL must use https:// (got '{raw}').")
    if not parts.netloc or parts.username or parts.password:
        raise ValueError(f"Invalid api_base_url '{raw}'.")
    return raw


def enroll_installation(
    api_base_url: str,
    enrollment_token: str,
    *,
    label: str = "",
    default_project_id: str = "",
    ca_bundle: str = "",
    connect_timeout_s: float = 15.0,
    read_timeout_s: float = 30.0,
    allow_insecure_loopback_for_tests: bool = False,
) -> dict[str, Any]:
    """One-time workstation enrollment using a single-use token; stores 0600 Ed25519 key locally."""
    tok = str(enrollment_token or "").strip()
    if not tok:
        raise ValueError("enrollment_token must not be empty.")
    register_secret(tok)

    base = _normalize_api_url(api_base_url, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests)
    priv_pem, pub_b64, key_id = generate_ed25519_keypair()
    host = socket.gethostname()
    payload = {
        "enrollment_token": tok,
        "public_key_b64": pub_b64,
        "key_id": key_id,
        "label": str(label or host).strip(),
        "hostname": host,
        "toolkit_version": __version__,
    }

    resp = request_json(
        "POST",
        f"{base}/v1/enroll",
        body_obj=payload,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        ca_bundle=ca_bundle or None,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    if resp["status"] not in (200, 201) or not isinstance(resp.get("json"), dict):
        err_msg = ""
        if isinstance(resp.get("json"), dict):
            err_msg = str(resp["json"].get("error") or resp["json"].get("message") or "")
        raise RuntimeError(f"Enrollment failed (HTTP {resp['status']}): {redact(err_msg or 'rejected by server')}")

    body = resp["json"]
    inst_id = str(body.get("installation_id") or "").strip()
    if not inst_id:
        raise RuntimeError("Enrollment response missing installation_id.")

    save_private_key(config.workstation_key_file(), priv_pem)
    ident_record = {
        "schema_version": "1.0",
        "installation_id": inst_id,
        "key_id": key_id,
        "public_key_b64": pub_b64,
        "api_base_url": base,
        "ca_bundle": str(Path(ca_bundle).expanduser()) if ca_bundle else "",
        "label": str(body.get("label") or label or host),
        "hostname": host,
        "allowed_projects": list(body.get("allowed_projects") or []),
        "allowed_service_tags": list(body.get("allowed_service_tags") or []),
        "enrolled_at": str(body.get("enrolled_at") or now_iso()),
    }
    _write_identity_file(config.workstation_identity_file(), ident_record)

    settings_updates: dict[str, Any] = {
        "api_base_url": base,
        "ca_bundle": ident_record["ca_bundle"],
    }
    if default_project_id:
        settings_updates["project_id"] = default_project_id.strip()
    elif len(ident_record["allowed_projects"]) == 1:
        settings_updates["project_id"] = ident_record["allowed_projects"][0]
    try:
        config.save_delivery_settings(settings_updates)
    except Exception:
        # Loopback HTTP test URLs skip save_delivery_settings HTTPS rejection if needed; identity.json keeps base.
        pass

    return get_enrollment_status(check_permissions=True)


def rotate_installation_key(
    *,
    ca_bundle: str = "",
    connect_timeout_s: float = 15.0,
    read_timeout_s: float = 30.0,
    allow_insecure_loopback_for_tests: bool = False,
    check_permissions: bool = True,
) -> dict[str, Any]:
    """Rotate this workstation's Ed25519 keypair, authenticating with the active key first."""
    ident = load_installation_identity()
    if not ident:
        raise RuntimeError("Cannot rotate key: workstation is not enrolled.")
    inst_id = str(ident["installation_id"])
    old_key_id = str(ident["key_id"])
    base = str(ident.get("api_base_url") or config.get_delivery_settings().get("api_base_url") or "").strip().rstrip("/")
    eff_ca = str(ca_bundle or ident.get("ca_bundle") or config.get_delivery_settings().get("ca_bundle") or "").strip() or None

    old_priv = load_private_key(config.workstation_key_file(), check_permissions=check_permissions)
    new_pem, new_pub_b64, new_key_id = generate_ed25519_keypair()

    path_q = f"/v1/installations/{inst_id}/rotate-key"
    body_bytes = json.dumps(
        {"new_public_key_b64": new_pub_b64, "new_key_id": new_key_id},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    sig_headers = sign_request(
        old_priv,
        installation_id=inst_id,
        key_id=old_key_id,
        method="POST",
        path_and_query=path_q,
        body=body_bytes,
    )
    sig_headers["Content-Type"] = "application/json"

    resp = request_json(
        "POST",
        f"{base}{path_q}",
        headers=sig_headers,
        body_bytes=body_bytes,
        connect_timeout_s=connect_timeout_s,
        read_timeout_s=read_timeout_s,
        ca_bundle=eff_ca,
        allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
    )
    if resp["status"] != 200:
        err_msg = ""
        if isinstance(resp.get("json"), dict):
            err_msg = str(resp["json"].get("error") or resp["json"].get("message") or "")
        raise RuntimeError(f"Key rotation failed (HTTP {resp['status']}): {redact(err_msg or 'rejected')}")

    save_private_key(config.workstation_key_file(), new_pem)
    ident["key_id"] = new_key_id
    ident["public_key_b64"] = new_pub_b64
    ident["rotated_at"] = (resp.get("json") or {}).get("rotated_at") or now_iso()
    _write_identity_file(config.workstation_identity_file(), ident)
    return get_enrollment_status(check_permissions=True)


def check_control_plane_connectivity(
    api_base_url: str,
    *,
    ca_bundle: str = "",
    timeout_s: float = 5.0,
    allow_insecure_loopback_for_tests: bool = False,
) -> tuple[bool, str]:
    """Read-only reachability check to the ServerFAT delivery API."""
    try:
        base = _normalize_api_url(api_base_url, allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests)
        resp = request_json(
            "GET",
            f"{base}/v1/health",
            connect_timeout_s=timeout_s,
            read_timeout_s=timeout_s,
            ca_bundle=ca_bundle or None,
            allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
        )
        if 200 <= resp["status"] < 500:
            return True, f"Delivery API reachable at {base} (HTTP {resp['status']})."
        return False, f"Delivery API returned HTTP {resp['status']} at {base}."
    except Exception as exc:
        return False, f"Delivery API unreachable: {redact(str(exc))}"

