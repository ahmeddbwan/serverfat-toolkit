"""Central paths and constants.

All locations can be overridden with environment variables so that the
toolkit can run from read-only media, USB sticks, or isolated test sandboxes.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

_DEFAULT_TOOLKIT_DIR = Path(__file__).resolve().parent.parent


def toolkit_dir() -> Path:
    return Path(os.environ.get("SERVERFAT_HOME", _DEFAULT_TOOLKIT_DIR))


def profiles_dir() -> Path:
    return toolkit_dir() / "profiles"


def schemas_dir() -> Path:
    return toolkit_dir() / "schemas"


def templates_dir() -> Path:
    return toolkit_dir() / "templates"


def packages_dir() -> Path:
    return toolkit_dir() / "packages"


def vendor_dir() -> Path:
    return packages_dir() / "vendor"


def apt_bundle_dir() -> Path:
    return packages_dir() / "apt"


def third_party_dir() -> Path:
    return toolkit_dir() / "third_party"


def _default_state_dir() -> Path:
    if os.geteuid() == 0:
        return Path("/var/lib/serverfat")
    return Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "serverfat"


def _default_runtime_dir() -> Path:
    if os.geteuid() == 0:
        return Path("/run/serverfat")
    return Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / f"serverfat-{os.getuid()}"


def state_dir() -> Path:
    return Path(os.environ.get("SERVERFAT_STATE_DIR", _default_state_dir()))


def runtime_dir() -> Path:
    return Path(os.environ.get("SERVERFAT_RUNTIME_DIR", _default_runtime_dir()))


def tools_bin_dir() -> Path:
    return state_dir() / "bin"


def vendor_extract_dir() -> Path:
    return state_dir() / "vendor"


def settings_file() -> Path:
    return state_dir() / "settings.json"


def workstation_dir() -> Path:
    return state_dir() / "workstation"


def workstation_identity_file() -> Path:
    return workstation_dir() / "identity.json"


def workstation_key_file() -> Path:
    return workstation_dir() / "private_key.pem"


def upload_queue_dir() -> Path:
    return state_dir() / "upload_queue"


# Backward-compatible module-level defaults
TOOLKIT_DIR = toolkit_dir()
PROFILES_DIR = profiles_dir()
SCHEMAS_DIR = schemas_dir()
TEMPLATES_DIR = templates_dir()
PACKAGES_DIR = packages_dir()
VENDOR_DIR = vendor_dir()
APT_BUNDLE_DIR = apt_bundle_dir()
THIRD_PARTY_DIR = third_party_dir()
STATE_DIR = state_dir()
RUNTIME_DIR = runtime_dir()
TOOLS_BIN_DIR = tools_bin_dir()
VENDOR_EXTRACT_DIR = vendor_extract_dir()
SETTINGS_FILE = settings_file()


def results_root() -> Path:
    """Evidence root. Priority: env var, saved setting, toolkit dir (USB), state dir."""
    env = os.environ.get("SERVERFAT_RESULTS")
    if env:
        return Path(env)
    from app.util import read_json

    saved = read_json(settings_file(), {}).get("results_root")
    if saved:
        return Path(saved)
    candidate = toolkit_dir() / "results"
    try:
        candidate.mkdir(parents=True, exist_ok=True)
        probe = candidate / ".write-probe"
        probe.write_text("x")
        probe.unlink()
        return candidate
    except OSError:
        return state_dir() / "results"


def set_results_root(path: str | Path) -> Path:
    """Persist custom results root directory (e.g. persistent USB storage in Live OS)."""
    from app.util import read_json, write_json

    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    probe = resolved / ".write-probe"
    probe.write_text("x")
    probe.unlink()
    cfg = read_json(settings_file(), {})
    if not isinstance(cfg, dict):
        cfg = {}
    cfg["results_root"] = str(resolved)
    write_json(settings_file(), cfg)
    return resolved


WORKER_LOCK = "worker.lock"
TELEMETRY_INTERVAL_S = 5

UPLOAD_DESTINATIONS = ("local_only", "local_and_s3")
_DEFAULT_DELIVERY_SETTINGS: dict[str, Any] = {
    "destination": "local_only",
    "project_id": "",
    "api_base_url": "",
    "ca_bundle": "",
    "auto_upload": False,
    "bandwidth_limit_kbps": None,
    "connect_timeout_s": 15,
    "read_timeout_s": 120,
    "max_retries": 3,
    "multipart_threshold_mb": 64,
    "multipart_part_size_mb": 16,
}


def _validate_api_base_url(url: str) -> str:
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        return ""
    from urllib.parse import urlsplit

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme != "https" and not (scheme == "http" and host in ("127.0.0.1", "localhost", "::1")):
        raise ValueError(f"api_base_url must use https:// (got '{raw}').")
    if not parts.netloc or parts.username or parts.password:
        raise ValueError(f"Invalid api_base_url '{raw}'.")
    return raw


def get_delivery_settings() -> dict[str, Any]:
    """Return non-sensitive S3 delivery configuration persisted in settings.json."""
    from app.util import read_json

    cfg = read_json(settings_file(), {})
    raw = cfg.get("evidence_delivery") if isinstance(cfg, dict) else None
    out = dict(_DEFAULT_DELIVERY_SETTINGS)
    if isinstance(raw, dict):
        if raw.get("destination") in UPLOAD_DESTINATIONS:
            out["destination"] = str(raw["destination"])
        if raw.get("project_id") is not None:
            out["project_id"] = str(raw["project_id"]).strip()
        if raw.get("api_base_url") is not None:
            out["api_base_url"] = str(raw["api_base_url"]).strip().rstrip("/")
        if raw.get("ca_bundle") is not None:
            out["ca_bundle"] = str(raw["ca_bundle"]).strip()
        if "auto_upload" in raw:
            out["auto_upload"] = bool(raw["auto_upload"])
        bw = raw.get("bandwidth_limit_kbps")
        if bw is not None and bw != "":
            try:
                bw_int = int(bw)
                out["bandwidth_limit_kbps"] = bw_int if bw_int > 0 else None
            except (TypeError, ValueError):
                pass
        for key, lo, hi in (
            ("connect_timeout_s", 1, 120),
            ("read_timeout_s", 5, 1800),
            ("max_retries", 0, 10),
            ("multipart_threshold_mb", 5, 4096),
            ("multipart_part_size_mb", 5, 512),
        ):
            if key in raw and raw[key] is not None:
                try:
                    out[key] = max(lo, min(hi, int(raw[key])))
                except (TypeError, ValueError):
                    pass
    return out


def save_delivery_settings(updates: dict[str, Any]) -> dict[str, Any]:
    """Validate and atomically persist non-sensitive delivery settings."""
    from app.util import read_json, write_json

    current = get_delivery_settings()
    if "destination" in updates and updates["destination"] is not None:
        dest = str(updates["destination"]).strip()
        if dest not in UPLOAD_DESTINATIONS:
            raise ValueError(f"Unsupported evidence destination '{dest}'. Expected one of {UPLOAD_DESTINATIONS}.")
        current["destination"] = dest
    if "project_id" in updates and updates["project_id"] is not None:
        pid = str(updates["project_id"]).strip()
        if pid:
            from app.delivery.auth import validate_project_id
            validate_project_id(pid)
        current["project_id"] = pid
    if "api_base_url" in updates and updates["api_base_url"] is not None:
        current["api_base_url"] = _validate_api_base_url(str(updates["api_base_url"]))
    if "ca_bundle" in updates and updates["ca_bundle"] is not None:
        cb = str(updates["ca_bundle"]).strip()
        current["ca_bundle"] = str(Path(cb).expanduser()) if cb else ""
    if "auto_upload" in updates and updates["auto_upload"] is not None:
        current["auto_upload"] = bool(updates["auto_upload"])
    if "bandwidth_limit_kbps" in updates:
        bw = updates["bandwidth_limit_kbps"]
        if bw is None or bw == "" or bw == 0:
            current["bandwidth_limit_kbps"] = None
        else:
            bw_int = int(bw)
            if bw_int < 0:
                raise ValueError("bandwidth_limit_kbps must be positive or empty.")
            current["bandwidth_limit_kbps"] = bw_int or None
    for key, lo, hi in (
        ("connect_timeout_s", 1, 120),
        ("read_timeout_s", 5, 1800),
        ("max_retries", 0, 10),
        ("multipart_threshold_mb", 5, 4096),
        ("multipart_part_size_mb", 5, 512),
    ):
        if key in updates and updates[key] is not None:
            val = int(updates[key])
            if not (lo <= val <= hi):
                raise ValueError(f"{key} must be between {lo} and {hi}.")
            current[key] = val

    cfg = read_json(settings_file(), {})
    if not isinstance(cfg, dict):
        cfg = {}
    cfg["evidence_delivery"] = current
    write_json(settings_file(), cfg)
    return current
