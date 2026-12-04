"""Central paths and constants.

All locations can be overridden with environment variables so that the
toolkit can run from read-only media, USB sticks, or isolated test sandboxes.
"""
from __future__ import annotations

import os
from pathlib import Path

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
