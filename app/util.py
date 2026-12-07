"""Small shared helpers: safe command capture, atomic JSON IO, secret redaction."""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

# --------------------------------------------------------------------- time

def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def parse_iso(value: str | None) -> _dt.datetime | None:
    if not value:
        return None
    try:
        return _dt.datetime.fromisoformat(value)
    except ValueError:
        return None


def fmt_duration(seconds: float | int | None) -> str:
    if seconds is None:
        return "-"
    seconds = int(max(0, seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:d}:{m:02d}:{s:02d}"


# ----------------------------------------------------------------- secrets
_SECRETS: set[str] = set()
_PRESIGNED_URL_RE = re.compile(
    r"(https?://[^\s\"'<>?]+)\?([^\s\"'<>]*(?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|AWSAccessKeyId|Signature=)[^\s\"'<>]*)",
    re.IGNORECASE,
)
_SECRET_PATTERNS = [
    re.compile(r"(?i)(password|passwd|pwd|secret|auth_token|x-auth-token|token|authorization|credential|api_key)(\"?\s*[:=]\s*\"?)([^\s\",}]+)"),
    re.compile(r"(?i)(-(?:P)|--(?:bmc-password|password)\s+)(\S+)"),
    re.compile(r"(?i)(--(?:bmc-password|password)=)(\S+)"),
    re.compile(r"(?i)(Basic\s+|Bearer\s+)([A-Za-z0-9+/=._-]{8,})"),
    re.compile(r"(https?://[^/\s:@]+:)([^/\s@]+)(@)"),
    re.compile(r"(?i)(X-Amz-Signature|X-Amz-Security-Token|X-Amz-Credential|X-ServerFAT-Signature|aws_secret_access_key|aws_session_token)(\"?\s*[:=]\s*\"?)([^\s\",}&]+)"),
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    re.compile(r"\bsf_enr_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
]
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)password|passwd|secret|auth_token|x-auth-token|token|authorization|credential|api_key|"
    r"put_url|head_url|presigned_url|signed_url|upload_url|upload_urls|part_urls|aws_secret|aws_session|aws_access_key|"
    r"x-amz-signature|x-amz-security-token|x-serverfat-signature|private_key|private_key_pem|enrollment_token"
)


def register_secret(value: str | None) -> None:
    """Register a runtime secret so it is scrubbed from every written artifact."""
    if value and len(value) >= 3:
        _SECRETS.add(value)


def clear_secrets() -> None:
    """Clear registered runtime secrets (primarily for test isolation)."""
    _SECRETS.clear()


def redact(text: str) -> str:
    if not text:
        return text
    for secret in sorted(_SECRETS, key=len, reverse=True):
        text = text.replace(secret, "********")
    text = _PRESIGNED_URL_RE.sub(lambda m: f"{m.group(1)}?<REDACTED_PRESIGNED_QUERY>", text)
    text = _SECRET_PATTERNS[0].sub(lambda m: m.group(1) + m.group(2) + "********", text)
    text = _SECRET_PATTERNS[1].sub(lambda m: m.group(1) + "********", text)
    text = _SECRET_PATTERNS[2].sub(lambda m: m.group(1) + "********", text)
    text = _SECRET_PATTERNS[3].sub(lambda m: m.group(1) + "********", text)
    text = _SECRET_PATTERNS[4].sub(lambda m: m.group(1) + "********" + m.group(3), text)
    text = _SECRET_PATTERNS[5].sub(lambda m: m.group(1) + m.group(2) + "********", text)
    text = _SECRET_PATTERNS[6].sub("********", text)
    text = _SECRET_PATTERNS[7].sub("********", text)
    text = _SECRET_PATTERNS[8].sub("********", text)
    return text


def sanitize_url_for_display(url: str | None) -> str:
    """Return URL scheme + host + path without query string or fragment."""
    if not url:
        return ""
    try:
        parts = urlsplit(str(url).strip())
        if not parts.scheme or not parts.netloc:
            return redact(str(url).split("?", 1)[0])
        host = parts.hostname or parts.netloc
        netloc = f"{host}:{parts.port}" if parts.port else host
        clean = urlunsplit((parts.scheme, netloc, parts.path, "", ""))
        if parts.query:
            return f"{clean}?<REDACTED_PRESIGNED_QUERY>"
        return clean
    except Exception:
        return redact(str(url).split("?", 1)[0])


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.search(k):
                out[k] = "********" if v else v
            else:
                out[k] = redact_obj(v)
        return out
    return obj


# ---------------------------------------------------------------- file IO

def write_json(path: Path, data: Any) -> None:
    """Atomic JSON write (temp file + fsync + rename) with secret redaction."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(redact_obj(data), fh, indent=2, sort_keys=False, default=str)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path: Path, default: Any = None) -> Any:
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_text(path: Path, text: str, *, redact_secrets: bool = True) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(redact(text) if redact_secrets else text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_text(path: str | Path, default: str = "") -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return default


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_file_hex_and_b64(path: Path) -> tuple[str, str, int]:
    """Return (sha256_hex, sha256_base64, size_bytes) in a single streaming pass."""
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    digest = h.digest()
    return digest.hex(), base64.b64encode(digest).decode("ascii"), size


def safe_name(value: str, default: str = "UNKNOWN") -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", (value or "").strip()).strip("._")
    return value or default


# --------------------------------------------------------------- commands

def _is_safe_path_dir(p: Path) -> bool:
    """True if p is an existing, non-symlink, non-world-writable directory."""
    try:
        if not p.is_absolute():
            return False
        st = p.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return False
        if st.st_mode & 0o002:
            return False
        return True
    except OSError:
        return False


def tool_search_path() -> str:
    from app import config

    trusted = [
        str(config.tools_bin_dir()),
        "/usr/sbin",
        "/usr/bin",
        "/sbin",
        "/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
        "/opt/MegaRAID/perccli2",
        "/opt/MegaRAID/perccli",
        "/opt/dell/perccli2",
    ]
    vend = config.vendor_extract_dir()
    if _is_safe_path_dir(vend):
        trusted.append(str(vend))
        for p in sorted(vend.rglob("*")):
            if _is_safe_path_dir(p):
                trusted.append(str(p))

    env_dirs: list[str] = []
    for raw in os.environ.get("PATH", "").split(os.pathsep):
        if raw and os.path.isabs(raw) and _is_safe_path_dir(Path(raw)):
            env_dirs.append(raw)

    ordered: list[str] = []
    for d in trusted + env_dirs:
        if d not in ordered:
            ordered.append(d)
    return os.pathsep.join(ordered)


def which(binary: str) -> str | None:
    return shutil.which(binary, path=tool_search_path())


@dataclass
class Captured:
    argv: list[str]
    rc: int
    stdout: str
    stderr: str
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.rc == 0 and self.error is None


def terminate_process_group(proc: subprocess.Popen, grace_s: float = 2.0) -> None:
    """Terminate an entire process group cleanly (SIGTERM -> grace -> SIGKILL)."""
    if proc.poll() is not None:
        # Leader already gone: still reap any surviving members of its (own-session) process group.
        try:
            os.killpg(proc.pid, 0)
        except OSError:
            return
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        pass
    # Ensure no grandchild in the process group outlived the leader
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _set_pdeathsig() -> None:
    """Child dies (SIGKILL) if its parent (the ServerFAT worker) dies unexpectedly -> no orphaned stress processes."""
    try:
        import ctypes
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(1, signal.SIGKILL, 0, 0, 0)  # PR_SET_PDEATHSIG
    except Exception:
        pass


def _proc_starttime(pid: int) -> str | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def spawn_workload(argv: Iterable[str], *, stdout: Any = None, stderr: Any = None, env: dict | None = None,
                   cwd: str | None = None, registry: Path | None = None, name: str = "") -> subprocess.Popen:
    """Start a stress/benchmark workload in its own session with parent-death protection and (optionally)
    register its process group so an emergency stop can reap stragglers even if the worker was SIGKILLed."""
    proc = subprocess.Popen(
        [str(a) for a in argv], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=env, cwd=cwd,
        start_new_session=True, preexec_fn=_set_pdeathsig,
    )
    if registry is not None:
        try:
            from app.contracts import WorkloadEntry, append_workload_entry
            append_workload_entry(
                registry,
                WorkloadEntry(
                    pid=proc.pid,
                    pgid=proc.pid,
                    starttime=_proc_starttime(proc.pid),
                    argv0=os.path.basename(str(list(argv)[0])),
                    name=name,
                ),
            )
        except Exception:
            pass
    return proc


def reap_registered_workloads(registry: Path) -> list[int]:
    """SIGKILL any still-running registered workload process group (start-time checked against pid reuse)."""
    from app.contracts import read_workload_entries
    killed: list[int] = []
    for ent in read_workload_entries(registry):
        pid = ent.get("pid")
        if not isinstance(pid, int) or pid <= 1:
            continue
        st = _proc_starttime(pid)
        if st is None or (ent.get("starttime") and st != ent.get("starttime")):
            continue
        try:
            os.killpg(ent.get("pgid") or pid, signal.SIGKILL)
            killed.append(pid)
        except OSError:
            pass
    return killed


def capture(argv: Iterable[str], timeout: float = 60, env: dict | None = None,
            input_text: str | None = None) -> Captured:
    """Run a short read-only command (no shell) and capture output safely."""
    argv = [str(a) for a in argv]
    exe = which(argv[0]) if not os.path.isabs(argv[0]) else argv[0]
    if not exe:
        return Captured(argv, 127, "", "", error=f"{argv[0]} not found")
    run_env = dict(os.environ, LC_ALL="C", LANG="C", PATH=tool_search_path())
    if env:
        run_env.update(env)
    try:
        proc = subprocess.Popen(
            [exe] + argv[1:],
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=run_env,
            errors="replace",
            start_new_session=True,
        )
    except OSError as exc:
        return Captured(argv, 126, "", "", error=str(exc))
    try:
        stdout, stderr = proc.communicate(input=input_text, timeout=timeout)
        return Captured(argv, proc.returncode, stdout or "", stderr or "")
    except subprocess.TimeoutExpired:
        terminate_process_group(proc, grace_s=2.0)
        try:
            stdout, stderr = proc.communicate(timeout=1.0)
        except Exception:
            stdout, stderr = "", ""
        return Captured(argv, 124, stdout or "", stderr or "", error=f"timeout after {timeout}s")


def boot_id() -> str:
    return read_text("/proc/sys/kernel/random/boot_id").strip()


def human_bytes(n: float | int | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if abs(n) < 1024 or unit == "PiB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return str(n)


def meminfo() -> dict[str, int]:
    """/proc/meminfo in bytes."""
    out = {}
    for line in read_text("/proc/meminfo").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            try:
                val = int(parts[1])
            except ValueError:
                continue
            if len(parts) > 2 and parts[2] == "kB":
                val *= 1024
            out[parts[0].rstrip(":")] = val
    return out
