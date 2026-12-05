"""Bundle and vendor-package SHA-256 integrity verification (SF-001 / SF-002).

Refuses unverified offline APT bundles, wheel directories, or vendor packages.
Never accepts symlinks, path traversal, or world-writable directories/files.
"""
from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from app.util import capture, sha256_file, which

_SHA_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def _check_safe_node(path: Path, *, allow_dir: bool = False) -> str | None:
    try:
        st = path.lstat()
    except OSError as exc:
        return f"Cannot inspect {path}: {exc}"
    if stat.S_ISLNK(st.st_mode):
        return f"Symbolic link rejected for security: {path}"
    if allow_dir:
        if not stat.S_ISDIR(st.st_mode):
            return f"Expected directory, found non-directory: {path}"
    elif not stat.S_ISREG(st.st_mode):
        return f"Expected regular file, found special/non-regular file: {path}"
    if st.st_mode & 0o002:
        return f"World-writable permissions rejected: {path}"
    return None


def verify_sha256_manifest(
    directory: Path,
    filenames: list[str] | None = None,
    manifest_name: str = "SHA256SUMS",
) -> tuple[bool, str, dict[str, str]]:
    """Verify ``directory / manifest_name`` covers and matches SHA-256 digests of payload files.

    If ``filenames`` is None, every non-hidden regular file in ``directory`` (excluding manifest/sig/README)
    must appear in ``manifest_name`` and match its SHA-256 digest.
    """
    directory = Path(directory)
    err = _check_safe_node(directory, allow_dir=True)
    if err:
        return False, err, {}

    manifest = directory / manifest_name
    if not manifest.exists():
        return False, (
            f"Missing integrity manifest '{manifest}'. Refusing unverified local bundle; "
            f"generate verified SHA-256 checksums in {manifest_name}."
        ), {}
    err = _check_safe_node(manifest)
    if err:
        return False, err, {}

    # Optional detached GPG verification if operator supplies a trusted keyring
    keyring = os.environ.get("SERVERFAT_TRUSTED_GPG_KEYRING")
    if keyring:
        sig_path = next((directory / f"{manifest_name}{ext}" for ext in (".asc", ".sig") if (directory / f"{manifest_name}{ext}").is_file()), None)
        if not sig_path:
            return False, f"SERVERFAT_TRUSTED_GPG_KEYRING is set, but {manifest_name}.asc/.sig is missing.", {}
        if not which("gpg"):
            return False, "SERVERFAT_TRUSTED_GPG_KEYRING is set, but gpg is not installed.", {}
        gres = capture(["gpg", "--no-default-keyring", "--keyring", keyring, "--verify", str(sig_path), str(manifest)], timeout=15)
        if not gres.ok:
            return False, f"GPG signature verification failed for {manifest}: {gres.stderr.strip() or gres.error}", {}

    recorded: dict[str, str] = {}
    dir_resolved = directory.resolve()
    for raw_line in manifest.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _SHA_LINE_RE.match(line)
        if not m:
            return False, f"Malformed entry in {manifest}: {line[:80]}", {}
        digest, rel = m.group(1).lower(), m.group(2).strip()
        if rel.startswith("./"):
            rel = rel[2:]
        if os.path.isabs(rel) or ".." in Path(rel).parts:
            return False, f"Unsafe path traversal in {manifest}: {rel}", {}
        target = directory / rel
        if not target.exists():
            return False, f"Manifest file missing: {target}", {}
        terr = _check_safe_node(target)
        if terr:
            return False, terr, {}
        if target.resolve().parent != dir_resolved and not str(target.resolve()).startswith(str(dir_resolved) + os.sep):
            return False, f"Path escapes bundle directory: {rel}", {}
        actual = sha256_file(target)
        if actual != digest:
            return False, f"SHA-256 mismatch for {rel}: expected {digest}, got {actual}", {}
        recorded[rel] = actual

    if filenames is None:
        required = [
            p.name for p in sorted(directory.iterdir())
            if not p.name.startswith(".")
            and p.name not in (manifest_name, f"{manifest_name}.asc", f"{manifest_name}.sig")
            and p.name.lower() != "readme.md"
        ]
    else:
        required = list(filenames)

    if not required:
        return True, "No payload files to verify.", recorded

    missing_entries = [fn for fn in required if fn not in recorded]
    if missing_entries:
        return False, (
            f"Unverified file(s) missing from {manifest}: {', '.join(missing_entries[:5])}. "
            "Every local bundle/vendor file must have a verified SHA-256 entry."
        ), {}

    return True, f"Verified {len(required)} file(s) against {manifest_name}.", recorded

