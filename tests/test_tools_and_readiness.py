"""Tests for tool detection, version compatibility, vendor extraction, and Live/VM readiness."""
from __future__ import annotations

import io
import tarfile
from pathlib import Path

from app.models import ReadinessStatus
from app.preparation import readiness, tools
from app.util import Captured


def test_tool_version_compatibility():
    assert tools.version_ok("0.17.06", "0.13") is True
    assert tools.version_ok("0.12.1", "0.13") is False
    assert tools.version_ok("3.36", "3.16") is True
    assert tools.version_ok("2.9", "3.16") is False


def test_turbostat_wrapper_detected_as_missing(monkeypatch):
    monkeypatch.setattr(tools, "which", lambda b: "/usr/bin/turbostat" if b == "turbostat" else None)
    monkeypatch.setattr(
        tools,
        "capture",
        lambda *a, **kw: Captured(["turbostat", "--version"], 1, "", "WARNING: turbostat not found for kernel 6.8.0-151\nPlease install linux-tools-6.8.0-151"),
    )
    st = tools.probe(tools.TOOLS["turbostat"])
    assert st.status == "missing"
    assert "linux-tools" in st.detail


def test_vendor_tar_rejects_path_traversal(tmp_path, monkeypatch):
    import hashlib
    monkeypatch.setenv("SERVERFAT_HOME", str(tmp_path))
    vdir = tmp_path / "packages" / "vendor"
    vdir.mkdir(parents=True)
    evil = vdir / "perccli2_evil.tar.gz"
    with tarfile.open(evil, "w:gz") as tf:
        info = tarfile.TarInfo("../../etc/evil")
        data = b"bad"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    (vdir / "SHA256SUMS").write_text(f"{hashlib.sha256(evil.read_bytes()).hexdigest()}  perccli2_evil.tar.gz\n")

    res = tools.extract_vendor_packages()
    assert res["errors"]
    assert "Unsafe tar member path rejected" in res["errors"][0]


def test_vendor_binary_extraction_and_discovery(tmp_path, monkeypatch):
    import hashlib
    monkeypatch.setenv("SERVERFAT_HOME", str(tmp_path))
    vdir = tmp_path / "packages" / "vendor"
    vdir.mkdir(parents=True)
    arc = vdir / "mlc_v3.11.tgz"
    with tarfile.open(arc, "w:gz") as tf:
        info = tarfile.TarInfo("Linux/mlc")
        script = b"#!/bin/sh\necho 'Intel(R) Memory Latency Checker - Linux v3.11a'\n"
        info.size = len(script)
        tf.addfile(info, io.BytesIO(script))
    (vdir / "SHA256SUMS").write_text(f"{hashlib.sha256(arc.read_bytes()).hexdigest()}  mlc_v3.11.tgz\n")

    res = tools.extract_vendor_packages()
    assert not res["errors"]
    assert len(res["extracted"]) == 1
    st = tools.probe(tools.TOOLS["mlc"])
    assert st.status == "ready"
    assert st.version == "3.11a"


def test_vendor_rejects_missing_or_tampered_sha256sums(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_HOME", str(tmp_path))
    vdir = tmp_path / "packages" / "vendor"
    vdir.mkdir(parents=True)
    arc = vdir / "mlc_v3.11.tgz"
    with tarfile.open(arc, "w:gz") as tf:
        info = tarfile.TarInfo("Linux/mlc")
        script = b"#!/bin/sh\necho ok\n"
        info.size = len(script)
        tf.addfile(info, io.BytesIO(script))

    # Missing manifest must fail closed
    res_missing = tools.extract_vendor_packages()
    assert res_missing["errors"] and not res_missing["extracted"]

    # Wrong hash must fail closed
    (vdir / "SHA256SUMS").write_text(f"{'0' * 64}  mlc_v3.11.tgz\n")
    res_bad = tools.extract_vendor_packages()
    assert res_bad["errors"] and not res_bad["extracted"]


def test_live_os_and_volatile_storage_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(readiness, "read_text", lambda p, d="": (
        "BOOT_IMAGE=/casper/vmlinuz boot=casper" if str(p) == "/proc/cmdline"
        else ("overlay / overlay rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n/dev/sdb1 /mnt/usb ext4 rw 0 0\n"
              if str(p) == "/proc/mounts" else "")
    ))
    monkeypatch.setattr(readiness, "capture", lambda *a, **kw: Captured(["systemd-detect-virt"], 0, "none\n", ""))
    monkeypatch.setattr(readiness, "_is_container_env", lambda _: False)
    env = readiness.detect_execution_environment()
    assert env["environment_type"] == "live_os"
    assert env["is_live_os"] is True
    assert any("persistent" in l.lower() for l in env["limitations"])

    persist = readiness.check_persistent_storage(tmp_path / "results")
    assert persist["is_volatile"] is True
    assert persist["persistent"] is False
    assert "/mnt/usb (ext4)" in persist["persistent_candidates"]

