"""Testing-tool catalog: detection, version verification, vendor extraction, STREAM build."""
from __future__ import annotations

import os
import re
import shutil
import stat
import tarfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from app import config
from app.preparation.integrity import verify_sha256_manifest
from app.util import capture, which


@dataclass(frozen=True)
class Tool:
    key: str
    binaries: tuple[str, ...]
    package: str | None                 # Ubuntu APT package (None = vendor/built)
    purpose: str
    version_args: tuple[str, ...] = ("--version",)
    version_regex: str = r"(\d+\.\d+(?:\.\d+)?)"
    min_version: str | None = None
    vendor: bool = False
    core: bool = False


TOOLS: dict[str, Tool] = {t.key: t for t in [
    Tool("dmidecode", ("dmidecode",), "dmidecode", "SMBIOS inventory", core=True),
    Tool("lshw", ("lshw",), "lshw", "Hardware discovery", ("-version",), core=True),
    Tool("lscpu", ("lscpu",), "util-linux", "CPU topology", core=True),
    Tool("lsblk", ("lsblk",), "util-linux", "Block device topology", core=True),
    Tool("lspci", ("lspci",), "pciutils", "PCIe inventory and link state", core=True),
    Tool("ip", ("ip",), "iproute2", "Network interfaces and routing", ("-V",), r"(\d{6}|\d+\.\d+\.\d+)", core=True),
    Tool("ethtool", ("ethtool",), "ethtool", "NIC inspection", core=True),
    Tool("numactl", ("numactl",), "numactl", "NUMA placement", ("--show",), r"()", core=True),
    Tool("stress-ng", ("stress-ng",), "stress-ng", "CPU/memory stress", min_version="0.13"),
    Tool("sysbench", ("sysbench",), "sysbench", "CPU benchmark", min_version="1.0"),
    Tool("memtester", ("memtester",), "memtester", "Memory integrity", (), r"memtester version (\d+\.\d+\.\d+)"),
    Tool("fio", ("fio",), "fio", "Storage benchmark", min_version="3.16"),
    Tool("smartctl", ("smartctl",), "smartmontools", "Disk SMART health", min_version="7.0"),
    Tool("nvme", ("nvme",), "nvme-cli", "NVMe health", ("version",)),
    Tool("iperf3", ("iperf3",), "iperf3", "Network throughput", min_version="3.7"),
    Tool("ping", ("ping",), "iputils-ping", "Peer reachability / jumbo frames", ("-V",)),
    Tool("perftest", ("ib_write_bw",), "perftest", "RDMA bandwidth", ("--version",)),
    Tool("mstflint", ("mstflint",), "mstflint", "NVIDIA/Mellanox firmware query", ("-v",)),
    Tool("turbostat", ("turbostat",), None, "CPU frequency/power/thermal (linux-tools-$(uname -r))", ("--version",)),
    Tool("sensors", ("sensors",), "lm-sensors", "Local hardware sensors", ("-v",)),
    Tool("rasdaemon", ("ras-mc-ctl",), "rasdaemon", "Hardware error (RAS) logging", ("--version",)),
    Tool("sysstat", ("mpstat",), "sysstat", "Performance monitoring", ("-V",)),
    Tool("ipmitool", ("ipmitool",), "ipmitool", "BMC sensors and SEL", ("-V",)),
    Tool("gcc", ("gcc",), "gcc", "Compile bundled STREAM benchmark", ("--version",)),
    Tool("stream", ("stream",), None, "STREAM memory bandwidth (built from third_party/stream)", ("--help",), r"()"),
    Tool("mlc", ("mlc", "mlc_internal"), None, "Intel Memory Latency Checker", ("--help",), r"v(\d+\.\d+[a-z]?)", vendor=True),
    Tool("perccli", ("perccli2", "perccli64", "perccli"), None, "Dell PERC controller utility",
         ("version",), r"(?:Ver(?:sion)?\s*[:=]?\s*)(\d+(?:\.\d+)+)", vendor=True),
]}


def _vtuple(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def version_ok(found: str | None, minimum: str | None) -> bool:
    if not minimum or not found:
        return True
    try:
        return _vtuple(found) >= _vtuple(minimum)
    except ValueError:
        return True


@dataclass
class ToolStatus:
    key: str
    path: str | None
    version: str | None
    status: str          # ready | missing | incompatible
    detail: str = ""
    package: str | None = None
    vendor: bool = False
    purpose: str = ""
    core: bool = False
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return self.__dict__.copy()


def turbostat_package() -> str:
    return f"linux-tools-{os.uname().release}"


def probe(tool: Tool) -> ToolStatus:
    path = None
    for b in tool.binaries:
        path = which(b)
        if path:
            break
    pkg = tool.package or (turbostat_package() if tool.key == "turbostat" else None)
    if not path:
        return ToolStatus(tool.key, None, None, "missing", "not installed", pkg, tool.vendor, tool.purpose, tool.core)
    version = None
    if tool.version_args or tool.key == "memtester":
        res = capture([path, *tool.version_args], timeout=15)
        text = (res.stdout or "") + "\n" + (res.stderr or "")
        if tool.version_regex and tool.version_regex != r"()":
            m = re.search(tool.version_regex, text)
            if m and m.group(1):
                version = m.group(1)
    if tool.key == "turbostat":
        res = capture([path, "--version"], timeout=15)
        txt = (res.stdout + res.stderr).lower()
        if "not found" in txt and "linux-tools" in txt:
            return ToolStatus(
                tool.key, path, None, "missing",
                "wrapper present but linux-tools for running kernel missing",
                pkg, False, tool.purpose, tool.core,
            )
    if tool.key == "stream" and not version:
        version = "bundled-openmp-1.0"
    if not version_ok(version, tool.min_version):
        return ToolStatus(
            tool.key, path, version, "incompatible",
            f"version {version} < required {tool.min_version}",
            pkg, tool.vendor, tool.purpose, tool.core,
        )
    return ToolStatus(tool.key, path, version or "unknown", "ready", "", pkg, tool.vendor, tool.purpose, tool.core)


def probe_all() -> dict[str, ToolStatus]:
    items = list(TOOLS.items())
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda kv: (kv[0], probe(kv[1])), items))
    return dict(results)


def _safe_extract_tar(archive: Path, dest: Path) -> list[str]:
    """Safely extract tar/tar.gz/tgz rejecting path traversal or unsafe links."""
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    extracted: list[str] = []
    with tarfile.open(archive, "r:*") as tf:
        for member in tf.getmembers():
            target = (dest_resolved / member.name).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise ValueError(f"Unsafe tar member path rejected: {member.name}")
            if member.issym() or member.islnk():
                raise ValueError(f"Unsafe tar link rejected: {member.name}")
        tf.extractall(dest_resolved)
        for member in tf.getmembers():
            if member.isfile():
                p = dest_resolved / member.name
                extracted.append(str(p))
                if p.name in ("perccli2", "perccli64", "perccli", "mlc", "mlc_internal"):
                    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return extracted


def extract_vendor_packages() -> dict[str, list[str]]:
    """Scan packages/vendor/ for SHA-256 verified vendor archives, binaries, or .debs."""
    vdir = config.vendor_dir()
    edest = config.vendor_extract_dir()
    summary: dict[str, list[str]] = {"extracted": [], "installed_debs": [], "errors": []}
    if not vdir.is_dir():
        return summary

    payloads = [
        item for item in sorted(vdir.iterdir())
        if not item.name.startswith(".")
        and item.name.lower() != "readme.md"
        and item.name not in ("SHA256SUMS", "SHA256SUMS.asc", "SHA256SUMS.sig")
    ]
    if not payloads:
        return summary

    ok_manifest, manifest_msg, _ = verify_sha256_manifest(vdir, [p.name for p in payloads])
    if not ok_manifest:
        summary["errors"].append(
            f"Vendor package verification failed: {manifest_msg} "
            "Record verified Dell/Intel SHA-256 digests in packages/vendor/SHA256SUMS before installation."
        )
        return summary

    edest.mkdir(parents=True, exist_ok=True)
    for item in payloads:
        lname = item.name.lower()
        try:
            if item.is_file() and lname.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
                sub = edest / re.sub(r"[^A-Za-z0-9._-]+", "_", item.stem)
                files = _safe_extract_tar(item, sub)
                summary["extracted"].extend(files)
            elif item.is_file() and lname.endswith(".deb"):
                if os.geteuid() == 0:
                    chk = capture(["dpkg-deb", "--info", str(item)], timeout=15)
                    if not chk.ok:
                        summary["errors"].append(f"{item.name}: invalid .deb package ({chk.stderr.strip() or chk.error})")
                        continue
                    res = capture(["dpkg", "-i", str(item)], timeout=120)
                    if res.ok:
                        summary["installed_debs"].append(item.name)
                    else:
                        summary["errors"].append(f"{item.name}: {res.stderr.strip() or res.error}")
                else:
                    summary["errors"].append(f"{item.name}: root privileges required to install .deb")
            elif item.is_file() and item.name in ("perccli2", "perccli64", "perccli", "mlc", "mlc_internal"):
                target = edest / item.name
                shutil.copy2(item, target)
                target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                summary["extracted"].append(str(target))
        except Exception as exc:
            summary["errors"].append(f"{item.name}: {exc}")
    return summary


def compile_stream(*, allow_non_openmp: bool = False) -> tuple[bool, str]:
    """Compile bundled OpenMP STREAM benchmark atomically into state tools_bin_dir."""
    src = config.third_party_dir() / "stream" / "stream_bench.c"
    if not src.is_file():
        return False, f"STREAM source missing: {src}"
    gcc = which("gcc")
    if not gcc:
        return False, "gcc is not installed"
    out_dir = config.tools_bin_dir()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_bin = out_dir / "stream"
    tmp_bin = out_dir / f".stream.tmp.{os.getpid()}"
    res = capture([gcc, "-O3", "-fopenmp", str(src), "-o", str(tmp_bin), "-lm"], timeout=60)
    if not res.ok and allow_non_openmp:
        res = capture([gcc, "-O3", str(src), "-o", str(tmp_bin), "-lm"], timeout=60)
    if not res.ok:
        tmp_bin.unlink(missing_ok=True)
        err = res.stderr.strip() or res.error or "gcc failed"
        if not allow_non_openmp:
            return False, f"OpenMP STREAM compilation failed ({err}); install gcc OpenMP support (libgomp)."
        return False, err
    tmp_bin.chmod(0o755)
    os.replace(tmp_bin, out_bin)
    return True, str(out_bin)
