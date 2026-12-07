"""Environment readiness checks and supported dependency installation."""
from __future__ import annotations

import fcntl
import os
import platform
import shutil
import tempfile
from pathlib import Path
from typing import Any

from app import config
from app.models import EnvironmentReport, ReadinessCheck, ReadinessStatus
from app.preparation.integrity import verify_sha256_manifest
from app.preparation.tools import TOOLS, ToolStatus, compile_stream, extract_vendor_packages, probe_all
from app.util import capture, meminfo, now_iso, read_json, read_text, which

_VOLATILE_FSTYPES = {"tmpfs", "ramfs", "overlay", "squashfs", "aufs"}


def _parse_os_release() -> tuple[str, str]:
    txt = read_text("/etc/os-release")
    data: dict[str, str] = {}
    for line in txt.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"')
    return data.get("ID", "unknown"), data.get("VERSION_ID", "unknown")


def _is_container_env(virt: str) -> bool:
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return True
    cgroup = read_text("/proc/1/cgroup")
    if any(tok in cgroup for tok in ("docker", "kubepods", "lxc", "containerd")):
        return True
    return virt in ("docker", "lxc", "lxc-libvirt", "systemd-nspawn", "podman", "wsl", "openvz")


def detect_execution_environment() -> dict[str, Any]:
    """Classify bare_metal | vm | container | live_os with clear limitations."""
    virt = "none"
    sdv = capture(["systemd-detect-virt"], timeout=5)
    if sdv.stdout.strip() and sdv.stdout.strip() != "none":
        virt = sdv.stdout.strip()

    is_container = _is_container_env(virt)

    cmdline = read_text("/proc/cmdline")
    root_fstype = _mount_for_path("/")["fstype"]
    is_live = (
        "boot=casper" in cmdline
        or "boot=live" in cmdline
        or Path("/run/live").exists()
        or Path("/cdrom/casper").exists()
        or (not is_container and root_fstype in ("overlay", "squashfs", "tmpfs"))
    )

    limitations: list[str] = []
    if is_container:
        env_type = "container"
        limitations.append(
            "Running inside a container: direct hardware access, SMBIOS, SMART, PCIe, and bare-metal "
            "performance results are NOT equivalent to bare-metal server validation."
        )
    elif virt != "none" and not is_live:
        env_type = "vm"
        limitations.append(
            f"Running inside a virtual machine ({virt}): virtualized CPU/memory/disk/NIC metrics are "
            "NOT equivalent to bare-metal Dell PowerEdge R760 qualification."
        )
    elif is_live:
        env_type = "live_os"
        limitations.append(
            "Running inside Ubuntu Live OS: reboot-based tests and cross-reboot resume require "
            "persistent evidence storage on external USB/disk (volatile overlay/tmpfs is lost on reboot)."
        )
    else:
        env_type = "bare_metal"

    if is_live and virt != "none":
        limitations.append(f"Live OS is also running under virtualization ({virt}).")

    return {
        "environment_type": env_type,
        "virtualization": virt,
        "is_container": is_container,
        "is_live_os": is_live,
        "limitations": limitations,
    }


def _mount_for_path(target: str | Path) -> dict[str, str]:
    resolved = str(Path(target).resolve()) if Path(target).exists() else str(Path(target).parent.resolve())
    best = {"mountpoint": "/", "device": "unknown", "fstype": "unknown"}
    best_len = -1
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) >= 3:
            dev, mnt, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
            if resolved == mnt or (mnt == "/" or resolved.startswith(mnt.rstrip("/") + "/")):
                if len(mnt) > best_len:
                    best_len = len(mnt)
                    best = {"mountpoint": mnt, "device": dev, "fstype": fstype}
    return best


def check_persistent_storage(path: str | Path) -> dict[str, Any]:
    """Check whether `path` resides on persistent (non-volatile) writable storage."""
    p = Path(path)
    probe_dir = p if p.exists() else p.parent
    mnt = _mount_for_path(probe_dir)
    fstype = mnt["fstype"]
    volatile = fstype in _VOLATILE_FSTYPES
    writable = False
    try:
        p.mkdir(parents=True, exist_ok=True)
        testf = p / ".serverfat_persist_probe"
        testf.write_text("ok")
        testf.unlink()
        writable = True
    except OSError:
        writable = False

    candidates: list[str] = []
    for line in read_text("/proc/mounts").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            dev, mp, ft, opts = parts[0], parts[1].replace("\\040", " "), parts[2], parts[3].split(",")
            if ft not in _VOLATILE_FSTYPES and dev.startswith("/dev/") and "rw" in opts:
                if mp.startswith(("/media", "/mnt", "/srv", "/var", "/opt")):
                    candidates.append(f"{mp} ({ft})")

    return {
        "path": str(p),
        "mountpoint": mnt["mountpoint"],
        "device": mnt["device"],
        "fstype": fstype,
        "is_volatile": volatile,
        "writable": writable,
        "persistent": writable and not volatile,
        "persistent_candidates": candidates,
    }


def _check_time_sync() -> ReadinessCheck:
    td = capture(["timedatectl", "show", "-p", "NTPSynchronized", "-p", "SystemClockSynchronized", "--value"], timeout=5)
    if td.ok:
        vals = [v.strip().lower() for v in td.stdout.splitlines()]
        if "yes" in vals:
            return ReadinessCheck("time_sync", "System Time & NTP Sync", "system", ReadinessStatus.READY,
                                  "Clock synchronized")
        return ReadinessCheck("time_sync", "System Time & NTP Sync", "system", ReadinessStatus.OPTIONAL,
                              "Clock not NTP-synchronized (timestamps use local RTC/UTC)",
                              "Verify system date/time or enable NTP if network available", optional=True)
    return ReadinessCheck("time_sync", "System Time & NTP Sync", "system", ReadinessStatus.OPTIONAL,
                          "timedatectl unavailable; using kernel UTC clock", optional=True)


def _check_monitoring_caps(tools: dict[str, ToolStatus]) -> tuple[ReadinessCheck, dict[str, bool]]:
    from app.monitoring.collector import sample_telemetry
    from app.safety.guards import valid_temp

    hwmon_present = any(Path("/sys/class/hwmon").glob("hwmon*")) if Path("/sys/class/hwmon").is_dir() else False
    thermal_zone = any(Path("/sys/class/thermal").glob("thermal_zone*")) if Path("/sys/class/thermal").is_dir() else False
    edac_present = any(Path("/sys/devices/system/edac/mc").glob("mc*")) if Path("/sys/devices/system/edac/mc").is_dir() else False
    sensors_ok = tools["sensors"].status == "ready"
    ipmi_ok = tools["ipmitool"].status == "ready" and (Path("/dev/ipmi0").exists() or Path("/dev/ipmidev/0").exists())
    tel, _ = sample_telemetry()
    valid_temps = [t for t in (tel.get("temperatures") or []) if valid_temp(t.get("temp_c")) is not None]
    cpu_temps = [t for t in valid_temps if str(t.get("category", "")).startswith("cpu")]
    caps = {
        "hwmon": hwmon_present,
        "thermal_zone": thermal_zone,
        "sensors": sensors_ok,
        "edac": edac_present,
        "ipmi": ipmi_ok,
        "readable_temps": bool(valid_temps),
        "cpu_temps": bool(cpu_temps),
    }
    if valid_temps:
        sources = [k for k in ("hwmon", "thermal_zone", "sensors", "ipmi") if caps[k]]
        chk = ReadinessCheck("monitoring", "Hardware Monitoring", "monitoring", ReadinessStatus.READY,
                             f"{len(valid_temps)} readable temp sensor(s) ({len(cpu_temps)} CPU); sources: {', '.join(sources) or 'sysfs'}")
    elif ipmi_ok:
        chk = ReadinessCheck("monitoring", "Hardware Monitoring", "monitoring", ReadinessStatus.READY,
                             "IPMI device available (local hwmon temps unavailable)")
    else:
        chk = ReadinessCheck("monitoring", "Hardware Monitoring", "monitoring", ReadinessStatus.REQUIRES_USER_ACTION,
                             "No readable hardware temperature sensors (hwmon/thermal_zone/lm-sensors/IPMI unavailable); high-risk stress tests will block",
                             "Install lm-sensors/ipmitool or configure Redfish iDRAC monitoring")
    return chk, caps


def _check_existing_hw_errors() -> ReadinessCheck:
    dmesg = capture(["dmesg", "-T", "--level=err,crit,alert,emerg"], timeout=10)
    if not dmesg.ok:
        dmesg = capture(["dmesg"], timeout=10)
    if not dmesg.ok:
        return ReadinessCheck("hw_errors", "Existing Critical Hardware Errors", "health", ReadinessStatus.UNAVAILABLE,
                              "Unable to read kernel ring buffer (dmesg)", optional=True)
    hits = []
    for line in dmesg.stdout.splitlines():
        low = line.lower()
        if any(k in low for k in ("mce:", "machine check", "uncorrectable", "fatal error", "pcie bus error", "i/o error")):
            hits.append(line.strip())
    if hits:
        return ReadinessCheck("hw_errors", "Existing Critical Hardware Errors", "health", ReadinessStatus.REQUIRES_USER_ACTION,
                              f"{len(hits)} pre-existing critical kernel error line(s) observed (e.g. {hits[0][:100]})",
                              "Inspect Hardware Health baseline before stress testing")
    return ReadinessCheck("hw_errors", "Existing Critical Hardware Errors", "health", ReadinessStatus.READY,
                          "No critical MCE/AER/I/O errors in kernel log")


def _check_drivers() -> ReadinessCheck:
    mods_txt = read_text("/proc/modules")
    loaded = {line.split()[0] for line in mods_txt.splitlines() if line.strip()}
    interesting = [m for m in ("megaraid_sas", "mpi3mr", "mpt3sas", "nvme", "mlx5_core", "ixgbe", "ice", "bnxt_en",
                               "tg3", "ipmi_si", "ipmi_devintf", "igen6_edac", "i10nm_edac", "skx_edac") if m in loaded]
    if interesting:
        return ReadinessCheck("drivers", "Hardware Kernel Drivers", "system", ReadinessStatus.READY,
                              f"Loaded: {', '.join(interesting)}")
    return ReadinessCheck("drivers", "Hardware Kernel Drivers", "system", ReadinessStatus.OPTIONAL,
                          "No enterprise RAID/NIC/EDAC kernel modules detected (expected in VMs/containers)",
                          optional=True)


def _check_network_up() -> tuple[ReadinessCheck, bool]:
    res = capture(["ip", "-o", "link", "show", "up"], timeout=5)
    if not res.ok:
        return ReadinessCheck("network", "Network Interfaces", "network", ReadinessStatus.UNAVAILABLE, "ip command unavailable"), False
    ifaces = []
    for line in res.stdout.splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            name = parts[1].strip().split("@")[0]
            if name != "lo":
                ifaces.append(name)
    if ifaces:
        return ReadinessCheck("network", "Network Interfaces", "network", ReadinessStatus.READY,
                              f"Up interfaces: {', '.join(ifaces[:8])}"), True
    return ReadinessCheck("network", "Network Interfaces", "network", ReadinessStatus.UNAVAILABLE,
                          "No non-loopback UP interfaces detected", "Verify link cabling if network tests are needed", optional=True), False


def assess_environment(run_config: dict[str, Any] | None = None, bmc_cfg: dict[str, Any] | None = None) -> EnvironmentReport:
    """Run all 18 readiness checks without modifying the system or starting tests."""
    run_config = run_config or {}
    settings = read_json(config.settings_file(), {})
    if not isinstance(settings, dict):
        settings = {}
    os_id, os_ver = _parse_os_release()
    kernel = platform.release()
    arch = platform.machine()
    is_root = os.geteuid() == 0
    env_info = detect_execution_environment()
    tools = probe_all()

    rroot = config.results_root()
    persist = check_persistent_storage(rroot)
    checks: list[ReadinessCheck] = []
    global_blockers: list[str] = []

    # 1. Ubuntu version
    if os_id == "ubuntu" and os_ver == "24.04":
        checks.append(ReadinessCheck("ubuntu_version", "Ubuntu Version", "os", ReadinessStatus.READY, "Ubuntu 24.04 LTS"))
    elif os_id == "ubuntu":
        checks.append(ReadinessCheck("ubuntu_version", "Ubuntu Version", "os", ReadinessStatus.OPTIONAL,
                                     f"Ubuntu {os_ver} (24.04 LTS is primary supported release)", optional=True))
    else:
        checks.append(ReadinessCheck("ubuntu_version", "Ubuntu Version", "os", ReadinessStatus.INCOMPATIBLE,
                                     f"{os_id} {os_ver} (Ubuntu 24.04 LTS expected)"))

    # 2. Kernel
    checks.append(ReadinessCheck("kernel", "Kernel Version", "os", ReadinessStatus.READY, kernel))

    # 3. Architecture
    if arch == "x86_64":
        checks.append(ReadinessCheck("arch", "CPU Architecture", "os", ReadinessStatus.READY, arch))
    else:
        checks.append(ReadinessCheck("arch", "CPU Architecture", "os", ReadinessStatus.INCOMPATIBLE,
                                     f"{arch} (x86_64 required)"))

    # 4. Privileges
    if is_root:
        checks.append(ReadinessCheck("privileges", "Root / Sudo Privileges", "os", ReadinessStatus.READY, "Running as root (UID 0)"))
    else:
        checks.append(ReadinessCheck("privileges", "Root / Sudo Privileges", "os", ReadinessStatus.REQUIRES_USER_ACTION,
                                     "Not running as root; SMBIOS, SMART, NVMe, and APT installation restricted",
                                     "Relaunch with: sudo ./serverfat.sh"))

    # 5. Execution environment (Live / VM / Container / Bare metal)
    etype = env_info["environment_type"]
    if etype == "bare_metal":
        checks.append(ReadinessCheck("exec_env", "Execution Environment", "os", ReadinessStatus.READY, "Bare-metal physical server"))
    else:
        checks.append(ReadinessCheck("exec_env", "Execution Environment", "os", ReadinessStatus.REQUIRES_USER_ACTION,
                                     f"Detected {etype} (virt={env_info['virtualization']}). Not equivalent to bare-metal qualification.",
                                     "Boot bare-metal Ubuntu 24.04 LTS for official FAT acceptance", optional=True))

    # 6. CPU resources
    cpus = os.cpu_count() or 0
    checks.append(ReadinessCheck("cpu_res", "Available CPU Resources", "resources",
                                 ReadinessStatus.READY if cpus >= 1 else ReadinessStatus.UNAVAILABLE,
                                 f"{cpus} logical CPUs online"))

    # 7. Memory
    mi = meminfo()
    total_gb = mi.get("MemTotal", 0) / (1024 ** 3)
    avail_gb = mi.get("MemAvailable", 0) / (1024 ** 3)
    checks.append(ReadinessCheck("mem_res", "Available Memory", "resources",
                                 ReadinessStatus.READY if avail_gb >= 1.0 else ReadinessStatus.REQUIRES_USER_ACTION,
                                 f"{avail_gb:.1f} GiB available / {total_gb:.1f} GiB total"))

    # 8. Disk space at results root
    try:
        du = shutil.disk_usage(rroot if rroot.exists() else rroot.parent)
        free_gb = du.free / (1024 ** 3)
        disk_status = ReadinessStatus.READY if free_gb >= 2.0 else ReadinessStatus.REQUIRES_USER_ACTION
        checks.append(ReadinessCheck("disk_space", "Evidence Disk Space", "storage", disk_status,
                                     f"{free_gb:.1f} GiB free at {rroot}",
                                     "" if free_gb >= 2.0 else "Free disk space or choose another evidence directory"))
    except OSError as exc:
        checks.append(ReadinessCheck("disk_space", "Evidence Disk Space", "storage", ReadinessStatus.UNAVAILABLE, str(exc)))

    # 9. Persistent evidence storage
    if persist["persistent"]:
        checks.append(ReadinessCheck("persistent_storage", "Persistent Evidence Storage", "storage", ReadinessStatus.READY,
                                     f"{rroot} on {persist['fstype']} ({persist['mountpoint']})"))
    elif not persist["writable"]:
        checks.append(ReadinessCheck("persistent_storage", "Persistent Evidence Storage", "storage",
                                     ReadinessStatus.REQUIRES_USER_ACTION,
                                     f"Evidence directory {rroot} is not writable",
                                     "Select a writable persistent evidence directory"))
        global_blockers.append(f"Evidence path {rroot} is not writable")
    else:
        cands = ", ".join(persist["persistent_candidates"][:3]) or "none detected"
        checks.append(ReadinessCheck("persistent_storage", "Persistent Evidence Storage", "storage",
                                     ReadinessStatus.REQUIRES_USER_ACTION,
                                     f"{rroot} is on volatile filesystem '{persist['fstype']}'; results will not survive reboot",
                                     f"Mount/select persistent storage (detected: {cands})"))

    # 10 & 11. Core tools + testing tools + versions
    for key, st in tools.items():
        if st.status == "ready":
            checks.append(ReadinessCheck(f"tool_{key}", f"Tool: {key}", "tools", ReadinessStatus.READY,
                                         f"{st.purpose} ({st.path})", version=st.version, package=st.package, optional=not st.core))
        elif st.status == "incompatible":
            checks.append(ReadinessCheck(f"tool_{key}", f"Tool: {key}", "tools", ReadinessStatus.INCOMPATIBLE,
                                         st.detail, f"Upgrade {st.package or key}", version=st.version, package=st.package, optional=not st.core))
        else:
            rstatus = ReadinessStatus.OPTIONAL if (st.vendor or not st.core) else ReadinessStatus.MISSING
            action = ("Place vendor package in packages/vendor/" if st.vendor
                      else ("Build bundled STREAM (requires gcc)" if key == "stream"
                            else f"Install package: {st.package or key}"))
            checks.append(ReadinessCheck(f"tool_{key}", f"Tool: {key}", "tools", rstatus,
                                         f"{st.purpose} — {st.detail}", action, package=st.package, optional=(st.vendor or not st.core)))

    # 12. Hardware drivers
    checks.append(_check_drivers())

    # 13. Network connectivity
    net_chk, _ = _check_network_up()
    checks.append(net_chk)

    # 14. Optional network test peers
    peer_ip = run_config.get("network_peer") or settings.get("network_peer")
    if peer_ip:
        checks.append(ReadinessCheck("net_peer", "Network Test Peer", "network", ReadinessStatus.READY,
                                     f"Configured peer: {peer_ip}", optional=True))
    else:
        checks.append(ReadinessCheck("net_peer", "Network Test Peer", "network", ReadinessStatus.OPTIONAL,
                                     "No iperf3 peer configured (throughput tests will be blocked until configured)",
                                     "Start ServerFAT peer mode on another host and enter peer IP", optional=True))

    # 15. Approved storage test targets
    approved = run_config.get("approved_storage_targets") or settings.get("approved_storage_targets") or []
    if approved:
        checks.append(ReadinessCheck("storage_targets", "Approved Storage Test Targets", "storage", ReadinessStatus.READY,
                                     f"{len(approved)} approved path(s): {', '.join(approved)}", optional=True))
    else:
        checks.append(ReadinessCheck("storage_targets", "Approved Storage Test Targets", "storage", ReadinessStatus.OPTIONAL,
                                     "No approved non-OS storage directory configured (fio write/read benchmarks blocked)",
                                     "Approve a non-OS test directory in Storage Testing", optional=True))

    # 16. System time & sync
    checks.append(_check_time_sync())

    # 17. Hardware monitoring capabilities
    mon_chk, _ = _check_monitoring_caps(tools)
    checks.append(mon_chk)

    # 18. Optional BMC/iDRAC connectivity
    bmc = bmc_cfg or settings.get("bmc")
    if bmc and bmc.get("host"):
        from app.adapters.redfish import probe_redfish

        ok, detail = probe_redfish(bmc)
        checks.append(ReadinessCheck("bmc_redfish", "BMC / iDRAC Redfish", "bmc",
                                     ReadinessStatus.READY if ok else ReadinessStatus.UNAVAILABLE,
                                     detail, optional=True))
    else:
        checks.append(ReadinessCheck("bmc_redfish", "BMC / iDRAC Redfish", "bmc", ReadinessStatus.OPTIONAL,
                                     "Not configured (optional; local Linux monitoring still active)", optional=True))

    # 19. Existing critical hardware errors
    checks.append(_check_existing_hw_errors())

    return EnvironmentReport(
        checked_at=now_iso(),
        os_name=os_id,
        os_version=os_ver,
        kernel=kernel,
        arch=arch,
        is_root=is_root,
        environment_type=etype,
        virtualization=env_info["virtualization"],
        is_live_os=env_info["is_live_os"],
        persistent_storage_ok=persist["persistent"],
        results_root=str(rroot),
        results_mount_fstype=persist["fstype"],
        limitations=env_info["limitations"],
        checks=checks,
        tools={k: v.as_dict() for k, v in tools.items()},
        global_blockers=global_blockers,
    )


def install_supported_packages(tool_keys: list[str] | None = None, use_offline: bool = True) -> dict[str, Any]:
    """Install missing supported APT packages, extract verified vendor tools, compile STREAM.

    Refuses to modify dependencies while a test run is active, verifies SHA256SUMS for
    offline APT/vendor bundles, and never performs OS/kernel/driver/firmware upgrades.
    """
    from app.execution.manager import get_active_run

    active = get_active_run()
    if active:
        msg = f"Cannot install or update dependencies while a test run is active ({active.get('run_id')})."
        return {
            "requested_tools": list(tool_keys or []),
            "apt_packages": [],
            "vendor": {"extracted": [], "installed_debs": [], "errors": []},
            "stream_built": False,
            "stream_detail": "",
            "errors": [msg],
            "log": "",
            "tools": {k: v.as_dict() for k, v in probe_all().items()},
        }

    sdir = config.state_dir()
    sdir.mkdir(parents=True, exist_ok=True)
    lock_path = sdir / "install.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return {
                "requested_tools": list(tool_keys or []),
                "apt_packages": [],
                "vendor": {"extracted": [], "installed_debs": [], "errors": []},
                "stream_built": False,
                "stream_detail": "",
                "errors": ["Another ServerFAT package installation is already in progress."],
                "log": "",
                "tools": {k: v.as_dict() for k, v in probe_all().items()},
            }

        vendor_res = extract_vendor_packages()
        current = probe_all()
        if tool_keys is None:
            keys = [k for k, t in TOOLS.items() if t.package and current[k].status != "ready"]
            if current["stream"].status != "ready":
                keys.append("stream")
        else:
            keys = list(tool_keys)

        apt_pkgs: list[str] = []
        want_stream = "stream" in keys or "gcc" in keys
        if want_stream and current["gcc"].status != "ready":
            for pkg_name in ("gcc", "libc6-dev"):
                if pkg_name not in apt_pkgs:
                    apt_pkgs.append(pkg_name)
        for k in keys:
            t = TOOLS.get(k)
            if not t:
                continue
            if k == "turbostat":
                apt_pkgs.append(f"linux-tools-{os.uname().release}")
            elif t.package and t.package not in apt_pkgs:
                apt_pkgs.append(t.package)

        installed_log = ""
        errors: list[str] = list(vendor_res["errors"])

        if apt_pkgs:
            if os.geteuid() != 0:
                errors.append("Root privileges required to install OS packages.")
            else:
                env = {"DEBIAN_FRONTEND": "noninteractive"}
                bundle = config.apt_bundle_dir()
                done = False
                bundle_has_files = bundle.is_dir() and any(
                    not p.name.startswith(".") and p.name not in ("SHA256SUMS", "SHA256SUMS.asc", "SHA256SUMS.sig")
                    and p.name.lower() != "readme.md"
                    for p in bundle.iterdir()
                )
                offline_failed_integrity = False
                if use_offline and bundle_has_files:
                    ok_m, m_msg, _ = verify_sha256_manifest(bundle)
                    if not ok_m:
                        errors.append(f"Offline APT bundle integrity check failed: {m_msg}")
                        offline_failed_integrity = True
                    else:
                        if (bundle / "Packages").is_file() or (bundle / "Packages.gz").is_file():
                            with tempfile.NamedTemporaryFile("w", suffix=".list", delete=False) as tf:
                                os.chmod(tf.name, 0o600)
                                tf.write(f"deb [trusted=yes] file://{bundle} ./\n")
                                src_list = tf.name
                            try:
                                u = capture(["apt-get", "-o", f"Dir::Etc::sourcelist={src_list}", "-o", "Dir::Etc::sourceparts=-",
                                             "-o", "APT::Get::List-Cleanup=0", "update"], timeout=60, env=env)
                                r = capture(["apt-get", "-o", f"Dir::Etc::sourcelist={src_list}", "-o", "Dir::Etc::sourceparts=-",
                                             "install", "-y", "--no-install-recommends", *apt_pkgs], timeout=300, env=env)
                                installed_log += u.stdout + r.stdout
                                if r.ok:
                                    done = True
                            finally:
                                Path(src_list).unlink(missing_ok=True)
                        if not done:
                            debs: list[str] = []
                            for p in apt_pkgs:
                                for f in sorted(bundle.glob(f"{p}_*.deb")):
                                    chk = capture(["dpkg-deb", "--info", str(f)], timeout=15)
                                    if not chk.ok:
                                        errors.append(f"Corrupt .deb in offline bundle: {f.name}")
                                        offline_failed_integrity = True
                                        break
                                    debs.append(str(f))
                            if debs and not offline_failed_integrity:
                                r = capture(["apt-get", "install", "-y", "--no-install-recommends", *debs], timeout=300, env=env)
                                installed_log += r.stdout
                                if r.ok:
                                    done = True
                if not done and not offline_failed_integrity:
                    u = capture(["apt-get", "-qq", "update"], timeout=180, env=env)
                    r = capture(["apt-get", "install", "-y", "--no-install-recommends", *apt_pkgs], timeout=600, env=env)
                    installed_log += u.stdout + r.stdout
                    if not r.ok:
                        errors.append(r.stderr.strip() or r.error or "apt-get install failed")

        stream_built = False
        stream_msg = ""
        if want_stream or which("gcc"):
            ok, msg = compile_stream()
            stream_built = ok
            stream_msg = msg
            if not ok and want_stream:
                errors.append(f"STREAM build: {msg}")

        after = probe_all()
        return {
            "requested_tools": keys,
            "apt_packages": apt_pkgs,
            "vendor": vendor_res,
            "stream_built": stream_built,
            "stream_detail": stream_msg,
            "errors": errors,
            "log": installed_log,
            "tools": {k: v.as_dict() for k, v in after.items()},
        }
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(lock_fd)

