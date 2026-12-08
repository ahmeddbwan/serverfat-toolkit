"""Hardware health baseline, post-test diff, and external evidence attachment.

Never clears kernel logs, BMC SEL, or hardware error counters.
"""
from __future__ import annotations

from collections import Counter
import os
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from app.adapters.parsers import (
    is_benign_scsi_passthrough_line,
    parse_dmesg_hardware_errors,
    parse_ipmitool_sdr,
    parse_ipmitool_sel,
    parse_nvme_smart,
    parse_sensors_json,
    parse_smartctl_json,
    strip_dmesg_timestamp,
)
from app.adapters.perccli import collect_perccli
from app.adapters.redfish import collect_redfish
from app.models import HealthDiff, HealthSnapshot
from app.util import boot_id, capture, now_iso, read_text, safe_name, sha256_file, which, write_text


def _read_edac_totals() -> tuple[int | None, int | None]:
    mc_root = Path("/sys/devices/system/edac/mc")
    if not mc_root.is_dir():
        return None, None
    ce = 0
    ue = 0
    found = False
    for mc in sorted(mc_root.glob("mc*")):
        found = True
        try:
            ce += int(read_text(mc / "ce_count", "0").strip() or 0)
            ue += int(read_text(mc / "ue_count", "0").strip() or 0)
        except ValueError:
            pass
    return (ce, ue) if found else (None, None)


def _read_mce_count(timeout: int = 8) -> int | None:
    mce_root = Path("/sys/devices/system/machinecheck")
    if not mce_root.is_dir():
        return None
    if which("ras-mc-ctl"):
        res = capture(["ras-mc-ctl", "--error-count"], timeout=timeout)
        if res.ok and "mce" in res.stdout.lower():
            import re
            m = re.search(r"MCE\s+errors?:\s*(\d+)", res.stdout, re.I)
            if m:
                return int(m.group(1))
    return None


def _inspect_pcie_aer_evidence(
    inventory: dict[str, Any] | None = None,
    pci_root: str = "/sys/bus/pci/devices",
) -> tuple[dict[str, dict[str, int]], dict[str, Any]]:
    """Inspect sysfs AER counter readability and lspci AER capabilities across all PCIe devices."""
    out: dict[str, dict[str, int]] = {}
    root = Path(pci_root)
    total_pci = 0
    readable_devs = 0
    unreadable_devs = 0
    unreadable_bdfs: list[str] = []

    if root.is_dir():
        for dev in sorted(root.iterdir()):
            total_pci += 1
            dev_counts: dict[str, int] = {}
            saw_file = False
            saw_err = False
            for kind in ("aer_dev_correctable", "aer_dev_nonfatal", "aer_dev_fatal"):
                p = dev / kind
                if p.is_file():
                    saw_file = True
                    try:
                        txt = p.read_text(encoding="utf-8", errors="replace")
                        parsed_total = False
                        total = 0
                        for line in txt.splitlines():
                            parts = line.split()
                            if len(parts) == 2 and parts[0].startswith("TOTAL_ERR"):
                                total = int(parts[1])
                                parsed_total = True
                        if parsed_total:
                            dev_counts[kind] = total
                        else:
                            saw_err = True
                    except (OSError, ValueError):
                        saw_err = True
            if dev_counts:
                out[dev.name] = dev_counts
                readable_devs += 1
            elif saw_file or saw_err:
                unreadable_devs += 1
                unreadable_bdfs.append(dev.name)

    inv_pcie = ((inventory or {}).get("pcie") or {}).get("pcie_devices") or []
    total_pcie = len(inv_pcie)
    aer_lspci_capable = sum(1 for d in inv_pcie if d.get("aer_cesta") or d.get("aer_uesta"))
    # Exclude non-AER RCiEP / uncore functions from the expected sysfs denominator when lspci identifies AER-capable devices
    aer_expected = aer_lspci_capable if aer_lspci_capable > 0 else total_pcie
    if readable_devs == 0 and aer_lspci_capable == 0:
        cov_status = "unavailable"
    elif readable_devs > 0 and unreadable_devs == 0 and (aer_expected == 0 or readable_devs >= aer_expected):
        cov_status = "full"
    else:
        cov_status = "partial"

    meta = {
        "total_pci_devices": total_pci,
        "total_pcie_devices": aer_expected or readable_devs,
        "all_pcie_functions": total_pcie or readable_devs,
        "aer_sysfs_readable_devices": readable_devs,
        "aer_sysfs_unreadable_devices": unreadable_devs,
        "unreadable_bdfs": unreadable_bdfs[:20],
        "aer_capable_lspci_devices": aer_lspci_capable,
        "coverage_status": cov_status,
    }
    return out, meta


def _read_pcie_aer_counts(pci_root: str = "/sys/bus/pci/devices") -> dict[str, dict[str, int]]:
    out, _ = _inspect_pcie_aer_evidence(pci_root=pci_root)
    return out


def _is_removable_or_usb_block_device(dev: Path) -> bool:
    """Return True if a sysfs block entry is removable media or attached via USB."""
    rem_p = dev / "removable"
    if rem_p.is_file() and read_text(rem_p, "").strip() == "1":
        return True
    dev_link = dev / "device"
    if dev_link.exists():
        try:
            resolved = os.path.realpath(dev_link).lower()
            if "/usb" in resolved:
                return True
        except OSError:
            pass
    return False


def _read_storage_io_errors_by_device(block_root: str = "/sys/block") -> dict[str, int]:
    """Return kernel block-device ioerr_cnt per fixed non-virtual physical block device."""
    root = Path(block_root)
    out: dict[str, int] = {}
    if not root.is_dir():
        return out
    for dev in sorted(root.iterdir()):
        if dev.name.startswith(("loop", "ram", "dm-", "md", "zram", "sr", "fd")):
            continue
        if _is_removable_or_usb_block_device(dev):
            continue
        p = dev / "device" / "ioerr_cnt"
        if not p.is_file():
            continue
        raw = read_text(p, "").strip()
        if not raw:
            continue
        try:
            out[dev.name] = int(raw, 0)
        except ValueError:
            pass
    return out


def _read_storage_io_errors_total(block_root: str = "/sys/block") -> int | None:
    """Sum kernel block-device ioerr_cnt across fixed physical block devices; return None if unreadable."""
    by_dev = _read_storage_io_errors_by_device(block_root)
    return sum(by_dev.values()) if by_dev else None


def corroborate_kernel_storage_io_errors(baseline_kernel_hw_errors: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Check dmesg for genuinely new kernel storage_io error lines beyond baseline."""
    dmesg_res = capture(["dmesg"], timeout=10)
    if not dmesg_res.ok:
        dmesg_res = capture(["dmesg", "-T"], timeout=10)
    if not dmesg_res.ok:
        return {"dmesg_ok": False, "new_errors": [], "new_error_count": 0}
    cur_entries = [
        e for e in parse_dmesg_hardware_errors(dmesg_res.stdout)
        if e.get("category") == "storage_io" and not is_benign_scsi_passthrough_line(e.get("line", ""))
    ]
    base_counts: Counter[str] = Counter(
        strip_dmesg_timestamp(e.get("line", ""))
        for e in (baseline_kernel_hw_errors or [])
        if e.get("category") == "storage_io" and not is_benign_scsi_passthrough_line(e.get("line", ""))
    )
    new_errors: list[str] = []
    for e in cur_entries:
        norm_line = strip_dmesg_timestamp(e.get("line", ""))
        if base_counts.get(norm_line, 0) > 0:
            base_counts[norm_line] -= 1
        else:
            new_errors.append(str(e.get("line", "")))
    return {"dmesg_ok": True, "new_errors": new_errors, "new_error_count": len(new_errors)}


def _collect_live_hardware_fingerprint(inventory: dict[str, Any]) -> str:
    """Re-probe core hardware identifiers from OS/sysfs so post-run fingerprint diffs detect hardware loss."""
    from app.discovery.inventory import compute_hardware_fingerprint
    from app.adapters.parsers import parse_lsblk
    from app.util import meminfo

    sys_id = dict(inventory.get("system_identity") or {})
    sn = read_text("/sys/class/dmi/id/product_serial", "").strip()
    if sn:
        sys_id["service_tag"] = sn
    uuid_val = read_text("/sys/class/dmi/id/product_uuid", "").strip()
    if uuid_val:
        sys_id["uuid"] = uuid_val

    cpu = dict(inventory.get("cpu") or {})
    import os
    cpu["logical_cpus"] = os.cpu_count() or cpu.get("logical_cpus")

    mi = meminfo()
    mem = dict(inventory.get("memory") or {})
    if mi.get("MemTotal") and not mem.get("total_installed_bytes"):
        mem["total_installed_bytes"] = mi["MemTotal"]

    # Refresh physical NIC MACs from /sys/class/net
    net = dict(inventory.get("network") or {})
    net_root = Path("/sys/class/net")
    if net_root.is_dir():
        ifaces = []
        for iface in sorted(net_root.iterdir()):
            if iface.name == "lo" or not (iface / "device").exists():
                continue
            mac = read_text(iface / "address", "").strip()
            ifaces.append({"ifname": iface.name, "is_physical": True, "mac": mac})
        if ifaces:
            net["interfaces"] = ifaces

    # Refresh disk list from lsblk if available
    storage = dict(inventory.get("storage") or {})
    if which("lsblk"):
        lb = capture(["lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,SERIAL"], timeout=10)
        if lb.ok:
            parsed_lb = parse_lsblk(lb.stdout)
            disks = [n for n in (parsed_lb.get("blockdevices") or []) if n.get("type") == "disk"]
            if disks:
                storage["os_disks"] = disks

    live_inv = {
        "system_identity": sys_id,
        "cpu": cpu,
        "memory": mem,
        "network": net,
        "storage": storage,
    }
    return compute_hardware_fingerprint(live_inv)


def _read_thermal_throttle_count() -> int | None:
    cpu_root = Path("/sys/devices/system/cpu")
    if not cpu_root.is_dir():
        return None
    total = 0
    found = False
    for p in cpu_root.glob("cpu*/thermal_throttle/*_throttle_count"):
        found = True
        try:
            total += int(read_text(p, "0").strip() or 0)
        except ValueError:
            pass
    return total if found else None


def _collect_nic_counters(inventory: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for iface in (inventory.get("network") or {}).get("interfaces", []):
        ifname = iface.get("ifname")
        if not ifname:
            continue
        base = Path(f"/sys/class/net/{ifname}")
        oper = read_text(base / "operstate", "unknown").strip()
        carrier = read_text(base / "carrier", "").strip()
        stats: dict[str, int] = {}
        for sname in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped", "rx_crc_errors"):
            try:
                stats[sname] = int(read_text(base / "statistics" / sname, "0").strip() or 0)
            except ValueError:
                pass
        out[ifname] = {"operstate": oper, "carrier": carrier, "stats": stats}
    return out


def _inspect_single_disk(d: dict[str, Any], evidence_dir: Path | None, label: str) -> tuple[str, dict[str, Any]]:
    dev = d.get("path") or f"/dev/{d.get('name')}"
    name = d.get("name") or safe_name(dev)
    entry: dict[str, Any] = {"device": dev, "tran": d.get("tran")}
    if which("smartctl"):
        s = capture(["smartctl", "-a", "-j", dev], timeout=15)
        if evidence_dir and s.stdout:
            write_text(evidence_dir / "health" / f"{label}_smartctl_{safe_name(name)}.json", s.stdout)
        if s.stdout:
            entry.update(parse_smartctl_json(s.stdout))
    if d.get("tran") == "nvme" and which("nvme"):
        nv = capture(["nvme", "smart-log", dev, "-o", "json"], timeout=15)
        if evidence_dir and nv.stdout:
            write_text(evidence_dir / "health" / f"{label}_nvme_{safe_name(name)}.json", nv.stdout)
        if nv.stdout:
            entry["nvme_log"] = parse_nvme_smart(nv.stdout)
    return name, entry


def _collect_storage_health(
    inventory: dict[str, Any],
    evidence_dir: Path | None,
    label: str,
    bmc_cfg: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    storage_health: dict[str, Any] = {}
    os_disks = (inventory.get("storage") or {}).get("os_disks", [])
    if os_disks:
        with ThreadPoolExecutor(max_workers=min(4, len(os_disks))) as pool:
            for name, entry in pool.map(lambda d: _inspect_single_disk(d, evidence_dir, label), os_disks):
                storage_health[name] = entry

    raid_state: dict[str, Any] = {}
    perc = collect_perccli()
    if perc.get("available"):
        raid_state = {
            "controllers": perc.get("controllers", []),
            "virtual_disks": perc.get("virtual_disks", []),
            "physical_disks": perc.get("physical_disks", []),
        }
    try:
        from app.discovery.storage_disks import collect_physical_disk_audit
        if perc.get("available") or os_disks or (bmc_cfg and bmc_cfg.get("host")):
            pd_audit = collect_physical_disk_audit(
                lsblk_data={"blockdevices": os_disks},
                perccli_data=perc,
                bmc_cfg=bmc_cfg,
                evidence_dir=None,
                probe_passthrough=bool(perc.get("physical_disks")),
            )
            raid_state["physical_disk_audit"] = pd_audit
    except Exception:
        pass
    return storage_health, raid_state


def _read_dmesg(evidence_dir: Path | None, label: str) -> tuple[bool, list[dict[str, Any]]]:
    dmesg_res = capture(["dmesg", "-T"], timeout=15)
    if not dmesg_res.ok:
        dmesg_res = capture(["dmesg"], timeout=15)
    if evidence_dir and dmesg_res.stdout:
        write_text(evidence_dir / "health" / f"{label}_dmesg.txt", dmesg_res.stdout)
    hw_errors = parse_dmesg_hardware_errors(dmesg_res.stdout) if dmesg_res.ok else []
    return dmesg_res.ok, hw_errors


def _read_journal(evidence_dir: Path | None, label: str) -> None:
    jres = capture(["journalctl", "-k", "-p", "err", "-n", "100", "--no-pager"], timeout=10)
    if evidence_dir and jres.ok and jres.stdout:
        write_text(evidence_dir / "health" / f"{label}_journal_kern_err.txt", jres.stdout)


def _read_sensors_snapshot() -> dict[str, Any]:
    if which("sensors"):
        sres = capture(["sensors", "-j"], timeout=10)
        if sres.ok:
            return parse_sensors_json(sres.stdout)
    return {}


def collect_health_snapshot(inventory: dict[str, Any], evidence_dir: Path | None = None,
                            label: str = "baseline", bmc_cfg: dict[str, Any] | None = None,
                            *, refresh_fingerprint: bool | str = False,
                            include_storage_deep: bool = True) -> HealthSnapshot:
    """Collect a read-only hardware health snapshot (never resets logs/counters)."""
    limitations: list[str] = []
    ecc_ce, ecc_ue = _read_edac_totals()
    if ecc_ce is None:
        limitations.append("EDAC sysfs counters unavailable (expected in VMs or unsupported memory controllers)")

    mce = _read_mce_count()
    if mce is None:
        limitations.append("MCE counter unavailable (rasdaemon / ras-mc-ctl not active)")
    aer, aer_meta = _inspect_pcie_aer_evidence(inventory)
    if aer_meta["coverage_status"] == "unavailable":
        limitations.append("PCIe AER sysfs/lspci counters unavailable in this environment.")
    elif aer_meta["coverage_status"] == "partial":
        limitations.append(
            f"PCIe AER coverage is partial: sysfs readable on {aer_meta['aer_sysfs_readable_devices']}/"
            f"{aer_meta['total_pcie_devices']} PCIe device(s) (lspci AER registers={aer_meta['aer_capable_lspci_devices']})."
        )
    throttle = _read_thermal_throttle_count()
    err_cov = {
        "ecc_edac": {
            "readable": ecc_ue is not None,
            "status": "readable" if ecc_ue is not None else "unavailable",
        },
        "mce": {
            "readable": mce is not None,
            "sysfs_present": Path("/sys/devices/system/machinecheck").is_dir(),
            "ras_mc_ctl_available": bool(which("ras-mc-ctl")),
            "status": "readable" if mce is not None else "unavailable",
        },
        "pcie_aer": aer_meta,
    }

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_dmesg = pool.submit(_read_dmesg, evidence_dir, label)
        f_journal = pool.submit(_read_journal, evidence_dir, label)
        f_sensors = pool.submit(_read_sensors_snapshot)
        f_nic = pool.submit(_collect_nic_counters, inventory)
        dmesg_ok, hw_errors = f_dmesg.result()
        f_journal.result()
        sensors = f_sensors.result()
        nic_counters = f_nic.result()

    if not dmesg_ok:
        limitations.append("dmesg unreadable (check privileges or dmesg_restrict)")

    # Keep PERCCLI and BMC (ipmitool / Redfish) serialized to avoid overwhelming controllers/BMC;
    # intermediate category checks skip deep storage/Redfish polling when no storage writes occurred.
    if include_storage_deep:
        storage_health, raid_state = _collect_storage_health(inventory, evidence_dir, label, bmc_cfg=bmc_cfg)
    else:
        storage_health, raid_state = {}, {}

    sel_count = None
    sel_crit: list[str] = []
    if bmc_cfg and bmc_cfg.get("host"):
        rf = collect_redfish(bmc_cfg)
        if rf.get("available"):
            sel_count = rf.get("sel_count")
            sel_crit = rf.get("sel_critical", [])
            if not sensors.get("temperatures") and rf.get("temperatures"):
                sensors["temperatures"] = rf["temperatures"]
    elif which("ipmitool"):
        sel_r = capture(["ipmitool", "sel", "list"], timeout=15)
        if sel_r.ok:
            parsed_sel = parse_ipmitool_sel(sel_r.stdout)
            sel_count = parsed_sel["count"]
            sel_crit = parsed_sel["critical"]
            if evidence_dir:
                write_text(evidence_dir / "health" / f"{label}_ipmi_sel.txt", sel_r.stdout)
        sdr_r = capture(["ipmitool", "sdr", "list"], timeout=15)
        if sdr_r.ok:
            sensors["ipmi"] = parse_ipmitool_sdr(sdr_r.stdout)

    from app.discovery.inventory import compute_hardware_fingerprint
    from app.contracts import compute_pcie_aer_fatal_total
    fp = ""
    if refresh_fingerprint == "force" or (refresh_fingerprint and inventory.get("live_discovered")):
        try:
            fp = _collect_live_hardware_fingerprint(inventory)
        except Exception:
            fp = ""
    if not fp:
        fp = str(inventory.get("hardware_fingerprint") or "")
    if not fp and any(inventory.get(k) for k in ("system_identity", "cpu", "memory")):
        fp = compute_hardware_fingerprint(inventory)

    aer_fatal_total = compute_pcie_aer_fatal_total(aer)
    storage_io_err_total = _read_storage_io_errors_total()

    return HealthSnapshot(
        label=label,
        collected_at=now_iso(),
        boot_id=boot_id(),
        hardware_fingerprint=fp,
        ecc_ce_total=ecc_ce,
        ecc_ue_total=ecc_ue,
        mce_count=mce,
        pcie_aer_counts=aer,
        pcie_aer_fatal_total=aer_fatal_total,
        storage_io_errors_total=storage_io_err_total,
        thermal_throttle_events=throttle,
        storage_health=storage_health,
        raid_state=raid_state,
        nic_counters=nic_counters,
        sensors=sensors,
        bmc_sel_count=sel_count,
        bmc_sel_critical=sel_crit,
        kernel_hw_errors=hw_errors,
        error_monitoring_coverage=err_cov,
        limitations=limitations,
    )


def _counter_delta(b_val: int | None, p_val: int | None) -> tuple[int | None, str]:
    """Compute non-negative counter delta without ever converting unknown/unavailable values to zero."""
    if b_val is None and p_val is None:
        return None, "unavailable"
    if b_val is None:
        return None, "baseline_missing"
    if p_val is None:
        return None, "post_missing"
    if p_val < b_val:
        return None, "counter_reset"
    if p_val == b_val:
        return 0, "measured_zero"
    return int(p_val - b_val), "measured_delta"


def diff_health(baseline: HealthSnapshot, post: HealthSnapshot) -> HealthDiff:
    """Compare post-test health against baseline while preserving unknown/unavailable states accurately."""
    metric_status: dict[str, str] = {}
    new_ce, metric_status["ecc_ce"] = _counter_delta(baseline.ecc_ce_total, post.ecc_ce_total)
    new_ue, metric_status["ecc_ue"] = _counter_delta(baseline.ecc_ue_total, post.ecc_ue_total)
    new_mce, metric_status["mce"] = _counter_delta(baseline.mce_count, post.mce_count)
    new_throt, metric_status["thermal_throttle"] = _counter_delta(
        baseline.thermal_throttle_events, post.thermal_throttle_events
    )

    aer_fatal: int | None
    aer_nonfatal: int | None
    aer_corr: int | None
    aer_meta_post = (post.error_monitoring_coverage or {}).get("pcie_aer") or {}
    aer_cov_status = aer_meta_post.get("coverage_status") or ("unavailable" if not post.pcie_aer_counts else "full")
    if baseline.pcie_aer_counts and post.pcie_aer_counts:
        aer_fatal = aer_nonfatal = aer_corr = 0
        for bdf, pcounts in post.pcie_aer_counts.items():
            bcounts = baseline.pcie_aer_counts.get(bdf, {})
            aer_fatal += max(0, pcounts.get("aer_dev_fatal", 0) - bcounts.get("aer_dev_fatal", 0))
            aer_nonfatal += max(0, pcounts.get("aer_dev_nonfatal", 0) - bcounts.get("aer_dev_nonfatal", 0))
            aer_corr += max(0, pcounts.get("aer_dev_correctable", 0) - bcounts.get("aer_dev_correctable", 0))
        if aer_cov_status == "partial":
            metric_status["pcie_aer"] = "measured_delta_partial" if (aer_fatal or aer_nonfatal or aer_corr) else "measured_zero_partial"
        else:
            metric_status["pcie_aer"] = "measured_delta" if (aer_fatal or aer_nonfatal or aer_corr) else "measured_zero"
    else:
        aer_fatal = aer_nonfatal = aer_corr = None
        if not baseline.pcie_aer_counts and not post.pcie_aer_counts:
            metric_status["pcie_aer"] = "unavailable"
        elif not baseline.pcie_aer_counts:
            metric_status["pcie_aer"] = "baseline_missing"
        else:
            metric_status["pcie_aer"] = "post_missing"

    new_storage_err: list[str] = []
    storage_endurance_deltas: dict[str, dict[str, Any]] = {}
    for name, pinfo in post.storage_health.items():
        binfo = baseline.storage_health.get(name, {})
        if pinfo.get("smart_passed") is False and binfo.get("smart_passed") is not False:
            new_storage_err.append(f"{name}: SMART health changed to FAILED")
        if (pinfo.get("media_errors") or 0) > (binfo.get("media_errors") or 0):
            new_storage_err.append(f"{name}: media_errors increased {binfo.get('media_errors', 0)} -> {pinfo['media_errors']}")
        if (pinfo.get("uncorrectable_sectors") or 0) > (binfo.get("uncorrectable_sectors") or 0):
            new_storage_err.append(f"{name}: uncorrectable_sectors increased")
        p_nvme = (pinfo.get("nvme_log") or {}).get("media_errors") or 0
        b_nvme = (binfo.get("nvme_log") or {}).get("media_errors") or 0
        if p_nvme > b_nvme:
            new_storage_err.append(f"{name}: NVMe media_errors increased {b_nvme} -> {p_nvme}")

        b_nv = binfo.get("nvme_log") or {}
        p_nv = pinfo.get("nvme_log") or {}
        b_hw = binfo.get("host_bytes_written") if binfo.get("host_bytes_written") is not None else b_nv.get("host_bytes_written")
        p_hw = pinfo.get("host_bytes_written") if pinfo.get("host_bytes_written") is not None else p_nv.get("host_bytes_written")
        hw_delta, hw_status = _counter_delta(b_hw, p_hw)
        b_wmeta = (binfo.get("io_counters") or {}).get("write") or b_nv.get("io_counters", {}).get("write") or {}
        p_wmeta = (pinfo.get("io_counters") or {}).get("write") or p_nv.get("io_counters", {}).get("write") or {}
        if hw_status == "unavailable" and (b_wmeta.get("raw_value") is not None or p_wmeta.get("raw_value") is not None) and p_wmeta.get("unit_reliable") is False:
            hw_status = "raw_only_unreliable_unit"
        b_poh = binfo.get("power_on_hours") if binfo.get("power_on_hours") is not None else b_nv.get("power_on_hours")
        p_poh = pinfo.get("power_on_hours") if pinfo.get("power_on_hours") is not None else p_nv.get("power_on_hours")
        b_pc = binfo.get("power_cycles") if binfo.get("power_cycles") is not None else b_nv.get("power_cycles")
        p_pc = pinfo.get("power_cycles") if pinfo.get("power_cycles") is not None else p_nv.get("power_cycles")
        b_wear = binfo.get("wear_pct") if binfo.get("wear_pct") is not None else b_nv.get("percentage_used")
        p_wear = pinfo.get("wear_pct") if pinfo.get("wear_pct") is not None else p_nv.get("percentage_used")
        storage_endurance_deltas[name] = {
            "baseline_power_on_hours": b_poh,
            "post_power_on_hours": p_poh,
            "baseline_power_cycles": b_pc,
            "post_power_cycles": p_pc,
            "baseline_wear_pct": b_wear,
            "post_wear_pct": p_wear,
            "available_spare_post": pinfo.get("available_spare") if pinfo.get("available_spare") is not None else p_nv.get("available_spare"),
            "host_bytes_written_baseline": b_hw,
            "host_bytes_written_post": p_hw,
            "host_bytes_written_delta": hw_delta,
            "host_bytes_written_status": hw_status,
            "host_bytes_written_unit": p_wmeta.get("unit") or b_wmeta.get("unit"),
            "host_bytes_written_provenance": p_wmeta.get("provenance") or b_wmeta.get("provenance"),
            "host_bytes_written_conversion_formula": p_wmeta.get("conversion_formula") or b_wmeta.get("conversion_formula"),
            "host_bytes_written_unit_reliable": p_wmeta.get("unit_reliable") if p_wmeta else b_wmeta.get("unit_reliable"),
            "host_bytes_written_raw_baseline": b_wmeta.get("raw_value"),
            "host_bytes_written_raw_post": p_wmeta.get("raw_value"),
            "temperature_baseline_c": binfo.get("temperature_c") if binfo.get("temperature_c") is not None else b_nv.get("temperature_c"),
            "temperature_post_c": pinfo.get("temperature_c") if pinfo.get("temperature_c") is not None else p_nv.get("temperature_c"),
        }

    raid_changes: list[str] = []
    b_vds = {v.get("dg_vd"): v.get("state") for v in (baseline.raid_state or {}).get("virtual_disks", [])}
    for v in (post.raid_state or {}).get("virtual_disks", []):
        k = v.get("dg_vd")
        if k in b_vds and v.get("state") != b_vds[k] and v.get("degraded"):
            raid_changes.append(f"VD {k} changed {b_vds[k]} -> {v.get('state')}")
    b_pds = {p.get("eid_slt"): p.get("state") for p in (baseline.raid_state or {}).get("physical_disks", [])}
    for p in (post.raid_state or {}).get("physical_disks", []):
        k = p.get("eid_slt")
        if k in b_pds and p.get("state") != b_pds[k] and p.get("degraded"):
            raid_changes.append(f"PD {k} changed {b_pds[k]} -> {p.get('state')}")

    new_nic_err: dict[str, dict[str, int]] = {}
    link_failures: list[str] = []
    for ifname, pnic in post.nic_counters.items():
        bnic = baseline.nic_counters.get(ifname, {})
        bstats = bnic.get("stats") or {}
        deltas = {}
        for sk, sv in (pnic.get("stats") or {}).items():
            d = sv - bstats.get(sk, 0)
            if d > 0:
                deltas[sk] = d
        if deltas:
            new_nic_err[ifname] = deltas
        b_up = str(bnic.get("operstate") or "").lower() == "up"
        p_state = str(pnic.get("operstate") or "").lower()
        if b_up and p_state != "up":
            link_failures.append(f"{ifname}: operstate changed up -> {pnic.get('operstate')}")

    # Kernel hardware error diff preserving order and ignoring bracketed dmesg -T NTP timestamp drift
    b_line_counts: Counter[tuple[str | None, str]] = Counter(
        (e.get("category"), strip_dmesg_timestamp(e.get("line", "")))
        for e in baseline.kernel_hw_errors
    )
    new_kern: list[dict[str, str]] = []
    for e in post.kernel_hw_errors:
        key = (e.get("category"), strip_dmesg_timestamp(e.get("line", "")))
        if b_line_counts.get(key, 0) > 0:
            b_line_counts[key] -= 1
        else:
            new_kern.append(e)

    # Count MCE/ECC/AER/storage_io lines added in dmesg even if sysfs counters are absent
    dmesg_storage_added = 0
    for e in new_kern:
        cat = e.get("category")
        if cat == "mce" and post.mce_count is None:
            new_mce = (new_mce or 0) + 1
            metric_status["mce"] = "kernel_log_detected"
        elif cat == "pcie_aer" and not post.pcie_aer_counts:
            if "fatal" in e.get("line", "").lower():
                aer_fatal = (aer_fatal or 0) + 1
            else:
                aer_nonfatal = (aer_nonfatal or 0) + 1
            metric_status["pcie_aer"] = "kernel_log_detected"
        elif cat == "storage_io" and not is_benign_scsi_passthrough_line(e.get("line", "")):
            if dmesg_storage_added < 5:
                new_storage_err.append(f"kernel dmesg storage_io: {str(e.get('line', ''))[:200]}")
                dmesg_storage_added += 1

    unexpected_reboot = bool(baseline.boot_id and post.boot_id and baseline.boot_id != post.boot_id)
    hw_changed = bool(
        baseline.hardware_fingerprint and post.hardware_fingerprint
        and baseline.hardware_fingerprint != post.hardware_fingerprint
    )
    new_sel, metric_status["bmc_sel"] = _counter_delta(baseline.bmc_sel_count, post.bmc_sel_count)

    # Compare IPMI fan & PSU statuses between baseline and post snapshots
    fan_psu_changes: list[str] = []
    b_ipmi = (baseline.sensors or {}).get("ipmi") or {}
    p_ipmi = (post.sensors or {}).get("ipmi") or {}
    for sec in ("fans", "psus"):
        b_map = {
            str(x.get("label") or x.get("name") or ""): str(x.get("status") or x.get("health") or x.get("state") or "").lower()
            for x in b_ipmi.get(sec) or [] if isinstance(x, dict)
        }
        for x in p_ipmi.get(sec) or []:
            if not isinstance(x, dict):
                continue
            lbl = str(x.get("label") or x.get("name") or "")
            pst = str(x.get("status") or x.get("health") or x.get("state") or "").lower()
            bst = b_map.get(lbl)
            if pst in ("critical", "failed", "nr", "nc", "absent", "lost") and pst != bst:
                fan_psu_changes.append(f"{sec[:-1].upper()} '{lbl}' status changed {bst or 'unknown'} -> {pst}")

    unavailable_metrics = sorted([mk for mk, st in metric_status.items() if st in ("unavailable", "baseline_missing", "post_missing")])

    crit: list[str] = []
    warns: list[str] = []
    if fan_psu_changes:
        crit.extend(fan_psu_changes)
    if (new_ue or 0) > 0:
        crit.append(f"New uncorrectable ECC errors detected: {new_ue}")
    if (new_mce or 0) > 0:
        crit.append(f"New Machine Check Exceptions detected: {new_mce}")
    if (aer_fatal or 0) > 0:
        crit.append(f"New PCIe AER fatal errors detected: {aer_fatal}")
    if new_storage_err:
        crit.extend(new_storage_err)
    if raid_changes:
        crit.extend(raid_changes)
    if unexpected_reboot:
        crit.append("Unexpected server reboot occurred during test run (boot_id changed)")
    if hw_changed:
        crit.append("Hardware inventory fingerprint changed during test run")

    if (new_ce or 0) > 0:
        warns.append(f"New correctable ECC errors: {new_ce}")
    if (aer_nonfatal or 0) > 0 or (aer_corr or 0) > 0:
        warns.append(f"New PCIe AER errors: nonfatal={aer_nonfatal}, correctable={aer_corr}")
    if (new_throt or 0) > 0:
        warns.append(f"Thermal throttling events increased by {new_throt}")
    if link_failures:
        warns.extend(link_failures)
    if new_nic_err:
        warns.append(f"Network error counter increments on: {', '.join(new_nic_err.keys())}")
    if (new_sel or 0) > 0:
        warns.append(f"{new_sel} new BMC SEL entry/entries recorded")
    for mk, st in metric_status.items():
        if st == "counter_reset":
            warns.append(f"Hardware counter reset observed for {mk}; delta could not be computed cleanly.")
        elif st in ("measured_zero_partial", "measured_delta_partial"):
            ameta = (post.error_monitoring_coverage or {}).get("pcie_aer") or {}
            warns.append(
                f"PCIe AER monitoring is partial ({ameta.get('aer_sysfs_readable_devices', '?')}/"
                f"{ameta.get('total_pcie_devices', '?')} PCIe device(s) readable); cannot claim complete PCIe error-free validation."
            )

    return HealthDiff(
        baseline_label=baseline.label,
        post_label=post.label,
        compared_at=now_iso(),
        new_ecc_ce=new_ce,
        new_ecc_ue=new_ue,
        new_mce=new_mce,
        new_pcie_aer_fatal=aer_fatal,
        new_pcie_aer_nonfatal=aer_nonfatal,
        new_pcie_aer_correctable=aer_corr,
        new_thermal_throttle=new_throt,
        new_storage_errors=new_storage_err,
        raid_degraded_changes=raid_changes,
        new_nic_errors=new_nic_err,
        unexpected_link_failures=link_failures,
        unexpected_reboot=unexpected_reboot,
        hardware_config_changed=hw_changed,
        new_kernel_hw_errors=new_kern,
        new_bmc_sel_entries=new_sel,
        metric_status=metric_status,
        storage_endurance_deltas=storage_endurance_deltas,
        fan_psu_changes=fan_psu_changes,
        error_monitoring_coverage=dict(post.error_monitoring_coverage or baseline.error_monitoring_coverage or {}),
        unavailable_metrics=unavailable_metrics,
        critical_findings=crit,
        warnings=warns,
    )


def attach_external_evidence(run_dir: Path, source_path: str | Path, kind: str) -> dict[str, Any]:
    """Attach external Dell TSR, Hardware Inventory CSV, or SCP file to evidence/external/."""
    src = Path(source_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"External evidence file not found: {src}")
    allowed = {"tsr", "hw_inventory_csv", "scp", "other"}
    k = kind if kind in allowed else "other"
    dest_dir = Path(run_dir) / "evidence" / "external"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{k}_{safe_name(src.name)}"
    shutil.copy2(src, dest)
    return {
        "kind": k,
        "original_name": src.name,
        "stored_path": str(dest.relative_to(run_dir)),
        "size_bytes": dest.stat().st_size,
        "sha256": sha256_file(dest),
        "attached_at": now_iso(),
    }

