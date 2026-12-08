"""Production false-abort & bare-metal reliability hardening regression tests (v0.10.3)."""
from __future__ import annotations

import os
import time
from pathlib import Path

from app.adapters.parsers import (
    is_benign_scsi_passthrough_line,
    parse_dmesg_hardware_errors,
    strip_dmesg_timestamp,
)
from app.discovery.health import (
    _read_storage_io_errors_by_device,
    _read_storage_io_errors_total,
    corroborate_kernel_storage_io_errors,
    diff_health,
)
from app.models import HealthSnapshot
from app.util import Captured
from app.modules import memory as mem_mod
from app.monitoring import bmc as bmc_mod
from app.monitoring.collector import TelemetryCollector
from app.profiles import load_profile
from app.safety.guards import (
    SafetyMonitor,
    SafetyResponseLevel,
    evaluate_pre_test_safety_gate,
)
from tests.test_track_a_contracts_and_safety import _bm_env, _r760_inv


def test_ioerr_cnt_excludes_removable_and_usb_devices(tmp_path):
    blk = tmp_path / "sys_block"
    # Fixed SATA disk -> included
    (blk / "sda" / "device").mkdir(parents=True)
    (blk / "sda" / "removable").write_text("0\n")
    (blk / "sda" / "device" / "ioerr_cnt").write_text("0x2\n")

    # Removable USB flash drive -> excluded by removable=1
    (blk / "sdb" / "device").mkdir(parents=True)
    (blk / "sdb" / "removable").write_text("1\n")
    (blk / "sdb" / "device" / "ioerr_cnt").write_text("0x9\n")

    # USB disk whose device path contains /usb (even if removable=0) -> excluded
    usb_real = tmp_path / "sys_devices" / "pci0000:00" / "0000:00:14.0" / "usb1" / "1-1" / "target0"
    usb_real.mkdir(parents=True)
    (usb_real / "ioerr_cnt").write_text("0x7\n")
    (blk / "sdc").mkdir(parents=True)
    (blk / "sdc" / "removable").write_text("0\n")
    os.symlink(usb_real, blk / "sdc" / "device")

    # Virtual device -> excluded
    (blk / "loop0" / "device").mkdir(parents=True)
    (blk / "loop0" / "device" / "ioerr_cnt").write_text("5\n")

    by_dev = _read_storage_io_errors_by_device(str(blk))
    assert by_dev == {"sda": 2}
    assert _read_storage_io_errors_total(str(blk)) == 2


def test_storage_ioerr_corroboration_distinguishes_passthrough_from_real_io_error(monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    base = {
        "storage_io_errors_total": 10,
        "kernel_hw_errors": [
            {"category": "storage_io", "line": "[Thu Dec  8 17:00:00 2026] nvme nvme0: boot warning error"}
        ],
    }

    # 1. Clean or ATA PASS-THROUGH dmesg -> re-baselines & warns, does NOT abort
    dmesg_benign = (
        "[Thu Dec  8 17:00:01 2026] nvme nvme0: boot warning error\n"
        "[Thu Dec  8 17:01:10 2026] sd 0:0:0:0: [sda] tag#12 Sense Key : Recovered Error [current] [descriptor]\n"
        "[Thu Dec  8 17:01:10 2026] sd 0:0:0:0: [sda] tag#12 Add. Sense: ATA pass through information available\n"
    )
    assert is_benign_scsi_passthrough_line("Sense Key : Recovered Error") is True
    assert parse_dmesg_hardware_errors(
        "[Thu Dec  8 17:01:10 2026] sd 0:0:0:0: [sda] I/O error: ATA pass-through aborted"
    ) == []

    monkeypatch.setattr("app.discovery.health.capture", lambda *a, **k: Captured(["dmesg"], 0, dmesg_benign, ""))
    mon = SafetyMonitor(
        prof,
        base,
        bare_metal=True,
        storage_io_corroboration_fn=lambda: corroborate_kernel_storage_io_errors(base["kernel_hw_errors"]),
    )
    mon.begin_workload({"monotonic_s": time.monotonic()}, test_id="mem_inventory_verify")
    ok1, why1 = mon.check_live(
        {
            "monotonic_s": time.monotonic(),
            "storage_io_errors_total": 12,
            "storage_io_errors_by_device": {"sda": 12},
        }
    )
    assert ok1 is True and why1 == ""
    assert mon._storage_io_baseline == 12
    assert mon.storage_io_warnings
    assert mon.current_response_level == SafetyResponseLevel.WARNING

    # 2. Genuine new kernel blk_update_request / I/O error -> CRITICAL SAFETY ABORT immediately
    dmesg_real = dmesg_benign + "[Thu Dec  8 17:02:00 2026] blk_update_request: I/O error, dev sda, sector 123456 op 0x0:(READ)\n"
    monkeypatch.setattr("app.discovery.health.capture", lambda *a, **k: Captured(["dmesg"], 0, dmesg_real, ""))
    ok2, why2 = mon.check_live(
        {
            "monotonic_s": time.monotonic() + 1,
            "storage_io_errors_total": 13,
            "storage_io_errors_by_device": {"sda": 13},
        }
    )
    assert ok2 is False
    assert "storage i/o errors detected" in why2.lower()
    assert "sda(+1)" in why2
    assert "blk_update_request" in why2.lower()


def test_diff_health_ignores_dmesg_ntp_timestamp_drift_but_catches_duplicates_and_storage_io():
    assert strip_dmesg_timestamp("[Thu Dec  8 17:40:23 2026] mce: CPU0 logged") == "mce: CPU0 logged"
    b = HealthSnapshot(
        "baseline",
        "t0",
        "boot1",
        "fp1",
        kernel_hw_errors=[
            {"category": "mce", "line": "[Thu Dec  8 17:40:23 2026] mce: boot time info"},
        ],
    )
    # Only bracketed NTP clock shifted by 1 second -> should NOT be flagged as new
    p_drift = HealthSnapshot(
        "post",
        "t1",
        "boot1",
        "fp1",
        kernel_hw_errors=[
            {"category": "mce", "line": "[Thu Dec  8 17:40:24 2026] mce: boot time info"},
        ],
    )
    hd_drift = diff_health(b, p_drift)
    assert hd_drift.new_kernel_hw_errors == []
    assert hd_drift.critical_findings == []

    # Duplicate occurrence + genuine new storage_io line -> MUST be detected
    p_new = HealthSnapshot(
        "post",
        "t2",
        "boot1",
        "fp1",
        kernel_hw_errors=[
            {"category": "mce", "line": "[Thu Dec  8 17:40:24 2026] mce: boot time info"},
            {"category": "mce", "line": "[Thu Dec  8 17:45:00 2026] mce: boot time info"},
            {"category": "storage_io", "line": "[Thu Dec  8 17:45:05 2026] blk_update_request: I/O error, dev nvme0n1, sector 88"},
        ],
    )
    hd_new = diff_health(b, p_new)
    assert len(hd_new.new_kernel_hw_errors) == 2
    assert hd_new.new_mce == 1
    assert any("kernel dmesg storage_io" in s for s in hd_new.new_storage_errors)
    assert hd_new.critical_findings


def test_bench_single_psu_and_redfish_warnings_vs_real_psu_faults(monkeypatch):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv()
    inv["power_cooling"] = {
        "fans": [{"label": "Fan1", "status": "ok"}],
        "psus": [
            {"name": "PS1", "status": "ok"},
            {"name": "PS2", "status": "absent"},
        ],
    }
    gate = evaluate_pre_test_safety_gate(
        prof,
        inv,
        _bm_env(),
        {"ecc_ue_total": 0, "mce_count": 0},
        {"monotonic_s": time.monotonic(), "mem_available_mb": 65536, "temperatures": [{"id": "c0", "chip": "coretemp", "label": "Package id 0", "temp_c": 45.0, "crit_c": 100.0}]},
        {"mem_alloc_pct": 0.80},
    )
    assert not gate["platform_critical_blockers"]
    assert any(w["name"] == "psu_health" for w in gate["warnings"])

    # Redfish Fan=Warning, PSU1=OK, PSU2=Absent, SEL=[Warning] -> warnings only (no abort)
    monkeypatch.setattr(
        bmc_mod,
        "collect_redfish",
        lambda cfg: {
            "available": True,
            "fans": [{"label": "Fan1", "health": "Warning"}],
            "psus": [{"name": "PSU1", "health": "OK", "state": "Enabled"}, {"name": "PSU2", "health": "OK", "state": "Absent"}],
            "sel_critical": ["2026 [Warning] Redundancy lost"],
            "temperatures": [],
            "power_watts": 310.0,
        },
    )
    rf_poll = bmc_mod.poll_bmc(baseline_sel_critical=0, bmc_cfg={"host": "192.0.2.10"})
    assert rf_poll["failed_fans"] == []
    assert rf_poll["failed_psus"] == []
    assert rf_poll["bmc_critical_events"] == []
    assert len(rf_poll["bmc_warnings"]) >= 2

    mon = SafetyMonitor(prof, {"ecc_ue_total": 0, "mce_count": 0}, bare_metal=True)
    ok_rf, _ = mon.check_live({"monotonic_s": time.monotonic(), **rf_poll})
    assert ok_rf is True and mon.warnings_log

    # IPMI bench PSU2 AC Lost at baseline when PSU1 is OK -> warning; NEW AC Lost on PSU1 -> CRITICAL ABORT
    crit, ac_lost, healthy = bmc_mod.parse_ipmi_psu_status(
        "PS1 Status | 0x01 | ok | Presence Detected\n"
        "PS2 Status | 0x08 | ok | Presence Detected, Power Supply AC lost\n"
    )
    assert crit == [] and list(ac_lost.keys()) == ["PS2 Status"] and healthy == 1

    def _cap_ipmi(cmd, timeout=15):
        if "Power Supply" in cmd:
            return Captured(
                cmd, 0,
                "PS1 Status | 0x01 | ok | Presence Detected\nPS2 Status | 0x08 | ok | Power Supply AC lost\n", ""
            )
        if "Fan" in cmd:
            return Captured(cmd, 0, "Fan1 | 4000 RPM | ok | \n", "")
        return Captured(cmd, 0, "", "")

    monkeypatch.setattr(bmc_mod, "which", lambda exe: f"/usr/bin/{exe}")
    monkeypatch.setattr(bmc_mod, "capture", _cap_ipmi)
    ipmi_base = bmc_mod.poll_bmc(baseline_psu_ac_lost={"PS2 Status"})
    assert ipmi_base["failed_psus"] == [] and ipmi_base["bmc_warnings"]

    ipmi_new_loss = bmc_mod.poll_bmc(baseline_psu_ac_lost=set())
    assert ipmi_new_loss["failed_psus"]


def test_memory_pre_exec_tolerates_micro_fluctuation_above_reserve(monkeypatch, tmp_path):
    prof, _, _ = load_profile("dell-r760-rapid-fat")
    inv = _r760_inv()
    inv["memory"] = {"total_installed_bytes": 1536 * 1024**3, "total_installed_source": "dmidecode"}
    rcfg = {"mem_alloc_pct": 0.80}

    # Initial plan sees 1500 GiB available -> reserve 16 GiB -> 80% of (1500-16) = 1187.2 GiB
    avail = {"bytes": 1500 * 1024**3}
    monkeypatch.setattr(
        mem_mod,
        "meminfo",
        lambda: {"MemTotal": 1510 * 1024**3, "MemAvailable": avail["bytes"]},
    )
    monkeypatch.setattr(mem_mod, "which", lambda exe: f"/usr/bin/{exe}")
    plan = mem_mod._build_mem_stress_plan(prof, inv, rcfg, tmp_path)

    # Small MemAvailable dip of 1 GiB (1499 GiB left) lowers 80% formula below planned,
    # yet 1483 GiB remain free above the 16 GiB reserve -> MUST pass pre_exec_check
    avail["bytes"] = 1499 * 1024**3
    ok_dip, why_dip = plan.pre_exec_check()
    assert ok_dip is True, why_dip

    # Genuine memory drop below planned + 16 GiB reserve -> MUST block fail-closed
    avail["bytes"] = 900 * 1024**3
    ok_low, why_low = plan.pre_exec_check()
    assert ok_low is False and "exceeds safe headroom" in why_low


def test_telemetry_collector_caches_mce_between_fast_samples(tmp_path, monkeypatch):
    calls = {"n": 0}
    monkeypatch.setattr("app.monitoring.collector._read_mce_count", lambda timeout=3: (calls.__setitem__("n", calls["n"] + 1) or 0))
    col = TelemetryCollector(tmp_path)
    col._mce_poll_interval_s = 60.0
    s1 = col.sample_once()
    s2 = col.sample_once()
    assert s1["mce_count"] == 0 and s2["mce_count"] == 0
    assert calls["n"] == 1
