"""Synthetic tests for physical disk health/usage audit and storage performance exclusion.

NOTE: All PERC H965i, smartctl, nvme-cli, and iDRAC9 Redfish payloads in this file are
synthetic test fixtures for automated software validation only — NOT physical Dell
PowerEdge R760 hardware qualification evidence.
"""
from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Button, DataTable, Select, Static

from app import config
from app.adapters.parsers import parse_nvme_smart, parse_smartctl_json
from app.adapters.perccli import collect_perccli, parse_perccli_outputs
from app.adapters.redfish import _normalize_redfish_drive, collect_storage_redfish
from app.discovery.storage_disks import (
    STORAGE_PERF_EXCLUSION_REASON,
    STORAGE_PERF_TEST_IDS,
    collect_physical_disk_audit,
    is_storage_performance_excluded,
    reconcile_physical_disks,
)
from app.execution.acceptance import compute_run_summary
from app.execution.engine import ExecutionEngine
from app.main import main as cli_main
from app.models import AcceptanceStatus, EnvironmentReport, ExecutionStatus, RunState, TestResult
from app.modules import REGISTRY, burnin as burnin_mod, resolve_test_readiness, storage as storage_mod
from app.profiles import list_profiles, load_profile
from app.reporting.generator import generate_reports, verify_sha256sums
from app.ui.app import ServerFATApp
from app.util import read_json, write_json


def _baremetal_env(tools: dict[str, Any] | None = None) -> EnvironmentReport:
    t = {
        "perccli2": {"status": "ready", "version": "008.0007.0000"},
        "smartctl": {"status": "ready", "version": "7.4"},
        "nvme": {"status": "ready", "version": "2.8"},
        "stress-ng": {"status": "ready", "version": "0.17.06"},
        "sysbench": {"status": "ready", "version": "1.0.20"},
        "stream": {"status": "ready", "version": "openmp"},
        "memtester": {"status": "ready", "version": "4.6.0"},
        "ethtool": {"status": "ready", "version": "6.7"},
        "lspci": {"status": "ready", "version": "3.10.0"},
        "sensors": {"status": "ready", "version": "3.6.0"},
        "ipmitool": {"status": "ready", "version": "1.8.19"},
        **(tools or {}),
    }
    return EnvironmentReport(
        checked_at="2026-12-07T08:00:00Z",
        os_name="ubuntu",
        os_version="24.04",
        kernel="6.8.0-49-generic",
        arch="x86_64",
        is_root=True,
        environment_type="bare_metal",
        virtualization="none",
        is_live_os=False,
        persistent_storage_ok=True,
        results_root="/var/lib/serverfat/results",
        results_mount_fstype="ext4",
        tools=t,
    )


def _sample_perccli_h965i_unconfigured() -> dict[str, Any]:
    ctrl_json = json.dumps({
        "Controllers": [{
            "Command Status": {"Controller": 0, "Status": "Success"},
            "Response Data": {
                "Controller Properties": {"Model": "PERC H965i Front", "Serial Number": "SNH965I001", "PCI Address": "00:31:00:00"},
                "Version": {"Firmware Version": "8.10.00.00", "Driver Name": "mpi3mr", "Driver Version": "8.7.1.0"},
                "HwCfg": {"On Board Memory Size": "8192MB", "ROC temperature(Degree Celsius)": 52, "Memory Correctable Errors": 0, "Memory Uncorrectable Errors": 0},
                "Status": {"Controller Status": "Optimal"},
                "Energy Pack": [{"Model": "CVPM05", "State": "Optimal", "Temp": "33C"}],
                "Virtual Drives": [],
                "Physical Drives": [
                    {
                        "EID:Slt": "252:0", "DID": 0, "DG": "-", "State": "UGood",
                        "Size": "1.746 TB", "Intf": "NVMe", "Med": "SSD",
                        "Manufacturer Id": "SAMSUNG", "Model": "MZQL21T9HCJR-00A07",
                        "SN": "SYNTH00001", "Part Number": "0FJ8G1",
                    },
                    {
                        "EID:Slt": "252:1", "DID": 1, "DG": "-", "State": "UGood",
                        "Size": "1.746 TB", "Intf": "SAS", "Med": "SSD",
                        "Manufacturer Id": "TOSHIBA", "Model": "KPM6XVUG1T92",
                        "SN": "SYNTH00002", "PPID": "TW-0W4X9R-74261-49A-0123-A00",
                    },
                    {
                        "EID:Slt": "252:2", "DID": 2, "DG": "-", "State": "UGood",
                        "Size": "7.277 TB", "Intf": "SAS", "Med": "HDD",
                        "Manufacturer Id": "SEAGATE", "Model": "ST8000NM010B",
                        "SN": "SYNTH00003", "Drive Mfg Date": "2024-W32",
                    },
                    {
                        "EID:Slt": "252:3", "DID": 3, "DG": "-", "State": "UGood",
                        "Size": "894.252 GB", "Intf": "SATA", "Med": "SSD",
                        "Manufacturer Id": "MICRON", "Model": "MTFDDAK960TGB",
                        "SN": "SYNTH00004",
                    },
                ],
            },
        }]
    })
    pd_json = json.dumps({
        "Controllers": [{
            "Command Status": {"Controller": 0, "Status": "Success"},
            "Response Data": {
                "Drive /c0/e252/s0 - Detailed Information": {
                    "Drive /c0/e252/s0 State": {
                        "State": "UGood", "Drive Temperature": "36C", "Media Error Count": 0,
                        "Other Error Count": 0, "Predictive Failure Count": 0,
                        "S.M.A.R.T alert flagged by drive": "No",
                        "Power On Hours": 0, "Power Cycle Count": 4,
                        "Remaining Rated Write Endurance": "100%",
                    },
                    "Drive /c0/e252/s0 Device attributes": {
                        "SN": "SYNTH00001", "Firmware Revision": "EPK9AB5Q",
                        "WWN": "5002538e41b00001", "Link Speed": "16.0Gb/s",
                    },
                },
                "Drive /c0/e252/s1 - Detailed Information": {
                    "Drive /c0/e252/s1 State": {
                        "State": "UGood", "Drive Temperature": "39C", "Media Error Count": 0,
                        "Other Error Count": 0, "Predictive Failure Count": 0,
                        "S.M.A.R.T alert flagged by drive": "No",
                        "Power On Hours": 18420, "Power Cycle Count": 61,
                        "Remaining Rated Write Endurance": "92%",
                    },
                    "Drive /c0/e252/s1 Device attributes": {
                        "SN": "SYNTH00002", "Firmware Revision": "B023",
                        "WWN": "5000039a00000002", "Link Speed": "22.5Gb/s",
                    },
                },
                "Drive /c0/e252/s2 - Detailed Information": {
                    "Drive /c0/e252/s2 State": {
                        "State": "UGood", "Drive Temperature": "33C", "Media Error Count": 0,
                        "Other Error Count": 0, "Predictive Failure Count": 0,
                        "S.M.A.R.T alert flagged by drive": "No",
                        "Power On Hours": 0, "Power Cycle Count": 2,
                    },
                    "Drive /c0/e252/s2 Device attributes": {
                        "SN": "SYNTH00003", "Firmware Revision": "DN04",
                        "WWN": "5000c500a0000003", "Link Speed": "12.0Gb/s",
                    },
                },
                "Drive /c0/e252/s3 - Detailed Information": {
                    "Drive /c0/e252/s3 State": {
                        "State": "UGood", "Drive Temperature": "35C", "Media Error Count": 0,
                        "Other Error Count": 0, "Predictive Failure Count": 0,
                        "S.M.A.R.T alert flagged by drive": "No",
                        "Power On Hours": 0, "Power Cycle Count": 3,
                        "Remaining Rated Write Endurance": "100%",
                    },
                    "Drive /c0/e252/s3 Device attributes": {
                        "SN": "SYNTH00004", "Firmware Revision": "D3MU001",
                        "WWN": "500a075130000004", "Link Speed": "6.0Gb/s",
                    },
                },
            },
        }]
    })
    return parse_perccli_outputs(ctrl_json, pd_json)


# 1-3. Unconfigured physical disks behind PERC H965i (0 VDs) & multiple mixed disks behind single controller
def test_unconfigured_h965i_multi_disk_inventory_and_no_vd_health(tmp_path, monkeypatch):
    parsed = _sample_perccli_h965i_unconfigured()
    assert parsed["virtual_disks"] == []
    assert len(parsed["physical_disks"]) == 4
    c0 = parsed["controllers"][0]
    assert c0["model"] == "PERC H965i Front"
    assert c0["driver_name"] == "mpi3mr"
    assert c0["physical_drives_count"] == 4
    assert c0["virtual_drives_count"] == 0
    assert c0["bbu_cachevault"]["model"] == "CVPM05"

    pds = {p["eid_slt"]: p for p in parsed["physical_disks"]}
    assert pds["252:0"]["power_on_hours"] == 0
    assert pds["252:0"]["raid_configuration_state"] == "Unconfigured (Non-RAID)"
    assert pds["252:1"]["dell_part_number"] == "W4X9R"
    assert pds["252:1"]["power_on_hours"] == 18420
    assert pds["252:1"]["percentage_used"] == 8

    monkeypatch.setattr(storage_mod, "collect_perccli", lambda: {"available": True, "binary": "/usr/bin/perccli2", **parsed})
    monkeypatch.setattr(storage_mod, "which", lambda b: "/usr/bin/perccli2" if b == "perccli2" else None)

    prof, _, _ = load_profile("dell-r760-unconfigured-storage")
    res = storage_mod._run_storage_health(prof, {"storage": {"os_disks": []}}, tmp_path / "evidence" / "tests")
    audit = res["physical_disk_audit"]
    assert audit["physical_disk_count"] == 4
    assert audit["virtual_disk_count"] == 0
    assert audit["unconfigured_disk_count"] == 4
    # Virtual Disks must never appear in physical_disks
    assert all("virtual" not in str(d.get("raid_configuration_state")).lower() for d in audit["physical_disks"])
    # High Power-On Hours on 252:1 (18420h = 767.5d = 2.1y) flagged for neutral human review (never auto-classified)
    d1 = next(d for d in audit["physical_disks"] if d["eid_slt"] == "252:1")
    assert d1["operating_days"] == 767.5
    assert d1["operating_years"] == 2.1
    assert any("human review required" in n.lower() for n in d1["review_notes"])
    assert "used" not in d1["overall_health_status"].lower() or "review_usage" in d1["overall_health_status"].lower()
    # Zero Power-On Hours stays 0 and AVAILABLE
    d0 = next(d for d in audit["physical_disks"] if d["eid_slt"] == "252:0")
    assert d0["power_on_hours"] == 0
    assert d0["operating_days"] == 0.0
    assert d0["usage_counters"]["power_on_hours"]["status"] == "AVAILABLE"
    # Raw evidence preserved
    assert (tmp_path / "evidence" / "storage_audit" / "physical_disk_audit.json").is_file()

    # Acceptance for high POH returns REVIEW_REQUIRED cleanly
    acc, notes = storage_mod._eval_storage_health(
        TestResult(test_id="storage_health_check", name="SH", category="storage", execution_status=ExecutionStatus.COMPLETED, metrics=res),
        prof,
    )
    assert acc == AcceptanceStatus.REVIEW_REQUIRED
    assert any("18420 h" in n for n in notes)


# 4, 5, 7, 8. SAS, SATA, NVMe parsing, 0 POH vs missing/unsupported/failed, vendor units & Redfish OEM
def test_sas_sata_nvme_vendor_units_zero_vs_missing_and_redfish():
    # SATA with vendor-specific attr 9 minutes + attr 241 ambiguous vendor unit + ATA 187/197/198 + attr 4 & 193
    sata_json = json.dumps({
        "model_name": "Micron 5400 PRO",
        "serial_number": "SATA123",
        "firmware_version": "D3MU001",
        "device": {"protocol": "ATA"},
        "rotation_rate": 0,
        "logical_block_size": 512,
        "user_capacity": {"bytes": 960197124096},
        "interface_speed": {"current": {"string": "6.0 Gb/s (current)"}},
        "smart_status": {"passed": True},
        "temperature": {"current": 34, "lifetime_max": 48},
        "ata_smart_attributes": {"table": [
            {"id": 4, "name": "Start_Stop_Count", "value": 100, "raw": {"value": 0, "string": "0"}},
            {"id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": {"value": 0, "string": "0"}},
            {"id": 9, "name": "Power_On_Minutes", "value": 100, "raw": {"value": 120, "string": "120 (min)"}},
            {"id": 12, "name": "Power_Cycle_Count", "value": 100, "raw": {"value": 5, "string": "5"}},
            {"id": 192, "name": "Unsafe_Shutdown_Count", "value": 100, "raw": {"value": 1, "string": "1"}},
            {"id": 193, "name": "Load_Cycle_Count", "value": 100, "raw": {"value": 12, "string": "12"}},
            {"id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": {"value": 0, "string": "0"}},
            {"id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": {"value": 0, "string": "0"}},
            {"id": 231, "name": "Percent_Lifetime_Remain", "value": 97, "raw": {"value": 3, "string": "3"}},
            {"id": 232, "name": "Available_Reservd_Space", "value": 99, "thresh": 10, "raw": {"value": 99, "string": "99"}},
            {"id": 241, "name": "Total_LBAs_Written", "value": 100, "raw": {"value": 500000, "string": "500000"}},
        ]},
    })
    psata = parse_smartctl_json(sata_json)
    assert psata["power_on_hours"] == 2
    assert psata["power_on_hours_unit"] == "ata_minutes"
    assert psata["power_on_hours_formula"] == "round(raw_value / 60)"
    assert psata["start_stop_count"] == 0
    assert psata["load_cycle_count"] == 12
    assert psata["unsafe_shutdowns"] == 1
    assert psata["percentage_used"] == 3
    assert psata["remaining_endurance_pct"] == 97
    assert psata["available_spare"] == 99
    assert psata["available_spare_threshold"] == 10
    assert psata["max_temperature_c"] == 48
    # Unreliable vendor LBA unit must remain None (not guessed!)
    assert psata["host_bytes_written"] is None
    assert psata["io_counters"]["write"]["unit_reliable"] is False

    # SAS HDD via smartctl JSON
    sas_json = json.dumps({
        "scsi_vendor": "SEAGATE",
        "scsi_model_name": "ST8000NM010B",
        "serial_number": "SAS123",
        "firmware_version": "DN04",
        "device": {"protocol": "SCSI"},
        "rotation_rate": 7200,
        "user_capacity": {"bytes": 8001563222016},
        "smart_status": {"passed": True},
        "power_on_time": {"hours": 0, "minutes": 0},
        "scsi_start_stop_cycle_counter": {"accumulated_start_stop_cycles": 2, "accumulated_load_unload_cycles": 4},
        "scsi_error_counter_log": {
            "read": {"gigabytes_processed": "10.5", "total_uncorrected_errors": 0, "total_errors_corrected": 0},
            "write": {"gigabytes_processed": "5.2", "total_uncorrected_errors": 0, "total_errors_corrected": 0},
        },
        "scsi_grown_defect_list": 0,
        "scsi_temperature": {"current": 31, "drive_trip": 60},
    })
    psas = parse_smartctl_json(sas_json)
    assert psas["media_type"] == "HDD"
    assert psas["power_on_hours"] == 0
    assert psas["host_bytes_written"] == 5_200_000_000
    assert psas["host_bytes_read"] == 10_500_000_000
    assert psas["max_temperature_c"] == 60

    # NVMe smart-log with missing media_errors stays None (NEVER defaulted to 0!)
    pnvme = parse_nvme_smart(json.dumps({"power_on_hours": 0, "percentage_used": 0, "avail_spare": 100, "spare_thresh": 10}))
    assert pnvme["power_on_hours"] == 0
    assert pnvme["media_errors"] is None
    assert pnvme["critical_warning"] is None
    assert pnvme["remaining_endurance_pct"] == 100

    # Reconcile HDD: SSD endurance & critical warning MUST be NOT_SUPPORTED (not NOT_AVAILABLE or 0)
    audit_sas = reconcile_physical_disks(os_records=[{**psas, "source": "smartctl_os", "os_device": "/dev/sdb", "collected_at": "2026-12-07T08:00:00Z"}])
    d_hdd = audit_sas["physical_disks"][0]
    assert d_hdd["usage_counters"]["power_on_hours"]["status"] == "AVAILABLE"
    assert d_hdd["usage_counters"]["power_on_hours"]["value"] == 0
    assert d_hdd["usage_counters"]["percentage_used"]["status"] == "NOT_SUPPORTED"
    assert d_hdd["usage_counters"]["remaining_ssd_endurance_pct"]["status"] == "NOT_SUPPORTED"

    # Failed passthrough sets COLLECTION_FAILED (never 0) and prevents PASS
    audit_fail_pt = reconcile_physical_disks(
        perccli_data={"controllers": [{"controller_id": 0, "model": "PERC H965i Front"}], "physical_disks": [
            {"controller_id": 0, "eid_slt": "252:0", "did": 0, "slot": "0", "model": "KPM6", "serial_number": "SNFAILPT", "media": "SSD", "interface": "SAS"}
        ], "virtual_disks": []},
        os_records=[{
            "source": "smartctl_passthrough", "controller_id": 0, "slot": "0", "serial_number": "SNFAILPT",
            "collection_failed": True, "collection_error": "mpi3mr passthrough unsupported", "collected_at": "2026-12-07T08:00:00Z",
        }],
    )
    d_miss = audit_fail_pt["physical_disks"][0]
    assert d_miss["usage_counters"]["power_on_hours"]["status"] == "COLLECTION_FAILED"
    assert d_miss["power_on_hours"] is None
    acc_miss, _ = storage_mod._eval_storage_health(
        TestResult(test_id="storage_health_check", name="SH", category="storage",
                   execution_status=ExecutionStatus.COMPLETED,
                   metrics={"perccli_applicable": True, "perccli_available": True, "controllers": audit_fail_pt["controllers"], "physical_disk_audit": audit_fail_pt}),
        {"expected_hardware": {"storage_controller": "PERC H965i"}},
    )
    assert acc_miss == AcceptanceStatus.REVIEW_REQUIRED

    # Redfish OEM DellPhysicalDisk normalization
    rf_drv = _normalize_redfish_drive({
        "@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.SL.3-1/Drives/Disk.Bay.4",
        "Id": "Disk.Bay.4:Enclosure.Internal.0-1:RAID.SL.3-1",
        "Manufacturer": "SAMSUNG",
        "Model": "MZQL21T9HCJR",
        "SerialNumber": "SYNTHRF01",
        "Revision": "EPK9AB5Q",
        "CapacityBytes": 1920383410176,
        "MediaType": "SSD",
        "Protocol": "NVMe",
        "NegotiatedSpeedGbs": 16,
        "Status": {"Health": "OK", "State": "Enabled"},
        "PredictedMediaLifeLeftPercent": 99,
        "Oem": {"Dell": {"DellPhysicalDisk": {
            "Slot": 4, "PowerOnHours": 0, "RemainingRatedWriteEndurance": 99,
            "ManufacturingYear": 2025, "ManufacturingWeek": 12, "ManufacturingDay": 3,
            "RaidStatus": "Ready", "PPID": "KR-0FJ8G1-SS000-53C-0001-A00",
        }}},
    }, controller_id="RAID.SL.3-1", controller_model="PERC H965i Front", collected_at="2026-12-07T08:00:00Z")
    assert rf_drv["bay"] == "4"
    assert rf_drv["dell_part_number"] == "FJ8G1"
    assert rf_drv["manufacturing_date"] == "2025-W12-D3"
    assert rf_drv["power_on_hours"] == 0
    assert rf_drv["raid_configuration_state"] == "Unconfigured (Non-RAID)"


# 9 & 10. Conflicting sources & hardware fault (predictive failure / media errors / SMART fail)
def test_conflicting_sources_flagged_and_disk_faults_fail():
    audit_conflict = reconcile_physical_disks(
        perccli_data={
            "controllers": [{"controller_id": 0, "model": "PERC H965i Front", "overall_status": "Optimal"}],
            "virtual_disks": [],
            "physical_disks": [{
                "controller_id": 0, "eid_slt": "252:0", "slot": "0", "bay": "0", "did": 0,
                "model": "SAMSUNG PM9A3", "serial_number": "SNCONFLICT", "media": "SSD", "interface": "NVMe",
                "state": "UGood", "power_on_hours": 10, "smart_alert": "No", "predictive_failure": 0, "media_errors": 0,
            }],
        },
        redfish_storage={
            "available": True,
            "controllers": [],
            "drives": [{
                "source": "idrac_redfish", "controller_id": 0, "slot": "0", "bay": "0",
                "model": "SAMSUNG PM9A3", "serial_number": "SNCONFLICT", "media_type": "SSD", "interface_type": "NVMe",
                "power_on_hours": 2400, "health": "OK", "predictive_failure": False,
                "collected_at": "2026-12-07T08:01:00Z",
            }],
        },
    )
    dc = audit_conflict["physical_disks"][0]
    assert dc["usage_counters"]["power_on_hours"]["status"] == "CONFLICTING_DATA"
    assert dc["usage_counters"]["power_on_hours"]["value"] is None
    assert len(dc["usage_counters"]["power_on_hours"]["source_readings"]) == 2
    assert dc["conflicts"]
    assert dc["overall_health_status"] == "REVIEW_REQUIRED"

    # Clean 0-POH healthy SSD returns PASS
    audit_clean = reconcile_physical_disks(
        perccli_data={
            "controllers": [{"controller_id": 0, "model": "PERC H965i Front", "overall_status": "Optimal"}],
            "virtual_disks": [],
            "physical_disks": [{
                "controller_id": 0, "eid_slt": "252:0", "slot": "0", "bay": "0", "did": 0,
                "model": "SAMSUNG PM9A3", "serial_number": "SNCLEAN0", "media": "SSD", "interface": "NVMe",
                "state": "UGood", "power_on_hours": 0, "power_cycles": 2, "remaining_rated_write_endurance_pct": 100,
                "percentage_used": 0, "smart_alert": "No", "predictive_failure": 0, "media_errors": 0,
            }],
        }
    )
    acc_clean, _ = storage_mod._eval_storage_health(
        TestResult(test_id="storage_health_check", name="SH", category="storage",
                   execution_status=ExecutionStatus.COMPLETED,
                   metrics={"perccli_applicable": True, "perccli_available": True, "controllers": audit_clean["controllers"], "physical_disk_audit": audit_clean}),
        {"expected_hardware": {"storage_controller": "PERC H965i"}},
    )
    assert acc_clean == AcceptanceStatus.PASS

    # Predictive failure / media error / UBad returns FAIL
    audit_fault = reconcile_physical_disks(
        perccli_data={
            "controllers": [{"controller_id": 0, "model": "PERC H965i Front", "overall_status": "Optimal"}],
            "virtual_disks": [],
            "physical_disks": [{
                "controller_id": 0, "eid_slt": "252:1", "slot": "1", "bay": "1", "did": 1,
                "model": "TOSHIBA SSD", "serial_number": "SNFAULT1", "media": "SSD", "interface": "SAS",
                "state": "UBad", "power_on_hours": 100, "smart_alert": "Yes", "predictive_failure": 2, "media_errors": 14,
            }],
        }
    )
    assert audit_fault["physical_disks"][0]["overall_health_status"] == "CRITICAL"
    acc_fault, _ = storage_mod._eval_storage_health(
        TestResult(test_id="storage_health_check", name="SH", category="storage",
                   execution_status=ExecutionStatus.COMPLETED,
                   metrics={"perccli_applicable": True, "perccli_available": True, "controllers": audit_fault["controllers"],
                            "issues": ["RAID Physical Disk 252:1 state=UBad"], "physical_disk_audit": audit_fault}),
        {"expected_hardware": {"storage_controller": "PERC H965i"}},
    )
    assert acc_fault == AcceptanceStatus.FAIL


# 11-13, 15. Storage performance exclusion, burn-in without storage, Full Inspection without VDs + read-only spy + reports
def test_storage_perf_exclusion_burnin_full_inspection_and_reports(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760-unconfigured-storage")
    assert prof["exclude_storage_performance"] is True
    excl, reason = is_storage_performance_excluded(prof, {})
    assert excl is True
    assert reason == STORAGE_PERF_EXCLUSION_REASON

    # Standard R760 profile keeps storage benchmarks enabled unless overridden
    prof_std_r760, _, _ = load_profile("dell-r760")
    assert is_storage_performance_excluded(prof_std_r760, {})[0] is False
    assert is_storage_performance_excluded(prof_std_r760, {"exclude_storage_performance": True})[0] is True

    # Burn-in refuses to launch storage fio even when an approved storage dir exists
    inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "R760UNCFG"},
        "cpu": {"model_name": "Xeon 8458P", "sockets": 2, "physical_cores": 64, "logical_cpus": 128},
        "memory": {"total_installed_bytes": 512 * 1024**3, "os_available_bytes": 400 * 1024**3},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": []},
        "network": {"physical_ports": [], "management_interfaces": []},
        "power_cooling": {"temperatures": [{"label": "CPU1", "temp_c": 45.0, "crit_c": 95.0, "category": "cpu"}]},
    }
    monkeypatch.setattr(burnin_mod, "which", lambda b: f"/usr/bin/{b}" if b in ("fio", "stress-ng") else None)
    # Spy command calls in burnin & storage
    executed_cmds: list[list[str]] = []

    class _FakeProc:
        def __init__(self, argv):
            executed_cmds.append(list(argv))
            self.pid = 4242
        def poll(self):
            return 0
        @property
        def returncode(self):
            return 0
        def wait(self, timeout=None):
            return 0

    class _FakeGuard:
        def __init__(self):
            self.safety = type("_S", (), {
                "critical_thresholds": lambda *a, **k: {},
                "begin_workload": lambda *a, **k: None,
                "last_alert": "",
            })()
        def spawn(self, cmd, stdout=None, stderr=None, **kwargs):
            return _FakeProc(cmd)
        def start_managed_popen(self, cmd, **kwargs):
            return _FakeProc(cmd)
        def check(self, *args, **kwargs):
            return ("ok", "")
        def monitor_poll(self, *args, **kwargs):
            return None
        def finish_managed_popen(self, p, *args, **kwargs):
            return 0
        def reap(self, *args, **kwargs):
            return None

    ev_burn = tmp_path / "run_b" / "evidence" / "tests"
    ev_burn.mkdir(parents=True, exist_ok=True)
    b_res = burnin_mod._run_system_burnin(
        prof,
        inv,
        {
            "approved_storage_targets": [str(tmp_path)],
            "storage_target": str(tmp_path),
            "test_durations": {"system_burnin": {"value": 10, "unit": "seconds", "seconds": 10}},
            "burnin_mem_alloc_pct": 0.1,
        },
        ev_burn,
        guard=_FakeGuard(),
    )
    assert b_res["workloads"]["storage"]["planned"] is False
    assert b_res["workloads"]["storage"]["excluded_from_scope"] is True
    assert b_res["workloads"]["storage"]["exclusion_reason"] == STORAGE_PERF_EXCLUSION_REASON
    assert all("fio" not in " ".join(c) for c in executed_cmds)

    # Full ExecutionEngine test with unconfigured H965i disks & NO Virtual Disks + command spy
    parsed = _sample_perccli_h965i_unconfigured()
    forbidden_tokens = ("fio", "mkfs", "parted", "fdisk", "dd ", "format", "sanitize", "create vd", "add vd", "del vd", "set ", "start ", "patrol")
    spy_cmds: list[list[str]] = []

    monkeypatch.setattr(storage_mod, "collect_perccli", lambda: {"available": True, "binary": "/usr/bin/perccli2", **parsed})
    monkeypatch.setattr(storage_mod, "which", lambda b: "/usr/bin/perccli2" if b == "perccli2" else None)

    run_dir = tmp_path / "run_full"
    (run_dir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
    (run_dir / "telemetry").mkdir(parents=True, exist_ok=True)

    selected = ["storage_health_check", "storage_fio_seq_read", "storage_fio_seq_write", "storage_fio_verify"]
    results = {
        tid: TestResult(test_id=tid, name=REGISTRY[tid].name, category=REGISTRY[tid].category)
        for tid in selected
    }
    state = RunState(
        run_id="R760UNCFG_TEST1",
        service_tag="R760UNCFG",
        system_uuid="uuid-1",
        hardware_fingerprint="fp-1",
        profile_name="dell-r760-unconfigured-storage",
        profile_sha256="a" * 64,
        created_at="2026-12-07T08:00:00Z",
        updated_at="2026-12-07T08:00:00Z",
        boot_id="boot-1",
        status="planned",
        selected_tests=selected,
        run_config={},
        results=results,
    )
    env = _baremetal_env()
    write_json(run_dir / "inventory.json", inv)
    write_json(run_dir / "environment.json", env.to_dict())
    from app.profiles import dump_profile_yaml
    dump_profile_yaml(prof, run_dir / "profile.yaml")

    monkeypatch.setattr("app.execution.engine.collect_health_snapshot", lambda *a, **kw: state.baseline_health)
    monkeypatch.setattr("app.execution.engine.TelemetryCollector.start", lambda self: None)
    monkeypatch.setattr("app.execution.engine.TelemetryCollector.stop", lambda self: None)
    monkeypatch.setattr("app.execution.engine.TelemetryCollector.sample_once", lambda self: {"temperatures": [{"label": "CPU1", "temp_c": 45.0, "crit_c": 95.0, "category": "cpu"}], "bmc_monitoring": True})

    eng = ExecutionEngine(run_dir, state, prof, inv, env, REGISTRY)
    # Spy any subprocess commands attempted via WorkloadGuard or capture
    orig_capture = storage_mod.capture
    monkeypatch.setattr(storage_mod, "capture", lambda argv, timeout=15: (spy_cmds.append(list(argv)) or orig_capture(argv, timeout=timeout)))
    for spec_id in selected:
        spec = REGISTRY[spec_id]
        eng._run_single(spec, state.results[spec_id])
        if spec_id != "storage_health_check":
            assert state.results[spec_id].execution_status == ExecutionStatus.SKIPPED
            assert state.results[spec_id].acceptance_status == AcceptanceStatus.NOT_EVALUATED
            assert state.results[spec_id].blocker_reason == STORAGE_PERF_EXCLUSION_REASON
        else:
            assert state.results[spec_id].execution_status == ExecutionStatus.COMPLETED
            state.results[spec_id].acceptance_status, state.results[spec_id].acceptance_notes = REGISTRY[spec_id].evaluate_acceptance(
                state.results[spec_id], prof
            )

    for cmd in spy_cmds + executed_cmds:
        joined = " ".join(cmd).lower()
        assert not any(tok in joined for tok in forbidden_tokens)

    state.status = "completed"
    rep_paths = generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=env.to_dict())

    # Verify JSON, HTML, CSV, SHA256SUMS
    rj = read_json(rep_paths["results_json"])
    assert rj["summary"]["storage_performance_excluded"] is True
    assert rj["summary"]["storage_performance_exclusion_reason"] == STORAGE_PERF_EXCLUSION_REASON
    assert set(STORAGE_PERF_TEST_IDS).intersection(rj["summary"]["excluded_from_scope_tests"])
    assert len(rj["physical_disk_audit"]["physical_disks"]) == 4
    assert rj["storage_verification_domains"]["storage_performance_testing"]["status"] == "EXCLUDED_FROM_SCOPE"

    html = rep_paths["report_html"].read_text(encoding="utf-8")
    assert "Physical Disk Usage &amp; Health" in html
    assert STORAGE_PERF_EXCLUSION_REASON in html
    for col in ("Bay", "Model", "Serial Number", "Power-On Hours", "Operating Days", "Remaining Endurance", "Predictive Failure"):
        assert col in html
    assert "18420 h" in html

    rows = list(csv.DictReader(io.StringIO(rep_paths["physical_disks_csv"].read_text(encoding="utf-8"))))
    assert len(rows) == 4
    assert rows[0]["power_on_hours"] == "0"
    assert rows[1]["power_on_hours"] == "18420"
    assert rows[1]["operating_days"] == "767.5"

    sums_ok, errs = verify_sha256sums(run_dir)
    assert sums_ok and not errs


# 14. CLI --exclude-storage-performance & Textual TUI Pilot tests
@pytest.mark.asyncio
async def test_cli_and_tui_physical_disk_table_and_exclusion(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SERVERFAT_RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr("app.main.assess_environment", lambda **kw: _baremetal_env())
    parsed = _sample_perccli_h965i_unconfigured()
    pd_audit = reconcile_physical_disks(perccli_data=parsed)
    fake_inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "R760CLI"},
        "cpu": {"model_name": "Xeon 8458P", "sockets": 2, "physical_cores": 64, "logical_cpus": 128, "numa_nodes": {"0": {}, "1": {}}},
        "memory": {"total_installed_bytes": 512 * 1024**3, "os_available_bytes": 400 * 1024**3, "dimms": []},
        "storage": {
            "controllers": pd_audit["controllers"],
            "virtual_disks": [],
            "physical_disks": pd_audit["physical_disks"],
            "physical_disk_audit": pd_audit,
            "os_disks": [],
            "system_disks": [],
        },
        "network": {"physical_ports": [], "management_interfaces": []},
        "power_cooling": {"temperatures": [{"label": "CPU1", "temp_c": 42.0, "crit_c": 95.0, "category": "cpu"}], "fans": [], "psus": []},
    }
    monkeypatch.setattr("app.main.discover_hardware", lambda **kw: fake_inv)

    # CLI --plan-only with --exclude-storage-performance prints exact reason
    rc = cli_main(["run", "--profile", "dell-r760", "--exclude-storage-performance", "--plan-only"])
    assert rc == 0
    out = capsys.readouterr().out
    assert STORAGE_PERF_EXCLUSION_REASON in out

    # CLI rejects --approve-storage-writes when excluded
    rc_bad = cli_main(["run", "--profile", "dell-r760-unconfigured-storage", "--approve-storage-writes", "--plan-only"])
    assert rc_bad == 2

    # Textual TUI Pilot verification
    app = ServerFATApp()
    app.sync_execution = True
    app._skip_s3_perm_check_for_tests = True
    monkeypatch.setattr("app.ui.app.assess_environment", lambda **kw: _baremetal_env())
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda **kw: fake_inv)
    from app.discovery.health import HealthSnapshot
    monkeypatch.setattr(
        "app.ui.app.collect_health_snapshot",
        lambda *a, **kw: HealthSnapshot(
            label="baseline",
            collected_at="2026-12-07T08:00:00Z",
            boot_id="b1",
            hardware_fingerprint="fp-cli",
            sensors={"temperatures": [{"label": "CPU1", "temp_c": 42.0, "crit_c": 95.0}]},
        ),
    )

    async with app.run_test(size=(130, 42)) as pilot:
        await pilot.pause()
        # 1. Navigate to Inventory -> Storage: verify 15-column Physical Disk Usage & Health table
        await app.navigate_to("inventory_health", subtab="storage")
        await pilot.pause()
        pd_tbl = app.query_one("#storage-pd-table", DataTable)
        assert pd_tbl.row_count == 4
        assert len(pd_tbl.columns) == 15
        detail_box = app.query_one("#storage-pd-detail", Static)
        assert "SYNTH00001" in str(detail_box.render())

        # 2. Navigate to Full Inspection & select dell-r760-unconfigured-storage
        await app.navigate_to("inspection")
        await pilot.pause()
        sel_prof = app.query_one("#sel-profile", Select)
        sel_prof.value = "dell-r760-unconfigured-storage"
        await pilot.pause()
        await pilot.pause()
        assert is_storage_performance_excluded(app._current_profile_dict(), app.run_config)[0] is True

        # 3. Component -> Storage shows toggle button & exclusion banner
        await app.navigate_to("components", subtab="storage")
        await pilot.pause()
        btn_toggle = app.query_one("#btn-toggle-exclude-storage-perf", Button)
        assert btn_toggle is not None

        # 4. System Stability displays excluded storage status cleanly without VDs
        await app.navigate_to("stability")
        await pilot.pause()


# 16. Automatic S3 evidence delivery seals & uploads new physical_disks.csv + raw storage_audit/* without AWS changes
def test_s3_evidence_delivery_includes_physical_disk_audit_and_valid_checksums(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RESULTS_DIR", str(tmp_path / "results"))

    from tests.test_automatic_s3_delivery import _InMemoryDDB, _RealisticS3AndBackendServer, serverfat_admin
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        from app.delivery.enrollment import enroll_installation
        from app.delivery.s3 import upload_run_via_enrollment
        minted = serverfat_admin.cmd_mint_token(
            ddb,
            table_prefix="serverfat-staging",
            projects=["r760-unconfigured-proj"],
            service_tags=["R760S3"],
            label="bench-r760",
            ttl_minutes=60,
        )
        enroll_installation(
            srv.base_url,
            minted["enrollment_token"],
            label="bench-r760",
            default_project_id="r760-unconfigured-proj",
            allow_insecure_loopback_for_tests=True,
        )

        prof, _, _ = load_profile("dell-r760-unconfigured-storage")
        parsed = _sample_perccli_h965i_unconfigured()
        run_dir = tmp_path / "results" / "R760S3" / "R760S3_RUN1"
        (run_dir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
        (run_dir / "telemetry").mkdir(parents=True, exist_ok=True)

        monkeypatch.setattr(storage_mod, "collect_perccli", lambda: {"available": True, "binary": "/usr/bin/perccli2", **parsed})
        monkeypatch.setattr(storage_mod, "which", lambda b: "/usr/bin/perccli2" if b == "perccli2" else None)
        inv = {
            "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "R760S3"},
            "cpu": {}, "memory": {},
            "storage": {"controllers": parsed["controllers"], "virtual_disks": [], "physical_disks": parsed["physical_disks"], "os_disks": []},
            "network": {}, "power_cooling": {},
        }
        sh_m = storage_mod._run_storage_health(prof, inv, run_dir / "evidence" / "tests")
        tr = TestResult(
            test_id="storage_health_check", name="Storage Health", category="storage",
            execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.REVIEW_REQUIRED,
            metrics=sh_m, evidence_files=["evidence/storage_audit/physical_disk_audit.json"],
        )
        st = RunState(
            run_id="R760S3_RUN1", service_tag="R760S3", system_uuid="u1", hardware_fingerprint="f1",
            profile_name="dell-r760-unconfigured-storage", profile_sha256="b" * 64,
            created_at="2026-12-07T08:00:00Z", updated_at="2026-12-07T08:01:00Z", boot_id="b1",
            status="completed", selected_tests=["storage_health_check"], run_config={}, results={"storage_health_check": tr},
        )
        write_json(run_dir / "inventory.json", inv)
        write_json(run_dir / "environment.json", _baremetal_env().to_dict())
        write_json(run_dir / "run-state.json", st.to_dict())
        generate_reports(run_dir, state=st, profile=prof, inventory=inv, env_dict=_baremetal_env().to_dict())

        ok_sums, errs = verify_sha256sums(run_dir)
        assert ok_sums and not errs

        receipt = upload_run_via_enrollment(run_dir, project_id="r760-unconfigured-proj", allow_insecure_loopback_for_tests=True)
        assert receipt["status"] == "uploaded_verified"
        uploaded_keys = list(srv.objects.keys())
        assert any(k.endswith("/results.json") for k in uploaded_keys)
        zip_key = next(k for k in uploaded_keys if k.endswith("/evidence.zip"))
        with zipfile.ZipFile(io.BytesIO(srv.objects[zip_key]["data"])) as zf:
            names = zf.namelist()
            assert any(n.endswith("/physical_disks.csv") for n in names)
            assert any("storage_audit/physical_disk_audit.json" in n for n in names)
    finally:
        srv.close()
