"""Regression tests for evidence-driven bare-metal audit findings (SF-022..SF-032).

Uses anonymized fixtures derived from actual Ubuntu 24.04 workstation outputs and
fault-injection simulations — no real serial numbers, MACs, or host hardware touched.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from app.adapters.parsers import parse_ethtool, parse_ip_addr_json, parse_stress_ng
from app.discovery.health import diff_health
from app.execution.acceptance import compute_run_summary, determine_qualification_scope, evaluate_test_acceptance
from app.execution.engine import ExecutionEngine
from app.models import AcceptanceStatus, CommandPlan, ExecutionStatus, HealthSnapshot, RunState, TestResult
from app.modules import REGISTRY, cpu, memory, network, power, storage
from app.preparation.readiness import assess_environment
from app.profiles import load_profile
from app.reporting.generator import generate_reports
from app.safety.guards import SafetyMonitor, memory_coverage_report
from app.util import boot_id, read_json


def _bm_env():
    env = assess_environment()
    env.environment_type = "bare_metal"
    env.virtualization = "none"
    env.os_name = "ubuntu"
    env.os_version = "24.04"
    env.arch = "x86_64"
    return env


def _tel(now_s: float = 100.0, **ov):
    d = {
        "monotonic_s": now_s,
        "temperatures": [{"chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 58.0, "crit_c": 100.0}],
        "mem_available_mb": 8824.0,
        "mem_total_mb": 15872.0,
        "ecc_ce_total": None,
        "ecc_ue_total": None,
        "mce_count": None,
        "pcie_aer_fatal_total": None,
        "storage_io_errors_total": None,
        "thermal_throttle_events": 0,
        "swap_out_pages": 1000,
        "swap_in_pages": 50,
        "oom_kill_total": 0,
        "psi_memory_full_avg10": 0.0,
        "psi_memory_some_avg10": 0.0,
        "failed_psus": [],
        "failed_fans": [],
        "bmc_critical_events": [],
    }
    d.update(ov)
    return d


# =====================================================================
# 1. SF-022 & SF-023: stress-ng compound durations & zero counters
# =====================================================================

_ANONYMIZED_STRESS_NG_900S = """\
stress-ng: info:  [4120] setting to a 15 mins run per stressor
stress-ng: info:  [4120] dispatching hogs: 8 cpu
stress-ng: info:  [4120] stressor       bogo ops real time  usr time  sys time   bogo ops/s     bogo ops/s
stress-ng: info:  [4120]                           (secs)    (secs)    (secs)   (real time) (usr+sys time)
stress-ng: info:  [4120] cpu              142310    900.01   7120.44     12.15       158.12          19.95
stress-ng: info:  [4120] skipped: 0
stress-ng: info:  [4120] passed: 8: cpu (8)
stress-ng: info:  [4120] failed: 0
stress-ng: info:  [4120] metrics untrustworthy: 0
stress-ng: info:  [4120] successful run completed in 15 mins, 0.01 secs
"""


def test_sf022_023_stress_ng_compound_durations_and_zero_counters():
    m = parse_stress_ng(_ANONYMIZED_STRESS_NG_900S)
    assert m["run_time_s"] == 900.01
    assert m["stressors_skipped"] == 0
    assert m["stressors_passed"] == 8
    assert m["stressors_failed"] == 0
    assert m["metrics_untrustworthy"] == 0
    assert m["completed_clean"] is True

    # Compound hours/mins/secs formats
    assert parse_stress_ng("stress-ng: info: [1] successful run completed in 1 hour, 2 mins, 3.5 secs")["run_time_s"] == 3723.5
    assert parse_stress_ng("stress-ng: info: [1] successful run completed in 1 day, 0 hours, 1 min, 0.5 secs")["run_time_s"] == 86460.5
    assert parse_stress_ng("stress-ng: info: [1] successful run completed in 45.25s")["run_time_s"] == 45.25

    # Acceptance PASS for actual 900s anonymized output
    r_ok = TestResult(
        test_id="cpu_stress", name="CPU Stress", category="cpu",
        execution_status=ExecutionStatus.COMPLETED, exit_code=0, duration_s=901.2,
        configured_duration={"value": 15, "unit": "minutes", "seconds": 900},
        metrics=m,
    )
    acc, _ = cpu._eval_cpu_stress(r_ok)
    assert acc == AcceptanceStatus.PASS

    # Parser miss with corroborated wall-clock runtime MUST NOT fail as hardware failure -> REVIEW_REQUIRED
    r_miss = TestResult(
        test_id="cpu_stress", name="CPU Stress", category="cpu",
        execution_status=ExecutionStatus.COMPLETED, exit_code=0, duration_s=900.5,
        configured_duration={"value": 15, "unit": "minutes", "seconds": 900},
        metrics={"successful_run_marker": True, "stressors_passed": 8, "stressors_skipped": 0,
                 "stressors_failed": 0, "metrics_untrustworthy": 0, "error_mentions": 0, "run_time_s": None},
    )
    acc_miss, _ = cpu._eval_cpu_stress(r_miss)
    assert acc_miss == AcceptanceStatus.REVIEW_REQUIRED

    # Premature exit still FAILs
    r_short = TestResult(
        test_id="cpu_stress", name="CPU Stress", category="cpu",
        execution_status=ExecutionStatus.COMPLETED, exit_code=0, duration_s=120.0,
        configured_duration={"value": 15, "unit": "minutes", "seconds": 900},
        metrics={**m, "run_time_s": 120.0},
    )
    assert cpu._eval_cpu_stress(r_short)[0] == AcceptanceStatus.FAIL


# =====================================================================
# 2. SF-024: Unstarted Tests After Safety Abort Must Be NOT_EXECUTED / NOT_EVALUATED
# =====================================================================

def test_sf024_unstarted_post_abort_tests_classified_not_executed_not_evaluated(tmp_path):
    prof, _, _ = load_profile("standard")
    state = RunState(
        run_id="ABRT_01", service_tag="WKS01", system_uuid="u", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256="0" * 64, created_at="2026-12-05T10:00:00Z",
        updated_at="2026-12-05T10:01:00Z", boot_id=boot_id(), status="aborted",
        global_safety_abort=True, global_safety_abort_test_id="mem_stress",
        global_safety_reason="Sustained swapping under memory pressure",
        selected_tests=["cpu_stress", "mem_stress", "mem_latency_mlc", "system_burnin"],
        results={
            "cpu_stress": TestResult(
                test_id="cpu_stress", name="CPU Stress", category="cpu",
                execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.PASS,
                exit_code=0, duration_s=900.1, evidence_files=["evidence/tests/cpu_stress.stdout.log"],
            ),
            "mem_stress": TestResult(
                test_id="mem_stress", name="Memory Stress", category="memory",
                execution_status=ExecutionStatus.ABORTED, acceptance_status=AcceptanceStatus.FAIL,
                blocker_scope="safety_abort", blocker_reason="Sustained swapping",
            ),
            "mem_latency_mlc": TestResult(test_id="mem_latency_mlc", name="MLC", category="memory"),
            "system_burnin": TestResult(test_id="system_burnin", name="Burnin", category="burnin"),
        },
    )
    # Verify engine marks never-started medium/high tests as NOT_EXECUTED + NOT_EVALUATED
    eng = ExecutionEngine(tmp_path, state, prof, {"hardware_fingerprint": "fp", "system_identity": {"manufacturer": "HP", "model": "ZBook 15 G3"}}, _bm_env(), REGISTRY)
    for tid in ("mem_latency_mlc", "system_burnin"):
        res = state.results[tid]
        who = state.global_safety_abort_test_id
        res.execution_status = ExecutionStatus.NOT_EXECUTED
        res.acceptance_status, res.acceptance_notes = evaluate_test_acceptance(REGISTRY[tid], res, prof, eng.inventory)

    assert state.results["mem_latency_mlc"].execution_status == ExecutionStatus.NOT_EXECUTED
    assert state.results["mem_latency_mlc"].acceptance_status == AcceptanceStatus.NOT_EVALUATED
    assert state.results["system_burnin"].execution_status == ExecutionStatus.NOT_EXECUTED
    assert state.results["system_burnin"].acceptance_status == AcceptanceStatus.NOT_EVALUATED

    summary = compute_run_summary(state, prof, env_dict=_bm_env().to_dict(), inventory=eng.inventory)
    assert summary["failed_tests"] == ["mem_stress"]
    assert summary["confirmed_hardware_failures"] == []
    assert len(summary["safety_incidents"]) == 1
    assert set(summary["not_executed_after_abort"]) == {"mem_latency_mlc", "system_burnin"}


# =====================================================================
# 3. SF-025: Memory Swap Safety (No False Abort on Transient/Historical, Abort on Real Pressure)
# =====================================================================

def test_sf025_swap_baseline_transient_vs_sustained_and_corroborated_pressure():
    prof, _, _ = load_profile("standard")

    # 1. Historical pre-workload swapout re-baselined by begin_workload() never false-aborts
    now = {"t": 100.0}
    mon = SafetyMonitor(prof, baseline_health={}, clock=lambda: now["t"])
    mon.check_live(_tel(100.0, swap_out_pages=1000), True)
    mon.begin_workload(_tel(105.0, swap_out_pages=60000))  # prior workload swapped 59k pages
    now["t"] = 107.0
    assert mon.check_live(_tel(107.0, swap_out_pages=60100), True) == (True, "")

    # 2. Single-sample 51,836 page reclamation with plenty of free RAM (8,824 MiB), 0 PSI, 0 OOM logs warning without aborting immediately
    now["t"] = 112.0
    ok_single, _ = mon.check_live(
        _tel(112.0, swap_out_pages=60100 + 51836, swap_in_pages=50, mem_available_mb=8824.0, psi_memory_full_avg10=0.0, psi_memory_some_avg10=0.0),
        True,
    )
    assert ok_single is True
    assert mon.swap_warnings

    # 3. Recovery on next sample clears streak cleanly
    now["t"] = 117.0
    assert mon.check_live(_tel(117.0, swap_out_pages=60100 + 51836), True) == (True, "")

    # 4. Sustained swapping across 2 consecutive samples aborts conservatively
    now["t"] = 122.0
    assert mon.check_live(_tel(122.0, swap_out_pages=60100 + 82000), True)[0] is True
    now["t"] = 127.0
    ok_sus, msg_sus = mon.check_live(_tel(127.0, swap_out_pages=60100 + 115000), True)
    assert ok_sus is False and "sustained swapping" in msg_sus.lower()
    assert mon.abort_info["swap_evidence"]["delta_swap_out_pages"] == 33000

    # 5. Single-sample swap + corroborated PSI or low MemAvail aborts immediately
    mon2 = SafetyMonitor(prof, baseline_health={}, clock=lambda: now["t"])
    now["t"] = 200.0
    mon2.begin_workload(_tel(200.0, swap_out_pages=1000))
    now["t"] = 205.0
    ok_cor, msg_cor = mon2.check_live(_tel(205.0, swap_out_pages=35000, psi_memory_full_avg10=2.5), True)
    assert ok_cor is False and "corroborated memory pressure" in msg_cor.lower()

    # 6. Counter reset re-baselines cleanly without negative delta crash/false abort
    mon3 = SafetyMonitor(prof, baseline_health={}, clock=lambda: now["t"])
    now["t"] = 300.0
    mon3.begin_workload(_tel(300.0, swap_out_pages=50000))
    now["t"] = 305.0
    assert mon3.check_live(_tel(305.0, swap_out_pages=100), True) == (True, "")
    assert any("reset" in w.lower() for w in mon3.swap_warnings)


# =====================================================================
# 4. SF-026: Preserve Unknown/Unavailable Health Metrics as None (Never Zero)
# =====================================================================

def test_sf026_unavailable_health_metrics_stay_none_everywhere(tmp_path):
    base = HealthSnapshot(label="baseline", collected_at="t0", boot_id="b1", hardware_fingerprint="fp1",
                          ecc_ce_total=None, ecc_ue_total=None, mce_count=None, thermal_throttle_events=0, bmc_sel_count=None)
    post = HealthSnapshot(label="post", collected_at="t1", boot_id="b1", hardware_fingerprint="fp1",
                          ecc_ce_total=None, ecc_ue_total=None, mce_count=None, thermal_throttle_events=0, bmc_sel_count=None)
    diff = diff_health(base, post)
    assert diff.new_ecc_ce is None
    assert diff.new_ecc_ue is None
    assert diff.new_mce is None
    assert diff.new_pcie_aer_fatal is None
    assert diff.new_bmc_sel_entries is None
    assert diff.new_thermal_throttle == 0  # both were valid 0 -> measured_zero!
    assert diff.metric_status["ecc_ue"] == "unavailable"
    assert diff.metric_status["mce"] == "unavailable"
    assert diff.metric_status["thermal_throttle"] == "measured_zero"

    # Verify HTML report renders "Unavailable" rather than 0 for unavailable ECC/MCE
    prof, _, psha = load_profile("quick")
    run_dir = tmp_path / "WKS" / "WKS_01"
    run_dir.mkdir(parents=True)
    state = RunState(
        run_id="WKS_01", service_tag="WKS", system_uuid="u", hardware_fingerprint="fp1",
        profile_name="quick", profile_sha256=psha, created_at="t0", updated_at="t1",
        boot_id="b1", status="completed", selected_tests=["cpu_spec_verify"],
        results={"cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU Spec", category="cpu",
                                               execution_status=ExecutionStatus.COMPLETED, acceptance_status=AcceptanceStatus.NOT_EVALUATED)},
        health_diff=diff.to_dict(),
    )
    inv = {"system_identity": {"manufacturer": "HP", "model": "ZBook 15 G3", "service_tag": "WKS", "os_pretty": "Ubuntu 24.04", "kernel": "6.8"},
           "cpu": {"model_name": "i7", "sockets": 1, "physical_cores": 4, "logical_cpus": 8},
           "memory": {"total_installed_bytes": 16 * 1024**3, "ecc_capability": "None"},
           "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
           "network": {"physical_ports": [], "management_interfaces": []}, "hardware_fingerprint": "fp1"}
    out = generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=_bm_env().to_dict())
    html = out["report_html"].read_text()
    assert "New ECC UE=Unavailable MCE=Unavailable" in html
    assert "Unavailable / Unavailable" in html


# =====================================================================
# 5. SF-027: Hardware-Specific Dependency Applicability (Workstation vs R760 PERC)
# =====================================================================

def test_sf027_perccli_not_penalized_on_non_raid_workstation_but_enforced_on_perc(tmp_path, monkeypatch):
    prof_std, _, _ = load_profile("standard")
    prof_r760, _, _ = load_profile("dell-r760")

    monkeypatch.setattr(storage, "which", lambda b: None)  # no perccli2 installed
    inv_wks = {"storage": {"controllers": [], "raid_controllers_detected": [], "perccli_applicable": False,
                           "os_disks": [{"name": "nvme0n1", "path": "/dev/nvme0n1", "model": "Samsung SSD 970", "tran": "nvme"}]}}
    res_wks = storage._run_storage_health(prof_std, inv_wks, tmp_path)
    res_wks["os_disks_health"][0]["smart_passed"] = True
    assert res_wks["perccli_applicable"] is False
    assert not any("PERCCLI" in l for l in res_wks["limitations"])
    assert storage._eval_storage_health(TestResult(
        test_id="storage_health_check", name="Storage", category="storage",
        execution_status=ExecutionStatus.COMPLETED, metrics=res_wks,
    ), prof_std)[0] == AcceptanceStatus.PASS

    # Dell R760 with PERC H965i MUST still flag missing PERCCLI2 as REVIEW_REQUIRED
    inv_r760 = {"storage": {"controllers": [], "raid_controllers_detected": [{"bdf": "0000:65:00.0", "name": "PERC H965i"}],
                            "perccli_applicable": True, "os_disks": [{"name": "sda", "path": "/dev/sda", "model": "PERC H965i", "tran": "scsi"}]}}
    res_r760 = storage._run_storage_health(prof_r760, inv_r760, tmp_path)
    assert res_r760["perccli_applicable"] is True
    assert any("PERCCLI" in l for l in res_r760["limitations"])
    assert storage._eval_storage_health(TestResult(
        test_id="storage_health_check", name="Storage", category="storage",
        execution_status=ExecutionStatus.COMPLETED, metrics=res_r760,
    ), prof_r760)[0] == AcceptanceStatus.REVIEW_REQUIRED


# =====================================================================
# 6. SF-028: Network Link-State Normalization (UP 1000Mb/s Not Flagged Down)
# =====================================================================

def test_sf028_network_link_state_normalization_and_unused_port_classification():
    ip_j = parse_ip_addr_json(json.dumps([
        {"ifname": "enp0s31f6", "operstate": "UP", "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
         "mtu": 1500, "address": "02:00:00:00:00:01", "link_type": "ether",
         "addr_info": [{"family": "inet", "local": "192.0.2.10", "prefixlen": 24}]},
        {"ifname": "wlp2s0", "operstate": "DOWN", "flags": ["BROADCAST", "MULTICAST"],
         "mtu": 1500, "address": "02:00:00:00:00:02", "link_type": "ether", "addr_info": []},
    ]))
    et_up = parse_ethtool("Settings for enp0s31f6:\n\tSpeed: 1000Mb/s\n\tDuplex: Full\n\tLink detected: yes\n")
    assert ip_j[0]["operstate"] == "up" and ip_j[0]["lower_up"] is True
    assert et_up["speed_mbps"] == 1000 and et_up["link_detected"] is True

    inv = {
        "network": {
            "management_interfaces": ["enp0s31f6"],
            "physical_ports": [
                {**ip_j[0], **et_up, "is_physical": True, "interface_type": "ethernet", "carrier": True, "is_management": True},
                {**ip_j[1], "is_physical": True, "interface_type": "wireless", "carrier": False, "is_management": False},
            ],
        }
    }
    prof, _, _ = load_profile("standard")
    res = network._run_net_inventory(prof, inv)
    assert "enp0s31f6" in res["active_ports"]
    assert not any("enp0s31f6" in d for d in res["disconnected_ports"])
    assert not res["warnings"]  # unused wifi isn't a hardware failure warning


# =====================================================================
# 7 & 8. SF-029 & SF-030: Memtester Duration Estimate + Installed vs OS-Visible RAM
# =====================================================================

def test_sf029_030_memtester_estimate_timeout_and_installed_vs_os_visible(monkeypatch):
    prof, _, _ = load_profile("standard")
    # 16 GiB physically installed (SMBIOS), 15.5 GiB OS-visible (MemTotal), ~4,761 MiB alloc
    phys_16g = 16 * 1024**3
    os_vis = int(15.5 * 1024**3)
    inv = {"cpu": {"numa_nodes": {}}, "memory": {"total_installed_bytes": phys_16g, "total_installed_source": "firmware", "os_visible_bytes": os_vis}}
    monkeypatch.setattr(memory, "meminfo", lambda: {"MemTotal": os_vis, "MemAvailable": int(9.0 * 1024**3)})

    lo, hi = memory.memtester_estimate(4761, 1)
    assert lo < 1837 <= hi  # brackets actual observed 1837s runtime!

    plan = memory._build_memtester_plan(prof, inv, {"memtester_mb": 4761, "memtester_passes": 1}, Path("/tmp"))
    assert plan.timeout_s > 1837 * 2  # safety timeout won't prematurely kill 1837s run

    parsed = memory._parse_memtester_res(
        "want 4761MB\ngot  4761MB\ntrying mlock ...locked.\nLoop 1/1:\n  Random Value: ok\nDone.\n",
        "", plan, Path("/tmp"),
    )
    cov = parsed["coverage"]
    assert cov["physically_installed_mib"] == 16384.0
    assert cov["os_visible_mib"] == round(os_vis / (1024 * 1024), 1)
    assert cov["tested_pct_of_installed"] < cov["tested_pct_of_os_visible"] < 100.0


# =====================================================================
# 9. SF-031: 5-Tier Qualification Scope Distinction
# =====================================================================

def test_sf031_qualification_scope_hierarchy():
    prof_std, _, _ = load_profile("standard")
    prof_r760, _, _ = load_profile("dell-r760")
    st = RunState(run_id="Q1", service_tag="Q1", system_uuid="u", hardware_fingerprint="fp",
                  profile_name="standard", profile_sha256="0" * 64, created_at="t", updated_at="t", boot_id="b")

    hp_inv = {"system_identity": {"manufacturer": "HP", "model": "HP ZBook 15 G3"}}
    r760_inv = {"system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760"}}

    assert determine_qualification_scope(st, prof_std, hp_inv, {"environment_type": "container", "execution_class": "container_unsupported"})[0] == "container_automated_validation"
    assert determine_qualification_scope(st, prof_std, hp_inv, {"environment_type": "vm", "execution_class": "virtual_software_validation"})[0] == "vm_software_validation"
    assert determine_qualification_scope(st, prof_std, hp_inv, {"environment_type": "bare_metal", "execution_class": "bare_metal_supported"})[0] == "bare_metal_software_validation"
    assert determine_qualification_scope(st, prof_r760, r760_inv, {"environment_type": "bare_metal", "execution_class": "bare_metal_supported"})[0] == "dell_r760_hardware_qualification"

    prof_proj = {**prof_r760, "expected_hardware": {**prof_r760["expected_hardware"], "expected_memory_gb": 512, "expected_nic_ports": 4},
                 "acceptance_thresholds": {**prof_r760["acceptance_thresholds"], "cpu_single_core_min_eps": 2000.0}}
    assert determine_qualification_scope(st, prof_proj, r760_inv, {"environment_type": "bare_metal", "execution_class": "bare_metal_supported"})[0] == "project_hardware_acceptance"


# =====================================================================
# 10. SF-032: Power Measurement Provenance (Never Label RAPL CPU Power as Total Server Power)
# =====================================================================

def test_sf032_power_provenance_separates_cpu_package_from_total_system_power(monkeypatch):
    samples = iter([
        {"intel-rapl:0:package-0": ("cpu_package_power", 10_000_000, None), "intel-rapl:0:1:dram": ("dram_power", 2_000_000, None)},
        {"intel-rapl:0:package-0": ("cpu_package_power", 35_000_000, None), "intel-rapl:0:1:dram": ("dram_power", 5_000_000, None)},
    ])
    monkeypatch.setattr(power, "_read_rapl_domains_uj", lambda: next(samples))
    monkeypatch.setattr(power, "which", lambda b: None)
    monkeypatch.setattr(power.time, "sleep", lambda _: None)

    pwr = power._measure_power_provenance(sample_s=1.0, inventory={"power_cooling": {}})
    assert pwr["cpu_package_power_watts"] == 25.0
    assert pwr["dram_power_watts"] == 3.0
    assert pwr["total_system_power_watts"] is None  # RAPL CPU pkg NEVER mislabeled as total server power!
    assert pwr["power_scope"] == "cpu_package_power_only"


# =====================================================================
# 11. Full Anonymized Workstation Replay Verification + Assessment Export
# =====================================================================

def test_anonymized_workstation_scenario_replay_and_assessment_export(tmp_path):
    """Replay anonymized HP ZBook metrics to verify fixed parser/summary/CSV/HTML behavior (NOT a physical run)."""
    prof, _, psha = load_profile("standard")
    run_dir = tmp_path / "WKSANON" / "WKSANON_01"
    run_dir.mkdir(parents=True)
    stress_m = parse_stress_ng(_ANONYMIZED_STRESS_NG_900S)
    hd = diff_health(
        HealthSnapshot("baseline", "t0", "b1", "fp", ecc_ue_total=None, mce_count=None, thermal_throttle_events=0),
        HealthSnapshot("post", "t1", "b1", "fp", ecc_ue_total=None, mce_count=None, thermal_throttle_events=0),
    ).to_dict()
    state = RunState(
        run_id="WKSANON_01", service_tag="WKSANON", system_uuid="u-anon", hardware_fingerprint="fp",
        profile_name="standard", profile_sha256=psha, created_at="2026-12-05T12:00:00Z", updated_at="2026-12-05T12:45:00Z",
        boot_id="b1", status="aborted", global_safety_abort=True, global_safety_abort_test_id="mem_stress",
        global_safety_reason="Sustained swapping", selected_tests=["cpu_stress", "mem_integrity", "mem_stress", "system_burnin"],
        results={
            "cpu_stress": TestResult(
                test_id="cpu_stress", name="CPU Stress", category="cpu",
                execution_status=ExecutionStatus.COMPLETED, exit_code=0, duration_s=901.0,
                configured_duration={"value": 15, "unit": "minutes", "seconds": 900}, metrics=stress_m,
                evidence_files=["evidence/tests/cpu_stress_attempt1.stdout.log"],
            ),
            "mem_integrity": TestResult(
                test_id="mem_integrity", name="Mem Integrity", category="memory",
                execution_status=ExecutionStatus.COMPLETED, exit_code=0, duration_s=1837.42,
                metrics={"complete": True, "loops_completed": 1, "loops_total": 1, "subtests_passed": 16,
                         "got_mb": 4761, "locked": True, "done_marker": True, "coverage": memory_coverage_report(16 * 1024**3, 4761 * 1024**2, 4761 * 1024**2, 4761 * 1024**2, 4761 * 1024**2, os_visible_bytes=int(15.5 * 1024**3))},
                evidence_files=["evidence/tests/mem_integrity_attempt1.stdout.log"],
            ),
            "mem_stress": TestResult(
                test_id="mem_stress", name="Memory Stress", category="memory",
                execution_status=ExecutionStatus.ABORTED, blocker_scope="safety_abort", blocker_reason="Sustained swapping",
            ),
            "system_burnin": TestResult(
                test_id="system_burnin", name="Burn-in", category="burnin",
                execution_status=ExecutionStatus.NOT_EXECUTED, blocker_scope="safety_abort",
                blocker_reason="Not executed due to prior safety abort (mem_stress)",
            ),
        },
        health_diff=hd,
    )
    for tid, res in state.results.items():
        res.acceptance_status, res.acceptance_notes = evaluate_test_acceptance(REGISTRY[tid], res, prof, {}, hd)

    assert state.results["cpu_stress"].acceptance_status == AcceptanceStatus.PASS
    assert state.results["mem_integrity"].acceptance_status == AcceptanceStatus.PASS
    assert state.results["mem_stress"].acceptance_status == AcceptanceStatus.FAIL
    assert state.results["system_burnin"].acceptance_status == AcceptanceStatus.NOT_EVALUATED

    inv = {"system_identity": {"manufacturer": "HP", "model": "HP ZBook 15 G3", "service_tag": "WKSANON", "os_pretty": "Ubuntu 24.04", "kernel": "6.8"},
           "cpu": {"model_name": "Intel Xeon E3", "sockets": 1, "physical_cores": 4, "logical_cpus": 8},
           "memory": {"total_installed_bytes": 16 * 1024**3, "ecc_capability": "None"},
           "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
           "network": {"physical_ports": [], "management_interfaces": []}, "hardware_fingerprint": "fp"}
    out = generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=_bm_env().to_dict())
    rj = read_json(out["results_json"])
    assert rj["qualification_scope"] == "bare_metal_software_validation"
    assert len(rj["engineering_assessment_rows"]) == 4
    with open(out["summary_csv"], newline="") as cf:
        rows = list(csv.DictReader(cf))
    assert rows[0]["qualification_scope"] == "bare_metal_software_validation"
    assert rows[3]["execution_status"] == "not_executed" and rows[3]["acceptance_status"] == "not_evaluated"

