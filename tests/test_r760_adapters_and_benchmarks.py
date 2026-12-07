"""Synthetic Dell PowerEdge R760 schema tests for adapters, calibration, comparison, and CLI sign-off.

NOTE: All hardware payloads in this file are synthetic schema fixtures constructed for automated
software validation only — NOT captured physical PowerEdge R760 qualification evidence.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.parsers import parse_mlc, parse_stream
from app.adapters.perccli import collect_perccli, parse_perccli_outputs
from app.adapters.redfish import collect_redfish
from app.main import main as cli_main
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult
from app.modules import REGISTRY, cpu as cpu_mod, memory as mem_mod, network as net_mod, power as power_mod, storage as storage_mod
from app.preparation.readiness import _check_drivers
from app.preparation.tools import compile_stream
from app.profiles import load_profile
from app.reporting.compare import compare_runs
from app.reporting.generator import generate_reports
from app.safety.guards import classify_sensor
from app.util import write_json


def test_def11_perccli2_detailed_pd_and_mpi3mr_support(monkeypatch):
    ctrl_json = json.dumps({
        "Controllers": [{
            "Command Status": {"Controller": 0, "Status": "Success"},
            "Response Data": {
                "Controller Properties": {"Model": "PERC H965i Front", "Serial Number": "SNH965I"},
                "Version": {"Firmware Version": "8.10.00.00", "Driver Name": "mpi3mr", "Driver Version": "8.7.1"},
                "Status": {"Controller Status": "Optimal"},
                "Energy Pack": [{"State": "Optimal"}],
                "Virtual Drives": [{"DG/VD": "0/0", "TYPE": "RAID1", "State": "Optl", "Size": "446.625 GB", "OS Drive Name": "/dev/sda"}],
                "Physical Drives": [{"EID:Slt": "252:0", "DID": 0, "State": "Onln", "Size": "446.625 GB", "Intf": "NVMe", "Med": "SSD"}],
            },
        }]
    })
    pd_json = json.dumps({
        "Controllers": [{
            "Command Status": {"Controller": 0, "Status": "Success"},
            "Response Data": {
                "Drive /c0/e252/s0 - Detailed Information": {
                    "Drive /c0/e252/s0 State": {"Drive Temperature": "38C", "Media Error Count": 0, "Predictive Failure Count": 0, "S.M.A.R.T alert flagged by drive": "No"},
                    "Drive /c0/e252/s0 Device attributes": {"SN": "PHM220001", "Firmware Revision": "2CV1L028", "WWN": "500a075123"},
                },
                "Drive /c0/e252/s1 - Detailed Information": {
                    "Drive /c0/e252/s1 State": {"State": "Onln", "Drive Temperature": "44C", "Media Error Count": 3, "Predictive Failure Count": 1, "S.M.A.R.T alert flagged by drive": "Yes"},
                    "Drive /c0/e252/s1 Device attributes": {"SN": "PHM220002", "Model": "Dell NVMe Gen4"},
                },
            },
        }]
    })
    parsed = parse_perccli_outputs(ctrl_json, pd_json)
    assert parsed["controllers"][0]["model"] == "PERC H965i Front"
    assert parsed["controllers"][0]["cachevault_status"] == "Optimal"
    pds = {p["eid_slt"]: p for p in parsed["physical_disks"]}
    assert pds["252:0"]["serial_number"] == "PHM220001"
    assert pds["252:0"]["temperature_c"] == 38
    assert pds["252:0"]["smart_alert"] == "No"
    assert pds["252:1"]["smart_alert"] == "Yes"
    assert pds["252:1"]["predictive_failure"] == 1

    # Storage health catches PD smart/predictive failure
    monkeypatch.setattr(storage_mod, "collect_perccli", lambda: {"available": True, **parsed})
    monkeypatch.setattr(storage_mod, "which", lambda b: "/bin/perccli2" if b == "perccli2" else None)
    sh = storage_mod._run_storage_health({"expected_hardware": {"storage_controller": "PERC H965i"}}, {"storage": {}}, Path("."))
    assert any("252:1" in i for i in sh["issues"])
    acc, _ = storage_mod._eval_storage_health(TestResult(test_id="storage_health_check", name="SH", category="storage", metrics=sh))
    assert acc == AcceptanceStatus.FAIL

    # mpi3mr sensor & driver classification
    assert classify_sensor("mpi3mr0", "Controller Temp") == "controller"
    monkeypatch.setattr("app.preparation.readiness.read_text", lambda p, d="": "mpi3mr 123 0 - Live 0x0\n" if p == "/proc/modules" else "")
    drv_chk = _check_drivers()
    assert "mpi3mr" in drv_chk.detail

    # /cALL/sall fallback when /cALL/eall/sall returns empty
    calls: list[list[str]] = []
    monkeypatch.setattr("app.adapters.perccli.find_perccli", lambda: "/usr/bin/perccli2")
    monkeypatch.setattr("app.adapters.perccli.capture", lambda argv, timeout=30: (calls.append(list(argv)) or type("_R", (), {"ok": True, "stdout": "{}" if "/cALL/sall" in argv else ""})()))
    collect_perccli()
    assert any("/cALL/sall" in c for c in calls)


def test_def12_redfish_idrac9_chassis_and_sel_tail_pagination(monkeypatch):
    reqs: list[str] = []

    def _fake_req(bmc, path, timeout=10.0):
        reqs.append(path)
        if path == "/redfish/v1/Systems":
            return {"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]}
        if path == "/redfish/v1/Systems/System.Embedded.1":
            return {"Manufacturer": "Dell Inc.", "Model": "PowerEdge R760", "Links": {"Chassis": [{"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]}}
        if path == "/redfish/v1/Chassis":
            return {"Members": [{"@odata.id": "/redfish/v1/Chassis/Enclosure.Internal.0-1"}, {"@odata.id": "/redfish/v1/Chassis/System.Embedded.1"}]}
        if path == "/redfish/v1/Chassis/System.Embedded.1/Thermal":
            return {"Temperatures": [{"Name": "Inlet Temp", "ReadingCelsius": 24.0, "UpperThresholdCritical": 47.0}], "Fans": []}
        if path == "/redfish/v1/Chassis/System.Embedded.1/Power":
            return {"PowerControl": [{"PowerConsumedWatts": 385}], "PowerSupplies": []}
        if path == "/redfish/v1/Managers":
            return {"Members": [{"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1"}]}
        if path == "/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Entries?$top=50":
            return {"Members@odata.count": 120, "Members": [{"Severity": "OK", "Message": "Old event"}]}
        if path == "/redfish/v1/Managers/iDRAC.Embedded.1/LogServices/Sel/Entries?$skip=70&$top=50":
            return {"Members@odata.count": 120, "Members": [{"Created": "2026-12-06", "Severity": "Critical", "Message": "MEM0001 ECC fault"}]}
        raise RuntimeError(f"Unexpected path {path}")

    monkeypatch.setattr("app.adapters.redfish._make_request", _fake_req)
    rf = collect_redfish({"host": "192.0.2.10", "username": "root", "password": "pw", "verify_tls": True})
    assert rf["available"] is True
    assert rf["chassis_href"] == "/redfish/v1/Chassis/System.Embedded.1"
    assert rf["power_watts"] == 385
    assert any("MEM0001" in msg for msg in rf["sel_critical"])


def test_def13_r760_benchmarks_per_socket_stream_mlc_power_and_nic(tmp_path, monkeypatch):
    prof, _, _ = load_profile("dell-r760")

    # 1. NIC ConnectX-6 Dx matching via PCIe product name
    net_res = net_mod._run_net_inventory(
        prof,
        {"network": {"physical_ports": [{"ifname": "ens1f0", "driver": "mlx5_core", "pci_name": "Mellanox ConnectX-6 Dx 25GbE", "operstate": "up", "link_up": True}], "management_interfaces": []}},
    )
    assert not net_res["warnings"]

    # 2. CPU per-socket runs BOTH socket 0 and socket 1 and uses cpu_per_socket_min_eps
    seen_nodes: list[str] = []

    def _fake_cap(argv, timeout=60):
        idx = [a for a in argv if "--cpunodebind=" in str(a)][0]
        seen_nodes.append(idx)
        eps = "48000.00" if idx.endswith("0") else "47500.00"
        return type("_C", (), {"ok": True, "rc": 0, "stdout": f"CPU speed:\n    events per second:  {eps}\n", "stderr": "", "error": ""})()

    monkeypatch.setattr(cpu_mod, "capture", _fake_cap)
    monkeypatch.setattr(cpu_mod, "which", lambda b: f"/usr/bin/{b}")
    ps_m = cpu_mod._run_cpu_per_socket(
        prof,
        {"cpu": {"numa_nodes": {"0": "0-55", "1": "56-111"}}},
        {"test_durations": {"cpu_bench_per_socket": {"value": 10, "unit": "seconds", "seconds": 10}}},
    )
    assert seen_nodes == ["--cpunodebind=0", "--cpunodebind=1"]
    assert ps_m["min_socket_eps"] == 47500.0 and ps_m["max_socket_eps"] == 48000.0
    assert ps_m["socket_imbalance_pct"] > 0
    prof_th = {**prof, "acceptance_thresholds": {**prof["acceptance_thresholds"], "cpu_per_socket_min_eps": 49000.0}}
    acc_ps, _ = cpu_mod._eval_cpu_per_socket(TestResult(test_id="cpu_bench_per_socket", name="PS", category="cpu", metrics=ps_m), prof_th)
    assert acc_ps == AcceptanceStatus.FAIL  # socket 1 < 49000!

    # 3. STREAM compiles OpenMP, computes >= 4x LLC working set for 165 MiB L3, and runs cleanly on small test
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    ok_c, bin_path = compile_stream()
    assert ok_c is True and Path(bin_path).is_file()
    elems, ws_meta = mem_mod._compute_stream_elements(
        prof,
        {"cpu": {"sockets": 2, "topology": {"cache_hierarchy": [{"level": "L3", "all_size": "165M"}]}}, "memory": {"os_available_bytes": 512 * 1024**3}},
        {},
    )
    assert ws_meta["working_set_mb"] >= 660.0 and ws_meta["llc_ratio"] >= 4.0

    r_stream = parse_stream("Number of Threads requested = 8\nOpenMP enabled = yes\nTotal memory required = 720.0 MiB\nTriad: 210000.0 0.01 0.01 0.01\nSolution Validates: max error 0 across 1000 elements\n")
    assert r_stream["openmp_enabled"] is True and r_stream["validated"] is True and r_stream["triad_mb_s"] == 210000.0

    # 4. MLC two-phase execution + parsing
    mlc_calls: list[list[str]] = []

    def _fake_mlc_guard(guard, argv, timeout):
        mlc_calls.append(list(argv))
        if "--latency_matrix" in argv:
            return 0, "Measuring idle latencies (in ns)...\n\tNuma node\nNuma node\t     0\t     1\n       0\t  79.4\t 138.2\n       1\t 139.0\t  80.1\n", ""
        return 0, "Measuring Memory Bandwidths between nodes within system (in MB/sec):\n\tNuma node\nNuma node\t     0\t     1\n       0\t245000.0\t120000.0\n       1\t121000.0\t246000.0\n", ""

    monkeypatch.setattr(mem_mod, "_guarded_run", _fake_mlc_guard)
    monkeypatch.setattr(mem_mod, "which", lambda b: "/usr/bin/mlc" if b == "mlc" else None)
    mlc_m = mem_mod._run_mlc_matrices(prof, {}, {})
    assert mlc_calls == [["/usr/bin/mlc", "--latency_matrix"], ["/usr/bin/mlc", "--bandwidth_matrix"]]
    assert mlc_m["idle_latency_ns"] == 79.4
    assert mlc_m["bandwidth_matrix"]["1"]["1"] == 246000.0
    assert mlc_m["peak_bandwidth_mb_s"] == 246000.0

    # 5. Power load check uses all logical CPUs (not 16) + live Redfish polling
    spawned_cmds: list[list[str]] = []
    now = {"t": 100.0}
    rf_calls = {"n": 0}
    monkeypatch.setattr(power_mod.time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(power_mod.time, "sleep", lambda dt: now.__setitem__("t", now["t"] + dt))
    monkeypatch.setattr(power_mod, "which", lambda b: "/usr/bin/stress-ng" if b == "stress-ng" else None)
    monkeypatch.setattr(power_mod, "_read_rapl_domains_uj", lambda: {})
    monkeypatch.setattr(power_mod, "sample_telemetry", lambda prev=None: ({"monotonic_s": now["t"], "max_temp_c": 52.0, "cpu_util_pct": 75.0}, (1, 1)))
    monkeypatch.setattr("app.adapters.redfish.collect_redfish", lambda cfg: (rf_calls.__setitem__("n", rf_calls["n"] + 1) or {"available": True, "power_watts": 615.0 if rf_calls["n"] > 1 else 210.0}))

    polls = {"c": 0}

    def _fake_popen(cmd, **kw):
        spawned_cmds.append(list(cmd))
        return SimpleNamespace(
            poll=lambda: (polls.__setitem__("c", polls["c"] + 1) or (0 if polls["c"] > 15 else None)),
            returncode=0,
            pid=1111,
        )

    monkeypatch.setattr(power_mod.subprocess, "Popen", _fake_popen)
    monkeypatch.setattr(power_mod, "terminate_process_group", lambda *a, **k: None)
    pm_res = power_mod._run_power_load_check(
        prof,
        {"cpu": {"logical_cpus": 176}, "power_cooling": {"power_watts": 210.0}},
        run_config={"_bmc_cfg": {"host": "192.0.2.10"}, "test_durations": {"power_cooling_load_check": {"value": 5, "unit": "seconds", "seconds": 5}}},
    )
    assert "--cpu" in spawned_cmds[0] and spawned_cmds[0][spawned_cmds[0].index("--cpu") + 1] == "176"
    assert "--cpu-load" in spawned_cmds[0]
    assert pm_res["idle_total_system_watts"] == 210.0
    assert pm_res["load_total_system_watts"] == 615.0


def test_def19_and_def22_compare_storage_net_cohorts_and_cli_bom_signoff(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))

    prof, _, psha = load_profile("dell-r760")
    bundles = []
    for idx, (stag, workdir, peer, mb_s, gbps) in enumerate([
        ("R760A", "/mnt/testa/sf_1", "10.10.1.2", 3200.0, 24.5),
        ("R760B", "/mnt/testb/sf_2", "10.10.2.2", 3150.0, 24.2),
    ]):
        rd = tmp_path / stag / f"{stag}_20261206_12000{idx}"
        rd.mkdir(parents=True)
        inv = {"system_identity": {"service_tag": stag}, "cpu": {"model_name": "Xeon 8458P", "logical_cpus": 176}, "memory": {"total_installed_bytes": 512 * 1024**3}}
        res = {
            "run_id": rd.name,
            "service_tag": stag,
            "profile_name": "dell-r760",
            "status": "completed",
            "tests": {
                "storage_fio_seq_read": {
                    "execution_status": "completed",
                    "acceptance_status": "pass",
                    "parameters": {"rw": "read", "bs": "1M", "iodepth": 32, "numjobs": 2, "runtime_s": 60, "workdir": workdir, "test_file_path": f"{workdir}/seq.bin", "backing_disks": [f"sd{chr(98+idx)}"], "write_budget_plan": {"target_path": workdir}},
                    "metrics": {"read_mb_s": mb_s},
                },
                "net_tcp_throughput": {
                    "execution_status": "completed",
                    "acceptance_status": "pass",
                    "parameters": {"duration_s": 30, "streams": 8, "peer": peer, "expected_source_ip": f"10.10.{idx+1}.1", "interface": f"ens{idx+1}f0"},
                    "metrics": {"gbps": gbps},
                },
            },
        }
        write_json(rd / "inventory.json", inv)
        write_json(rd / "results.json", res)
        bundles.append(rd)

    cmp_out = compare_runs(bundles, tmp_path / "cmp")
    cmp_doc = json.loads(Path(cmp_out["json_path"]).read_text())
    assert len(cmp_doc["comparable_groups"]) >= 2
    assert not cmp_doc["non_comparable"]

    # DEF-22: CLI --bom-override and signoff
    ov_yaml = tmp_path / "bom.yaml"
    ov_yaml.write_text("expected_hardware:\n  expected_memory_gb: 512\nacceptance_thresholds:\n  cpu_single_core_min_eps: 1500\n")
    fake_inv = {
        "system_identity": {"manufacturer": "Dell Inc.", "model": "PowerEdge R760", "service_tag": "BOM01", "uuid": "u-bom"},
        "cpu": {"model_name": "Intel(R) Xeon(R) Platinum 8458P", "sockets": 2, "physical_cores": 88, "logical_cpus": 176},
        "memory": {"total_installed_bytes": 512 * 1024**3, "dimms": []},
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-bom",
    }
    monkeypatch.setattr("app.main.discover_hardware", lambda **kw: fake_inv)
    monkeypatch.setattr("app.execution.manager.discover_hardware", lambda **kw: fake_inv)
    monkeypatch.setattr("app.main.run_worker_sync", lambda rdir, **kw: RunState.from_dict(json.loads((rdir / "run-state.json").read_text())))

    rc_run = cli_main(["run", "--profile", "dell-r760", "--bom-override", str(ov_yaml), "--tests", "cpu_spec_verify", "--foreground"])
    assert rc_run == 0
    rdir_bom = next((tmp_path / "results" / "BOM01").iterdir())
    assert "expected_memory_gb: 512" in (rdir_bom / "profile.yaml").read_text()

    # Safety aborted run blocks APPROVED without --override-justification
    st_ab = RunState.from_dict(json.loads((rdir_bom / "run-state.json").read_text()))
    st_ab.status = "aborted"
    st_ab.global_safety_abort = True
    st_ab.global_safety_reason = "Thermal trip"
    st_ab.results["cpu_spec_verify"].execution_status = ExecutionStatus.COMPLETED
    st_ab.results["cpu_spec_verify"].acceptance_status = AcceptanceStatus.PASS
    write_json(rdir_bom / "run-state.json", st_ab.to_dict())
    assert cli_main(["signoff", "--run-dir", str(rdir_bom), "--status", "APPROVED", "--engineer", "Alice"]) == 2
    assert cli_main(["signoff", "--run-dir", str(rdir_bom), "--status", "REJECTED", "--engineer", "Alice", "--notes", "Thermal fault verified"]) == 0
    rj = json.loads((rdir_bom / "results.json").read_text())
    assert rj["human_approval"]["status"] == "REJECTED"
    assert rj["human_approval"]["engineer"] == "Alice"
    assert "metric_classification" in rj["engineering_assessment_rows"][0]
