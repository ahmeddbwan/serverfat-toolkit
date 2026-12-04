"""Tests for background execution, duplicate run lock, interrupted recovery, and resume validation."""
from __future__ import annotations

import time

import pytest

from app.execution import manager
from app.models import ExecutionStatus, RunState
from app.profiles import load_profile
from app.util import read_json, write_json


def _mock_discovery(*a, **kw):
    return {
        "system_identity": {"service_tag": "DEMO001", "uuid": "uuid-r760-1", "manufacturer": "Dell Inc.", "model": "PowerEdge R760"},
        "cpu": {"model_name": "Xeon 8458P", "logical_cpus": 8},
        "memory": {"total_installed_bytes": 64 * 1024**3, "dimms": []},
        "storage": {"os_disks": [], "system_disks": [], "controllers": [], "virtual_disks": [], "physical_disks": []},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": []},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-r760-01",
    }


def test_duplicate_run_lock_prevented(tmp_path):
    fd = manager.acquire_worker_lock("RUN_A", tmp_path)
    try:
        with pytest.raises(RuntimeError, match="already active"):
            manager.acquire_worker_lock("RUN_B", tmp_path)
    finally:
        manager.release_worker_lock(fd)


def test_resume_identity_reboot_and_retry_blocked(tmp_path, monkeypatch):
    monkeypatch.setattr(manager, "discover_hardware", _mock_discovery)
    run_dir, state, _, _ = manager.create_run_workspace("quick", selected_tests=["cpu_spec_verify", "mem_latency_mlc"])

    # Simulate first test completed, second blocked, and an interrupted test in state
    raw = read_json(run_dir / "run-state.json")
    raw["results"]["cpu_spec_verify"]["execution_status"] = "completed"
    raw["results"]["mem_latency_mlc"]["execution_status"] = "blocked"
    raw["boot_id"] = "old-boot-id"
    write_json(run_dir / "run-state.json", raw)

    # Reboot detected + stress test queued? With only low-risk blocked test queued, verify reboot note works;
    # Add high-risk cpu_stress as interrupted to verify safety confirmation gate after reboot
    prof, _, _ = load_profile("quick")
    raw["selected_tests"].append("cpu_stress")
    raw["results"]["cpu_stress"] = {"test_id": "cpu_stress", "name": "CPU Stress", "category": "cpu", "execution_status": "running"}
    write_json(run_dir / "run-state.json", raw)

    with pytest.raises(RuntimeError, match="Reboot detected"):
        manager.prepare_resume(run_dir, retry_blocked=True, confirm_after_reboot=False)

    st, queue, notes = manager.prepare_resume(run_dir, retry_blocked=True, confirm_after_reboot=True)
    assert "cpu_spec_verify" not in queue
    assert "mem_latency_mlc" in queue
    assert "cpu_stress" in queue
    assert any("reboot" in n.lower() for n in notes)

    # Server identity mismatch must be rejected
    def _other_server(*a, **kw):
        d = _mock_discovery()
        d["system_identity"]["service_tag"] = "DIFFERENT_TAG"
        return d

    monkeypatch.setattr(manager, "discover_hardware", _other_server)
    with pytest.raises(RuntimeError, match="identity mismatch"):
        manager.prepare_resume(run_dir, confirm_after_reboot=True)

