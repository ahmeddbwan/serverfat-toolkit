"""Tests for credential/secret redaction across logs, JSON, CSV, HTML, and ZIP exports."""
from __future__ import annotations

import zipfile

from app.models import ExecutionStatus, RunState, TestResult
from app.profiles import load_profile
from app.reporting.generator import export_run_archive
from app.util import redact, register_secret, write_json, write_text


def test_secret_redaction_everywhere(tmp_path):
    secret = "Sup3rSecretBmcPass!"
    register_secret(secret)

    raw_cmd = f"ipmitool -H 203.0.113.10 -U root -P {secret} sdr list"
    assert secret not in redact(raw_cmd)
    assert secret not in redact("https://root:AnotherPass99@203.0.113.5/redfish/v1")
    assert secret not in redact('{"Authorization": "Basic dXNlcjpwYXNz"}')

    run_dir = tmp_path / "TAGSEC" / "TAGSEC_01"
    run_dir.mkdir(parents=True)
    prof, _, psha = load_profile("quick")
    state = RunState(
        run_id="TAGSEC_01", service_tag="TAGSEC", system_uuid="u", hardware_fingerprint="f",
        profile_name="quick", profile_sha256=psha, created_at="2026-12-04T12:00:00+00:00",
        updated_at="2026-12-04T12:00:00+00:00", boot_id="b", status="completed",
        run_config={"bmc_password": secret},
        results={
            "cpu_spec_verify": TestResult(
                test_id="cpu_spec_verify", name="CPU", category="cpu",
                execution_status=ExecutionStatus.COMPLETED, blocker_reason=f"debug {secret}",
            )
        },
    )
    write_json(run_dir / "run-state.json", state.to_dict())
    write_json(run_dir / "inventory.json", {"system_identity": {"service_tag": "TAGSEC"}, "cpu": {}, "memory": {}, "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": []}, "network": {"physical_ports": [], "management_interfaces": []}})
    write_json(run_dir / "environment.json", {"environment_type": "bare_metal", "virtualization": "none", "limitations": [], "tools": {}})
    write_text(run_dir / "evidence" / "cmd.log", raw_cmd)

    zp = export_run_archive(run_dir, tmp_path)
    with zipfile.ZipFile(zp) as zf:
        for name in zf.namelist():
            content = zf.read(name).decode("utf-8", errors="replace")
            assert secret not in content, f"Secret leaked in {name}"

