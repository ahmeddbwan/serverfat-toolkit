"""Tests for S3 evidence delivery validation, redaction, safety gating, and CLI cutover."""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path

import pytest

from app import config, main as cli_main
from app.delivery.auth import (
    build_object_key,
    build_object_prefix,
    validate_aws_region,
    validate_bucket_name,
    validate_object_name,
    validate_presigned_url_target,
    validate_project_id,
    validate_run_id,
    validate_service_tag,
)
from app.delivery.enrollment import enroll_installation
from app.delivery.models import UploadBlockedError, UploadStatus
from app.delivery.queue import list_queued_runs
from app.delivery.s3 import run_automatic_upload_if_configured, upload_run_via_enrollment
from app.delivery.signing import load_private_key
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult
from app.profiles import load_profile
from app.reporting.generator import generate_reports
from app.util import clear_secrets, redact, write_json
from tests.test_automatic_s3_delivery import (
    _InMemoryDDB,
    _RealisticS3AndBackendServer,
    _make_sealed_run,
    serverfat_admin,
)


def test_identifier_bucket_and_presigned_target_validation():
    assert validate_project_id("dell-r760.batch_1") == "dell-r760.batch_1"
    assert validate_service_tag("ABC1234") == "ABC1234"
    assert validate_run_id("ABC1234_20261206_120000") == "ABC1234_20261206_120000"
    assert validate_bucket_name("serverfat-staging-evidence") == "serverfat-staging-evidence"
    assert validate_aws_region("us-east-1") == "us-east-1"
    assert validate_object_name("evidence.zip") == "evidence.zip"
    assert (
        build_object_key("proj1", "TAG1", "RUN1", "results.json")
        == "projects/proj1/servers/TAG1/runs/RUN1/results.json"
    )

    for bad in ("", "../escape", "a/b", "a\\b", "bad%20id", "has space"):
        with pytest.raises(ValueError):
            validate_project_id(bad)

    with pytest.raises(ValueError):
        validate_object_name("arbitrary.bin")

    expected_key = build_object_prefix("proj1", "TAG1", "RUN1") + "results.json"
    bad_http, msg_http, _ = validate_presigned_url_target(
        f"http://bkt.s3.us-east-1.amazonaws.com/{expected_key}",
        "bkt",
        "us-east-1",
        expected_key,
    )
    assert bad_http is False and "HTTPS" in (msg_http or "")

    bad_host, msg_host, _ = validate_presigned_url_target(
        f"https://evil.example.com/{expected_key}?X-Amz-Algorithm=AWS4-HMAC-SHA256",
        "bkt",
        "us-east-1",
        expected_key,
    )
    assert bad_host is False and "host" in (msg_host or "").lower()


def test_secret_and_presigned_url_redaction():
    tok = "sf_enr_AbCdEf1234567890_secretToken"
    pem = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIExampleSecretKeyMaterial\n-----END PRIVATE KEY-----"
    url = "https://bkt.s3.us-east-1.amazonaws.com/k?X-Amz-Signature=deadbeefcafebabe&X-Amz-Security-Token=tok123"
    aws_key = "AKIAIOSFODNN7EXAMPLE"
    sig = "X-ServerFAT-Signature: supersecreted25519sig=="

    out = redact(f"tok={tok} pem={pem} url={url} key={aws_key} {sig}")
    for secret in ("AbCdEf1234567890_secretToken", "ExampleSecretKeyMaterial", "deadbeefcafebabe", "tok123", aws_key, "supersecreted25519sig"):
        assert secret not in out


def test_key_permissions_and_local_sha256sums_tamper_rejection(tmp_path):
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        minted = serverfat_admin.cmd_mint_token(ddb, table_prefix="serverfat-staging", projects=["p1"])
        enroll_installation(srv.base_url, minted["enrollment_token"], allow_insecure_loopback_for_tests=True)

        # World-readable key rejected
        os.chmod(config.workstation_key_file(), 0o644)
        with pytest.raises(PermissionError):
            load_private_key(config.workstation_key_file(), check_permissions=True)
        os.chmod(config.workstation_key_file(), 0o600)

        # Symlink key rejected
        sym = tmp_path / "sym_key.pem"
        sym.symlink_to(config.workstation_key_file())
        with pytest.raises(PermissionError):
            load_private_key(sym, check_permissions=True)

        # Tampered local results.json blocked before any remote upload
        rdir, _ = _make_sealed_run(tmp_path, service_tag="TAMP01")
        (rdir / "results.json").write_text('{"tampered": true}', encoding="utf-8")
        res = upload_run_via_enrollment(rdir, project_id="p1", allow_insecure_loopback_for_tests=True)
        assert res["ok"] is False
        assert res["state"]["error_category"] == "checksum_mismatch"
        assert (rdir / "results.json").is_file()
    finally:
        srv.close()


def test_upload_blocked_during_active_workload(tmp_path):
    rdir, st = _make_sealed_run(tmp_path, service_tag="ACT01")
    st.status = "running"
    st.current_test_id = "cpu_stress"
    write_json(rdir / "run-state.json", st.to_dict())

    with pytest.raises(UploadBlockedError):
        upload_run_via_enrollment(rdir, project_id="p1", allow_insecure_loopback_for_tests=True)

    # Also blocked when another run holds worker.lock
    st.status = "completed"
    st.current_test_id = None
    write_json(rdir / "run-state.json", st.to_dict())
    lock_file = config.runtime_dir() / config.WORKER_LOCK
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.write(fd, json.dumps({"pid": os.getpid(), "run_id": "OTHER_ACTIVE"}).encode("utf-8"))
    try:
        with pytest.raises(UploadBlockedError):
            upload_run_via_enrollment(rdir, project_id="p1", allow_insecure_loopback_for_tests=True)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
        lock_file.unlink(missing_ok=True)


@pytest.mark.parametrize("scenario", ["completed", "failed", "aborted", "stopped"])
def test_automatic_upload_after_all_run_outcomes(tmp_path, scenario):
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        minted = serverfat_admin.cmd_mint_token(ddb, table_prefix="serverfat-staging", projects=["proj-auto"])
        enroll_installation(srv.base_url, minted["enrollment_token"], allow_insecure_loopback_for_tests=True)

        prof, psha, _ = load_profile("quick")
        rdir = config.results_root() / f"AUTO_{scenario}" / f"AUTO_{scenario}_20261206_120000"
        (rdir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
        (rdir / "telemetry").mkdir(parents=True, exist_ok=True)
        acc = AcceptanceStatus.FAIL if scenario == "failed" else AcceptanceStatus.PASS
        exs = ExecutionStatus.ABORTED if scenario == "aborted" else ExecutionStatus.COMPLETED
        st = RunState(
            run_id=rdir.name,
            service_tag="AUTOTAG",
            system_uuid="uuid-auto",
            hardware_fingerprint="fp-auto",
            profile_name="quick",
            profile_sha256=psha,
            created_at="2026-12-06T12:00:00Z",
            updated_at="2026-12-06T12:01:00Z",
            boot_id="b1",
            status=scenario,
            global_safety_abort=(scenario == "aborted"),
            selected_tests=["cpu_spec_verify"],
            results={"cpu_spec_verify": TestResult(test_id="cpu_spec_verify", name="CPU", category="cpu", execution_status=exs, acceptance_status=acc)},
            run_config={
                "evidence_destination": "local_and_s3",
                "project_id": "proj-auto",
                "auto_upload": True,
                "allow_insecure_loopback_for_tests": True,
            },
        )
        write_json(rdir / "run-state.json", st.to_dict())
        generate_reports(
            rdir,
            state=st,
            profile=prof,
            inventory={"system_identity": {"service_tag": "AUTOTAG"}, "cpu": {}, "memory": {}, "storage": {}, "network": {}, "pcie": {}},
            env_dict={"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "tools": {}},
        )
        res = run_automatic_upload_if_configured(rdir, st)
        assert res is not None and res["ok"] is True
        assert res["status"] == UploadStatus.UPLOADED_VERIFIED.value
        assert res["receipt"]["inspection_status_independent"] is True
        assert (rdir / "results.json").is_file()
        assert (rdir / "SHA256SUMS").is_file()
    finally:
        srv.close()


def test_cli_workstation_upload_and_export_e2e(tmp_path, monkeypatch, capsys):
    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        # Forward loopback allowance cleanly from CLI handlers under test
        from app.delivery import enrollment as enr_mod, queue as q_mod, s3 as s3_mod
        monkeypatch.setattr(cli_main, "enroll_installation", lambda *a, **kw: enr_mod.enroll_installation(*a, **{**kw, "allow_insecure_loopback_for_tests": True}))
        monkeypatch.setattr(cli_main, "rotate_installation_key", lambda *a, **kw: enr_mod.rotate_installation_key(*a, **{**kw, "allow_insecure_loopback_for_tests": True}))
        monkeypatch.setattr(cli_main, "check_control_plane_connectivity", lambda *a, **kw: enr_mod.check_control_plane_connectivity(*a, **{**kw, "allow_insecure_loopback_for_tests": True}))
        monkeypatch.setattr(cli_main, "upload_run_via_enrollment", lambda *a, **kw: s3_mod.upload_run_via_enrollment(*a, **{**kw, "allow_insecure_loopback_for_tests": True}))
        monkeypatch.setattr(cli_main, "sync_upload_queue", lambda *a, **kw: q_mod.sync_upload_queue(*a, **{**kw, "allow_insecure_loopback_for_tests": True}))

        minted = serverfat_admin.cmd_mint_token(ddb, table_prefix="serverfat-staging", projects=["proj-cli"])
        tok_file = tmp_path / "enr.tok"
        tok_file.write_text(minted["enrollment_token"], encoding="utf-8")

        assert cli_main.main(["workstation", "enroll", "--api-url", srv.base_url, "--token-file", str(tok_file), "--project", "proj-cli", "--json"]) == 0
        enr_out = json.loads(capsys.readouterr().out)
        assert enr_out["enrolled"] is True

        assert cli_main.main(["upload", "--configure", "--destination", "local_and_s3", "--project-id", "proj-cli", "--api-url", srv.base_url, "--auto-upload", "on", "--json"]) == 0
        capsys.readouterr()

        assert cli_main.main(["upload", "--validate-config", "--check-connectivity", "--json"]) == 0
        val_out = json.loads(capsys.readouterr().out)
        assert val_out["valid"] is True and val_out["connectivity"]["reachable"] is True

        rdir, _ = _make_sealed_run(tmp_path, service_tag="CLITAG")
        assert cli_main.main(["upload", "--run-dir", str(rdir), "--json"]) == 0
        up_out = json.loads(capsys.readouterr().out)
        assert up_out["ok"] is True

        assert cli_main.main(["upload", "--status", "--run-dir", str(rdir), "--json"]) == 0
        st_out = json.loads(capsys.readouterr().out)
        assert st_out["status"] == "uploaded_verified"

        assert cli_main.main(["upload", "--receipt", "--run-dir", str(rdir)]) == 0
        rc_out = json.loads(capsys.readouterr().out)
        assert rc_out["server_receipt"]["verified"] is True

        assert cli_main.main(["workstation", "rotate-key", "--json"]) == 0
        rot_out = json.loads(capsys.readouterr().out)
        assert rot_out["key_id"] != enr_out["key_id"]

        rdir2, _ = _make_sealed_run(tmp_path, service_tag="CLITAG")
        assert cli_main.main(["export", "--run-dir", str(rdir2), "--upload", "--project-id", "proj-cli"]) == 0
        capsys.readouterr()
        clear_secrets()
    finally:
        srv.close()
