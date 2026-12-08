"""Textual Pilot TUI tests for refined 8-section UX, header, nav sync, duration modal, preview, and workflow."""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from textual.widgets import DataTable, Input, ListView, Select, Static

from app.delivery.enrollment import enroll_installation
from app.models import AcceptanceStatus, ExecutionStatus, RunState, TestResult
from app.profiles import load_profile
from app.reporting.generator import generate_reports
from app.ui.app import NAV_ITEMS, ServerFATApp, UploadReceiptModal
from app.util import write_json
from tests.test_automatic_s3_delivery import _InMemoryDDB, _RealisticS3AndBackendServer, serverfat_admin


def _fast_inv(*a, **kw):
    return {
        "system_identity": {
            "manufacturer": "Dell Inc.",
            "model": "PowerEdge R760",
            "service_tag": "TUI001",
            "uuid": "u-tui",
            "os_pretty": "Ubuntu 24.04",
            "kernel": "6.8",
        },
        "cpu": {
            "model_name": "Xeon 8458P",
            "sockets": 2,
            "physical_cores": 88,
            "logical_cpus": 176,
            "numa_nodes": {"0": "0-87", "1": "88-175"},
        },
        "memory": {
            "total_installed_bytes": 512 * 1024**3,
            "dimm_slots_populated": 8,
            "dimm_slots_total": 32,
            "ecc_capability": "Multi-bit ECC",
            "dimms": [],
        },
        "storage": {"controllers": [], "virtual_disks": [], "physical_disks": [], "os_disks": [], "system_disks": ["sda"]},
        "network": {"interfaces": [], "physical_ports": [], "management_interfaces": ["ens33"]},
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {"psus": [], "fans": [], "temperatures": []},
        "hardware_fingerprint": "fp-tui",
    }


@pytest.mark.asyncio
async def test_tui_header_and_8_section_navigation_sync(monkeypatch):
    monkeypatch.setattr("app.ui.app.discover_hardware", _fast_inv)
    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 36)) as pilot:
        await pilot.pause()
        hdr = str(app.query_one("#app-header", Static).render())
        assert "Dell Inc." in hdr and "PowerEdge R760" in hdr and "TUI001" in hdr

        lv = app.query_one("#nav-list", ListView)
        assert len(lv.children) == 8
        assert lv.index == 0 and app.current_section == "overview"

        # Step through all 8 menu items with Down arrow and verify highlighted index == active section
        for expected_idx, (expected_key, _) in enumerate(NAV_ITEMS):
            if expected_idx > 0:
                await pilot.press("down")
                await pilot.pause()
            assert lv.index == expected_idx
            assert app.current_section == expected_key

        # Shortcut jump & Escape return stay synced
        await pilot.press("2")
        await pilot.pause()
        assert app.current_section == "setup" and lv.index == 1
        await pilot.press("escape")
        await pilot.pause()
        assert app.current_section == "overview" and lv.index == 0


@pytest.mark.asyncio
async def test_tui_full_inspection_profile_duration_preview_and_export(monkeypatch):
    monkeypatch.setattr("app.ui.app.discover_hardware", _fast_inv)
    monkeypatch.setattr("app.execution.manager.discover_hardware", _fast_inv)

    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 38)) as pilot:
        await pilot.pause()

        # Navigate to Full Inspection via key '7'
        await pilot.press("7")
        await pilot.pause()
        assert app.current_section == "inspection"

        # Switch profile to quick
        sel = app.query_one("#sel-profile", Select)
        sel.value = "quick"
        await pilot.pause()
        await pilot.pause()
        assert app.selected_profile == "quick"

        # Verify structured DataTable exists with readable columns
        dt = app.query_one("#insp-table", DataTable)
        assert dt.row_count > 5

        # Edit duration on cpu_bench_single with invalid then valid value
        app._edit_duration_for_test("cpu_bench_single", "inspection")
        await pilot.pause()
        app.screen.query_one("#dur-value", Input).value = "-5"
        await pilot.click("#dur-apply")
        await pilot.pause()
        # Still inside modal with validation error shown
        err_txt = str(app.screen.query_one("#dur-error", Static).render())
        assert "greater than zero" in err_txt.lower()

        app.screen.query_one("#dur-value", Input).value = "2"
        app.screen.query_one("#dur-unit", Select).value = "minutes"
        await pilot.pause(0.25)
        await pilot.click("#dur-apply")
        await pilot.pause()
        assert app.run_config["test_durations"]["cpu_bench_single"]["seconds"] == 120

        # Restore defaults clears override
        await pilot.click("#btn-restore-profile")
        await pilot.pause()
        assert app.run_config["test_durations"] == {}

        # Restrict selected tests to fast built-in cpu_spec_verify & open Execution Preview
        app.inspection_selected = ["cpu_spec_verify"]
        await app._render_inspection()
        await pilot.pause()
        app.query_one("#btn-insp-preview").scroll_visible(animate=False)
        await pilot.pause()
        await pilot.click("#btn-insp-preview")
        await pilot.pause()
        # Confirm Launch Ready Tests in ExecutionPreviewModal
        await pilot.click("#preview-launch")
        for _ in range(30):
            if app.active_run_dir is not None and (app.active_run_dir / "report.html").is_file() and app._monitor_mode:
                break
            await pilot.pause(0.1)

        assert app.active_run_dir is not None
        assert (app.active_run_dir / "report.html").is_file()
        assert app._monitor_mode is True

        # Navigate to Results & Reports and export ZIP
        await app.navigate_to("reports")
        await pilot.pause()
        await pilot.click("#btn-export-zip")
        await pilot.pause()
        zips = list(app.active_run_dir.parent.glob("ServerFAT_TUI001_*.zip"))
        assert len(zips) == 1


@pytest.mark.asyncio
async def test_tui_component_tabs_and_small_console_80x24(monkeypatch):
    monkeypatch.setattr("app.ui.app.discover_hardware", _fast_inv)
    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(80, 24)) as pilot:
        await pilot.pause()
        await pilot.press("4")
        await pilot.pause()
        assert app.current_section == "components"
        assert app.active_component_tab == "cpu"
        assert app.query_one("#sel-cpu-scope") is not None

        # Switch to Storage sub-tab -> only storage fields appear
        await app.navigate_to("components", subtab="storage")
        await pilot.pause()
        assert app.active_component_tab == "storage"
        assert app.query_one("#sel-fio-size") is not None
        assert app.query("#sel-cpu-scope").__len__() == 0

        await pilot.press("escape")
        await pilot.pause()
        assert app.current_section == "overview"


@pytest.mark.asyncio
async def test_tui_reports_s3_delivery_upload_and_receipt_modal(tmp_path, monkeypatch):
    monkeypatch.setenv("SERVERFAT_RESULTS", str(tmp_path / "results"))
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setattr("app.ui.app.discover_hardware", _fast_inv)
    monkeypatch.setattr("app.ui.app.check_control_plane_connectivity", lambda *a, **k: (True, "Mock TLS ok"))

    run_dir = tmp_path / "results" / "TUI001" / "TUI001_20261205_120000"
    (run_dir / "evidence" / "tests").mkdir(parents=True)
    (run_dir / "telemetry").mkdir(parents=True)
    prof, _, psha = load_profile("quick")
    state = RunState(
        run_id="TUI001_20261205_120000",
        service_tag="TUI001",
        system_uuid="u-tui",
        hardware_fingerprint="fp-tui",
        profile_name="quick",
        profile_sha256=psha,
        created_at="2026-12-05T12:00:00+00:00",
        updated_at="2026-12-05T12:15:00+00:00",
        boot_id="b-tui",
        status="completed",
        selected_tests=["cpu_spec_verify"],
        results={
            "cpu_spec_verify": TestResult(
                test_id="cpu_spec_verify",
                name="CPU Spec",
                category="cpu",
                execution_status=ExecutionStatus.COMPLETED,
                acceptance_status=AcceptanceStatus.PASS,
            )
        },
    )
    inv = _fast_inv()
    env = {"environment_type": "bare_metal", "execution_class": "bare_metal_supported", "virtualization": "none", "limitations": [], "tools": {}}
    write_json(run_dir / "run-state.json", state.to_dict())
    write_json(run_dir / "inventory.json", inv)
    write_json(run_dir / "environment.json", env)
    generate_reports(run_dir, state=state, profile=prof, inventory=inv, env_dict=env)

    ddb = _InMemoryDDB()
    srv = _RealisticS3AndBackendServer(ddb)
    try:
        minted = serverfat_admin.cmd_mint_token(
            ddb,
            table_prefix="serverfat-staging",
            projects=["dell-r760-batch1"],
            service_tags=["TUI001"],
            label="tui-bench",
        )
        enroll_installation(
            srv.base_url,
            minted["enrollment_token"],
            label="tui-bench",
            default_project_id="dell-r760-batch1",
            allow_insecure_loopback_for_tests=True,
        )
        app = ServerFATApp(sync_execution=True)
        app._allow_loopback_s3_for_tests = True
        async with app.run_test(size=(120, 42)) as pilot:
            await pilot.pause()
            lv = app.query_one("#nav-list", ListView)
            assert len(lv.children) == 8  # No extra top-level section added

            await pilot.press("8")
            await pilot.pause()
            assert app.current_section == "reports"
            app.query_one("#sel-s3-dest", Select).value = "local_and_s3"
            app.query_one("#in-s3-project", Input).value = "dell-r760-batch1"
            app.query_one("#in-s3-api-url", Input).value = srv.base_url
            app.query_one("#sel-s3-auto", Select).value = "on"
            await pilot.pause()

            app.query_one("#btn-s3-validate").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#btn-s3-validate")
            await pilot.pause()
            status_txt = str(app.query_one("#s3-status-box", Static).render())
            assert minted["enrollment_token"] not in status_txt
            assert "Enrolled (" in status_txt

            app.query_one("#btn-s3-upload").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#btn-s3-upload")
            await pilot.pause()
            status_txt2 = str(app.query_one("#s3-status-box", Static).render())
            assert "Uploaded — Verified" in status_txt2
            assert "BEGIN PRIVATE KEY" not in status_txt2

            app.query_one("#btn-s3-receipt").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#btn-s3-receipt")
            await pilot.pause()
            assert isinstance(app.screen, UploadReceiptModal)
            body_txt = str(app.screen.query_one("#receipt-body", Static).render())
            assert "Uploaded — Verified" in body_txt
            assert "X-ServerFAT-Signature" not in body_txt
            await pilot.click("#receipt-close")
            await pilot.pause()
    finally:
        srv.close()
