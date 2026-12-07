from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from textual.widgets import DataTable, Select, SelectionList

from app.models import (
    BlockerScope,
    EnvironmentReport,
    ExecutionStatus,
    PreconditionResult,
)
from app.modules import REGISTRY, resolve_test_readiness as real_resolve_readiness
from app.profiles import load_profile
from app.ui.app import ConfirmModal, ExecutionPreviewModal, ServerFATApp
import app.modules.burnin as burnin_mod
import app.modules.memory as mem_mod


_GIB = 1024 ** 3


def _bm_inv(numa_nodes=None, model="PowerEdge R760"):
    return {
        "system_identity": {
            "manufacturer": "Dell Inc.",
            "model": model,
            "service_tag": "R760TUI1",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "os_pretty": "Ubuntu 24.04.3 LTS",
            "kernel": "6.8.0",
        },
        "cpu": {
            "model_name": "Intel(R) Xeon(R) Gold 6430",
            "physical_cores": 16,
            "logical_cpus": 32,
            "sockets": 2,
            "numa_nodes": numa_nodes or {"0": "0-15", "1": "16-31"},
        },
        "memory": {
            "total_installed_bytes": 32 * _GIB,
            "dimm_slots_populated": 2,
            "dimm_slots_total": 16,
            "ecc_capability": "Multi-bit ECC",
            "dimms": [],
        },
        "network": {
            "interfaces": ["eno1np0"],
            "physical_ports": [
                {
                    "ifname": "eno1np0",
                    "name": "eno1np0",
                    "driver": "mlx5_core",
                    "operstate": "up",
                    "speed": "25000Mb/s",
                    "speed_mbps": 25000,
                    "pci_slot": "0000:31:00.0",
                }
            ],
            "management_interfaces": ["ens33"],
        },
        "storage": {
            "controllers": [],
            "virtual_disks": [],
            "physical_disks": [],
            "os_disks": [],
            "system_disks": ["sda"],
        },
        "pcie": {"devices": [], "pcie_devices": []},
        "power_cooling": {
            "psus": [{"name": "PSU1", "status": "ok"}],
            "fans": [{"name": "Fan1", "status": "ok", "rpm": 6000}],
            "temperatures": [{"id": "coretemp/temp1", "chip": "coretemp-isa-0000", "label": "Package id 0", "temp_c": 45.0, "crit_c": 100.0}],
        },
        "hardware_fingerprint": "fp-r760-tui",
    }


def _bm_env() -> EnvironmentReport:
    return EnvironmentReport(
        checked_at="2026-12-06T20:00:00Z",
        os_name="ubuntu",
        os_version="24.04.3",
        kernel="6.8.0",
        arch="x86_64",
        is_root=True,
        environment_type="bare_metal",
        virtualization="none",
        is_live_os=False,
        persistent_storage_ok=True,
        results_root="/tmp",
        results_mount_fstype="ext4",
        tools={
            t: {"status": "ready", "version": "1.0"}
            for t in (
                "stress-ng", "memtester", "fio", "smartctl", "nvme", "iperf3", "ethtool",
                "lspci", "ipmitool", "sensors", "edac-util", "dmidecode", "taskset",
                "numactl", "gcc", "stream_bench", "stream", "lscpu", "sysbench",
            )
        },
    )


def test_safe_readiness_handles_resolve_exception_without_name_error(monkeypatch):
    """MEM-01 / DEF-08: _safe_readiness must import BlockerScope & PreconditionResult and return BLOCKED on exception."""
    app = ServerFATApp(sync_execution=True)
    app.env_report = _bm_env()
    app.inventory = _bm_inv()
    prof, _, _ = load_profile("standard")
    app.profile = prof

    monkeypatch.setattr(
        "app.ui.app.resolve_test_readiness",
        lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("unexpected readiness crash")),
    )

    spec = REGISTRY["mem_integrity"]
    res = app._safe_readiness(spec, prof)
    assert isinstance(res, PreconditionResult)
    assert res.ready is False
    assert res.execution_status == ExecutionStatus.BLOCKED
    assert res.blocker_scope == BlockerScope.TEST
    assert "unexpected readiness crash" in res.reason


@pytest.mark.asyncio
async def test_tui_select_ready_uses_safe_readiness_and_preserves_cursor(monkeypatch):
    """MEM-02 + table cursor stability: #btn-insp-select-ready uses _safe_readiness, Network sync works, cursor stays."""
    inv = _bm_inv()
    env = _bm_env()
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **kw: inv)
    monkeypatch.setattr("app.ui.app.assess_environment", lambda *a, **kw: env)
    monkeypatch.setattr("app.ui.app.collect_health_snapshot", lambda *a, **kw: None)
    monkeypatch.setattr("app.ui.app.meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})
    monkeypatch.setattr(burnin_mod, "meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})

    def _flaky_resolve(spec, *a, **kw):
        if spec.test_id == "mem_bandwidth_stream":
            raise RuntimeError("boom in readiness")
        return real_resolve_readiness(spec, *a, **kw)

    monkeypatch.setattr("app.ui.app.resolve_test_readiness", _flaky_resolve)

    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()

        # Visiting Components -> Network populates default physical interface cleanly
        await pilot.press("4")
        await pilot.pause()
        await pilot.click("#comptab-network")
        await pilot.pause()
        assert app.run_config.get("network_interface") == "eno1np0"

        await pilot.press("7")
        await pilot.pause()
        await pilot.click("#btn-insp-select-ready")
        await pilot.pause()
        assert "mem_bandwidth_stream" not in app.inspection_selected

        # Toggle test selection and verify cursor stays at row 3
        dt = app.query_one("#insp-table", DataTable)
        dt.move_cursor(row=3)
        await pilot.pause()
        await pilot.click("#btn-insp-toggle")
        await pilot.pause()
        assert app.query_one("#insp-table", DataTable).cursor_row == 3


@pytest.mark.asyncio
async def test_tui_extended_approval_preview_launch_and_assisted_profile(tmp_path, monkeypatch):
    """DEF-17: Preview modal extended approval opens ConfirmModal instead of deadlocking, and assisted honors profile."""
    inv = _bm_inv()
    env = _bm_env()
    monkeypatch.setattr("app.ui.app.discover_hardware", lambda *a, **kw: inv)
    monkeypatch.setattr("app.ui.app.assess_environment", lambda *a, **kw: env)
    monkeypatch.setattr("app.ui.app.collect_health_snapshot", lambda *a, **kw: None)
    monkeypatch.setattr("app.ui.app.meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})
    monkeypatch.setattr(mem_mod, "meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})
    monkeypatch.setattr(burnin_mod, "meminfo", lambda: {"MemTotal": 32 * _GIB, "MemAvailable": 24 * _GIB})

    launched_calls = []

    def _fake_create_ws(profile_name, selected_tests, run_config=None, **kw):
        rdir = tmp_path / f"run_{len(launched_calls)}"
        rdir.mkdir(parents=True, exist_ok=True)
        launched_calls.append({"profile": profile_name, "tests": list(selected_tests or [])})
        return rdir, SimpleNamespace(run_id=rdir.name), {}, inv

    monkeypatch.setattr("app.ui.app.create_run_workspace", _fake_create_ws)
    monkeypatch.setattr("app.ui.app.run_worker_sync", lambda run_dir, **kw: SimpleNamespace(run_id=Path(run_dir).name))

    app = ServerFATApp(sync_execution=True)
    async with app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()

        # Switch to full-fat (requires extended approval)
        await pilot.press("7")
        await pilot.pause()
        app.query_one("#sel-profile", Select).value = "full-fat"
        await pilot.pause()
        assert app.selected_profile == "full-fat"

        # Test config:extended_approval quick-fix handler
        await app._fix_readiness_for_test("system_burnin")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmModal)
        await pilot.click("#confirm-yes")
        await pilot.pause()
        assert app.run_config.get("allow_extended_stability") is True
        app.run_config["allow_extended_stability"] = False

        # Open preview on burn-in without extended approval -> #preview-launch must be enabled & open ConfirmModal
        app._open_execution_preview("Full-FAT Preview", "full-fat", ["system_burnin"])
        await pilot.pause()
        assert isinstance(app.screen, ExecutionPreviewModal)

        preview_btn = app.screen.query_one("#preview-launch")
        assert preview_btn.disabled is False
        assert "Approve" in str(preview_btn.label)

        await pilot.click("#preview-launch")
        await pilot.pause()
        assert isinstance(app.screen, ConfirmModal)

        await pilot.click("#confirm-yes")
        await pilot.pause()
        assert app.run_config.get("allow_extended_stability") is True
        assert len(launched_calls) == 1
        assert launched_calls[0]["profile"] == "full-fat"

        # Verify #btn-run-assisted preserves selected profile (full-fat) rather than hardcoding
        app.selected_profile = "full-fat"
        await pilot.press("6")
        await pilot.pause()
        sl = app.query_one("#assisted-select", SelectionList)
        first_opt = sl.get_option_at_index(0).value
        sl.select(first_opt)
        await pilot.click("#btn-run-assisted")
        await pilot.pause()
        assert len(launched_calls) == 2
        assert launched_calls[1]["profile"] == "full-fat"


def test_packaging_and_launcher_runtime_alignment():
    """DEF-18: Launcher RUNTIME_DIR matches app/config.py and build script avoids silent apt errors & secret leaks."""
    repo = Path(__file__).resolve().parents[1]
    launcher = (repo / "serverfat.sh").read_text(encoding="utf-8")
    assert 'serverfat-$(id -u)' in launcher

    build_sh = (repo / "scripts" / "build_package.sh").read_text(encoding="utf-8")
    assert "|| true" not in build_sh
    assert "python3-cryptography" in build_sh
    for secret_glob in ("*workstation*.pem", "*workstation*.key", "identity.json", "private_key.pem", "upload_queue"):
        assert secret_glob in build_sh

    req = (repo / "requirements.txt").read_text(encoding="utf-8")
    pyproj = (repo / "pyproject.toml").read_text(encoding="utf-8")
    assert "cryptography" in req and "cryptography" in pyproj
