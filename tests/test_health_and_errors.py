"""Tests for baseline vs post-test health diffing and external TSR/CSV/SCP attachment."""
from __future__ import annotations

from app.discovery.health import attach_external_evidence, diff_health
from app.models import HealthSnapshot


def _base_snap(**kw) -> HealthSnapshot:
    defaults = dict(
        label="baseline",
        collected_at="2026-12-04T10:00:00+00:00",
        boot_id="boot-aaa",
        hardware_fingerprint="fp-111",
        ecc_ce_total=2,
        ecc_ue_total=0,
        mce_count=0,
        pcie_aer_counts={"0000:17:00.0": {"aer_dev_correctable": 1, "aer_dev_nonfatal": 0, "aer_dev_fatal": 0}},
        thermal_throttle_events=0,
        storage_health={"nvme0n1": {"smart_passed": True, "media_errors": 0}},
        raid_state={"virtual_disks": [{"dg_vd": "0/0", "state": "Optl", "degraded": False}]},
        nic_counters={"ens1f0": {"operstate": "up", "stats": {"rx_errors": 0}}},
        bmc_sel_count=5,
        kernel_hw_errors=[{"category": "ecc", "line": "[hist] old single-bit ECC"}],
    )
    defaults.update(kw)
    return HealthSnapshot(**defaults)


def test_historical_errors_do_not_trigger_new_failures():
    base = _base_snap()
    post = _base_snap(label="post")
    d = diff_health(base, post)
    assert d.has_critical_errors is False
    assert d.new_ecc_ce == 0
    assert d.new_ecc_ue == 0
    assert d.new_kernel_hw_errors == []


def test_new_hardware_errors_and_reboot_detected():
    base = _base_snap()
    post = _base_snap(
        label="post",
        boot_id="boot-bbb",
        ecc_ce_total=5,
        ecc_ue_total=1,
        mce_count=2,
        pcie_aer_counts={"0000:17:00.0": {"aer_dev_correctable": 1, "aer_dev_nonfatal": 1, "aer_dev_fatal": 1}},
        storage_health={"nvme0n1": {"smart_passed": False, "media_errors": 3}},
        raid_state={"virtual_disks": [{"dg_vd": "0/0", "state": "Dgrd", "degraded": True}]},
        nic_counters={"ens1f0": {"operstate": "down", "stats": {"rx_errors": 4}}},
        bmc_sel_count=7,
        kernel_hw_errors=[
            {"category": "ecc", "line": "[hist] old single-bit ECC"},
            {"category": "mce", "line": "[new] mce: Hardware Error"},
        ],
    )
    d = diff_health(base, post)
    assert d.has_critical_errors is True
    assert d.new_ecc_ce == 3
    assert d.new_ecc_ue == 1
    assert d.new_mce == 2
    assert d.new_pcie_aer_fatal == 1
    assert d.unexpected_reboot is True
    assert d.raid_degraded_changes
    assert d.new_storage_errors
    assert d.unexpected_link_failures
    assert d.new_bmc_sel_entries == 2
    assert len(d.new_kernel_hw_errors) == 1


def test_attach_external_tsr_evidence(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    tsr = tmp_path / "TSR_DEMO001.zip"
    tsr.write_bytes(b"PK\x03\x04dummy-tsr")
    meta = attach_external_evidence(run_dir, tsr, "tsr")
    assert meta["kind"] == "tsr"
    assert len(meta["sha256"]) == 64
    assert (run_dir / meta["stored_path"]).is_file()

