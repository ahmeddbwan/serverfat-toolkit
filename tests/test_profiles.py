"""Tests for YAML profile loading, JSON Schema validation, and BOM overrides."""
from __future__ import annotations

import pytest

from app.profiles import ProfileValidationError, apply_bom_overrides, list_profiles, load_profile, validate_profile


def test_builtin_profiles_validate():
    profiles = list_profiles()
    names = {p["name"] for p in profiles}
    assert {"quick", "standard", "full-fat", "dell-r760"}.issubset(names)
    for p in profiles:
        assert "error" not in p, f"Profile {p['name']} invalid: {p.get('error')}"


def test_dell_r760_profile_preserves_null_bom_and_thresholds():
    prof, _, sha = load_profile("dell-r760")
    assert len(sha) == 64
    assert prof["expected_hardware"]["model"] == "PowerEdge R760"
    assert prof["expected_hardware"]["expected_memory_gb"] is None
    assert prof["expected_hardware"]["expected_raid_config"] is None
    assert prof["acceptance_thresholds"]["cpu_single_core_min_eps"] is None


def test_invalid_profile_rejected():
    with pytest.raises(ProfileValidationError):
        validate_profile({"schema_version": 99, "name": ""})


def test_bom_overrides_apply_cleanly():
    prof, _, _ = load_profile("dell-r760")
    updated = apply_bom_overrides(prof, {
        "expected_hardware": {"expected_memory_gb": 512, "expected_nic_ports": 4},
        "acceptance_thresholds": {"cpu_multi_core_min_eps": 100000},
    })
    assert updated["expected_hardware"]["expected_memory_gb"] == 512
    assert updated["acceptance_thresholds"]["cpu_multi_core_min_eps"] == 100000

