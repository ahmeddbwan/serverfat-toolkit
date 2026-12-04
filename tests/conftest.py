"""Shared pytest fixtures for isolated state, runtime, and results directories."""
from __future__ import annotations

import pytest

from app.util import clear_secrets


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    state = tmp_path / "state"
    runtime = tmp_path / "runtime"
    results = tmp_path / "results"
    state.mkdir()
    runtime.mkdir()
    results.mkdir()
    monkeypatch.setenv("SERVERFAT_STATE_DIR", str(state))
    monkeypatch.setenv("SERVERFAT_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("SERVERFAT_RESULTS", str(results))
    clear_secrets()
    yield {"state": state, "runtime": runtime, "results": results}
    clear_secrets()

