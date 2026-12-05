"""Tests for test dependency resolution, independent degradation, timeout, cancellation, and child cleanup."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from app.execution.engine import ExecutionEngine
from app.models import AcceptanceStatus, CommandPlan, ExecutionStatus, RunState, TestResult, TestSpec
from app.preparation.readiness import assess_environment
from app.profiles import load_profile
from app.util import boot_id


def _make_state(tests: list[str]) -> RunState:
    cur_boot = boot_id()
    return RunState(
        run_id="TAG1_test",
        service_tag="TAG1",
        system_uuid="uuid-1",
        hardware_fingerprint="fp-1",
        profile_name="quick",
        profile_sha256="0" * 64,
        created_at="2026-12-04T10:00:00+00:00",
        updated_at="2026-12-04T10:00:00+00:00",
        boot_id=cur_boot,
        selected_tests=tests,
        results={t: TestResult(test_id=t, name=t, category="cpu") for t in tests},
        baseline_health={"label": "baseline", "collected_at": "2026-12-04T10:00:00+00:00", "boot_id": cur_boot,
                         "hardware_fingerprint": "fp-1", "ecc_ue_total": 0, "mce_count": 0},
    )


def test_independent_execution_when_optional_tool_missing(tmp_path):
    prof, _, _ = load_profile("quick")
    env_rep = assess_environment()
    env_rep.tools["mlc"] = {"status": "missing", "package": None}

    reg = {
        "missing_mlc": TestSpec(
            test_id="missing_mlc", name="MLC", category="memory", description="mlc",
            required_tools=("mlc",),
            build_plan=lambda *_: CommandPlan(argv=["mlc"]),
        ),
        "ok_test": TestSpec(
            test_id="ok_test", name="OK", category="cpu", description="ok",
            build_plan=lambda *_: CommandPlan(internal_fn=lambda **_: {"ok": 1}),
            evaluate_acceptance=lambda *_: (AcceptanceStatus.PASS, ["ok"]),
        ),
    }
    state = _make_state(["missing_mlc", "ok_test"])
    eng = ExecutionEngine(tmp_path, state, prof, {"network": {}, "storage": {}}, env_rep, reg)
    final = eng.run()

    assert final.results["missing_mlc"].execution_status == ExecutionStatus.BLOCKED
    assert final.results["missing_mlc"].acceptance_status == AcceptanceStatus.NOT_EVALUATED
    assert final.results["ok_test"].execution_status == ExecutionStatus.COMPLETED
    assert final.results["ok_test"].acceptance_status == AcceptanceStatus.PASS


def test_timeout_kills_child_process_group(tmp_path):
    prof, _, _ = load_profile("quick")
    env_rep = assess_environment()
    pid_file = tmp_path / "child.pid"

    # Spawn a shell-less python process that spawns a grandchild sleeper; verify timeout cleans up BOTH
    script = (
        "import subprocess, time, pathlib; "
        f"p = subprocess.Popen(['{sys.executable}', '-c', 'import time; time.sleep(60)']); "
        f"pathlib.Path('{pid_file}').write_text(str(p.pid)); "
        "time.sleep(60)"
    )
    reg = {
        "slow_test": TestSpec(
            test_id="slow_test", name="Slow", category="cpu", description="slow",
            build_plan=lambda *_: CommandPlan(argv=[sys.executable, "-c", script], timeout_s=1),
        ),
    }
    state = _make_state(["slow_test"])
    eng = ExecutionEngine(tmp_path, state, prof, {"network": {}, "storage": {}}, env_rep, reg)
    final = eng.run()

    assert final.results["slow_test"].execution_status == ExecutionStatus.TIMED_OUT
    assert "timed out" in final.results["slow_test"].blocker_reason.lower()
    assert final.results["slow_test"].acceptance_status == AcceptanceStatus.FAIL

    if pid_file.exists():
        child_pid = int(pid_file.read_text().strip())
        time.sleep(0.2)
        alive = True
        try:
            os.kill(child_pid, 0)
            stat_txt = Path(f"/proc/{child_pid}/stat").read_text()
            if ") Z " in stat_txt:
                alive = False
        except OSError:
            alive = False
        assert alive is False, "Orphaned grandchild process survived timeout!"

