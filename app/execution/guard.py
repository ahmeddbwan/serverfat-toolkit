"""Single guarded-execution path: every external workload (engine plans, STREAM, iperf3, burn-in children)
is supervised by the same loop that enforces stop requests, hard timeouts and live safety aborts.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from app.safety.guards import SafetyMonitor
from app.util import reap_registered_workloads, spawn_workload, terminate_process_group


@dataclass
class GuardedResult:
    rc: int | None
    status: str                 # completed | interrupted | timeout | aborted
    reason: str = ""
    runtime_s: float = 0.0
    started_at: float = 0.0
    ended_at: float = 0.0
    killed: bool = False


class WorkloadGuard:
    """Supervision context handed to workloads. ``check()`` is cheap and may be called often."""

    def __init__(self, safety: SafetyMonitor, telemetry_fn: Callable[[], dict[str, Any]],
                 stop_requested: Callable[[], bool], requires_thermal: bool = True,
                 registry: Path | None = None, poll_s: float = 0.5,
                 on_abort: Callable[[str], None] | None = None,
                 telemetry_alive_fn: Callable[[], bool] | None = None):
        self.safety = safety
        self.telemetry_fn = telemetry_fn
        self.stop_requested = stop_requested
        self.requires_thermal = requires_thermal
        self.registry = registry
        self.poll_s = poll_s
        self.on_abort = on_abort
        self.telemetry_alive_fn = telemetry_alive_fn
        self.abort_reason = ""

    def check(self) -> tuple[str, str]:
        """('ok'|'stop'|'abort', reason)"""
        if self.stop_requested():
            return "stop", "Stopped by engineer."
        tel = self.telemetry_fn()
        if self.requires_thermal and self.telemetry_alive_fn is not None and not self.telemetry_alive_fn():
            tel = None
        ok, reason = self.safety.check_live(tel, requires_thermal=self.requires_thermal)
        if not ok:
            self.abort_reason = reason
            if self.on_abort:
                self.on_abort(reason)
            return "abort", reason
        return "ok", ""

    def spawn(self, argv: list[str], stdout: Any, stderr: Any, env: dict | None = None, cwd: str | None = None,
              name: str = "") -> Any:
        return spawn_workload(argv, stdout=stdout, stderr=stderr, env=env, cwd=cwd, registry=self.registry, name=name)

    def run(self, argv: list[str], timeout_s: float, stdout: Any, stderr: Any, env: dict | None = None,
            cwd: str | None = None, name: str = "", grace_s: float = 5.0) -> GuardedResult:
        t0 = time.monotonic()
        proc = self.spawn(argv, stdout, stderr, env=env, cwd=cwd, name=name)
        deadline = t0 + max(1.0, float(timeout_s))
        status, reason, killed = "completed", "", False
        try:
            while True:
                polled = proc.poll()
                if polled is not None:
                    break
                state, why = self.check()
                if state == "stop":
                    terminate_process_group(proc, grace_s=grace_s)
                    status, reason, killed = "interrupted", why, True
                    break
                if state == "abort":
                    terminate_process_group(proc, grace_s=grace_s)
                    status, reason, killed = "aborted", why, True
                    break
                if time.monotonic() > deadline:
                    terminate_process_group(proc, grace_s=grace_s)
                    status, reason, killed = "timeout", f"Command timed out after {int(timeout_s)}s.", True
                    break
                time.sleep(self.poll_s)
        finally:
            # never leave a stray process group behind, whatever happened above
            terminate_process_group(proc, grace_s=1.0)
        t1 = time.monotonic()
        return GuardedResult(rc=proc.returncode, status=status, reason=reason, runtime_s=round(t1 - t0, 2),
                             started_at=t0, ended_at=t1, killed=killed)

    def reap(self) -> list[int]:
        return reap_registered_workloads(self.registry) if self.registry else []

