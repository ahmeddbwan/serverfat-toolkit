"""Shared test execution engine with preconditions, safety monitoring, and persistence."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any

from app.discovery.health import collect_health_snapshot, diff_health
from app.execution.acceptance import evaluate_test_acceptance
from app.models import (
    AcceptanceStatus,
    BlockerScope,
    EnvironmentReport,
    ExecutionStatus,
    HealthSnapshot,
    PreconditionResult,
    RunInterruptedError,
    RunState,
    SafetyAbortError,
    TestAttempt,
    TestResult,
    TestSpec,
)
from app.monitoring.collector import TelemetryCollector
from app.safety.guards import SafetyMonitor
from app.util import boot_id, now_iso, redact, terminate_process_group, tool_search_path, which, write_json


class ExecutionEngine:
    """Runs selected tests sequentially using a single shared execution/safety pipeline."""

    def __init__(
        self,
        run_dir: Path,
        run_state: RunState,
        profile: dict[str, Any],
        inventory: dict[str, Any],
        env_report: EnvironmentReport,
        registry: dict[str, TestSpec],
        bmc_cfg: dict[str, Any] | None = None,
    ):
        self.run_dir = Path(run_dir)
        self.state = run_state
        self.profile = profile
        self.inventory = inventory
        self.env_report = env_report
        self.registry = registry
        self.bmc_cfg = bmc_cfg
        self.evidence_dir = self.run_dir / "evidence"
        self.tests_evidence_dir = self.evidence_dir / "tests"
        self.stop_flag_file = self.run_dir / "stop.request"
        self.safety = SafetyMonitor(profile, run_state.baseline_health)
        self.telemetry = TelemetryCollector(self.run_dir)

    def save_state(self) -> None:
        self.state.updated_at = now_iso()
        write_json(self.run_dir / "run-state.json", self.state.to_dict())

    def _stop_requested(self) -> bool:
        return self.stop_flag_file.exists()

    def _check_dependencies(self, spec: TestSpec) -> PreconditionResult:
        tools = self.env_report.tools or {}
        missing: list[str] = []
        incompat: list[str] = []
        for req in spec.required_tools:
            st = tools.get(req)
            if not st or st.get("status") == "missing":
                missing.append(req)
            elif st.get("status") == "incompatible":
                incompat.append(f"{req} ({st.get('detail', 'incompatible')})")
        if missing or incompat:
            parts = []
            if missing:
                parts.append(f"missing tool(s): {', '.join(missing)}")
            if incompat:
                parts.append(f"incompatible tool(s): {', '.join(incompat)}")
            pkgs = [tools[k].get("package") for k in missing if tools.get(k, {}).get("package")]
            rem = (
                f"Install required package(s): {', '.join(pkgs)}" if pkgs
                else "Supply missing vendor/optional tool in Environment Preparation"
            )
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                reason="; ".join(parts),
                remediation=rem,
            )
        return PreconditionResult(ready=True)

    def _tool_versions_for(self, spec: TestSpec) -> dict[str, str]:
        tools = self.env_report.tools or {}
        out: dict[str, str] = {}
        for k in (*spec.required_tools, *spec.optional_tools):
            st = tools.get(k)
            if st and st.get("status") == "ready":
                out[k] = str(st.get("version") or "unknown")
        return out

    def run(self, test_ids: list[str] | None = None) -> RunState:
        self.tests_evidence_dir.mkdir(parents=True, exist_ok=True)
        self.stop_flag_file.unlink(missing_ok=True)
        self.state.status = "running"
        self.state.boot_id = boot_id()
        self.save_state()

        # Ensure baseline health exists
        if not self.state.baseline_health:
            snap = collect_health_snapshot(self.inventory, self.evidence_dir, label="baseline", bmc_cfg=self.bmc_cfg)
            self.state.baseline_health = snap.to_dict()
            self.safety = SafetyMonitor(self.profile, self.state.baseline_health)
            self.save_state()

        self.telemetry.start()
        ordered = test_ids if test_ids is not None else list(self.state.selected_tests)
        last_category: str | None = None

        try:
            for tid in ordered:
                if self._stop_requested():
                    self.state.status = "stopped"
                    self.save_state()
                    break

                spec = self.registry.get(tid)
                if not spec:
                    continue
                res = self.state.results.setdefault(
                    tid, TestResult(test_id=tid, name=spec.name, category=spec.category)
                )
                if res.execution_status == ExecutionStatus.COMPLETED:
                    continue

                if self.state.global_safety_abort and spec.risk_level in ("medium", "high"):
                    res.execution_status = ExecutionStatus.ABORTED
                    res.acceptance_status = AcceptanceStatus.FAIL
                    res.blocker_scope = BlockerScope.SAFETY_ABORT.value
                    res.blocker_reason = f"Skipped due to prior critical safety abort: {self.state.global_safety_reason}"
                    self.save_state()
                    continue

                if last_category and last_category != spec.category:
                    self._record_category_diff(last_category)
                last_category = spec.category

                self._run_single(spec, res)
                self.save_state()

            if last_category:
                self._record_category_diff(last_category)
        finally:
            self.telemetry.stop()
            # Post-test health verification
            try:
                post_snap = collect_health_snapshot(self.inventory, self.evidence_dir, label="post", bmc_cfg=self.bmc_cfg)
                self.state.post_health = post_snap.to_dict()
                if self.state.baseline_health:
                    base_snap = HealthSnapshot.from_dict(self.state.baseline_health)
                    hdiff = diff_health(base_snap, post_snap)
                    self.state.health_diff = hdiff.to_dict()
                    # Re-evaluate completed tests against final health diff
                    for tid, res in self.state.results.items():
                        if res.execution_status == ExecutionStatus.COMPLETED:
                            sp = self.registry.get(tid)
                            acc, notes = evaluate_test_acceptance(sp, res, self.profile, self.inventory, self.state.health_diff)
                            res.acceptance_status = acc
                            res.acceptance_notes = notes
            except Exception:
                pass

            if self._stop_requested():
                self.state.status = "stopped"
            elif self.state.global_safety_abort:
                self.state.status = "aborted"
            elif self.state.status == "running":
                self.state.status = "completed"
            self.state.current_test_id = None
            self.state.current_target = None
            self.state.current_test_started_at = None
            self.state.current_test_configured_duration_s = None
            self.save_state()

            from app.reporting.generator import generate_reports
            generate_reports(self.run_dir, self.state, self.profile, self.inventory, self.env_report.to_dict())

        return self.state

    def _record_category_diff(self, category: str) -> None:
        if not self.state.baseline_health:
            return
        try:
            snap = collect_health_snapshot(self.inventory, self.evidence_dir, label=f"post_{category}", bmc_cfg=self.bmc_cfg)
            base = HealthSnapshot.from_dict(self.state.baseline_health)
            diff = diff_health(base, snap)
            self.state.category_diffs[category] = diff.to_dict()
            if diff.has_critical_errors and not self.state.global_safety_abort:
                self.state.global_safety_abort = True
                self.state.global_safety_reason = "; ".join(diff.critical_findings)
        except Exception:
            pass

    def _run_single(self, spec: TestSpec, res: TestResult) -> None:
        # 1. Tool dependency check
        dep = self._check_dependencies(spec)
        if not dep.ready:
            res.execution_status = dep.execution_status
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = dep.blocker_scope.value if dep.blocker_scope else BlockerScope.TEST.value
            res.blocker_reason = dep.reason
            res.remediation = dep.remediation
            res.acceptance_notes = [dep.reason]
            return

        # 2. Thermal / safety monitoring precheck
        mon_ok, mon_msg = self.safety.check_pre_test_monitoring(spec.requires_thermal_monitoring, self.telemetry.latest)
        if not mon_ok:
            res.execution_status = ExecutionStatus.BLOCKED
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = BlockerScope.SAFETY_ABORT.value
            res.blocker_reason = mon_msg
            res.remediation = "Enable thermal monitoring (lm-sensors / hwmon / ipmitool / Redfish)."
            res.acceptance_notes = [mon_msg]
            return
        if mon_msg:
            res.warnings.append(mon_msg)

        # 3. Module-specific precondition check (hardware target, peer, approved storage, etc.)
        if spec.precheck:
            pre = spec.precheck(self.profile, self.inventory, self.state.run_config, self.env_report)
            if not pre.ready:
                res.execution_status = pre.execution_status
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = pre.blocker_scope.value if pre.blocker_scope else BlockerScope.TEST.value
                res.blocker_reason = pre.reason
                res.remediation = pre.remediation
                res.acceptance_notes = [pre.reason]
                res.warnings.extend(pre.warnings)
                return
            res.warnings.extend(pre.warnings)

        # 4. Build concrete execution plan (revalidates targets immediately before execution)
        if not spec.build_plan:
            res.execution_status = ExecutionStatus.ERROR
            res.blocker_reason = "No execution plan builder registered."
            return
        try:
            plan = spec.build_plan(self.profile, self.inventory, self.state.run_config, self.tests_evidence_dir)
        except Exception as exc:
            res.execution_status = ExecutionStatus.BLOCKED
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = BlockerScope.TEST.value
            res.blocker_reason = str(exc)
            res.acceptance_notes = [str(exc)]
            return

        attempt_num = len(res.attempts) + 1
        started = now_iso()
        t0 = time.monotonic()
        tool_vers = self._tool_versions_for(spec)

        res.hardware_target = plan.target
        res.parameters = plan.parameters
        res.configured_duration = plan.configured_duration
        res.limitations = list(dict.fromkeys([*res.limitations, *plan.limitations]))
        res.tool_versions = tool_vers
        res.command_argv = list(plan.argv)
        res.started_at = res.started_at or started
        res.execution_status = ExecutionStatus.RUNNING
        res.blocker_scope = None
        res.blocker_reason = ""
        self.state.current_test_id = spec.test_id
        self.state.current_target = plan.target
        self.state.current_test_started_at = started
        self.state.current_test_configured_duration_s = (
            int(plan.configured_duration["seconds"]) if plan.configured_duration and plan.configured_duration.get("seconds") else None
        )
        self.save_state()

        stdout_rel = f"evidence/tests/{spec.test_id}_attempt{attempt_num}.stdout.log"
        stderr_rel = f"evidence/tests/{spec.test_id}_attempt{attempt_num}.stderr.log"
        stdout_path = self.run_dir / stdout_rel
        stderr_path = self.run_dir / stderr_rel
        res.evidence_files.extend([stdout_rel, stderr_rel])

        attempt = TestAttempt(
            attempt=attempt_num,
            started_at=started,
            command_argv=list(plan.argv),
            tool_versions=tool_vers,
            stdout_log=stdout_rel,
            stderr_log=stderr_rel,
            boot_id=boot_id(),
            configured_duration=plan.configured_duration,
        )

        rc: int | None = None
        stdout_text = ""
        stderr_text = ""
        status = ExecutionStatus.COMPLETED
        fail_msg = ""

        try:
            if plan.internal_fn is not None:
                metrics = plan.internal_fn(
                    profile=self.profile,
                    inventory=self.inventory,
                    run_config=self.state.run_config,
                    evidence_dir=self.tests_evidence_dir,
                    run_state=self.state,
                    **plan.internal_kwargs,
                )
                rc = 0
                res.metrics = metrics
                stdout_text = str(metrics.pop("_stdout_log", "")) if isinstance(metrics, dict) else ""
                stdout_path.write_text(redact(stdout_text), encoding="utf-8")
                stderr_path.write_text("", encoding="utf-8")
            else:
                exe = which(plan.argv[0]) if not os.path.isabs(plan.argv[0]) else plan.argv[0]
                if not exe:
                    raise FileNotFoundError(f"Executable not found: {plan.argv[0]}")
                run_env = dict(os.environ, LC_ALL="C", LANG="C", PATH=tool_search_path())
                run_env.update(plan.env)

                with open(stdout_path, "w", encoding="utf-8") as out_f, open(stderr_path, "w", encoding="utf-8") as err_f:
                    proc = subprocess.Popen(
                        [exe, *plan.argv[1:]],
                        cwd=plan.cwd,
                        stdin=subprocess.DEVNULL,
                        stdout=out_f,
                        stderr=err_f,
                        env=run_env,
                        start_new_session=True,
                    )
                    deadline = t0 + max(1, plan.timeout_s)
                    while True:
                        polled = proc.poll()
                        if polled is not None:
                            rc = polled
                            break
                        if self._stop_requested():
                            terminate_process_group(proc, grace_s=5.0)
                            status = ExecutionStatus.INTERRUPTED
                            fail_msg = "Stopped by engineer."
                            rc = proc.returncode
                            break
                        if time.monotonic() > deadline:
                            terminate_process_group(proc, grace_s=5.0)
                            status = ExecutionStatus.ERROR
                            fail_msg = f"Command timed out after {plan.timeout_s}s."
                            rc = proc.returncode
                            break
                        safe_ok, abort_reason = self.safety.check_live(
                            self.telemetry.latest, requires_thermal=spec.requires_thermal_monitoring
                        )
                        if not safe_ok:
                            terminate_process_group(proc, grace_s=5.0)
                            status = ExecutionStatus.ABORTED
                            fail_msg = abort_reason
                            self.state.global_safety_abort = True
                            self.state.global_safety_reason = abort_reason
                            rc = proc.returncode
                            break
                        time.sleep(0.5)

                # Scrub secrets in captured raw logs
                stdout_text = stdout_path.read_text(errors="replace") if stdout_path.exists() else ""
                stderr_text = stderr_path.read_text(errors="replace") if stderr_path.exists() else ""
                stdout_path.write_text(redact(stdout_text), encoding="utf-8")
                stderr_path.write_text(redact(stderr_text), encoding="utf-8")

                if status == ExecutionStatus.COMPLETED:
                    if rc != 0:
                        status = ExecutionStatus.ERROR
                        fail_msg = f"Process exited with code {rc}"
                    elif spec.parse_result:
                        res.metrics = spec.parse_result(stdout_text, stderr_text, plan, self.tests_evidence_dir)
        except RunInterruptedError as exc:
            status = ExecutionStatus.INTERRUPTED
            fail_msg = str(exc) or "Stopped by engineer."
            stderr_path.write_text(redact(fail_msg), encoding="utf-8")
        except SafetyAbortError as exc:
            status = ExecutionStatus.ABORTED
            fail_msg = str(exc)
            self.state.global_safety_abort = True
            self.state.global_safety_reason = fail_msg
            stderr_path.write_text(redact(fail_msg), encoding="utf-8")
        except Exception as exc:
            status = ExecutionStatus.ERROR
            fail_msg = str(exc)
            stderr_path.write_text(redact(str(exc)), encoding="utf-8")
        finally:
            # Always clean up temporary files/workloads
            for cp in plan.cleanup_paths:
                try:
                    p = Path(cp)
                    if p.is_file():
                        p.unlink(missing_ok=True)
                except OSError:
                    pass
            if spec.cleanup:
                try:
                    spec.cleanup(plan, self.tests_evidence_dir)
                except Exception:
                    pass

        ended = now_iso()
        dur = round(time.monotonic() - t0, 2)
        deviation = None
        if plan.configured_duration and plan.configured_duration.get("seconds"):
            deviation = round(dur - float(plan.configured_duration["seconds"]), 2)
        attempt.ended_at = ended
        attempt.duration_s = dur
        attempt.execution_status = status
        attempt.exit_code = rc
        attempt.message = fail_msg
        attempt.duration_deviation_s = deviation
        res.attempts.append(attempt)

        res.ended_at = ended
        res.duration_s = dur
        res.exit_code = rc
        res.execution_status = status
        res.duration_deviation_s = deviation
        if fail_msg:
            res.blocker_reason = fail_msg

        acc, acc_notes = evaluate_test_acceptance(spec, res, self.profile, self.inventory, self.state.health_diff)
        res.acceptance_status = acc
        res.acceptance_notes = acc_notes

