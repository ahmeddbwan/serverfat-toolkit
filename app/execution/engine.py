"""Shared test execution engine with preconditions, safety monitoring, and persistence."""
from __future__ import annotations

import os
import stat
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from app.discovery.health import collect_health_snapshot, corroborate_kernel_storage_io_errors, diff_health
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
from app.execution.guard import WorkloadGuard
from app.adapters.parsers import parse_fio_json
from app.monitoring.bmc import poll_bmc
from app.monitoring.collector import TelemetryCollector, collect_swap_process_attribution
from app.profiles import STORAGE_PERF_TEST_IDS, is_storage_performance_excluded
from app.safety.guards import SafetyMonitor, evaluate_pre_test_safety_gate
from app.safety.storage_budget import StorageWriteBudgetTracker
from app.util import boot_id, now_iso, redact, tool_search_path, which, write_json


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
        # Platform classification (supported bare metal / VM software validation / unsupported)
        self.exec_class = getattr(env_report, "execution_class", "bare_metal_supported")
        self.bare_metal = str(self.exec_class).startswith("bare_metal")
        self.software_validation = bool(run_state.run_config.get("software_validation_mode"))
        self.workloads_registry = self.run_dir / "workloads.json"
        self.safety = self._new_safety()
        self.write_budget = StorageWriteBudgetTracker(self.run_dir, self.profile, self.inventory, self.state.run_config)
        self.state.storage_write_budget = self.write_budget.snapshot()
        self._bmc_baseline: dict[str, Any] = {}
        want_bmc = self.bare_metal and (bool(bmc_cfg and bmc_cfg.get("host")) or bool(which("ipmitool")))
        self.telemetry = TelemetryCollector(self.run_dir, bmc_poll=self._bmc_poll if want_bmc else None)
        self._state_lock = threading.Lock()

    def _new_safety(self) -> SafetyMonitor:
        return SafetyMonitor(
            self.profile,
            self.state.baseline_health,
            bare_metal=self.bare_metal,
            software_validation=self.software_validation,
            swap_attribution_fn=lambda: collect_swap_process_attribution(self.workloads_registry),
            storage_io_corroboration_fn=lambda: corroborate_kernel_storage_io_errors(
                (self.state.baseline_health or {}).get("kernel_hw_errors")
            ),
        )

    def _bmc_poll(self) -> dict[str, Any]:
        res = poll_bmc(
            self._bmc_baseline.get("sel"),
            bmc_cfg=self.bmc_cfg,
            baseline_psu_ac_lost=self._bmc_baseline.get("psu_ac_lost"),
        )
        if res.get("available"):
            if "sel" not in self._bmc_baseline:
                self._bmc_baseline["sel"] = res.get("sel_critical_count")
            if "psu_ac_lost" not in self._bmc_baseline:
                self._bmc_baseline["psu_ac_lost"] = set(res.get("psu_ac_lost") or [])
        return res

    def _make_guard(self, spec: TestSpec) -> WorkloadGuard:
        alive_fn = self.telemetry.is_alive if self.telemetry._thread is not None else None
        return WorkloadGuard(
            self.safety, lambda: self.telemetry.latest, self._stop_requested,
            requires_thermal=spec.requires_thermal_monitoring, registry=self.workloads_registry,
            telemetry_alive_fn=alive_fn,
        )

    def _baseline_critical_block_reason(self) -> str | None:
        """Detect active critical hardware faults in baseline_health that must block stress workloads."""
        bh = self.state.baseline_health or {}
        sensors = bh.get("sensors") or {}
        pol = self.profile.get("safety_policies") or {}
        from app.safety.guards import classify_sensor, sensor_limit, valid_temp
        for t in sensors.get("temperatures") or []:
            val = valid_temp(t.get("temp_c"))
            if val is None:
                continue
            cat = t.get("category") or classify_sensor(t.get("chip"), t.get("label"))
            lim, src = sensor_limit(t, cat, pol)
            if lim is not None and val >= lim:
                return f"Baseline over-temperature: {t.get('label')} at {val}C >= {lim}C ({src})"
        ipmi_psus = (sensors.get("ipmi") or {}).get("psus") or []
        healthy_ipmi_psus = sum(
            1
            for p in ipmi_psus
            if str(p.get("health") or p.get("status") or "").lower() not in ("critical", "failed", "fault", "absent", "ac lost")
        )
        for p in ipmi_psus:
            st = str(p.get("health") or p.get("status") or "").lower()
            if st in ("critical", "failed", "fault") or (st in ("absent", "ac lost") and healthy_ipmi_psus == 0):
                return f"Baseline PSU critical fault: {p.get('name')} ({st})"
        return None

    def _write_abort_evidence(self, spec: TestSpec, reason: str) -> str | None:
        """Exact abort reason + monitor state + last valid telemetry, preserved for the report."""
        try:
            rel = f"evidence/tests/{spec.test_id}_safety_abort.json"
            info = dict(self.safety.abort_info or {})
            info.update({"test_id": spec.test_id, "reason": reason, "recorded_at": now_iso(),
                         "last_telemetry_seen": self.telemetry.latest})
            write_json(self.run_dir / rel, info)
            return rel
        except Exception:
            return None

    def save_state(self) -> None:
        with self._state_lock:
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
            self.safety = self._new_safety()
            self.save_state()

        self.telemetry.start()
        self._monitoring_selftest()
        gate_rep = evaluate_pre_test_safety_gate(
            self.profile,
            self.inventory,
            self.env_report,
            self.state.baseline_health,
            self.telemetry.latest,
            self.state.run_config,
            selected_tests=test_ids or self.state.selected_tests,
            external_evidence=self.state.external_evidence,
        )
        self.state.safety_gate_report = gate_rep
        self.save_state()
        ordered = test_ids if test_ids is not None else list(self.state.selected_tests)
        last_category: str | None = None

        try:
            idx = 0
            while idx < len(ordered):
                if self._stop_requested():
                    self.state.status = "stopped"
                    self.save_state()
                    break

                tid = ordered[idx]
                spec = self.registry.get(tid)
                if not spec:
                    idx += 1
                    continue
                res = self.state.results.setdefault(
                    tid, TestResult(test_id=tid, name=spec.name, category=spec.category)
                )
                if res.execution_status == ExecutionStatus.COMPLETED:
                    idx += 1
                    continue

                # Bounded parallel execution for consecutive independent read-only checks
                if getattr(spec, "execution_mode", "isolated") == "readonly_parallel":
                    batch: list[tuple[TestSpec, TestResult]] = []
                    j = idx
                    while j < len(ordered):
                        btid = ordered[j]
                        bspec = self.registry.get(btid)
                        if not bspec:
                            j += 1
                            continue
                        if getattr(bspec, "execution_mode", "isolated") != "readonly_parallel":
                            break
                        bres = self.state.results.setdefault(
                            btid, TestResult(test_id=btid, name=bspec.name, category=bspec.category)
                        )
                        if bres.execution_status != ExecutionStatus.COMPLETED:
                            batch.append((bspec, bres))
                        j += 1
                    if len(batch) > 1:
                        self.telemetry.sample_once()

                        def _run_parallel_item(bsp: TestSpec, brs: TestResult) -> None:
                            self._run_single(bsp, brs, parallel_ro=True)
                        with ThreadPoolExecutor(max_workers=min(4, len(batch))) as pool:
                            futs = [pool.submit(_run_parallel_item, bsp, brs) for bsp, brs in batch]
                            for f in futs:
                                f.result()
                        last_category = batch[-1][0].category
                        self.save_state()
                        idx = j
                        continue

                if self.state.global_safety_abort and (spec.risk_level in ("medium", "high") or spec.requires_thermal_monitoring):
                    who = self.state.global_safety_abort_test_id or "an earlier test"
                    reason = (
                        f"Not executed due to prior safety abort ({who}): "
                        f"{self.state.global_safety_reason}"
                    )
                    res.execution_status = ExecutionStatus.NOT_EXECUTED
                    res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                    res.blocker_scope = BlockerScope.SAFETY_ABORT.value
                    res.blocker_reason = reason
                    res.acceptance_notes = [reason]
                    self.save_state()
                    idx += 1
                    continue

                if last_category and last_category != spec.category:
                    self._record_category_diff(last_category)
                last_category = spec.category

                self._run_single(spec, res)
                self.save_state()
                idx += 1

            if last_category:
                self._record_category_diff(last_category)
        finally:
            self.telemetry.stop()
            # Post-test health verification (never silently swallow verification failures)
            try:
                post_snap = collect_health_snapshot(
                    self.inventory,
                    self.evidence_dir,
                    label="post",
                    bmc_cfg=self.bmc_cfg,
                    refresh_fingerprint=True,
                )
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
            except Exception as exc:
                err_msg = redact(f"Post-test health verification failed ({type(exc).__name__}): {exc}")
                self.state.health_diff = {
                    "error": err_msg,
                    "critical_findings": [err_msg],
                    "has_critical_errors": True,
                    "metric_status": {"post_health_snapshot": "unavailable"},
                    "unavailable_metrics": ["post_health_snapshot"],
                }
                if hasattr(self.safety, "record_incident"):
                    self.safety.record_incident("critical_abort", err_msg, metric="post_health_snapshot")
                for tid, res in self.state.results.items():
                    if res.execution_status == ExecutionStatus.COMPLETED and res.acceptance_status == AcceptanceStatus.PASS:
                        sp = self.registry.get(tid)
                        if sp and (sp.risk_level in ("medium", "high") or sp.requires_thermal_monitoring):
                            res.acceptance_status = AcceptanceStatus.REVIEW_REQUIRED
                            res.acceptance_notes = list(dict.fromkeys([*res.acceptance_notes, err_msg]))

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
            self.state.safety_warnings = list(getattr(self.safety, "warnings_log", []) or [])
            if self.state.global_safety_abort and hasattr(self.safety, "record_incident"):
                self.safety.record_incident(
                    "critical_abort",
                    self.state.global_safety_reason or "Safety abort triggered.",
                    test_id=self.state.global_safety_abort_test_id,
                    metric="global_safety_abort",
                )
            elif self.state.status == "stopped" and hasattr(self.safety, "record_incident"):
                self.safety.record_incident(
                    "controlled_stop",
                    "Run stopped safely by operator request.",
                    metric="stop_request",
                )
            final_disp = (
                "aborted_by_safety_policy"
                if self.state.global_safety_abort
                else ("stopped_by_operator" if self.state.status == "stopped" else "finalized")
            )
            tel_sum = (
                self.safety.build_telemetry_summary(final_disp, self.state)
                if hasattr(self.safety, "build_telemetry_summary")
                else {
                    "recorded_at": now_iso(),
                    "max_observed_temps_c": dict(getattr(self.safety, "max_observed_temps_c", {}) or {}),
                    "observed_power_watts": list(getattr(self.safety, "observed_power_watts", []) or [])[-20:],
                    "warnings_log": list(getattr(self.safety, "warnings_log", []) or []),
                    "last_response_level": getattr(self.safety.last_response_level, "value", "normal"),
                    "last_response_detail": getattr(self.safety, "last_response_detail", ""),
                }
            )
            self.state.safety_incidents = list((tel_sum.get("historical_incident_state") or {}).get("incidents") or [])
            self.state.storage_write_budget = self.write_budget.snapshot()
            try:
                write_json(self.evidence_dir / "safety_telemetry_summary.json", tel_sum)
            except Exception:
                pass
            self.save_state()

            from app.reporting.generator import generate_reports
            generate_reports(self.run_dir, self.state, self.profile, self.inventory, self.env_report.to_dict())

            # Strictly post-run: upload finalized evidence snapshot if configured (never impacts hardware results).
            try:
                from app.delivery.s3 import run_automatic_upload_if_configured
                run_automatic_upload_if_configured(self.run_dir, self.state)
            except Exception:
                pass

        return self.state

    def _monitoring_selftest(self) -> None:
        """Prove (inside this very process - systemd worker included) that mandatory telemetry is readable."""
        tel = self.telemetry.latest or {}
        temps = tel.get("temperatures") or []
        info = {
            "recorded_at": now_iso(), "execution_class": self.exec_class,
            "temperature_sensors": len(temps),
            "cpu_sensors": [t.get("label") for t in temps if str(t.get("category", "")).startswith("cpu")],
            "mem_available_readable": tel.get("mem_available_mb") is not None,
            "ecc_readable": tel.get("ecc_ue_total") is not None,
            "bmc_monitoring": bool(tel.get("bmc_monitoring")),
            "bmc_status": self.telemetry.bmc_status,
            "pid": os.getpid(), "euid": os.geteuid(),
        }
        try:
            write_json(self.evidence_dir / "monitoring_selftest.json", info)
        except Exception:
            pass

    def _record_category_diff(self, category: str) -> None:
        if not self.state.baseline_health:
            return
        try:
            from app.profiles import is_storage_performance_excluded
            st_excl, _ = is_storage_performance_excluded(self.profile, self.state.run_config)
            snap = collect_health_snapshot(
                self.inventory,
                self.evidence_dir,
                label=f"post_{category}",
                bmc_cfg=self.bmc_cfg,
                refresh_fingerprint=True,
                include_storage_deep=(category in ("storage", "burnin") and not st_excl),
            )
            base = HealthSnapshot.from_dict(self.state.baseline_health)
            diff = diff_health(base, snap)
            self.state.category_diffs[category] = diff.to_dict()
            if diff.has_critical_errors and not self.state.global_safety_abort:
                self.state.global_safety_abort = True
                self.state.global_safety_reason = "; ".join(diff.critical_findings)
        except Exception as exc:
            err_msg = redact(f"Post-category '{category}' health verification failed ({type(exc).__name__}): {exc}")
            self.state.category_diffs[category] = {"error": err_msg, "critical_findings": [err_msg], "has_critical_errors": True}
            if hasattr(self.safety, "record_incident"):
                self.safety.record_incident("warning", err_msg, metric=f"category_health:{category}")

    # ------------------------------------------------------------------ gating
    def _platform_gate(self, spec: TestSpec) -> PreconditionResult | None:
        """Block workloads that cannot be safely validated on this platform (read-only diagnostics stay available)."""
        if spec.risk_level not in ("medium", "high") and not spec.requires_thermal_monitoring:
            return None
        cls = self.exec_class
        if cls in ("container_unsupported", "bare_metal_unsupported"):
            why = ("container" if cls == "container_unsupported" else "unsupported OS/architecture (Ubuntu 24.04 x86_64 required)")
            return PreconditionResult(
                ready=False, execution_status=ExecutionStatus.BLOCKED, blocker_scope=BlockerScope.TEST,
                reason=f"Stress/benchmark workloads are blocked on this platform: {why}; safe monitoring cannot be validated.",
                remediation="Run on a supported bare-metal Ubuntu 24.04 LTS x86_64 host. Read-only diagnostics remain available.",
            )
        if cls == "virtual_software_validation" and not self.software_validation:
            return PreconditionResult(
                ready=False, execution_status=ExecutionStatus.BLOCKED, blocker_scope=BlockerScope.TEST,
                reason="Virtualized host: stress workloads run only in explicit limited software-validation mode "
                       "(not hardware qualification).",
                remediation="Re-run with software validation mode enabled (CLI --software-validation / TUI toggle).",
            )
        return None

    def _effective_run_config(self, spec: TestSpec, res: TestResult) -> dict[str, Any]:
        """VM software-validation mode: reduced, bounded intensity. Physical hosts use the operator config unchanged."""
        rc = dict(self.state.run_config)
        rc["_run_id"] = self.state.run_id
        rc["_is_live_os"] = bool(self.env_report.is_live_os)
        rc["_current_precheck_test_id"] = spec.test_id
        rc["_write_budget_tracker"] = self.write_budget
        if self.exec_class == "virtual_software_validation" and (spec.risk_level in ("medium", "high") or spec.requires_thermal_monitoring):
            rc["mem_alloc_pct"] = min(float(rc.get("mem_alloc_pct") or 0.25), 0.25)
            rc.pop("mem_custom_mib", None)
            if rc.get("memtester_mb"):
                rc["memtester_mb"] = min(int(rc["memtester_mb"]), 1024)
            else:
                rc["memtester_mb"] = 1024
            cap = int(self.profile.get("safety_policies", {}).get("software_validation_max_duration_s", 900))
            if spec.duration_param_key:
                cur = rc.get(spec.duration_param_key)
                if isinstance(cur, (int, float)) and cur > cap:
                    rc[spec.duration_param_key] = cap
                    res.warnings.append(f"Software-validation mode caps duration at {cap}s.")
            td_map = dict(rc.get("test_durations") or {})
            if spec.test_id in td_map and isinstance(td_map[spec.test_id], dict):
                td_entry = dict(td_map[spec.test_id])
                if isinstance(td_entry.get("seconds"), (int, float)) and td_entry["seconds"] > cap:
                    td_entry["seconds"] = cap
                    td_entry["value"] = cap
                    td_entry["unit"] = "seconds"
                    td_map[spec.test_id] = td_entry
                    rc["test_durations"] = td_map
                    res.warnings.append(f"Software-validation mode caps per-test duration at {cap}s.")
            res.warnings.append("SOFTWARE VALIDATION ONLY (virtualized host): result is NOT hardware qualification.")
        return rc

    def _run_single(self, spec: TestSpec, res: TestResult, *, parallel_ro: bool = False) -> None:
        # 0. Platform support gating
        gate = self._platform_gate(spec)
        if gate is not None:
            res.execution_status = gate.execution_status
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = gate.blocker_scope.value
            res.blocker_reason = gate.reason
            res.remediation = gate.remediation
            res.acceptance_notes = [gate.reason]
            return

        # 0b. Explicit storage performance exclusion (never falls through to dependencies or fio)
        if spec.test_id in STORAGE_PERF_TEST_IDS:
            st_excl, st_reason = is_storage_performance_excluded(self.profile, self.state.run_config)
            if st_excl:
                res.execution_status = ExecutionStatus.SKIPPED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.OPTIONAL.value
                res.blocker_reason = st_reason
                res.acceptance_notes = [st_reason]
                return

        # 1. Critical hardware conditions & mandatory safety gates must not be bypassed by missing tools
        if spec.risk_level in ("medium", "high") or spec.requires_thermal_monitoring:
            if self.state.global_safety_abort:
                res.execution_status = ExecutionStatus.BLOCKED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.SAFETY_ABORT.value
                res.blocker_reason = f"Blocked: unresolved critical safety condition: {self.state.global_safety_reason}"
                return
            gate_crit = (self.state.safety_gate_report or {}).get("platform_critical_blockers") or []
            if gate_crit:
                reasons = "; ".join(str(b.get("detail") or b.get("name")) for b in gate_crit)
                res.execution_status = ExecutionStatus.BLOCKED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.SAFETY_ABORT.value
                res.blocker_reason = f"Blocked by mandatory pre-test safety gate: {reasons}"
                res.acceptance_notes = [res.blocker_reason]
                return
            if self.profile.get("requires_extended_approval") and not self.state.run_config.get("allow_extended_stability"):
                res.execution_status = ExecutionStatus.BLOCKED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.TEST.value
                res.blocker_reason = (
                    f"Profile '{self.profile.get('name')}' requires explicit extended stability approval (--approve-extended-stability)."
                )
                res.acceptance_notes = [res.blocker_reason]
                return
            base_crit = self._baseline_critical_block_reason()
            if base_crit:
                res.execution_status = ExecutionStatus.BLOCKED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.SAFETY_ABORT.value
                res.blocker_reason = f"Blocked by critical baseline condition: {base_crit}"
                return

        # 2. Tool dependency check
        dep = self._check_dependencies(spec)
        if not dep.ready:
            res.execution_status = dep.execution_status
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = dep.blocker_scope.value if dep.blocker_scope else BlockerScope.TEST.value
            res.blocker_reason = dep.reason
            res.remediation = dep.remediation
            res.acceptance_notes = [dep.reason]
            return

        # 3. Thermal / safety monitoring precheck (component-aware, fresh readings only)
        comps = self.safety.components_for(spec.category)
        tel = self.telemetry.latest
        mon_ok, mon_msg = self.safety.check_pre_test_monitoring(
            spec.requires_thermal_monitoring, tel, components=comps, risk_level=spec.risk_level,
            bmc_ok=bool(tel.get("bmc_monitoring")) if tel else False,
        )
        if not mon_ok:
            res.execution_status = ExecutionStatus.BLOCKED
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.blocker_scope = BlockerScope.SAFETY_ABORT.value
            res.blocker_reason = mon_msg
            res.remediation = ("Make CPU/component temperature readings available with manufacturer critical limits "
                               "(lm-sensors/hwmon, ipmitool/Redfish); no universal limit is assumed.")
            res.acceptance_notes = [mon_msg]
            return
        if mon_msg:
            res.warnings.append(mon_msg)

        eff_rc = self._effective_run_config(spec, res)

        # 3. Module-specific precondition check (hardware target, peer, approved storage, etc.)
        if spec.precheck:
            try:
                pre = spec.precheck(self.profile, self.inventory, eff_rc, self.env_report)
            except Exception as exc:
                res.execution_status = ExecutionStatus.BLOCKED
                res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
                res.blocker_scope = BlockerScope.TEST.value
                res.blocker_reason = f"Preflight evaluation error ({type(exc).__name__}): {exc}"
                res.remediation = "Inspect configuration and mandatory telemetry; workload blocked safely."
                res.acceptance_notes = [res.blocker_reason]
                return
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
            plan = spec.build_plan(self.profile, self.inventory, eff_rc, self.tests_evidence_dir)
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
        res.parameters = {k: v for k, v in (plan.parameters or {}).items() if k != "target_meta"}
        target_meta_for_budget = (plan.parameters or {}).get("target_meta")
        res.configured_duration = plan.configured_duration
        res.limitations = list(dict.fromkeys([*res.limitations, *plan.limitations]))
        res.tool_versions = tool_vers
        res.command_argv = list(plan.argv)
        res.started_at = res.started_at or started
        res.execution_status = ExecutionStatus.RUNNING
        res.blocker_scope = None
        res.blocker_reason = ""
        if not parallel_ro:
            with self._state_lock:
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
        status = ExecutionStatus.COMPLETED
        fail_msg = ""
        guard = self._make_guard(spec)
        storage_writes_recorded = False

        try:
            # Immediately-before-execution revalidation (target identity, memory, ...)
            if plan.pre_exec_check is not None:
                ok_pre, why_pre = plan.pre_exec_check()
                if not ok_pre:
                    raise PreExecBlocked(why_pre)
            if not parallel_ro:
                fresh_tel = self.telemetry.sample_once()
                with self._state_lock:
                    self.safety.begin_workload(fresh_tel, test_id=spec.test_id)
                    ok_g, why_g = self.safety.check_live(fresh_tel, requires_thermal=spec.requires_thermal_monitoring)
                    if not ok_g:
                        raise SafetyAbortError(why_g)

            if plan.internal_fn is not None:
                eff_rc_call = dict(eff_rc)
                if self.bmc_cfg:
                    eff_rc_call["_bmc_cfg"] = self.bmc_cfg
                metrics = plan.internal_fn(
                    profile=self.profile,
                    inventory=self.inventory,
                    run_config=eff_rc_call,
                    evidence_dir=self.tests_evidence_dir,
                    run_state=self.state,
                    guard=guard,
                    **plan.internal_kwargs,
                )
                rc = 0
                res.metrics = metrics
                if spec.test_id == "system_burnin":
                    self.state.storage_write_budget = self.write_budget.snapshot()
                stdout_text = str(metrics.pop("_stdout_log", "")) if isinstance(metrics, dict) else ""
                stdout_path.write_text(redact(stdout_text), encoding="utf-8")
                stderr_path.write_text("", encoding="utf-8")
            else:
                exe = which(plan.argv[0]) if not os.path.isabs(plan.argv[0]) else plan.argv[0]
                if not exe:
                    raise FileNotFoundError(f"Executable not found: {plan.argv[0]}")
                run_env = dict(os.environ, LC_ALL="C", LANG="C", PATH=tool_search_path())
                run_env.update(plan.env)

                with open(stdout_path, "w", encoding="utf-8", errors="replace") as out_f, \
                        open(stderr_path, "w", encoding="utf-8", errors="replace") as err_f:
                    gr = guard.run([exe, *plan.argv[1:]], max(1, plan.timeout_s), out_f, err_f,
                                   env=run_env, cwd=plan.cwd, name=spec.test_id)
                rc = gr.rc
                if gr.status == "interrupted":
                    status, fail_msg = ExecutionStatus.INTERRUPTED, "Stopped by engineer."
                elif gr.status == "timeout":
                    status, fail_msg = ExecutionStatus.TIMED_OUT, gr.reason
                elif gr.status == "aborted":
                    status, fail_msg = ExecutionStatus.ABORTED, gr.reason
                    self.state.global_safety_abort = True
                    self.state.global_safety_reason = gr.reason
                    self.state.global_safety_abort_test_id = spec.test_id
                    ev = self._write_abort_evidence(spec, gr.reason)
                    if ev:
                        res.evidence_files.append(ev)

                # Scrub secrets in captured raw logs (raw content otherwise unchanged)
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
                        if spec.test_id.startswith("storage_fio_") and isinstance(res.metrics, dict):
                            bplan = (res.metrics or {}).get("write_budget_plan") or (plan.parameters or {}).get("write_budget_plan") or {}
                            if bplan:
                                ev = self.write_budget.record_actual_writes(
                                    spec.test_id,
                                    target_meta_for_budget,
                                    dataset_prep_bytes=int(bplan.get("dataset_prep_bytes") or 0),
                                    fio_write_bytes=int(res.metrics.get("write_io_bytes") or 0),
                                    actual_runtime_s=round(time.monotonic() - t0, 2),
                                    runtime_limit_s=bplan.get("runtime_limit_s"),
                                    capped_io_size_bytes=bplan.get("capped_io_size_bytes"),
                                    target_path=bplan.get("target_path"),
                                    attempt_status="completed",
                                )
                                res.metrics["write_budget_recorded"] = ev
                                self.state.storage_write_budget = self.write_budget.snapshot()
                                storage_writes_recorded = True
                        if spec.test_id == "system_burnin":
                            self.state.storage_write_budget = self.write_budget.snapshot()
        except PreExecBlocked as exc:
            status = ExecutionStatus.BLOCKED
            fail_msg = str(exc)
            stderr_path.write_text(redact(fail_msg), encoding="utf-8")
        except RunInterruptedError as exc:
            if getattr(exc, "metrics", None):
                res.metrics = exc.metrics
            status = ExecutionStatus.INTERRUPTED
            fail_msg = str(exc) or "Stopped by engineer."
            stderr_path.write_text(redact(fail_msg), encoding="utf-8")
        except SafetyAbortError as exc:
            if getattr(exc, "metrics", None):
                res.metrics = exc.metrics
            status = ExecutionStatus.ABORTED
            fail_msg = str(exc)
            self.state.global_safety_abort = True
            self.state.global_safety_reason = fail_msg
            self.state.global_safety_abort_test_id = spec.test_id
            stderr_path.write_text(redact(fail_msg), encoding="utf-8")
            ev = self._write_abort_evidence(spec, fail_msg)
            if ev:
                res.evidence_files.append(ev)
        except Exception as exc:
            status = ExecutionStatus.ERROR
            fail_msg = str(exc)
            stderr_path.write_text(redact(str(exc)), encoding="utf-8")
        finally:
            # Always reap workloads of this run and remove only files this run created
            try:
                guard.reap()
            except Exception:
                pass
            # Persist partial/interrupted/failed storage writes BEFORE cleanup removes the scratch file (SF-035)
            if spec.test_id.startswith("storage_fio_") and not storage_writes_recorded and status != ExecutionStatus.BLOCKED:
                bplan = (plan.parameters or {}).get("write_budget_plan") or {}
                if bplan:
                    raw_out = stdout_path.read_text(errors="replace") if stdout_path.exists() else ""
                    parsed_part = parse_fio_json(raw_out) if raw_out.strip() else {}
                    partial_write_bytes = int(parsed_part.get("write_io_bytes") or 0)
                    prep_bytes = int(bplan.get("dataset_prep_bytes") or 0)
                    tfile = (plan.parameters or {}).get("test_file_path")
                    file_bytes = 0
                    if tfile and os.path.isfile(str(tfile)):
                        try:
                            file_bytes = int(os.path.getsize(str(tfile)))
                        except OSError:
                            file_bytes = 0
                    charged_fio = partial_write_bytes if partial_write_bytes > 0 else (file_bytes if prep_bytes == 0 else 0)
                    charged_prep = min(prep_bytes, file_bytes) if (prep_bytes > 0 and file_bytes > 0) else 0
                    ev = self.write_budget.record_actual_writes(
                        spec.test_id,
                        target_meta_for_budget,
                        dataset_prep_bytes=charged_prep,
                        fio_write_bytes=charged_fio,
                        actual_runtime_s=round(time.monotonic() - t0, 2),
                        runtime_limit_s=bplan.get("runtime_limit_s"),
                        capped_io_size_bytes=bplan.get("capped_io_size_bytes"),
                        target_path=bplan.get("target_path"),
                        attempt_status=status.value,
                    )
                    res.metrics.setdefault("write_budget_recorded", ev)
                    self.state.storage_write_budget = self.write_budget.snapshot()
            elif spec.test_id == "system_burnin":
                self.state.storage_write_budget = self.write_budget.snapshot()
            if plan.cleanup_fn:
                try:
                    left = plan.cleanup_fn()
                    if left:
                        res.warnings.append(f"Cleanup left {len(left)} item(s) untouched (not created by this run or changed): {left[:3]}")
                except Exception as exc:
                    res.warnings.append(f"Cleanup error: {exc}")
            for cp in plan.cleanup_paths:
                try:
                    p = Path(cp)
                    if p.is_file() and not p.is_symlink():
                        p.unlink(missing_ok=True)
                except OSError:
                    pass
            if spec.cleanup:
                try:
                    spec.cleanup(plan, self.tests_evidence_dir)
                except Exception:
                    pass
            if getattr(self.safety, "swap_warnings", None):
                for sw in self.safety.swap_warnings:
                    if sw not in res.warnings:
                        res.warnings.append(sw)
            if getattr(self.safety, "storage_io_warnings", None):
                for stw in self.safety.storage_io_warnings:
                    if stw not in res.warnings:
                        res.warnings.append(stw)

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
        if status == ExecutionStatus.BLOCKED:
            res.blocker_scope = BlockerScope.TEST.value
            res.acceptance_status = AcceptanceStatus.NOT_EVALUATED
            res.acceptance_notes = [fail_msg]
            return

        acc, acc_notes = evaluate_test_acceptance(spec, res, self.profile, self.inventory, self.state.health_diff)
        res.acceptance_status = acc
        res.acceptance_notes = acc_notes


class PreExecBlocked(RuntimeError):
    """Immediate pre-execution revalidation failed; nothing was started."""
