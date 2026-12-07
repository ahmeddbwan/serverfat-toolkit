"""Registry of all hardware testing modules and 5-state dependency resolver."""
from __future__ import annotations

from typing import Any

from app.duration import resolve_test_duration
from app.models import (
    BlockerScope,
    EnvironmentReport,
    ExecutionStatus,
    PreconditionResult,
    TestReadinessState,
    TestSpec,
)
from app.modules import burnin, cpu, memory, network, pcie, power, redundancy, storage

_MODULES = (cpu, memory, storage, network, pcie, power, burnin, redundancy)


def build_registry() -> dict[str, TestSpec]:
    reg: dict[str, TestSpec] = {}
    for mod in _MODULES:
        for spec in mod.get_tests():
            reg[spec.test_id] = spec
    return reg


REGISTRY: dict[str, TestSpec] = build_registry()

CATEGORIES: list[tuple[str, str]] = [
    ("cpu", "CPU"),
    ("memory", "Memory"),
    ("storage", "Storage"),
    ("network", "Network"),
    ("pcie", "PCIe"),
    ("power", "Power & Cooling"),
    ("burnin", "System Stability"),
    ("redundancy", "Redundancy Testing"),
]

COMPONENT_CATEGORIES: list[tuple[str, str]] = CATEGORIES[:6]


def category_label(category: str) -> str:
    return dict(CATEGORIES).get(category, category.title())


def tests_for_category(category: str) -> list[TestSpec]:
    return [s for s in REGISTRY.values() if s.category == category]


def _thermal_monitoring_available(env_report: EnvironmentReport, inventory: dict[str, Any], profile: dict[str, Any],
                                 run_config: dict[str, Any], spec: TestSpec) -> tuple[bool, str]:
    from app.monitoring.collector import sample_telemetry
    from app.safety.guards import SafetyMonitor

    exec_class = getattr(env_report, "execution_class", "bare_metal_supported")
    bare_metal = str(exec_class).startswith("bare_metal")
    sw_val = bool((run_config or {}).get("software_validation_mode"))
    temps = (inventory.get("power_cooling") or {}).get("temperatures") or []
    tel = {"temperatures": temps, "mem_available_mb": 1024.0} if temps else sample_telemetry()[0]
    mon = SafetyMonitor(profile or {}, bare_metal=bare_metal, software_validation=sw_val)
    return mon.check_pre_test_monitoring(
        spec.requires_thermal_monitoring,
        tel,
        components=mon.components_for(spec.category),
        risk_level=spec.risk_level,
    )


def resolve_test_readiness(
    spec: TestSpec,
    env_report: EnvironmentReport,
    inventory: dict[str, Any],
    profile: dict[str, Any],
    run_config: dict[str, Any],
) -> PreconditionResult:
    """Resolve 5-state test readiness (Ready / Missing Dependency / Requires Configuration / Blocked / Not Applicable)."""
    # 0. Platform support gating for medium/high/thermal workloads
    exec_class = getattr(env_report, "execution_class", "bare_metal_supported")
    if spec.risk_level in ("medium", "high") or spec.requires_thermal_monitoring:
        if exec_class in ("container_unsupported", "bare_metal_unsupported"):
            why = ("container" if exec_class == "container_unsupported" else "unsupported OS/architecture (Ubuntu 24.04 x86_64 required)")
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason=f"Stress/benchmark workloads blocked on {why}; safe monitoring cannot be validated.",
                remediation="Boot bare-metal Ubuntu 24.04 LTS x86_64.",
            )
        if exec_class == "virtual_software_validation" and not (run_config or {}).get("software_validation_mode"):
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason="Virtualized host: enable VM Software Validation Mode (not hardware qualification).",
                remediation="Enable VM Software Validation Mode in Environment Setup.",
            )

    # 0b. Extended stability approval gate (never blocks read-only diagnostics)
    if (
        spec.risk_level in ("medium", "high")
        and (profile or {}).get("requires_extended_approval")
        and not (run_config or {}).get("allow_extended_stability")
    ):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:extended_approval",
            reason=(
                f"Profile '{profile.get('name')}' requires explicit extended-stability approval "
                "for stress/extended workloads (--approve-extended-stability)."
            ),
            remediation="Use 'dell-r760' (Controlled Performance) or explicitly approve Extended Stability.",
        )

    # 1. Hardware/scope applicability & target preconditions first if N/A (fail-closed on unexpected errors)
    pre_res: PreconditionResult | None = None
    if spec.precheck:
        rc_for_pre = {**(run_config or {}), "_current_precheck_test_id": spec.test_id}
        try:
            pre_res = spec.precheck(profile, inventory, rc_for_pre, env_report)
        except Exception as exc:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason=f"Preflight evaluation error ({type(exc).__name__}): {exc}",
                remediation="Inspect system configuration and mandatory telemetry; workload remains blocked safely.",
            )
        if not pre_res.ready and pre_res.execution_status in (ExecutionStatus.NOT_APPLICABLE, ExecutionStatus.SKIPPED):
            if pre_res.readiness_state is None:
                pre_res.readiness_state = TestReadinessState.NOT_APPLICABLE
            return pre_res

    # 2. Tool availability / version check
    tools = (env_report.tools or {}) if env_report else {}
    missing = [t for t in spec.required_tools if not tools.get(t) or tools[t].get("status") != "ready"]
    if missing:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.MISSING_DEPENDENCY,
            action_target="setup",
            reason=f"Missing/incompatible tool(s): {', '.join(missing)}",
            remediation="Install missing dependencies in Environment Setup.",
        )

    # 3. Validate duration config if duration-based
    if spec.supports_duration:
        try:
            resolve_test_duration(spec, profile, run_config)
        except Exception as exc:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                reason=str(exc),
                remediation="Adjust duration to a supported value.",
            )

    # 4. Thermal monitoring gate for stress tests (component-specific, no universal fallback)
    if spec.requires_thermal_monitoring:
        try:
            mon_ok, mon_msg = _thermal_monitoring_available(env_report, inventory, profile, run_config, spec)
        except Exception as exc:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.SAFETY_ABORT,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason=f"Thermal monitoring precheck error ({type(exc).__name__}): {exc}",
                remediation="Enable lm-sensors / hwmon / ipmitool / Redfish monitoring.",
            )
        if not mon_ok:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.SAFETY_ABORT,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason=mon_msg,
                remediation="Enable lm-sensors / hwmon / ipmitool / Redfish monitoring.",
            )

    # 5. Remaining precondition check (config / safety target)
    if pre_res is not None and not pre_res.ready:
        if pre_res.readiness_state is None:
            pre_res.readiness_state = pre_res.effective_readiness()
        return pre_res

    return PreconditionResult(
        ready=True,
        readiness_state=TestReadinessState.READY,
        warnings=list(pre_res.warnings) if pre_res else [],
        target_meta=dict(pre_res.target_meta) if pre_res else {},
    )
