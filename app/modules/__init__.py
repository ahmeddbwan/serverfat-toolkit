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


def _thermal_monitoring_available(env_report: EnvironmentReport, inventory: dict[str, Any]) -> bool:
    for chk in env_report.checks:
        if chk.key == "monitoring":
            return chk.status.value == "ready"
    temps = (inventory.get("power_cooling") or {}).get("temperatures") or []
    return bool(temps)


def resolve_test_readiness(
    spec: TestSpec,
    env_report: EnvironmentReport,
    inventory: dict[str, Any],
    profile: dict[str, Any],
    run_config: dict[str, Any],
) -> PreconditionResult:
    """Resolve 5-state test readiness (Ready / Missing Dependency / Requires Configuration / Blocked / Not Applicable)."""
    # 1. Hardware/scope applicability & target preconditions first if N/A
    pre_res: PreconditionResult | None = None
    if spec.precheck:
        pre_res = spec.precheck(profile, inventory, run_config, env_report)
        if not pre_res.ready and pre_res.execution_status == ExecutionStatus.NOT_APPLICABLE:
            if pre_res.readiness_state is None:
                pre_res.readiness_state = TestReadinessState.NOT_APPLICABLE
            return pre_res

    # 2. Tool availability / version check
    tools = env_report.tools or {}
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
        except ValueError as exc:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                reason=str(exc),
                remediation="Adjust duration to a supported value.",
            )

    # 4. Thermal monitoring gate for stress tests
    if spec.requires_thermal_monitoring:
        pol = (profile or {}).get("safety_policies") or {}
        require = bool(pol.get("require_thermal_monitoring", True))
        override = bool(pol.get("allow_reduced_monitoring_override", False))
        if require and not override and not _thermal_monitoring_available(env_report, inventory):
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.SAFETY_ABORT,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason="Required thermal monitoring unavailable (no hardware temperature sensors readable).",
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
