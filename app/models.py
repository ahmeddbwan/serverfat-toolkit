"""Core ServerFAT data models with strict execution/acceptance separation."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Callable


class ExecutionStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    SKIPPED = "skipped"
    NOT_EXECUTED = "not_executed"
    INTERRUPTED = "interrupted"
    ABORTED = "aborted"
    ERROR = "error"
    TIMED_OUT = "timed_out"
    NOT_APPLICABLE = "not_applicable"


class AcceptanceStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    REVIEW_REQUIRED = "review_required"
    NOT_EVALUATED = "not_evaluated"


class BlockerScope(str, Enum):
    GLOBAL = "global"
    MODULE = "module"
    TEST = "test"
    OPTIONAL = "optional"
    SAFETY_ABORT = "safety_abort"


class TestReadinessState(str, Enum):
    __test__ = False
    READY = "ready"
    MISSING_DEPENDENCY = "missing_dependency"
    REQUIRES_CONFIGURATION = "requires_configuration"
    BLOCKED = "blocked"
    NOT_APPLICABLE = "not_applicable"


class RunInterruptedError(RuntimeError):
    """Raised when an internal test workload is stopped early by the operator."""


class SafetyAbortError(RuntimeError):
    """Raised when an internal test workload aborts due to a safety threshold."""


class ReadinessStatus(str, Enum):
    READY = "ready"
    MISSING = "missing"
    INCOMPATIBLE = "incompatible"
    OPTIONAL = "optional"
    UNAVAILABLE = "unavailable"
    REQUIRES_USER_ACTION = "requires_user_action"


class Provenance(str, Enum):
    DETECTED = "detected"
    FIRMWARE = "firmware"
    OS = "os"
    INFERRED = "inferred"
    UNKNOWN = "unknown"
    PHYSICAL_VERIFICATION_REQUIRED = "physical_verification_required"


@dataclass
class ReadinessCheck:
    key: str
    name: str
    category: str
    status: ReadinessStatus
    detail: str = ""
    action: str = ""
    package: str | None = None
    version: str | None = None
    optional: bool = False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ReadinessCheck":
        d = dict(d)
        d["status"] = ReadinessStatus(d["status"])
        return cls(**d)


@dataclass
class EnvironmentReport:
    checked_at: str
    os_name: str
    os_version: str
    kernel: str
    arch: str
    is_root: bool
    environment_type: str       # bare_metal | vm | container | live_os
    virtualization: str         # none | vmware | kvm | docker | ...
    is_live_os: bool
    persistent_storage_ok: bool
    results_root: str
    results_mount_fstype: str
    limitations: list[str] = field(default_factory=list)
    checks: list[ReadinessCheck] = field(default_factory=list)
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    global_blockers: list[str] = field(default_factory=list)

    # ---- environment classification (SF-004) -------------------------------------------
    @property
    def is_physical(self) -> bool:
        return self.environment_type in ("bare_metal", "live_os") and (self.virtualization or "none") in ("none", "")

    @property
    def os_supported(self) -> bool:
        return (self.os_name == "ubuntu" and str(self.os_version).startswith("24.04") and self.arch == "x86_64")

    @property
    def execution_class(self) -> str:
        """bare_metal_supported | bare_metal_unsupported | virtual_software_validation | container_unsupported"""
        if self.environment_type == "container":
            return "container_unsupported"
        if self.is_physical:
            return "bare_metal_supported" if self.os_supported else "bare_metal_unsupported"
        return "virtual_software_validation"

    @property
    def qualification_scope(self) -> str:
        return {
            "bare_metal_supported": "bare_metal_software_validation",
            "bare_metal_unsupported": "unsupported_platform",
            "virtual_software_validation": "vm_software_validation",
            "container_unsupported": "container_automated_validation",
        }[self.execution_class]

    def to_dict(self) -> dict[str, Any]:
        return {
            "execution_class": self.execution_class,
            "qualification_scope": self.qualification_scope,
            "checked_at": self.checked_at,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "kernel": self.kernel,
            "arch": self.arch,
            "is_root": self.is_root,
            "environment_type": self.environment_type,
            "virtualization": self.virtualization,
            "is_live_os": self.is_live_os,
            "persistent_storage_ok": self.persistent_storage_ok,
            "results_root": self.results_root,
            "results_mount_fstype": self.results_mount_fstype,
            "limitations": list(self.limitations),
            "checks": [c.to_dict() for c in self.checks],
            "tools": dict(self.tools),
            "global_blockers": list(self.global_blockers),
        }


@dataclass
class PreconditionResult:
    ready: bool
    execution_status: ExecutionStatus = ExecutionStatus.PENDING
    blocker_scope: BlockerScope | None = None
    reason: str = ""
    remediation: str = ""
    warnings: list[str] = field(default_factory=list)
    target_meta: dict[str, Any] = field(default_factory=dict)
    readiness_state: TestReadinessState | None = None
    action_target: str = ""

    def effective_readiness(self) -> TestReadinessState:
        if self.readiness_state is not None:
            return self.readiness_state
        if self.ready:
            return TestReadinessState.READY
        if self.execution_status == ExecutionStatus.NOT_APPLICABLE:
            return TestReadinessState.NOT_APPLICABLE
        return TestReadinessState.BLOCKED


@dataclass
class CommandPlan:
    argv: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    timeout_s: int = 3600
    target: str = "system"
    parameters: dict[str, Any] = field(default_factory=dict)
    cleanup_paths: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    configured_duration: dict[str, Any] | None = None
    # If set, runs an internal Python callable instead of an external command
    internal_fn: Callable[..., dict[str, Any]] | None = None
    internal_kwargs: dict[str, Any] = field(default_factory=dict)
    # Immediately-before-execution revalidation (target identity, free memory, ...): returns (ok, reason)
    pre_exec_check: Callable[[], tuple[bool, str]] | None = None
    # Ownership-checked cleanup (only files this run created); returns list of leftovers
    cleanup_fn: Callable[[], Any] | None = None
    # Safety-monitoring components this workload stresses (cpu always): e.g. ("cpu", "dimm")
    components: tuple[str, ...] = ("cpu",)


@dataclass
class TestAttempt:
    __test__ = False
    attempt: int
    started_at: str
    ended_at: str | None = None
    duration_s: float = 0.0
    execution_status: ExecutionStatus = ExecutionStatus.PENDING
    exit_code: int | None = None
    command_argv: list[str] = field(default_factory=list)
    tool_versions: dict[str, str] = field(default_factory=dict)
    stdout_log: str = ""
    stderr_log: str = ""
    message: str = ""
    boot_id: str = ""
    configured_duration: dict[str, Any] | None = None
    duration_deviation_s: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["execution_status"] = self.execution_status.value
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TestAttempt":
        d = dict(d)
        d["execution_status"] = ExecutionStatus(d.get("execution_status", "pending"))
        allowed = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in d.items() if k in allowed})


@dataclass
class TestResult:
    __test__ = False
    test_id: str
    name: str
    category: str
    hardware_target: str = "system"
    execution_status: ExecutionStatus = ExecutionStatus.PENDING
    acceptance_status: AcceptanceStatus = AcceptanceStatus.NOT_EVALUATED
    acceptance_notes: list[str] = field(default_factory=list)
    blocker_scope: str | None = None
    blocker_reason: str = ""
    remediation: str = ""
    started_at: str | None = None
    ended_at: str | None = None
    duration_s: float = 0.0
    exit_code: int | None = None
    command_argv: list[str] = field(default_factory=list)
    tool_versions: dict[str, str] = field(default_factory=dict)
    parameters: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    evidence_files: list[str] = field(default_factory=list)
    attempts: list[TestAttempt] = field(default_factory=list)
    configured_duration: dict[str, Any] | None = None
    duration_deviation_s: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["execution_status"] = self.execution_status.value
        d["acceptance_status"] = self.acceptance_status.value
        d["attempts"] = [a.to_dict() for a in self.attempts]
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TestResult":
        d = dict(d)
        d["execution_status"] = ExecutionStatus(d.get("execution_status", "pending"))
        d["acceptance_status"] = AcceptanceStatus(d.get("acceptance_status", "not_evaluated"))
        d["attempts"] = [TestAttempt.from_dict(a) for a in d.get("attempts", [])]
        allowed = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in d.items() if k in allowed})


@dataclass
class TestSpec:
    __test__ = False
    test_id: str
    name: str
    category: str
    description: str
    required_tools: tuple[str, ...] = ()
    optional_tools: tuple[str, ...] = ()
    risk_level: str = "low"             # low | medium | high | assisted
    estimated_duration_s: int = 60
    requires_thermal_monitoring: bool = False
    is_destructive: bool = False
    is_assisted: bool = False
    supports_duration: bool = False
    default_duration_s: int = 60
    min_duration_s: int = 1
    max_duration_s: int = 86400
    duration_param_key: str | None = None
    duration_presets: tuple[tuple[str, int, str], ...] = ()
    native_control_label: str = ""
    precheck: Callable[..., PreconditionResult] | None = None
    build_plan: Callable[..., CommandPlan] | None = None
    parse_result: Callable[..., dict[str, Any]] | None = None
    evaluate_acceptance: Callable[..., tuple[AcceptanceStatus, list[str]]] | None = None
    cleanup: Callable[..., None] | None = None
    # Completion-based tests: callable(profile, inventory, run_config) -> {"low_s","high_s","basis",...}
    estimate_fn: Callable[..., dict[str, Any]] | None = None
    execution_mode: str = "isolated"    # readonly_parallel | isolated | coordinated

    def metadata_dict(self) -> dict[str, Any]:
        return {
            "test_id": self.test_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "required_tools": list(self.required_tools),
            "optional_tools": list(self.optional_tools),
            "risk_level": self.risk_level,
            "estimated_duration_s": self.estimated_duration_s,
            "requires_thermal_monitoring": self.requires_thermal_monitoring,
            "is_destructive": self.is_destructive,
            "is_assisted": self.is_assisted,
            "supports_duration": self.supports_duration,
            "default_duration_s": self.default_duration_s,
            "min_duration_s": self.min_duration_s,
            "max_duration_s": self.max_duration_s,
            "duration_param_key": self.duration_param_key,
            "native_control_label": self.native_control_label,
            "execution_mode": self.execution_mode,
        }


@dataclass
class HealthSnapshot:
    label: str
    collected_at: str
    boot_id: str
    hardware_fingerprint: str
    ecc_ce_total: int | None = None
    ecc_ue_total: int | None = None
    mce_count: int | None = None
    pcie_aer_counts: dict[str, dict[str, int]] = field(default_factory=dict)
    pcie_aer_fatal_total: int | None = None
    storage_io_errors_total: int | None = None
    thermal_throttle_events: int | None = None
    storage_health: dict[str, dict[str, Any]] = field(default_factory=dict)
    raid_state: dict[str, Any] = field(default_factory=dict)
    nic_counters: dict[str, dict[str, Any]] = field(default_factory=dict)
    sensors: dict[str, Any] = field(default_factory=dict)
    bmc_sel_count: int | None = None
    bmc_sel_critical: list[str] = field(default_factory=list)
    kernel_hw_errors: list[dict[str, Any]] = field(default_factory=list)
    error_monitoring_coverage: dict[str, Any] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if d.get("pcie_aer_fatal_total") is None and isinstance(self.pcie_aer_counts, dict) and self.pcie_aer_counts:
            vals = [
                int(v["aer_dev_fatal"])
                for v in self.pcie_aer_counts.values()
                if isinstance(v, dict) and isinstance(v.get("aer_dev_fatal"), int)
            ]
            if vals:
                d["pcie_aer_fatal_total"] = sum(vals)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HealthSnapshot":
        allowed = {f.name for f in cls.__dataclass_fields__.values()}
        return cls(**{k: v for k, v in d.items() if k in allowed})


@dataclass
class HealthDiff:
    baseline_label: str
    post_label: str
    compared_at: str
    new_ecc_ce: int | None = None
    new_ecc_ue: int | None = None
    new_mce: int | None = None
    new_pcie_aer_fatal: int | None = None
    new_pcie_aer_nonfatal: int | None = None
    new_pcie_aer_correctable: int | None = None
    new_thermal_throttle: int | None = None
    new_storage_errors: list[str] = field(default_factory=list)
    raid_degraded_changes: list[str] = field(default_factory=list)
    new_nic_errors: dict[str, dict[str, int]] = field(default_factory=dict)
    unexpected_link_failures: list[str] = field(default_factory=list)
    unexpected_reboot: bool = False
    hardware_config_changed: bool = False
    new_kernel_hw_errors: list[dict[str, Any]] = field(default_factory=list)
    new_bmc_sel_entries: int | None = None
    metric_status: dict[str, str] = field(default_factory=dict)
    storage_endurance_deltas: dict[str, dict[str, Any]] = field(default_factory=dict)
    fan_psu_changes: list[str] = field(default_factory=list)
    error_monitoring_coverage: dict[str, Any] = field(default_factory=dict)
    unavailable_metrics: list[str] = field(default_factory=list)
    critical_findings: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def has_critical_errors(self) -> bool:
        return bool(self.critical_findings)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["has_critical_errors"] = self.has_critical_errors
        return d


def default_human_approval() -> dict[str, str]:
    return {
        "status": "PENDING_HUMAN_REVIEW",
        "engineer": "",
        "notes": "",
        "timestamp": "",
    }


@dataclass
class RunState:
    run_id: str
    service_tag: str
    system_uuid: str
    hardware_fingerprint: str
    profile_name: str
    profile_sha256: str
    created_at: str
    updated_at: str
    boot_id: str
    status: str = "planned"                 # planned | running | completed | stopped | aborted | interrupted
    backend: str = "foreground"             # foreground | systemd | detached
    systemd_unit: str | None = None
    worker_pid: int | None = None
    current_test_id: str | None = None
    current_target: str | None = None
    current_test_started_at: str | None = None
    current_test_configured_duration_s: int | None = None
    profile_modified: bool = False
    profile_modifications: list[str] = field(default_factory=list)
    global_safety_abort: bool = False
    global_safety_reason: str = ""
    global_safety_abort_test_id: str | None = None
    selected_tests: list[str] = field(default_factory=list)
    run_config: dict[str, Any] = field(default_factory=dict)
    results: dict[str, TestResult] = field(default_factory=dict)
    baseline_health: dict[str, Any] | None = None
    post_health: dict[str, Any] | None = None
    health_diff: dict[str, Any] | None = None
    category_diffs: dict[str, dict[str, Any]] = field(default_factory=dict)
    external_evidence: list[dict[str, Any]] = field(default_factory=list)
    assisted_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    human_approval: dict[str, str] = field(default_factory=default_human_approval)
    safety_gate_report: dict[str, Any] = field(default_factory=dict)
    safety_warnings: list[dict[str, Any]] = field(default_factory=list)
    safety_incidents: list[dict[str, Any]] = field(default_factory=list)
    storage_write_budget: dict[str, Any] = field(default_factory=dict)
    installation_identity: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "service_tag": self.service_tag,
            "system_uuid": self.system_uuid,
            "hardware_fingerprint": self.hardware_fingerprint,
            "profile_name": self.profile_name,
            "profile_sha256": self.profile_sha256,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "boot_id": self.boot_id,
            "status": self.status,
            "backend": self.backend,
            "systemd_unit": self.systemd_unit,
            "worker_pid": self.worker_pid,
            "current_test_id": self.current_test_id,
            "current_target": self.current_target,
            "current_test_started_at": self.current_test_started_at,
            "current_test_configured_duration_s": self.current_test_configured_duration_s,
            "profile_modified": self.profile_modified,
            "profile_modifications": list(self.profile_modifications),
            "global_safety_abort": self.global_safety_abort,
            "global_safety_reason": self.global_safety_reason,
            "global_safety_abort_test_id": self.global_safety_abort_test_id,
            "selected_tests": list(self.selected_tests),
            "run_config": dict(self.run_config),
            "results": {k: v.to_dict() for k, v in self.results.items()},
            "baseline_health": self.baseline_health,
            "post_health": self.post_health,
            "health_diff": self.health_diff,
            "category_diffs": dict(self.category_diffs),
            "external_evidence": list(self.external_evidence),
            "assisted_records": dict(self.assisted_records),
            "human_approval": dict(self.human_approval),
            "safety_gate_report": dict(self.safety_gate_report),
            "safety_warnings": list(self.safety_warnings),
            "safety_incidents": list(self.safety_incidents),
            "storage_write_budget": dict(self.storage_write_budget),
            "installation_identity": dict(self.installation_identity),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunState":
        d = dict(d)
        raw_results = d.pop("results", {})
        results = {k: TestResult.from_dict(v) for k, v in raw_results.items()}
        d.setdefault("human_approval", default_human_approval())
        allowed = {f.name for f in cls.__dataclass_fields__.values()} - {"results"}
        return cls(results=results, **{k: v for k, v in d.items() if k in allowed})

