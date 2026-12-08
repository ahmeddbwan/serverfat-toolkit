"""Interactive Textual Terminal User Interface for ServerFAT."""
from __future__ import annotations

import asyncio
import copy
import datetime as _dt
from pathlib import Path
from typing import Any

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Input,
    Label,
    ListItem,
    ListView,
    RichLog,
    Select,
    SelectionList,
    Static,
)
from rich.markup import escape as rich_escape

from app import __version__, config
from app.adapters.parsers import collapse_backspaces, parse_memtester
from app.delivery import (
    UPLOAD_STATUS_LABELS,
    check_control_plane_connectivity,
    enroll_installation,
    get_enrollment_status,
    get_run_delivery_summary,
    list_queued_runs,
    mark_queue_entry,
    read_upload_receipt,
    sync_upload_queue,
    upload_run_via_enrollment,
)
from app.discovery.health import attach_external_evidence, collect_health_snapshot
from app.discovery.inventory import discover_hardware
from app.duration import (
    estimate_inspection_duration,
    format_duration_human,
    parse_duration_input,
    resolve_test_duration,
    validate_duration_for_test,
)
from app.execution.manager import (
    create_run_workspace,
    get_active_run,
    list_runs,
    prepare_resume,
    run_worker_sync,
    start_background_run,
    stop_run,
)
from app.models import BlockerScope, ExecutionStatus, PreconditionResult, RunState, TestReadinessState, TestSpec
from app.modules import (
    COMPONENT_CATEGORIES,
    REGISTRY,
    category_label,
    resolve_test_readiness,
    tests_for_category,
)
from app.modules.network import parse_multiport_pair
from app.preparation.readiness import assess_environment, install_supported_packages
from app.preparation.tools import extract_vendor_packages
from app.profiles import (
    DEFAULT_PROFILE,
    PROFILE_SCOPE_LABELS,
    is_storage_performance_excluded,
    list_profiles,
    load_profile,
)
from app.reporting.compare import compare_runs
from app.reporting.generator import export_run_archive, generate_reports
from app.safety.guards import calculate_safe_memory_bytes, validate_storage_target
from app.safety.storage_budget import resolve_target_write_budget
from app.util import (
    boot_id,
    fmt_duration,
    human_bytes,
    meminfo,
    parse_iso,
    read_json,
    read_text,
    redact,
    register_secret,
    which,
)

NAV_ITEMS: list[tuple[str, str]] = [
    ("overview", "1. System Overview"),
    ("setup", "2. Environment Setup"),
    ("inventory_health", "3. Inventory & Health"),
    ("components", "4. Component Testing"),
    ("stability", "5. System Stability"),
    ("redundancy", "6. Redundancy Testing"),
    ("inspection", "7. Full Inspection"),
    ("reports", "8. Results & Reports"),
]

_READINESS_BADGE: dict[TestReadinessState, str] = {
    TestReadinessState.READY: "[green]Ready[/green]",
    TestReadinessState.MISSING_DEPENDENCY: "[yellow]Missing Dependency[/yellow]",
    TestReadinessState.REQUIRES_CONFIGURATION: "[cyan]Requires Config[/cyan]",
    TestReadinessState.BLOCKED: "[red]Blocked[/red]",
    TestReadinessState.NOT_APPLICABLE: "[dim]Not Applicable[/dim]",
}

_UNIT_OPTIONS = [("Seconds", "seconds"), ("Minutes", "minutes"), ("Hours", "hours")]


def _fmt_val(v: Any, suffix: str = "", unavail: str = "Unavailable") -> str:
    if v is None or v == "":
        return unavail
    return f"{v}{suffix}"


def _shorten_path(p: str | Path | None, max_len: int = 46) -> str:
    if not p:
        return "-"
    s = str(p)
    if len(s) <= max_len:
        return s
    parts = Path(s).parts
    if len(parts) >= 3:
        tail = "/".join(parts[-2:])
        if len(tail) + 6 <= max_len:
            return f"{parts[0]}.../{tail}"
    return f"...{s[-(max_len - 3):]}"


class ConfirmModal(ModalScreen[bool]):
    """Compact confirmation modal."""

    def __init__(self, title: str, body: str):
        super().__init__()
        self.title_text = title
        self.body_text = body

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static(f"[b]{self.title_text}[/b]\n\n{self.body_text}")
            with Horizontal(classes="action-bar"):
                yield Button("Confirm", id="confirm-yes", variant="primary")
                yield Button("Cancel", id="confirm-no")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "confirm-yes")


class TextInputModal(ModalScreen[str | None]):
    """Single-line text input modal."""

    def __init__(self, title: str, placeholder: str = "", default: str = "", password: bool = False):
        super().__init__()
        self.title_text = title
        self.placeholder = placeholder
        self.default = default
        self.password = password

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static(f"[b]{self.title_text}[/b]")
            yield Input(value=self.default, placeholder=self.placeholder, password=self.password, id="modal-input")
            with Horizontal(classes="action-bar"):
                yield Button("OK", id="ok", variant="primary")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(self.query_one("#modal-input", Input).value if event.button.id == "ok" else None)


class BmcConfigModal(ModalScreen[dict[str, Any] | None]):
    """In-memory BMC / Dell iDRAC Redfish configuration (never stored on disk)."""

    def __init__(self, current: dict[str, Any] | None = None):
        super().__init__()
        self.current = current or {}

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static("[b]Optional BMC / Dell iDRAC Redfish Settings (in-memory only)[/b]")
            yield Input(value=str(self.current.get("host", "")), placeholder="https://203.0.113.10", id="bmc-host")
            yield Input(value=str(self.current.get("username", "root")), placeholder="Username", id="bmc-user")
            yield Input(value="", placeholder="Password (never logged or saved)", password=True, id="bmc-pass")
            yield Select(
                [("Verify TLS: Off (self-signed iDRAC)", "off"), ("Verify TLS: On (recommended)", "on")],
                value="on" if self.current.get("verify_tls") else "off",
                id="bmc-verify-tls",
            )
            yield Input(value=str(self.current.get("ca_bundle", "")), placeholder="Optional Redfish CA bundle PEM path", id="bmc-ca-bundle")
            with Horizontal(classes="action-bar"):
                yield Button("Connect & Verify", id="bmc-save", variant="primary")
                yield Button("Cancel", id="bmc-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "bmc-save":
            pw = self.query_one("#bmc-pass", Input).value
            if pw:
                register_secret(pw)
            ca_val = self.query_one("#bmc-ca-bundle", Input).value.strip()
            vtls = (str(self.query_one("#bmc-verify-tls", Select).value or "off") == "on") or bool(ca_val)
            self.dismiss({
                "host": self.query_one("#bmc-host", Input).value.strip(),
                "username": self.query_one("#bmc-user", Input).value.strip(),
                "password": pw,
                "verify_tls": vtls,
                "ca_bundle": ca_val,
            })
        else:
            self.dismiss(None)


class UploadReceiptModal(ModalScreen[None]):
    """Read-only modal displaying the local S3 upload receipt (zero credentials/URLs)."""

    def __init__(self, receipt: dict[str, Any]):
        super().__init__()
        self.receipt = receipt

    def compose(self) -> ComposeResult:
        r = self.receipt
        header = rich_escape(
            f"Run ID        : {r.get('run_id', '-')}\n"
            f"Service Tag   : {r.get('service_tag', '-')}\n"
            f"Installation  : {r.get('installation_id') or '-'}\n"
            f"Project ID    : {r.get('project_id') or '-'}\n"
            f"Destination   : s3://{r.get('bucket') or '-'}/{r.get('key_prefix') or ''} ({r.get('region') or '-'})\n"
            f"Delivery      : {r.get('delivery_status_label') or r.get('delivery_status', '-')}\n"
            f"Verification  : {r.get('remote_verification_status', '-')}\n"
            f"Transferred   : {human_bytes(r.get('transferred_bytes'))} / {human_bytes(r.get('total_bytes'))} "
            f"(Attempts: {r.get('attempt_count', 0)})\n"
            f"Started/Ended : {r.get('started_at') or '-'} -> {r.get('completed_at') or '-'}\n"
            f"Local Evidence: Preserved={r.get('local_evidence_preserved', True)} | "
            f"HW Status Independent={r.get('inspection_status_independent', True)}"
        )
        lines = [header]
        if r.get("remote_verification_note"):
            lines.append(f"Note: {rich_escape(redact(str(r['remote_verification_note'])))}")
        if r.get("last_error"):
            lines.append(f"[red]Last Error: {rich_escape(redact(str(r['last_error'])))}[/red]")
        objs = r.get("objects") or {}
        if objs:
            lines.append("\n[b]Uploaded / Tracked Objects:[/b]")
            for name, o in objs.items():
                sha_short = str(o.get("sha256_hex") or "")[:12]
                lines.append(rich_escape(
                    f"  - {name:20s} | {o.get('status', '-'):20s} | HTTP {o.get('http_status') or '-'} | "
                    f"{human_bytes(o.get('size_bytes'))} | sha256={sha_short}.. | {o.get('remote_verification_status', '-')}"
                ))
        with Vertical(classes="modal-card"):
            yield Static("[b]AWS S3 Upload Receipt[/b]")
            yield Static("\n".join(lines), id="receipt-body")
            with Horizontal(classes="action-bar"):
                yield Button("Close", id="receipt-close", variant="primary")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)


class EnrollWorkstationModal(ModalScreen[dict[str, str] | None]):
    """One-time workstation enrollment dialog (token is never persisted)."""

    def __init__(self, current_api_url: str = "", current_project: str = ""):
        super().__init__()
        self.current_api_url = current_api_url
        self.current_project = current_project

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static("[b]One-Time Workstation Enrollment[/b]")
            yield Static("Enter the ServerFAT Delivery API URL and administrator single-use token.")
            yield Input(value=self.current_api_url, placeholder="Delivery API URL (https://...)", id="enroll-api-url")
            yield Input(value="", placeholder="Single-use enrollment token (sf_enr_...)", password=True, id="enroll-token")
            yield Input(value="", placeholder="Workstation label (optional)", id="enroll-label")
            yield Input(value=self.current_project, placeholder="Default project ID (optional)", id="enroll-project")
            with Horizontal(classes="action-bar"):
                yield Button("Enroll", id="enroll-save", variant="primary")
                yield Button("Cancel", id="enroll-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "enroll-save":
            self.dismiss({
                "api_base_url": self.query_one("#enroll-api-url", Input).value.strip(),
                "token": self.query_one("#enroll-token", Input).value.strip(),
                "label": self.query_one("#enroll-label", Input).value.strip(),
                "project_id": self.query_one("#enroll-project", Input).value.strip(),
            })
        else:
            self.dismiss(None)


class DurationConfigModal(ModalScreen[dict[str, Any] | None]):
    """Validated custom duration modal (numeric input + seconds/minutes/hours + presets)."""

    def __init__(
        self,
        title: str,
        spec: TestSpec | None,
        current_value: float,
        current_unit: str,
        presets: tuple[tuple[str, int, str], ...],
    ):
        super().__init__()
        self.title_text = title
        self.spec = spec
        self.current_value = current_value
        self.current_unit = current_unit
        self.presets = presets

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-card"):
            yield Static(f"[b]{self.title_text}[/b]")
            if self.spec is not None:
                bounds = (
                    f"Allowed range: {format_duration_human(self.spec.min_duration_s)} to "
                    f"{format_duration_human(self.spec.max_duration_s)}"
                )
            else:
                bounds = "Applies to all selected duration-based tests."
            yield Static(bounds)
            if self.presets:
                with Horizontal(classes="action-bar"):
                    for idx, (lbl, _, _) in enumerate(self.presets):
                        yield Button(lbl, id=f"preset-{idx}", classes="preset-btn")
            val_txt = str(int(self.current_value)) if float(self.current_value).is_integer() else f"{self.current_value:g}"
            with Horizontal(classes="field-row"):
                yield Input(value=val_txt, placeholder="Duration value (> 0)", id="dur-value")
                yield Select(_UNIT_OPTIONS, value=self.current_unit, id="dur-unit")
            yield Static("", id="dur-error", classes="modal-error")
            with Horizontal(classes="action-bar"):
                yield Button("Apply Duration", id="dur-apply", variant="primary")
                yield Button("Cancel", id="dur-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "dur-cancel":
            self.dismiss(None)
            return
        if bid.startswith("preset-"):
            idx = int(bid.split("-", 1)[1])
            _, pval, punit = self.presets[idx]
            self.query_one("#dur-value", Input).value = str(pval)
            self.query_one("#dur-unit", Select).value = punit
            self.query_one("#dur-error", Static).update("")
            return
        if bid == "dur-apply":
            raw_val = self.query_one("#dur-value", Input).value
            unit = str(self.query_one("#dur-unit", Select).value or "seconds")
            if self.spec is not None:
                ok, msg, dspec = validate_duration_for_test(self.spec, raw_val, unit, source="custom_override")
            else:
                ok, msg, dspec = parse_duration_input(raw_val, unit, source="bulk_override")
            if not ok or dspec is None:
                self.query_one("#dur-error", Static).update(msg)
                return
            self.dismiss(dspec.to_dict())


class ExecutionPreviewModal(ModalScreen[bool]):
    """Concise execution preview before starting any inspection."""

    def __init__(self, preview: dict[str, Any]):
        super().__init__()
        self.preview = preview

    def compose(self) -> ComposeResult:
        p = self.preview
        with Vertical(classes="modal-card"):
            yield Static(f"[b]Execution Preview — {p['title']}[/b]")
            summary = (
                f"Profile        : {p['profile_label']}\n"
                f"InspectionScope: {p.get('inspection_scope_label', '-')}\n"
                f"Platform Scope : {p['scope_label']}\n"
                f"Selected Tests : {len(p['selected_ids'])}  "
                f"(Ready: {len(p['ready_rows'])} | Blocked/Not Ready: {len(p['blocked_rows'])})\n"
                f"Duration Plan  : {p['duration_summary']}\n"
                f"Workload Limits: {p.get('intensity_summary', '-')}\n"
                f"Memory Budget  : {p.get('memory_summary', '-')}\n"
                f"Storage Budget : {p.get('storage_budget_summary', '-')}\n"
                f"Monitoring     : {p['monitoring_summary']}\n"
                f"Targets        : {p['targets_summary']}\n"
                f"Evidence Path  : {_shorten_path(p['evidence_root'])}"
            )
            yield Static(summary, classes="info-box")
            if p["safety_warnings"]:
                yield Static("SAFETY / COVERAGE NOTES:\n• " + "\n• ".join(p["safety_warnings"]), classes="warn-banner")
            dt = DataTable(id="preview-table")
            yield dt
            dt.add_columns("Test Name", "Class", "Status", "Duration / Mode", "Reason")
            for row in p["ready_rows"] + p["blocked_rows"]:
                dt.add_row(*row)
            with Horizontal(classes="action-bar"):
                launch_lbl = (
                    "Approve & Launch"
                    if (p.get("needs_extended_approval") and len(p["ready_rows"]) == 0)
                    else f"Launch Ready Tests ({len(p['ready_rows'])})"
                )
                yield Button(
                    launch_lbl,
                    id="preview-launch",
                    variant="success",
                    disabled=(len(p["ready_rows"]) == 0 and not p.get("needs_extended_approval")),
                )
                yield Button("Back", id="preview-cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "preview-launch")


class ServerFATApp(App):
    """Main ServerFAT Textual application."""

    TITLE = f"ServerFAT v{__version__}"
    CSS_PATH = "styles.tcss"
    BINDINGS = [
        Binding("1", "nav_1", "Overview", show=False),
        Binding("2", "nav_2", "Setup", show=False),
        Binding("3", "nav_3", "Inventory", show=False),
        Binding("4", "nav_4", "Components", show=False),
        Binding("5", "nav_5", "Stability", show=False),
        Binding("6", "nav_6", "Redundancy", show=False),
        Binding("7", "nav_7", "Full Insp", show=False),
        Binding("8", "nav_8", "Reports", show=False),
        Binding("m", "show_monitor", "Monitor", show=True),
        Binding("r", "refresh_data", "Refresh", show=True),
        Binding("escape", "go_overview", "Overview", show=True),
        Binding("q", "back_or_quit", "Back/Quit", show=True),
    ]

    def __init__(
        self,
        initial_section: str = "overview",
        run_dir: Path | None = None,
        sync_execution: bool = False,
    ):
        super().__init__()
        self.current_section = initial_section
        self.active_inv_tab = "health"
        self.active_component_tab = "cpu"
        self.active_run_dir: Path | None = Path(run_dir) if run_dir else None
        self.sync_execution = sync_execution
        self._nav_lock = asyncio.Lock()
        self.selected_profile: str = DEFAULT_PROFILE
        self.bmc_cfg: dict[str, Any] | None = None
        self.run_config: dict[str, Any] = {
            "approved_storage_targets": [],
            "network_interface": None,
            "network_peer": None,
            "network_direction": "tx",
            "cpu_scope": "all",
            "fio_size_gb": 2,
            "test_durations": {},
        }
        self.inspection_selected: list[str] = []
        self.component_selected: dict[str, list[str]] = {}
        self.profile_baseline_tests: list[str] = []
        self.env_report = None
        self.inventory: dict[str, Any] = {}
        self.baseline_health = None
        self._monitor_mode = False
        self._monitor_log_mode = "auto"  # auto | worker | stderr
        self._syncing_nav = False
        self._ignore_highlight_key: str | None = None
        self._rendering = False

    def compose(self) -> ComposeResult:
        yield Static("ServerFAT initializing...", id="app-header")
        with Horizontal(id="main-layout"):
            with Vertical(id="nav-pane"):
                yield Static("Navigation", id="nav-title")
                yield ListView(
                    *[ListItem(Label(lbl), id=f"nav-{key}") for key, lbl in NAV_ITEMS],
                    id="nav-list",
                )
            with ScrollableContainer(id="content-pane"):
                yield Static("Discovering hardware and environment readiness...", id="loading-msg")
        yield Footer()

    async def on_mount(self) -> None:
        if self.sync_execution:
            self._reload_system_state()
        else:
            await asyncio.to_thread(self._reload_system_state)
        self._load_profile_selection(self.selected_profile, reset_durations=True)
        active = get_active_run()
        if active and not self.active_run_dir:
            self.active_run_dir = Path(active["run_dir"])
        await self.navigate_to(self.current_section, focus_content=False)
        self.query_one("#nav-list", ListView).focus()
        self.set_interval(1.5, self._poll_live_monitor)

    async def _reload_system_state_async(self) -> None:
        if self.sync_execution:
            self._reload_system_state()
        else:
            await asyncio.to_thread(self._reload_system_state)

    # ------------------------------------------------------------ System State
    def _reload_system_state(self) -> None:
        self.env_report = assess_environment(run_config=self.run_config, bmc_cfg=self.bmc_cfg)
        self.inventory = discover_hardware(bmc_cfg=self.bmc_cfg)
        self.baseline_health = collect_health_snapshot(self.inventory, label="live_view", bmc_cfg=self.bmc_cfg)
        self._update_header()

    def _current_profile_dict(self) -> dict[str, Any]:
        if self.selected_profile == "custom":
            prof, _, _ = load_profile("standard")
            prof = copy.deepcopy(prof)
            prof["name"] = "custom"
            prof["description"] = "Custom operator-selected inspection."
            return prof
        prof, _, _ = load_profile(self.selected_profile)
        return prof

    def _load_profile_selection(self, profile_name: str, reset_durations: bool = False) -> None:
        self.selected_profile = profile_name
        prof = self._current_profile_dict()
        if profile_name == "custom":
            if not self.inspection_selected:
                self.inspection_selected = list((prof.get("tests") or {}).get("mandatory") or [])
            self.profile_baseline_tests = list(self.inspection_selected)
        else:
            tests_cfg = prof.get("tests") or {}
            ordered = list(tests_cfg.get("mandatory") or [])
            for opt in tests_cfg.get("optional") or []:
                if opt not in ordered:
                    ordered.append(opt)
            self.profile_baseline_tests = ordered
            self.inspection_selected = list(ordered)
        if reset_durations:
            self.run_config["test_durations"] = {}
            self.run_config.pop("mem_alloc_pct", None)
            self.run_config.pop("mem_custom_mib", None)
        # Clear explicit override so selected profile's storage exclusion default takes effect
        self.run_config.pop("exclude_storage_performance", None)

    def _safe_readiness(self, spec: TestSpec, profile: dict[str, Any]) -> PreconditionResult:
        """Fail-closed readiness check ensuring an unexpected error blocks that test without crashing TUI."""
        try:
            return resolve_test_readiness(spec, self.env_report, self.inventory, profile, self.run_config)
        except Exception as exc:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="setup",
                reason=f"Preflight evaluation error ({type(exc).__name__}): {exc}",
                remediation="Inspect system telemetry and test configuration.",
            )

    def _profile_diff_notes(self) -> list[str]:
        if self.selected_profile == "custom":
            return ["Custom selection"]
        base = set(self.profile_baseline_tests)
        cur = set(self.inspection_selected)
        notes: list[str] = []
        added = sorted(cur - base)
        removed = sorted(base - cur)
        if added:
            notes.append(f"+{len(added)} added")
        if removed:
            notes.append(f"-{len(removed)} removed")
        dur_overrides = self.run_config.get("test_durations") or {}
        if dur_overrides:
            notes.append(f"{len(dur_overrides)} custom duration(s)")
        return notes

    def _compute_header_status(self) -> tuple[str, str, str]:
        env = self.env_report
        if not env:
            readiness_str = "[yellow]Unchecked[/yellow]"
        elif env.global_blockers:
            readiness_str = "[red]Blocked[/red]"
        else:
            core_missing = [c for c in env.checks if c.category == "tools" and not c.optional and c.status.value != "ready"]
            if not env.is_root:
                readiness_str = "[yellow]Limited (Non-Root)[/yellow]"
            elif core_missing:
                readiness_str = f"[yellow]Missing Core Tools ({len(core_missing)})[/yellow]"
            elif not env.persistent_storage_ok:
                readiness_str = "[yellow]Volatile Evidence Path[/yellow]"
            elif env.environment_type != "bare_metal":
                readiness_str = f"[yellow]Ready ({env.environment_type})[/yellow]"
            else:
                readiness_str = "[green]Ready[/green]"

        h = self.baseline_health
        if not h:
            health_str = "[dim]Not Collected[/dim]"
        else:
            crit = (h.ecc_ue_total or 0) > 0 or (h.mce_count or 0) > 0 or bool(h.bmc_sel_critical)
            if crit:
                health_str = "[red]Critical Errors[/red]"
            elif h.kernel_hw_errors or (h.ecc_ce_total or 0) > 0:
                health_str = f"[yellow]Warnings ({len(h.kernel_hw_errors)})[/yellow]"
            elif h.limitations and not (h.sensors.get("temperatures") or h.ecc_ue_total is not None):
                health_str = "[yellow]Partial (Limited Sensors)[/yellow]"
            else:
                health_str = "[green]Healthy (Baseline Verified)[/green]"

        active = get_active_run()
        if active:
            exec_str = f"[cyan]Running: {active.get('run_id')}[/cyan]"
        elif self.active_run_dir and (self.active_run_dir / "run-state.json").is_file():
            st = read_json(self.active_run_dir / "run-state.json", {})
            exec_str = f"{st.get('status', 'idle').upper()} ({st.get('run_id', '')})"
        else:
            exec_str = "Idle"
        return readiness_str, health_str, exec_str

    def _update_header(self) -> None:
        sys_id = self.inventory.get("system_identity") or {}
        mfg = sys_id.get("manufacturer") or "Unknown Mfg"
        model = sys_id.get("model") or "Unknown Model"
        stag = sys_id.get("service_tag") or "UNKNOWN"
        env_lbl = self.env_report.environment_type if self.env_report else "unknown"
        eclass = getattr(self.env_report, "execution_class", "unknown") if self.env_report else "unknown"
        scope_tag = {
            "bare_metal_supported": "BARE-METAL",
            "virtual_software_validation": "VM SW VALIDATION ONLY",
            "container_unsupported": "UNSUPPORTED (CONTAINER)",
            "bare_metal_unsupported": "UNSUPPORTED OS/ARCH",
        }.get(eclass, env_lbl)
        r_str, h_str, e_str = self._compute_header_status()
        txt = (
            f"[b]ServerFAT v{__version__}[/b]  |  {mfg} {model}  |  "
            f"Tag: [b]{stag}[/b]  |  {scope_tag}\n"
            f"Readiness: {r_str}  |  Health: {h_str}  |  Execution: {e_str}"
        )
        try:
            self.query_one("#app-header", Static).update(txt)
        except Exception:
            pass

    # -------------------------------------------------------------- Navigation
    async def navigate_to(self, section: str, *, subtab: str | None = None, focus_content: bool = False) -> None:
        async with self._nav_lock:
            self._monitor_mode = section == "monitor"
            if section != "monitor":
                self.current_section = section
            if section == "components" and subtab:
                self.active_component_tab = subtab
            if section == "inventory_health" and subtab:
                self.active_inv_tab = subtab

            # Synchronize sidebar highlight strictly with active screen
            nav_key = section if section != "monitor" else "overview"
            keys = [k for k, _ in NAV_ITEMS]
            if nav_key in keys:
                idx = keys.index(nav_key)
                lv = self.query_one("#nav-list", ListView)
                self._syncing_nav = True
                try:
                    if lv.index != idx:
                        self._ignore_highlight_key = nav_key
                        lv.index = idx
                    for i, child in enumerate(lv.children):
                        child.set_class(i == idx, "nav-active")
                finally:
                    self._syncing_nav = False

            self._update_header()
            if section == "monitor":
                await self._render_monitor()
            else:
                await self._render_section(section)
            try:
                pane = self.query_one("#content-pane", ScrollableContainer)
                pane.scroll_to(0, 0, animate=False)
                if focus_content:
                    focusables = [w for w in pane.query("Button, Select, Input, DataTable") if w.focusable]
                    if focusables:
                        focusables[0].focus()
            except Exception:
                pass

    async def on_list_view_highlighted(self, event: ListView.Highlighted) -> None:
        if self._syncing_nav or event.list_view.id != "nav-list" or not event.item or not event.item.id:
            return
        key = event.item.id.replace("nav-", "", 1)
        if key == self._ignore_highlight_key:
            self._ignore_highlight_key = None
            return
        if key != self.current_section or self._monitor_mode:
            await self.navigate_to(key, focus_content=False)

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id == "nav-list" and event.item and event.item.id:
            key = event.item.id.replace("nav-", "", 1)
            await self.navigate_to(key, focus_content=True)

    async def action_nav_1(self) -> None: await self.navigate_to("overview")
    async def action_nav_2(self) -> None: await self.navigate_to("setup")
    async def action_nav_3(self) -> None: await self.navigate_to("inventory_health")
    async def action_nav_4(self) -> None: await self.navigate_to("components")
    async def action_nav_5(self) -> None: await self.navigate_to("stability")
    async def action_nav_6(self) -> None: await self.navigate_to("redundancy")
    async def action_nav_7(self) -> None: await self.navigate_to("inspection")
    async def action_nav_8(self) -> None: await self.navigate_to("reports")

    async def action_go_overview(self) -> None:
        await self.navigate_to("overview")

    async def action_back_or_quit(self) -> None:
        if self._monitor_mode or self.current_section != "overview":
            await self.navigate_to("overview")
        else:
            self.exit()

    async def action_refresh_data(self) -> None:
        await self._reload_system_state_async()
        await self.navigate_to("monitor" if self._monitor_mode else self.current_section)
        self.notify("Hardware discovery and readiness refreshed.")

    async def action_show_monitor(self) -> None:
        if not self.active_run_dir:
            runs = list_runs()
            if runs:
                self.active_run_dir = Path(runs[0]["run_dir"])
        await self.navigate_to("monitor")

    async def _clear_content(self) -> ScrollableContainer:
        pane = self.query_one("#content-pane", ScrollableContainer)
        await pane.remove_children()
        return pane

    async def _render_section(self, section: str) -> None:
        self._rendering = True
        try:
            if section == "overview":
                await self._render_overview()
            elif section == "setup":
                await self._render_setup()
            elif section == "inventory_health":
                await self._render_inventory_health()
            elif section == "components":
                await self._render_components()
            elif section == "stability":
                await self._render_stability()
            elif section == "redundancy":
                await self._render_redundancy()
            elif section == "inspection":
                await self._render_inspection()
            elif section == "reports":
                await self._render_reports()
        finally:
            self._rendering = False

    # ------------------------------------------------------------- 1. Overview
    async def _render_overview(self) -> None:
        pane = await self._clear_content()
        inv = self.inventory
        sys_id = inv.get("system_identity") or {}
        cpu = inv.get("cpu") or {}
        mem = inv.get("memory") or {}
        st = inv.get("storage") or {}
        net = inv.get("network") or {}
        env = self.env_report

        await pane.mount(Static("1. System Overview", classes="section-title"))
        h = self.baseline_health
        if h and ((h.ecc_ue_total or 0) > 0 or (h.mce_count or 0) > 0 or bool(h.bmc_sel_critical)):
            await pane.mount(Static(
                f"CRITICAL HARDWARE HEALTH ALERT: ECC_UE={_fmt_val(h.ecc_ue_total)} | "
                f"MCE={_fmt_val(h.mce_count)} | SEL_CRIT={len(h.bmc_sel_critical or [])}",
                classes="crit-banner",
            ))
        if env and env.global_blockers:
            await pane.mount(Static("BLOCKERS: " + "; ".join(env.global_blockers), classes="crit-banner"))
        if env and env.environment_type != "bare_metal":
            await pane.mount(Static(
                f"SOFTWARE VALIDATION / NON-QUALIFICATION SCOPE ({env.execution_class}, virt={env.virtualization}): "
                + " ".join(env.limitations),
                classes="warn-banner",
            ))

        ready_tools = sum(1 for t in (env.tools or {}).values() if t.get("status") == "ready") if env else 0
        total_tools = len(env.tools) if env else 0
        active = get_active_run()
        runs = list_runs()
        latest = runs[0] if runs else None

        txt = (
            f"Server       : {sys_id.get('manufacturer') or 'Unknown'} {sys_id.get('model') or ''} "
            f"(Tag: {sys_id.get('service_tag') or 'Unknown'})\n"
            f"CPU          : {cpu.get('model_name') or 'Unknown'} | {cpu.get('sockets') or '?'} socket(s), "
            f"{cpu.get('physical_cores') or '?'} cores / {cpu.get('logical_cpus') or '?'} threads\n"
            f"Memory       : {human_bytes(mem.get('total_installed_bytes'))} "
            f"(DIMMs: {mem.get('dimm_slots_populated') or '?'}/{mem.get('dimm_slots_total') or '?'}, ECC: {mem.get('ecc_capability')})\n"
            f"Storage      : Controllers={len(st.get('controllers', []))} VDs={len(st.get('virtual_disks', []))} "
            f"PDs={len(st.get('physical_disks', []))} OS Disks={len(st.get('os_disks', []))}\n"
            f"Network      : {len(net.get('physical_ports', []))} physical port(s) | "
            f"Protected Mgmt={', '.join(net.get('management_interfaces', [])) or 'none'}\n"
            f"Tools        : {ready_tools}/{total_tools} ready | Persistent Storage: "
            f"{'OK' if (env and env.persistent_storage_ok) else 'Volatile/Action Required'}\n"
            f"Run Status   : {'ACTIVE ' + active['run_id'] if active else ('Latest ' + latest['run_id'] + ' [' + str(latest['status']) + ']' if latest else 'Idle')}\n"
            f"Evidence Dir : {_shorten_path(config.results_root())}"
        )
        await pane.mount(Static(txt, classes="info-box"))

        await pane.mount(Horizontal(
            Button("Environment Setup", id="btn-go-setup", variant="primary"),
            Button("Full Inspection", id="btn-go-insp", variant="success"),
            Button("Component Testing", id="btn-go-comp"),
            classes="action-bar",
        ))
        await pane.mount(Horizontal(
            Button("Live Monitor", id="btn-go-mon"),
            Button("Results & Reports", id="btn-go-rep"),
            Button("Full Evidence Path", id="btn-show-full-path"),
            classes="action-bar",
        ))

    # ------------------------------------------------------- 2. Env Setup
    async def _render_setup(self) -> None:
        pane = await self._clear_content()
        await pane.mount(Static("2. Environment Setup & Dependency Readiness", classes="section-title"))
        env = self.env_report

        await pane.mount(Horizontal(
            Button("Install Supported Tools", id="btn-install-deps", variant="primary"),
            Button("Scan Vendor Packages", id="btn-scan-vendor"),
            classes="action-bar",
        ))
        await pane.mount(Horizontal(
            Button("Set Evidence Path", id="btn-set-evidence"),
            Button("Configure BMC/Redfish", id="btn-cfg-bmc"),
            *(
                [Button(
                    "Disable VM Validation" if self.run_config.get("software_validation_mode") else "Enable VM Validation",
                    id="btn-toggle-vm-val",
                )]
                if env and getattr(env, "execution_class", "") == "virtual_software_validation"
                else []
            ),
            classes="action-bar",
        ))

        tbl = DataTable(id="prep-table")
        await pane.mount(tbl)
        tbl.add_columns("Check", "Category", "Status", "Detail", "Required Action")
        if env:
            for c in env.checks:
                tbl.add_row(c.name, c.category, c.status.value.upper(), c.detail[:68], c.action[:52])
        await pane.mount(RichLog(id="log-box", highlight=False, markup=False))

    # ---------------------------------------------- 3. Inventory & Health
    async def _render_inventory_health(self) -> None:
        pane = await self._clear_content()
        await pane.mount(Static("3. Hardware Inventory & Health", classes="section-title"))
        await pane.mount(Horizontal(
            *[
                Button(lbl, id=f"invtab-{key}", classes="tab-active" if self.active_inv_tab == key else "")
                for key, lbl in (
                    ("health", "Health Baseline"),
                    ("cpu_mem", "CPU & Memory"),
                    ("storage", "Storage"),
                    ("net_pcie", "Network & PCIe"),
                    ("power", "Power & Cooling"),
                )
            ],
            classes="subtab-bar",
        ))

        inv = self.inventory
        if self.active_inv_tab == "health":
            h = self.baseline_health
            if h:
                await pane.mount(Static(
                    f"Snapshot: {h.label} @ {h.collected_at} | Boot ID: {h.boot_id[:12]}...\n"
                    f"ECC CE/UE: {_fmt_val(h.ecc_ce_total)} / {_fmt_val(h.ecc_ue_total)} | "
                    f"MCE: {_fmt_val(h.mce_count)} | "
                    f"Thermal Throttles: {_fmt_val(h.thermal_throttle_events)} | BMC SEL: {_fmt_val(h.bmc_sel_count)}\n"
                    f"Limitations: {'; '.join(h.limitations) or 'None'}",
                    classes="info-box",
                ))
                dt = DataTable()
                await pane.mount(dt)
                dt.add_columns("Category", "Observed Kernel Hardware Log")
                for err in h.kernel_hw_errors[:30]:
                    dt.add_row(str(err.get("category")), str(err.get("line"))[:105])
            await pane.mount(Horizontal(
                Button("Refresh Baseline", id="btn-refresh-health", variant="primary"),
                classes="action-bar",
            ))

        elif self.active_inv_tab == "cpu_mem":
            cpu = inv.get("cpu") or {}
            mem = inv.get("memory") or {}
            await pane.mount(Static(
                f"CPU: {cpu.get('model_name') or 'Unknown'} | Sockets={cpu.get('sockets')} "
                f"Cores={cpu.get('physical_cores')} Threads={cpu.get('logical_cpus')} | NUMA={cpu.get('numa_node_count')}\n"
                f"Memory: {human_bytes(mem.get('total_installed_bytes'))} | ECC={mem.get('ecc_capability')}",
                classes="info-box",
            ))
            dt = DataTable()
            await pane.mount(dt)
            dt.add_columns("Slot", "Size", "Type", "Manufacturer", "Part", "Rated MT/s", "Configured MT/s")
            for d in mem.get("dimms", [])[:32]:
                dt.add_row(
                    str(d.get("locator") or "-"),
                    f"{d.get('size_mb')} MiB" if d.get("size_mb") else "Empty",
                    str(d.get("type") or "-"), str(d.get("manufacturer") or "-"),
                    str(d.get("part_number") or "-"), str(d.get("rated_speed_mts") or "-"),
                    str(d.get("configured_speed_mts") or "-"),
                )

        elif self.active_inv_tab == "storage":
            st = inv.get("storage") or {}
            pd_audit = st.get("physical_disk_audit") or {}
            ctrls = pd_audit.get("controllers") or st.get("controllers") or []
            pds = pd_audit.get("physical_disks") or []
            vds = st.get("virtual_disks") or []
            if ctrls:
                ctrl_lines = []
                for c in ctrls:
                    cv = c.get("cachevault_status") or ((c.get("bbu_cachevault") or {}).get("health")) or "N/A"
                    ctrl_lines.append(
                        f"PERC c{c.get('controller_id')}: {c.get('model')} | FW={c.get('firmware_version') or '-'} "
                        f"Driver={c.get('driver_name') or '-'} {c.get('driver_version') or ''} | Health={c.get('overall_status')} | "
                        f"PDs={c.get('physical_drives_count', len(pds))} VDs={c.get('virtual_drives_count', len(vds))} | CacheVault/BBU={cv}"
                    )
                await pane.mount(Static("\n".join(ctrl_lines), classes="info-box", markup=False))

            await pane.mount(Static(
                f"Physical Disk Usage & Health ({len(pds)} physical disk(s), {len(vds)} Virtual Disk(s))",
                classes="sub-title",
            ))
            dt_pd = DataTable(id="storage-pd-table", cursor_type="row")
            await pane.mount(dt_pd)
            dt_pd.add_columns(
                "Bay", "Model", "Serial Number", "Capacity", "Media Type",
                "Physical Disk State", "Power-On Hours", "Operating Days", "Power Cycle Count",
                "Percentage Used", "Remaining Endurance", "Media Errors", "Predictive Failure",
                "Temperature", "Health Status",
            )
            for idx, d in enumerate(pds):
                uc = d.get("usage_counters") or {}
                hi = d.get("health_indicators") or {}
                poh = uc.get("power_on_hours") or {}
                pc = uc.get("power_cycle_count") or {}
                pu = uc.get("percentage_used") or {}
                rem = uc.get("remaining_ssd_endurance_pct") or {}
                me = hi.get("media_error_count") or {}
                pf = hi.get("predictive_failure_status") or {}
                tc = hi.get("current_temperature_c") or {}

                def _c(env_c: dict[str, Any], fmt: str = "") -> str:
                    cst = env_c.get("status", "NOT_AVAILABLE")
                    if cst == "AVAILABLE":
                        v = env_c.get("value")
                        if isinstance(v, bool):
                            return "YES" if v else "No"
                        return f"{v}{fmt}"
                    return str(cst)

                poh_txt = f"{poh['value']}h" if poh.get("status") == "AVAILABLE" else str(poh.get("status") or "NOT_AVAILABLE")
                days_txt = f"{d['operating_days']}d" if d.get("operating_days") is not None else str(poh.get("status") or "NOT_AVAILABLE")
                dt_pd.add_row(
                    str(d.get("eid_slt") or d.get("bay") or d.get("os_device") or "-"),
                    str(d.get("model") or "Unknown")[:26],
                    str(d.get("serial_number") or "Unknown")[:20],
                    str(d.get("capacity_display") or "-"),
                    str(d.get("media_type") or "-"),
                    str(d.get("physical_disk_state") or "-"),
                    poh_txt,
                    days_txt,
                    _c(pc),
                    _c(pu, "%"),
                    _c(rem, "%"),
                    _c(me),
                    _c(pf),
                    _c(tc, "C"),
                    str(d.get("overall_health_status") or "Unknown"),
                    key=str(idx),
                )
            await pane.mount(Static(
                self._format_selected_pd_detail(pds[0] if pds else None),
                id="storage-pd-detail",
                classes="info-box",
                markup=False,
            ))

            dt = DataTable()
            await pane.mount(dt)
            dt.add_columns("Device/ID", "Kind", "Model", "Size", "Bus/RAID", "System Protected")
            sys_disks = set(st.get("system_disks") or [])
            for v in vds:
                dt.add_row(str(v.get("dg_vd") or "-"), "Virtual Disk", str(v.get("raid_level") or "-"),
                           str(v.get("size") or "-"), str(v.get("os_device") or "-"), str(v.get("state") or "-"))
            for d in st.get("os_disks", []):
                dt.add_row(str(d.get("name")), "OS Disk", str(d.get("model") or "-"),
                           human_bytes(d.get("size_bytes")), str(d.get("tran") or "-"),
                           "PROTECTED" if d.get("name") in sys_disks else "Data")

        elif self.active_inv_tab == "net_pcie":
            dt = DataTable()
            await pane.mount(dt)
            dt.add_columns("Interface", "PCI", "MAC", "Driver", "Speed", "Link", "MTU", "Mgmt")
            for p in (inv.get("network") or {}).get("physical_ports", []):
                dt.add_row(str(p.get("ifname")), str(p.get("pci_address") or "-"),
                           str(p.get("permanent_mac") or "-"), str(p.get("driver") or "-"),
                           str(p.get("speed") or "-"), str(p.get("operstate") or "-"),
                           str(p.get("mtu") or "-"), "Protected" if p.get("is_management") else "Test Eligible")
            dt_p = DataTable()
            await pane.mount(dt_p)
            dt_p.add_columns("PCIe BDF", "Device", "Max Cap", "Negotiated", "Slot")
            for p in (inv.get("pcie") or {}).get("pcie_devices", [])[:25]:
                dt_p.add_row(
                    str(p.get("bdf")), str(p.get("name"))[:42],
                    f"{p.get('max_link_speed')} {p.get('max_link_width')}",
                    f"{p.get('cur_link_speed')} {p.get('cur_link_width')}",
                    str(p.get("physical_slot") or "Unknown"),
                )

        elif self.active_inv_tab == "power":
            pc = inv.get("power_cooling") or {}
            await pane.mount(Static(
                f"PSUs: {len(pc.get('psus', []))} | Fans: {len(pc.get('fans', []))} | "
                f"Temp Sensors: {len(pc.get('temperatures', []))} | Power: {_fmt_val(pc.get('power_watts'), ' W')}",
                classes="info-box",
            ))
            dt = DataTable()
            await pane.mount(dt)
            dt.add_columns("Sensor", "Reading", "Max", "Crit")
            for t in pc.get("temperatures", [])[:20]:
                dt.add_row(str(t.get("label")), _fmt_val(t.get("temp_c"), " C"), _fmt_val(t.get("max_c"), " C", "-"), _fmt_val(t.get("crit_c"), " C", "-"))

    # --------------------------------------------------- 4. Component Testing
    async def _render_components(self) -> None:
        self._rendering = True
        try:
            pane = await self._clear_content()
            await pane.mount(Static("4. Component Testing", classes="section-title"))
            await pane.mount(Horizontal(
                *[
                    Button(lbl, id=f"comptab-{key}", classes="tab-active" if self.active_component_tab == key else "")
                    for key, lbl in COMPONENT_CATEGORIES
                ],
                classes="subtab-bar",
            ))

            cat = self.active_component_tab
            prof = self._current_profile_dict()

            # Context-specific hardware target & native controls (ONLY relevant fields!)
            if cat == "cpu":
                numa_opts = [("All Sockets", "all")] + [
                    (f"Socket / NUMA {n}", f"socket:{n}")
                    for n in sorted(((self.inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
                ]
                await pane.mount(Horizontal(
                    Select(numa_opts, value=self.run_config.get("cpu_scope", "all"), id="sel-cpu-scope"),
                    classes="field-row",
                ))
            elif cat == "memory":
                custom_mib = self.run_config.get("mem_custom_mib")
                numa_nodes = sorted(((self.inventory.get("cpu") or {}).get("numa_nodes") or {}).keys())
                numa_opts = [("NUMA: Auto", "auto")] + [(f"NUMA Node {n}", str(n)) for n in numa_nodes]
                if len(numa_nodes) >= 2 and which("numactl"):
                    numa_opts.append(("NUMA-Parallel", "parallel"))
                prof_params = (prof.get("tests") or {}).get("parameters") or {}
                use_numa_par = (
                    self.run_config.get("mem_numa_parallel")
                    if self.run_config.get("mem_numa_parallel") is not None
                    else bool(prof_params.get("mem_numa_parallel", False))
                )
                cur_numa = "parallel" if use_numa_par else str(self.run_config.get("mem_numa_node") or "auto")
                if cur_numa not in {v for _, v in numa_opts}:
                    cur_numa = "auto"
                raw_pct = self.run_config.get("mem_alloc_pct")
                if raw_pct is None:
                    raw_pct = prof_params.get("mem_alloc_pct")
                try:
                    cur_pct = f"{float(raw_pct if raw_pct is not None else 0.50):.2f}"
                except (TypeError, ValueError):
                    cur_pct = "0.50"
                pct_opts = [
                    ("Safe Auto: 25%", "0.25"),
                    ("Safe Auto: 50%", "0.50"),
                    ("Safe Auto: 65%", "0.65"),
                    ("Safe Auto: 75%", "0.75"),
                    ("Safe Auto: 80%", "0.80"),
                ]
                if cur_pct not in {v for _, v in pct_opts}:
                    cur_pct = "0.50"
                cur_passes = str(self.run_config.get("memtester_passes", "1"))
                if cur_passes not in ("1", "2", "4"):
                    cur_passes = "1"
                await pane.mount(Static(
                    f"Memory Mode: {'Custom ' + str(custom_mib) + ' MiB' if custom_mib else 'Safe Auto (' + str(int(float(cur_pct) * 100)) + '% Avail)'} | "
                    f"Passes={cur_passes} | NUMA={cur_numa}",
                    classes="info-box",
                ))
                await pane.mount(Horizontal(
                    Select(pct_opts, value=cur_pct, id="sel-mem-pct"),
                    Select([("Passes: 1", "1"), ("Passes: 2", "2"), ("Passes: 4", "4")], value=cur_passes, id="sel-mem-passes"),
                    Select(numa_opts, value=cur_numa, id="sel-mem-numa"),
                    Button("Custom MiB/GiB", id="btn-mem-custom"),
                    classes="field-row",
                ))
            elif cat == "storage":
                st_excl, st_excl_reason = is_storage_performance_excluded(prof, self.run_config)
                approved = self.run_config.get("approved_storage_targets") or []
                wb_approved = bool(self.run_config.get("approve_storage_writes"))
                wb_gb = self.run_config.get("storage_write_budget_gb") or ((self._current_profile_dict().get("safety_policies") or {}).get("storage_write_budget_gb"))
                if st_excl:
                    await pane.mount(Static(
                        f"STORAGE PERFORMANCE EXCLUDED: {st_excl_reason} "
                        "Read-only Physical Disk Inventory & Health Verification remains active.",
                        classes="warn-banner",
                        markup=False,
                    ))
                else:
                    await pane.mount(Static(
                        f"Approved Non-OS Target: {approved[0] if approved else 'None configured (required for fio benchmarks)'} | "
                        f"Write Approval: {'APPROVED' if wb_approved else 'REQUIRED'} "
                        f"(Budget: {wb_gb if wb_gb is not None else 'Policy Pending'} GiB)",
                        classes="info-box",
                    ))
                st_controls: list[Any] = [
                    Button(
                        "Re-Enable Storage Perf/Stress" if st_excl else "Exclude Storage Perf/Stress (Unconfigured Disks)",
                        id="btn-toggle-exclude-storage-perf",
                        variant="warning" if not st_excl else "primary",
                    ),
                    Select(
                        [("Dataset: 1 GiB", "1"), ("Dataset: 2 GiB", "2"), ("Dataset: 4 GiB", "4"), ("Dataset: 8 GiB", "8")],
                        value=str(self.run_config.get("fio_size_gb", 2)),
                        id="sel-fio-size",
                        disabled=st_excl,
                    ),
                ]
                if not st_excl:
                    st_controls.extend([
                        Button("Approve Storage Directory", id="btn-open-storage-modal", variant="primary"),
                        Button("Approve Write Budget", id="btn-approve-storage-writes"),
                    ])
                await pane.mount(Horizontal(*st_controls, classes="field-row"))
            elif cat == "network":
                ports = [(f"{p['ifname']} ({'MGMT-PROTECTED' if p.get('is_management') else p.get('speed') or p.get('operstate')})",
                          p["ifname"]) for p in (self.inventory.get("network") or {}).get("physical_ports", [])]
                net_widgets: list[Any] = []
                if ports:
                    cur_if = self.run_config.get("network_interface")
                    if not cur_if:
                        non_mgmt = [p["ifname"] for p in (self.inventory.get("network") or {}).get("physical_ports", []) if not p.get("is_management")]
                        cur_if = non_mgmt[0] if non_mgmt else ports[0][1]
                        self.run_config["network_interface"] = cur_if
                    net_widgets.append(Select(ports, value=cur_if, id="sel-net-iface"))
                cur_mp = ", ".join(
                    f"{p['ifname']}:{p['bind_ip']}:{p['peer']}:{p.get('port', 5201)}"
                    for p in (self.run_config.get("multiport_targets") or [])
                    if isinstance(p, dict) and p.get("ifname") and p.get("peer")
                )
                net_widgets.extend([
                    Select([("Direction: TX", "tx"), ("Direction: RX (-R)", "rx"), ("Bidirectional", "bidir")],
                           value=str(self.run_config.get("network_direction", "tx")), id="sel-net-dir"),
                    Input(value=str(self.run_config.get("network_peer") or ""), placeholder="Peer IP (e.g. 198.51.100.2)", id="in-net-peer"),
                    Input(value=cur_mp, placeholder="Multi-port: iface:src:peer[:port], ...", id="in-net-multiport"),
                    Button("Save Network Target", id="btn-save-net", variant="primary"),
                ])
                await pane.mount(Horizontal(*net_widgets, classes="field-row"))

            specs = tests_for_category(cat)
            if cat not in self.component_selected:
                self.component_selected[cat] = [
                    s.test_id for s in specs
                    if self._safe_readiness(s, prof).ready
                ]
            selected_set = set(self.component_selected[cat])

            dt = DataTable(id="comp-table", cursor_type="row")
            await pane.mount(dt)
            dt.add_columns("Sel", "Test Name", "Readiness", "Duration / Mode", "Blocking Reason")
            for s in specs:
                pre = self._safe_readiness(s, prof)
                rstate = pre.effective_readiness()
                dur_txt = self._format_test_duration_cell(s, prof)
                dt.add_row(
                    "[x]" if s.test_id in selected_set else "[ ]",
                    s.name,
                    _READINESS_BADGE[rstate],
                    dur_txt,
                    pre.reason[:55] if not pre.ready else "-",
                    key=s.test_id,
                )

            await pane.mount(Horizontal(
                Button("Toggle Selected", id="btn-comp-toggle"),
                Button("Edit Duration", id="btn-comp-dur"),
                Button("Set Bulk Duration", id="btn-comp-bulk-dur"),
                classes="action-bar",
            ))
            await pane.mount(Horizontal(
                Button("Fix Dependency / Config", id="btn-comp-fix"),
                Button("Preview & Launch", id="btn-comp-preview", variant="success"),
                classes="action-bar",
            ))
        finally:
            self._rendering = False

    # ---------------------------------------------------- 5. System Stability
    async def _render_stability(self) -> None:
        pane = await self._clear_content()
        await pane.mount(Static("5. System Stability & Combined Burn-in", classes="section-title"))
        spec = REGISTRY["system_burnin"]
        prof = self._current_profile_dict()
        pre = self._safe_readiness(spec, prof)
        try:
            dspec = resolve_test_duration(spec, prof, self.run_config)
            dur_lbl = dspec.display() if dspec else "-"
        except Exception as exc:
            dur_lbl = f"Invalid ({exc})"

        st_excl, st_excl_reason = is_storage_performance_excluded(prof, self.run_config)
        approved = self.run_config.get("approved_storage_targets") or []
        peer = self.run_config.get("network_peer")
        reduced = st_excl or not (approved and peer)
        st_sub = (
            f"Excluded from approved scope ({st_excl_reason})" if st_excl
            else ("Included (" + approved[0] + ")" if approved else "Excluded (no approved dir)")
        )
        cov_txt = (
            f"Burn-in Duration : {dur_lbl}\n"
            f"Readiness        : {_READINESS_BADGE[pre.effective_readiness()]} {('— ' + pre.reason) if pre.reason else ''}\n"
            f"Subsystems       : CPU=Included | Memory=Included | "
            f"Storage={st_sub} | "
            f"Network={'Included (' + str(peer) + ')' if peer else 'Excluded (no peer)'}"
        )
        await pane.mount(Static(cov_txt, classes="info-box"))
        if reduced:
            await pane.mount(Static(
                "REDUCED-SCOPE WARNING: Storage and/or Network targets are not configured. "
                "Report will record reduced-scope burn-in rather than full-system validation.",
                classes="warn-banner",
            ))
        await pane.mount(Horizontal(
            Button("Configure Burn-in Duration", id="btn-burnin-dur", variant="primary"),
            Button("Approve Storage", id="btn-open-storage-modal"),
            Button("Preview & Launch Burn-in", id="btn-burnin-preview", variant="success"),
            classes="action-bar",
        ))

    # -------------------------------------------------- 6. Redundancy Testing
    async def _render_redundancy(self) -> None:
        self._rendering = True
        try:
            pane = await self._clear_content()
            await pane.mount(Static("6. Assisted Redundancy & Failover Testing", classes="section-title"))
            await pane.mount(Static(
                "Guided technician checks never disconnect power or pull drives automatically. Confirm physical action and record observation.",
                classes="warn-banner",
            ))
            specs = tests_for_category("redundancy")
            await pane.mount(SelectionList(*[(f"{s.name} — {s.description[:58]}", s.test_id, False) for s in specs],
                                           id="assisted-select"))
            await pane.mount(Horizontal(
                Select([("Pass", "pass"), ("Fail", "fail"), ("Review Required", "review")], value="pass", id="sel-assist-outcome"),
                Input(placeholder="Engineer name / observation notes", id="in-assist-notes"),
                classes="field-row",
            ))
            await pane.mount(Horizontal(
                Button("Record & Run Confirmed Tests", id="btn-run-assisted", variant="primary"),
                classes="action-bar",
            ))
        finally:
            self._rendering = False

    # ----------------------------------------------------- 7. Full Inspection
    async def _render_inspection(self) -> None:
        self._rendering = True
        try:
            profs = list_profiles()
            prof_opts = [(f"{p['name'].title()} — {p['description'][:48]}", p["name"]) for p in profs if "error" not in p]
            prof_opts.append(("Custom Inspection", "custom"))

            prof = self._current_profile_dict()
            diff_notes = self._profile_diff_notes()
            mandatory_set = set((prof.get("tests") or {}).get("mandatory") or [])
            selected_set = set(self.inspection_selected)
            readiness_map: dict[str, Any] = {}
            for s in REGISTRY.values():
                readiness_map[s.test_id] = self._safe_readiness(s, prof)

            pane = await self._clear_content()
            await pane.mount(Static("7. Full Inspection Plan & Profile Builder", classes="section-title"))

            st_excl, st_excl_reason = is_storage_performance_excluded(prof, self.run_config)
            await pane.mount(Horizontal(
                Select(prof_opts, value=self.selected_profile, id="sel-profile"),
                Button("Restore Profile Defaults", id="btn-restore-profile"),
                Button(
                    "Include Storage Perf" if st_excl else "Exclude Storage Perf/Stress",
                    id="btn-toggle-exclude-storage-perf",
                ),
                classes="field-row",
            ))
            if st_excl:
                await pane.mount(Static(
                    "Storage Perf Excluded (unconfigured disks / no VDs): Read-only Physical Disk Health & Usage remains active.",
                    classes="warn-banner",
                    markup=False,
                ))

            scope_key = str(prof.get("inspection_scope") or "controlled_performance")
            scope_lbl = PROFILE_SCOPE_LABELS.get(scope_key, scope_key)
            rec_tag = " [cyan](Recommended R760)[/cyan]" if prof.get("recommended_for_r760") else ""
            rapid_tag = " [yellow](Initial Screening ~45-60m; Not Comprehensive)[/yellow]" if scope_key == "rapid_screening" else ""
            ext_tag = " [yellow](Extended Approval Required)[/yellow]" if prof.get("requires_extended_approval") else ""
            badge = f"[yellow]Modified from {self.selected_profile} ({', '.join(diff_notes)})[/yellow]" if (
                diff_notes and self.selected_profile != "custom"
            ) else f"[green]Profile: {prof['name']}[/green]"
            desc_raw = str(prof.get("description") or "").strip()
            desc_short = desc_raw[:140].rstrip() + ("..." if len(desc_raw) > 140 else "")
            await pane.mount(Static(f"{badge} | Scope: {scope_lbl}{rapid_tag}{rec_tag}{ext_tag} — {desc_short}", classes="status-bar"))

            dt = DataTable(id="insp-table", cursor_type="row")
            await pane.mount(dt)
            dt.add_columns("Sel", "Test Name", "Category", "Class", "Readiness", "Duration / Mode", "Blocking Reason")
            for s in REGISTRY.values():
                pre = readiness_map[s.test_id]
                rstate = pre.effective_readiness()
                cls_txt = "Mandatory" if s.test_id in mandatory_set else "Optional"
                dt.add_row(
                    "[x]" if s.test_id in selected_set else "[ ]",
                    s.name,
                    category_label(s.category),
                    cls_txt,
                    _READINESS_BADGE[rstate],
                    self._format_test_duration_cell(s, prof),
                    pre.reason[:48] if not pre.ready else "-",
                    key=s.test_id,
                )

            est = estimate_inspection_duration(
                self.inspection_selected, prof, self.run_config, REGISTRY, readiness_map, inventory=self.inventory
            )
            ready_cnt = sum(1 for tid in self.inspection_selected if readiness_map.get(tid) and readiness_map[tid].ready)
            blk_cnt = len(self.inspection_selected) - ready_cnt
            dur_lbl = (
                f"{format_duration_human(est['total_low_s'])}..{format_duration_human(est['total_high_s'])} (uncertain)"
                if est.get("uncertain")
                else format_duration_human(est["total_ready_s"])
            )
            await pane.mount(Static(
                f"Selected: [b]{len(self.inspection_selected)}[/b]  |  "
                f"Ready: [green]{ready_cnt}[/green]  |  Blocked/Not Ready: [yellow]{blk_cnt}[/yellow]  |  "
                f"Duration Plan: [b]{dur_lbl}[/b]  "
                f"(Ready Known+Est: {format_duration_human(est['total_ready_s'])})",
                id="insp-summary-bar",
                classes="status-bar",
            ))

            await pane.mount(Horizontal(
                Button("Toggle Test", id="btn-insp-toggle"),
                Button("Edit Test Duration", id="btn-insp-dur"),
                Button("Set Bulk Duration", id="btn-insp-bulk-dur"),
                classes="action-bar",
            ))
            await pane.mount(Horizontal(
                Button("Select All Ready", id="btn-insp-select-ready"),
                Button("Fix Readiness", id="btn-insp-fix"),
                Button("Preview & Launch", id="btn-insp-preview", variant="success"),
                classes="action-bar",
            ))
        finally:
            self._rendering = False

    def _format_selected_pd_detail(self, disk: dict[str, Any] | None) -> str:
        if not disk:
            return "No physical disks discovered via PERCCLI2, SMART passthrough, nvme-cli, Redfish, or sysfs."
        uc = disk.get("usage_counters") or {}
        hi = disk.get("health_indicators") or {}
        poh = uc.get("power_on_hours") or {}
        tbw = uc.get("total_bytes_written") or {}
        tbr = uc.get("total_bytes_read") or {}
        ssd_rem = uc.get("remaining_ssd_endurance_pct") or {}
        lines = [
            f"Selected Disk: {disk.get('eid_slt') or disk.get('bay') or disk.get('os_device')} | "
            f"{disk.get('manufacturer') or '-'} {disk.get('model') or '-'} | SN: {disk.get('serial_number') or '-'}",
            f"  Part#: {disk.get('dell_part_number') or '-'} | MfgDate: {disk.get('manufacturing_date') or '-'} | "
            f"FW: {disk.get('firmware_version') or '-'} | Enc={disk.get('enclosure_id') or '-'} Ctrl={disk.get('controller_id')} | "
            f"Link={disk.get('negotiated_link_speed') or '-'} | Config={disk.get('raid_configuration_state') or '-'}",
            f"  Power-On Time: {poh.get('value') if poh.get('status') == 'AVAILABLE' else poh.get('status')}h "
            f"(days={poh.get('days') if poh.get('days') is not None else '-'}, yrs={poh.get('years') if poh.get('years') is not None else '-'}) "
            f"[raw={poh.get('raw_value')} {poh.get('raw_unit')}, src={poh.get('source') or '-'}]",
            f"  Written={human_bytes(tbw.get('value')) if tbw.get('status') == 'AVAILABLE' else tbw.get('status')} "
            f"| Read={human_bytes(tbr.get('value')) if tbr.get('status') == 'AVAILABLE' else tbr.get('status')} "
            f"| Start/Stop={(uc.get('start_stop_count') or {}).get('value') if (uc.get('start_stop_count') or {}).get('status') == 'AVAILABLE' else (uc.get('start_stop_count') or {}).get('status')} "
            f"| UnsafeSD={(uc.get('unsafe_shutdown_count') or {}).get('value') if (uc.get('unsafe_shutdown_count') or {}).get('status') == 'AVAILABLE' else (uc.get('unsafe_shutdown_count') or {}).get('status')} "
            f"| Spare={(uc.get('available_spare_pct') or {}).get('value') if (uc.get('available_spare_pct') or {}).get('status') == 'AVAILABLE' else (uc.get('available_spare_pct') or {}).get('status')} "
            f"| RemEnd={(ssd_rem.get('value') if ssd_rem.get('status') == 'AVAILABLE' else ssd_rem.get('status'))}",
            f"  SMART={(hi.get('smart_health_status') or {}).get('value') if (hi.get('smart_health_status') or {}).get('status') == 'AVAILABLE' else (hi.get('smart_health_status') or {}).get('status')} "
            f"| MaxTemp={(hi.get('max_recorded_temperature_c') or {}).get('value') if (hi.get('max_recorded_temperature_c') or {}).get('status') == 'AVAILABLE' else (hi.get('max_recorded_temperature_c') or {}).get('status')} "
            f"| Sources={', '.join(disk.get('sources') or [])}",
        ]
        if disk.get("conflicts"):
            lines.append("  CONFLICTS: " + "; ".join(disk["conflicts"]))
        if disk.get("faults"):
            lines.append("  FAULTS: " + "; ".join(disk["faults"]))
        if disk.get("review_notes"):
            lines.append("  Review: " + "; ".join(disk["review_notes"][:3]))
        return "\n".join(lines)

    def _format_pd_summary_text(self, selected_run_dir: str | None = None) -> str:
        if not selected_run_dir:
            return "Select a run above to view Physical Disk Usage & Health and scope exclusions."
        rdir = Path(selected_run_dir)
        rj = read_json(rdir / "results.json", {}) or {}
        audit = rj.get("physical_disk_audit") or ((rj.get("tests") or {}).get("storage_health_check") or {}).get("metrics", {}).get("physical_disk_audit")
        summary = rj.get("summary") or {}
        lines: list[str] = []
        if summary.get("storage_performance_excluded"):
            lines.append(f"Storage Perf Excluded: {summary.get('storage_performance_exclusion_reason')}")
        if isinstance(audit, dict):
            pds = audit.get("physical_disks") or []
            lines.append(
                f"Controllers={len(audit.get('controllers') or [])} | Physical Disks={len(pds)} "
                f"(Unconfigured={audit.get('unconfigured_disk_count', 0)}) | Virtual Disks={audit.get('virtual_disk_count', 0)}"
            )
            for d in pds[:4]:
                poh = (d.get("usage_counters") or {}).get("power_on_hours") or {}
                poh_s = f"{poh.get('value')}h ({d.get('operating_days')}d)" if poh.get("status") == "AVAILABLE" else str(poh.get("status") or "NOT_AVAILABLE")
                lines.append(
                    f"  - {d.get('eid_slt') or d.get('bay') or d.get('os_device')} | {d.get('model')} | "
                    f"SN={d.get('serial_number') or '-'} | POH={poh_s} | Health={d.get('overall_health_status')}"
                )
        else:
            lines.append("Physical disk audit summary not generated yet (click Regenerate Report).")
        return "\n".join(lines)

    # ---------------------------------------------------- 8. Results/Reports
    def _format_s3_status_text(self, selected_run_dir: str | None = None) -> str:
        dcfg = config.get_delivery_settings()
        dest_lbl = "Local + AWS S3" if dcfg["destination"] == "local_and_s3" else "Local Only"
        ws = get_enrollment_status(check_permissions=not bool(getattr(self, "_skip_s3_perm_check_for_tests", False)))
        api_url = str(dcfg.get("api_base_url") or ws.get("api_base_url") or "").strip()
        queued_cnt = len(list_queued_runs())
        if ws["enrolled"] and ws["key_ready"]:
            ws_state = f"Enrolled ({ws['installation_id']}, key={ws['key_id']})"
        elif ws["enrolled"]:
            ws_state = f"Enrolled Key Error ({redact(ws.get('error') or 'key invalid')})"
        else:
            ws_state = "Not Enrolled (use Enroll Workstation or CLI)"

        deliv_line = "Selected Run: None"
        if selected_run_dir:
            rdir = Path(selected_run_dir)
            deliv = get_run_delivery_summary(rdir)
            tot = int(deliv.get("total_bytes") or 0)
            sent = int(deliv.get("transferred_bytes") or 0)
            pct = f" ({int(sent * 100 / tot)}%)" if tot > 0 else ""
            prog = f"{human_bytes(sent)} / {human_bytes(tot)}{pct}" if tot > 0 else "-"
            deliv_line = (
                f"Selected Run: {rdir.name} | Delivery: {deliv['status_label']} | "
                f"Progress: {prog} | Verify: {deliv['remote_verification_status']}"
            )
            if deliv.get("last_error"):
                deliv_line += f"\nDelivery Error: {redact(deliv['last_error'])}"

        return (
            f"Destination: {dest_lbl} | Project: {dcfg.get('project_id') or '-'} | "
            f"Auto-Upload: {'On' if dcfg.get('auto_upload') else 'Off'} | Queue: {queued_cnt} pending\n"
            f"Workstation: {ws_state} | API: {_shorten_path(api_url, 40) if api_url else '-'}\n"
            f"{deliv_line}"
        )

    async def _render_reports(self) -> None:
        self._rendering = True
        try:
            pane = await self._clear_content()
            await pane.mount(Static("8. Results, Reports, Resume & Comparison", classes="section-title"))
            runs = list_runs()
            is_active = bool(get_active_run())
            dt = DataTable(id="runs-table", cursor_type="row")
            await pane.mount(dt)
            dt.add_columns("Run ID", "Service Tag", "Profile", "Status", "Delivery", "Updated", "Directory")
            for r in runs:
                dt.add_row(
                    str(r["run_id"]),
                    str(r["service_tag"]),
                    str(r["profile_name"]),
                    str(r["status"]),
                    str(r.get("upload_status_label") or UPLOAD_STATUS_LABELS["local_only"]),
                    str(r["updated_at"]),
                    _shorten_path(r["run_dir"], 32),
                    key=str(r["run_dir"]),
                )

            sel_opts = [
                (f"{r['run_id']} ({r['service_tag']} - {r['status']} | {r.get('upload_status_label', 'Local Only')})", r["run_dir"], i == 0)
                for i, r in enumerate(runs)
            ]
            await pane.mount(SelectionList(*sel_opts, id="runs-select"))
            await pane.mount(Horizontal(
                Button("Monitor / View", id="btn-go-mon"),
                Button("Resume Run", id="btn-resume-run", variant="primary", disabled=is_active),
                Button("Regenerate Report", id="btn-gen-report"),
                classes="action-bar",
            ))
            await pane.mount(Horizontal(
                Button("Export ZIP", id="btn-export-zip", variant="success"),
                Button("Attach TSR/CSV/SCP", id="btn-attach-ext"),
                Button("Compare Selected", id="btn-compare-runs"),
                Button("Full Path", id="btn-show-full-path"),
                classes="action-bar",
            ))

            dcfg = config.get_delivery_settings()
            default_rdir = runs[0]["run_dir"] if runs else None
            await pane.mount(Static("Physical Disk Usage & Health Summary", classes="sub-title"))
            await pane.mount(Static(self._format_pd_summary_text(default_rdir), id="rep-pd-box", classes="info-box", markup=False))
            await pane.mount(Static("AWS S3 Evidence Delivery (Local evidence is always preserved)", classes="sub-title"))
            await pane.mount(Static(self._format_s3_status_text(default_rdir), id="s3-status-box", classes="info-box", markup=False))
            await pane.mount(Horizontal(
                Select([("Local Only", "local_only"), ("Local + AWS S3", "local_and_s3")],
                       value=dcfg["destination"], id="sel-s3-dest"),
                Input(value=dcfg.get("project_id") or "", placeholder="Project ID (e.g. dell-r760-batch1)", id="in-s3-project"),
                Select([("Auto-Upload: Off", "off"), ("Auto-Upload: On", "on")],
                       value="on" if dcfg.get("auto_upload") else "off", id="sel-s3-auto"),
                classes="field-row",
            ))
            await pane.mount(Horizontal(
                Input(value=dcfg.get("api_base_url") or "", placeholder="Delivery API URL (https://...)", id="in-s3-api-url"),
                Button("Enroll Workstation", id="btn-s3-enroll"),
                Button("Save S3 Config", id="btn-s3-save"),
                Button("Validate Config", id="btn-s3-validate"),
                classes="field-row",
            ))
            await pane.mount(Horizontal(
                Button("Upload Evidence", id="btn-s3-upload", variant="primary"),
                Button("Retry Failed Upload", id="btn-s3-retry"),
                Button("Sync Queue", id="btn-s3-sync"),
                Button("View Upload Receipt", id="btn-s3-receipt"),
                classes="action-bar",
            ))
            await pane.mount(RichLog(id="log-box", highlight=False, markup=False))
        finally:
            self._rendering = False

    # ---------------------------------------------------------- Live Monitor
    async def _render_monitor(self) -> None:
        pane = await self._clear_content()
        await pane.mount(Static("Live Execution Monitor", classes="section-title"))
        await pane.mount(Static("", id="mon-crit-banner"))
        await pane.mount(Static("Loading run status...", id="mon-summary", classes="info-box"))
        dt = DataTable(id="mon-table")
        await pane.mount(dt)
        dt.add_columns("Test", "Target", "Execution", "Acceptance", "Configured", "Actual", "Reason / Key Metric")
        is_active = bool(get_active_run())
        await pane.mount(Horizontal(
            Button("Stop Safely", id="btn-stop-run", variant="error", disabled=not is_active),
            Button("Resume Run", id="btn-mon-resume", variant="primary", disabled=is_active),
            Button("Switch Log View", id="btn-mon-log-mode"),
            Button("Full Path", id="btn-show-full-path"),
            classes="action-bar",
        ))
        await pane.mount(Horizontal(
            Button("Return to Menu", id="btn-go-overview"),
            Button("Results & Reports", id="btn-go-rep"),
            classes="action-bar",
        ))
        await pane.mount(RichLog(id="live-log", highlight=False, markup=False))
        self._poll_live_monitor()

    def _poll_live_monitor(self) -> None:
        self._update_header()
        if not self._monitor_mode or not self.active_run_dir:
            return
        raw = read_json(self.active_run_dir / "run-state.json")
        if not raw:
            return
        tel = read_json(self.active_run_dir / "telemetry" / "latest.json", {})
        results = raw.get("results") or {}
        completed = sum(1 for r in results.values() if r.get("execution_status") == "completed")
        blocked = sum(1 for r in results.values() if r.get("execution_status") == "blocked")
        failed = sum(1 for r in results.values() if r.get("acceptance_status") == "fail")
        total = max(1, len(results))

        run_status = str(raw.get("status") or "")
        is_running = bool(get_active_run()) or run_status == "running"
        try:
            self.query_one("#btn-mon-resume", Button).disabled = is_running
            self.query_one("#btn-stop-run", Button).disabled = not is_running
        except Exception:
            pass

        cur_tid = raw.get("current_test_id")
        cur_name = REGISTRY[cur_tid].name if cur_tid and cur_tid in REGISTRY else (cur_tid or "-")
        cfg_s = raw.get("current_test_configured_duration_s")
        t_started = parse_iso(raw.get("current_test_started_at")) or parse_iso(raw.get("created_at"))
        now_utc = _dt.datetime.now(_dt.timezone.utc)
        elapsed_s = max(0.0, (now_utc - t_started.astimezone(_dt.timezone.utc)).total_seconds()) if t_started else None
        if cfg_s and run_status == "running":
            cfg_txt = f"{format_duration_human(cfg_s)} (time-bound)"
        elif cur_tid and not cfg_s and run_status == "running":
            cfg_txt = "Completion-based"
        else:
            cfg_txt = format_duration_human(cfg_s) if cfg_s else "-"

        # Live memtester pass/subtest inspection without altering raw log
        mt_prog = ""
        if cur_tid == "mem_integrity":
            tlogs = sorted((self.active_run_dir / "evidence" / "tests").glob("mem_integrity_attempt*.stdout.log"))
            if tlogs:
                pm = parse_memtester(read_text(tlogs[-1]))
                if pm.get("loops_started"):
                    mt_prog = f" | Memtester Pass {pm.get('loops_started')}/{pm.get('loops_total') or '?'} ({pm.get('last_subtest') or 'running'})"

        hdiff = raw.get("health_diff") or {}
        hw_warn_cnt = len(hdiff.get("critical_findings") or []) + len(hdiff.get("warnings") or [])
        deliv_sum = get_run_delivery_summary(self.active_run_dir)

        try:
            crit_w = self.query_one("#mon-crit-banner", Static)
            if raw.get("global_safety_abort"):
                crit_w.set_class(True, "crit-banner")
                crit_w.update(f"CRITICAL SAFETY ABORT: {raw.get('global_safety_reason')}")
            elif hdiff.get("critical_findings"):
                crit_w.set_class(True, "crit-banner")
                crit_w.update(f"CRITICAL HEALTH FINDING: {'; '.join(hdiff['critical_findings'])}")
            else:
                crit_w.set_class(False, "crit-banner")
                crit_w.update("")
        except Exception:
            pass

        summary = (
            f"Run: {raw.get('run_id')} | Status: {run_status.upper()} ({raw.get('backend')}) | "
            f"Progress: {completed}/{total} completed (Blocked: {blocked}, Failed: {failed})\n"
            f"Current Test: {cur_name}{mt_prog} | Target: {raw.get('current_target') or '-'}\n"
            f"Mode/Duration: {cfg_txt} | Elapsed: {fmt_duration(elapsed_s)}\n"
            f"Live Metrics: CPU={_fmt_val(tel.get('cpu_util_pct'), '%')} ({_fmt_val(tel.get('cpu_avg_mhz'), ' MHz')}) | "
            f"Temp={_fmt_val(tel.get('max_temp_c'), 'C')} | MemAvail={_fmt_val(tel.get('mem_available_mb'), ' MiB')} | "
            f"ECC_UE={_fmt_val(tel.get('ecc_ue_total'))} MCE={_fmt_val(tel.get('mce_count'))} | HW Warnings: {hw_warn_cnt}\n"
            f"Evidence: {_shorten_path(self.active_run_dir)} | Delivery: {deliv_sum['status_label']}"
        )
        try:
            self.query_one("#mon-summary", Static).update(summary)
            dt = self.query_one("#mon-table", DataTable)
            dt.clear()
            for tid, r in results.items():
                cd = r.get("configured_duration") or {}
                cd_str = format_duration_human(cd.get("seconds")) if cd else "Native"
                if r.get("execution_status") == "running" and tid == cur_tid and elapsed_s is not None:
                    actual_str = fmt_duration(elapsed_s)
                else:
                    actual_str = f"{r.get('duration_s', 0)}s"
                metric_preview = r.get("blocker_reason") or ", ".join(
                    f"{k}={v}" for k, v in list((r.get("metrics") or {}).items())[:3]
                )
                dt.add_row(
                    r.get("name") or tid,
                    str(r.get("hardware_target") or "-"),
                    str(r.get("execution_status")),
                    str(r.get("acceptance_status")),
                    cd_str,
                    actual_str,
                    str(metric_preview)[:45],
                )
            log_w = self.query_one("#live-log", RichLog)
            log_w.clear()
            tail_txt = read_text(self.active_run_dir / "worker.log")
            if self._monitor_log_mode != "worker" and cur_tid:
                suffix = "stderr.log" if self._monitor_log_mode == "stderr" else "stdout.log"
                tlogs = sorted((self.active_run_dir / "evidence" / "tests").glob(f"{cur_tid}_attempt*.{suffix}"))
                if tlogs:
                    tail_txt = read_text(tlogs[-1])
            clean_tail = collapse_backspaces(tail_txt)
            for line in clean_tail.splitlines()[-30:]:
                log_w.write(line)
        except Exception:
            pass

    # ------------------------------------------------------------ Helpers
    def _format_test_duration_cell(self, spec: TestSpec, prof: dict[str, Any]) -> str:
        if not spec.supports_duration:
            if spec.test_id == "mem_integrity":
                params = (prof.get("tests") or {}).get("parameters") or {}
                tb = self.run_config.get("mem_integrity_time_budget_s") or params.get("mem_integrity_time_budget_s")
                if tb:
                    return f"Time budget ({format_duration_human(int(tb))})"
            lbl = spec.native_control_label or "Native"
            return f"{lbl} (~{format_duration_human(spec.estimated_duration_s)})"
        try:
            dspec = resolve_test_duration(spec, prof, self.run_config)
            if dspec:
                tag = "*" if dspec.source != "profile_default" and dspec.source != "test_default" else ""
                return f"{dspec.display()}{tag}"
        except ValueError as exc:
            return f"Invalid ({exc})"
        return format_duration_human(spec.default_duration_s)

    def _current_table_test_id(self, table_id: str) -> str | None:
        try:
            dt = self.query_one(f"#{table_id}", DataTable)
            row_key = dt.coordinate_to_cell_key(dt.cursor_coordinate).row_key
            return str(row_key.value) if row_key and row_key.value is not None else None
        except Exception:
            return None

    def _update_toggle_ui_in_place(self, table_id: str, tid: str, checked: bool) -> bool:
        try:
            dt = self.query_one(f"#{table_id}", DataTable)
            col_key = dt.ordered_columns[0].key
            dt.update_cell(tid, col_key, "[x]" if checked else "[ ]")
            if table_id == "insp-table":
                prof = self._current_profile_dict()
                ready_cnt = sum(
                    1 for t in self.inspection_selected
                    if t in REGISTRY and self._safe_readiness(REGISTRY[t], prof).ready
                )
                blk_cnt = len(self.inspection_selected) - ready_cnt
                est = estimate_inspection_duration(self.inspection_selected, prof, self.run_config, REGISTRY, inventory=self.inventory)
                dur_lbl = (
                    f"{format_duration_human(est['total_low_s'])}..{format_duration_human(est['total_high_s'])} (uncertain)"
                    if est.get("uncertain") else format_duration_human(est["total_ready_s"])
                )
                self.query_one("#insp-summary-bar", Static).update(
                    f"Selected: [b]{len(self.inspection_selected)}[/b]  |  "
                    f"Ready: [green]{ready_cnt}[/green]  |  Blocked/Not Ready: [yellow]{blk_cnt}[/yellow]  |  "
                    f"Duration Plan: [b]{dur_lbl}[/b]  "
                    f"(Ready Known+Est: {format_duration_human(est['total_ready_s'])})"
                )
            return True
        except Exception:
            return False

    async def _toggle_table_test(self, table_id: str, selected_list: list[str]) -> None:
        tid = self._current_table_test_id(table_id)
        if not tid:
            return
        if tid in selected_list:
            selected_list.remove(tid)
            checked = False
        else:
            selected_list.append(tid)
            checked = True
        if self._update_toggle_ui_in_place(table_id, tid, checked):
            return
        if table_id == "insp-table":
            await self._render_inspection()
        elif table_id == "comp-table":
            await self._render_components()

    async def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "insp-table" and event.row_key.value:
            tid = str(event.row_key.value)
            if tid in self.inspection_selected:
                self.inspection_selected.remove(tid)
                checked = False
            else:
                self.inspection_selected.append(tid)
                checked = True
            if not self._update_toggle_ui_in_place("insp-table", tid, checked):
                await self._render_inspection()
        elif event.data_table.id == "comp-table" and event.row_key.value:
            tid = str(event.row_key.value)
            lst = self.component_selected.setdefault(self.active_component_tab, [])
            if tid in lst:
                lst.remove(tid)
                checked = False
            else:
                lst.append(tid)
                checked = True
            if not self._update_toggle_ui_in_place("comp-table", tid, checked):
                await self._render_components()
        elif event.data_table.id == "runs-table" and event.row_key.value:
            rdir = str(event.row_key.value)
            self._refresh_s3_status_box(rdir)
            try:
                self.query_one("#rep-pd-box", Static).update(self._format_pd_summary_text(rdir))
            except Exception:
                pass
        elif event.data_table.id == "storage-pd-table" and event.row_key.value is not None:
            pds = ((self.inventory.get("storage") or {}).get("physical_disk_audit") or {}).get("physical_disks") or []
            try:
                idx = int(str(event.row_key.value))
                if 0 <= idx < len(pds):
                    self.query_one("#storage-pd-detail", Static).update(self._format_selected_pd_detail(pds[idx]))
            except Exception:
                pass

    def _edit_duration_for_test(self, tid: str, rerender_section: str) -> None:
        spec = REGISTRY.get(tid)
        if not spec:
            return
        if not spec.supports_duration:
            self.notify(f"'{spec.name}' uses {spec.native_control_label or 'native completion'}, not fixed duration.", severity="warning")
            return
        prof = self._current_profile_dict()
        dspec = resolve_test_duration(spec, prof, self.run_config)
        cur_val = dspec.value if dspec else float(spec.default_duration_s)
        cur_unit = dspec.unit if dspec else "seconds"

        async def _on_done(res: dict[str, Any] | None) -> None:
            if res:
                self.run_config.setdefault("test_durations", {})[tid] = res
                self.notify(f"Updated duration for {spec.name}: {res['value']} {res['unit']} ({res['seconds']}s)")
                await self.navigate_to(rerender_section)

        self.push_screen(
            DurationConfigModal(f"Set Duration — {spec.name}", spec, cur_val, cur_unit, spec.duration_presets),
            _on_done,
        )

    def _edit_bulk_duration(self, candidate_ids: list[str], rerender_section: str) -> None:
        dur_specs = [REGISTRY[t] for t in candidate_ids if t in REGISTRY and REGISTRY[t].supports_duration]
        if not dur_specs:
            self.notify("No duration-based tests selected.", severity="warning")
            return

        async def _on_done(res: dict[str, Any] | None) -> None:
            if not res:
                return
            applied = 0
            rejected = []
            for sp in dur_specs:
                ok, msg, vspec = validate_duration_for_test(sp, res["value"], res["unit"], source="bulk_override")
                if ok and vspec:
                    self.run_config.setdefault("test_durations", {})[sp.test_id] = vspec.to_dict()
                    applied += 1
                else:
                    rejected.append(msg)
            if rejected:
                self.notify(f"Applied to {applied}; skipped {len(rejected)}: {rejected[0]}", severity="warning")
            else:
                self.notify(f"Applied custom duration to {applied} test(s).")
            await self.navigate_to(rerender_section)

        presets = (("30s", 30, "seconds"), ("5m", 5, "minutes"), ("15m", 15, "minutes"), ("1h", 1, "hours"))
        self.push_screen(
            DurationConfigModal("Set Duration for Selected Tests", None, 5, "minutes", presets),
            _on_done,
        )

    async def _fix_readiness_for_test(self, tid: str) -> None:
        spec = REGISTRY.get(tid)
        if not spec:
            return
        prof = self._current_profile_dict()
        pre = self._safe_readiness(spec, prof)
        if pre.action_target == "setup":
            await self.navigate_to("setup")
        elif pre.action_target == "config:storage":
            self._open_storage_modal()
        elif pre.action_target == "config:network":
            await self.navigate_to("components", subtab="network")
        elif pre.action_target == "redundancy":
            await self.navigate_to("redundancy")
        elif pre.action_target == "config:extended_approval":
            async def _on_ext_fix(ok: bool | None) -> None:
                if ok:
                    self.run_config["allow_extended_stability"] = True
                    self.notify("Extended stability approval recorded.")
                    await self.navigate_to(self.current_section)
            self.push_screen(
                ConfirmModal(
                    "Explicit Extended Stability Approval Required",
                    f"{pre.reason}\n\nAuthorize extended-duration/extended-intensity execution for this run?",
                ),
                _on_ext_fix,
            )
        else:
            self.notify(pre.remediation or pre.reason or "No automated remediation available.")

    def _open_storage_modal(self) -> None:
        cur = (self.run_config.get("approved_storage_targets") or [""])[0]

        async def _on_path(val: str | None) -> None:
            if not val:
                return
            v = val.strip()
            approved = [str(Path(v).resolve())] if v else []
            ok, msg, _ = validate_storage_target(v, approved, self.inventory)
            if ok:
                self.run_config["approved_storage_targets"] = approved
                self.run_config["storage_target"] = approved[0]
                self.notify(f"Approved storage target: {approved[0]}")
                await self.navigate_to(self.current_section)
            else:
                self.notify(f"REJECTED: {msg}", severity="error")

        self.push_screen(
            TextInputModal("Approve Non-OS Storage Directory", "/mnt/fat_data/scratch", cur),
            _on_path,
        )

    def _open_storage_write_approval_modal(self) -> None:
        prof = self._current_profile_dict()
        cur_b = self.run_config.get("storage_write_budget_gb") or (prof.get("safety_policies") or {}).get("storage_write_budget_gb") or "16"

        async def _on_budget(val: str | None) -> None:
            if not val:
                return
            try:
                gb = float(val.strip())
                if gb <= 0:
                    raise ValueError("Budget must be > 0 GiB")
            except ValueError as exc:
                self.notify(f"Invalid write budget: {exc}", severity="error")
                return
            self.run_config["storage_write_budget_gb"] = gb
            self.run_config["approve_storage_writes"] = True
            self.notify(f"Explicitly approved storage writes with cumulative budget {gb:g} GiB.")
            await self.navigate_to(self.current_section)

        self.push_screen(
            TextInputModal("Explicitly Approve Storage Writes (Logical Budget GiB)", "16", str(cur_b)),
            _on_budget,
        )

    def _open_execution_preview(self, title: str, profile_name: str, selected_ids: list[str]) -> None:
        if not selected_ids:
            self.notify("Select at least one test first.", severity="warning")
            return
        prof = self._current_profile_dict()
        mandatory_set = set((prof.get("tests") or {}).get("mandatory") or [])
        readiness_map: dict[str, Any] = {}
        ready_ids: list[str] = []
        ready_rows: list[tuple[str, ...]] = []
        blocked_rows: list[tuple[str, ...]] = []
        safety_warnings: list[str] = []

        for tid in selected_ids:
            spec = REGISTRY.get(tid)
            if not spec:
                continue
            pre = self._safe_readiness(spec, prof)
            readiness_map[tid] = pre
            cls_txt = "Mandatory" if tid in mandatory_set else "Optional"
            dur_txt = self._format_test_duration_cell(spec, prof)
            if pre.ready:
                ready_ids.append(tid)
                ready_rows.append((spec.name, cls_txt, "READY", dur_txt, "-"))
                safety_warnings.extend(pre.warnings)
            else:
                rstate = pre.effective_readiness().value.upper()
                blocked_rows.append((spec.name, cls_txt, rstate, dur_txt, pre.reason[:55]))

        if any(tid in mandatory_set and not readiness_map[tid].ready for tid in selected_ids if tid in readiness_map):
            safety_warnings.append("Blocked mandatory tests remain tracked in final coverage and prevent full acceptance.")
        if self.env_report and self.env_report.environment_type != "bare_metal":
            safety_warnings.append(f"Running in {self.env_report.environment_type}: results are not bare-metal FAT.")

        est = estimate_inspection_duration(
            selected_ids, prof, self.run_config, REGISTRY, readiness_map, inventory=self.inventory
        )
        approved_st = self.run_config.get("approved_storage_targets") or []
        targets_summary = (
            f"CPU={self.run_config.get('cpu_scope', 'all')} | "
            f"Storage={_shorten_path(approved_st[0], 28) if approved_st else 'None'} | "
            f"NetPeer={self.run_config.get('network_peer') or 'None'}"
        )
        diff_notes = self._profile_diff_notes()
        prof_lbl = f"{prof['name']} (Modified: {', '.join(diff_notes)})" if diff_notes else prof["name"]
        eclass = getattr(self.env_report, "execution_class", "unknown") if self.env_report else "unknown"
        qscope = getattr(self.env_report, "qualification_scope", "unknown") if self.env_report else "unknown"
        mon_chk = next((c for c in (self.env_report.checks if self.env_report else []) if c.key == "monitoring"), None)
        mon_summary = f"{mon_chk.status.value.upper()}: {mon_chk.detail}" if mon_chk else "Unknown"
        if est.get("uncertain"):
            dur_summary = (
                f"{format_duration_human(est['total_low_s'])}..{format_duration_human(est['total_high_s'])} "
                f"(Ready est: {format_duration_human(est['total_ready_s'])}; includes completion-based tests)"
            )
        else:
            dur_summary = (
                f"{format_duration_human(est['total_ready_s'])} ready "
                f"(All selected: {format_duration_human(est['total_selected_s'])})"
            )

        pol = prof.get("safety_policies") or {}
        params = (prof.get("tests") or {}).get("parameters") or {}
        stages = self.run_config.get("cpu_stress_load_stages") or params.get("cpu_stress_load_stages") or [25, 50, 75]
        burn_cpu = self.run_config.get("burnin_cpu_load_pct") or params.get("burnin_cpu_load_pct") or 65
        udp_rate = self.run_config.get("udp_bitrate") or params.get("udp_bitrate") or "100M"
        intensity_summary = f"CPU stress stages={stages}% | Burn-in CPU={burn_cpu}% | UDP={udp_rate}"

        try:
            mem_kw: dict[str, Any] = {
                "mem_info_map": meminfo(),
                "min_reserve_gb": float(pol.get("min_free_memory_reserve_gb") if pol.get("min_free_memory_reserve_gb") is not None else 4.0),
                "live_os": bool(getattr(self.env_report, "is_live_os", False)),
            }
            if self.run_config.get("mem_custom_mib") is not None:
                mem_kw["requested_bytes"] = int(float(self.run_config["mem_custom_mib"])) * 1024 * 1024
            else:
                raw_pct = self.run_config.get("mem_alloc_pct")
                if raw_pct is None:
                    raw_pct = params.get("mem_alloc_pct")
                mem_kw["requested_pct"] = float(raw_pct) if raw_pct is not None else 0.50
            _, mem_info = calculate_safe_memory_bytes(**mem_kw)
            if mem_info.get("error"):
                memory_summary = f"Blocked ({mem_info['error']})"
            elif int(mem_info.get("allocated_mb") or 0) < 64:
                memory_summary = f"Blocked (<64 MiB safe: {mem_info.get('limitation', 'insufficient free RAM')})"
            else:
                memory_summary = f"{mem_info['allocated_mb']} MiB safe ({mem_info['coverage_pct']}% of OS-visible, 1 pass default)"
        except Exception as exc:
            memory_summary = f"Blocked ({exc})"

        try:
            wb_spec = resolve_target_write_budget(prof, self.run_config, self.inventory)
        except Exception as exc:
            wb_spec = {"approved": False, "error": str(exc)}
        st_excl, _ = is_storage_performance_excluded(prof, self.run_config)
        if not st_excl and not approved_st:
            storage_budget_summary = "No approved storage dir (fio writes blocked)"
        elif st_excl:
            storage_budget_summary = "Excluded from scope (read-only disk inventory/health/usage only; 0 B written)"
        elif wb_spec.get("error"):
            storage_budget_summary = f"Unavailable ({wb_spec['error']})"
        elif wb_spec.get("approved") and wb_spec.get("approved_budget_gb") is not None:
            storage_budget_summary = f"{wb_spec['approved_budget_gb']} GiB cumulative limit ({wb_spec['budget_source']})"
        else:
            storage_budget_summary = "Approval required before write-intensive fio tests"

        isk = str(prof.get("inspection_scope") or "controlled_performance")
        isk_lbl = PROFILE_SCOPE_LABELS.get(isk, isk)
        needs_ext_approval = bool(
            (prof.get("requires_extended_approval") and not self.run_config.get("allow_extended_stability"))
            or any(getattr(pre, "action_target", "") == "config:extended_approval" for pre in readiness_map.values() if not pre.ready)
        )

        preview = {
            "title": title,
            "profile_label": prof_lbl,
            "inspection_scope_label": isk_lbl,
            "scope_label": f"{eclass} ({qscope})",
            "selected_ids": selected_ids,
            "ready_ids": ready_ids,
            "ready_rows": ready_rows,
            "blocked_rows": blocked_rows,
            "needs_extended_approval": needs_ext_approval,
            "duration_summary": dur_summary,
            "intensity_summary": intensity_summary,
            "memory_summary": memory_summary,
            "storage_budget_summary": storage_budget_summary,
            "monitoring_summary": mon_summary,
            "est_ready_s": est["total_ready_s"],
            "est_total_s": est["total_selected_s"],
            "targets_summary": targets_summary,
            "evidence_root": str(config.results_root()),
            "safety_warnings": list(dict.fromkeys(safety_warnings)),
        }

        async def _do_launch_after_confirm() -> None:
            await self._launch_run(
                profile_name,
                selected_ids,
                profile_modified=bool(diff_notes),
                profile_modifications=diff_notes,
            )

        async def _on_launch(confirmed: bool | None) -> None:
            if not confirmed:
                return
            if needs_ext_approval:
                async def _on_ext(ext_ok: bool | None) -> None:
                    if ext_ok:
                        self.run_config["allow_extended_stability"] = True
                        await _do_launch_after_confirm()
                self.push_screen(
                    ConfirmModal(
                        "Explicit Extended Stability Approval Required",
                        f"Profile '{prof['name']}' is in Extended Stability scope ({isk_lbl}) with longer/higher-intensity workloads.\n\n"
                        "Hardware stress testing is never risk-free. Confirm explicit authorization to proceed?",
                    ),
                    _on_ext,
                )
                return
            await _do_launch_after_confirm()

        self.push_screen(ExecutionPreviewModal(preview), _on_launch)

    async def _launch_run(
        self,
        profile_name: str,
        selected_tests: list[str] | None,
        profile_modified: bool = False,
        profile_modifications: list[str] | None = None,
    ) -> None:
        try:
            launch_cfg = dict(self.run_config)
            dcfg = config.get_delivery_settings()
            launch_cfg.setdefault("evidence_destination", dcfg["destination"])
            if dcfg.get("project_id") and not launch_cfg.get("project_id"):
                launch_cfg["project_id"] = dcfg["project_id"]
            if "auto_upload" not in launch_cfg:
                launch_cfg["auto_upload"] = dcfg.get("auto_upload", False)
            if dcfg.get("bandwidth_limit_kbps") and not launch_cfg.get("upload_bandwidth_kbps"):
                launch_cfg["upload_bandwidth_kbps"] = dcfg["bandwidth_limit_kbps"]

            run_dir, state, _, _ = (
                create_run_workspace(
                    profile_name,
                    selected_tests=selected_tests,
                    run_config=launch_cfg,
                    bmc_cfg=self.bmc_cfg,
                    inventory=self.inventory,
                    env_report=self.env_report,
                    profile_modified=profile_modified,
                    profile_modifications=profile_modifications,
                )
                if self.sync_execution
                else await asyncio.to_thread(
                    create_run_workspace,
                    profile_name,
                    selected_tests=selected_tests,
                    run_config=launch_cfg,
                    bmc_cfg=self.bmc_cfg,
                    inventory=self.inventory,
                    env_report=self.env_report,
                    profile_modified=profile_modified,
                    profile_modifications=profile_modifications,
                )
            )
            self.active_run_dir = run_dir
            if self.sync_execution:
                run_worker_sync(run_dir, bmc_cfg=self.bmc_cfg)
                self.notify(f"Run {state.run_id} finished.")
            else:
                start_background_run(run_dir, bmc_cfg=self.bmc_cfg)
                self.notify(f"Started detached run {state.run_id}")
            await self.navigate_to("monitor")
        except Exception as exc:
            self.notify(f"Unable to start run: {exc}", severity="error")

    # ------------------------------------------------------------ Events
    async def on_select_changed(self, event: Select.Changed) -> None:
        if self._rendering:
            return
        sid = event.select.id
        if sid == "sel-profile" and event.value:
            val = str(event.value)
            if val != self.selected_profile:
                self._load_profile_selection(val, reset_durations=False)
                await self._render_inspection()
        elif sid == "sel-cpu-scope" and event.value:
            self.run_config["cpu_scope"] = str(event.value)
        elif sid == "sel-mem-pct" and event.value:
            self.run_config["mem_alloc_pct"] = float(event.value)
            self.run_config.pop("mem_custom_mib", None)
        elif sid == "sel-mem-passes" and event.value:
            self.run_config["memtester_passes"] = int(event.value)
        elif sid == "sel-mem-numa" and event.value:
            v = str(event.value)
            if v == "parallel":
                self.run_config["mem_numa_parallel"] = True
                self.run_config.pop("mem_numa_node", None)
            elif v == "auto":
                self.run_config.pop("mem_numa_parallel", None)
                self.run_config.pop("mem_numa_node", None)
            else:
                self.run_config.pop("mem_numa_parallel", None)
                self.run_config["mem_numa_node"] = v
        elif sid == "sel-fio-size" and event.value:
            self.run_config["fio_size_gb"] = int(event.value)
        elif sid == "sel-net-iface" and event.value:
            self.run_config["network_interface"] = str(event.value)
        elif sid == "sel-net-dir" and event.value:
            self.run_config["network_direction"] = str(event.value)

    async def on_selection_list_selected_changed(self, event: SelectionList.SelectedChanged) -> None:
        if self._rendering:
            return
        if event.selection_list.id == "runs-select":
            sel = self._selected_run_dirs()
            self._refresh_s3_status_box(sel[0] if sel else None)

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-go-setup":
            await self.navigate_to("setup")
        elif bid == "btn-go-insp":
            await self.navigate_to("inspection")
        elif bid == "btn-go-comp":
            await self.navigate_to("components")
        elif bid == "btn-go-rep":
            await self.navigate_to("reports")
        elif bid == "btn-go-mon":
            await self.action_show_monitor()
        elif bid == "btn-go-overview":
            await self.navigate_to("overview")
        elif bid.startswith("invtab-"):
            await self.navigate_to("inventory_health", subtab=bid.replace("invtab-", "", 1))
        elif bid.startswith("comptab-"):
            await self.navigate_to("components", subtab=bid.replace("comptab-", "", 1))
        elif bid == "btn-refresh-health":
            await self.action_refresh_data()
        elif bid == "btn-install-deps":
            self._handle_install_deps()
        elif bid == "btn-scan-vendor":
            res = extract_vendor_packages() if self.sync_execution else await asyncio.to_thread(extract_vendor_packages)
            await self._reload_system_state_async()
            await self._render_setup()
            self.notify(f"Vendor scan: extracted={len(res['extracted'])}, errors={len(res['errors'])}")
        elif bid == "btn-set-evidence":
            self.push_screen(
                TextInputModal("Set Persistent Evidence Directory", "/mnt/usb/serverfat-results", str(config.results_root())),
                self._on_set_evidence_dir,
            )
        elif bid == "btn-cfg-bmc":
            self.push_screen(BmcConfigModal(self.bmc_cfg), self._on_bmc_cfg)
        elif bid == "btn-toggle-vm-val":
            self.run_config["software_validation_mode"] = not bool(self.run_config.get("software_validation_mode"))
            await self._reload_system_state_async()
            await self._render_setup()
            self.notify(
                "VM Software Validation Mode ENABLED (not hardware qualification)."
                if self.run_config["software_validation_mode"]
                else "VM Software Validation Mode disabled."
            )
        elif bid == "btn-show-full-path":
            p = self.active_run_dir if (self._monitor_mode and self.active_run_dir) else config.results_root()
            self.notify(f"Full path: {p}")
        elif bid == "btn-mem-custom":
            self.push_screen(
                TextInputModal("Custom Memory Capacity (e.g. 4096M, 16G, or 'auto')", "16G or 4096M"),
                self._on_mem_custom,
            )
        elif bid == "btn-open-storage-modal":
            self._open_storage_modal()
        elif bid == "btn-approve-storage-writes":
            self._open_storage_write_approval_modal()
        elif bid == "btn-save-net":
            peer = self.query_one("#in-net-peer", Input).value.strip()
            self.run_config["network_peer"] = peer or None
            mp_raw = ""
            try:
                mp_raw = self.query_one("#in-net-multiport", Input).value.strip()
            except Exception:
                mp_raw = ""
            if mp_raw:
                try:
                    parsed_mp = [parse_multiport_pair(tok.strip()) for tok in mp_raw.split(",") if tok.strip()]
                except ValueError as exc:
                    self.notify(str(exc), severity="error")
                    return
                self.run_config["multiport_targets"] = parsed_mp
                if not peer and parsed_mp:
                    self.run_config["network_peer"] = parsed_mp[0]["peer"]
            else:
                self.run_config.pop("multiport_targets", None)
            self.notify(
                f"Saved network target: iface={self.run_config.get('network_interface')} peer={self.run_config.get('network_peer') or 'none'}"
                + (f" ({len(self.run_config['multiport_targets'])} multi-port pair(s))" if self.run_config.get("multiport_targets") else "")
            )
            await self._render_components()
        elif bid == "btn-comp-toggle":
            await self._toggle_table_test("comp-table", self.component_selected.setdefault(self.active_component_tab, []))
        elif bid == "btn-comp-dur":
            tid = self._current_table_test_id("comp-table")
            if tid:
                self._edit_duration_for_test(tid, "components")
        elif bid == "btn-comp-bulk-dur":
            sel = self.component_selected.get(self.active_component_tab, [])
            self._edit_bulk_duration(sel, "components")
        elif bid == "btn-comp-fix":
            tid = self._current_table_test_id("comp-table")
            if tid:
                await self._fix_readiness_for_test(tid)
        elif bid == "btn-comp-preview":
            sel = self.component_selected.get(self.active_component_tab, [])
            self._open_execution_preview(f"Component: {category_label(self.active_component_tab)}", self.selected_profile, sel)
        elif bid == "btn-burnin-dur":
            self._edit_duration_for_test("system_burnin", "stability")
        elif bid == "btn-burnin-preview":
            self._open_execution_preview("System Stability Burn-in", self.selected_profile, ["system_burnin"])
        elif bid == "btn-restore-profile":
            self._load_profile_selection(self.selected_profile, reset_durations=True)
            await self._render_inspection()
            self.notify(f"Restored defaults for profile '{self.selected_profile}'.")
        elif bid == "btn-insp-toggle":
            await self._toggle_table_test("insp-table", self.inspection_selected)
        elif bid == "btn-insp-dur":
            tid = self._current_table_test_id("insp-table")
            if tid:
                self._edit_duration_for_test(tid, "inspection")
        elif bid == "btn-insp-bulk-dur":
            self._edit_bulk_duration(self.inspection_selected, "inspection")
        elif bid == "btn-insp-select-ready":
            prof = self._current_profile_dict()
            self.inspection_selected = [
                s.test_id for s in REGISTRY.values()
                if self._safe_readiness(s, prof).ready
            ]
            await self._render_inspection()
        elif bid == "btn-insp-fix":
            tid = self._current_table_test_id("insp-table")
            if tid:
                await self._fix_readiness_for_test(tid)
        elif bid == "btn-insp-preview":
            self._open_execution_preview("Full Inspection", self.selected_profile, list(self.inspection_selected))
        elif bid == "btn-toggle-exclude-storage-perf":
            cur_excl, _ = is_storage_performance_excluded(self._current_profile_dict(), self.run_config)
            self.run_config["exclude_storage_performance"] = not cur_excl
            if self.run_config["exclude_storage_performance"]:
                self.run_config.pop("approve_storage_writes", None)
                self.run_config.pop("approved_storage_targets", None)
                self.run_config.pop("storage_target", None)
            self.notify(
                "Storage performance and stress testing excluded (unconfigured disks / read-only health & usage retained)."
                if self.run_config["exclude_storage_performance"]
                else "Storage performance testing enabled for compatible targets."
            )
            await self.navigate_to(self.current_section)
        elif bid == "btn-run-assisted":
            sel = list(self.query_one("#assisted-select", SelectionList).selected)
            if not sel:
                self.notify("Select at least one assisted test.", severity="warning")
                return
            outcome = str(self.query_one("#sel-assist-outcome", Select).value)
            notes = self.query_one("#in-assist-notes", Input).value.strip()
            confs = dict(self.run_config.get("assisted_confirmations") or {})
            obs = dict(self.run_config.get("assisted_observations") or {})
            for tid in sel:
                confs[tid] = True
                obs[tid] = {"outcome": outcome, "notes": notes}
            self.run_config["assisted_confirmations"] = confs
            self.run_config["assisted_observations"] = obs
            assist_prof = self.selected_profile if self.selected_profile != "custom" else "standard"
            await self._launch_run(assist_prof, sel)
        elif bid == "btn-stop-run":
            if self.active_run_dir:
                if self.sync_execution:
                    stop_run(self.active_run_dir)
                else:
                    await asyncio.to_thread(stop_run, self.active_run_dir)
                self.notify("Stop signal sent to active worker.")
                self._poll_live_monitor()
        elif bid == "btn-mon-log-mode":
            modes = ("auto", "worker", "stderr")
            self._monitor_log_mode = modes[(modes.index(self._monitor_log_mode) + 1) % len(modes)]
            self.notify(f"Log view: {self._monitor_log_mode}")
            self._poll_live_monitor()
        elif bid == "btn-mon-resume":
            if self.active_run_dir:
                await self._resume_run_dir(self.active_run_dir)
        elif bid == "btn-gen-report":
            for rdir in self._selected_run_dirs()[:1]:
                out = generate_reports(Path(rdir)) if self.sync_execution else await asyncio.to_thread(generate_reports, Path(rdir))
                self.notify(f"Generated: {out['report_html']}")
        elif bid == "btn-export-zip":
            for rdir in self._selected_run_dirs()[:1]:
                zp = export_run_archive(Path(rdir)) if self.sync_execution else await asyncio.to_thread(export_run_archive, Path(rdir))
                self.notify(f"Exported ZIP: {zp}")
        elif bid == "btn-resume-run":
            for rdir in self._selected_run_dirs()[:1]:
                await self._resume_run_dir(Path(rdir))
        elif bid == "btn-attach-ext":
            self.push_screen(TextInputModal("Attach External Dell TSR / CSV / SCP File", "/path/to/tsr.zip"), self._on_attach_ext)
        elif bid == "btn-compare-runs":
            sel = self._selected_run_dirs()
            if len(sel) < 2:
                self.notify("Select at least 2 runs to compare.", severity="warning")
                return
            cmp_dir = config.results_root() / "comparisons"
            out = compare_runs(sel, cmp_dir) if self.sync_execution else await asyncio.to_thread(compare_runs, sel, cmp_dir)
            self.notify(f"Comparison report written: {out['html_path']}")
        elif bid == "btn-s3-enroll":
            self._open_enroll_modal()
        elif bid == "btn-s3-save":
            self._save_s3_inputs()
        elif bid == "btn-s3-validate":
            self._validate_s3_inputs()
        elif bid == "btn-s3-sync":
            await self._sync_offline_queue()
        elif bid in ("btn-s3-upload", "btn-s3-retry"):
            await self._upload_selected_run(retry=(bid == "btn-s3-retry"))
        elif bid == "btn-s3-receipt":
            self._show_selected_upload_receipt()

    async def _resume_run_dir(self, run_dir: Path) -> None:
        if get_active_run():
            self.notify("Cannot resume while an active run is already executing.", severity="error")
            return
        raw = read_json(run_dir / "run-state.json") or {}
        cur_b = boot_id()
        rebooted = bool(raw.get("boot_id") and cur_b and raw.get("boot_id") != cur_b)
        had_abort = bool(raw.get("global_safety_abort"))

        async def _do_resume(confirm_reboot: bool, confirm_abort: bool) -> None:
            try:
                _, queue, notes = prepare_resume(
                    run_dir,
                    retry_failed=True,
                    retry_blocked=True,
                    confirm_after_reboot=confirm_reboot,
                    confirm_after_safety_abort=confirm_abort,
                )
                self.active_run_dir = run_dir
                if self.sync_execution:
                    run_worker_sync(self.active_run_dir, test_ids=queue, bmc_cfg=self.bmc_cfg)
                else:
                    start_background_run(self.active_run_dir, test_ids=queue, bmc_cfg=self.bmc_cfg)
                self.notify(f"Resumed {len(queue)} test(s). {' '.join(notes)}")
                await self.navigate_to("monitor")
            except Exception as exc:
                self.notify(f"Resume blocked: {exc}", severity="error")

        if rebooted or had_abort:
            reasons = []
            if rebooted:
                reasons.append("Server reboot detected since run started.")
            if had_abort:
                reasons.append(f"Prior critical safety abort: {raw.get('global_safety_reason')}")
            self.push_screen(
                ConfirmModal("Confirm Resume After Reboot / Safety Abort", "\n".join(reasons) + "\n\nProceed with resume?"),
                lambda ok: _do_resume(True, True) if ok else None,
            )
            return
        await _do_resume(False, False)

    async def _on_mem_custom(self, val: str | None) -> None:
        if val is None:
            return
        s = val.strip().lower()
        if not s or s == "auto":
            self.run_config.pop("mem_custom_mib", None)
            await self._render_components()
            return
        m = __import__("re").fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(gib|gb|g|mib|mb|m)?", s)
        if not m:
            self.notify(f"Invalid memory capacity '{val}': expected e.g. 4096M or 16G", severity="error")
            return
        num, unit = float(m.group(1)), m.group(2) or "m"
        mib = int(num * 1024) if unit.startswith("g") else int(num)
        if mib < 64:
            self.notify("Minimum custom memory size is 64 MiB", severity="error")
            return
        self.run_config["mem_custom_mib"] = mib
        await self._render_components()

    def _selected_run_dirs(self) -> list[str]:
        try:
            return [str(x) for x in self.query_one("#runs-select", SelectionList).selected]
        except Exception:
            return []

    def _read_s3_form_values(self) -> dict[str, Any]:
        dest = str(self.query_one("#sel-s3-dest", Select).value or "local_only")
        pid = self.query_one("#in-s3-project", Input).value.strip()
        auto = str(self.query_one("#sel-s3-auto", Select).value or "off") == "on"
        api_url = self.query_one("#in-s3-api-url", Input).value.strip()
        return {
            "destination": dest,
            "project_id": pid,
            "auto_upload": auto,
            "api_base_url": api_url,
        }

    def _refresh_s3_status_box(self, run_dir: str | None = None) -> None:
        sel = run_dir or (self._selected_run_dirs()[:1] or [None])[0]
        try:
            self.query_one("#s3-status-box", Static).update(self._format_s3_status_text(sel))
        except Exception:
            pass

    def _save_s3_inputs(self) -> dict[str, Any] | None:
        try:
            vals = self._read_s3_form_values()
            saved = config.save_delivery_settings(vals)
            self._refresh_s3_status_box()
            self.notify(f"Saved S3 delivery config: {saved['destination']} (auto={saved['auto_upload']})")
            return saved
        except Exception as exc:
            self.notify(f"Invalid S3 config: {redact(str(exc))}", severity="error")
            return None

    def _open_enroll_modal(self) -> None:
        dcfg = config.get_delivery_settings()
        cur_api = dcfg.get("api_base_url") or ""
        cur_proj = dcfg.get("project_id") or ""

        async def _after_enroll(vals: dict[str, str] | None) -> None:
            if not vals:
                return
            try:
                allow_lb = bool(getattr(self, "_allow_loopback_s3_for_tests", False))
                res = (
                    enroll_installation(
                        vals["api_base_url"],
                        vals["token"],
                        label=vals.get("label", ""),
                        default_project_id=vals.get("project_id", ""),
                        allow_insecure_loopback_for_tests=allow_lb,
                    )
                    if self.sync_execution
                    else await asyncio.to_thread(
                        enroll_installation,
                        vals["api_base_url"],
                        vals["token"],
                        label=vals.get("label", ""),
                        default_project_id=vals.get("project_id", ""),
                        allow_insecure_loopback_for_tests=allow_lb,
                    )
                )
                self.notify(f"Enrolled workstation {res['installation_id']}")
                await self._render_reports()
            except Exception as exc:
                self.notify(f"Enrollment failed: {redact(str(exc))}", severity="error")

        self.push_screen(EnrollWorkstationModal(cur_api, cur_proj), _after_enroll)

    def _validate_s3_inputs(self) -> None:
        saved = self._save_s3_inputs()
        if saved is None:
            return
        ws = get_enrollment_status(check_permissions=not bool(getattr(self, "_skip_s3_perm_check_for_tests", False)))
        api_url = (saved.get("api_base_url") or ws.get("api_base_url") or "").strip()
        pid = (saved.get("project_id") or "").strip()
        errs: list[str] = []
        if not ws["enrolled"]:
            errs.append("Workstation is not enrolled.")
        elif not ws["key_ready"]:
            errs.append(ws.get("error") or "Private key error.")
        if not api_url:
            errs.append("Delivery API URL is missing.")
        if pid and ws.get("allowed_projects") and pid not in ws["allowed_projects"]:
            errs.append(f"Project '{pid}' is not in allowed_projects {ws['allowed_projects']}.")
        try:
            log = self.query_one("#log-box", RichLog)
            if not errs:
                msg = f"S3 Delivery VALID: installation={ws['installation_id']} key={ws['key_id']} api={api_url}"
                if not get_active_run():
                    _, conn_msg = check_control_plane_connectivity(
                        api_url,
                        ca_bundle=saved.get("ca_bundle") or ws.get("ca_bundle") or "",
                        timeout_s=3.0,
                        allow_insecure_loopback_for_tests=bool(getattr(self, "_allow_loopback_s3_for_tests", False)),
                    )
                    msg += f" | {conn_msg}"
                log.write(msg)
                self.notify("Workstation enrollment & S3 delivery config validated.")
            else:
                err_txt = redact("; ".join(errs))
                log.write(f"S3 Delivery INVALID: {err_txt}")
                self.notify(f"S3 config invalid: {err_txt}", severity="error")
        except Exception:
            pass
        self._refresh_s3_status_box()

    async def _sync_offline_queue(self) -> None:
        allow_lb = bool(getattr(self, "_allow_loopback_s3_for_tests", False))
        skip_perm = bool(getattr(self, "_skip_s3_perm_check_for_tests", False))
        try:
            res = (
                sync_upload_queue(force=True, allow_insecure_loopback_for_tests=allow_lb, check_permissions=not skip_perm)
                if self.sync_execution
                else await asyncio.to_thread(
                    sync_upload_queue,
                    force=True,
                    allow_insecure_loopback_for_tests=allow_lb,
                    check_permissions=not skip_perm,
                )
            )
            if res.get("blocked"):
                self.notify(str(res.get("reason") or "Sync blocked"), severity="warning")
            else:
                self.notify(
                    f"Queue sync: succeeded={res['succeeded']}, failed={res['failed']}",
                    severity="information" if res.get("ok") else "warning",
                )
            await self._render_reports()
        except Exception as exc:
            self.notify(f"Queue sync failed: {redact(str(exc))}", severity="error")

    async def _upload_selected_run(self, *, retry: bool = False) -> None:
        sel = self._selected_run_dirs()[:1]
        if not sel:
            self.notify("Select a run first.", severity="warning")
            return
        saved = self._save_s3_inputs()
        if saved is None:
            return
        run_dir = Path(sel[0])
        pid = saved.get("project_id") or None
        try:
            self.query_one("#s3-status-box", Static).update(
                f"Uploading run {run_dir.name} to AWS S3 (verifying local SHA256SUMS first)..."
            )
        except Exception:
            pass

        def _do_upload() -> dict[str, Any]:
            res = upload_run_via_enrollment(
                run_dir,
                project_id=pid,
                allow_insecure_loopback_for_tests=bool(getattr(self, "_allow_loopback_s3_for_tests", False)),
                check_permissions=not bool(getattr(self, "_skip_s3_perm_check_for_tests", False)),
            )
            run_id = str((res.get("state") or {}).get("run_id") or run_dir.name)
            if res.get("ok"):
                mark_queue_entry(run_id, status="completed", error="")
            return res

        try:
            res = _do_upload() if self.sync_execution else await asyncio.to_thread(_do_upload)
            try:
                log = self.query_one("#log-box", RichLog)
                st = res.get("state") or {}
                log.write(
                    f"S3 {'Retry' if retry else 'Upload'}: {res['status_label']} | "
                    f"{human_bytes(st.get('transferred_bytes'))}/{human_bytes(st.get('total_bytes'))} | "
                    f"verify={st.get('remote_verification_status')}"
                )
                if res.get("error"):
                    log.write(f"Detail: {redact(str(res['error']))}")
            except Exception:
                pass
            await self._render_reports()
            self.notify(
                f"S3 Delivery: {res['status_label']}",
                severity="information" if res.get("ok") else "error",
            )
        except Exception as exc:
            msg = redact(str(exc))
            self.notify(f"Upload failed: {msg}", severity="error")
            self._refresh_s3_status_box(str(run_dir))

    def _show_selected_upload_receipt(self) -> None:
        sel = self._selected_run_dirs()[:1]
        if not sel:
            self.notify("Select a run first.", severity="warning")
            return
        rcpt = read_upload_receipt(Path(sel[0]))
        if not rcpt:
            self.notify("No upload receipt recorded for this run yet.", severity="warning")
            return
        self.push_screen(UploadReceiptModal(rcpt))

    def _handle_install_deps(self) -> None:
        async def _after_confirm(ok: bool | None) -> None:
            if not ok:
                return
            res = install_supported_packages() if self.sync_execution else await asyncio.to_thread(install_supported_packages)
            await self._reload_system_state_async()
            await self._render_setup()
            try:
                log = self.query_one("#log-box", RichLog)
                log.write(f"Installed APT: {res['apt_packages']} | STREAM built: {res['stream_built']} | Errors: {res['errors']}")
            except Exception:
                pass
            self.notify("Dependency setup finished.")

        self.push_screen(
            ConfirmModal("Install Missing Supported Dependencies",
                         "Install missing Ubuntu APT testing tools (--no-install-recommends) and build bundled STREAM?"),
            _after_confirm,
        )

    async def _on_set_evidence_dir(self, val: str | None) -> None:
        if not val:
            return
        try:
            p = config.set_results_root(val)
            await self._reload_system_state_async()
            await self._render_setup()
            self.notify(f"Evidence directory set to {p}")
        except Exception as exc:
            self.notify(f"Invalid evidence path: {exc}", severity="error")

    async def _on_bmc_cfg(self, cfg: dict[str, Any] | None) -> None:
        if cfg is not None:
            self.bmc_cfg = cfg
            await self._reload_system_state_async()
            await self._render_setup()

    def _on_attach_ext(self, path_str: str | None) -> None:
        if not path_str:
            return
        sel = self._selected_run_dirs()
        if not sel:
            self.notify("Select a run first.", severity="warning")
            return
        run_dir = Path(sel[0])
        try:
            kind = "hw_inventory_csv" if path_str.lower().endswith(".csv") else ("scp" if path_str.lower().endswith(".xml") else "tsr")
            meta = attach_external_evidence(run_dir, path_str, kind)
            raw = read_json(run_dir / "run-state.json")
            st = RunState.from_dict(raw)
            st.external_evidence.append(meta)
            from app.util import write_json
            write_json(run_dir / "run-state.json", st.to_dict())
            generate_reports(run_dir, state=st)
            self.notify(f"Attached {meta['original_name']} ({meta['kind']})")
        except Exception as exc:
            self.notify(f"Attach failed: {exc}", severity="error")
