"""ServerFAT CLI & TUI entrypoint."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Any

import yaml

from app import __version__, config
from app.delivery import (
    UPLOAD_STATUS_LABELS,
    check_control_plane_connectivity,
    enroll_installation,
    get_enrollment_status,
    get_run_delivery_summary,
    list_queued_runs,
    read_upload_receipt,
    rotate_installation_key,
    sync_upload_queue,
    upload_run_via_enrollment,
    validate_project_id,
)
from app.discovery.health import attach_external_evidence, collect_health_snapshot
from app.discovery.inventory import discover_hardware
from app.duration import (
    estimate_inspection_duration,
    format_duration_human,
    parse_duration_token,
    validate_duration_for_test,
)
from app.execution.acceptance import compute_run_summary
from app.execution.manager import (
    create_run_workspace,
    get_active_run,
    list_runs,
    prepare_resume,
    run_worker_sync,
    start_background_run,
    stop_run,
)
from app.models import RunState
from app.modules import REGISTRY, resolve_test_readiness
from app.modules.network import parse_multiport_pair, run_peer_server
from app.preparation.readiness import assess_environment, install_supported_packages
from app.profiles import DEFAULT_PROFILE, apply_bom_overrides, is_storage_performance_excluded, load_profile
from app.reporting.compare import compare_runs
from app.reporting.generator import export_run_archive, generate_reports
from app.safety.guards import validate_storage_target
from app.util import now_iso, read_json, redact, register_secret, write_json


def _add_bmc_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--bmc-host")
    p.add_argument("--bmc-user", default="root")
    p.add_argument("--bmc-password", help="BMC password (discouraged: leaks in /proc/PID/cmdline; prefer --bmc-password-file or --bmc-prompt-password)")
    p.add_argument("--bmc-password-file", help="Path to 0600 file containing BMC password")
    p.add_argument("--bmc-password-env", default=None, help="Environment variable name holding BMC password")
    p.add_argument("--bmc-prompt-password", action="store_true", help="Prompt interactively for BMC password")
    p.add_argument("--bmc-verify-tls", action="store_true", help="Verify Redfish HTTPS TLS certificate (recommended in production)")
    p.add_argument("--bmc-ca-bundle", default=None, help="Optional custom CA bundle PEM path for Redfish HTTPS verification")


def _bmc_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    host = getattr(args, "bmc_host", None)
    if not host:
        return None
    pw = None
    pw_file = getattr(args, "bmc_password_file", None)
    pw_env = getattr(args, "bmc_password_env", None)
    if pw_file:
        pw = Path(pw_file).expanduser().read_text(encoding="utf-8").rstrip("\r\n")
    elif pw_env:
        pw = os.environ.get(pw_env, "")
    elif getattr(args, "bmc_prompt_password", False):
        pw = getpass.getpass("BMC password: ")
    elif getattr(args, "bmc_password", None):
        pw = getattr(args, "bmc_password")
        print("WARNING: Passing --bmc-password on the command line exposes secrets in the process list; use --bmc-password-file or --bmc-prompt-password.", file=sys.stderr)
    if pw:
        register_secret(pw)
    ca_bundle = getattr(args, "bmc_ca_bundle", None)
    verify_tls = bool(getattr(args, "bmc_verify_tls", False)) or bool(ca_bundle)
    if not verify_tls:
        print("WARNING: Redfish TLS verification is disabled (pass --bmc-verify-tls to enable).", file=sys.stderr)
    return {
        "host": host,
        "username": getattr(args, "bmc_user", "root"),
        "password": pw or "",
        "verify_tls": verify_tls,
        "ca_bundle": str(Path(ca_bundle).expanduser()) if ca_bundle else "",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="serverfat",
        description=f"ServerFAT v{__version__} — Server Hardware Validation & Factory Acceptance Testing Toolkit",
    )
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("tui", help="Launch interactive Terminal User Interface (default)")

    p_chk = sub.add_parser("check", help="Assess environment readiness and tool availability (runs no stress tests)")
    p_chk.add_argument("--json", action="store_true", help="Output JSON")

    p_inst = sub.add_parser("install-deps", help="Install missing supported APT packages and build STREAM")
    p_inst.add_argument("--tools", help="Comma-separated tool keys (default: all missing APT tools + stream)")
    p_inst.add_argument("--yes", action="store_true", help="Proceed without confirmation prompt")
    p_inst.add_argument("--no-offline", action="store_true", help="Skip offline APT bundle")

    p_disc = sub.add_parser("discover", help="Run hardware discovery and print JSON summary")
    _add_bmc_args(p_disc)

    p_hlth = sub.add_parser("health", help="Collect read-only baseline hardware health snapshot")
    _add_bmc_args(p_hlth)

    p_run = sub.add_parser("run", help="Create and execute a test inspection")
    p_run.add_argument("--profile", default=DEFAULT_PROFILE, help=f"Profile name or YAML path (default: {DEFAULT_PROFILE})")
    p_run.add_argument("--tests", help="Comma-separated test IDs (overrides profile mandatory selection)")
    p_run.add_argument("--include-optional", action="store_true", help="Also run optional tests from the selected profile (e.g. MLC, extra network modes, assisted checks)")
    p_run.add_argument("--storage-dir", help="Explicitly approved non-OS storage test directory")
    p_run.add_argument("--net-iface", help="Selected physical network interface")
    p_run.add_argument("--net-source-ip", help="Explicit source IP address on --net-iface")
    p_run.add_argument("--net-peer", help="Remote iperf3 peer IP")
    p_run.add_argument("--net-pair", action="append", default=[], help="Concurrent multi-port pair IFACE:SRC_IP:PEER[:PORT] (repeatable)")
    p_run.add_argument("--vm-software-validation", "--software-validation", dest="vm_software_validation", action="store_true",
                       help="Allow bounded software-validation workloads inside a VM (never hardware qualification)")
    p_run.add_argument("--mem-mib", type=int, help="Custom memory test size in MiB (clamped to safe budget)")
    p_run.add_argument("--mem-pct", type=float, help="Percentage of available memory to allocate (e.g. 0.50)")
    p_run.add_argument("--mem-passes", type=int, help="Number of memtester passes")
    p_run.add_argument("--mem-integrity-budget", type=int, help="Optional time budget in seconds for memory integrity screening (e.g. 300)")
    p_run.add_argument("--mem-numa-node", help="Target NUMA node ID for memory tests")
    p_run.add_argument("--mem-numa-parallel", action="store_true", help="Run bounded parallel memtester across NUMA nodes")
    p_run.add_argument("--plan-only", action="store_true", help="Display pre-execution plan and readiness without running tests")
    p_run.add_argument("--duration", help="Apply custom duration (e.g. 30s, 5m, 2h) to all duration-based tests")
    p_run.add_argument("--test-duration", action="append", default=[], help="Per-test duration override TID=VALUE_UNIT (e.g. cpu_stress=10m)")
    p_run.add_argument("--approve-extended-stability", action="store_true", help="Explicitly approve extended-stability profile or elevated load/duration beyond conservative defaults")
    p_run.add_argument("--approve-storage-writes", action="store_true", help="Explicitly approve write-intensive storage workloads under an approved write budget")
    p_run.add_argument("--storage-write-budget-gb", type=float, help="Cumulative approved logical write budget in GiB for this run")
    p_run.add_argument(
        "--exclude-storage-performance",
        dest="exclude_storage_performance",
        action="store_true",
        default=None,
        help="Exclude all fio/storage performance and stress workloads (for unconfigured disks / no Virtual Disks) while retaining read-only disk inventory, health, and usage verification",
    )
    p_run.add_argument(
        "--include-storage-performance",
        dest="exclude_storage_performance",
        action="store_false",
        help="Re-enable storage performance tests when overriding a storage-excluded profile",
    )
    p_run.add_argument("--cpu-stress-stages", help="Comma-separated progressive CPU load stages %% (e.g. 25,50,75)")
    p_run.add_argument("--udp-bitrate", help="Controlled iperf3 UDP offered load bitrate (default 100M)")
    p_run.add_argument("--evidence-destination", choices=["local_only", "local_and_s3"], help="Evidence delivery mode")
    p_run.add_argument("--project-id", help="Project identifier for centralized S3 evidence path")
    p_run.add_argument("--auto-upload", dest="auto_upload", action="store_true", default=None, help="Automatically upload finalized evidence after run ends")
    p_run.add_argument("--no-auto-upload", dest="auto_upload", action="store_false", help="Disable post-run automatic S3 upload for this run")
    p_run.add_argument("--upload-bandwidth-kbps", type=int, help="Optional upload bandwidth ceiling in Kbps")
    p_run.add_argument("--bom-override", help="YAML file overriding expected_hardware / acceptance_thresholds / safety_policies")
    p_run.add_argument("--foreground", action="store_true", help="Run synchronously instead of detached worker")
    _add_bmc_args(p_run)

    p_wrk = sub.add_parser("worker", help=argparse.SUPPRESS)
    p_wrk.add_argument("--run-dir", required=True)
    p_wrk.add_argument("--tests")
    p_wrk.add_argument("--bmc-config-file")

    p_st = sub.add_parser("status", help="Show active or recent test runs")
    p_st.add_argument("--run-dir", help="Specific run directory")

    p_stop = sub.add_parser("stop", help="Safely stop active test run")
    p_stop.add_argument("--run-dir", required=True)

    p_res = sub.add_parser("resume", help="Resume an interrupted/incomplete run")
    p_res.add_argument("--run-dir", required=True)
    p_res.add_argument("--retry-failed", action="store_true")
    p_res.add_argument("--retry-blocked", action="store_true")
    p_res.add_argument("--confirm-after-reboot", action="store_true")
    p_res.add_argument("--confirm-after-safety-abort", action="store_true")
    p_res.add_argument("--foreground", action="store_true")
    _add_bmc_args(p_res)

    p_peer = sub.add_parser("peer", help="Start ServerFAT Network Test Peer (iperf3 server)")
    p_peer.add_argument("--ports", default="5201", help="Comma-separated TCP/UDP ports")
    p_peer.add_argument("--bind", help="Explicit bind IP address (must not belong to management interface)")
    p_peer.add_argument("--iface", help="Explicit dedicated non-management interface to bind")
    p_peer.add_argument("--timeout", type=int, help="Optional maximum listener duration in seconds")

    p_rep = sub.add_parser("report", help="Regenerate HTML/JSON/CSV/SHA256SUMS for a run")
    p_rep.add_argument("--run-dir", required=True)

    p_exp = sub.add_parser("export", help="Export portable ZIP archive for a run")
    p_exp.add_argument("--run-dir", required=True)
    p_exp.add_argument("--out-dir")
    p_exp.add_argument("--upload", action="store_true", help="Also upload finalized evidence to AWS S3 after exporting")
    p_exp.add_argument("--project-id", help="Project identifier (with --upload)")

    p_ws = sub.add_parser("workstation", help="Manage one-time ServerFAT workstation enrollment and Ed25519 keys")
    ws_sub = p_ws.add_subparsers(dest="ws_cmd")
    p_wse = ws_sub.add_parser("enroll", help="Enroll this workstation once using a single-use enrollment token")
    p_wse.add_argument("--api-url", required=True, help="Control-plane API base URL (https://...)")
    p_wse.add_argument("--token", help="Single-use enrollment token (prefer --token-file or SERVERFAT_ENROLLMENT_TOKEN)")
    p_wse.add_argument("--token-file", help="Path to file containing single-use enrollment token")
    p_wse.add_argument("--token-env", default="SERVERFAT_ENROLLMENT_TOKEN", help="Env var holding enrollment token")
    p_wse.add_argument("--label", default="", help="Optional workstation label (e.g. bench-01)")
    p_wse.add_argument("--project", default="", help="Default project identifier")
    p_wse.add_argument("--ca-bundle", default="", help="Optional CA bundle PEM path for control-plane HTTPS")
    p_wse.add_argument("--json", action="store_true", help="Output JSON")

    p_wss = ws_sub.add_parser("status", help="Show workstation enrollment and local queue status")
    p_wss.add_argument("--json", action="store_true", help="Output JSON")

    p_wsr = ws_sub.add_parser("rotate-key", help="Rotate the workstation Ed25519 signing keypair")
    p_wsr.add_argument("--ca-bundle", default="", help="Optional CA bundle PEM path for control-plane HTTPS")
    p_wsr.add_argument("--json", action="store_true", help="Output JSON")

    p_upl = sub.add_parser("upload", help="Upload finalized inspection evidence to AWS S3 via workstation enrollment")
    p_upl.add_argument("--run-dir", help="Completed/aborted/stopped run directory to upload or inspect")
    p_upl.add_argument("--project-id", help="Project identifier override")
    p_upl.add_argument("--sync", action="store_true", help="Upload queued pending/retryable runs")
    p_upl.add_argument("--retry", action="store_true", help="Retry a failed or incomplete upload from existing local evidence")
    p_upl.add_argument("--force", action="store_true", help="Re-upload even objects already marked uploaded")
    p_upl.add_argument("--status", action="store_true", help="Show S3 upload delivery status")
    p_upl.add_argument("--receipt", action="store_true", help="Show local S3 upload receipt JSON")
    p_upl.add_argument("--validate-config", action="store_true", help="Validate workstation enrollment and saved delivery configuration")
    p_upl.add_argument("--check-connectivity", action="store_true", help="Perform read-only TLS check to control-plane API (with --validate-config)")
    p_upl.add_argument("--configure", action="store_true", help="Persist non-sensitive S3 delivery settings in settings.json")
    p_upl.add_argument("--destination", choices=["local_only", "local_and_s3"], help="Evidence destination setting")
    p_upl.add_argument("--api-url", help="Control-plane API base URL (https://...)")
    p_upl.add_argument("--ca-bundle", help="Optional CA bundle PEM path for HTTPS verification")
    p_upl.add_argument("--auto-upload", choices=["on", "off"], help="Default post-run automatic upload setting")
    p_upl.add_argument("--bandwidth-kbps", type=int, help="Optional upload bandwidth limit in Kbps (0 disables)")
    p_upl.add_argument("--connect-timeout", type=int, help="Upload HTTP connect timeout seconds (1..120)")
    p_upl.add_argument("--read-timeout", type=int, help="Upload HTTP read/socket timeout seconds (5..1800)")
    p_upl.add_argument("--max-retries", type=int, help="Bounded transient retry count per object (0..10)")
    p_upl.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    p_cmp = sub.add_parser("compare", help="Compare multiple server runs or ZIP exports")
    p_cmp.add_argument("runs", nargs="+", help="Run directories or ServerFAT_*.zip files")
    p_cmp.add_argument("--out-dir", default=".", help="Output directory for comparison report")
    p_cmp.add_argument("--threshold", type=float, default=10.0, help="Outlier deviation %% threshold")

    p_att = sub.add_parser("attach", help="Attach external Dell TSR, HW Inventory CSV, or SCP file")
    p_att.add_argument("--run-dir", required=True)
    p_att.add_argument("--file", required=True)
    p_att.add_argument("--kind", choices=["tsr", "hw_inventory_csv", "scp", "other"], default="tsr")

    p_sgn = sub.add_parser("signoff", help="Record engineer approval/rejection on a finalized run")
    p_sgn.add_argument("--run-dir", required=True)
    p_sgn.add_argument("--status", required=True, choices=["APPROVED", "REJECTED", "PENDING_HUMAN_REVIEW"])
    p_sgn.add_argument("--engineer", required=True)
    p_sgn.add_argument("--notes", default="")
    p_sgn.add_argument("--override-justification", default="")

    args = parser.parse_args(argv)
    cmd = args.cmd or "tui"

    if cmd == "tui":
        from app.ui.app import ServerFATApp
        ServerFATApp().run()
        return 0

    if cmd == "check":
        rep = assess_environment()
        if args.json:
            print(json.dumps(rep.to_dict(), indent=2))
        else:
            print(f"OS: {rep.os_name} {rep.os_version} | Kernel: {rep.kernel} | Env: {rep.environment_type} "
                  f"(virt={rep.virtualization}, class={rep.execution_class}, scope={rep.qualification_scope})")
            print(f"Evidence Root: {rep.results_root} (fs={rep.results_mount_fstype}, persistent={rep.persistent_storage_ok})")
            for lim in rep.limitations:
                print(f"LIMITATION: {lim}")
            for c in rep.checks:
                print(f"[{c.status.value.upper():20s}] {c.name}: {c.detail}")
        return 0

    if cmd == "install-deps":
        keys = [k.strip() for k in args.tools.split(",") if k.strip()] if args.tools else None
        if not args.yes:
            ans = input("Install missing supported ServerFAT packages via APT / vendor / STREAM? [y/N]: ")
            if ans.strip().lower() not in ("y", "yes"):
                print("Cancelled.")
                return 1
        res = install_supported_packages(tool_keys=keys, use_offline=not args.no_offline)
        print(json.dumps({"apt_packages": res["apt_packages"], "stream_built": res["stream_built"],
                          "errors": res["errors"]}, indent=2))
        return 1 if res["errors"] else 0

    if cmd == "discover":
        inv = discover_hardware(bmc_cfg=_bmc_from_args(args))
        print(json.dumps(inv, indent=2, default=str))
        return 0

    if cmd == "health":
        bmc = _bmc_from_args(args)
        inv = discover_hardware(bmc_cfg=bmc)
        snap = collect_health_snapshot(inv, label="cli_check", bmc_cfg=bmc)
        print(json.dumps(snap.to_dict(), indent=2, default=str))
        return 0

    if cmd == "run":
        bmc = _bmc_from_args(args)
        prof_name = "standard" if args.profile == "custom" else args.profile
        prof, _, _ = load_profile(prof_name)
        prof_modified = False
        prof_mods: list[str] = []
        if getattr(args, "bom_override", None):
            ov_path = Path(args.bom_override).expanduser()
            ov_data = yaml.safe_load(ov_path.read_text(encoding="utf-8")) or {}
            prof = apply_bom_overrides(prof, ov_data)
            prof_modified = True
            prof_mods.append(f"bom_override:{ov_path.name}")
        inv = discover_hardware(bmc_cfg=bmc)
        rcfg: dict[str, Any] = {}
        if getattr(args, "exclude_storage_performance", None) is not None:
            rcfg["exclude_storage_performance"] = bool(args.exclude_storage_performance)
        st_excl, st_excl_reason = is_storage_performance_excluded(prof, rcfg)
        if st_excl and (args.approve_storage_writes or args.storage_write_budget_gb is not None):
            print("ERROR: Storage write workloads cannot be approved when storage performance testing is excluded.", file=sys.stderr)
            return 2
        if args.storage_dir and not st_excl:
            approved = [str(Path(args.storage_dir).resolve())]
            ok, why, _ = validate_storage_target(args.storage_dir, approved, inv, policy=prof.get("safety_policies"))
            if not ok:
                print(f"ERROR: Unsafe storage target rejected: {why}", file=sys.stderr)
                return 2
            rcfg["approved_storage_targets"] = approved
            rcfg["storage_target"] = approved[0]
        if args.net_iface:
            rcfg["network_interface"] = args.net_iface
        if args.net_source_ip:
            rcfg["network_source_ip"] = args.net_source_ip
        if args.net_peer:
            rcfg["network_peer"] = args.net_peer
        if getattr(args, "net_pair", None):
            try:
                parsed_pairs = [parse_multiport_pair(str(raw_pair)) for raw_pair in args.net_pair]
            except ValueError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            rcfg["multiport_targets"] = parsed_pairs
            if not rcfg.get("network_interface"):
                rcfg["network_interface"] = parsed_pairs[0]["ifname"]
            if not rcfg.get("network_source_ip"):
                rcfg["network_source_ip"] = parsed_pairs[0]["bind_ip"]
            if not rcfg.get("network_peer"):
                rcfg["network_peer"] = parsed_pairs[0]["peer"]
        if args.vm_software_validation:
            rcfg["software_validation_mode"] = True
        if args.mem_mib:
            rcfg["mem_custom_mib"] = int(args.mem_mib)
        if args.mem_pct:
            rcfg["mem_alloc_pct"] = float(args.mem_pct)
        if args.mem_passes:
            rcfg["memtester_passes"] = int(args.mem_passes)
        if getattr(args, "mem_integrity_budget", None) is not None:
            if int(args.mem_integrity_budget) <= 0:
                print("ERROR: --mem-integrity-budget must be > 0 seconds.", file=sys.stderr)
                return 2
            rcfg["mem_integrity_time_budget_s"] = int(args.mem_integrity_budget)
        if args.mem_numa_node:
            rcfg["mem_numa_node"] = str(args.mem_numa_node)
        if args.mem_numa_parallel:
            rcfg["mem_numa_parallel"] = True
        if args.approve_extended_stability:
            rcfg["allow_extended_stability"] = True
        if args.approve_storage_writes and not st_excl:
            rcfg["approve_storage_writes"] = True
        if args.storage_write_budget_gb is not None:
            if args.storage_write_budget_gb <= 0:
                print("ERROR: --storage-write-budget-gb must be > 0.", file=sys.stderr)
                return 2
            rcfg["storage_write_budget_gb"] = float(args.storage_write_budget_gb)
        if args.cpu_stress_stages:
            try:
                stages = [int(x.strip()) for x in args.cpu_stress_stages.split(",") if x.strip()]
                if not stages or any(not (10 <= s <= 100) for s in stages):
                    raise ValueError("stages must be integers in 10..100")
                rcfg["cpu_stress_load_stages"] = sorted(stages)
            except ValueError as exc:
                print(f"ERROR: Invalid --cpu-stress-stages: {exc}", file=sys.stderr)
                return 2
        if args.udp_bitrate:
            rcfg["udp_bitrate"] = str(args.udp_bitrate).strip()

        dcfg = config.get_delivery_settings()
        dest_mode = args.evidence_destination or dcfg["destination"]
        proj_id = (args.project_id if args.project_id is not None else dcfg["project_id"]).strip()
        auto_upl = dcfg["auto_upload"] if args.auto_upload is None else bool(args.auto_upload)
        bw_kbps = args.upload_bandwidth_kbps if args.upload_bandwidth_kbps is not None else dcfg.get("bandwidth_limit_kbps")
        if proj_id:
            try:
                validate_project_id(proj_id)
            except ValueError as exc:
                print(f"ERROR: Invalid --project-id: {exc}", file=sys.stderr)
                return 2
        rcfg["evidence_destination"] = dest_mode
        if proj_id:
            rcfg["project_id"] = proj_id
        rcfg["auto_upload"] = auto_upl
        if bw_kbps and bw_kbps > 0:
            rcfg["upload_bandwidth_kbps"] = int(bw_kbps)

        tids = [t.strip() for t in args.tests.split(",") if t.strip()] if args.tests else None
        test_durations: dict[str, Any] = {}
        if args.duration:
            ok, msg, dspec = parse_duration_token(args.duration, source="cli_bulk_override")
            if not ok or dspec is None:
                print(f"ERROR: {msg}", file=sys.stderr)
                return 2
            targets = tids or list(REGISTRY.keys())
            for tid in targets:
                spec = REGISTRY.get(tid)
                if spec and spec.supports_duration:
                    v_ok, v_msg, v_spec = validate_duration_for_test(spec, dspec.value, dspec.unit, source="cli_bulk_override")
                    if not v_ok or v_spec is None:
                        print(f"ERROR: {v_msg}", file=sys.stderr)
                        return 2
                    test_durations[tid] = v_spec.to_dict()
        for item in args.test_duration or []:
            if "=" not in item:
                print(f"ERROR: Invalid --test-duration '{item}'. Expected TID=VALUE_UNIT.", file=sys.stderr)
                return 2
            tid, tok = item.split("=", 1)
            tid = tid.strip()
            spec = REGISTRY.get(tid)
            if not spec:
                print(f"ERROR: Unknown test ID '{tid}'.", file=sys.stderr)
                return 2
            ok, msg, dspec = parse_duration_token(tok, source="cli_test_override")
            if not ok or dspec is None:
                print(f"ERROR: {msg}", file=sys.stderr)
                return 2
            v_ok, v_msg, v_spec = validate_duration_for_test(spec, dspec.value, dspec.unit, source="cli_test_override")
            if not v_ok or v_spec is None:
                print(f"ERROR: {v_msg}", file=sys.stderr)
                return 2
            test_durations[tid] = v_spec.to_dict()
        if test_durations:
            rcfg["test_durations"] = test_durations

        env_rep = assess_environment(run_config=rcfg, bmc_cfg=bmc)
        mand_ids = list((prof.get("tests") or {}).get("mandatory") or [])
        opt_ids = list((prof.get("tests") or {}).get("optional") or [])
        if tids is not None:
            plan_ids = list(tids)
        else:
            plan_ids = list(mand_ids)
            if getattr(args, "include_optional", False):
                for o in opt_ids:
                    if o not in plan_ids:
                        plan_ids.append(o)
            else:
                if rcfg.get("multiport_targets") and "net_multiport_simultaneous" in opt_ids and "net_multiport_simultaneous" not in plan_ids:
                    plan_ids.append("net_multiport_simultaneous")
                elif rcfg.get("network_peer") and "net_tcp_throughput" in opt_ids and "net_tcp_throughput" not in plan_ids:
                    plan_ids.append("net_tcp_throughput")
        rmap = {tid: resolve_test_readiness(REGISTRY[tid], env_rep, inv, prof, rcfg) for tid in plan_ids if tid in REGISTRY}
        est = estimate_inspection_duration(plan_ids, prof, rcfg, REGISTRY, readiness_map=rmap, inventory=inv)
        mon_chk = next((c for c in env_rep.checks if c.key == "monitoring"), None)
        print(f"Plan Summary | Profile={args.profile} (Scope={prof.get('inspection_scope', 'controlled_performance')}) | "
              f"Env={env_rep.execution_class} ({env_rep.qualification_scope})")
        if prof.get("inspection_scope") == "rapid_screening":
            print("  Rapid FAT Screening: Initial hardware/stability screening (~45-60 min target; not comprehensive qualification)")
        if st_excl:
            print(f"  Storage Performance: EXCLUDED ({st_excl_reason})")
        mp_cnt = len(rcfg.get("multiport_targets") or [])
        print(f"  Targets: CPU={rcfg.get('cpu_scope', 'all')} | Storage={rcfg.get('storage_target') or 'None'} | "
              f"Net={rcfg.get('network_interface') or 'None'} -> {rcfg.get('network_peer') or 'None'}"
              + (f" | MultiPort={mp_cnt} pair(s)" if mp_cnt else ""))
        print(f"  Monitoring: {mon_chk.status.value if mon_chk else 'unknown'} ({mon_chk.detail if mon_chk else '-'})")
        pol = prof.get("safety_policies") or {}
        params = (prof.get("tests") or {}).get("parameters") or {}
        if rcfg.get("mem_alloc_pct") is not None:
            mem_lbl = f"MemPct={float(rcfg['mem_alloc_pct']) * 100:.0f}%"
        elif rcfg.get("mem_custom_mib") is not None:
            mem_lbl = f"Mem=Custom {int(rcfg['mem_custom_mib'])} MiB"
        else:
            mem_lbl = f"MemPct={float(params.get('mem_alloc_pct') if params.get('mem_alloc_pct') is not None else 0.50) * 100:.0f}%"
        print(
            f"  Safety Limits: CPU_Stages={rcfg.get('cpu_stress_load_stages') or params.get('cpu_stress_load_stages', [25, 50, 75])}% | "
            f"{mem_lbl} | "
            f"WriteBudget={rcfg.get('storage_write_budget_gb') or pol.get('storage_write_budget_gb') or ('ApprovalReq' if pol.get('require_storage_write_approval') else 'Derived<=32GiB')} GiB | "
            f"ExtendedApproved={bool(rcfg.get('allow_extended_stability'))}"
        )
        print(
            f"  Evidence Delivery: {rcfg.get('evidence_destination', 'local_only')} | "
            f"Project={rcfg.get('project_id') or '-'} | AutoUpload={rcfg.get('auto_upload', False)}"
        )
        if est.get("uncertain"):
            print(f"  Estimated Duration: {format_duration_human(est['total_low_s'])} .. {format_duration_human(est['total_high_s'])} "
                  "(includes completion-based/uncertain tests)")
        else:
            print(f"  Estimated Duration: {format_duration_human(est['total_ready_s'])} known ready "
                  f"(all selected: {format_duration_human(est['total_selected_s'])})")
        for tid in plan_ids:
            if tid not in REGISTRY:
                continue
            pre = rmap[tid]
            kind = est["per_test_kind"].get(tid, "estimate")
            rng = est["per_test_range_s"].get(tid, [0, 0])
            dtxt = format_duration_human(rng[0]) if rng[0] == rng[1] else f"{format_duration_human(rng[0])}..{format_duration_human(rng[1])}"
            st_lbl = "READY" if pre.ready else pre.effective_readiness().value.upper()
            print(f"  - {tid:26s} [{st_lbl:16s}] ({kind}: {dtxt}) {'' if pre.ready else '— ' + pre.reason}")

        if args.plan_only:
            return 0

        run_dir, state, _, _ = create_run_workspace(
            args.profile,
            selected_tests=plan_ids,
            run_config=rcfg,
            bmc_cfg=bmc,
            inventory=inv,
            env_report=env_rep,
            profile_modified=prof_modified,
            profile_modifications=prof_mods,
            profile_override=prof if prof_modified else None,
            include_optional=bool(getattr(args, "include_optional", False)),
        )
        if args.foreground:
            st = run_worker_sync(run_dir, bmc_cfg=bmc)
            print(f"Run {st.run_id} finished: status={st.status} dir={run_dir}")
        else:
            info = start_background_run(run_dir, bmc_cfg=bmc)
            print(f"Started background run {state.run_id} via {info['backend']} in {run_dir}")
        return 0

    if cmd == "worker":
        tids = [t.strip() for t in args.tests.split(",") if t.strip()] if args.tests else None
        run_worker_sync(Path(args.run_dir), test_ids=tids, bmc_config_file=getattr(args, "bmc_config_file", None))
        return 0

    if cmd == "status":
        if args.run_dir:
            print(json.dumps(read_json(Path(args.run_dir) / "run-state.json", {}), indent=2))
        else:
            print(json.dumps({"active": get_active_run(), "recent_runs": list_runs()[:10]}, indent=2))
        return 0

    if cmd == "stop":
        stop_run(Path(args.run_dir))
        print(f"Stopped {args.run_dir}")
        return 0

    if cmd == "resume":
        bmc_res = _bmc_from_args(args)
        st, queue, notes = prepare_resume(
            Path(args.run_dir),
            retry_failed=args.retry_failed,
            retry_blocked=args.retry_blocked,
            confirm_after_reboot=args.confirm_after_reboot,
            confirm_after_safety_abort=args.confirm_after_safety_abort,
            bmc_cfg=bmc_res,
        )
        for n in notes:
            print(f"NOTE: {n}")
        if args.foreground:
            run_worker_sync(Path(args.run_dir), test_ids=queue, bmc_cfg=bmc_res)
        else:
            start_background_run(Path(args.run_dir), test_ids=queue, bmc_cfg=bmc_res)
        print(f"Resumed {st.run_id} ({len(queue)} queued)")
        return 0

    if cmd == "peer":
        ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
        try:
            run_peer_server(ports=ports, bind_ip=args.bind, bind_iface=args.iface, max_duration_s=args.timeout)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2
        return 0

    if cmd == "report":
        out = generate_reports(Path(args.run_dir))
        print(json.dumps({k: str(v) for k, v in out.items()}, indent=2))
        return 0

    if cmd == "export":
        zp = export_run_archive(Path(args.run_dir), Path(args.out_dir) if args.out_dir else None)
        print(str(zp))
        if args.upload:
            res = upload_run_via_enrollment(Path(args.run_dir), project_id=getattr(args, "project_id", None))
            print(f"Upload: {res['status_label']} ({res['status']})")
            if res.get("error"):
                print(f"Upload detail: {res['error']}", file=sys.stderr)
            return 0 if res.get("ok") else 1
        return 0

    if cmd == "workstation":
        ws_cmd = getattr(args, "ws_cmd", None) or "status"
        if ws_cmd == "enroll":
            tok = ""
            if getattr(args, "token_file", None):
                tok = Path(args.token_file).expanduser().read_text(encoding="utf-8").strip()
            elif getattr(args, "token", None):
                tok = str(args.token).strip()
                print("WARNING: Passing --token on command line exposes secrets; prefer --token-file or SERVERFAT_ENROLLMENT_TOKEN.", file=sys.stderr)
            elif getattr(args, "token_env", None) and os.environ.get(args.token_env):
                tok = os.environ[args.token_env].strip()
            elif sys.stdin.isatty():
                tok = getpass.getpass("Enrollment token: ").strip()
            if not tok:
                print("ERROR: Enrollment token required (--token-file, SERVERFAT_ENROLLMENT_TOKEN, or prompt).", file=sys.stderr)
                return 2
            register_secret(tok)
            try:
                out = enroll_installation(
                    args.api_url,
                    tok,
                    label=args.label,
                    default_project_id=args.project,
                    ca_bundle=args.ca_bundle,
                )
            except Exception as exc:
                print(f"ERROR: {redact(str(exc))}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(f"Enrolled workstation {out['installation_id']} (key_id={out['key_id']}, label={out['label']})")
            return 0

        if ws_cmd == "rotate-key":
            try:
                out = rotate_installation_key(ca_bundle=args.ca_bundle)
            except Exception as exc:
                print(f"ERROR: {redact(str(exc))}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(f"Rotated workstation key: installation={out['installation_id']} key_id={out['key_id']}")
            return 0

        status_out = get_enrollment_status()
        queued = list_queued_runs(include_completed=False)
        status_out["queued_pending_count"] = len(queued)
        if getattr(args, "json", False):
            print(json.dumps(status_out, indent=2))
        else:
            if status_out["enrolled"]:
                print(
                    f"Enrolled: {status_out['installation_id']} | label={status_out['label']} | "
                    f"key_id={status_out['key_id']} (ready={status_out['key_ready']}) | "
                    f"api={status_out['api_base_url']} | queued={len(queued)}"
                )
            else:
                print(f"Not enrolled ({status_out.get('error', '')}) | queued={len(queued)}")
        return 0 if status_out.get("enrolled") and status_out.get("key_ready") else 1

    if cmd == "upload":
        dcfg = config.get_delivery_settings()
        if args.configure:
            updates: dict[str, Any] = {}
            if args.destination is not None:
                updates["destination"] = args.destination
            if args.project_id is not None:
                updates["project_id"] = args.project_id
            if getattr(args, "api_url", None) is not None:
                updates["api_base_url"] = args.api_url
            if getattr(args, "ca_bundle", None) is not None:
                updates["ca_bundle"] = args.ca_bundle
            if args.auto_upload is not None:
                updates["auto_upload"] = args.auto_upload == "on"
            if args.bandwidth_kbps is not None:
                updates["bandwidth_limit_kbps"] = args.bandwidth_kbps
            if args.connect_timeout is not None:
                updates["connect_timeout_s"] = args.connect_timeout
            if args.read_timeout is not None:
                updates["read_timeout_s"] = args.read_timeout
            if args.max_retries is not None:
                updates["max_retries"] = args.max_retries
            try:
                dcfg = config.save_delivery_settings(updates)
            except ValueError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 2
            if args.json and not (args.validate_config or args.run_dir or args.sync):
                print(json.dumps(dcfg, indent=2))
                return 0
            print(f"Saved delivery settings: destination={dcfg['destination']} project={dcfg['project_id'] or '-'} auto_upload={dcfg['auto_upload']}")
            if not (args.validate_config or args.run_dir or args.status or args.receipt or args.sync):
                return 0

        if args.status:
            if not args.run_dir:
                runs = list_runs()[:10]
                out = [{"run_id": r["run_id"], "service_tag": r["service_tag"], "upload_status": r["upload_status"], "upload_status_label": r["upload_status_label"], "run_dir": r["run_dir"]} for r in runs]
                if args.json:
                    print(json.dumps(out, indent=2))
                else:
                    for item in out:
                        print(f"{item['run_id']} ({item['service_tag']}): {item['upload_status_label']}")
                return 0
            summary = get_run_delivery_summary(Path(args.run_dir))
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                print(
                    f"Delivery: {summary['status_label']} ({summary['status']}) | "
                    f"Bytes={summary['transferred_bytes']}/{summary['total_bytes']} | "
                    f"Verification={summary['remote_verification_status']}"
                )
                if summary["last_error"]:
                    print(f"Error: {summary['last_error']}")
            return 0

        if args.receipt:
            if not args.run_dir:
                print("ERROR: --receipt requires --run-dir.", file=sys.stderr)
                return 2
            rcpt = read_upload_receipt(Path(args.run_dir))
            if not rcpt:
                print("No upload-receipt.json found for this run.", file=sys.stderr)
                return 1
            print(json.dumps(rcpt, indent=2))
            return 0

        if args.validate_config:
            enr = get_enrollment_status()
            eff_api = str(getattr(args, "api_url", None) or enr.get("api_base_url") or dcfg.get("api_base_url") or "").strip()
            eff_ca = str(getattr(args, "ca_bundle", None) or enr.get("ca_bundle") or dcfg.get("ca_bundle") or "").strip()
            exp_pid = str(args.project_id if args.project_id is not None else (dcfg.get("project_id") or "")).strip()
            errors: list[str] = []
            warnings: list[str] = []
            if not enr.get("enrolled"):
                errors.append(enr.get("error") or "Workstation is not enrolled.")
            elif not enr.get("key_ready"):
                errors.append(enr.get("error") or "Workstation Ed25519 private key is unavailable.")
            if not eff_api:
                errors.append("api_base_url is not configured.")
            if exp_pid:
                try:
                    validate_project_id(exp_pid)
                except ValueError as exc:
                    errors.append(f"Invalid project_id: {exc}")
                allowed_p = enr.get("allowed_projects") or []
                if allowed_p and exp_pid not in allowed_p:
                    errors.append(f"Project '{exp_pid}' is not in workstation allowed_projects={allowed_p}.")
            elif dcfg.get("destination") == "local_and_s3":
                errors.append("project_id is required when destination=local_and_s3.")

            conn_info = None
            if args.check_connectivity and eff_api:
                ok_c, msg_c = check_control_plane_connectivity(eff_api, ca_bundle=eff_ca)
                conn_info = {"reachable": ok_c, "detail": msg_c}

            valid = not errors
            out = {
                "valid": valid,
                "enrollment": enr,
                "delivery_settings": dcfg,
                "project_id": exp_pid,
                "api_base_url": eff_api,
                "warnings": warnings,
                "errors": errors,
            }
            if conn_info is not None:
                out["connectivity"] = conn_info
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(f"Valid: {valid} | Enrolled: {enr.get('enrolled')} | KeyReady: {enr.get('key_ready')}")
                if eff_api:
                    print(f"API: {eff_api} | Project: {exp_pid or '-'}")
                for w in warnings:
                    print(f"WARNING: {w}")
                for e in errors:
                    print(f"ERROR: {e}")
                if conn_info:
                    print(f"Connectivity: {conn_info['detail']}")
            return 0 if (valid and (conn_info is None or conn_info["reachable"])) else 1

        if args.sync:
            res = sync_upload_queue(force=args.force)
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"Queue Sync: ok={res.get('ok')} processed={res.get('processed')} "
                    f"succeeded={res.get('succeeded')} failed={res.get('failed')} skipped={res.get('skipped')}"
                )
                if res.get("reason"):
                    print(f"Detail: {res['reason']}", file=sys.stderr)
            if res.get("blocked"):
                return 2
            return 0 if res.get("ok") else 1

        if not args.run_dir:
            print("ERROR: upload requires --run-dir (or --sync / --configure / --validate-config / --status).", file=sys.stderr)
            return 2

        try:
            res = upload_run_via_enrollment(
                Path(args.run_dir),
                project_id=args.project_id,
                force=args.force,
                max_retries=args.max_retries,
                connect_timeout_s=args.connect_timeout,
                read_timeout_s=args.read_timeout,
                bandwidth_limit_kbps=args.bandwidth_kbps,
            )
        except Exception as exc:
            print(f"ERROR: {redact(str(exc))}", file=sys.stderr)
            return 2

        if args.json:
            print(json.dumps(res, indent=2))
        else:
            st = res["state"]
            print(
                f"Upload {st['run_id']}: {res['status_label']} ({res['status']}) | "
                f"Bytes={st['transferred_bytes']}/{st['total_bytes']} | "
                f"Verification={st['remote_verification_status']}"
            )
            print(f"Receipt: {res['receipt_path']}")
            if res.get("error"):
                print(f"Error: {res['error']}", file=sys.stderr)
        return 0 if res.get("ok") else 1

    if cmd == "compare":
        out = compare_runs(args.runs, args.out_dir, deviation_threshold_pct=args.threshold)
        print(json.dumps({k: out[k] for k in ("json_path", "csv_path", "html_path")}, indent=2))
        return 0

    if cmd == "attach":
        rdir = Path(args.run_dir)
        meta = attach_external_evidence(rdir, args.file, args.kind)
        st = RunState.from_dict(read_json(rdir / "run-state.json"))
        st.external_evidence.append(meta)
        write_json(rdir / "run-state.json", st.to_dict())
        generate_reports(rdir, state=st)
        print(json.dumps(meta, indent=2))
        return 0

    if cmd == "signoff":
        rdir = Path(args.run_dir).resolve()
        raw_st = read_json(rdir / "run-state.json")
        if not raw_st:
            print(f"ERROR: Missing run-state.json in {rdir}", file=sys.stderr)
            return 2
        st = RunState.from_dict(raw_st)
        prof_path = rdir / "profile.yaml"
        prof, _, _ = load_profile(prof_path if prof_path.is_file() else st.profile_name)
        env_d = read_json(rdir / "environment.json", {}) or {}
        inv_d = read_json(rdir / "inventory.json", {}) or {}
        acc = compute_run_summary(st, prof, env_d, inv_d)
        ov_just = str(args.override_justification or "").strip()
        if args.status == "APPROVED":
            blocked_acc = (
                st.global_safety_abort
                or st.status in ("aborted", "running", "stopping", "launching")
                or not acc.get("execution_finalized")
                or acc.get("engineering_acceptance_status") != "CRITERIA_SATISFIED_PENDING_SIGNOFF"
            )
            if blocked_acc and not ov_just:
                print(
                    f"ERROR: Cannot mark APPROVED while status={st.status}, acceptance={acc.get('engineering_acceptance_status')} "
                    "without --override-justification.",
                    file=sys.stderr,
                )
                return 2
        notes = str(args.notes or "").strip()
        if ov_just:
            notes = f"{notes} [OVERRIDE: {ov_just}]".strip() if notes else f"[OVERRIDE: {ov_just}]"
        st.human_approval = {
            "status": args.status,
            "engineer": str(args.engineer).strip(),
            "notes": notes,
            "timestamp": now_iso(),
        }
        write_json(rdir / "run-state.json", st.to_dict())
        out = generate_reports(rdir, state=st)
        print(json.dumps({"human_approval": st.human_approval, "results_json": str(out["results_json"])}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

