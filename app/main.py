"""ServerFAT CLI & TUI entrypoint."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any

from app import __version__, config
from app.delivery import (
    UPLOAD_STATUS_LABELS,
    check_s3_endpoint_connectivity,
    get_run_delivery_summary,
    load_and_validate_upload_auth,
    read_upload_receipt,
    upload_run_evidence,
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
from app.modules.network import run_peer_server
from app.preparation.readiness import assess_environment, install_supported_packages
from app.profiles import load_profile
from app.reporting.compare import compare_runs
from app.reporting.generator import export_run_archive, generate_reports
from app.safety.guards import validate_storage_target
from app.util import read_json, register_secret, write_json


def _bmc_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    host = getattr(args, "bmc_host", None)
    if not host:
        return None
    pw = getattr(args, "bmc_password", None)
    if getattr(args, "bmc_prompt_password", False) and not pw:
        pw = getpass.getpass("BMC password: ")
    if pw:
        register_secret(pw)
    return {
        "host": host,
        "username": getattr(args, "bmc_user", "root"),
        "password": pw or "",
        "verify_tls": False,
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
    p_disc.add_argument("--bmc-host")
    p_disc.add_argument("--bmc-user", default="root")
    p_disc.add_argument("--bmc-password")

    p_hlth = sub.add_parser("health", help="Collect read-only baseline hardware health snapshot")
    p_hlth.add_argument("--bmc-host")
    p_hlth.add_argument("--bmc-user", default="root")
    p_hlth.add_argument("--bmc-password")

    p_run = sub.add_parser("run", help="Create and execute a test inspection")
    p_run.add_argument("--profile", default="quick", help="Profile name or YAML path")
    p_run.add_argument("--tests", help="Comma-separated test IDs")
    p_run.add_argument("--storage-dir", help="Explicitly approved non-OS storage test directory")
    p_run.add_argument("--net-iface", help="Selected physical network interface")
    p_run.add_argument("--net-source-ip", help="Explicit source IP address on --net-iface")
    p_run.add_argument("--net-peer", help="Remote iperf3 peer IP")
    p_run.add_argument("--vm-software-validation", "--software-validation", dest="vm_software_validation", action="store_true",
                       help="Allow bounded software-validation workloads inside a VM (never hardware qualification)")
    p_run.add_argument("--mem-mib", type=int, help="Custom memory test size in MiB (clamped to safe budget)")
    p_run.add_argument("--mem-pct", type=float, help="Percentage of available memory to allocate (e.g. 0.50)")
    p_run.add_argument("--mem-passes", type=int, help="Number of memtester passes")
    p_run.add_argument("--mem-numa-node", help="Target NUMA node ID for memory tests")
    p_run.add_argument("--mem-numa-parallel", action="store_true", help="Run bounded parallel memtester across NUMA nodes")
    p_run.add_argument("--plan-only", action="store_true", help="Display pre-execution plan and readiness without running tests")
    p_run.add_argument("--duration", help="Apply custom duration (e.g. 30s, 5m, 2h) to all duration-based tests")
    p_run.add_argument("--test-duration", action="append", default=[], help="Per-test duration override TID=VALUE_UNIT (e.g. cpu_stress=10m)")
    p_run.add_argument("--approve-extended-stability", action="store_true", help="Explicitly approve extended-stability profile or elevated load/duration beyond conservative defaults")
    p_run.add_argument("--approve-storage-writes", action="store_true", help="Explicitly approve write-intensive storage workloads under an approved write budget")
    p_run.add_argument("--storage-write-budget-gb", type=float, help="Cumulative approved logical write budget in GiB for this run")
    p_run.add_argument("--cpu-stress-stages", help="Comma-separated progressive CPU load stages %% (e.g. 25,50,75)")
    p_run.add_argument("--udp-bitrate", help="Controlled iperf3 UDP offered load bitrate (default 100M)")
    p_run.add_argument("--evidence-destination", choices=["local_only", "local_and_s3"], help="Evidence delivery mode")
    p_run.add_argument("--project-id", help="Project identifier for centralized S3 evidence path")
    p_run.add_argument("--upload-auth", help="Path to scoped S3 upload authorization JSON file")
    p_run.add_argument("--auto-upload", dest="auto_upload", action="store_true", default=None, help="Automatically upload finalized evidence after run ends")
    p_run.add_argument("--no-auto-upload", dest="auto_upload", action="store_false", help="Disable post-run automatic S3 upload for this run")
    p_run.add_argument("--upload-bandwidth-kbps", type=int, help="Optional upload bandwidth ceiling in Kbps")
    p_run.add_argument("--foreground", action="store_true", help="Run synchronously instead of detached worker")
    p_run.add_argument("--bmc-host")
    p_run.add_argument("--bmc-user", default="root")
    p_run.add_argument("--bmc-password")

    p_wrk = sub.add_parser("worker", help=argparse.SUPPRESS)
    p_wrk.add_argument("--run-dir", required=True)
    p_wrk.add_argument("--tests")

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
    p_exp.add_argument("--auth", help="Path to S3 upload authorization JSON file (with --upload)")

    p_upl = sub.add_parser("upload", help="Upload finalized inspection evidence to AWS S3 using scoped presigned authorization")
    p_upl.add_argument("--run-dir", help="Completed/aborted/stopped run directory to upload or inspect")
    p_upl.add_argument("--auth", help="Path to scoped S3 upload authorization JSON file")
    p_upl.add_argument("--project-id", help="Expected project identifier")
    p_upl.add_argument("--retry", action="store_true", help="Retry a failed or incomplete upload from existing local evidence")
    p_upl.add_argument("--force", action="store_true", help="Re-upload even objects already marked uploaded")
    p_upl.add_argument("--status", action="store_true", help="Show S3 upload delivery status")
    p_upl.add_argument("--receipt", action="store_true", help="Show local S3 upload receipt JSON")
    p_upl.add_argument("--validate-config", action="store_true", help="Validate saved delivery configuration and upload authorization")
    p_upl.add_argument("--check-connectivity", action="store_true", help="Perform read-only TLS check to S3 endpoint (with --validate-config)")
    p_upl.add_argument("--configure", action="store_true", help="Persist non-sensitive S3 delivery settings in settings.json")
    p_upl.add_argument("--destination", choices=["local_only", "local_and_s3"], help="Evidence destination setting")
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
        inv = discover_hardware(bmc_cfg=bmc)
        rcfg: dict[str, Any] = {}
        if args.storage_dir:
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
        if args.vm_software_validation:
            rcfg["software_validation_mode"] = True
        if args.mem_mib:
            rcfg["mem_custom_mib"] = int(args.mem_mib)
        if args.mem_pct:
            rcfg["mem_alloc_pct"] = float(args.mem_pct)
        if args.mem_passes:
            rcfg["memtester_passes"] = int(args.mem_passes)
        if args.mem_numa_node:
            rcfg["mem_numa_node"] = str(args.mem_numa_node)
        if args.mem_numa_parallel:
            rcfg["mem_numa_parallel"] = True
        if args.approve_extended_stability:
            rcfg["allow_extended_stability"] = True
        if args.approve_storage_writes:
            rcfg["approve_storage_writes"] = True
        if args.storage_write_budget_gb is not None:
            if args.storage_write_budget_gb <= 0:
                print("ERROR: --storage-write-budget-gb must be > 0.", file=sys.stderr)
                return 2
            rcfg["storage_write_budget_gb"] = float(args.storage_write_budget_gb)
            rcfg["approve_storage_writes"] = True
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
        auth_file = (args.upload_auth if args.upload_auth is not None else dcfg["upload_auth_path"]).strip()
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
        if auth_file:
            rcfg["upload_auth_path"] = auth_file
        rcfg["auto_upload"] = auto_upl
        if bw_kbps and bw_kbps > 0:
            rcfg["upload_bandwidth_kbps"] = int(bw_kbps)
        if dest_mode == "local_and_s3" and auth_file:
            stag_cur = str((inv.get("system_identity") or {}).get("service_tag") or "").strip()
            aval = load_and_validate_upload_auth(auth_file, expected_project_id=proj_id or None, expected_service_tag=stag_cur or None)
            if aval.valid and aval.config:
                rcfg["authorized_run_id"] = aval.config.run_id
                if not proj_id:
                    rcfg["project_id"] = aval.config.project_id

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
        plan_ids = tids if tids is not None else (
            list((prof.get("tests") or {}).get("mandatory") or [])
            + [o for o in ((prof.get("tests") or {}).get("optional") or []) if o not in ((prof.get("tests") or {}).get("mandatory") or [])]
        )
        rmap = {tid: resolve_test_readiness(REGISTRY[tid], env_rep, inv, prof, rcfg) for tid in plan_ids if tid in REGISTRY}
        est = estimate_inspection_duration(plan_ids, prof, rcfg, REGISTRY, readiness_map=rmap, inventory=inv)
        mon_chk = next((c for c in env_rep.checks if c.key == "monitoring"), None)
        print(f"Plan Summary | Profile={args.profile} (Scope={prof.get('inspection_scope', 'controlled_performance')}) | "
              f"Env={env_rep.execution_class} ({env_rep.qualification_scope})")
        print(f"  Targets: CPU={rcfg.get('cpu_scope', 'all')} | Storage={rcfg.get('storage_target') or 'None'} | "
              f"Net={rcfg.get('network_interface') or 'None'} -> {rcfg.get('network_peer') or 'None'}")
        print(f"  Monitoring: {mon_chk.status.value if mon_chk else 'unknown'} ({mon_chk.detail if mon_chk else '-'})")
        pol = prof.get("safety_policies") or {}
        params = (prof.get("tests") or {}).get("parameters") or {}
        print(
            f"  Safety Limits: CPU_Stages={rcfg.get('cpu_stress_load_stages') or params.get('cpu_stress_load_stages', [25, 50, 75])}% | "
            f"MemPct={float(rcfg.get('mem_alloc_pct') or params.get('mem_alloc_pct') or 0.50) * 100:.0f}% | "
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
            args.profile, selected_tests=tids, run_config=rcfg, bmc_cfg=bmc, inventory=inv, env_report=env_rep
        )
        if args.foreground:
            st = run_worker_sync(run_dir, bmc_cfg=bmc)
            print(f"Run {st.run_id} finished: status={st.status} dir={run_dir}")
        else:
            info = start_background_run(run_dir)
            print(f"Started background run {state.run_id} via {info['backend']} in {run_dir}")
        return 0

    if cmd == "worker":
        tids = [t.strip() for t in args.tests.split(",") if t.strip()] if args.tests else None
        run_worker_sync(Path(args.run_dir), test_ids=tids)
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
        st, queue, notes = prepare_resume(
            Path(args.run_dir),
            retry_failed=args.retry_failed,
            retry_blocked=args.retry_blocked,
            confirm_after_reboot=args.confirm_after_reboot,
            confirm_after_safety_abort=args.confirm_after_safety_abort,
        )
        for n in notes:
            print(f"NOTE: {n}")
        if args.foreground:
            run_worker_sync(Path(args.run_dir), test_ids=queue)
        else:
            start_background_run(Path(args.run_dir), test_ids=queue)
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
            res = upload_run_evidence(Path(args.run_dir), auth_path=args.auth)
            print(f"Upload: {res['status_label']} ({res['status']})")
            if res.get("error"):
                print(f"Upload detail: {res['error']}", file=sys.stderr)
            return 0 if res.get("ok") else 1
        return 0

    if cmd == "upload":
        dcfg = config.get_delivery_settings()
        if args.configure:
            updates: dict[str, Any] = {}
            if args.destination is not None:
                updates["destination"] = args.destination
            if args.project_id is not None:
                updates["project_id"] = args.project_id
            if args.auth is not None:
                updates["upload_auth_path"] = args.auth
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
            if args.json and not (args.validate_config or args.run_dir):
                print(json.dumps(dcfg, indent=2))
                return 0
            print(f"Saved delivery settings: destination={dcfg['destination']} project={dcfg['project_id'] or '-'} auto_upload={dcfg['auto_upload']}")
            if not (args.validate_config or args.run_dir or args.status or args.receipt):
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
            auth_file = args.auth or dcfg.get("upload_auth_path")
            exp_pid = args.project_id if args.project_id is not None else (dcfg.get("project_id") or None)
            exp_stag = None
            exp_rid = None
            if args.run_dir:
                st_raw = read_json(Path(args.run_dir) / "run-state.json", {}) or {}
                exp_stag = st_raw.get("service_tag")
                exp_rid = st_raw.get("run_id")
            val = load_and_validate_upload_auth(
                auth_file,
                expected_project_id=exp_pid,
                expected_service_tag=exp_stag,
                expected_run_id=exp_rid,
            )
            conn_info = None
            if args.check_connectivity and val.valid and val.config:
                ok_c, msg_c = check_s3_endpoint_connectivity(val.config.bucket, val.config.region)
                conn_info = {"reachable": ok_c, "detail": msg_c}
            out = val.to_dict()
            if conn_info is not None:
                out["connectivity"] = conn_info
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                print(f"Valid: {val.valid} | Expired: {val.expired}")
                if val.config:
                    print(f"Target: s3://{val.config.bucket}/{val.config.key_prefix} ({val.config.region})")
                    print(f"Expires: {val.effective_expires_at}")
                for w in val.warnings:
                    print(f"WARNING: {w}")
                for e in val.errors:
                    print(f"ERROR: {e}")
                if conn_info:
                    print(f"Connectivity: {conn_info['detail']}")
            return 0 if (val.valid and (conn_info is None or conn_info["reachable"])) else 1

        if not args.run_dir:
            print("ERROR: upload requires --run-dir (or --configure / --validate-config / --status).", file=sys.stderr)
            return 2

        try:
            res = upload_run_evidence(
                Path(args.run_dir),
                auth_path=args.auth,
                project_id=args.project_id,
                force=args.force,
                max_retries=args.max_retries,
                connect_timeout_s=args.connect_timeout,
                read_timeout_s=args.read_timeout,
                bandwidth_limit_kbps=args.bandwidth_kbps,
            )
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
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

    return 1


if __name__ == "__main__":
    raise SystemExit(main())

