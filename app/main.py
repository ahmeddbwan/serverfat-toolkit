"""ServerFAT CLI & TUI entrypoint."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path
from typing import Any

from app import __version__, config
from app.discovery.health import attach_external_evidence, collect_health_snapshot
from app.discovery.inventory import discover_hardware
from app.duration import parse_duration_token, validate_duration_for_test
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
from app.modules import REGISTRY
from app.modules.network import run_peer_server
from app.preparation.readiness import assess_environment, install_supported_packages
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
    p_run.add_argument("--net-peer", help="Remote iperf3 peer IP")
    p_run.add_argument("--duration", help="Apply custom duration (e.g. 30s, 5m, 2h) to all duration-based tests")
    p_run.add_argument("--test-duration", action="append", default=[], help="Per-test duration override TID=VALUE_UNIT (e.g. cpu_stress=10m)")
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
    p_res.add_argument("--foreground", action="store_true")

    p_peer = sub.add_parser("peer", help="Start ServerFAT Network Test Peer (iperf3 server)")
    p_peer.add_argument("--ports", default="5201", help="Comma-separated TCP/UDP ports")
    p_peer.add_argument("--bind", help="Optional bind IP address")

    p_rep = sub.add_parser("report", help="Regenerate HTML/JSON/CSV/SHA256SUMS for a run")
    p_rep.add_argument("--run-dir", required=True)

    p_exp = sub.add_parser("export", help="Export portable ZIP archive for a run")
    p_exp.add_argument("--run-dir", required=True)
    p_exp.add_argument("--out-dir")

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
            print(f"OS: {rep.os_name} {rep.os_version} | Kernel: {rep.kernel} | Env: {rep.environment_type} (virt={rep.virtualization})")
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
        inv = discover_hardware(bmc_cfg=bmc)
        rcfg: dict[str, Any] = {}
        if args.storage_dir:
            approved = [str(Path(args.storage_dir).resolve())]
            ok, why, _ = validate_storage_target(args.storage_dir, approved, inv)
            if not ok:
                print(f"ERROR: Unsafe storage target rejected: {why}", file=sys.stderr)
                return 2
            rcfg["approved_storage_targets"] = approved
            rcfg["storage_target"] = approved[0]
        if args.net_iface:
            rcfg["network_interface"] = args.net_iface
        if args.net_peer:
            rcfg["network_peer"] = args.net_peer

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

        run_dir, state, _, _ = create_run_workspace(args.profile, selected_tests=tids, run_config=rcfg, bmc_cfg=bmc, inventory=inv)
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
        run_peer_server(ports=ports, bind_ip=args.bind)
        return 0

    if cmd == "report":
        out = generate_reports(Path(args.run_dir))
        print(json.dumps({k: str(v) for k, v in out.items()}, indent=2))
        return 0

    if cmd == "export":
        zp = export_run_archive(Path(args.run_dir), Path(args.out_dir) if args.out_dir else None)
        print(str(zp))
        return 0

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

