"""Network testing module: NIC verification, iperf3 throughput, jumbo frames, RDMA, and peer mode (SF-020 hardened)."""
from __future__ import annotations

import json
import re
import signal
import subprocess
import time
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_iperf3_json, parse_perftest
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import (
    AcceptanceStatus,
    BlockerScope,
    CommandPlan,
    ExecutionStatus,
    PreconditionResult,
    RunInterruptedError,
    SafetyAbortError,
    TestReadinessState,
    TestResult,
    TestSpec,
)
from app.safety.guards import (
    detect_management_interfaces,
    management_interfaces_for_run,
    validate_network_route,
    verify_traffic_binding,
)
from app.util import capture, terminate_process_group, which

_IPERF_PRESETS = (("15s", 15, "seconds"), ("30s", 30, "seconds"), ("1m", 1, "minutes"), ("5m", 5, "minutes"))


def _iface_addrs(iface_obj: dict[str, Any] | None) -> list[str]:
    if not iface_obj:
        return []
    return [str(a["local"]) for a in (iface_obj.get("addrs") or []) if a.get("local")]


def _pick_source_ip(iface_obj: dict[str, Any] | None, peer: str | None) -> str | None:
    if not iface_obj:
        return None
    want_fam = "inet6" if (peer and ":" in str(peer)) else "inet"
    for a in iface_obj.get("addrs") or []:
        if a.get("family") == want_fam and a.get("local"):
            return str(a["local"])
    return None


def _select_test_interface(inventory: dict[str, Any], run_config: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Require explicit test interface selection (never silently auto-pick ifaces[0])."""
    ifaces = (inventory.get("network") or {}).get("physical_ports") or (inventory.get("network") or {}).get("interfaces") or []
    peer = str(run_config.get("network_peer") or "")
    chosen = run_config.get("network_interface")
    if chosen:
        for i in ifaces:
            if i.get("ifname") == chosen:
                src = run_config.get("network_source_ip") or _pick_source_ip(i, peer)
                return i, src
        return None, None
    if run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"):
        for i in ifaces:
            if i.get("ifname") == "lo":
                return i, peer
        return {"ifname": "lo", "mtu": 65536, "addrs": [{"family": "inet", "local": peer}]}, peer
    return None, None


def _is_port_link_up(p: dict[str, Any]) -> bool:
    if p.get("link_up") is True:
        return True
    op = str(p.get("operstate") or "").strip().lower()
    if op == "up":
        return True
    if p.get("carrier") is True and op != "down":
        return True
    if p.get("link_detected") is True and op != "down":
        return True
    return False


def _port_type(p: dict[str, Any]) -> str:
    if p.get("interface_type"):
        return str(p["interface_type"])
    name = str(p.get("ifname") or "")
    if str(p.get("link_type") or "").lower() == "infiniband":
        return "infiniband"
    if name.startswith(("wl", "wlan")):
        return "wireless"
    return "ethernet" if p.get("is_physical", True) else "virtual"


def _run_net_inventory(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    net = inventory.get("network") or {}
    ports = net.get("physical_ports") or []
    exp = profile.get("expected_hardware") or {}
    mismatches: list[str] = []
    warnings: list[str] = []
    info_notes: list[str] = []

    if exp.get("expected_nic_ports") is not None and len(ports) < int(exp["expected_nic_ports"]):
        mismatches.append(f"Expected {exp['expected_nic_ports']} physical ports, detected {len(ports)}")
    if exp.get("expected_nic_models"):
        models_txt = " ".join(
            f"{p.get('driver') or ''} {p.get('model') or ''} {p.get('name') or ''}" for p in ports
        ).lower()
        for req_m in exp["expected_nic_models"]:
            if req_m and req_m.lower() not in models_txt:
                warnings.append(f"Expected NIC model '{req_m}' not directly confirmed in OS port attributes")

    port_rows = []
    active_ports: list[str] = []
    down_ports: list[str] = []
    for p in ports:
        op_norm = str(p.get("operstate") or "unknown").lower()
        is_up = _is_port_link_up(p)
        itype = _port_type(p)
        if is_up:
            active_ports.append(str(p.get("ifname")))
        else:
            down_ports.append(f"{p.get('ifname')} ({itype}, state={op_norm})")
        port_rows.append({
            "ifname": p.get("ifname"),
            "interface_type": itype,
            "pci_address": p.get("pci_address"),
            "permanent_mac": p.get("permanent_mac"),
            "driver": p.get("driver"),
            "firmware_version": p.get("firmware_version"),
            "speed": p.get("speed"),
            "duplex": p.get("duplex"),
            "admin_state": p.get("admin_state") or ("up" if "UP" in (p.get("flags") or []) else "unknown"),
            "operstate": op_norm,
            "carrier": p.get("carrier"),
            "link_up": is_up,
            "link_detected": p.get("link_detected"),
            "mtu": p.get("mtu"),
            "rdma_capable": p.get("rdma_capable"),
            "is_management": p.get("is_management"),
            "role": "management" if p.get("is_management") else ("dedicated_test_candidate" if is_up else "unused_or_disconnected"),
        })

    if down_ports:
        msg = f"Unused/disconnected physical port(s) without link UP (cabling/switch dependent): {', '.join(down_ports)}"
        if exp.get("expected_nic_ports") is not None and len(active_ports) < int(exp["expected_nic_ports"]):
            warnings.append(msg)
        else:
            info_notes.append(msg)

    return {
        "physical_port_count": len(ports),
        "active_port_count": len(active_ports),
        "active_ports": active_ports,
        "disconnected_ports": down_ports,
        "management_interfaces": net.get("management_interfaces", []),
        "ports": port_rows,
        "bom_mismatches": mismatches,
        "warnings": warnings,
        "info_notes": info_notes,
        "_stdout_log": (
            f"Physical NIC ports={len(ports)} | Active={active_ports} | "
            f"Disconnected={down_ports} | Management={net.get('management_interfaces')}\n"
        ),
    }


def _eval_net_inventory(res: TestResult, profile: dict[str, Any] | None = None, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if (res.metrics.get("physical_port_count") or 0) == 0:
        return AcceptanceStatus.FAIL, ["No physical network ports discovered."]
    mm = res.metrics.get("bom_mismatches") or []
    if mm:
        return AcceptanceStatus.FAIL, mm
    warns = res.metrics.get("warnings") or []
    if warns:
        return AcceptanceStatus.REVIEW_REQUIRED, warns
    info = res.metrics.get("info_notes") or []
    exp = (profile or {}).get("expected_hardware") or {}
    if exp.get("expected_nic_ports") is None and not exp.get("expected_nic_models"):
        return AcceptanceStatus.NOT_EVALUATED, [
            "Network inventory recorded (functional discovery only); no BOM NIC expectation configured.",
            *info,
        ]
    return AcceptanceStatus.PASS, ["All discovered physical network ports match configured BOM expectations.", *info]


def _iperf_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    peer = run_config.get("network_peer")
    if not peer:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:network",
            reason="No network test peer IP configured.",
            remediation="Run 'serverfat.sh peer --bind <IP>' on a connected peer server and configure Peer IP.",
        )
    if run_config.get("allow_loopback_peer") and str(peer) in ("127.0.0.1", "::1"):
        return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)
    if not run_config.get("network_interface"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:network",
            reason="No dedicated test network interface explicitly selected.",
            remediation="Select a dedicated non-management physical NIC port in Network Testing.",
        )
    iface_obj, local_ip = _select_test_interface(inventory, run_config)
    if not iface_obj:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:network",
            reason=f"Selected network interface '{run_config.get('network_interface')}' not found.",
        )
    ifname = iface_obj["ifname"]
    mgmt = management_interfaces_for_run(inventory, run_config)
    ok, msg = validate_network_route(
        ifname, local_ip, str(peer), mgmt, iface_addrs=_iface_addrs(iface_obj) or None
    )
    if not ok:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.BLOCKED,
            action_target="config:network",
            reason=msg,
            remediation="Select a non-management test NIC with valid IP/routing to the peer.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _build_iperf_plan(mode: str, test_id: str):
    def _builder(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
        from app.modules import REGISTRY
        spec = REGISTRY[test_id]
        dspec = resolve_test_duration(spec, profile, run_config)
        assert dspec is not None
        dur = dspec.seconds
        peer = str(run_config.get("network_peer") or "")
        if not peer:
            raise RuntimeError("No network test peer IP configured.")
        port = int(run_config.get("network_peer_port") or 5201)
        params = (profile.get("tests") or {}).get("parameters") or {}
        streams = int(run_config.get("iperf_streams") or params.get("iperf_streams") or 4)
        direction = str(run_config.get("network_direction") or "tx").lower()
        iface_obj, bind_ip = _select_test_interface(inventory, run_config)
        is_loopback = bool(run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"))
        ifname = iface_obj["ifname"] if iface_obj else ("lo" if is_loopback else "")

        if not is_loopback:
            if not ifname or not iface_obj:
                raise RuntimeError("No dedicated test network interface selected.")
            mgmt = management_interfaces_for_run(inventory, run_config)
            ok, msg = validate_network_route(
                ifname, bind_ip, peer, mgmt, iface_addrs=_iface_addrs(iface_obj) or None
            )
            if not ok:
                raise RuntimeError(msg)

        argv = ["iperf3", "-c", peer, "-p", str(port), "-t", str(dur), "-P", str(streams), "-J"]
        if not is_loopback and bind_ip:
            argv.extend(["-B", bind_ip, "--bind-dev", ifname])
        if mode == "bidir" or (mode == "tcp" and direction == "bidir"):
            argv.append("--bidir")
        elif mode == "tcp" and direction == "rx":
            argv.append("-R")
        udp_rate = str(run_config.get("udp_bitrate") or params.get("udp_bitrate") or "100M").strip()
        if mode == "udp":
            if udp_rate in ("0", "0M", "0G", "unlimited") and not run_config.get("allow_extended_stability"):
                raise RuntimeError("Uncontrolled unlimited UDP offered load (-b 0) requires explicit extended stability approval.")
            argv.extend(["-u", "-b", udp_rate])

        def _pre_exec() -> tuple[bool, str]:
            if is_loopback:
                return True, ""
            cur_mgmt = management_interfaces_for_run(inventory, run_config)
            return validate_network_route(ifname, bind_ip, peer, cur_mgmt, iface_addrs=_iface_addrs(iface_obj) or None)

        return CommandPlan(
            argv=argv,
            timeout_s=compute_process_timeout(dur, min_overhead_s=60),
            target=f"{ifname} -> {peer}:{port}",
            configured_duration=dspec.to_dict(),
            parameters={
                "mode": mode,
                "direction": "bidir" if mode == "bidir" else direction,
                "peer": peer,
                "port": port,
                "duration_s": dur,
                "configured_duration": dspec.to_dict(),
                "streams": streams,
                "udp_bitrate": udp_rate if mode == "udp" else None,
                "bind_ip": bind_ip,
                "expected_source_ip": bind_ip,
                "expected_interface": ifname,
                "is_loopback": is_loopback,
            },
            pre_exec_check=_pre_exec,
            limitations=["Throughput depends on peer server capacity, switch port speed, and cabling."],
        )
    return _builder


def _parse_iperf(stdout: str, stderr: str, plan: CommandPlan | None = None, *_: Any) -> dict[str, Any]:
    m = parse_iperf3_json(stdout)
    params = plan.parameters if plan else {}
    if not params.get("is_loopback") and params.get("expected_source_ip") and not m.get("error"):
        b_ok, b_msg = verify_traffic_binding(stdout, params.get("expected_source_ip"))
        m["binding_verified"] = b_ok
        m["binding_detail"] = b_msg
    return m


def _eval_iperf(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("binding_verified") is False:
        return AcceptanceStatus.FAIL, [f"Interface binding verification failed: {res.metrics.get('binding_detail')}"]
    if res.metrics.get("error"):
        return AcceptanceStatus.FAIL, [f"iperf3 error: {res.metrics['error']}"]
    gbps = res.metrics.get("gbps")
    if gbps is None:
        return AcceptanceStatus.FAIL, ["iperf3 produced no throughput measurement."]
    th = (profile.get("acceptance_thresholds") or {}).get("network_tcp_min_gbps")
    loss = res.metrics.get("packet_loss_pct")
    max_loss = (profile.get("acceptance_thresholds") or {}).get("network_max_packet_loss_pct")
    if loss is not None and max_loss is not None and float(loss) > float(max_loss):
        return AcceptanceStatus.FAIL, [f"UDP packet loss {loss}% > threshold {max_loss}%."]
    if th is None:
        return AcceptanceStatus.NOT_EVALUATED, [f"Measured {gbps} Gbps (no minimum throughput threshold configured)."]
    if float(gbps) >= float(th):
        return AcceptanceStatus.PASS, [f"Measured {gbps} Gbps >= threshold {th} Gbps."]
    return AcceptanceStatus.FAIL, [f"Measured {gbps} Gbps < threshold {th} Gbps."]


def parse_multiport_pair(raw: str) -> dict[str, Any]:
    """Parse ``IFACE:SRC_IP:PEER[:PORT]`` into a normalized multiport target entry."""
    parts = [p.strip() for p in str(raw or "").split(":")]
    if len(parts) not in (3, 4) or not all(parts[:3]):
        raise ValueError(f"Invalid multi-port pair '{raw}'. Expected IFACE:SRC_IP:PEER[:PORT].")
    port_val = 5201
    if len(parts) == 4:
        try:
            port_val = int(parts[3])
            if not (1 <= port_val <= 65535):
                raise ValueError("port out of range")
        except ValueError as exc:
            raise ValueError(f"Invalid port in multi-port pair '{raw}'. Expected 1..65535.") from exc
    return {
        "ifname": parts[0],
        "bind_ip": parts[1],
        "peer": parts[2],
        "port": port_val,
    }


def _multiport_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    pairs = run_config.get("multiport_targets") or []
    if not pairs:
        return _iperf_precheck(profile, inventory, run_config)
    mgmt = management_interfaces_for_run(inventory, run_config)
    ifaces_by_name = {i.get("ifname"): i for i in (inventory.get("network") or {}).get("interfaces") or []}
    for idx, p in enumerate(pairs):
        iface = p.get("ifname")
        peer = str(p.get("peer") or "")
        if run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"):
            continue
        iobj = ifaces_by_name.get(iface)
        src_ip = p.get("bind_ip") or _pick_source_ip(iobj, peer)
        ok, msg = validate_network_route(
            str(iface or ""), src_ip, peer, mgmt, iface_addrs=_iface_addrs(iobj) or None
        )
        if not ok:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                action_target="config:network",
                reason=f"Multiport pair #{idx + 1} ({iface} -> {peer}): {msg}",
            )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _run_multiport(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any],
                   evidence_dir: Path, guard: Any = None, **_: Any) -> dict[str, Any]:
    """Run simultaneous iperf3 client tests across configured non-management port->peer pairs."""
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["net_multiport_simultaneous"], profile, run_config)
    dur = dspec.seconds if dspec else 20
    pairs = list(run_config.get("multiport_targets") or [])
    if not pairs:
        iface_obj, local_ip = _select_test_interface(inventory, run_config)
        if not iface_obj:
            raise RuntimeError("No dedicated test network interface selected for multiport test.")
        pairs = [{"ifname": iface_obj["ifname"], "bind_ip": local_ip,
                  "peer": run_config.get("network_peer"), "port": int(run_config.get("network_peer_port") or 5201)}]

    mgmt = management_interfaces_for_run(inventory, run_config)
    ifaces_by_name = {i.get("ifname"): i for i in (inventory.get("network") or {}).get("interfaces") or []}
    validated: list[dict[str, Any]] = []
    for p in pairs:
        iface = str(p.get("ifname") or "")
        peer = str(p.get("peer") or "")
        is_lb = bool(run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"))
        iobj = ifaces_by_name.get(iface)
        src_ip = p.get("bind_ip") or _pick_source_ip(iobj, peer)
        if not is_lb:
            ok, msg = validate_network_route(iface, src_ip, peer, mgmt, iface_addrs=_iface_addrs(iobj) or None)
            if not ok:
                raise RuntimeError(f"Unsafe multiport target {iface} -> {peer}: {msg}")
        validated.append({**p, "ifname": iface, "peer": peer, "bind_ip": src_ip, "is_loopback": is_lb})

    procs: list[tuple[dict[str, Any], subprocess.Popen, Path, Any, Path, Any]] = []
    deadline = time.monotonic() + compute_process_timeout(dur, min_overhead_s=60)
    aborted_reason = ""
    interrupted = False
    timed_out = False
    individual_validation: dict[str, Any] = {}

    # Validate each port individually before concurrent multi-port workload launch
    if len(validated) > 1 and not run_config.get("skip_individual_port_precheck"):
        for p in validated:
            probe_cmd = ["iperf3", "-c", p["peer"], "-p", str(p.get("port", 5201)), "-t", "2", "-P", "1", "-J"]
            if not p["is_loopback"] and p.get("bind_ip"):
                probe_cmd.extend(["-B", str(p["bind_ip"]), "--bind-dev", p["ifname"]])
            pr = capture(probe_cmd, timeout=15)
            pp = parse_iperf3_json(pr.stdout or "")
            if pr.rc != 0 or pp.get("error") or pp.get("gbps") is None:
                err = pp.get("error") or pr.stderr.strip() or f"exit code {pr.rc}"
                raise RuntimeError(f"Individual port validation failed on {p['ifname']} -> {p['peer']}:{p.get('port', 5201)} before multi-port launch: {err}")
            individual_validation[p["ifname"]] = {"ok": True, "gbps": pp.get("gbps")}

    try:
        for idx, p in enumerate(validated):
            argv = ["iperf3", "-c", p["peer"], "-p", str(p.get("port", 5201)), "-t", str(dur), "-P", "4", "-J"]
            if not p["is_loopback"] and p.get("bind_ip"):
                argv.extend(["-B", str(p["bind_ip"]), "--bind-dev", p["ifname"]])
            out_p = evidence_dir / f"multiport_{idx}_{p['ifname']}.stdout.log"
            err_p = evidence_dir / f"multiport_{idx}_{p['ifname']}.stderr.log"
            out_fh = open(out_p, "w", encoding="utf-8", errors="replace")
            err_fh = open(err_p, "w", encoding="utf-8", errors="replace")
            if guard is not None:
                proc = guard.spawn(argv, out_fh, err_fh, name=f"multiport_{p['ifname']}")
            else:
                proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out_fh, stderr=err_fh, start_new_session=True)
            procs.append((p, proc, out_p, out_fh, err_p, err_fh))

        while True:
            alive = [proc for _, proc, _, _, _, _ in procs if proc.poll() is None]
            if not alive:
                break
            if guard is not None:
                st, why = guard.check()
                if st == "stop":
                    interrupted = True
                    break
                if st == "abort":
                    aborted_reason = why
                    break
            if time.monotonic() > deadline:
                timed_out = True
                break
            time.sleep(0.5)
    finally:
        for _, proc, _, out_fh, _, err_fh in procs:
            terminate_process_group(proc, grace_s=3.0)
            for fh in (out_fh, err_fh):
                try:
                    fh.close()
                except OSError:
                    pass
        if guard is not None:
            guard.reap()

    if aborted_reason:
        raise SafetyAbortError(aborted_reason)
    if interrupted:
        raise RunInterruptedError("Stopped by engineer.")
    if timed_out:
        raise RuntimeError("Multiport iperf3 timed out.")

    port_results: dict[str, Any] = {}
    failed_ports: dict[str, str] = {}
    total_gbps = 0.0
    for p, proc, out_p, _, _, _ in procs:
        out = out_p.read_text(errors="replace") if out_p.is_file() else ""
        parsed = parse_iperf3_json(out)
        parsed["exit_code"] = proc.returncode
        if proc.returncode != 0:
            failed_ports[p["ifname"]] = parsed.get("error") or f"exit code {proc.returncode}"
        elif parsed.get("error") or parsed.get("gbps") is None:
            failed_ports[p["ifname"]] = str(parsed.get("error") or "missing throughput result")
        elif not p["is_loopback"] and p.get("bind_ip"):
            b_ok, b_msg = verify_traffic_binding(out, p["bind_ip"])
            parsed["binding_verified"] = b_ok
            parsed["binding_detail"] = b_msg
            if not b_ok:
                failed_ports[p["ifname"]] = b_msg
        port_results[p["ifname"]] = parsed
        total_gbps += float(parsed.get("gbps") or 0.0)

    return {
        "ports_tested": list(port_results.keys()),
        "individual_port_validation": individual_validation,
        "aggregate_gbps": round(total_gbps, 3),
        "per_port": port_results,
        "failed_ports": failed_ports,
        "_stdout_log": f"Multiport aggregate={round(total_gbps, 3)} Gbps | failed={failed_ports}\n",
    }


def _eval_multiport(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    failed = res.metrics.get("failed_ports") or {}
    if failed:
        return AcceptanceStatus.FAIL, [f"Multiport port failure(s): {failed}"]
    if not res.metrics.get("ports_tested"):
        return AcceptanceStatus.FAIL, ["No multiport throughput evidence recorded."]
    agg = res.metrics.get("aggregate_gbps")
    th = (profile.get("acceptance_thresholds") or {}).get("network_tcp_min_gbps")
    if th is not None and agg is not None and float(agg) < float(th):
        return AcceptanceStatus.FAIL, [f"Aggregate {agg} Gbps < threshold {th} Gbps."]
    return AcceptanceStatus.NOT_EVALUATED, [f"Aggregate={agg} Gbps across {res.metrics.get('ports_tested')} (no multiport threshold configured)."]


def _build_jumbo_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    peer = str(run_config.get("network_peer") or "")
    iface_obj, bind_ip = _select_test_interface(inventory, run_config)
    if not iface_obj:
        raise RuntimeError("No dedicated test network interface selected.")
    ifname = iface_obj["ifname"]
    mgmt = management_interfaces_for_run(inventory, run_config)
    ok, msg = validate_network_route(ifname, bind_ip, peer, mgmt, iface_addrs=_iface_addrs(iface_obj) or None)
    if not ok:
        raise RuntimeError(msg)
    mtu = int(iface_obj.get("mtu") or 1500)
    hdr = 48 if ":" in peer else 28
    payload = max(1472, mtu - hdr)
    argv = ["ping"] + (["-6"] if ":" in peer else []) + ["-I", ifname, "-M", "do", "-s", str(payload), "-c", "5", "-W", "2", peer]
    return CommandPlan(
        argv=argv,
        timeout_s=30,
        target=f"{ifname} (MTU {mtu}) -> {peer}",
        parameters={"mtu": mtu, "icmp_payload": payload, "peer": peer, "ifname": ifname},
        pre_exec_check=lambda: validate_network_route(
            ifname, bind_ip, peer, management_interfaces_for_run(inventory, run_config),
            iface_addrs=_iface_addrs(iface_obj) or None,
        ),
    )


def _parse_jumbo(stdout: str, *_: Any) -> dict[str, Any]:
    m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", stdout)
    tx = int(m.group(1)) if m else 0
    rx = int(m.group(2)) if m else 0
    return {"tx": tx, "rx": rx, "df_ping_ok": tx > 0 and rx == tx and "0% packet loss" in stdout}


def _jumbo_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], env_rep: Any) -> PreconditionResult:
    base = _iperf_precheck(profile, inventory, run_config, env_rep)
    if not base.ready:
        return base
    iface_obj, _ = _select_test_interface(inventory, run_config)
    if iface_obj and int(iface_obj.get("mtu") or 1500) < 9000:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.NOT_APPLICABLE,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.NOT_APPLICABLE,
            reason=f"Interface {iface_obj['ifname']} MTU is {iface_obj.get('mtu')} (< 9000 jumbo frames not configured).",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _rdma_precheck(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], *_: Any) -> PreconditionResult:
    mgmt = management_interfaces_for_run(inventory, run_config)
    rdma_ports = [
        p for p in (inventory.get("network") or {}).get("physical_ports", [])
        if p.get("rdma_capable") and p.get("ifname") not in mgmt
    ]
    if not rdma_ports:
        all_rdma = [p for p in (inventory.get("network") or {}).get("physical_ports", []) if p.get("rdma_capable")]
        if all_rdma:
            return PreconditionResult(
                ready=False,
                execution_status=ExecutionStatus.BLOCKED,
                blocker_scope=BlockerScope.TEST,
                readiness_state=TestReadinessState.BLOCKED,
                reason="Only management-interface RDMA port(s) detected; RDMA test blocked to protect management connectivity.",
            )
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.NOT_APPLICABLE,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.NOT_APPLICABLE,
            reason="No RDMA/RoCE-capable physical NICs detected.",
        )
    if not run_config.get("network_peer"):
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:network",
            reason="RDMA peer not configured.",
        )
    return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)


def _build_rdma_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    mgmt = management_interfaces_for_run(inventory, run_config)
    chosen = run_config.get("network_interface")
    rdma_ports = [
        p for p in (inventory.get("network") or {}).get("physical_ports", [])
        if p.get("rdma_capable") and p.get("ifname") not in mgmt
    ]
    if chosen:
        rdma_ports = [p for p in rdma_ports if p.get("ifname") == chosen] or rdma_ports
    if not rdma_ports:
        raise RuntimeError("No eligible non-management RDMA port available.")
    dev = (rdma_ports[0].get("rdma_devices") or ["mlx5_0"])[0]
    peer = str(run_config.get("network_peer"))
    return CommandPlan(argv=["ib_write_bw", "-d", dev, peer], timeout_s=60, target=f"{dev} ({rdma_ports[0].get('ifname')}) -> {peer}")


def run_peer_server(
    ports: list[int] | None = None,
    bind_ip: str | None = None,
    bind_iface: str | None = None,
    max_duration_s: int | None = None,
) -> None:
    """Start foreground iperf3 server endpoint(s) strictly bound to an approved non-management interface/IP."""
    if not bind_ip and not bind_iface:
        raise ValueError("Peer mode requires explicit --bind <IP> or --iface <IFACE> (wildcard 0.0.0.0 binding refused).")

    mgmt = detect_management_interfaces()
    if bind_iface and bind_iface in mgmt:
        raise ValueError(f"Refusing to bind iperf3 peer listener to management interface '{bind_iface}'.")
    if bind_ip:
        aj = capture(["ip", "-j", "addr", "show"], timeout=5)
        if aj.ok and aj.stdout.strip():
            try:
                for itf in json.loads(aj.stdout):
                    if itf.get("ifname") in mgmt:
                        for ai in itf.get("addr_info") or []:
                            if ai.get("local") == bind_ip:
                                raise ValueError(
                                    f"Refusing to bind iperf3 peer listener to IP {bind_ip} owned by management interface '{itf.get('ifname')}'."
                                )
            except ValueError as exc:
                if "Refusing" in str(exc):
                    raise

    ports = ports or [5201]
    procs: list[subprocess.Popen] = []
    stop_flag = {"stop": False}

    def _on_sig(signum: int, frame: Any) -> None:
        stop_flag["stop"] = True

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    try:
        signal.signal(signal.SIGINT, _on_sig)
        signal.signal(signal.SIGTERM, _on_sig)
    except ValueError:
        pass

    print(f"ServerFAT Network Peer Mode listening on port(s) {ports} (bind={bind_ip or '-'}, iface={bind_iface or '-'}). Press Ctrl+C to stop.")
    deadline = (time.monotonic() + max_duration_s) if max_duration_s else None
    try:
        for port in ports:
            cmd = ["iperf3", "-s", "-p", str(port)]
            if bind_ip:
                cmd.extend(["-B", bind_ip])
            if bind_iface:
                cmd.extend(["--bind-dev", bind_iface])
            procs.append(subprocess.Popen(cmd, start_new_session=True))
        while not stop_flag["stop"]:
            for p in procs:
                if p.poll() is not None:
                    raise RuntimeError(f"iperf3 server exited with {p.returncode}")
            if deadline and time.monotonic() >= deadline:
                break
            time.sleep(0.5)
    finally:
        for p in procs:
            terminate_process_group(p, grace_s=3.0)
        try:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)
        except ValueError:
            pass


def get_tests() -> list[TestSpec]:
    return [
        TestSpec(
            test_id="net_inventory_verify",
            name="Network Adapter & Port Inventory Verification",
            category="network",
            description="Inspect all physical NICs, MACs, link speeds, drivers, firmware, transceivers, and error counters.",
            required_tools=("ip", "ethtool"),
            risk_level="low",
            estimated_duration_s=10,
            native_control_label="Inventory check",
            execution_mode="readonly_parallel",
            build_plan=lambda p, i, rc, ev: CommandPlan(internal_fn=_run_net_inventory, target="all_nics"),
            evaluate_acceptance=_eval_net_inventory,
        ),
        TestSpec(
            test_id="net_tcp_throughput",
            name="Network TCP Throughput (iperf3)",
            category="network",
            description="Multi-stream TCP throughput bound to selected physical NIC.",
            required_tools=("iperf3", "ip"),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=30,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="iperf_duration_s",
            duration_presets=_IPERF_PRESETS,
            precheck=_iperf_precheck,
            build_plan=_build_iperf_plan("tcp", "net_tcp_throughput"),
            parse_result=_parse_iperf,
            evaluate_acceptance=_eval_iperf,
        ),
        TestSpec(
            test_id="net_bidir_throughput",
            name="Network Bidirectional Throughput (iperf3 --bidir)",
            category="network",
            description="Simultaneous TX+RX TCP throughput test.",
            required_tools=("iperf3", "ip"),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=30,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="iperf_duration_s",
            duration_presets=_IPERF_PRESETS,
            precheck=_iperf_precheck,
            build_plan=_build_iperf_plan("bidir", "net_bidir_throughput"),
            parse_result=_parse_iperf,
            evaluate_acceptance=_eval_iperf,
        ),
        TestSpec(
            test_id="net_udp_throughput",
            name="Network UDP Throughput & Packet Loss (iperf3)",
            category="network",
            description="UDP throughput, jitter, and packet-loss test.",
            required_tools=("iperf3", "ip"),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=30,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="iperf_duration_s",
            duration_presets=_IPERF_PRESETS,
            precheck=_iperf_precheck,
            build_plan=_build_iperf_plan("udp", "net_udp_throughput"),
            parse_result=_parse_iperf,
            evaluate_acceptance=_eval_iperf,
        ),
        TestSpec(
            test_id="net_multiport_simultaneous",
            name="Network Simultaneous Multi-Port Test",
            category="network",
            description="Run parallel iperf3 streams across multiple physical ports simultaneously.",
            required_tools=("iperf3", "ip"),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            supports_duration=True,
            default_duration_s=30,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="iperf_duration_s",
            duration_presets=_IPERF_PRESETS,
            precheck=_multiport_precheck,
            build_plan=lambda p, i, rc, ev: (lambda d: CommandPlan(
                internal_fn=_run_multiport,
                target="multiport",
                timeout_s=compute_process_timeout(d.seconds, min_overhead_s=60),
                configured_duration=d.to_dict(),
                parameters={"duration_s": d.seconds, "configured_duration": d.to_dict()},
            ))(resolve_test_duration(__import__("app.modules", fromlist=["REGISTRY"]).REGISTRY["net_multiport_simultaneous"], p, rc)),
            evaluate_acceptance=_eval_multiport,
        ),
        TestSpec(
            test_id="net_jumbo_verify",
            name="Network Jumbo Frame MTU Verification",
            category="network",
            description="Verify DF-bit jumbo frame path to peer when MTU >= 9000 is configured.",
            required_tools=("ping", "ip"),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=10,
            native_control_label="5 ICMP DF probes",
            precheck=_jumbo_precheck,
            build_plan=_build_jumbo_plan,
            parse_result=_parse_jumbo,
            evaluate_acceptance=lambda res, *_: (
                (AcceptanceStatus.PASS, ["Jumbo frame DF ping passed with 0% loss."])
                if res.metrics.get("df_ping_ok") else (AcceptanceStatus.FAIL, ["Jumbo frame ping failed."])
            ),
        ),
        TestSpec(
            test_id="net_rdma_verify",
            name="RDMA / RoCE Bandwidth Verification (perftest)",
            category="network",
            description="Optional RDMA write bandwidth verification when RDMA NICs and peer are present.",
            required_tools=("perftest",),
            optional_tools=("mstflint",),
            risk_level="low",
            risk_level="medium",
            requires_thermal_monitoring=True,
            estimated_duration_s=30,
            native_control_label="RDMA iterations",
            precheck=_rdma_precheck,
            build_plan=_build_rdma_plan,
            parse_result=lambda out, *_: parse_perftest(out),
            evaluate_acceptance=lambda res, *_: (
                (AcceptanceStatus.NOT_EVALUATED, ["RDMA bandwidth recorded."])
                if res.metrics else (AcceptanceStatus.FAIL, ["RDMA perftest produced no parseable metrics."])
            ),
        ),
    ]
