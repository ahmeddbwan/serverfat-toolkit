"""Network testing module: NIC verification, iperf3 throughput, jumbo frames, RDMA, and peer mode."""
from __future__ import annotations

import signal
import subprocess
from pathlib import Path
from typing import Any

from app.adapters.parsers import parse_iperf3_json, parse_perftest
from app.duration import compute_process_timeout, resolve_test_duration
from app.models import AcceptanceStatus, BlockerScope, CommandPlan, ExecutionStatus, PreconditionResult, TestReadinessState, TestResult, TestSpec
from app.safety.guards import detect_management_interfaces, validate_network_route
from app.util import capture, which

_IPERF_PRESETS = (("15s", 15, "seconds"), ("30s", 30, "seconds"), ("1m", 1, "minutes"), ("5m", 5, "minutes"))


def _select_test_interface(inventory: dict[str, Any], run_config: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    ifaces = (inventory.get("network") or {}).get("physical_ports") or (inventory.get("network") or {}).get("interfaces") or []
    chosen = run_config.get("network_interface")
    if chosen:
        for i in ifaces:
            if i.get("ifname") == chosen:
                ip4 = next((a["local"] for a in i.get("addrs", []) if a.get("family") == "inet"), None)
                return i, ip4
        return None, None
    mgmt = detect_management_interfaces(inventory)
    for i in ifaces:
        if i.get("ifname") not in mgmt and i.get("operstate") == "up":
            ip4 = next((a["local"] for a in i.get("addrs", []) if a.get("family") == "inet"), None)
            if ip4:
                return i, ip4
    return (ifaces[0], None) if ifaces else (None, None)


def _run_net_inventory(profile: dict[str, Any], inventory: dict[str, Any], **_: Any) -> dict[str, Any]:
    net = inventory.get("network") or {}
    ports = net.get("physical_ports") or []
    exp = profile.get("expected_hardware") or {}
    mismatches: list[str] = []
    warnings: list[str] = []

    if exp.get("expected_nic_ports") is not None and len(ports) < int(exp["expected_nic_ports"]):
        mismatches.append(f"Expected {exp['expected_nic_ports']} physical ports, detected {len(ports)}")

    down_ports = [p["ifname"] for p in ports if p.get("operstate") != "up"]
    if down_ports:
        warnings.append(f"Ports without link UP (cabling/switch dependent): {', '.join(down_ports)}")

    return {
        "physical_port_count": len(ports),
        "management_interfaces": net.get("management_interfaces", []),
        "ports": [
            {
                "ifname": p.get("ifname"),
                "pci_address": p.get("pci_address"),
                "permanent_mac": p.get("permanent_mac"),
                "driver": p.get("driver"),
                "firmware_version": p.get("firmware_version"),
                "speed": p.get("speed"),
                "operstate": p.get("operstate"),
                "mtu": p.get("mtu"),
                "rdma_capable": p.get("rdma_capable"),
                "is_management": p.get("is_management"),
            }
            for p in ports
        ],
        "bom_mismatches": mismatches,
        "warnings": warnings,
        "_stdout_log": f"Physical NIC ports={len(ports)} | Management={net.get('management_interfaces')}\n",
    }


def _eval_net_inventory(res: TestResult, *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    mm = res.metrics.get("bom_mismatches") or []
    if mm:
        return AcceptanceStatus.FAIL, mm
    warns = res.metrics.get("warnings") or []
    if warns:
        return AcceptanceStatus.REVIEW_REQUIRED, warns
    return AcceptanceStatus.PASS, ["All discovered physical network ports inspected."]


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
            remediation="Run 'serverfat.sh peer' on a connected peer server and configure Peer IP.",
        )
    iface_obj, local_ip = _select_test_interface(inventory, run_config)
    if not iface_obj:
        return PreconditionResult(
            ready=False,
            execution_status=ExecutionStatus.BLOCKED,
            blocker_scope=BlockerScope.TEST,
            readiness_state=TestReadinessState.REQUIRES_CONFIGURATION,
            action_target="config:network",
            reason="Selected network interface not found.",
        )
    ifname = iface_obj["ifname"]
    mgmt = set((inventory.get("network") or {}).get("management_interfaces") or []) | detect_management_interfaces(inventory)
    if run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1"):
        return PreconditionResult(ready=True, readiness_state=TestReadinessState.READY)
    ok, msg = validate_network_route(ifname, run_config.get("network_source_ip") or local_ip, peer, mgmt)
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
        peer = str(run_config.get("network_peer"))
        port = int(run_config.get("network_peer_port") or 5201)
        params = (profile.get("tests") or {}).get("parameters") or {}
        streams = int(run_config.get("iperf_streams") or params.get("iperf_streams") or 4)
        direction = str(run_config.get("network_direction") or "tx").lower()
        iface_obj, local_ip = _select_test_interface(inventory, run_config)
        bind_ip = run_config.get("network_source_ip") or local_ip
        ifname = iface_obj["ifname"] if iface_obj else "lo"

        argv = ["iperf3", "-c", peer, "-p", str(port), "-t", str(dur), "-P", str(streams), "-J"]
        if bind_ip and not (run_config.get("allow_loopback_peer") and peer in ("127.0.0.1", "::1")):
            argv.extend(["-B", bind_ip])
        if mode == "bidir" or (mode == "tcp" and direction == "bidir"):
            argv.append("--bidir")
        elif mode == "tcp" and direction == "rx":
            argv.append("-R")
        elif mode == "udp":
            argv.extend(["-u", "-b", str(run_config.get("udp_bitrate") or "0")])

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
                "bind_ip": bind_ip,
            },
            limitations=["Throughput depends on peer server capacity, switch port speed, and cabling."],
        )
    return _builder


def _parse_iperf(stdout: str, stderr: str, *_: Any) -> dict[str, Any]:
    return parse_iperf3_json(stdout)


def _eval_iperf(res: TestResult, profile: dict[str, Any], *_: Any) -> tuple[AcceptanceStatus, list[str]]:
    if res.metrics.get("error"):
        return AcceptanceStatus.FAIL, [f"iperf3 error: {res.metrics['error']}"]
    gbps = res.metrics.get("gbps")
    th = (profile.get("acceptance_thresholds") or {}).get("network_tcp_min_gbps")
    loss = res.metrics.get("packet_loss_pct")
    max_loss = (profile.get("acceptance_thresholds") or {}).get("network_max_packet_loss_pct")
    if loss is not None and max_loss is not None and float(loss) > float(max_loss):
        return AcceptanceStatus.FAIL, [f"UDP packet loss {loss}% > threshold {max_loss}%."]
    if th is None:
        return AcceptanceStatus.NOT_EVALUATED, [f"Measured {gbps} Gbps (no minimum throughput threshold configured)."]
    if gbps is not None and float(gbps) >= float(th):
        return AcceptanceStatus.PASS, [f"Measured {gbps} Gbps >= threshold {th} Gbps."]
    return AcceptanceStatus.FAIL, [f"Measured {gbps} Gbps < threshold {th} Gbps."]


def _run_multiport(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], evidence_dir: Path | None = None, **_: Any) -> dict[str, Any]:
    """Run simultaneous iperf3 client tests across configured port->peer pairs."""
    from app.modules import REGISTRY
    dspec = resolve_test_duration(REGISTRY["net_multiport_simultaneous"], profile, run_config)
    dur = dspec.seconds if dspec else 20
    pairs = run_config.get("multiport_targets") or []
    if not pairs:
        iface_obj, local_ip = _select_test_interface(inventory, run_config)
        pairs = [{"ifname": iface_obj["ifname"], "bind_ip": local_ip,
                  "peer": run_config.get("network_peer"), "port": int(run_config.get("network_peer_port") or 5201)}]
    procs: list[tuple[dict[str, Any], subprocess.Popen]] = []
    for p in pairs:
        argv = ["iperf3", "-c", str(p["peer"]), "-p", str(p.get("port", 5201)), "-t", str(dur), "-P", "4", "-J"]
        if p.get("bind_ip"):
            argv.extend(["-B", str(p["bind_ip"])])
        procs.append((p, subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)))

    port_results: dict[str, Any] = {}
    total_gbps = 0.0
    for p, proc in procs:
        out, err = proc.communicate(timeout=compute_process_timeout(dur, min_overhead_s=60))
        parsed = parse_iperf3_json(out)
        port_results[p["ifname"]] = parsed
        total_gbps += float(parsed.get("gbps") or 0.0)
    return {
        "ports_tested": list(port_results.keys()),
        "aggregate_gbps": round(total_gbps, 3),
        "per_port": port_results,
        "_stdout_log": f"Multiport aggregate={round(total_gbps, 3)} Gbps across {list(port_results.keys())}\n",
    }


def _build_jumbo_plan(profile: dict[str, Any], inventory: dict[str, Any], run_config: dict[str, Any], ev_dir: Path) -> CommandPlan:
    peer = str(run_config.get("network_peer"))
    iface_obj, _ = _select_test_interface(inventory, run_config)
    ifname = iface_obj["ifname"]
    mtu = int(iface_obj.get("mtu") or 1500)
    payload = max(1472, mtu - 28)
    return CommandPlan(
        argv=["ping", "-I", ifname, "-M", "do", "-s", str(payload), "-c", "5", "-W", "2", peer],
        timeout_s=30,
        target=f"{ifname} (MTU {mtu}) -> {peer}",
        parameters={"mtu": mtu, "icmp_payload": payload, "peer": peer},
    )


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
    rdma_ports = [p for p in (inventory.get("network") or {}).get("physical_ports", []) if p.get("rdma_capable")]
    if not rdma_ports:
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


def run_peer_server(ports: list[int] | None = None, bind_ip: str | None = None) -> None:
    """Start foreground iperf3 server endpoint(s) for another ServerFAT instance."""
    ports = ports or [5201]
    procs: list[subprocess.Popen] = []
    print(f"ServerFAT Network Peer Mode listening on port(s) {ports} (bind={bind_ip or 'any'}). Press Ctrl+C to stop.")
    try:
        for port in ports:
            cmd = ["iperf3", "-s", "-p", str(port)]
            if bind_ip:
                cmd.extend(["-B", bind_ip])
            procs.append(subprocess.Popen(cmd))
        while True:
            for p in procs:
                if p.poll() is not None:
                    raise RuntimeError(f"iperf3 server exited with {p.returncode}")
            signal.pause()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        for p in procs:
            p.terminate()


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
            supports_duration=True,
            default_duration_s=30,
            min_duration_s=1,
            max_duration_s=86400,
            duration_param_key="iperf_duration_s",
            duration_presets=_IPERF_PRESETS,
            precheck=_iperf_precheck,
            build_plan=lambda p, i, rc, ev: (lambda d: CommandPlan(
                internal_fn=_run_multiport,
                target="multiport",
                timeout_s=compute_process_timeout(d.seconds, min_overhead_s=60),
                configured_duration=d.to_dict(),
                parameters={"duration_s": d.seconds, "configured_duration": d.to_dict()},
            ))(resolve_test_duration(__import__("app.modules", fromlist=["REGISTRY"]).REGISTRY["net_multiport_simultaneous"], p, rc)),
            evaluate_acceptance=lambda res, *_: (AcceptanceStatus.NOT_EVALUATED, [f"Aggregate={res.metrics.get('aggregate_gbps')} Gbps."]),
        ),
        TestSpec(
            test_id="net_jumbo_verify",
            name="Network Jumbo Frame MTU Verification",
            category="network",
            description="Verify DF-bit jumbo frame path to peer when MTU >= 9000 is configured.",
            required_tools=("ping", "ip"),
            risk_level="low",
            estimated_duration_s=10,
            native_control_label="5 ICMP DF probes",
            precheck=_jumbo_precheck,
            build_plan=_build_jumbo_plan,
            parse_result=lambda out, *_: {"df_ping_ok": "0% packet loss" in out},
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
            estimated_duration_s=30,
            native_control_label="RDMA iterations",
            precheck=_rdma_precheck,
            build_plan=lambda p, i, rc, ev: CommandPlan(
                argv=["ib_write_bw", "-d", ((i.get("network") or {}).get("physical_ports") or [{}])[0].get("rdma_devices", ["mlx5_0"])[0],
                      str(rc.get("network_peer"))],
                timeout_s=60,
                target="rdma",
            ),
            parse_result=lambda out, *_: parse_perftest(out),
            evaluate_acceptance=lambda res, *_: (AcceptanceStatus.NOT_EVALUATED, ["RDMA bandwidth recorded."]),
        ),
    ]

