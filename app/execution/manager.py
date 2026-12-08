"""Background detached execution (systemd-run / setsid fallback), lock, stop & resume."""
from __future__ import annotations

import datetime as _dt
import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from app import config
from app.discovery.health import collect_health_snapshot
from app.discovery.inventory import discover_hardware
from app.duration import estimate_inspection_duration, resolve_test_duration
from app.execution.engine import ExecutionEngine
from app.models import ExecutionStatus, RunState, TestResult, default_human_approval
from app.modules import REGISTRY
from app.preparation.readiness import assess_environment, check_persistent_storage
from app.profiles import dump_profile_yaml, load_profile
from app.safety.guards import detect_management_interfaces, validate_network_route, validate_storage_target
from app.util import boot_id, capture, now_iso, read_json, reap_registered_workloads, safe_name, which, write_json
from app.util import boot_id, capture, now_iso, read_json, reap_registered_workloads, register_secret, safe_name, which, write_json


def _lock_path() -> Path:
    rdir = config.runtime_dir()
    rdir.mkdir(parents=True, exist_ok=True)
    return rdir / config.WORKER_LOCK


def _pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def get_active_run() -> dict[str, Any] | None:
    """Return active worker metadata if a background run is currently alive."""
    lp = _lock_path()
    if not lp.exists():
        return None
    meta = read_json(lp)
    # Probe actual flock first (authoritative even if PID/systemd raced)
    try:
        fd = os.open(lp, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            lock_held = False
        except OSError:
            lock_held = True
        finally:
            os.close(fd)
    except OSError:
        lock_held = False

    if lock_held:
        return meta if isinstance(meta, dict) else {"active": True}
    if not isinstance(meta, dict) or meta.get("active") is False:
        return None
    if _pid_alive(meta.get("pid")):
        return meta
    unit = meta.get("systemd_unit")
    if unit and which("systemctl"):
        st = capture(["systemctl", "is-active", unit], timeout=5)
        if st.stdout.strip() in ("active", "activating"):
            return meta
    return None


def acquire_worker_lock(run_id: str, run_dir: Path, unit: str | None = None) -> int:
    """Acquire non-blocking exclusive flock to prevent duplicate/conflicting runs."""
    lp = _lock_path()
    fd = os.open(lp, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        active = get_active_run()
        who = f"run {active.get('run_id')} (pid={active.get('pid')})" if active else "another worker"
        raise RuntimeError(f"Another ServerFAT test run is already active: {who}") from exc
    meta = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "pid": os.getpid(),
        "systemd_unit": unit,
        "started_at": now_iso(),
        "active": True,
    }
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, __import__("json").dumps(meta).encode("utf-8"))
    os.fsync(fd)
    return fd


def release_worker_lock(fd: int | None) -> None:
    if fd is None:
        return
    # Never unlink worker.lock (unlink introduces an inode race for concurrent flock callers).
    try:
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, __import__("json").dumps({"active": False, "released_at": now_iso()}).encode("utf-8"))
        os.fsync(fd)
    except OSError:
        pass
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def create_run_workspace(
    profile_name: str,
    selected_tests: list[str] | None = None,
    run_config: dict[str, Any] | None = None,
    bmc_cfg: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    env_report: Any = None,
    profile_modified: bool = False,
    profile_modifications: list[str] | None = None,
    include_optional: bool = False,
) -> tuple[Path, RunState, dict[str, Any], dict[str, Any]]:
    """Create results/<SERVICE-TAG>/<RUN-ID>/ with baseline inventory, env, and execution plan."""
    if profile_name == "custom":
        profile, _, p_sha = load_profile("standard")
        profile["name"] = "custom"
        profile["description"] = "Custom operator-selected inspection."
    else:
        profile, _, p_sha = load_profile(profile_name)
    run_config = dict(run_config or {})

    env_rep = env_report or assess_environment(run_config=run_config, bmc_cfg=bmc_cfg)
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    # Temporary folder until we get service tag if inventory not yet passed
    inv = inventory or discover_hardware(bmc_cfg=bmc_cfg)
    staged_tmp: Path | None = None
    if inventory is not None:
        inv = inventory
    else:
        # Discover once into a private staging dir so raw captures land inside final run_dir/evidence without double-probing
        root_dir = config.results_root()
        root_dir.mkdir(parents=True, exist_ok=True)
        staged_tmp = Path(tempfile.mkdtemp(dir=root_dir, prefix=".inv_stage_"))
        try:
            inv = discover_hardware(evidence_dir=staged_tmp, bmc_cfg=bmc_cfg)
        except Exception:
            shutil.rmtree(staged_tmp, ignore_errors=True)
            raise
    stag = safe_name((inv.get("system_identity") or {}).get("service_tag") or "UNKNOWN")
    sys_uuid = str((inv.get("system_identity") or {}).get("uuid") or "")
    fp = str(inv.get("hardware_fingerprint") or "")

    run_id = f"{stag}_{stamp}"
    run_dir = config.results_root() / stag / run_id
    req_rid = str(run_config.get("authorized_run_id") or "").strip()
    if req_rid:
        from app.delivery.auth import validate_run_id
        req_rid = validate_run_id(req_rid)
        cand_dir = config.results_root() / stag / req_rid
        if not cand_dir.exists():
            run_id = req_rid
            run_dir = cand_dir
        else:
            run_config["run_id_collision_note"] = (
                f"Authorized run_id '{req_rid}' already exists locally; allocated non-colliding run_id below."
            )
    suffix = 1
    while run_dir.exists():
        run_id = f"{stag}_{stamp}_{suffix}"
        run_dir = config.results_root() / stag / run_id
        suffix += 1

    (run_dir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
    (run_dir / "telemetry").mkdir(parents=True, exist_ok=True)
    try:
        (run_dir / "evidence" / "tests").mkdir(parents=True, exist_ok=True)
        (run_dir / "telemetry").mkdir(parents=True, exist_ok=True)
        if staged_tmp is not None:
            for item in staged_tmp.iterdir():
                dest = run_dir / "evidence" / item.name
                shutil.move(str(item), str(dest))
    finally:
        if staged_tmp is not None:
            shutil.rmtree(staged_tmp, ignore_errors=True)

    # Re-collect discovery raw files directly into run_dir/evidence if inventory wasn't captured with evidence_dir
    if inventory is None:
        inv = discover_hardware(evidence_dir=run_dir / "evidence", bmc_cfg=bmc_cfg)
        fp = str(inv.get("hardware_fingerprint") or fp)

    # Preserve live management interfaces BEFORE detaching into systemd/setsid
    live_mgmt = sorted(detect_management_interfaces(inv))
    prev_snap = list(run_config.get("management_interfaces_snapshot") or [])
    run_config["management_interfaces_snapshot"] = sorted(set(prev_snap) | set(live_mgmt))

    if selected_tests is None:
        selected_tests = list((profile.get("tests") or {}).get("mandatory") or [])
        if include_optional:
            for opt in (profile.get("tests") or {}).get("optional") or []:
                if opt not in selected_tests:
                    selected_tests.append(opt)

    results = {}
    configured_durations: dict[str, Any] = {}
    for tid in selected_tests:
        spec = REGISTRY.get(tid)
        if spec:
            dspec = resolve_test_duration(spec, profile, run_config)
            if dspec is not None:
                configured_durations[tid] = dspec.to_dict()
            results[tid] = TestResult(
                test_id=tid,
                name=spec.name,
                category=spec.category,
                configured_duration=dspec.to_dict() if dspec is not None else None,
            )

    est_info = estimate_inspection_duration(list(results.keys()), profile, run_config, REGISTRY, inventory=inv)
    baseline = collect_health_snapshot(inv, evidence_dir=run_dir / "evidence", label="baseline", bmc_cfg=bmc_cfg)

    state = RunState(
        run_id=run_id,
        service_tag=stag,
        system_uuid=sys_uuid,
        hardware_fingerprint=fp,
        profile_name=profile["name"],
        profile_sha256=p_sha,
        created_at=now_iso(),
        updated_at=now_iso(),
        boot_id=boot_id(),
        status="planned",
        profile_modified=profile_modified,
        profile_modifications=list(profile_modifications or []),
        selected_tests=list(results.keys()),
        run_config=run_config,
        results=results,
        baseline_health=baseline.to_dict(),
        human_approval=default_human_approval(),
    )

    write_json(run_dir / "inventory.json", inv)
    write_json(run_dir / "environment.json", env_rep.to_dict())
    dump_profile_yaml(profile, run_dir / "profile.yaml")
    from app.util import sha256_file
    p_sha = sha256_file(run_dir / "profile.yaml")
    state.profile_sha256 = p_sha
    write_json(run_dir / "execution-plan.json", {
        "run_id": run_id,
        "profile": profile["name"],
        "profile_modified": profile_modified,
        "profile_modifications": list(profile_modifications or []),
        "profile_sha256": p_sha,
        "created_at": state.created_at,
        "estimated_total_duration_s": est_info["total_selected_s"],
        "duration_estimate": est_info,
        "configured_durations": configured_durations,
        "selected_tests": [REGISTRY[t].metadata_dict() for t in state.selected_tests if t in REGISTRY],
        "run_config": run_config,
    })
    write_json(run_dir / "run-state.json", state.to_dict())
    return run_dir, state, profile, inv


def _systemd_available() -> bool:
    return Path("/run/systemd/system").is_dir() and bool(which("systemd-run"))


def start_background_run(run_dir: Path, test_ids: list[str] | None = None) -> dict[str, Any]:
    """Launch detached worker via systemd-run (or setsid fallback) and return immediately."""
def write_ephemeral_bmc_cfg(run_id: str, bmc_cfg: dict[str, Any]) -> Path:
    """Write BMC credentials to a 0600 ephemeral file in runtime_dir() for detached worker handoff."""
    rdir = config.runtime_dir()
    rdir.mkdir(parents=True, exist_ok=True)
    cfg_path = rdir / f"bmc-{safe_name(run_id, 'run')}-{os.getpid()}.json"
    if bmc_cfg.get("password"):
        register_secret(str(bmc_cfg["password"]))
    fd = os.open(cfg_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.chmod(cfg_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(dict(bmc_cfg), fh)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        cfg_path.unlink(missing_ok=True)
        raise
    return cfg_path


def _consume_ephemeral_bmc_cfg(path_str: str | None) -> dict[str, Any] | None:
    if not path_str:
        return None
    p = Path(path_str)
    if not p.is_file():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            if raw.get("password"):
                register_secret(str(raw["password"]))
            return raw
    except (OSError, ValueError):
        return None
    finally:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
    return None


def start_background_run(
    run_dir: Path,
    test_ids: list[str] | None = None,
    bmc_cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Launch detached worker via systemd-run (or setsid fallback) without racing on run-state.json."""
    run_dir = Path(run_dir).resolve()
    active = get_active_run()
    if active:
        raise RuntimeError(f"Another ServerFAT run is already active: {active.get('run_id')}")

    state = RunState.from_dict(read_json(run_dir / "run-state.json"))
    worker_log = run_dir / "worker.log"
    cmd = [sys.executable, "-m", "app.main", "worker", "--run-dir", str(run_dir)]
    if test_ids:
        cmd.extend(["--tests", ",".join(test_ids)])

    bmc_file: Path | None = None
    if bmc_cfg and bmc_cfg.get("host"):
        bmc_file = write_ephemeral_bmc_cfg(state.run_id, bmc_cfg)
        cmd.extend(["--bmc-config-file", str(bmc_file)])

    env = dict(os.environ, PYTHONPATH=str(config.toolkit_dir()), PYTHONDONTWRITEBYTECODE="1")
    unit_name = f"serverfat-{safe_name(state.run_id)}"

    if _systemd_available():
        # Persist metadata BEFORE launch so the worker owns run-state.json transitions thereafter
        state.backend = "systemd"
        state.systemd_unit = unit_name
        state.status = "launching"
        state.updated_at = now_iso()
        write_json(run_dir / "run-state.json", state.to_dict())
        sd_cmd = [
            "systemd-run",
            f"--unit={unit_name}",
            "--description=ServerFAT Hardware Validation Worker",
            "--collect",
            "--property=KillMode=control-group",
            "--property=Restart=no",
            f"--working-directory={config.toolkit_dir()}",
            f"--setenv=PYTHONPATH={config.toolkit_dir()}",
            f"--setenv=SERVERFAT_HOME={config.toolkit_dir()}",
            f"--setenv=SERVERFAT_STATE_DIR={config.state_dir()}",
            f"--setenv=SERVERFAT_RUNTIME_DIR={config.runtime_dir()}",
            f"--setenv=SERVERFAT_RESULTS={config.results_root()}",
            f"--property=StandardOutput=append:{worker_log}",
            f"--property=StandardError=append:{worker_log}",
            *cmd,
        ]
        res = capture(sd_cmd, timeout=15)
        if res.ok:
            state.backend = "systemd"
            state.systemd_unit = unit_name
            state.status = "running"
            write_json(run_dir / "run-state.json", state.to_dict())
            return {"backend": "systemd", "unit": unit_name, "run_dir": str(run_dir), "run_id": state.run_id}
        state.backend = "detached"
        state.systemd_unit = None

    # Detached setsid fallback (survives SSH disconnect / terminal close)
    with open(worker_log, "a", encoding="utf-8") as lf:
        proc = subprocess.Popen(
            cmd,
            cwd=str(config.toolkit_dir()),
            stdin=subprocess.DEVNULL,
            stdout=lf,
            stderr=lf,
            env=env,
            start_new_session=True,
        )
    state.backend = "detached"
    state.worker_pid = proc.pid
    state.status = "running"
    state.systemd_unit = None
    state.status = "launching"
    state.updated_at = now_iso()
    write_json(run_dir / "run-state.json", state.to_dict())
    try:
        with open(worker_log, "a", encoding="utf-8") as lf:
            proc = subprocess.Popen(
                cmd,
                cwd=str(config.toolkit_dir()),
                stdin=subprocess.DEVNULL,
                stdout=lf,
                stderr=lf,
                env=env,
                start_new_session=True,
            )
    except Exception:
        if bmc_file is not None:
            bmc_file.unlink(missing_ok=True)
        state.status = "launch_failed"
        state.updated_at = now_iso()
        write_json(run_dir / "run-state.json", state.to_dict())
        raise
    return {"backend": "detached", "pid": proc.pid, "run_dir": str(run_dir), "run_id": state.run_id}


def run_worker_sync(run_dir: Path, test_ids: list[str] | None = None, bmc_cfg: dict[str, Any] | None = None) -> RunState:
def run_worker_sync(
    run_dir: Path,
    test_ids: list[str] | None = None,
    bmc_cfg: dict[str, Any] | None = None,
    bmc_config_file: str | Path | None = None,
) -> RunState:
    """Execute a run synchronously (called by background worker or direct CLI/tests)."""
    run_dir = Path(run_dir).resolve()
    cfg_src = str(bmc_config_file) if bmc_config_file else os.environ.get("SERVERFAT_BMC_CFG_FILE")
    if bmc_cfg is None and cfg_src:
        bmc_cfg = _consume_ephemeral_bmc_cfg(cfg_src)
    elif cfg_src:
        _consume_ephemeral_bmc_cfg(cfg_src)
    if bmc_cfg and bmc_cfg.get("password"):
        register_secret(str(bmc_cfg["password"]))

    raw_state = read_json(run_dir / "run-state.json")
    if not raw_state:
        raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
    state = RunState.from_dict(raw_state)
    lock_fd = acquire_worker_lock(state.run_id, run_dir, unit=state.systemd_unit)

    def _handle_sigterm(signum: int, frame: Any) -> None:
        (run_dir / "stop.request").write_text("sigterm\n")

    prev_term = signal.getsignal(signal.SIGTERM)
    prev_hup = signal.getsignal(signal.SIGHUP)
    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
    except ValueError:
        pass  # non-main thread in tests

    try:
        state.worker_pid = os.getpid()
        profile, _, _ = load_profile(run_dir / "profile.yaml")
        inv = read_json(run_dir / "inventory.json") or discover_hardware(bmc_cfg=bmc_cfg)
        env_rep = assess_environment(run_config=state.run_config, bmc_cfg=bmc_cfg)
        write_json(run_dir / "environment.json", env_rep.to_dict())
        engine = ExecutionEngine(run_dir, state, profile, inv, env_rep, REGISTRY, bmc_cfg=bmc_cfg)
        return engine.run(test_ids=test_ids)
    finally:
        try:
            signal.signal(signal.SIGTERM, prev_term)
            signal.signal(signal.SIGHUP, prev_hup)
        except ValueError:
            pass
        release_worker_lock(lock_fd)


def stop_run(run_dir: Path, wait_s: float = 10.0) -> bool:
    """Request safe stop of an active run, escalate if needed, and reap registered workloads."""
    run_dir = Path(run_dir).resolve()
    (run_dir / "stop.request").write_text(f"stop requested at {now_iso()}\n")
    raw = read_json(run_dir / "run-state.json") or {}
    pid = raw.get("worker_pid")
    unit = raw.get("systemd_unit")
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        st = (read_json(run_dir / "run-state.json") or {}).get("status")
        if st in ("stopped", "completed", "aborted"):
            reap_registered_workloads(run_dir / "workloads.json")
            return True
        if not _pid_alive(pid):
            break
        time.sleep(0.3)
    if unit and which("systemctl"):
        capture(["systemctl", "stop", unit], timeout=10)
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    reap_registered_workloads(run_dir / "workloads.json")
    return True


def prepare_resume(
    run_dir: Path,
    retry_failed: bool = False,
    retry_blocked: bool = False,
    confirm_after_reboot: bool = False,
    confirm_after_safety_abort: bool = False,
    bmc_cfg: dict[str, Any] | None = None,
) -> tuple[RunState, list[str], list[str]]:
    """Revalidate environment, hardware identity/fingerprint, reboot, safety abort, and targets."""
    run_dir = Path(run_dir).resolve()
    raw = read_json(run_dir / "run-state.json")
    if not raw:
        raise FileNotFoundError(f"Missing run-state.json in {run_dir}")
    state = RunState.from_dict(raw)

    active = get_active_run()
    if active and active.get("run_id") == state.run_id:
        raise RuntimeError(f"Run {state.run_id} is currently active (pid={active.get('pid')}); reattach instead of resuming.")
    if active:
        raise RuntimeError(f"Another run ({active.get('run_id')}) is currently active.")

    reap_registered_workloads(run_dir / "workloads.json")

    if state.global_safety_abort and not confirm_after_safety_abort:
        raise RuntimeError(
            f"Prior critical safety abort recorded ({state.global_safety_reason}). "
            "Pass confirm_after_safety_abort=True (or confirm in TUI/CLI) after resolving the hardware issue."
        )

    # Revalidate environment & hardware identity
    env_rep = assess_environment(run_config=state.run_config, bmc_cfg=bmc_cfg)
    if env_rep.is_live_os and not check_persistent_storage(run_dir)["persistent"]:
        raise RuntimeError(
            "Ubuntu Live OS detected with volatile evidence storage; resume across reboots is unavailable."
        )

    cur_inv = discover_hardware(bmc_cfg=bmc_cfg)
    cur_stag = safe_name((cur_inv.get("system_identity") or {}).get("service_tag") or "UNKNOWN")
    cur_uuid = str((cur_inv.get("system_identity") or {}).get("uuid") or "")
    cur_fp = str(cur_inv.get("hardware_fingerprint") or "")
    if state.service_tag != "UNKNOWN" and cur_stag != "UNKNOWN" and cur_stag != state.service_tag:
        raise RuntimeError(
            f"Server identity mismatch: run belongs to '{state.service_tag}', current host is '{cur_stag}'."
        )
    if state.system_uuid and cur_uuid and state.system_uuid != cur_uuid:
        raise RuntimeError(
            f"System UUID mismatch: run UUID {state.system_uuid}, current host UUID {cur_uuid}."
        )
    if state.hardware_fingerprint and cur_fp and state.hardware_fingerprint != cur_fp:
        raise RuntimeError(
            f"Hardware fingerprint changed ({state.hardware_fingerprint} -> {cur_fp}); verify hardware before resuming."
        )

    # Verify profile compatibility
    pyaml = run_dir / "profile.yaml"
    profile, _, p_sha = load_profile(pyaml)
    if state.profile_sha256 and p_sha != state.profile_sha256:
        raise RuntimeError("Saved profile.yaml hash does not match run-state.json.")

    notes: list[str] = []
    cur_boot = boot_id()
    rebooted = bool(state.boot_id and cur_boot and state.boot_id != cur_boot)
    if rebooted:
        notes.append(f"Server reboot detected between sessions ({state.boot_id[:8]} -> {cur_boot[:8]}).")

    # Mark any stale RUNNING tests as INTERRUPTED
    for res in state.results.values():
        if res.execution_status == ExecutionStatus.RUNNING:
            res.execution_status = ExecutionStatus.INTERRUPTED
            res.blocker_reason = "Interrupted prior to completion (disconnect, crash, or reboot)."
            if res.attempts and res.attempts[-1].execution_status == ExecutionStatus.RUNNING:
                res.attempts[-1].execution_status = ExecutionStatus.INTERRUPTED
                res.attempts[-1].ended_at = now_iso()

    # Preserve/update management interface snapshot and revalidate network target
    prev_snap = list(state.run_config.get("management_interfaces_snapshot") or [])
    cur_mgmt = sorted(detect_management_interfaces(cur_inv, snapshot=prev_snap))
    state.run_config["management_interfaces_snapshot"] = cur_mgmt

    if state.run_config.get("network_peer") and not (
        state.run_config.get("allow_loopback_peer") and str(state.run_config.get("network_peer")) in ("127.0.0.1", "::1")
    ):
        nif = state.run_config.get("network_interface")
        ifaces = (cur_inv.get("network") or {}).get("interfaces") or []
        iobj = next((i for i in ifaces if i.get("ifname") == nif), None)
        if nif:
            src_ip = state.run_config.get("network_source_ip") or next(
                (a.get("local") for a in (iobj or {}).get("addrs") or [] if a.get("local")), None
            )
            ok_net, net_why = validate_network_route(
                nif, src_ip, str(state.run_config["network_peer"]), set(cur_mgmt),
                iface_addrs=[a.get("local") for a in (iobj or {}).get("addrs") or [] if a.get("local")] or None,
            )
            if not ok_net:
                notes.append(f"Previously configured network target invalid: {net_why}")
                state.run_config["network_peer"] = None

    # Revalidate approved storage targets before queuing storage tests
    approved = state.run_config.get("approved_storage_targets") or []
    if approved:
        valid_targets = []
        for tgt in approved:
            ok, why, _ = validate_storage_target(tgt, approved, cur_inv, policy=profile.get("safety_policies"))
            if ok:
                valid_targets.append(tgt)
            else:
                notes.append(f"Previously approved storage target '{tgt}' no longer valid: {why}")
        state.run_config["approved_storage_targets"] = valid_targets

    queue: list[str] = []
    for tid in state.selected_tests:
        res = state.results.get(tid)
        if not res:
            queue.append(tid)
            continue
        es = res.execution_status
        if es in (ExecutionStatus.PENDING, ExecutionStatus.INTERRUPTED):
        if es in (ExecutionStatus.PENDING, ExecutionStatus.INTERRUPTED, ExecutionStatus.NOT_EXECUTED):
            if es == ExecutionStatus.NOT_EXECUTED:
                res.execution_status = ExecutionStatus.PENDING
                res.blocker_reason = ""
                res.blocker_scope = None
            queue.append(tid)
        elif retry_failed and es in (ExecutionStatus.ERROR, ExecutionStatus.ABORTED):
        elif retry_failed and es in (ExecutionStatus.ERROR, ExecutionStatus.ABORTED, ExecutionStatus.TIMED_OUT):
            res.execution_status = ExecutionStatus.PENDING
            res.blocker_reason = ""
            res.blocker_scope = None
            queue.append(tid)
        elif retry_blocked and es == ExecutionStatus.BLOCKED:
            res.execution_status = ExecutionStatus.PENDING
            res.blocker_reason = ""
            res.blocker_scope = None
            queue.append(tid)

    if rebooted and not confirm_after_reboot:
        stress_queued = [
            tid for tid in queue
            if REGISTRY.get(tid) and REGISTRY[tid].risk_level in ("medium", "high")
        ]
        if stress_queued:
            raise RuntimeError(
                "Reboot detected: revalidation completed. Pass confirm_after_reboot=True (or confirm in TUI) "
                f"before restarting stress workloads ({', '.join(stress_queued[:4])})."
            )

    if getattr(env_rep, "execution_class", "bare_metal_supported") in ("container_unsupported", "bare_metal_unsupported"):
        stress_queued = [tid for tid in queue if REGISTRY.get(tid) and REGISTRY[tid].risk_level in ("medium", "high")]
        if stress_queued:
            notes.append(f"Platform {env_rep.execution_class}: stress tests ({', '.join(stress_queued)}) will remain blocked.")

    state.global_safety_abort = False
    state.global_safety_reason = ""
    write_json(run_dir / "environment.json", env_rep.to_dict())
    write_json(run_dir / "inventory.json", cur_inv)
    write_json(run_dir / "run-state.json", state.to_dict())
    return state, queue, notes


def list_runs() -> list[dict[str, Any]]:
    """List all discovered runs under results_root() sorted newest-first."""
    from app.delivery.s3 import get_run_delivery_summary

    root = config.results_root()
    runs: list[dict[str, Any]] = []
    if not root.is_dir():
        return runs
    for st_file in sorted(root.glob("*/*/run-state.json"), reverse=True):
        raw = read_json(st_file)
        if not isinstance(raw, dict):
            continue
        deliv = get_run_delivery_summary(st_file.parent)
        runs.append({
            "run_id": raw.get("run_id"),
            "service_tag": raw.get("service_tag"),
            "profile_name": raw.get("profile_name"),
            "status": raw.get("status"),
            "upload_status": deliv["status"],
            "upload_status_label": deliv["status_label"],
            "created_at": raw.get("created_at"),
            "updated_at": raw.get("updated_at"),
            "run_dir": str(st_file.parent),
        })
    runs.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return runs

