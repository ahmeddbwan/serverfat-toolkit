"""Persistent, locked offline upload queue for ServerFAT post-inspection evidence delivery."""
from __future__ import annotations

import datetime as _dt
import fcntl
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from app import config
from app.delivery.models import UploadBlockedError, UploadStatus
from app.execution.manager import get_active_run
from app.util import now_iso, parse_iso, read_json, redact, write_json


@contextmanager
def _queue_lock() -> Iterator[None]:
    qdir = config.upload_queue_dir()
    qdir.mkdir(parents=True, exist_ok=True)
    lock_path = qdir / "queue.lock"
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.chmod(lock_path, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _queue_file() -> Path:
    return config.upload_queue_dir() / "queue.json"


def _load_queue_unlocked() -> dict[str, Any]:
    raw = read_json(_queue_file(), {})
    if not isinstance(raw, dict):
        return {"schema_version": "1.0", "entries": {}}
    entries = raw.get("entries")
    if not isinstance(entries, dict):
        entries = {}
    return {"schema_version": "1.0", "entries": entries}


def _save_queue_unlocked(data: dict[str, Any]) -> None:
    write_json(_queue_file(), data)


def enqueue_run(run_dir: Path, *, project_id: str | None = None) -> dict[str, Any]:
    """Add or reset a sealed run in the persistent upload queue."""
    rdir = Path(run_dir).resolve()
    raw_state = read_json(rdir / "run-state.json", {}) or {}
    run_id = str(raw_state.get("run_id") or rdir.name)
    service_tag = str(raw_state.get("service_tag") or "")
    eff_pid = str(
        project_id
        or (raw_state.get("run_config") or {}).get("project_id")
        or config.get_delivery_settings().get("project_id")
        or ""
    ).strip()

    with _queue_lock():
        q = _load_queue_unlocked()
        entries = q["entries"]
        prev = entries.get(run_id) if isinstance(entries.get(run_id), dict) else None
        if prev and prev.get("status") == "completed":
            return dict(prev)
        entry = {
            "run_id": run_id,
            "run_dir": str(rdir),
            "service_tag": service_tag,
            "project_id": eff_pid,
            "status": "pending",
            "attempts": int(prev.get("attempts") or 0) if prev else 0,
            "enqueued_at": prev.get("enqueued_at") if prev else now_iso(),
            "last_attempt_at": prev.get("last_attempt_at") if prev else None,
            "next_retry_at": None,
            "last_error": "",
        }
        entries[run_id] = entry
        _save_queue_unlocked(q)
        return dict(entry)


def list_queued_runs(*, include_completed: bool = False) -> list[dict[str, Any]]:
    """Return queued runs sorted by enqueue timestamp."""
    with _queue_lock():
        q = _load_queue_unlocked()
        out = [dict(v) for v in q["entries"].values() if isinstance(v, dict)]
    if not include_completed:
        out = [e for e in out if e.get("status") != "completed"]
    out.sort(key=lambda e: str(e.get("enqueued_at") or ""))
    return out


def mark_queue_entry(
    run_id: str,
    *,
    status: str,
    error: str = "",
    next_retry_at: str | None = None,
    increment_attempt: bool = False,
) -> dict[str, Any] | None:
    """Update queue entry status atomically under queue lock."""
    with _queue_lock():
        q = _load_queue_unlocked()
        entry = q["entries"].get(run_id)
        if not isinstance(entry, dict):
            return None
        entry["status"] = status
        entry["last_error"] = redact(error or "")
        entry["next_retry_at"] = next_retry_at
        entry["last_attempt_at"] = now_iso()
        if increment_attempt:
            entry["attempts"] = int(entry.get("attempts") or 0) + 1
        _save_queue_unlocked(q)
        return dict(entry)


def sync_upload_queue(
    *,
    force: bool = False,
    allow_insecure_loopback_for_tests: bool = False,
    check_permissions: bool = True,
    progress_cb: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Drain pending/retryable runs via enrolled S3 delivery while no inspection run is active."""
    active = get_active_run()
    if active:
        return {
            "ok": False,
            "blocked": True,
            "reason": (
                f"Upload queue sync blocked while inspection run '{active.get('run_id')}' "
                f"is active (PID {active.get('pid')})."
            ),
            "processed": 0,
            "succeeded": 0,
            "failed": 0,
            "skipped": 0,
            "results": [],
        }

    from app.delivery.s3 import upload_run_via_enrollment

    entries = list_queued_runs(include_completed=False)
    now_utc = _dt.datetime.now(_dt.timezone.utc)
    processed = 0
    succeeded = 0
    failed = 0
    skipped = 0
    results: list[dict[str, Any]] = []

    for entry in entries:
        cur_active = get_active_run()
        if cur_active:
            return {
                "ok": False,
                "blocked": True,
                "reason": (
                    f"Upload queue sync paused: inspection run '{cur_active.get('run_id')}' "
                    f"started (PID {cur_active.get('pid')})."
                ),
                "processed": processed,
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "results": results,
            }
        run_id = str(entry.get("run_id") or "")
        status = str(entry.get("status") or "pending")
        if status == "non_retryable" and not force:
            skipped += 1
            continue
        if not force and entry.get("next_retry_at"):
            nxt = parse_iso(str(entry["next_retry_at"]))
            if nxt is not None:
                if nxt.tzinfo is None:
                    nxt = nxt.replace(tzinfo=_dt.timezone.utc)
                if now_utc < nxt:
                    skipped += 1
                    continue

        rdir = Path(str(entry.get("run_dir") or ""))
        if not rdir.is_dir():
            mark_queue_entry(
                run_id,
                status="non_retryable",
                error=f"Queued run directory missing: {rdir}",
                increment_attempt=True,
            )
            failed += 1
            processed += 1
            results.append({"run_id": run_id, "ok": False, "status": "non_retryable", "error": "run_dir missing"})
            continue

        processed += 1
        try:
            res = upload_run_via_enrollment(
                rdir,
                project_id=entry.get("project_id") or None,
                force=False,
                allow_insecure_loopback_for_tests=allow_insecure_loopback_for_tests,
                check_permissions=check_permissions,
                progress_cb=progress_cb,
            )
        except UploadBlockedError as exc:
            return {
                "ok": False,
                "blocked": True,
                "reason": redact(str(exc)),
                "processed": processed - 1,
                "succeeded": succeeded,
                "failed": failed,
                "skipped": skipped,
                "results": results,
            }
        except Exception as exc:
            err_msg = redact(str(exc))
            delay_s = min(3600, 30 * (2 ** min(6, int(entry.get("attempts") or 0))))
            nxt_iso = (now_utc + _dt.timedelta(seconds=delay_s)).isoformat()
            mark_queue_entry(
                run_id,
                status="pending_retry",
                error=err_msg,
                next_retry_at=nxt_iso,
                increment_attempt=True,
            )
            failed += 1
            results.append({"run_id": run_id, "ok": False, "status": "pending_retry", "error": err_msg})
            continue

        st = res.get("state") or {}
        if res.get("ok") and res.get("status") == UploadStatus.UPLOADED_VERIFIED.value:
            mark_queue_entry(run_id, status="completed", error="", increment_attempt=True)
            succeeded += 1
        else:
            retryable = bool(st.get("retryable"))
            cat = str(st.get("error_category") or "")
            non_retry_cats = {"conflict", "unauthorized", "checksum_mismatch", "server_verification_failed", "invalid_config"}
            q_status = "pending_retry" if (retryable and cat not in non_retry_cats) else "non_retryable"
            nxt_iso = None
            if q_status == "pending_retry":
                delay_s = min(3600, 30 * (2 ** min(6, int(entry.get("attempts") or 0))))
                nxt_iso = (now_utc + _dt.timedelta(seconds=delay_s)).isoformat()
            mark_queue_entry(
                run_id,
                status=q_status,
                error=str(res.get("error") or ""),
                next_retry_at=nxt_iso,
                increment_attempt=True,
            )
            failed += 1
        results.append({
            "run_id": run_id,
            "ok": bool(res.get("ok")),
            "status": res.get("status"),
            "error": res.get("error") or "",
        })

    return {
        "ok": failed == 0,
        "blocked": False,
        "processed": processed,
        "succeeded": succeeded,
        "failed": failed,
        "skipped": skipped,
        "results": results,
    }

