"""Offline multi-server result comparison with strict compatibility gating."""
from __future__ import annotations

import csv
import json
import statistics
import zipfile
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from app import config
from app.util import now_iso, read_json, write_json, write_text

# Metrics eligible for cross-server performance comparison
COMPARABLE_METRICS: dict[str, list[str]] = {
    "cpu_bench_single": ["events_per_second"],
    "cpu_bench_multi": ["events_per_second"],
    "cpu_bench_per_socket": ["events_per_second"],
    "mem_bandwidth_stream": ["triad_mb_s", "copy_mb_s"],
    "mem_latency_mlc": ["idle_latency_ns", "all_reads_mb_s"],
    "storage_fio_seq_read": ["read_mb_s", "read_lat_avg_ms"],
    "storage_fio_seq_write": ["write_mb_s", "write_lat_avg_ms"],
    "storage_fio_rand_read": ["read_iops", "read_lat_p99_ms"],
    "storage_fio_rand_write": ["write_iops", "write_lat_p99_ms"],
    "net_tcp_throughput": ["gbps"],
    "net_bidir_throughput": ["gbps"],
}


def load_run_bundle(path: str | Path) -> dict[str, Any]:
    """Load run results + inventory from either a run directory or an exported ZIP."""
    p = Path(path).resolve()
    if p.is_dir():
        results = read_json(p / "results.json")
        state = read_json(p / "run-state.json")
        inv = read_json(p / "inventory.json", {})
        if not results and state:
            results = {
                "run_id": state.get("run_id"),
                "service_tag": state.get("service_tag"),
                "profile_name": state.get("profile_name"),
                "status": state.get("status"),
                "health_diff": state.get("health_diff"),
                "tests": state.get("results", {}),
                "human_approval": state.get("human_approval", {}),
            }
        return {"source": str(p), "results": results or {}, "inventory": inv or {}, "state": state or {}}

    if p.is_file() and p.suffix.lower() == ".zip":
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
            def _load_member(suffix: str) -> dict[str, Any]:
                match = next((n for n in names if n.endswith("/" + suffix) or n == suffix), None)
                if not match:
                    return {}
                return json.loads(zf.read(match).decode("utf-8", errors="replace"))
            results = _load_member("results.json")
            state = _load_member("run-state.json")
            inv = _load_member("inventory.json")
            if not results and state:
                results = state
            return {"source": str(p), "results": results, "inventory": inv, "state": state}

    raise ValueError(f"Unsupported run package: {p}")


_PER_RUN_COMPARE_KEYS = (
    "job_file",
    "workdir",
    "test_file_path",
    "write_budget_plan",
    "target_meta",
    "backing_disks",
    "cache_policies",
    "bind_ip",
    "peer",
    "expected_source_ip",
    "interface",
    "client_iface",
    "target",
    "configured_duration",
)


def _cohort_key(bundle: dict[str, Any], tid: str, test_rec: dict[str, Any]) -> tuple[tuple[Any, ...], str]:
    inv = bundle.get("inventory") or {}
    res = bundle.get("results") or {}
    cpu = inv.get("cpu") or {}
    mem_gb = round(((inv.get("memory") or {}).get("total_installed_bytes") or 0) / (1024 ** 3), 1)
    params = dict(test_rec.get("parameters") or {})
    # Strip host-specific paths, IPs, and per-run budget objects while preserving workload geometry
    for k in _PER_RUN_COMPARE_KEYS:
        params.pop(k, None)
    params_sig = json.dumps(params, sort_keys=True)
    tool_ver = json.dumps(test_rec.get("tool_versions") or {}, sort_keys=True)
    target_class = "storage" if tid.startswith("storage_") else ("net" if tid.startswith("net_") else "compute")
    key = (
        str(cpu.get("model_name") or "unknown"),
        int(cpu.get("logical_cpus") or 0),
        mem_gb,
        str(res.get("profile_name") or "unknown"),
        tool_ver,
        params_sig,
        target_class,
    )
    label = f"{cpu.get('model_name') or '?'} ({cpu.get('logical_cpus') or '?'}T, {mem_gb} GiB) | profile={res.get('profile_name')} | tools={tool_ver}"
    return key, label


def compare_runs(paths: list[str | Path], out_dir: str | Path,
                 deviation_threshold_pct: float = 10.0) -> dict[str, Any]:
    """Compare multiple server runs/ZIPs and emit comparison.json, comparison.csv, comparison.html."""
    bundles = [load_run_bundle(p) for p in paths]
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    servers: list[dict[str, Any]] = []
    # (tid, metric) -> {cohort_key -> [(service_tag, val, label)]}
    buckets: dict[tuple[str, str], dict[tuple[Any, ...], list[tuple[str, float, str]]]] = {}

    for b in bundles:
        res = b["results"]
        inv = b["inventory"]
        tests = res.get("tests") or {}
        stag = res.get("service_tag") or "UNKNOWN"
        pass_c = sum(1 for t in tests.values() if t.get("acceptance_status") == "pass")
        fail_c = sum(1 for t in tests.values() if t.get("acceptance_status") == "fail")
        abort_c = sum(1 for t in tests.values() if t.get("execution_status") == "aborted")
        not_exec_c = sum(1 for t in tests.values() if t.get("execution_status") == "not_executed")
        blk_c = sum(1 for t in tests.values() if t.get("execution_status") == "blocked")
        hcrit = len((res.get("health_diff") or {}).get("critical_findings") or [])

        servers.append({
            "service_tag": stag,
            "run_id": res.get("run_id") or "",
            "model": (inv.get("system_identity") or {}).get("model") or "Unknown",
            "cpu_model": (inv.get("cpu") or {}).get("model_name") or "Unknown",
            "logical_cpus": (inv.get("cpu") or {}).get("logical_cpus") or "?",
            "memory_gb": round(((inv.get("memory") or {}).get("total_installed_bytes") or 0) / (1024 ** 3), 1),
            "profile_name": res.get("profile_name") or "unknown",
            "qualification_scope": res.get("qualification_scope") or "unknown",
            "status": res.get("status") or "unknown",
            "pass_count": pass_c,
            "fail_count": fail_c,
            "safety_abort_count": abort_c,
            "not_executed_count": not_exec_c,
            "blocked_count": blk_c,
            "health_critical_count": hcrit,
            "human_approval": (res.get("human_approval") or {}).get("status", "PENDING_HUMAN_REVIEW"),
        })

        for tid, metric_names in COMPARABLE_METRICS.items():
            trec = tests.get(tid)
            if not trec or trec.get("execution_status") != "completed":
                continue
            ckey, clabel = _cohort_key(b, tid, trec)
            metrics = trec.get("metrics") or {}
            for mname in metric_names:
                val = metrics.get(mname)
                if isinstance(val, (int, float)):
                    buckets.setdefault((tid, mname), {}).setdefault(ckey, []).append((stag, float(val), clabel))

    comparable_groups: list[dict[str, Any]] = []
    non_comparable: list[dict[str, Any]] = []

    for (tid, mname), cohorts in sorted(buckets.items()):
        if len(cohorts) > 1:
            all_tags = [item[0] for items in cohorts.values() for item in items]
            non_comparable.append({
                "test_id": tid,
                "metric": mname,
                "reason": f"Incompatible cohorts detected ({len(cohorts)} distinct hardware/profile/tool/parameter signatures)",
                "service_tags": sorted(set(all_tags)),
            })
        for ckey, entries in cohorts.items():
            if len(entries) < 2:
                continue
            vals = [e[1] for e in entries]
            med = statistics.median(vals)
            rows = []
            for stag, val, _ in entries:
                dev = ((val - med) / med * 100.0) if med else 0.0
                rows.append({
                    "service_tag": stag,
                    "value": round(val, 3),
                    "deviation_pct": round(dev, 2),
                    "is_outlier": abs(dev) > deviation_threshold_pct,
                })
            comparable_groups.append({
                "test_id": tid,
                "metric": mname,
                "cohort_label": entries[0][2],
                "median": round(med, 3),
                "entries": rows,
            })

    report = {
        "generated_at": now_iso(),
        "deviation_threshold_pct": deviation_threshold_pct,
        "servers": servers,
        "comparable_groups": comparable_groups,
        "non_comparable": non_comparable,
    }

    json_path = out_dir / "comparison.json"
    csv_path = out_dir / "comparison.csv"
    html_path = out_dir / "comparison.html"

    write_json(json_path, report)
    with open(csv_path, "w", newline="", encoding="utf-8") as cf:
        w = csv.writer(cf)
        w.writerow(["test_id", "metric", "cohort", "median", "service_tag", "value", "deviation_pct", "is_outlier"])
        for g in comparable_groups:
            for e in g["entries"]:
                w.writerow([g["test_id"], g["metric"], g["cohort_label"], g["median"],
                            e["service_tag"], e["value"], e["deviation_pct"], e["is_outlier"]])

    jenv = Environment(
        loader=FileSystemLoader(str(config.templates_dir())),
        autoescape=select_autoescape(["html", "xml"]),
    )
    html = jenv.get_template("comparison.html.j2").render(report=report)
    write_text(html_path, html)

    return {
        "report": report,
        "json_path": str(json_path),
        "csv_path": str(csv_path),
        "html_path": str(html_path),
    }

