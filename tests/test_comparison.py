"""Tests for multi-server comparison compatibility gating and outlier detection."""
from __future__ import annotations

from pathlib import Path

from app.reporting.compare import compare_runs
from app.util import write_json


def _make_server_run(base: Path, tag: str, cpu: str, threads: int, mem_gb: int,
                     profile: str, eps: float, triad: float) -> Path:
    rdir = base / tag / f"{tag}_run1"
    rdir.mkdir(parents=True)
    write_json(rdir / "inventory.json", {
        "system_identity": {"model": "PowerEdge R760", "service_tag": tag},
        "cpu": {"model_name": cpu, "logical_cpus": threads},
        "memory": {"total_installed_bytes": mem_gb * 1024**3},
    })
    write_json(rdir / "results.json", {
        "run_id": f"{tag}_run1",
        "service_tag": tag,
        "profile_name": profile,
        "status": "completed",
        "health_diff": {"critical_findings": []},
        "human_approval": {"status": "PENDING_HUMAN_REVIEW"},
        "tests": {
            "cpu_bench_multi": {
                "execution_status": "completed",
                "acceptance_status": "pass",
                "tool_versions": {"sysbench": "1.0.20"},
                "parameters": {"threads": threads, "duration_s": 60},
                "metrics": {"events_per_second": eps},
            },
            "mem_bandwidth_stream": {
                "execution_status": "completed",
                "acceptance_status": "pass",
                "tool_versions": {"stream": "1.0"},
                "parameters": {},
                "metrics": {"triad_mb_s": triad, "copy_mb_s": triad * 0.95},
            },
        },
    })
    return rdir


def test_comparison_detects_outliers_and_isolates_incompatible(tmp_path):
    s1 = _make_server_run(tmp_path, "SRV01", "Xeon 8458P", 176, 512, "standard", 142000.0, 195000.0)
    s2 = _make_server_run(tmp_path, "SRV02", "Xeon 8458P", 176, 512, "standard", 141000.0, 194000.0)
    s3 = _make_server_run(tmp_path, "SRV03", "Xeon 8458P", 176, 512, "standard", 105000.0, 193000.0)  # CPU outlier!
    s4 = _make_server_run(tmp_path, "SRV04", "Xeon 6430", 128, 256, "standard", 98000.0, 140000.0)     # Different CPU/RAM!

    res = compare_runs([s1, s2, s3, s4], tmp_path / "cmp", deviation_threshold_pct=10.0)
    rep = res["report"]
    assert Path(res["html_path"]).is_file()
    assert Path(res["csv_path"]).is_file()

    # Incompatible cohort SRV04 must NOT be mixed into Xeon 8458P cohort
    assert any(nc["test_id"] == "cpu_bench_multi" for nc in rep["non_comparable"])

    cpu_grp = next(g for g in rep["comparable_groups"] if g["test_id"] == "cpu_bench_multi")
    entries = {e["service_tag"]: e for e in cpu_grp["entries"]}
    assert "SRV04" not in entries
    assert entries["SRV03"]["is_outlier"] is True
    assert entries["SRV01"]["is_outlier"] is False
    # Never auto-fail server solely on outlier
    srv3_meta = next(s for s in rep["servers"] if s["service_tag"] == "SRV03")
    assert srv3_meta["fail_count"] == 0

