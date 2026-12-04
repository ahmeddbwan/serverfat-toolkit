# Changelog

All notable changes to ServerFAT are documented in this file.
Versioning follows Semantic Versioning (`MAJOR.MINOR.PATCH`). Releases before physical hardware pilot sign-off use `0.x.y` pre-release versions; `1.0.0` is reserved for post-qualification on physical target servers.

## [0.9.0] - 2026-12-04 (Pre-Release)

> **Qualification Status:** Verified in automated software tests, Textual Pilot TUI tests, and Ubuntu 24.04 container tool-execution checks (`sysbench`, `fio`, `stress-ng`, `iperf3`, OpenMP `stream`). **Physical bare-metal Dell PowerEdge R760 qualification is PENDING.**

### Added
- 8-section interactive Textual TUI (`System Overview`, `Environment Setup`, `Hardware Inventory & Health`, `Component Testing`, `System Stability`, `Redundancy Testing`, `Full Inspection`, `Results & Reports`) with synchronized keyboard navigation (`1`–`8`, arrows, `Esc`/`q`, `m`, `r`) and persistent status header.
- 5-state test readiness model (`Ready`, `Missing Dependency`, `Requires Config`, `Blocked`, `Not Applicable`) with direct remediation shortcuts and `ExecutionPreviewModal`.
- Flexible test duration configuration (`seconds`, `minutes`, `hours`, per-test presets, per-test and bulk overrides, CLI `--duration` / `--test-duration`), strict validation without silent clamping, separation of workload runtime from subprocess timeout, and recording of configured vs actual duration and deviation across `execution-plan.json`, `results.json`, `summary.csv`, and `report.html`.
- Non-destructive hardware discovery, management/OS-disk/RAID/thermal/ECC safety guards, detached background execution (`systemd-run` / `setsid` + `flock`) with reboot-aware resume, SHA-256 evidence manifests, portable ZIP export, TSR/CSV/SCP attachment, and multi-server cohort comparison.
- GitHub Actions software verification workflow (`.github/workflows/ci.yml`), `.gitignore`, and third-party dependency notices (`THIRD_PARTY_NOTICES.md`).

