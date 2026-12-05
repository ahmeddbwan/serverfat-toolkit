# Changelog

All notable changes to ServerFAT are documented in this file.
Versioning follows Semantic Versioning (`MAJOR.MINOR.PATCH`). Releases before physical hardware pilot sign-off use `0.x.y` pre-release versions; `1.0.0` is reserved for post-qualification on physical target servers.

## [0.9.2] - 2026-12-05 (Pre-Release)

> **Qualification Status:** Verified in automated software/fault-injection tests (including anonymized bare-metal evidence replay), Textual Pilot TUI tests, and clean Ubuntu 24.04 CLI workflow verification. **Physical bare-metal Dell PowerEdge R760 qualification remains PENDING (`v1.0.0` reserved).**

### Fixed & Improved (Evidence-Driven Audit `SF-022`–`SF-032`)
- **stress-ng Compound Duration & Summary Counters (`SF-022`, `SF-023`):** `parse_stress_ng()` now parses compound hours/minutes/seconds durations (e.g. `15 mins, 0.01 secs`), zero-valued `skipped: 0` / `passed: N` / `failed: N` / `metrics untrustworthy: N` counters accurately, exit codes, and wall-clock runtime corroboration in `cpu_stress`, `mem_stress`, and `system_burnin` without classifying parser misses as hardware failures.
- **Execution & Acceptance Classification (`SF-024`):** Added `ExecutionStatus.NOT_EXECUTED` and `ExecutionStatus.TIMED_OUT`; tests skipped after an earlier global safety abort are marked `not_executed` + `not_evaluated` (never `fail`), and `results.json` / `summary.csv` / `report.html` / `compare.py` separate confirmed hardware failures, tool/timeout failures, safety incidents, unstarted tests, blocked tests, unavailable metrics, and pending decisions.
- **Swap Safety Detection (`SF-025`):** Added per-workload `SafetyMonitor.begin_workload()`, `swap_in_pages` + `psi_memory_some_avg10` collection, counter-reset handling, and corroborated/sustained swap pressure evaluation preserving conservative safety protection without false aborts on transient cold-page reclamation; added `--vm-keep` to `mem_stress`.
- **Unknown Health Metric Preservation (`SF-026`):** `diff_health()` preserves `None` (`unavailable` / `baseline_missing` / `post_missing` / `counter_reset` / `kernel_log_detected`) instead of converting unavailable ECC/MCE/AER/throttle/BMC SEL counters into `0`.
- **Hardware-Specific Dependency Applicability (`SF-027`):** `storage_health_check` only flags missing `PERCCLI2` when compatible RAID controllers are detected or expected by the profile (while keeping `PERCCLI2` mandatory on Dell PowerEdge R760 / PERC H965i).
- **Network Link-State Normalization (`SF-028`):** Normalized case-insensitive `operstate`, `admin_state`, sysfs `carrier`, `ethtool` `link_detected`, and interface type (`ethernet` / `wireless` / `infiniband` / `virtual`) across discovery, health diff, and reporting.
- **Memory Duration Estimation & Coverage Accounting (`SF-029`, `SF-030`):** Calibrated `memtester_estimate()` (`60–480 s/GiB/pass`, STREAM bandwidth & NUMA scaling) with generous safety timeout headroom separated from duration estimates, and extended `memory_coverage_report()` to report SMBIOS installed, OS-visible, available, reserved, requested, safe-approved, allocated, locked, and tested RAM cleanly.
- **Qualification Scope & Power Provenance (`SF-031`, `SF-032`):** Added explicit 5-tier qualification scope (`container_automated_validation`, `vm_software_validation`, `bare_metal_software_validation`, `dell_r760_hardware_qualification`, `project_hardware_acceptance`) and explicit Intel RAPL domain classification so CPU package power is never labeled as total system power.
- **Dell R760 Profile & Engineering Export:** Added `tests.infrastructure_dependent_acceptance` to `dell-r760.yaml` and `engineering_assessment_rows` + enriched columns to `results.json` / `summary.csv`. Added `result/` to `.gitignore`.

## [0.9.1] - 2026-12-05 (Pre-Release)

> **Qualification Status:** Hardened against mandatory safety, reliability, and execution-optimization audit findings (`SF-001`–`SF-004`, `SF-015`–`SF-021`) and verified in automated software/fault-injection tests, Textual Pilot TUI tests, and Ubuntu 24.04 workflow checks. **Physical bare-metal Dell PowerEdge R760 qualification remains PENDING.**

### Security & Safety Hardening
- **Bootstrap & Offline Package Integrity (`SF-001`–`SF-004`):** Mandatory `SHA256SUMS` verification (`verify_sha256_manifest()` + `serverfat.sh`) before privileged offline wheel/APT/vendor installs, symlink/traversal/world-writable checks, `flock` protection against concurrent venv mutations, active-run venv/package install protection, and explicit bare-metal/VM/container execution classification.
- **Mandatory Telemetry Availability & Freshness (`SF-015`):** Independent per-sensor failure tracking inside `SafetyMonitor`, finite/range/staleness validation, bounded abort window (3 consecutive failed samples or 20 s gap), `abort_info` + `last_valid_telemetry` preservation, and `monitoring_selftest.json` inside worker processes (`systemd-run` included).
- **Memory Integrity Safety (`SF-016`):** `memtester`, `STREAM`, `mlc`, and `mem_stress` all enforce live thermal/safety monitoring on bare metal (never bypassable via reduced-monitoring overrides); VM runs are gated to explicit `--vm-software-validation` mode with capped duration/allocation and never reported as hardware qualification.
- **Storage Target Protection (`SF-017`):** Replaced digit-stripping and `lsblk`-parent guesses with kernel `st_dev` + sysfs topology (`app/safety/topology.py`) covering partitions, LVM, Device Mapper, `md` RAID, HW RAID (`PERCCLI2` health requirement), multipath, multi-backing devices, bind mounts, symlinks, swap, live media, and evidence paths; added `StorageWorkdir` (`O_DIRECTORY|O_NOFOLLOW`, `O_CREAT|O_EXCL`, substitution checks, ownership-checked cleanup).
- **Burn-in Completion & Acceptance (`SF-018`):** Per-child tracking (`planned_scope`, `started_at`, `ended_at`, `actual_runtime_s`, `exit_code`, `tool_errors`, `premature_exit`, `covered`, `evidence_missing`) under `WorkloadGuard`; full PASS requires all planned workloads to complete cleanly with valid evidence; critical failure terminates siblings cleanly with zero orphans.
- **Component-Specific Thermal & Hardware Safety (`SF-019`):** Categorizes CPU package/core, DIMM, NVMe/drive, controller, NIC, and chassis sensors with hardware `crit_c - margin` / `max_c` / documented policy limits (no universal CPU/NVMe fallback); aborts on sustained throttling, failed fans/PSUs, BMC critical events, new ECC UE/MCE, and PCIe AER fatal deltas.
- **Management Network Protection (`SF-020`):** Combines live `ss` IPv4/IPv6 sshd connections, `SSH_*`, all routing tables, bond/bridge/VLAN stack expansion, and pre-detach interface snapshots; requires natural `ip route get <peer> from <src>` (no forced `oif`), `iperf3 -B` + `--bind-dev`, post-run `verify_traffic_binding()`, and non-management `peer` binding.
- **Memory Allocation & Early Pressure Safety (`SF-021`):** `allocate_workers()` scales down or blocks rather than exceeding budget; incorporates MemAvailable, OS reserves, NUMA-local free memory, cgroup headroom, and live OS; aborts early on memory pressure floor, PSI `full avg10`, swap-out spikes, and OOM kills.
- **Process Cleanup & Resume Revalidation:** `PR_SET_PDEATHSIG=SIGKILL`, `workloads.json` child reaping, non-unlink `worker.lock`, strict hardware fingerprint + `profile_sha256` + `confirm_after_safety_abort` + reboot/storage/network resume gates.

### Optimization, Accuracy & UX
- Bounded parallel read-only discovery/health checks (serializing BMC/PERC access), hybrid engine batching for read-only diagnostics, deduplication of redundant standalone `cpu_stress`/`mem_stress` from mandatory `dell-r760`/`full-fat` lists (~2 h/server savings), and realistic completion-based duration range estimates (no fake fixed-minute `memtester` ETA).
- Eliminated false PASSes on null BOM fields, missing AER/thermal/throttle telemetry, or incomplete tool markers; corrected `"signed evidence collection"` wording to SHA-256 checksum verification; cleaned TUI backspace animations without altering raw logs; replaced `None`/`NoneC` displays with `Unavailable`/`Unknown`.

## [0.9.0] - 2026-12-04 (Pre-Release)

> **Qualification Status:** Verified in automated software tests, Textual Pilot TUI tests, and Ubuntu 24.04 container tool-execution checks (`sysbench`, `fio`, `stress-ng`, `iperf3`, OpenMP `stream`). **Physical bare-metal Dell PowerEdge R760 qualification is PENDING.**

### Added
- 8-section interactive Textual TUI (`System Overview`, `Environment Setup`, `Hardware Inventory & Health`, `Component Testing`, `System Stability`, `Redundancy Testing`, `Full Inspection`, `Results & Reports`) with synchronized keyboard navigation (`1`–`8`, arrows, `Esc`/`q`, `m`, `r`) and persistent status header.
- 5-state test readiness model (`Ready`, `Missing Dependency`, `Requires Config`, `Blocked`, `Not Applicable`) with direct remediation shortcuts and `ExecutionPreviewModal`.
- Flexible test duration configuration (`seconds`, `minutes`, `hours`, per-test presets, per-test and bulk overrides, CLI `--duration` / `--test-duration`), strict validation without silent clamping, separation of workload runtime from subprocess timeout, and recording of configured vs actual duration and deviation across `execution-plan.json`, `results.json`, `summary.csv`, and `report.html`.
- Non-destructive hardware discovery, management/OS-disk/RAID/thermal/ECC safety guards, detached background execution (`systemd-run` / `setsid` + `flock`) with reboot-aware resume, SHA-256 evidence manifests, portable ZIP export, TSR/CSV/SCP attachment, and multi-server cohort comparison.
- GitHub Actions software verification workflow (`.github/workflows/ci.yml`), `.gitignore`, and third-party dependency notices (`THIRD_PARTY_NOTICES.md`).

