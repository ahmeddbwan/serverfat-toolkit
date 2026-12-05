# Changelog

All notable changes to ServerFAT are documented in this file.
Versioning follows Semantic Versioning (`MAJOR.MINOR.PATCH`). Releases before physical hardware pilot sign-off use `0.x.y` pre-release versions; `1.0.0` is reserved for post-qualification on physical target servers.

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

