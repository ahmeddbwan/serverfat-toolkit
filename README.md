# ServerFAT — Server Hardware Validation & Factory Acceptance Testing Toolkit

**ServerFAT** is a standalone, single-command Python + Textual terminal toolkit for pre-shipment server hardware inspection, performance benchmarking, stability testing, and SHA-256 checksum-verified evidence collection on **Ubuntu Server 24.04 LTS** (`x86_64`).

> **Design Principle:** *Simple to operate, powerful and reliable internally.*
>
> **Release & Qualification Status:** `v0.10.3` (**Pre-Release**). Builds on `v0.10.0`–`v0.10.2` with production false-abort and bare-metal reliability hardening: excludes removable/USB `ioerr_cnt` counters, corroborates SCSI `ioerr_cnt` increments against genuine kernel `dmesg` storage I/O errors so benign `smartctl`/`udisksd` `ATA PASS-THROUGH` never false-aborts, fixes `dmesg -T` NTP timestamp drift, handles bench single-PSU/absent-bay warnings cleanly, relaxes zero-tolerance `MemAvailable` precheck drift, and caches `ras-mc-ctl` live polling. **Physical bare-metal Dell PowerEdge R760 qualification remains PENDING** (`v1.0.0` is reserved until physical pilot qualification completes; stress testing is never risk-free).

---

## Table of Contents
- [Supported Operating Systems](#supported-operating-systems)
- [Hardware Testing Capabilities](#hardware-testing-capabilities)
- [Direct Installation from GitHub](#direct-installation-from-github)
- [Environment Preparation & Readiness](#environment-preparation--readiness)
- [TUI Navigation](#tui-navigation)
- [Inspection Profiles](#inspection-profiles)
- [Custom Test Duration Configuration](#custom-test-duration-configuration)
- [Storage & Network Testing Requirements](#storage--network-testing-requirements)
- [Safety Restrictions](#safety-restrictions)
- [Background Execution & Resume](#background-execution--resume)
- [Report Export & Multi-Server Comparison](#report-export--multi-server-comparison)
- [Offline Installation & Proprietary Vendor Tools](#offline-installation--proprietary-vendor-tools)
- [Versioning, Releases & Automated Verification](#versioning-releases--automated-verification)
- [Known Limitations](#known-limitations)
- [Physical Hardware Qualification Status](#physical-hardware-qualification-status)
- [License & Third-Party Notices](#license--third-party-notices)

---

## Supported Operating Systems

- **Primary Target:** Ubuntu Server **24.04 LTS** (`x86_64`), bare metal.
- **Live Media:** Ubuntu **24.04 Live** (`overlay`/`tmpfs` root detected automatically; set a persistent external USB/disk evidence directory before running tests so results and resume state survive reboot).
- **Virtual Machines / Containers:** Supported for toolkit software verification only; VM runs require explicit `--vm-software-validation` mode (capped intensity/duration) and containers block hardware stress entirely. `ServerFAT` flags non-bare-metal environments prominently and never presents VM/container results as physical hardware qualification.
- **Consoles:** Works over SSH, local TTY, and Dell iDRAC Virtual Console at **80x24** or larger terminal sizes.

---

## Hardware Testing Capabilities

- **Hardware Discovery & Health Baseline:** SMBIOS/DMI (`dmidecode`), CPU/NUMA topology (`lscpu`), DDR5 DIMM slot population & ECC status, PCIe link speed/width & AER counters (`lspci -vvv`, sysfs AER), block/RAID/NVMe/SMART (`lsblk`, `smartctl`, `nvme`, optional Dell `perccli2`), physical NIC link/driver/MAC/statistics (`ip`, `ethtool`), thermal/fan/PSU/RAPL sensors (`lm-sensors`, `ipmitool`, `hwmon`), kernel EDAC/MCE/dmesg deltas, and optional read-only Dell iDRAC Redfish telemetry.
- **CPU:** Specification verification, single-thread/all-core/per-socket `sysbench` benchmarks, `stress-ng` stability stress (safety-gated on live thermal/ECC monitoring).
- **Memory:** DIMM/ECC inventory check, `memtester` integrity passes, `stress-ng` VM stress, clean-room OpenMP `STREAM`-style bandwidth (`third_party/stream/stream_bench.c`), and optional Intel `mlc` latency matrix.
- **Storage:** Controller/SMART/NVMe health check and file-based `fio` benchmarks (`seq_read`, `seq_write`, `rand_read`, `rand_write`, `mixed_rw`, `sustained`, CRC32C `verify`) inside explicitly approved directories only.
- **Network:** Link inventory verification, `iperf3` TCP (`tx` / `rx -R` / `bidir`) and UDP throughput, multi-port simultaneous testing, jumbo MTU (`ping -M do -s 8972`), and optional RDMA (`ib_write_bw`).
- **PCIe & Power/Cooling:** Link capability vs negotiated speed/width verification, AER fatal/non-fatal error deltas, baseline sensor collection, and combined load thermal/fan/power delta checks.
- **System Stability & Redundancy:** Combined CPU + Memory (+ optional approved Storage & Network) burn-in, plus guided technician-confirmed redundancy checks (PSU, NIC failover, RAID rebuild, warm/cold reboot, power loss recovery, BMC remote access).

---

## Direct Installation from GitHub

On a clean Ubuntu 24.04 Server with internet access (or an offline bundle placed under `packages/`):

```bash
git clone https://github.com/ahmeddbwan/serverfat-toolkit.git
cd serverfat-toolkit
# Recommended: check out a specific verified tag across all servers under test
git checkout v0.10.3
sudo ./serverfat.sh
```

What `sudo ./serverfat.sh` handles automatically:
1. Validates Linux, architecture (`x86_64`), Python `>= 3.10`, and root privileges.
2. Creates/reuses an isolated Python virtual environment in `/var/lib/serverfat/venv` (installing `python3.<ver>-venv` and `ca-certificates` if absent, then installing dependencies from `packages/wheels/` if populated or PyPI otherwise).
3. Launches the interactive Textual TUI directly.
4. Performs read-only hardware discovery and environment readiness checks.
5. Leaves installation of missing supported Ubuntu APT testing tools strictly behind **operator confirmation** (`Environment Setup -> Install Supported Tools` or `sudo ./serverfat.sh install-deps`).

`serverfat.sh` **never** installs tools without approval and **never** auto-starts performance or stress tests on launch.

For non-interactive CLI subcommands (`check`, `install-deps`, `discover`, `health`, `run`, `status`, `stop`, `resume`, `peer`, `report`, `export`, `workstation`, `upload`, `compare`, `attach`, `signoff`), run:

```bash
sudo ./serverfat.sh --help
```

---

## Environment Preparation & Readiness

Every test reports an explicit 5-state readiness status before launch:
- **Ready** — Dependencies, permissions, monitoring, and targets are satisfied.
- **Missing Dependency** — Required tool missing/incompatible; fix via **Environment Setup -> Install Supported Tools** or **Scan Vendor Packages**.
- **Requires Config** — Target directory, network peer IP, or technician confirmation needed (with direct **Fix Readiness** button).
- **Blocked** — Prevented by safety policy (e.g., thermal monitoring unavailable for stress workloads, management NIC selected, insufficient disk headroom).
- **Not Applicable** — Hardware feature not present on this system (e.g., no RDMA HCA).

Optional blockers never block unrelated ready tests from executing.

---

## TUI Navigation

Main sidebar sections (press `1`–`8` or use `Up`/`Down` + `Enter`):
1. **System Overview** — Server identity, CPU/Memory/Storage/Network summary, readiness, quick shortcuts.
2. **Environment Setup** — Check readiness table, install APT tools + compile clean-room STREAM, scan `packages/vendor/`, configure evidence path, configure in-memory BMC/Redfish.
3. **Hardware Inventory & Health** — Sub-tabs: `Health Baseline`, `CPU & Memory`, `Storage`, `Network & PCIe`, `Power & Cooling`.
4. **Component Testing** — Context-specific sub-tabs (`CPU`, `Memory`, `Storage`, `Network`, `PCIe`, `Power & Cooling`), per-test/bulk duration controls, Execution Preview.
5. **System Stability** — Coordinated burn-in scope, reduced-scope warning when Storage/Network are omitted, duration setup, launch preview.
6. **Redundancy Testing** — Guided technician-confirmed failover/reboot checks (never disconnects power or drives automatically).
7. **Full Inspection** — Profile selector (`Rapid FAT (Dell R760)`, `Quick`, `Standard`, `Full FAT`, `Dell-R760`, `Custom`), structured selection table, modification badge, `Restore Profile Defaults`, and Execution Preview.
8. **Results & Reports** — Run history, Live Monitor attach, Resume, HTML report regeneration, ZIP export, AWS S3 presigned evidence upload & receipt inspection, TSR/CSV/SCP attachment, multi-server comparison.

Additional keybindings: `m` (Live Execution Monitor), `r` (Refresh discovery/readiness), `Tab`/`Shift+Tab` (move focus), `Space`/`Enter` (toggle test row or press button), `Esc`/`q` (return to Overview / quit).

---

## Inspection Profiles

Profiles are defined in `profiles/*.yaml` and validated against `schemas/profile.schema.json` across four explicit safety scopes:
- `dell-r760-rapid-fat` (*Rapid FAT Screening — Default / Initial Qualification*) — Minimum-time (~45–60 min/server) initial screening profile for Dell PowerEdge R760 servers (`24 × 64 GB` DDR5 / `1,536 GB` RAM) with unconfigured PERC H965i disks (`0` Virtual Disks). Uses 60s split per-socket CPU benchmarks, 5m CPU/memory stress, shortest valid STREAM (5/3 iterations) and MLC (1 cycle, optional) runs, 5-minute NUMA-parallel `mem_integrity` time budget (reporting `REVIEW_REQUIRED` on incomplete 0-error passes), up to 80% safe RAM allocation, 30s/port network throughput, reused active-load power/thermal telemetry, and 10m CPU+memory burn-in excluding all storage writes. Classified strictly as Rapid Screening, not comprehensive bare-metal qualification.
- `quick` (*Hardware Health Inspection*) — Read-only hardware discovery, inventory verification, SMART/PERC health, PCIe link/AER audit, and power/cooling baseline.
- `dell-r760` (*Controlled Performance Inspection — Recommended for PowerEdge R760*) — Bounded stress defaults (`25% -> 50% -> 75%` progressive CPU stress, `50%` conservative memory allocation, 1 pass `memtester`, 60-minute controlled burn-in, explicit write-budget approval for `fio` writes) with `null` BOM/acceptance thresholds until SOW values are populated.
- `dell-r760-unconfigured-storage` (*Dell PowerEdge R760 With Unconfigured Disks / No Virtual Disks*) — Derived from `dell-r760` with `exclude_storage_performance: true`. Excludes all `storage_fio_*` benchmarks and burn-in storage workloads (reporting them `SKIPPED` with the approved exclusion reason, never `PASS`) while retaining mandatory read-only PERC H965i (`perccli2` / `smartctl` passthrough / `nvme-cli` / iDRAC9 Redfish) physical disk inventory, health, SSD endurance, and Power-On Hours / previous-usage verification plus full CPU, memory, network, PCIe, power/cooling, and CPU+memory burn-in tests. Can also be enabled ad hoc via `--exclude-storage-performance` or the TUI toggle.
- `standard` (*Controlled Performance Inspection*) — Balanced general server/workstation benchmarks, progressive CPU stress, cumulative 32 GiB storage write budget, and 60-minute controlled burn-in.
- `full-fat` (*Extended Stability Inspection — Explicit Approval Required*) — Comprehensive extended burn-in (8h default) and multi-pass stress; never selected automatically and requires explicit approval (`--approve-extended-stability` / TUI confirm).
- `custom` — Operator-curated selection and custom durations built interactively in the TUI within validated safety policies.

Profile tests with `null` acceptance thresholds evaluate as `not_evaluated`, never a false `pass`.

---

## Custom Test Duration Configuration

All time-bound tests (`cpu_bench_*`, `cpu_stress`, `mem_stress`, `storage_fio_*`, `net_*_throughput`, `net_multiport_simultaneous`, `power_cooling_load_check`, `system_burnin`) accept:
- Per-test preset buttons or custom numeric value + unit (**Seconds**, **Minutes**, **Hours**) in `Edit Duration` / `Set Bulk Duration`.
- CLI overrides on `run`: `--duration 5m` and `--test-duration cpu_stress=30m` (repeatable).

Completion-based tests (`mem_integrity` passes, `mem_bandwidth_stream` iterations, `storage_fio_verify` dataset size, hardware inventory/AER checks) retain their native controls instead of fake durations. Zero, negative, non-numeric, and out-of-range durations are rejected strictly without silent clamping. Subprocess hard timeouts are derived with cleanup headroom above configured runtime. Configured value/unit, normalized seconds, actual duration, timestamps, and deviation (`duration_deviation_s`) are recorded across `execution-plan.json`, `results.json`, `summary.csv`, and `report.html`.

---

## Storage & Network Testing Requirements

- **Storage (`fio`):** Requires an explicitly approved **non-OS** mounted local filesystem directory validated by kernel `st_dev` + sysfs topology with healthy `md`/hardware RAID (`PERCCLI2` verified when backed by a RAID controller) and sufficient free capacity (`dataset + safety reserve`), configured via `Component Testing -> Storage -> Approve Storage Directory` or `--storage-dir /mnt/fat_data`. Tests run inside a toolkit-owned `StorageWorkdir` using `O_CREAT|O_EXCL` files with post-run ownership-checked cleanup.
- **Network (`iperf3`):** Requires a dedicated **non-management** physical NIC port, explicit non-management source IP (`--net-source-ip`), verified natural route (`ip route get <peer> from <src>`), `SO_BINDTODEVICE` (`--bind-dev`), and a reachable peer running `iperf3 -s`, e.g.:
  ```bash
  # On the connected peer host (example RFC 5737 documentation IP):
  sudo ./serverfat.sh peer --ports 5201 --bind 198.51.100.2 --timeout 3600
  ```
  Supports TX, RX (`-R`), and bidirectional directions, plus post-run `verify_traffic_binding()` proof from `iperf3` JSON.

---

## Safety Restrictions

- **Bootstrap & Offline Package Integrity:** Validates `packages/wheels/SHA256SUMS`, `packages/apt/SHA256SUMS`, and `packages/vendor/SHA256SUMS` before privileged offline installation, blocks symlinks/path traversal/world-writable locations, and holds `/var/lib/serverfat/bootstrap.lock` while refusing venv replacement during active test runs.
- **Zero Destructive Block Writes:** Refuses `/dev/*`, raw block/character devices, symlinks, unresolvable/unknown device numbers, pseudo/network/FUSE mounts, `/`, `/boot`, `/boot/efi`, swap, live USB mounts, ServerFAT's own evidence mount, and degraded/rebuilding/unverified RAID volumes.
- **Management NIC Route Guard:** Combines live `ss` IPv4/IPv6 SSH connections, `SSH_*`, all routing tables, bond/bridge/VLAN stack expansion, and a pre-detach interface snapshot; checks natural kernel routing (`ip route get <peer> from <src>`) without forced `oif` overrides and verifies actual `iperf3` source-IP binding.
- **Memory & Early Pressure Guard:** Budgets against `MemAvailable`, OS/SSH/monitoring headroom, NUMA-local free memory, cgroup limits, and live-OS RAM; scales down workers or blocks rather than exceeding safe limits and aborts early on PSI `full avg10`, swap-out spikes, kernel OOM kills, or critically low free RAM.
- **Component-Specific Thermal & Mandatory Telemetry Gate:** Requires fresh readable per-component sensors using manufacturer `crit_c - margin`, `max_c`, or documented validated policy limits (no universal CPU/NVMe fallbacks); aborts after bounded telemetry loss (default 3 consecutive invalid/missing/stale samples or 20 s gap), sustained throttling, fan/PSU/BMC critical events, or new ECC UE / MCE / PCIe AER fatal errors.
- **Secret Protection:** BMC/iDRAC passwords remain in memory only and are scrubbed from saved JSON, CSV, HTML, logs, and ZIP archives.

---

## Background Execution & Resume

- Detached runs execute via `systemd-run` (with `setsid` fallback) protected by `/run/serverfat/worker.lock` (`flock`) so SSH disconnects or closing the TUI do not abort active tests.
- Reattach anytime via `sudo ./serverfat.sh` -> press `m` or `sudo ./serverfat.sh status`.
- Interrupted runs preserve completed attempts and custom duration overrides and can be resumed (`Resume Run` / `serverfat.sh resume`) after verifying server identity, profile hash, storage mount binding, and explicit confirmation if a reboot occurred.

---

## Report Export & Multi-Server Comparison

Each run directory writes:
- `execution-plan.json`, `run-state.json`, `inventory.json`, `environment.json`
- `results.json`, `summary.csv`, `physical_disks.csv`, `report.html`, `SHA256SUMS`
- `evidence/tests/*.stdout.log`, `*.stderr.log`, `evidence/storage_audit/*` raw PERC/SMART/NVMe/Redfish captures, and `telemetry/latest.json`

Use **Results & Reports -> Export ZIP** (or `sudo ./serverfat.sh export --run-dir ...`) to package `ServerFAT_<SERVICE-TAG>_<YYYYMMDD>.zip`, attach pre/post Dell TSR/SCP/CSV artifacts (`attach`), deliver finalized evidence to a centralized private AWS S3 bucket using expiring presigned upload authorizations (`upload` / `export --upload` — keeping local evidence intact), and compare 2+ server runs (`compare`) grouped strictly by compatible hardware/profile/tool/parameter cohorts.

See also [docs/USER_GUIDE.md](docs/USER_GUIDE.md), [docs/AWS_S3_SETUP_GUIDE.md](docs/AWS_S3_SETUP_GUIDE.md), [docs/SAFETY_AND_OPERATIONS.md](docs/SAFETY_AND_OPERATIONS.md), and [docs/R760_PILOT_PROCEDURE.md](docs/R760_PILOT_PROCEDURE.md).

---

## Offline Installation & Proprietary Vendor Tools

- For air-gapped supplier sites, populate `packages/wheels/` and `packages/apt/` on an online Ubuntu 24.04 host with `./scripts/build_package.sh --offline-wheels --offline-apt` (see [docs/OFFLINE_AND_VENDOR.md](docs/OFFLINE_AND_VENDOR.md)).
- Proprietary Dell (`PERCCLI2`) and Intel (`MLC`) binaries are **not** included in this repository. Operators must supply licensed copies locally under `packages/vendor/` if those optional checks are required; see [packages/vendor/README.md](packages/vendor/README.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

## Versioning, Releases & Automated Verification

- Version is tracked in [app/__init__.py](app/__init__.py), [pyproject.toml](pyproject.toml), [CHANGELOG.md](CHANGELOG.md), Git tags (`v0.9.4`), and GitHub Releases (`--prerelease` until bare-metal qualification completes).
- GitHub Actions ([.github/workflows/ci.yml](.github/workflows/ci.yml)) automatically verifies dependency installation, profile schema validation, `pytest` unit/integration/Textual TUI tests, CLI startup, clean-room `stream_bench.c` compilation, and portable tarball build/checksum integrity on unprivileged `ubuntu-24.04` runners.
- **CI does not test physical servers:** no hardware stress workloads, destructive storage actions, or privileged hardware reads run in GitHub Actions.

---

## Known Limitations

- Linux userspace memory tests cannot lock 100% of physical RAM; covered percentage and OS headroom are reported explicitly.
- Raw block-device destructive storage tests are intentionally unsupported (`fio` runs file-based only inside approved mounted directories).
- CPU frequency/power/C-state telemetry via `turbostat` depends on kernel-matching `linux-tools-$(uname -r)`.
- `PERCCLI2` (PERC H965i physical drive/CacheVault state) and Intel `MLC` (latency matrix) require operator-supplied vendor binaries in `packages/vendor/`.
- On Dell PERC H965i (PERC 12 / `mpi3mr`) controllers with unconfigured physical disks and no Virtual Disks, Linux does not expose `/dev/sd*` block devices and `smartctl -d megaraid,<DID>` ioctl passthrough depends on kernel `mpi3mr` / `smartmontools` firmware compatibility; ServerFAT automatically cross-checks `perccli2`, `smartctl` passthrough, `nvme-cli`, optional iDRAC9 Redfish (`Drives` / `Oem.Dell.DellPhysicalDisk`), and Linux sysfs while marking unavailable/unsupported/failed/conflicting counters explicitly rather than guessing `0`.
- Bare-metal multi-port 25/100GbE loopback/peer validation, hardware BMC Redfish alerts, and physical redundancy failovers cannot be validated in containers/CI.

---

## Physical Hardware Qualification Status

- **Dell PowerEdge R760 Pilot Qualification:** **PENDING** (not yet executed on physical hardware).
- `profiles/dell-r760.yaml` preserves `null` placeholders for site BOM capacity and pass/fail throughput thresholds until verified against your approved R760 configuration and pilot run.

---

## License & Third-Party Notices

- **License:** Pending repository owner approval (no open-source `LICENSE` file has been selected yet).
- **Third-Party & Vendor Notices:** See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
