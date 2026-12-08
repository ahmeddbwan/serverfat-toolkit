# ServerFAT User Guide

## 1. Supported Environments
- **Primary OS:** Ubuntu Server 24.04 LTS (x86_64).
- **Live Media:** Ubuntu 24.04 Live (requires a persistent mounted USB/disk path for evidence & cross-reboot resume).
- **Access Methods:** Local console, SSH, and Dell iDRAC Virtual Console (works on 80x24+ terminals).
- **Virtual Machines / Containers:** Supported for toolkit software verification only. VM stress tests require `--vm-software-validation` (capped duration and RAM allocation) and never count as bare-metal hardware qualification; containers block hardware stress altogether.

## 2. Single-Command Launch & CLI Subcommands
Launch interactive TUI:
```bash
sudo ./serverfat.sh
```
Non-interactive / helper CLI subcommands:
- `sudo ./serverfat.sh check [--json]` — Environment readiness report (no stress tests run).
- `sudo ./serverfat.sh install-deps [--yes] [--tools a,b]` — Install missing supported APT packages (verifying offline `SHA256SUMS` if bundled) and compile bundled STREAM.
- `sudo ./serverfat.sh discover` — Print normalized hardware inventory JSON.
- `sudo ./serverfat.sh health` — Collect read-only baseline hardware health snapshot.
- `sudo ./serverfat.sh run --profile dell-r760-rapid-fat|quick|standard|full-fat|dell-r760|dell-r760-unconfigured-storage|custom [--include-optional] [--exclude-storage-performance] [--duration 5m] [--test-duration cpu_stress=30m] [--storage-dir PATH [--approve-storage-writes --storage-write-budget-gb GB]] [--net-iface IFACE --net-source-ip IP --net-peer IP [--net-pair IFACE:SRC_IP:PEER[:PORT]] [--udp-bitrate 100M]] [--mem-mib N | --mem-pct 0.80] [--mem-passes N] [--mem-integrity-budget 300] [--mem-numa-node ID] [--mem-numa-parallel] [--cpu-stress-stages 25,50,75] [--approve-extended-stability] [--evidence-destination local_only|local_and_s3 --project-id ID --auto-upload] [--vm-software-validation] [--plan-only] [--foreground]` — Inspect readiness or execute an inspection (default profile is `dell-r760-rapid-fat`, executing `mandatory` tests cleanly by default unless `--include-optional` or `--tests` is passed; `--net-pair` configures concurrent multi-port `iperf3`; `--approve-storage-writes` is always required independently of `--storage-write-budget-gb` or profile ceilings; `--exclude-storage-performance` or `dell-r760-rapid-fat` / `dell-r760-unconfigured-storage` omits all `fio`/storage burn-in workloads while preserving read-only physical disk inventory, health, endurance, and Power-On Hours verification).
- `sudo ./serverfat.sh status [--run-dir PATH]` — Show active worker and recent runs.
- `sudo ./serverfat.sh stop --run-dir PATH` — Safely stop an active run and reap child workloads.
- `sudo ./serverfat.sh resume --run-dir PATH [--retry-failed] [--retry-blocked] [--confirm-after-reboot] [--confirm-after-safety-abort]` — Resume an interrupted run after identity/target revalidation.
- `sudo ./serverfat.sh peer --ports 5201 --bind IP [--iface IFACE] [--timeout S]` — Start ServerFAT network test peer (`iperf3 -s`) bound only to a dedicated non-management IP/interface.
- `sudo ./serverfat.sh export --run-dir PATH [--upload [--project-id ID]]` — Generate `ServerFAT_<SERVICE-TAG>_<YYYYMMDD>.zip` and optionally upload finalized evidence to AWS S3.
- `sudo ./serverfat.sh workstation enroll|status|rotate-key` — One-time workstation enrollment and Ed25519 key management.
- `sudo ./serverfat.sh upload [--run-dir PATH] [--sync] [--retry] [--status] [--receipt] [--validate-config [--check-connectivity]] [--configure --destination local_only|local_and_s3 --project-id ID --api-url URL --auto-upload on|off]` — Validate workstation enrollment, sync offline queue, or upload finalized local evidence to AWS S3.
- `sudo ./serverfat.sh compare RUN1 RUN2 ... --out-dir OUT` — Generate fleet comparison report.
- `sudo ./serverfat.sh attach --run-dir PATH --file TSR.zip --kind tsr|hw_inventory_csv|scp` — Attach external Dell evidence.

## 3. TUI Navigation & Custom Durations
- **Keys `1`–`8` / Arrows:** Switch directly between the 8 main sections (`nav-list` highlight stays synchronized with the active screen).
- **Tab / Shift+Tab:** Move between navigation, configuration controls, tables, and action buttons.
- **Space / Enter:** Toggle test checkboxes in inspection/component tables or activate buttons.
- **Escape / q:** Return to System Overview (or exit from Overview).
- **m:** Open Live Execution Monitor.
- **r:** Refresh environment readiness and hardware discovery.

### Main Sections
1. System Overview
2. Environment Setup
3. Hardware Inventory & Health (Health Baseline, CPU & Memory, Storage, Network & PCIe, Power & Cooling)
4. Component Testing (CPU, Memory, Storage, Network, PCIe, Power & Cooling sub-tabs)
5. System Stability (Combined burn-in coverage & duration configuration)
6. Redundancy Testing (Guided technician tests)
7. Full Inspection (Structured table for Rapid FAT Dell R760, Quick, Standard, Full FAT, Dell R760, or Custom inspection with Execution Preview)
8. Results & Reports (includes run history, export, TSR attachment, comparison, and compact AWS S3 Evidence Delivery controls + receipt viewer)

### Flexible Test Durations
For every duration-based test (`sysbench`, `stress-ng`, `fio`, `iperf3`, `power_cooling_load_check`, `system_burnin`), click **Edit Duration** (or **Set Bulk Duration**) to pick a preset or enter a custom numeric value with **Seconds**, **Minutes**, or **Hours**. Invalid, zero, negative, or out-of-range durations are rejected with an explanation rather than silently clamped. Configured durations, actual runtimes, and deviations are persisted in `execution-plan.json`, `results.json`, `summary.csv`, and `report.html`.

## 4. Test Categories & Tools
- **CPU:** `lscpu`, `sysbench`, `stress-ng`, `numactl`/`taskset`, `turbostat` (presets: Quick 15m, Standard 60m, Extended 120m, Smoke).
- **Memory:** `dmidecode`, `memtester`, `stress-ng`, bundled OpenMP `stream` (`third_party/stream/stream_bench.c`), optional Intel `mlc`.
- **Storage:** `lsblk`, `smartctl` (direct + controller passthrough), `nvme-cli`, optional Dell `perccli2`/`perccli64`, optional iDRAC9 Redfish Storage/Drives, and `fio` (file-based presets in approved directory only when storage performance testing is not excluded). Every counter in the **Physical Disk Usage & Health** view (`Inventory -> Storage`, `report.html`, `results.json`, and `physical_disks.csv`) explicitly reports one of `AVAILABLE`, `NOT_SUPPORTED`, `NOT_AVAILABLE`, `COLLECTION_FAILED`, or `CONFLICTING_DATA`, keeping valid `0` distinct from missing.
- **Network:** `ip`, `ethtool`, `iperf3`, `ping` (jumbo DF), optional `perftest` (`ib_write_bw`), `mstflint`.
- **PCIe:** `lspci -vvv`, kernel sysfs AER counters.
- **Power & Cooling:** `hwmon`, `lm-sensors`, `ipmitool`, RAPL, optional iDRAC Redfish (`3m` Rapid FAT / `1m` / `5m` / `15m` presets; automatically reuses active-load thermal/throttle telemetry from `cpu_stress`/`system_burnin` in Rapid FAT).
- **System Burn-in:** Coordinated CPU + Memory + optional approved Storage & Network (1h / 4h / 8h / 12h / 24h / Custom).

## 5. Interpreting Reports & Acceptance
Every test records **both**:
- **Execution Status:** `pending`, `running`, `completed`, `blocked`, `skipped`, `interrupted`, `aborted`, `error`, `not_applicable`.
- **Acceptance Status:** `pass`, `fail`, `review_required`, `not_evaluated`.

A completed test with `null` acceptance thresholds in the profile is marked `not_evaluated` (never a false `pass`). Final shipment approval always remains `PENDING_HUMAN_REVIEW` until signed off by an engineer.

