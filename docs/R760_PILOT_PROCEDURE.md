# Dell PowerEdge R760 Progressive Pilot Qualification Procedure

Use this progressive 5-phase procedure on **one pilot Dell PowerEdge R760 server** before deploying ServerFAT across the remaining nine servers.

> **Qualification & Safety Notice:** Physical Dell PowerEdge R760 qualification is **PENDING** until a physical pilot run completes and is signed off. Hardware stress testing is never completely risk-free; absence of reported errors does not guarantee undamaged hardware. Do **not** declare R760 qualification complete from VM or CI runs.

---

## Phase 0: Pre-Flight Dell Official Diagnostics & BOM Preparation
1. Run Dell built-in **ePSA / SupportAssist Pre-Boot Diagnostics** and export the Dell **TSR (Tech Support Report)** / **HW Inventory CSV** via iDRAC9. Do not clear iDRAC System Event Logs or Lifecycle Controller logs.
2. Copy `profiles/dell-r760.yaml` (recommended **Controlled Performance Inspection** profile) to a site profile if setting customer BOM expectations:
   - `expected_hardware.expected_memory_gb`
   - `expected_hardware.expected_raid_config`
   - `expected_hardware.expected_nic_ports`
   - Approved `acceptance_thresholds.*` (keep `null` if project thresholds are not yet formalized).
3. Derive a conservative `storage_write_budget_gb` from your installed NVMe/SSD DWPD/TBW endurance specification, RAID geometry, and project policy.
4. Prepare vendor binaries (`perccli2` for PERC H965i, optional `mlc`) under `packages/vendor/` with `SHA256SUMS` and prepare any offline bundles per [Offline & Vendor Guide](OFFLINE_AND_VENDOR.md).

---

## Phase 1: Environment Readiness & Read-Only Health Inspection (`quick`)
1. Boot the pilot R760 into Ubuntu Server 24.04 LTS (or Ubuntu 24.04 Live with persistent USB storage mounted):
   ```bash
   git clone https://github.com/ahmeddbwan/serverfat-toolkit.git
   cd serverfat-toolkit
   git checkout v0.10.3
   sudo ./serverfat.sh check
   ```
2. Verify dependencies (`install-deps`), scan vendor packages (`packages/vendor/`), and optionally supply in-memory iDRAC Redfish credentials.
3. Run the **Hardware Health Inspection** (`quick` profile — read-only discovery, inventory, SMART/NVMe/`perccli2` health, NIC/PCIe AER audit, power/cooling baseline):
   ```bash
   sudo ./serverfat.sh run --profile quick --foreground
   ```
4. Attach Dell TSR/inventory evidence (`sudo ./serverfat.sh attach --run-dir ... --file tsr.zip --kind tsr`) and confirm:
   - Fan, PSU, PERC H965i virtual/physical disk health, and CPU/DIMM/NVMe temperature limits are healthy.
   - Zero pre-existing uncorrectable ECC / MCE / PCIe AER fatal errors, and review **1b. CPU, NUMA & PCIe Topology** plus PCIe AER coverage (`full` vs `partial` readable device count).
   - Do **not** proceed to stress workloads if any `platform_critical` gate blocker appears.

---

## Phase 2: Controlled Component Benchmarks & Write-Budgeted Storage

> **Minimum-Time Rapid FAT Screening (`dell-r760-rapid-fat`, Default Profile):** For the 10-server Dell PowerEdge R760 batch (`24 × 64 GB` DDR5 = `1,536 GB` RAM, unconfigured PERC H965i disks), `dell-r760-rapid-fat` targets **~45–60 minutes per server**:
> ```bash
> sudo ./serverfat.sh run --profile dell-r760-rapid-fat \
>   --net-pair ens3f0:198.51.100.10:198.51.100.2:5201 \
>   --net-pair ens3f1:198.51.101.10:198.51.101.2:5202 \
>   --bmc-host <idrac-ip> --bmc-user root --bmc-prompt-password --bmc-verify-tls
> ```
> - Read-only inventory, physical disk SMART/endurance/POH (`perccli2`/passthrough/`nvme`/Redfish), PCIe AER, and baseline sensors run in parallel (`readonly_parallel`) and always save raw captures under `evidence/storage_audit/`.
> - CPU perf: `60s` (`cpu_bench_per_socket` split across sockets); CPU stress: `5m`; STREAM: `5` global / `3` NUMA iterations (~`60s`); MLC: `1` cycle (optional, pass `--include-optional` or select in TUI); `mem_integrity`: `5m` time-budgeted NUMA-parallel (`16` workers/socket) up to `80%` safe RAM (marks incomplete 0-error sweeps `REVIEW_REQUIRED`, never `PASS`); `mem_stress`: `5m` NUMA-interleaved up to `80%` RAM; Network: `30s`/port concurrent (`--net-pair`); Burn-in: `10m` CPU+memory (no storage writes); Power/Cooling: reuses pre-stress throttle baseline and active-load thermal telemetry (+ `15s` active power capture burst).
> - Reports clearly label the run **Rapid FAT Screening** with actual duration and outstanding comprehensive verification items (`full multi-pass memory sweep`, `storage performance`, `extended burn-in`).

> **Unconfigured Disks / No Virtual Disks Extended Profile:** If longer stress/burn-in (`60m`) is desired without Virtual Disks, select `dell-r760-unconfigured-storage`:
> ```bash
> sudo ./serverfat.sh run --profile dell-r760-unconfigured-storage \
>   --net-iface ens3f0 --net-source-ip 198.51.100.10 --net-peer 198.51.100.2 \
>   --bmc-host <idrac-ip> --bmc-user root --bmc-prompt-password --bmc-verify-tls
> ```
> All `storage_fio_*` benchmarks and burn-in storage `fio` workloads are excluded (`SKIPPED`, never `PASS`), zero write/configuration commands are issued to the controller or disks, and read-only PERC H965i physical disk inventory, SMART/health, SSD endurance, Power-On Hours (with days/years equivalents), and counter conflicts are captured into **Physical Disk Usage & Health** (`report.html`, `results.json`, `physical_disks.csv`, `evidence/storage_audit/`, `SHA256SUMS`, and S3 `evidence.zip`).

1. If Virtual Disks ARE configured for storage benchmarking, configure a dedicated non-OS test volume (e.g. `/mnt/fat_data`) and a dedicated non-management network peer (`sudo ./serverfat.sh peer --ports 5201 --bind 198.51.100.2`).
2. Preview the recommended `dell-r760` plan first (`--plan-only`) to inspect scope, CPU stress stages, memory allocation (`50%` safe default, 1 pass), cumulative storage write budget, and monitoring readiness:
   ```bash
   sudo ./serverfat.sh run --profile dell-r760 \
     --storage-dir /mnt/fat_data --approve-storage-writes --storage-write-budget-gb 16 \
     --net-iface ens3f0 --net-source-ip 198.51.100.10 --net-peer 198.51.100.2 \
     --plan-only
   ```
3. Run controlled component benchmarks (unthrottled `sysbench` single/multi/per-socket, `STREAM`, controlled single-port `iperf3`, single-pass `mem_integrity`, and write-budgeted `storage_fio_*`) and inspect component temperatures and health counters.

---

## Phase 3: Progressive CPU Stress & Controlled Combined Stability (`dell-r760`)
1. Run progressive CPU stress (`25% -> 50% -> 75%`, automatically halting escalation on any thermal/throttle/ECC warning) and the **60-minute** controlled combined stability test (`system_burnin` at `65%` CPU load, `50%` safe RAM, and write-budgeted storage):
   ```bash
   sudo ./serverfat.sh run --profile dell-r760 \
     --storage-dir /mnt/fat_data --approve-storage-writes --storage-write-budget-gb 16 \
     --net-iface ens3f0 --net-source-ip 198.51.100.10 --net-peer 198.51.100.2
   ```
2. Monitor via `m` (Live Execution Monitor) and verify **Stop Safely** / SSH-disconnect resume if interrupted.
3. Only run `full-fat` (Extended Stability Inspection) or >75% CPU / >60m burn-in when explicitly required and approved (`--approve-extended-stability`).

---

## Phase 4: Post-Test Health Verification, Safety Compliance Review & Rollout
1. Open **8. Results & Reports** (or inspect `results.json` -> `topology` & `safety_compliance`, and `report.html` -> **1b. Topology** & **6. Safety Compliance Summary**):
   - Compare pre-test and post-test ECC, MCE, PCIe AER (`full`/`partial`/`unavailable`), disk wear/media errors/power-on hours/host bytes written (distinguishing verified units from `raw_only_unreliable_unit`), fan/PSU statuses, and iDRAC SEL (confirm `Unavailable` metrics are never reported as `0`).
   - Confirm `execution_finalized`, `safety_aborted`, `historical_safety_incidents`, effective `mem_alloc_pct`, and active-load power provenance (`cpu_package_power` vs BMC `total_system_power`).
   - Verify consumed vs approved storage write budget and physical write attribution limitations.
2. Verify `sha256sum -c SHA256SUMS`, export ZIP, and (if configured) deliver to AWS S3 (`Uploaded — Verified`) using scoped presigned authorization ([AWS S3 Setup Guide](AWS_S3_SETUP_GUIDE.md)).
3. After engineering sign-off on the single pilot server, roll out the exact validated procedure/profile to the remaining **9** R760 servers and run:
   ```bash
   ./serverfat.sh compare ServerFAT_*.zip --out-dir ./fleet-comparison --threshold 10
   ```
