# Safety Controls, Operations & Troubleshooting

## 1. Safe Storage Target Preparation & Topology Verification
ServerFAT **never** formats disks, modifies partition tables, changes RAID arrays, or writes to raw block devices (`/dev/...`).
All block-device checks resolve kernel `st_dev` / `st_rdev` and follow the full sysfs graph (`/sys/dev/block`, partitions, LVM, Device Mapper, `md` RAID, multipath, multi-backing devices). Devices whose backing disks cannot be resolved fail closed and block `fio` workloads.
To run `fio` storage performance and CRC32C verification benchmarks:
1. Create or mount a dedicated non-OS volume (e.g. a healthy virtual disk on the PERC H965i formatted as `ext4`/`xfs` and mounted at `/mnt/fat_data`).
2. Ensure `/mnt/fat_data` shares **zero** physical/virtual backing disks with `/`, `/boot`, `/boot/efi`, swap, live media, or ServerFAT's evidence/state/toolkit paths, and ensure any controller/RAID VD health is verified healthy (when PERCCLI2 data is missing on a controller VD, `fio` is blocked).
3. In **4. Component Testing -> Storage** (or `--storage-dir /mnt/fat_data`), enter `/mnt/fat_data` and click **Approve Storage Directory**. ServerFAT creates an exclusive `StorageWorkdir` (`O_DIRECTORY|O_NOFOLLOW`, `O_CREAT|O_EXCL` test files), revalidates inode/mount identity right before launch, and cleans up only files created by the active run.

## 2. Network Test Peer Preparation & Management Protection
To measure NIC throughput without disturbing your management/SSH connection:
1. On a second Ubuntu host or connected test peer with matching NIC speed, run:
   ```bash
   sudo ./serverfat.sh peer --ports 5201 --bind 198.51.100.2 --timeout 3600
   ```
   (`peer` refuses management interface IPs and wildcard binds.)
2. On the Server under Test, in **4. Component Testing -> Network** (or `--net-iface`, `--net-source-ip`, `--net-peer`), select the dedicated high-speed physical port (non-management), select a source IP owned by that interface, enter `198.51.100.2`, and save.
3. Management detection combines active IPv4/IPv6 `ss` SSH sessions, `SSH_*` env vars, default routes across all IPv4/IPv6 policy routing tables, bond/bridge/VLAN lower & upper devices, and a pre-detach snapshot preserved into systemd workers.
4. ServerFAT verifies the **natural** route (`ip route get <peer> from <src>`, never forced `oif`), passes `-B <src> --bind-dev <iface>` to `iperf3`, and checks `verify_traffic_binding()` against `iperf3`'s reported connected local addresses.

## 3. Mandatory Telemetry, Thermal Limits & Memory Safety
- **Bounded Loss-of-Telemetry Abort (`SF-015`):** During stress/memory workloads, mandatory sensors (each discovered CPU package/core temperature, `MemAvailable`, plus ECC/MCE counters if baselined) are tracked independently. Empty, `NaN`/`Inf`, out-of-range, or stale (`> telemetry_max_age_s`, default `20 s`) readings increment only that metric's failure counter. Unrelated valid readings never reset a missing sensor's counter. After `telemetry_max_failed_samples` (`3`) consecutive failed samples or `telemetry_max_gap_s` (`20 s`), the workload aborts cleanly with `abort_info` and `last_valid_telemetry` preserved.
- **Component-Specific Thermal Limits (`SF-019`):** Sensors are categorized (`cpu_package`, `cpu_core`, `dimm`, `storage_nvme`, `storage_drive`, `controller`, `nic`, `chassis`) and compared against hardware `crit_c - margin`, hardware `max_c`, or explicitly documented `validated_thermal_limits_c`. No universal fallback temperatures are assumed for unrelated components. Sustained thermal throttling, fan/PSU failures, BMC critical events, new ECC UE, MCEs, or PCIe AER fatal deltas abort active workloads immediately.
- **Bare-Metal vs VM Software-Validation Mode (`SF-016`):** `memtester`, `STREAM`, `mlc`, and `mem_stress` require active thermal monitoring on bare metal (never bypassable by YAML overrides). Virtual machines run only when explicitly enabled with `--vm-software-validation` (or TUI toggle), which caps memory/duration and marks runs `software_validation_only`. Containers and unsupported OSes block hardware stress while keeping read-only checks available.
- **Memory Allocation & Pressure (`SF-021`):** `allocate_workers()` respects `MemAvailable`, OS/SSH/monitoring headroom, NUMA-local free memory, cgroup memory limits, and live OS RAM, scaling down or blocking instead of exceeding budget, and aborting early on low memory floor, swap-out bursts, PSI `full avg10`, or OOM kills.

## 4. Background Execution, Cleanup & Resume
- ServerFAT launches detached runs via `systemd-run --unit=serverfat-<RUN_ID> --collect --property=Restart=no` (or `setsid` fallback).
- Workloads run under `WorkloadGuard` with `PR_SET_PDEATHSIG=SIGKILL` and are registered in `<run_dir>/workloads.json` so emergency `stop` and stale cleanup leave zero orphaned `stress-ng`, `fio`, `memtester`, or `iperf3` processes.
- An exclusive non-unlinked `flock` lock in `/run/serverfat/worker.lock` prevents duplicate conflicting runs without race conditions.
- On **Resume**, ServerFAT revalidates server Service Tag, System UUID, hardware fingerprint, profile SHA-256, storage/network targets, and requires explicit `--confirm-after-reboot` after a reboot or `--confirm-after-safety-abort` after a prior critical safety abort.

## 5. Offline Package Provenance & Known Constraints
- Offline `packages/wheels/`, `packages/apt/`, and `packages/vendor/` installs require valid `SHA256SUMS` manifests (optional GPG keyring via `SERVERFAT_TRUSTED_GPG_KEYRING`); concurrent venv modifications are blocked while an active test run holds `worker.lock`.
- **Userspace Memory Coverage:** Linux userspace `memtester` / `stress-ng` cannot lock 100% of physical RAM; installed, requested, allocated, and tested capacities are reported separately.
- **Ubuntu Live OS:** Root `/` uses volatile `overlay`/`tmpfs`; set a persistent evidence path (`SERVERFAT_RESULTS=/mnt/usb/results`) before running tests so results and resume state survive reboot.
- **Troubleshooting:**
  - Check `/var/lib/serverfat/bootstrap.log` if bootstrap/venv preparation fails.
  - Check `<run_dir>/worker.log`, `<run_dir>/evidence/monitoring_selftest.json`, `<run_dir>/evidence/safety_abort_*.json`, and `<run_dir>/evidence/tests/*.stderr.log`.

- **Mandatory Pre-Test Safety Gate (`evaluate_pre_test_safety_gate`):** Before launching workloads, verifies environment support, mandatory thermal/RAM monitoring with manufacturer/policy limits, baseline fan/PSU health, baseline ECC/MCE errors, RAID/disk health, approved non-OS storage target, safe memory allocation, dedicated NIC path & management protection, evidence storage persistence, process supervision, host CPU load contention, and explicit extended-stability/write approvals. Critical platform blockers prevent stress launch while keeping read-only checks usable; unknown mandatory conditions are never treated as healthy.
- **5-State Safety Response Policy (`SafetyResponseLevel`):** Consistently distinguishes `normal`, `warning` (approaching thermal limit, non-sustained throttle rise, new correctable ECC, transient swap — halts progressive escalation), `controlled_stop`, `critical_abort` (bounded process-group termination requiring manual review + `--confirm-after-safety-abort` before resume), and `telemetry_unavailable` (bounded 3-sample / 20 s loss-of-telemetry stop).
- **Inspection Scopes & Progressive Intensity:** Profiles distinguish `hardware_health` (`quick`), `controlled_performance` (`dell-r760` recommended, `standard` — `25% -> 50% -> 75%` progressive CPU stress, `50%` conservative memory allocation, 1 `memtester` pass, `100M` controlled UDP default, 60-minute combined burn-in at `65%` CPU load), and `extended_stability` (`full-fat`, never auto-selected; requires `--approve-extended-stability`). Benchmarks (`sysbench`, `STREAM`) remain unthrottled so performance figures are not artificially distorted.
- **Cumulative Storage Write Budget (`app/safety/storage_budget.py`):** Tracks dataset initialization, sequential/random/mixed writes, CRC verify, and combined burn-in storage I/O cumulatively per approved target, enforcing whichever finishes first between `runtime` and `io_size` (`time_based=0`). Distinguishes logical host writes from physical NAND writes (SSD write amplification & RAID parity/cache) and requires explicit write approval on `dell-r760` / `full-fat`. Hardware stress testing is never completely risk-free, and absence of reported errors never proves zero hardware wear or damage.

## 6. Evidence Delivery Network & Operational Safety (AWS S3)
- **Zero Test Interference:** S3 uploads are explicitly blocked while any benchmark/stress run holds `worker.lock` or `run-state.json` reports `running`. Automatic post-run uploads start only after telemetry stops, workloads exit, and `SHA256SUMS` is finalized.
- **No Network Mutation / Always Verified TLS:** Uploading or validating S3 connectivity never alters network interfaces, routes, firewalls, or TLS verification (`ssl.create_default_context()` always verifies certificates and hostnames). Optional `--bandwidth-kbps` throttles upload traffic when partner uplinks are constrained.
- **Durable Fallback:** Local evidence files are never deleted on upload attempt, failure, or success, and hardware pass/fail verdicts remain independent of S3 delivery outcomes. Failed uploads can be retried cleanly (`upload --run-dir ... --retry`) using existing finalized local artifacts.

