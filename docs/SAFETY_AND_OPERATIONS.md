# Safety Controls, Operations & Troubleshooting

## 1. Safe Storage Target Preparation
ServerFAT **never** formats disks, modifies partition tables, changes RAID arrays, or writes to raw block devices (`/dev/...`).
To run `fio` storage performance and CRC32C verification benchmarks:
1. Create or mount a dedicated non-OS volume (e.g. a virtual disk on the PERC H965i formatted as `ext4`/`xfs` and mounted at `/mnt/fat_data`).
2. Ensure `/mnt/fat_data` is **not** backing `/`, `/boot`, `/boot/efi`, swap, or the ServerFAT `results/` evidence directory.
3. In **4. Component Testing -> Storage** (or `--storage-dir /mnt/fat_data`), enter `/mnt/fat_data` and click **Approve Storage Directory**.

## 2. Network Test Peer Preparation
To measure NIC throughput without accidentally testing across your management/SSH interface:
1. On a second Ubuntu host or connected test peer with matching NIC speed, run:
   ```bash
   sudo ./serverfat.sh peer --ports 5201 --bind 198.51.100.2
   ```
2. On the Server under Test, in **4. Component Testing -> Network**, select the dedicated high-speed physical port (non-management), enter `198.51.100.2`, and save.
3. ServerFAT runs `ip route get <peer> oif <iface>` and blocks the test if traffic would traverse a protected management/SSH interface.

## 3. Background Execution, Disconnects & Resume
- ServerFAT launches test runs via `systemd-run --unit=serverfat-<RUN_ID>` (or `setsid` detached fallback if systemd is absent).
- Closing your terminal or losing SSH does **not** stop active tests. Re-run `sudo ./serverfat.sh` and press `m` (**Live Monitor**) to reattach.
- An exclusive `flock` lock in `/run/serverfat/worker.lock` prevents duplicate conflicting runs.
- On **Resume**, ServerFAT revalidates server Service Tag / System UUID, profile SHA-256 hash, storage targets, and checks `boot_id`. If the server rebooted, stress tests require explicit confirmation (`--confirm-after-reboot` or TUI confirmation).

## 4. Ubuntu Live OS Limitations
When running from an Ubuntu Live ISO/USB:
- Root `/` uses volatile `overlay`/`tmpfs`. ServerFAT detects this and warns in **Environment Preparation**.
- Set a **Persistent Evidence Directory** on an external USB stick or non-tested persistent volume (`Set Evidence Path` button or `SERVERFAT_RESULTS=/mnt/usb/results`) before running tests if you need evidence or resume state to survive a reboot.

## 5. Safety Limitations & Known Constraints
- **Userspace Memory Coverage:** Linux userspace `memtester` / `stress-ng` cannot lock 100% of physical RAM (memory is reserved for Ubuntu, SSH, monitoring, and ServerFAT to prevent OOM). Actual tested capacity and percentage are always recorded in results and reports.
- **No Raw Block Writes:** Raw block-device destructive writes are outside the initial release scope by design.
- **Thermal Monitoring Gate:** High-risk stress tests require readable temperature sensors (`hwmon`, `lm-sensors`, `ipmitool`, or Redfish) unless `allow_reduced_monitoring_override: true` is explicitly set in the YAML profile.
- **Turbo / Frequency Tools:** `turbostat` on Ubuntu requires `linux-tools-$(uname -r)` matching the running kernel.
- **Troubleshooting:**
  - Check `/var/lib/serverfat/bootstrap.log` if venv creation fails.
  - Check `<run_dir>/worker.log` and `<run_dir>/evidence/tests/<test_id>_attempt*.stderr.log` for per-test diagnostics.

