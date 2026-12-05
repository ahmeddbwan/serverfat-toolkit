# Dell PowerEdge R760 Pilot Qualification Procedure

Use this procedure to qualify the first pilot Dell PowerEdge R760 before rolling out to all 10 servers.

## 1. Pre-Flight Checklist (BOM Verification)
1. Copy `profiles/dell-r760.yaml` to a site profile (e.g. `profiles/dell-r760-site.yaml`) and fill in approved BOM values currently marked `null`:
   - `expected_hardware.expected_memory_gb` (e.g. `512`)
   - `expected_hardware.expected_raid_config`
   - `expected_hardware.expected_nic_ports`
   - `acceptance_thresholds.*` (CPU sysbench events/s, STREAM Triad MB/s, fio MB/s & IOPS, NIC Gbps) once agreed with engineering.
2. Place `perccli2` (for PERC H965i) and `mlc` (optional) in `packages/vendor/` if required by the SOW.
3. If the supplier facility has no internet access, prepare the offline bundle per [Offline & Vendor Guide](OFFLINE_AND_VENDOR.md).

## 2. Pilot Execution Steps
1. Boot the pilot R760 into Ubuntu Server 24.04 LTS (or Ubuntu 24.04 Live with persistent USB storage mounted).
2. Clone from GitHub (or extract the verified release tarball) on a verified tag and launch:
   ```bash
   git clone https://github.com/ahmeddbwan/serverfat-toolkit.git
   cd serverfat-toolkit
   git checkout v0.9.3
   sudo ./serverfat.sh
   ```
3. Open **2. Environment Setup**:
   - Confirm `Bare Metal` detection and persistent evidence path.
   - Click **Install Supported Tools** and **Scan Vendor Packages**.
   - Optionally click **Configure BMC/Redfish** to connect to iDRAC9 (credentials stay in memory only and are scrubbed from all logs/reports).
4. Open **3. Hardware Inventory & Health**:
   - Verify dual `Intel(R) Xeon(R) Platinum 8458P`, DDR5 DIMM slot population/speed, PERC H965i controller/VD/PDs, ConnectX-6 Dx NICs, and clean baseline health (0 uncorrectable ECC / MCE / AER fatal errors).
5. Prepare optional targets:
   - Mount a non-OS test volume and approve it in **4. Component Testing -> Storage**.
   - Start a peer on the test switch (`sudo ./serverfat.sh peer`) and configure it in **4. Component Testing -> Network**.
6. Open **7. Full Inspection**, select `dell-r760` (or your site BOM profile), and launch execution after reviewing the Execution Preview.
7. Monitor via **Live Execution Monitor** (`m`). Disconnect/reconnect SSH to verify detached continuity.
8. Perform any SOW-required **6. Redundancy Testing** checks (PSU feed failover, NIC pull, authorized RAID rebuild, warm/cold reboot).
9. Open **8. Results & Reports**, attach pre/post Dell TSR if collected, verify `SHA256SUMS`, click **Export ZIP**, and (if centralized S3 delivery is used) load the server's `0600` upload authorization file, click **Validate Config**, and click **Upload Evidence** -> **View Upload Receipt** to confirm `Uploaded — Verified` (see [AWS S3 Setup Guide](AWS_S3_SETUP_GUIDE.md)).

## 3. Fleet Rollout & Comparison (Servers 1–10)
After running ServerFAT across all 10 R760 servers, collect all 10 `ServerFAT_<SERVICE-TAG>_<YYYYMMDD>.zip` archives and run:

```bash
./serverfat.sh compare ServerFAT_*.zip --out-dir ./fleet-comparison --threshold 10
```

Review `fleet-comparison/comparison.html` to verify identical hardware/firmware cohorts, zero new hardware errors, and inspect any >10% performance outliers before human engineering sign-off.

