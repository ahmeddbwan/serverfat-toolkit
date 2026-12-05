# Offline & Vendor Package Preparation

ServerFAT supports both **online** preparation and completely **air-gapped offline** preparation on supplier networks without internet access.

## 1. Building an Offline Portable Bundle (Online Prep Machine)
Run on an Ubuntu 24.04 x86_64 machine with internet access:

```bash
./scripts/build_package.sh --offline-wheels --offline-apt
```

This populates:
- `packages/wheels/` — Python wheel files for `textual`, `PyYAML`, `Jinja2`, `jsonschema` and their dependencies, plus `packages/wheels/SHA256SUMS`.
- `packages/apt/` — Ubuntu 24.04 `.deb` packages (`python3-venv`, `gcc`, `stress-ng`, `sysbench`, `memtester`, `fio`, `smartmontools`, `nvme-cli`, `iperf3`, `iputils-ping`, `numactl`, `lm-sensors`, `sysstat`, `ipmitool`, `perftest`, `mstflint`, `rasdaemon`, `dmidecode`, `lshw`, `pciutils`, `ethtool`), `Packages` index, and `packages/apt/SHA256SUMS`.

Copy the resulting `dist/ServerFAT-<version>-portable.tar.gz` (e.g. `ServerFAT-0.9.2-portable.tar.gz`) and its `.sha256` file to USB or SCP to the target server.

## 2. Offline Launch & Integrity Verification
```bash
sudo ./serverfat.sh
```
When `packages/wheels/` contains `.whl` files, `serverfat.sh` first verifies every package against `packages/wheels/SHA256SUMS` (and optionally `packages/wheels/SHA256SUMS.asc` if `SERVERFAT_TRUSTED_GPG_KEYRING` is configured), rejects symlinks/path traversal/world-writable directories, and refuses venv replacement while an active run lock is held before installing with `--no-index --find-links packages/wheels`.
When `packages/apt/` contains offline `.deb` packages, both `serverfat.sh` and **Environment Setup -> Install Supported Tools** verify `packages/apt/SHA256SUMS` and install directly from the verified `.deb` files without trusting unverified APT indexes.

## 3. Supplying Proprietary Vendor Tools (`packages/vendor/`)
Proprietary vendor tools are **never redistributed** by ServerFAT. If your project requires them:

1. Download **Dell PERCCLI2** for Linux (for PowerEdge R760 / PERC H965i) from Dell Support and place the `.deb`, `.tar.gz`, or `perccli2` binary in `packages/vendor/`.
2. Download **Intel Memory Latency Checker (MLC)** for Linux from Intel and place the `.tgz` or `mlc` binary in `packages/vendor/`.
3. Record the verified SHA-256 digests in `packages/vendor/SHA256SUMS`, e.g.:
   ```bash
   (cd packages/vendor && sha256sum *.deb *.tgz *.tar.gz > SHA256SUMS)
   ```
   Unmanifested or checksum-mismatched vendor archives/binaries are rejected before extraction or installation.
4. Launch ServerFAT and click **Scan Vendor Packages** in **Environment Setup** (or run `sudo ./serverfat.sh install-deps`).

If `PERCCLI2` is omitted on a RAID-controller-backed volume, controller PD/VD inspection is blocked and `fio` workloads on controller virtual disks are also blocked (because RAID health cannot be verified safely). If `MLC` is omitted, only `mem_latency_mlc` is marked `BLOCKED`.

## 4. Offline Inspections & Delayed AWS S3 Delivery Recovery
- Air-gapped sites should run inspections with **Evidence Destination = `Local Only`** (default).
- Complete hardware evidence remains stored safely under `results/<SERVICE-TAG>/<RUN-ID>/` with `SHA256SUMS` and portable ZIP export.
- Later, from USB/copied staging storage on an internet-connected host, request a refreshed presigned upload authorization targeting the existing `<RUN-ID>` (see [AWS S3 Setup Guide](AWS_S3_SETUP_GUIDE.md)) and run `sudo ./serverfat.sh upload --run-dir <PATH> --auth <AUTH.json>` without re-running hardware tests.

