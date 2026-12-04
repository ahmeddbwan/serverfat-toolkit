# Offline & Vendor Package Preparation

ServerFAT supports both **online** preparation and completely **air-gapped offline** preparation on supplier networks without internet access.

## 1. Building an Offline Portable Bundle (Online Prep Machine)
Run on an Ubuntu 24.04 x86_64 machine with internet access:

```bash
./scripts/build_package.sh --offline-wheels --offline-apt
```

This populates:
- `packages/wheels/` — Python wheel files for `textual`, `PyYAML`, `Jinja2`, `jsonschema` and their dependencies.
- `packages/apt/` — Ubuntu 24.04 `.deb` packages (`python3-venv`, `gcc`, `stress-ng`, `sysbench`, `memtester`, `fio`, `smartmontools`, `nvme-cli`, `iperf3`, `iputils-ping`, `numactl`, `lm-sensors`, `sysstat`, `ipmitool`, `perftest`, `mstflint`, `rasdaemon`, `dmidecode`, `lshw`, `pciutils`, `ethtool`) plus an `apt-ftparchive` `Packages` index.

Copy the resulting `dist/ServerFAT-<version>-portable.tar.gz` (e.g. `ServerFAT-0.9.0-portable.tar.gz`) and its `.sha256` file to USB or SCP to the target server.

## 2. Offline Launch on Target Server
```bash
sudo ./serverfat.sh
```
When `packages/wheels/` contains `.whl` files, `serverfat.sh` runs `pip install --no-index --find-links packages/wheels`.
When `packages/apt/` contains `Packages` or `.deb` files, both `serverfat.sh` and **Environment Preparation -> Install Missing Supported Tools** install from `packages/apt/` automatically without internet access.

## 3. Supplying Proprietary Vendor Tools (`packages/vendor/`)
Proprietary vendor tools are **never redistributed** by ServerFAT. If your project requires them:

1. Download **Dell PERCCLI2** for Linux (for PowerEdge R760 / PERC H965i) from Dell Support and place the `.deb`, `.tar.gz`, or `perccli2` binary in `packages/vendor/`.
2. Download **Intel Memory Latency Checker (MLC)** for Linux from Intel and place the `.tgz` or `mlc` binary in `packages/vendor/`.
3. Launch ServerFAT and click **Scan Vendor Packages** in **Environment Preparation** (or run `sudo ./serverfat.sh install-deps`).

If either tool is omitted, affected tests are cleanly marked `BLOCKED` and all independent hardware tests continue normally.

