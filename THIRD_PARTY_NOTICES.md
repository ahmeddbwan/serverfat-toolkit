# Third-Party Dependencies, Licensing, and Vendor Tools

This repository does **not** grant redistribution rights for third-party or proprietary vendor software. Before publishing or redistributing packaged bundles, review the terms below.

## 1. Repository License Status

- **ServerFAT Source Code:** License selection is **pending owner approval** (no `LICENSE` file has been committed). Public repository visibility allows read-only inspection and review by authorized stakeholders, but does not itself confer an open-source license grant until a `LICENSE` file is adopted by the repository owner.

## 2. Python Runtime & Test Dependencies (Not Vendored)

Installed on demand by `serverfat.sh` into `/var/lib/serverfat/venv` from PyPI (or from locally generated `packages/wheels/`):

| Package | Role | License |
|---|---|---|
| `textual>=1.0.0` | Interactive Terminal UI framework | MIT |
| `PyYAML>=6.0` | Inspection profile parsing | MIT |
| `Jinja2>=3.1` | Standalone HTML report generation | BSD-3-Clause |
| `jsonschema>=4.20` | Profile schema validation | MIT |
| `pytest>=8.0` *(dev only)* | Automated unit & integration tests | MIT |
| `pytest-asyncio>=0.24` *(dev only)* | Async Textual Pilot TUI tests | Apache-2.0 |

## 3. Clean-Room Bundled C Microbenchmark

- `third_party/stream/stream_bench.c`: Original clean-room C implementation written for ServerFAT (`gcc -O3 -fopenmp ... -lm`) implementing Copy, Scale, Add, and Triad vector memory bandwidth kernels. It is not derived from upstream copyrighted `stream.c`. Compiled locally on demand into `/var/lib/serverfat/bin/stream` and excluded from Git.

## 4. Ubuntu System Utilities (Invoked as Subprocesses, Not Bundled)

ServerFAT discovers and invokes standard Linux / Ubuntu 24.04 packages only when installed on the host (or installed via Ubuntu APT after explicit operator confirmation). These packages carry their own upstream licenses (primarily GPLv2/GPLv3, LGPL, MIT, BSD):

- **Core Discovery:** `util-linux` (`lscpu`, `lsblk`), `dmidecode`, `lshw`, `pciutils` (`lspci`), `iproute2` (`ip`), `ethtool`, `numactl`
- **Benchmarks & Stress:** `sysbench` (GPLv2), `stress-ng` (GPLv2+), `memtester` (GPLv2), `fio` (GPLv2), `iperf3` (BSD-3-Clause), `iputils-ping` (BSD-3-Clause / GPLv2+)
- **Storage / Thermal / BMC / NIC:** `smartmontools` (GPLv2+), `nvme-cli` (GPLv2), `lm-sensors` (GPLv2+ / LGPLv2.1+), `sysstat` (GPLv2+), `ipmitool` (BSD-3-Clause), `perftest` (GPLv2 / OpenIB BSD), `mstflint` (GPLv2 / BSD), `rasdaemon` (GPLv2)

> **Compliance Note for Offline APT Bundles:** If you build an offline bundle with `./scripts/build_package.sh --offline-apt` and distribute `.deb` files outside your organization, you are responsible for complying with the source-availability obligations of GPL-licensed packages included in that archive.

## 5. Proprietary Vendor Tools (Never Redistributed)

The following proprietary vendor utilities are **never** included in this repository or release archives:

- **Dell `PERCCLI2` / `PERCCLI` / `perccli64`** (Dell Proprietary EULA) — optional controller/PD/VD/CacheVault diagnostics for Dell PERC controllers (e.g., PERC H965i).
  - *Obtain from:* Dell Support -> PowerEdge R760 -> Drivers & Downloads -> SAS RAID -> PERCCLI2 Utility for Linux.
- **Intel Memory Latency Checker (`mlc`)** (Intel Proprietary License) — optional NUMA memory latency & peak bandwidth matrix benchmark.
  - *Obtain from:* Intel Developer Zone -> Intel Memory Latency Checker.
- **Proprietary NVIDIA/Mellanox MFT** (optional firmware utilities beyond open-source `mstflint`).

Place legally obtained packages in `packages/vendor/` and run **Scan Vendor Packages** in the TUI (or `sudo ./serverfat.sh check`) to detect and stage them locally under `/var/lib/serverfat/vendor/`. If omitted, only tests requiring those specific vendor binaries report `Blocked (Missing Dependency)` while all remaining hardware tests run normally.

