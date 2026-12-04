# Vendor & Proprietary Tool Packages

ServerFAT does **not** redistribute proprietary vendor binaries without license permission.
Place vendor-supplied tools in this directory (`packages/vendor/`) before launching or
before scanning vendor tools in **Environment Preparation**.

## Supported Vendor Tools

### 1. Dell PERCCLI2 / PERCCLI (Dell PERC H965i & MegaRAID controllers)
Place any of the following in `packages/vendor/`:
- `perccli2_*.deb` or `perccli_*.deb`
- `perccli2*.tar.gz` / `perccli2*.tgz` / `perccli*.tar.gz`
- Extracted `perccli2`, `perccli64`, or `perccli` executable binary

Official source: Dell Support -> PowerEdge R760 -> Drivers & Downloads -> SAS RAID -> PERCCLI2 Utility for Linux.

### 2. Intel Memory Latency Checker (MLC)
Place any of the following in `packages/vendor/`:
- `mlc_*.tgz` / `mlc_*.tar.gz`
- Extracted `mlc` or `mlc_internal` Linux x86_64 binary

Official source: Intel Developer Zone -> Intel Memory Latency Checker.

## Behavior When Missing
Both tools are **optional** for overall ServerFAT execution:
- Without `PERCCLI2`, storage SMART/NVMe checks, OS block discovery, and `fio` benchmarks still run; only controller-level PD/VD/CacheVault inspection is marked unavailable/blocked.
- Without `Intel MLC`, `memtester`, `stress-ng`, and `STREAM` memory bandwidth tests still run; only the MLC latency matrix test is marked blocked.

