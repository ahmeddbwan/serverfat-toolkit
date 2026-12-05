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

## Integrity Manifest Requirement (`SHA256SUMS`)
Before ServerFAT extracts or installs any file from `packages/vendor/`, you MUST record the verified SHA-256 digests in `packages/vendor/SHA256SUMS`:

```bash
(cd packages/vendor && sha256sum <your-vendor-files> > SHA256SUMS)
```

Unmanifested files, symlinks, path-traversal archives, or SHA-256 mismatches are rejected automatically. Optionally set `SERVERFAT_TRUSTED_GPG_KEYRING` and provide `SHA256SUMS.asc` for GPG signature verification.

## Behavior When Missing
- Without `PERCCLI2`, controller-level PD/VD/CacheVault inspection is unavailable/blocked, AND `fio` storage benchmarks on controller-backed virtual disks are blocked (because RAID/rebuild health cannot be safely verified without controller tooling). Non-RAID local NVMe/SATA targets remain testable if healthy.
- Without `Intel MLC`, `memtester`, `stress-ng`, and `STREAM` memory bandwidth tests still run; only the MLC latency matrix test is marked blocked.

