#!/usr/bin/env bash
# Package ServerFAT into a clean portable distribution archive under dist/.
# Usage:
#   ./scripts/build_package.sh [--offline-wheels] [--offline-apt]
set -euo pipefail

ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
VERSION="$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/app/__init__.py")"
[[ -n "$VERSION" ]] || { echo "Unable to determine version from app/__init__.py" >&2; exit 1; }
NAME="ServerFAT-${VERSION}"
DIST="$ROOT/dist"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

OFFLINE_WHEELS=0
OFFLINE_APT=0
for arg in "$@"; do
    case "$arg" in
        --offline-wheels) OFFLINE_WHEELS=1 ;;
        --offline-apt) OFFLINE_APT=1 ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done

mkdir -p "$DIST" "$STAGE/$NAME"
tar -C "$ROOT" \
    --exclude='.git' \
    --exclude='.pytest_cache' \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    --exclude='dist' \
    --exclude='*.sha256' \
    --exclude='result' \
    --exclude='results' \
    --exclude='settings.json' \
    --exclude='*upload-auth*.json' \
    --exclude='.venv' \
    -cf - . | tar -C "$STAGE/$NAME" -xf -

if [[ -f "$ROOT/docs/examples/upload-auth.example.json" ]]; then
    mkdir -p "$STAGE/$NAME/docs/examples"
    cp "$ROOT/docs/examples/upload-auth.example.json" "$STAGE/$NAME/docs/examples/upload-auth.example.json"
fi
if [[ -f "$ROOT/schemas/upload-auth.schema.json" ]]; then
    mkdir -p "$STAGE/$NAME/schemas"
    cp "$ROOT/schemas/upload-auth.schema.json" "$STAGE/$NAME/schemas/upload-auth.schema.json"
fi

chmod +x "$STAGE/$NAME/serverfat.sh" "$STAGE/$NAME/scripts/build_package.sh"
if [[ -f "$STAGE/$NAME/scripts/generate_s3_upload_auth.py" ]]; then
    chmod +x "$STAGE/$NAME/scripts/generate_s3_upload_auth.py"
fi

if [[ $OFFLINE_WHEELS -eq 1 ]]; then
    echo "[build_package] Downloading offline Python wheels..."
    mkdir -p "$STAGE/$NAME/packages/wheels"
    python3 -m pip download -r "$ROOT/requirements.txt" -d "$STAGE/$NAME/packages/wheels"
    (cd "$STAGE/$NAME/packages/wheels" && sha256sum *.whl > SHA256SUMS)
fi

if [[ $OFFLINE_APT -eq 1 ]]; then
    echo "[build_package] Downloading Ubuntu APT packages into packages/apt/..."
    mkdir -p "$STAGE/$NAME/packages/apt"
    PKGS=(
        python3-venv gcc libc6-dev stress-ng sysbench memtester fio
        smartmontools nvme-cli iperf3 iputils-ping numactl lm-sensors
        sysstat ipmitool perftest mstflint rasdaemon dmidecode lshw
        pciutils ethtool
    )
    (cd "$STAGE/$NAME/packages/apt" && apt-get download "${PKGS[@]}" || true)
    if command -v dpkg-scanpackages >/dev/null 2>&1; then
        (cd "$STAGE/$NAME/packages/apt" && dpkg-scanpackages . /dev/null > Packages && gzip -kf Packages)
    fi
    (cd "$STAGE/$NAME/packages/apt" && sha256sum $(ls -1 | grep -v '^SHA256SUMS') > SHA256SUMS)
fi

OUT_TAR="$DIST/${NAME}-portable.tar.gz"
tar -C "$STAGE" -czf "$OUT_TAR" "$NAME"
(cd "$DIST" && sha256sum "$(basename "$OUT_TAR")" > "$(basename "$OUT_TAR").sha256")
echo "[build_package] Created $OUT_TAR"
ls -lh "$OUT_TAR"

