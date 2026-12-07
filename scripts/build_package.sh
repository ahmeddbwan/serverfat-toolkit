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
    --exclude='*workstation*.pem' \
    --exclude='*workstation*.key' \
    --exclude='identity.json' \
    --exclude='private_key.pem' \
    --exclude='upload_queue' \
    --exclude='enrollment*.json' \
    --exclude='.coverage' \
    --exclude='.venv' \
    -cf - . | tar -C "$STAGE/$NAME" -xf -

chmod +x "$STAGE/$NAME/serverfat.sh" "$STAGE/$NAME/scripts/build_package.sh"

if [[ $OFFLINE_WHEELS -eq 1 ]]; then
    echo "[build_package] Downloading offline Python wheels..."
    mkdir -p "$STAGE/$NAME/packages/wheels"
    TARGET_PY="${SERVERFAT_TARGET_PY:-3.12}"
    TARGET_PLAT="${SERVERFAT_TARGET_PLATFORM:-manylinux2014_x86_64}"
    if ! python3 -m pip download --only-binary=:all: --python-version "$TARGET_PY" --platform "$TARGET_PLAT" -r "$ROOT/requirements.txt" -d "$STAGE/$NAME/packages/wheels" 2>/dev/null; then
        python3 -m pip download -r "$ROOT/requirements.txt" -d "$STAGE/$NAME/packages/wheels"
    fi
    (cd "$STAGE/$NAME/packages/wheels" && sha256sum *.whl > SHA256SUMS)
fi

if [[ $OFFLINE_APT -eq 1 ]]; then
    echo "[build_package] Resolving recursive Ubuntu APT dependencies into packages/apt/..."
    mkdir -p "$STAGE/$NAME/packages/apt"
    PKGS=(
        python3-venv python3-cryptography gcc libc6-dev stress-ng sysbench memtester fio
        smartmontools nvme-cli iperf3 iputils-ping numactl lm-sensors
        sysstat ipmitool perftest mstflint rasdaemon dmidecode lshw
        pciutils ethtool
    )
    ALL_DEPS=()
    if command -v apt-cache >/dev/null 2>&1; then
        mapfile -t ALL_DEPS < <(
            apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts \
                --no-breaks --no-replaces --no-enhances "${PKGS[@]}" 2>/dev/null \
            | awk '/^[a-zA-Z0-9.+_-]+$/{print $1} /^\s*Depends:\s+[^<]/{print $2}' \
            | sed 's/:any$//' | sort -u
        )
    fi
    if [[ ${#ALL_DEPS[@]} -eq 0 ]]; then
        ALL_DEPS=("${PKGS[@]}")
    fi
    (cd "$STAGE/$NAME/packages/apt" && apt-get download "${ALL_DEPS[@]}")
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

