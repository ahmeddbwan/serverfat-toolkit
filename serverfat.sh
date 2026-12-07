#!/usr/bin/env bash
# ServerFAT bootstrap launcher (SF-001..SF-004 hardened).
#
#   sudo ./serverfat.sh              -> prepare Python environment and open the TUI
#   sudo ./serverfat.sh --help       -> other command-line actions (check, peer, report, compare, ...)
#
# Automatic bootstrap dependencies ONLY: python3, python3.X-venv, ca-certificates, and isolated Python venv.
# Hardware testing tools (stress-ng, sysbench, memtester, fio, iperf3, ...) require explicit operator action.
# Never upgrades the OS, kernel, drivers, or firmware.
set -euo pipefail

umask 022
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
unset LD_PRELOAD LD_LIBRARY_PATH PYTHONSTARTUP PYTHONINSPECT PYTHONUSERBASE PYTHONHOME PIP_EXTRA_INDEX_URL PIP_FIND_LINKS || true

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
export SERVERFAT_HOME="$SCRIPT_DIR"

if [[ $EUID -eq 0 ]]; then
    STATE_DIR="${SERVERFAT_STATE_DIR:-/var/lib/serverfat}"
    RUNTIME_DIR="${SERVERFAT_RUNTIME_DIR:-/run/serverfat}"
else
    STATE_DIR="${SERVERFAT_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/serverfat}"
    RUNTIME_DIR="${SERVERFAT_RUNTIME_DIR:-${XDG_RUNTIME_DIR:-/tmp}/serverfat-$(id -u)}"
fi
export SERVERFAT_STATE_DIR="$STATE_DIR"
export SERVERFAT_RUNTIME_DIR="$RUNTIME_DIR"
VENV="$STATE_DIR/venv"
REQ="$SCRIPT_DIR/requirements.txt"
WHEELS="$SCRIPT_DIR/packages/wheels"
APT_BUNDLE="$SCRIPT_DIR/packages/apt"
LOG="$STATE_DIR/bootstrap.log"

TMP_VENV=""
TMP_SOURCES=""
cleanup_tmp() {
    [[ -n "$TMP_VENV" ]] && rm -rf "$TMP_VENV" 2>/dev/null || true
    [[ -n "$TMP_SOURCES" ]] && rm -f "$TMP_SOURCES" 2>/dev/null || true
}
trap cleanup_tmp EXIT

info()  { printf '\033[1;34m[ServerFAT]\033[0m %s\n' "$*" >&2; }
warn()  { printf '\033[1;33m[ServerFAT] WARNING:\033[0m %s\n' "$*" >&2; }
fail()  { printf '\033[1;31m[ServerFAT] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

reject_unsafe_path() {
    local p="$1" label="$2" mode
    [[ -L "$p" ]] && fail "Unsafe symlink detected for $label: $p"
    if [[ -e "$p" ]]; then
        mode="$(stat -c '%a' "$p" 2>/dev/null || echo '')"
        if [[ "$mode" =~ [2367]$ ]]; then
            fail "Unsafe world-writable permissions ($mode) on $label: $p"
        fi
    fi
}

# ---------------------------------------------------------------- 1. platform & env classification
[[ "$(uname -s)" == "Linux" ]] || fail "ServerFAT requires Linux."
ARCH="$(uname -m)"
OS_ID="unknown"; OS_VER="unknown"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release; OS_ID="${ID:-unknown}"; OS_VER="${VERSION_ID:-unknown}"
fi

VIRT="none"
if command -v systemd-detect-virt >/dev/null 2>&1; then
    VIRT="$(systemd-detect-virt 2>/dev/null || echo none)"
    [[ -z "$VIRT" ]] && VIRT="none"
fi
IS_CONTAINER=0
if [[ -f /.dockerenv || -f /run/.containerenv ]] || [[ "$VIRT" =~ ^(docker|lxc|lxc-libvirt|systemd-nspawn|podman|wsl|openvz)$ ]]; then
    IS_CONTAINER=1
fi

if [[ $IS_CONTAINER -eq 1 ]]; then
    warn "Environment: CONTAINER ($VIRT). Hardware stress workloads are blocked; read-only/software checks only."
elif [[ "$VIRT" != "none" ]]; then
    warn "Environment: VIRTUAL MACHINE ($VIRT). Eligible for bounded software validation only, NOT bare-metal hardware qualification."
elif [[ "$OS_ID" != "ubuntu" || "$OS_VER" != "24.04" || "$ARCH" != "x86_64" ]]; then
    warn "Environment: UNSUPPORTED PLATFORM ($OS_ID $OS_VER $ARCH; Ubuntu 24.04 LTS x86_64 required). Hardware stress workloads will be blocked."
else
    info "Environment: Bare-metal Ubuntu 24.04 LTS ($ARCH)."
fi

# ---------------------------------------------------------------- 2. privileges & path trust
if [[ $EUID -ne 0 ]]; then
    if [[ "${SERVERFAT_ALLOW_NONROOT:-0}" == "1" ]]; then
        warn "Running without root (SERVERFAT_ALLOW_NONROOT=1). Discovery and tests will be limited."
    elif [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        :
    else
        fail "Root privileges are required. Run: sudo ./serverfat.sh"
    fi
fi

reject_unsafe_path "$SCRIPT_DIR" "toolkit directory"
reject_unsafe_path "$STATE_DIR" "state directory"
mkdir -p "$STATE_DIR"
chmod 755 "$STATE_DIR" 2>/dev/null || true
reject_unsafe_path "$STATE_DIR" "state directory"
reject_unsafe_path "$VENV" "virtual environment"
reject_unsafe_path "$LOG" "bootstrap log"
touch "$LOG" 2>/dev/null || LOG=/dev/null

exec 9>"$STATE_DIR/bootstrap.lock"
flock -w 120 9 || fail "Another ServerFAT bootstrap operation is in progress; timed out waiting for bootstrap.lock."

worker_run_active() {
    local lp="$RUNTIME_DIR/worker.lock"
    [[ -f "$lp" ]] || return 1
    if ! flock -n "$lp" true 2>/dev/null; then
        return 0
    fi
    if grep -q '"active"[[:space:]]*:[[:space:]]*true' "$lp" 2>/dev/null; then
        local pid
        pid="$(sed -n 's/.*"pid"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$lp" | head -n1)"
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

verify_bundle_manifest() {
    local dir="$1" kind="$2"
    shift 2
    local files=("$@")
    reject_unsafe_path "$dir" "$kind directory"
    local manifest="$dir/SHA256SUMS"
    [[ -f "$manifest" && ! -L "$manifest" ]] || fail "Missing $kind integrity manifest: $manifest. Refusing unverified local packages."
    reject_unsafe_path "$manifest" "$kind SHA256SUMS"

    if [[ -n "${SERVERFAT_TRUSTED_GPG_KEYRING:-}" ]]; then
        local sig=""
        [[ -f "$dir/SHA256SUMS.asc" ]] && sig="$dir/SHA256SUMS.asc"
        [[ -z "$sig" && -f "$dir/SHA256SUMS.sig" ]] && sig="$dir/SHA256SUMS.sig"
        [[ -n "$sig" ]] || fail "SERVERFAT_TRUSTED_GPG_KEYRING set but detached signature (.asc/.sig) missing in $dir."
        command -v gpg >/dev/null 2>&1 || fail "SERVERFAT_TRUSTED_GPG_KEYRING set but gpg is not installed."
        gpg --no-default-keyring --keyring "$SERVERFAT_TRUSTED_GPG_KEYRING" --verify "$sig" "$manifest" >>"$LOG" 2>&1 \
            || fail "GPG signature verification failed for $manifest."
    fi

    local f base
    for f in "${files[@]}"; do
        reject_unsafe_path "$f" "$kind file"
        base="$(basename "$f")"
        grep -qE "^[0-9a-fA-F]{64}[[:space:]]+\*?(\./)?${base//./\\.}$" "$manifest" \
            || fail "Unverified file missing from $manifest: $base"
    done
    (cd "$dir" && sha256sum -c SHA256SUMS >>"$LOG" 2>&1) \
        || fail "SHA-256 verification failed for $kind bundle in $dir (see $LOG)."
}

have_apt_network() {
    timeout 180 apt-get -qq update >>"$LOG" 2>&1
}

install_os_packages() {
    local pkgs=("$@") debs=() bundle_files=() g f
    if [[ $EUID -ne 0 ]]; then
        fail "Missing OS bootstrap packages (${pkgs[*]}) and not running as root."
    fi
    export DEBIAN_FRONTEND=noninteractive
    if [[ -d "$APT_BUNDLE" ]]; then
        for f in "$APT_BUNDLE"/*.deb "$APT_BUNDLE/Packages" "$APT_BUNDLE/Packages.gz"; do
            [[ -e "$f" ]] && bundle_files+=("$f")
        done
    fi
    if [[ ${#bundle_files[@]} -gt 0 ]]; then
        verify_bundle_manifest "$APT_BUNDLE" "offline APT" "${bundle_files[@]}"
        if [[ -f "$APT_BUNDLE/Packages" || -f "$APT_BUNDLE/Packages.gz" ]]; then
            info "Installing bootstrap package(s) ${pkgs[*]} from SHA-256 verified offline APT index ..."
            TMP_SOURCES="$(mktemp)"
            chmod 600 "$TMP_SOURCES"
            printf 'deb [trusted=yes] file://%s ./\n' "$APT_BUNDLE" > "$TMP_SOURCES"
            if apt-get -o "Dir::Etc::sourcelist=$TMP_SOURCES" -o "Dir::Etc::sourceparts=-" \
                    -o "APT::Get::List-Cleanup=0" update >>"$LOG" 2>&1 \
                && apt-get -o "Dir::Etc::sourcelist=$TMP_SOURCES" -o "Dir::Etc::sourceparts=-" \
                    install -y --no-install-recommends "${pkgs[@]}" >>"$LOG" 2>&1; then
                rm -f "$TMP_SOURCES"; TMP_SOURCES=""
                return 0
            fi
            rm -f "$TMP_SOURCES"; TMP_SOURCES=""
            fail "Verified offline APT index install failed for ${pkgs[*]} (see $LOG)."
        else
            for g in "${pkgs[@]}"; do
                for f in "$APT_BUNDLE"/${g}_*.deb; do [[ -e "$f" ]] && debs+=("$f"); done
            done
            if [[ ${#debs[@]} -gt 0 ]]; then
                for f in "${debs[@]}"; do
                    dpkg-deb --info "$f" >>"$LOG" 2>&1 || fail "Invalid .deb package in bundle: $f"
                done
                info "Installing bootstrap package(s) ${pkgs[*]} from SHA-256 verified offline .deb bundle ..."
                apt-get install -y --no-install-recommends "${debs[@]}" >>"$LOG" 2>&1 \
                    || fail "Verified offline .deb install failed for ${pkgs[*]} (see $LOG)."
                return 0
            fi
        fi
    fi
    info "Installing bootstrap package(s) ${pkgs[*]} from APT repositories ..."
    have_apt_network || fail "APT repositories unreachable and no verified offline bundle found. See docs/OFFLINE_AND_VENDOR.md."
    apt-get install -y --no-install-recommends "${pkgs[@]}" >>"$LOG" 2>&1 \
        || fail "apt-get install ${pkgs[*]} failed. See $LOG"
}

# ---------------------------------------------------------------- 3. python
if ! command -v python3 >/dev/null 2>&1; then
    install_os_packages python3
fi
PYV="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' \
    || fail "Python >= 3.10 required (found $PYV)."

# ---------------------------------------------------------------- 4. venv (lock-protected, active-run-safe)
REQ_HASH="$( (cat "$REQ"; echo "$PYV") | sha256sum | cut -d' ' -f1)"
MARKER="$VENV/.serverfat-requirements"

venv_ok() {
    local target="${1:-$VENV}"
    local m="$target/.serverfat-requirements"
    [[ ! -L "$target" ]] && [[ -x "$target/bin/python" ]] && [[ -f "$m" ]] && [[ "$(cat "$m")" == "$REQ_HASH" ]] \
        && "$target/bin/python" -c 'import textual, yaml, jinja2, jsonschema' >/dev/null 2>&1
}

if venv_ok "$VENV"; then
    info "Python environment ready ($VENV)."
else
    if worker_run_active; then
        fail "An active ServerFAT test run is using $RUNTIME_DIR/worker.lock; refusing to replace $VENV while tests are running."
    fi
    info "Preparing isolated Python environment in $VENV (automatic bootstrap dependencies only) ..."
    TMP_VENV="$VENV.tmp.$$"
    rm -rf "$TMP_VENV"
    if ! python3 -m venv "$TMP_VENV" >>"$LOG" 2>&1; then
        rm -rf "$TMP_VENV"
        install_os_packages "python${PYV}-venv" ca-certificates
        python3 -m venv "$TMP_VENV" >>"$LOG" 2>&1 || fail "Unable to create virtual environment. See $LOG"
    fi
    PIP=("$TMP_VENV/bin/python" -m pip install --disable-pip-version-check -q)
    WHEEL_FILES=()
    if [[ -d "$WHEELS" ]]; then
        for f in "$WHEELS"/*.whl; do [[ -e "$f" ]] && WHEEL_FILES+=("$f"); done
    fi
    if [[ ${#WHEEL_FILES[@]} -gt 0 ]]; then
        verify_bundle_manifest "$WHEELS" "offline wheels" "${WHEEL_FILES[@]}"
        info "Installing Python packages from SHA-256 verified offline wheel bundle ..."
        "${PIP[@]}" --no-index --find-links "$WHEELS" -r "$REQ" >>"$LOG" 2>&1 \
            || fail "Offline wheel installation failed. See $LOG"
    else
        info "Installing Python packages from PyPI ..."
        "${PIP[@]}" -r "$REQ" >>"$LOG" 2>&1 \
            || fail "pip install failed (no network?). Build an offline bundle: see docs/OFFLINE_AND_VENDOR.md"
    fi
    echo "$REQ_HASH" > "$TMP_VENV/.serverfat-requirements"
    venv_ok "$TMP_VENV" || fail "Python environment verification failed. See $LOG"

    if [[ -e "$VENV" ]]; then
        mv "$VENV" "$VENV.old.$$"
        mv "$TMP_VENV" "$VENV"
        rm -rf "$VENV.old.$$"
    else
        mv "$TMP_VENV" "$VENV"
    fi
    TMP_VENV=""
    info "Python environment ready."
fi

# Release bootstrap lock before launching Python
exec 9>&-

# ---------------------------------------------------------------- 5. launch
cd "$SCRIPT_DIR"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
exec "$VENV/bin/python" -m app.main "$@"
