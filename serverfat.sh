#!/usr/bin/env bash
# ServerFAT bootstrap launcher.
#
#   sudo ./serverfat.sh              -> prepare Python environment and open the TUI
#   sudo ./serverfat.sh --help       -> other command-line actions (check, peer, report, compare, ...)
#
# The launcher is idempotent: an existing compatible virtual environment is reused.
# It never starts tests, never upgrades the OS and never touches firmware.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
export SERVERFAT_HOME="$SCRIPT_DIR"

if [[ $EUID -eq 0 ]]; then
    STATE_DIR="${SERVERFAT_STATE_DIR:-/var/lib/serverfat}"
else
    STATE_DIR="${SERVERFAT_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/serverfat}"
fi
export SERVERFAT_STATE_DIR="$STATE_DIR"
VENV="$STATE_DIR/venv"
REQ="$SCRIPT_DIR/requirements.txt"
WHEELS="$SCRIPT_DIR/packages/wheels"
APT_BUNDLE="$SCRIPT_DIR/packages/apt"
LOG="$STATE_DIR/bootstrap.log"

info()  { printf '\033[1;34m[ServerFAT]\033[0m %s\n' "$*" >&2; }
warn()  { printf '\033[1;33m[ServerFAT] WARNING:\033[0m %s\n' "$*" >&2; }
fail()  { printf '\033[1;31m[ServerFAT] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 1. platform
[[ "$(uname -s)" == "Linux" ]] || fail "ServerFAT requires Linux."
ARCH="$(uname -m)"
[[ "$ARCH" == "x86_64" ]] || warn "Architecture $ARCH is not validated (x86_64 expected)."
OS_ID="unknown"; OS_VER="unknown"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release; OS_ID="${ID:-unknown}"; OS_VER="${VERSION_ID:-unknown}"
fi
if [[ "$OS_ID" != "ubuntu" ]]; then
    warn "Detected $OS_ID $OS_VER. Only Ubuntu 24.04 LTS is supported; continuing with reduced support."
elif [[ "$OS_VER" != "24.04" ]]; then
    warn "Detected Ubuntu $OS_VER. Ubuntu 24.04 LTS is the validated release."
fi

# ---------------------------------------------------------------- 2. privileges
if [[ $EUID -ne 0 ]]; then
    if [[ "${SERVERFAT_ALLOW_NONROOT:-0}" == "1" ]]; then
        warn "Running without root (SERVERFAT_ALLOW_NONROOT=1). Discovery and tests will be limited."
    elif [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        :
    else
        fail "Root privileges are required. Run: sudo ./serverfat.sh"
    fi
fi

mkdir -p "$STATE_DIR"
touch "$LOG" 2>/dev/null || LOG=/dev/null

have_apt_network() {
    timeout 180 apt-get -qq update >>"$LOG" 2>&1
}

install_os_packages() {
    local pkgs=("$@") debs=() g f tmp_sources
    if [[ $EUID -ne 0 ]]; then
        fail "Missing OS packages (${pkgs[*]}) and not running as root."
    fi
    export DEBIAN_FRONTEND=noninteractive
    if [[ -d "$APT_BUNDLE" ]] && [[ -f "$APT_BUNDLE/Packages" || -f "$APT_BUNDLE/Packages.gz" ]]; then
        info "Installing ${pkgs[*]} from offline APT index ..."
        tmp_sources="$(mktemp)"
        printf 'deb [trusted=yes] file://%s ./\n' "$APT_BUNDLE" > "$tmp_sources"
        if apt-get -o "Dir::Etc::sourcelist=$tmp_sources" -o "Dir::Etc::sourceparts=-" \
                -o "APT::Get::List-Cleanup=0" update >>"$LOG" 2>&1 \
            && apt-get -o "Dir::Etc::sourcelist=$tmp_sources" -o "Dir::Etc::sourceparts=-" \
                install -y --no-install-recommends "${pkgs[@]}" >>"$LOG" 2>&1; then
            rm -f "$tmp_sources"
            return 0
        fi
        rm -f "$tmp_sources"
        warn "Offline APT index install failed (see $LOG); trying online APT."
    elif [[ -d "$APT_BUNDLE" ]]; then
        for g in "${pkgs[@]}"; do
            for f in "$APT_BUNDLE"/${g}_*.deb; do [[ -e "$f" ]] && debs+=("$f"); done
        done
        if [[ ${#debs[@]} -gt 0 ]]; then
            info "Installing ${pkgs[*]} from offline .deb bundle ..."
            if apt-get install -y --no-install-recommends "${debs[@]}" >>"$LOG" 2>&1; then
                return 0
            fi
            warn "Offline .deb install failed (see $LOG); trying online APT."
        fi
    fi
    info "Installing ${pkgs[*]} from APT repositories ..."
    have_apt_network || fail "APT repositories unreachable and no offline bundle found. See docs/OFFLINE_AND_VENDOR.md."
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

# ---------------------------------------------------------------- 4. venv
REQ_HASH="$( (cat "$REQ"; echo "$PYV") | sha256sum | cut -d' ' -f1)"
MARKER="$VENV/.serverfat-requirements"

venv_ok() {
    [[ -x "$VENV/bin/python" ]] && [[ -f "$MARKER" ]] && [[ "$(cat "$MARKER")" == "$REQ_HASH" ]] \
        && "$VENV/bin/python" -c 'import textual, yaml, jinja2, jsonschema' >/dev/null 2>&1
}

if venv_ok; then
    info "Python environment ready ($VENV)."
else
    info "Preparing isolated Python environment in $VENV ..."
    rm -rf "$VENV"
    if ! python3 -m venv "$VENV" >>"$LOG" 2>&1; then
        rm -rf "$VENV"
        install_os_packages "python${PYV}-venv" ca-certificates
        python3 -m venv "$VENV" >>"$LOG" 2>&1 || fail "Unable to create virtual environment. See $LOG"
    fi
    PIP=("$VENV/bin/python" -m pip install --disable-pip-version-check -q)
    if compgen -G "$WHEELS/*.whl" >/dev/null; then
        info "Installing Python packages from offline wheel bundle ..."
        "${PIP[@]}" --no-index --find-links "$WHEELS" -r "$REQ" >>"$LOG" 2>&1 \
            || fail "Offline wheel installation failed. See $LOG"
    else
        info "Installing Python packages from PyPI ..."
        "${PIP[@]}" -r "$REQ" >>"$LOG" 2>&1 \
            || fail "pip install failed (no network?). Build an offline bundle: see docs/OFFLINE_AND_VENDOR.md"
    fi
    echo "$REQ_HASH" > "$MARKER"
    venv_ok || fail "Python environment verification failed. See $LOG"
    info "Python environment ready."
fi

# ---------------------------------------------------------------- 5. launch
cd "$SCRIPT_DIR"
export PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONDONTWRITEBYTECODE=1
exec "$VENV/bin/python" -m app.main "$@"
