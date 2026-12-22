#!/usr/bin/env bash
# ReconX installer
#
#   sudo ./install.sh              system install   -> /opt/reconx + /usr/local/bin/reconx
#   ./install.sh --user            per-user install -> ~/ReconX/.venv + ~/.local/bin/reconx
#
# Options:
#   --user                   install for the current user (no root needed)
#   --prefix DIR             application directory (system mode; default /opt/reconx)
#   --bin-dir DIR            where the `reconx` launcher is written
#   --source DIR             source checkout to install from (default: this script's dir)
#   --build-frontend         rebuild the React frontend with npm (requires Node.js 20+)
#   --skip-frontend-build    use the bundled/existing frontend/dist (default when present)
#   --skip-testssl           do not download testssl.sh
#   --update                 reuse an existing virtualenv when dependencies still import
#   --quiet                  only warnings/errors and the final summary
set -Eeuo pipefail

RECONX_VERSION="0.9.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

MODE="system"
PREFIX=""
BIN_DIR=""
SOURCE_DIR="$SCRIPT_DIR"
SKIP_FRONTEND=0
BUILD_FRONTEND=0
SKIP_TESTSSL=0
QUIET=0
UPDATE=0

usage() {
  cat <<'EOF'
ReconX installer

  sudo ./install.sh [options]     system install  -> /opt/reconx, /usr/local/bin/reconx
  ./install.sh [options]          per-user install (non-root default) -> ~/ReconX/.venv, ~/.local/bin/reconx

Options:
  --user                  force per-user install (no root required)
  --prefix DIR            application directory (default /opt/reconx in system mode)
  --bin-dir DIR           launcher directory (default /usr/local/bin or ~/.local/bin)
  --source DIR            source checkout to install from
  --build-frontend        rebuild frontend with npm (Node.js 20+ required)
  --skip-frontend-build   use bundled frontend/dist (default when present)
  --skip-testssl          skip testssl.sh download
  --update                reuse existing virtualenv if imports still work
  --quiet                 minimal output
  -h, --help              show this help
EOF
}

log()  { [[ "$QUIET" -eq 1 ]] || printf '  %s\n' "$*"; }
step() { [[ "$QUIET" -eq 1 ]] || printf '\n\033[1;34m==>\033[0m \033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) MODE="user"; shift ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --bin-dir) BIN_DIR="${2:?--bin-dir needs a value}"; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#*=}"; shift ;;
    --source) SOURCE_DIR="${2:?--source needs a value}"; shift 2 ;;
    --source=*) SOURCE_DIR="${1#*=}"; shift ;;
    --build-frontend) BUILD_FRONTEND=1; shift ;;
    --skip-frontend-build) SKIP_FRONTEND=1; shift ;;
    --skip-testssl) SKIP_TESTSSL=1; shift ;;
    --update) UPDATE=1; shift ;;
    --quiet) QUIET=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done

# Simple clone-and-install default: a non-root user with no explicit paths gets a
# per-user install automatically. Root (including sudo) gets the system install.
if [[ "$MODE" == "system" && "${EUID}" -ne 0 && -z "$PREFIX" && -z "$BIN_DIR" ]]; then
  MODE="user"
fi

if [[ "$MODE" == "user" ]]; then
  PREFIX="$SOURCE_DIR"
  BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
else
  PREFIX="${PREFIX:-/opt/reconx}"
  BIN_DIR="${BIN_DIR:-/usr/local/bin}"
fi

# --------------------------------------------------------------------------- 1. preflight
step "ReconX installer $RECONX_VERSION (mode: $MODE)"
[[ "$(uname -s)" == "Linux" ]] || die "Linux is required."
OS_NAME="Linux"
if [[ -r /etc/os-release ]]; then
  # subshell: /etc/os-release also defines VERSION=..., never source it into our scope
  OS_NAME="$( . /etc/os-release; printf '%s' "${PRETTY_NAME:-Linux}" )"
fi
log "OS: $OS_NAME"

if [[ "$MODE" == "system" && "${EUID}" -ne 0 ]]; then
  if [[ "$PREFIX" == /opt/* || "$BIN_DIR" == "/usr/local/bin" ]]; then
    die "System install needs root: run 'sudo ./install.sh' (or use './install.sh --user')."
  fi
  warn "Non-root install into a custom prefix ($PREFIX) - portable/test mode."
fi

[[ -d "$SOURCE_DIR/backend/reconx" ]] || die "ReconX source not found at $SOURCE_DIR"
SOURCE_DIR="$(cd "$SOURCE_DIR" && pwd -P)"

if [[ "$MODE" == "user" ]]; then
  RUN_USER="$(id -un)"
  RUN_HOME="$HOME"
elif [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
  RUN_USER="$SUDO_USER"
  RUN_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6 || true)"
  [[ -n "$RUN_HOME" ]] || RUN_HOME="$HOME"
else
  RUN_USER="$(id -un)"
  RUN_HOME="$HOME"
fi
if [[ "$MODE" == "user" && -n "${XDG_DATA_HOME:-}" ]]; then
  DEFAULT_DATA_BASE="$XDG_DATA_HOME"
else
  DEFAULT_DATA_BASE="$RUN_HOME/.local/share"
fi
if [[ "$MODE" == "user" && -n "${XDG_CONFIG_HOME:-}" ]]; then
  DEFAULT_CONFIG_BASE="$XDG_CONFIG_HOME"
else
  DEFAULT_CONFIG_BASE="$RUN_HOME/.config"
fi
DATA_DIR="${RECONX_DATA_DIR:-$DEFAULT_DATA_BASE/reconx}"
CONFIG_DIR="${RECONX_CONFIG_DIR:-$DEFAULT_CONFIG_BASE/reconx}"
log "Install user: $RUN_USER (data: $DATA_DIR)"
log "Source: $SOURCE_DIR"

if [[ $SKIP_FRONTEND -eq 1 && $BUILD_FRONTEND -eq 1 ]]; then
  die "--skip-frontend-build and --build-frontend cannot be combined."
fi
NEED_FRONTEND_BUILD=0
if [[ $SKIP_FRONTEND -eq 1 ]]; then
  [[ -f "$SOURCE_DIR/frontend/dist/index.html" ]] || die "--skip-frontend-build requires an existing frontend/dist build."
  log "Using bundled frontend build: $SOURCE_DIR/frontend/dist (Node.js not required)"
elif [[ $BUILD_FRONTEND -eq 1 || ! -f "$SOURCE_DIR/frontend/dist/index.html" ]]; then
  NEED_FRONTEND_BUILD=1
  [[ $BUILD_FRONTEND -eq 1 ]] || log "No bundled frontend/dist found; Node.js 20+ is required to build it."
  command -v npm >/dev/null 2>&1 || die "npm not found. Install Node.js 20+ (or use a release checkout that includes frontend/dist)."
  command -v node >/dev/null 2>&1 || die "node not found. Install Node.js 20+ (or use a release checkout that includes frontend/dist)."
  NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
  [[ "$NODE_MAJOR" -ge 20 ]] || die "Node.js 20+ required to build the frontend (found $(node --version 2>/dev/null || echo none))."
  log "Node: $(node --version) · npm: $(npm --version)"
else
  log "Using bundled frontend build: $SOURCE_DIR/frontend/dist (Node.js not required)"
fi

# --------------------------------------------------------------------------- 2. application tree
step "Preparing application directory"
mkdir -p "$PREFIX" "$BIN_DIR"
if [[ "$MODE" == "user" ]]; then
  APP_ROOT="$SOURCE_DIR"
  VENV="$APP_ROOT/.venv"
else
  APP_ROOT="$PREFIX"
  VENV="$APP_ROOT/venv"
  if [[ "$SOURCE_DIR" != "$APP_ROOT" ]]; then
    rm -rf "$APP_ROOT/backend.new"
    mkdir -p "$APP_ROOT/backend.new"
    tar -C "$SOURCE_DIR/backend" \
      --exclude='__pycache__' --exclude='*.pyc' --exclude='.pytest_cache' --exclude='.coverage' \
      -cf - . | tar -C "$APP_ROOT/backend.new" -xf -
    rm -rf "$APP_ROOT/backend"
    mv "$APP_ROOT/backend.new" "$APP_ROOT/backend"
    mkdir -p "$APP_ROOT/frontend" "$APP_ROOT/scripts" "$APP_ROOT/tools" "$APP_ROOT/config"
    cp -a "$SOURCE_DIR/scripts/." "$APP_ROOT/scripts/"
    cp -a "$SOURCE_DIR/config/." "$APP_ROOT/config/"
    cp -a "$SOURCE_DIR/tools/checksums.txt" "$APP_ROOT/tools/checksums.txt"
    cp -a "$SOURCE_DIR/install.sh" "$SOURCE_DIR/uninstall.sh" "$APP_ROOT/"
    chmod +x "$APP_ROOT/install.sh" "$APP_ROOT/uninstall.sh" "$APP_ROOT/scripts/"*.sh
    log "Backend copied to $APP_ROOT/backend"
  fi
fi

# --------------------------------------------------------------------------- 3. python + deps
step "Python environment"
deps_ok() {
  "$VENV/bin/python" - <<'PY' >/dev/null 2>&1
import fastapi, uvicorn, pydantic, sqlalchemy, alembic, dns, httpx, jinja2, weasyprint, openpyxl
import reconx
PY
}

install_for() {
  local py="$1"
  rm -rf "$VENV"
  "$py" -m venv "$VENV" || return 1
  # User-mode (source checkout) installs get the dev extra (pytest, pytest-cov)
  # so the bundled test-suite can run from the checkout.
  local target="$APP_ROOT/backend"
  if [[ "$MODE" == "user" ]]; then target="$APP_ROOT/backend[dev]"; fi
  if command -v uv >/dev/null 2>&1; then
    if ! uv pip install --python "$VENV/bin/python" -q -e "$target"; then
      uv pip install --python "$VENV/bin/python" -q -e "$APP_ROOT/backend" || return 1
      if [[ "$MODE" == "user" ]]; then
        uv pip install --python "$VENV/bin/python" -q pytest pytest-cov || return 1
      fi
    fi
  else
    "$VENV/bin/python" -m pip install -q --upgrade pip >/dev/null 2>&1 || true
    if ! "$VENV/bin/python" -m pip install -q -e "$target"; then
      "$VENV/bin/python" -m pip install -q -e "$APP_ROOT/backend" || return 1
      if [[ "$MODE" == "user" ]]; then
        "$VENV/bin/python" -m pip install -q pytest pytest-cov || return 1
      fi
    fi
  fi
  deps_ok
}

if [[ $UPDATE -eq 1 && -x "$VENV/bin/python" ]] && deps_ok; then
  log "Reusing existing virtualenv: $VENV"
else
  PY_CHOSEN=""
  # Primary: the system python3 (Python 3.14 verified with every dependency).
  # Fallback order: 3.13, 3.12, explicit 3.14, then any other 3.x (3.15 probed).
  for cand in "${RECONX_PYTHON:-}" python3 python3.13 python3.12 python3.14 python3.15; do
    [[ -n "$cand" ]] || continue
    command -v "$cand" >/dev/null 2>&1 || continue
    "$cand" -c 'import sys; sys.exit(0 if (3, 12) <= sys.version_info[:2] <= (3, 15) else 1)' || continue
    log "Trying $cand ($("$cand" --version 2>&1))"
    if install_for "$cand"; then
      PY_CHOSEN="$cand"
      break
    fi
    warn "Dependency install/import failed with $cand - trying a fallback interpreter"
  done
  if [[ -z "$PY_CHOSEN" ]] && command -v uv >/dev/null 2>&1; then
    log "Trying uv-managed fallback interpreter (CPython 3.12)"
    uv python install 3.12 >/dev/null 2>&1 || true
    CAND_PATH="$(uv python find 3.12 2>/dev/null || true)"
    if [[ -n "$CAND_PATH" ]] && install_for "$CAND_PATH"; then
      PY_CHOSEN="$CAND_PATH"
    fi
  fi
  [[ -n "$PY_CHOSEN" ]] || die "No supported Python (3.12-3.14) with installable dependencies found.
Install Python 3.12/3.13 (e.g. 'sudo apt install python3.12 python3.12-venv') and re-run, or install uv."
fi
deps_ok || die "Python dependency self-test failed."
log "Python: $("$VENV/bin/python" --version 2>&1) - dependencies verified"

# --------------------------------------------------------------------------- 4. frontend
step "Frontend"
if [[ $NEED_FRONTEND_BUILD -eq 1 ]]; then
  (
    cd "$SOURCE_DIR/frontend"
    if [[ -f package-lock.json ]]; then
      npm ci --no-audit --no-fund --silent || npm install --no-audit --no-fund --silent
    else
      npm install --no-audit --no-fund --silent
    fi
    npm run build --silent
  ) || die "Frontend build failed."
  log "Built frontend: $SOURCE_DIR/frontend/dist"
else
  log "Using bundled frontend build: $SOURCE_DIR/frontend/dist"
fi
if [[ "$MODE" == "system" && "$SOURCE_DIR" != "$APP_ROOT" ]]; then
  rm -rf "$APP_ROOT/frontend/dist"
  cp -a "$SOURCE_DIR/frontend/dist" "$APP_ROOT/frontend/dist"
  log "Frontend copied to $APP_ROOT/frontend/dist"
fi

# --------------------------------------------------------------------------- 5. testssl.sh
step "Optional tool: testssl.sh"
if [[ $SKIP_TESTSSL -eq 1 ]]; then
  log "Skipped (--skip-testssl)"
else
  mkdir -p "$APP_ROOT/tools"
  set +e
  bash "$SOURCE_DIR/scripts/fetch_testssl.sh" --dest "$APP_ROOT/tools" \
    --manifest "$APP_ROOT/tools/manifest.json" --quiet
  TESTSSL_RC=$?
  set -e
  if [[ $TESTSSL_RC -eq 4 ]]; then
    rm -rf "$APP_ROOT/tools/testssl.sh-"*
    die "testssl.sh checksum verification FAILED - aborting install (download was not trusted)."
  elif [[ $TESTSSL_RC -ne 0 ]]; then
    warn "testssl.sh was not installed (exit $TESTSSL_RC); TLS analysis will fall back to openssl."
  else
    log "testssl.sh downloaded, SHA-256 verified, installed under $APP_ROOT/tools"
  fi
fi

# --------------------------------------------------------------------------- 6. config + data dirs
step "Configuration and data directories"
mkdir -p "$DATA_DIR/logs" "$DATA_DIR/reports" "$DATA_DIR/backups" "$DATA_DIR/run" "$CONFIG_DIR"
chmod 700 "$DATA_DIR" "$DATA_DIR/logs" "$DATA_DIR/reports" "$DATA_DIR/backups" "$DATA_DIR/run" "$CONFIG_DIR" 2>/dev/null || true
if [[ ! -f "$CONFIG_DIR/config.toml" ]]; then
  cp "$SOURCE_DIR/config/config.example.toml" "$CONFIG_DIR/config.toml"
  log "Wrote config: $CONFIG_DIR/config.toml"
else
  log "Keeping existing config: $CONFIG_DIR/config.toml"
fi
chmod 600 "$CONFIG_DIR/config.toml" 2>/dev/null || true
if [[ "${EUID}" -eq 0 && "$RUN_USER" != "root" ]]; then
  chown -R "$RUN_USER":"$RUN_USER" "$DATA_DIR" "$CONFIG_DIR"
fi

# --------------------------------------------------------------------------- 7. launcher
step "Installing reconx launcher"
WRAPPER="$BIN_DIR/reconx"
if [[ -f "$WRAPPER" ]] && ! grep -q "reconx-launcher" "$WRAPPER"; then
  die "$WRAPPER exists and was not created by ReconX. Move it away or use another --bin-dir."
fi
cat > "$WRAPPER" <<EOF
#!/usr/bin/env python3
# reconx-launcher: generated by install.sh - edits will be overwritten
import os, sys
os.environ.setdefault("RECONX_HOME", r"$APP_ROOT")
_backend = os.path.join(os.environ["RECONX_HOME"], "backend")
if _backend not in sys.path:
    sys.path.insert(0, _backend)
from reconx.cli.launcher import main
if __name__ == "__main__":
    sys.exit(main())
EOF
chmod 755 "$WRAPPER"
log "Launcher: $WRAPPER -> $APP_ROOT"

as_user() {
  if [[ "${EUID}" -eq 0 && "$RUN_USER" != "root" ]]; then
    runuser -u "$RUN_USER" -- env RECONX_HOME="$APP_ROOT" RECONX_DATA_DIR="$DATA_DIR" \
      RECONX_CONFIG_DIR="$CONFIG_DIR" "$@"
  else
    env RECONX_HOME="$APP_ROOT" RECONX_DATA_DIR="$DATA_DIR" RECONX_CONFIG_DIR="$CONFIG_DIR" "$@"
  fi
}

# --------------------------------------------------------------------------- 8. database
step "Initializing database"
as_user "$VENV/bin/python" -m reconx.db.cli migrate || die "Database migration failed."
as_user "$VENV/bin/python" -m reconx.db.cli status | sed 's/^/  /' || true

# --------------------------------------------------------------------------- 9. verification
step "Verification"
as_user "$WRAPPER" --version || die "Launcher does not run."
set +e
as_user "$WRAPPER" status >/dev/null 2>&1
ST_RC=$?
set -e
if [[ $ST_RC -eq 0 || $ST_RC -eq 3 ]]; then
  log "Launcher status check OK (exit $ST_RC: $([[ $ST_RC -eq 3 ]] && echo 'not running yet' || echo 'running'))"
else
  warn "Unexpected 'reconx status' exit code: $ST_RC"
fi
TOOLS_LINE="$(as_user "$WRAPPER" tools 2>/dev/null | tail -n 1 || true)"
[[ -n "$TOOLS_LINE" ]] && log "External tools: $TOOLS_LINE"

step "Installation complete - ReconX $RECONX_VERSION"
cat <<EOF

  Start:      reconx                 (starts the backend and opens the dashboard)
              reconx start --no-browser
  Status:     reconx status
  Stop:       reconx stop
  Restart:    reconx restart
  First scan: reconx scan example.com --wait
  Database:   reconx db backup | reconx db backups | reconx db restore <file>
  Update:     reconx update
  Uninstall:  $( [[ "$MODE" == "user" ]] && echo "./uninstall.sh --user" || echo "sudo ./uninstall.sh" ) [--purge]

  Data dir:   $DATA_DIR
  Config:     $CONFIG_DIR/config.toml
  Launcher:   $WRAPPER
$([[ ":$PATH:" == *":$BIN_DIR:"* ]] || printf '  NOTE: %s is not in your PATH.\n  Run: export PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR")

EOF
