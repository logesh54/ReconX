#!/usr/bin/env bash
# ReconX uninstaller
#
#   sudo ./uninstall.sh             remove system install (/opt/reconx + /usr/local/bin/reconx)
#   ./uninstall.sh --user           remove per-user runtime (venv, built frontend, fetched tools)
#   ./uninstall.sh --purge --yes    also delete scan history, reports, backups and config
#
# Scan history and reports are PRESERVED unless --purge is given.
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
MODE="system"
PREFIX=""
BIN_DIR=""
PURGE=0
YES=0

usage() {
  cat <<'EOF'
ReconX uninstaller

  sudo ./uninstall.sh [--purge]        remove the system install (/opt/reconx, /usr/local/bin/reconx)
  ./uninstall.sh --user [--purge]      remove per-user runtime files (source code is kept)

Options:
  --user            user-mode install (launcher in ~/.local/bin, runtime in ~/ReconX)
  --prefix DIR      application directory for system mode (default /opt/reconx)
  --bin-dir DIR     launcher directory (default /usr/local/bin)
  --purge           ALSO delete user data (reports, scan history, database, backups) and config
  --yes             do not prompt when used with --purge
  -h, --help        show this help

Without --purge, reports, scan history and configuration are preserved.
EOF
}

say() { printf '%s\n' "$*"; }
die() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --user) MODE="user"; shift ;;
    --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --bin-dir) BIN_DIR="${2:?--bin-dir needs a value}"; shift 2 ;;
    --bin-dir=*) BIN_DIR="${1#*=}"; shift ;;
    --purge) PURGE=1; shift ;;
    --yes) YES=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done

if [[ "$MODE" == "user" ]]; then
  PREFIX="$SCRIPT_DIR"
  BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
else
  PREFIX="${PREFIX:-/opt/reconx}"
  BIN_DIR="${BIN_DIR:-/usr/local/bin}"
fi

if [[ "$MODE" == "system" && "${EUID}" -ne 0 ]]; then
  if [[ "$PREFIX" == /opt/* || "$BIN_DIR" == "/usr/local/bin" ]]; then
    die "System uninstall needs root: run 'sudo ./uninstall.sh' (or use './uninstall.sh --user')."
  fi
fi

WRAPPER="$BIN_DIR/reconx"
if [[ -f "$WRAPPER" ]] && grep -q "reconx-launcher" "$WRAPPER"; then
  "$WRAPPER" stop >/dev/null 2>&1 || true
  rm -f "$WRAPPER"
  say "Removed launcher: $WRAPPER"
elif [[ -f "$WRAPPER" ]]; then
  say "Not touching $WRAPPER (not created by ReconX)."
fi

if [[ "$MODE" == "system" ]]; then
  if [[ -f "$PREFIX/backend/reconx/__init__.py" ]]; then
    rm -rf "$PREFIX"
    say "Removed application: $PREFIX"
  else
    say "No ReconX application found at $PREFIX (nothing to remove)."
  fi
else
  rm -rf "$PREFIX/.venv" "$PREFIX/frontend/dist" "$PREFIX/frontend/node_modules" "$PREFIX/frontend/.vite"
  rm -rf "$PREFIX"/tools/testssl.sh-* "$PREFIX/tools/manifest.json" \
         "$PREFIX/tools/.reconx-checksums.log" "$PREFIX/tools/manifest.json.tmp"
  say "Removed per-user runtime artifacts under $PREFIX (source code kept)."
fi

DATA_DIR="${RECONX_DATA_DIR:-$HOME/.local/share/reconx}"
CONFIG_DIR="${RECONX_CONFIG_DIR:-$HOME/.config/reconx}"

if [[ $PURGE -eq 1 ]]; then
  if [[ $YES -ne 1 ]]; then
    if [[ -t 0 ]]; then
      read -r -p "Delete scan history, reports, backups and configuration under $DATA_DIR and $CONFIG_DIR? [y/N] " ANS
      [[ "$ANS" =~ ^[Yy]$ ]] || { say "Aborted - nothing purged."; exit 1; }
    else
      die "Refusing --purge without --yes in a non-interactive shell."
    fi
  fi
  rm -rf "$DATA_DIR" "$CONFIG_DIR"
  say "Purged data and configuration: $DATA_DIR, $CONFIG_DIR"
else
  say "Preserved scan history, reports and backups: $DATA_DIR"
  say "Preserved configuration: $CONFIG_DIR"
  say "Re-run with --purge --yes to delete them."
fi
