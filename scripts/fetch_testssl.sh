#!/usr/bin/env bash
# Download testssl.sh, verify its pinned SHA-256, extract it atomically.
#
# usage: fetch_testssl.sh --dest DIR [--url URL] [--sha256 HEX] [--version V]
#                         [--manifest FILE] [--quiet]
#
# The checksum is mandatory: nothing is installed unless the archive matches.
set -Eeuo pipefail

DEFAULT_VERSION="3.2.5"
DEFAULT_URL="https://github.com/testssl/testssl.sh/archive/refs/tags/v3.2.5.tar.gz"
DEFAULT_SHA256="23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779"

DEST=""
URL="$DEFAULT_URL"
SHA256="$DEFAULT_SHA256"
VER="$DEFAULT_VERSION"
MANIFEST=""
QUIET=0
FORCE=0

say() { [[ "$QUIET" -eq 1 ]] || printf '%s\n' "$*"; }
err() { printf 'fetch_testssl: %s\n' "$*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dest) DEST="${2:?--dest needs a value}"; shift 2 ;;
    --dest=*) DEST="${1#*=}"; shift ;;
    --url) URL="${2:?--url needs a value}"; shift 2 ;;
    --url=*) URL="${1#*=}"; shift ;;
    --sha256) SHA256="${2:?--sha256 needs a value}"; shift 2 ;;
    --sha256=*) SHA256="${1#*=}"; shift ;;
    --version) VER="${2:?--version needs a value}"; shift 2 ;;
    --version=*) VER="${1#*=}"; shift ;;
    --manifest) MANIFEST="${2:?--manifest needs a value}"; shift 2 ;;
    --manifest=*) MANIFEST="${1#*=}"; shift ;;
    --quiet) QUIET=1; shift ;;
    --force) FORCE=1; shift ;;
    -h|--help) say "usage: $0 --dest DIR [--url URL] [--sha256 HEX] [--version V] [--manifest FILE] [--quiet] [--force]"; exit 0 ;;
    *) err "unknown option: $1"; exit 2 ;;
  esac
done

[[ -n "$DEST" ]] || { err "--dest is required"; exit 2; }
[[ "$SHA256" =~ ^[0-9a-f]{64}$ ]] || { err "invalid --sha256 value"; exit 2; }

mkdir -p "$DEST"
DEST="$(cd "$DEST" && pwd -P)"
TARGET_DIR="$DEST/testssl.sh-$VER"

if [[ $FORCE -eq 0 && -x "$TARGET_DIR/testssl.sh" && -f "$TARGET_DIR/.reconx-verified" ]]; then
  say "testssl.sh v$VER already installed at $TARGET_DIR"
  exit 0
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/reconx-testssl.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

TARBALL="$WORK/testssl.tar.gz"
say "Downloading testssl.sh v$VER from $URL"
if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 --max-time 300 -o "$TARBALL" "$URL"; then
  err "download failed"
  exit 3
fi

ACTUAL="$(sha256sum "$TARBALL" | awk '{print $1}')"
if [[ "$ACTUAL" != "$SHA256" ]]; then
  err "SHA-256 MISMATCH - refusing to install unverified archive"
  err "  expected: $SHA256"
  err "  actual:   $ACTUAL"
  exit 4
fi
say "SHA-256 verified: $ACTUAL"

mkdir -p "$WORK/extract"
if ! tar -xzf "$TARBALL" -C "$WORK/extract" --strip-components=1 --no-same-owner --no-same-permissions 2>/dev/null; then
  err "archive extraction failed"
  exit 5
fi
if [[ ! -f "$WORK/extract/testssl.sh" ]]; then
  err "archive did not contain testssl.sh"
  exit 5
fi

rm -rf "$TARGET_DIR"
mv "$WORK/extract" "$TARGET_DIR"
chmod +x "$TARGET_DIR/testssl.sh"
date -u +%Y-%m-%dT%H:%M:%SZ > "$TARGET_DIR/.reconx-verified"
printf '%s  testssl.sh@%s  %s\n' "$SHA256" "$VER" "$URL" >> "$DEST/.reconx-checksums.log"

SMOKE="$(bash "$TARGET_DIR/testssl.sh" --version 2>&1 | head -n 1 || true)"
say "Installed: $TARGET_DIR/testssl.sh (${SMOKE:-version check skipped})"

if [[ -n "$MANIFEST" ]]; then
  python3 - "$MANIFEST" "$TARGET_DIR" "$VER" "$URL" "$SHA256" <<'PY'
import json, os, sys
from datetime import datetime, timezone

manifest, target_dir, version, url, sha = sys.argv[1:6]
data = {"tools": []}
if os.path.isfile(manifest):
    try:
        with open(manifest) as fh:
            data = json.load(fh)
    except Exception:
        data = {"tools": []}
tools = [t for t in data.get("tools", []) if t.get("name") != "testssl"]
tools.append({
    "name": "testssl",
    "version": version,
    "binary": "testssl.sh",
    "path": os.path.join(target_dir, "testssl.sh"),
    "source_url": url,
    "sha256": sha,
    "verified": True,
    "installed_at": datetime.now(timezone.utc).isoformat(),
})
data["tools"] = tools
os.makedirs(os.path.dirname(os.path.abspath(manifest)), exist_ok=True)
with open(manifest, "w") as fh:
    json.dump(data, fh, indent=2)
PY
fi
