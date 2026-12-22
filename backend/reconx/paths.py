"""Filesystem layout for ReconX.

Resolution order (highest first):
  * environment overrides: RECONX_HOME, RECONX_DATA_DIR, RECONX_CONFIG_DIR
  * XDG defaults for data/config (~/.local/share/reconx, ~/.config/reconx)
  * application root: /opt/reconx (system install) or ~/ReconX (source checkout)
"""

from __future__ import annotations

import os
from pathlib import Path

APP_NAME = "reconx"


def app_root() -> Path:
    """Root of the installed application (holds backend/, frontend/, tools/)."""
    env = os.environ.get("RECONX_HOME")
    if env:
        return Path(env).expanduser().resolve()
    # package lives at <root>/backend/reconx
    return Path(__file__).resolve().parents[2]


def backend_dir() -> Path:
    return Path(__file__).resolve().parents[1]


def frontend_dist() -> Path:
    return app_root() / "frontend" / "dist"


def tools_dir() -> Path:
    return app_root() / "tools"


def data_dir() -> Path:
    env = os.environ.get("RECONX_DATA_DIR")
    if env:
        return Path(env).expanduser().resolve()
    xdg = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".local" / "share"
    return base / APP_NAME


def config_dir() -> Path:
    env = os.environ.get("RECONX_CONFIG_DIR")
    if env:
        return Path(env).expanduser().resolve()
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / APP_NAME


def config_file() -> Path:
    return config_dir() / "config.toml"


def db_path() -> Path:
    return data_dir() / "reconx.db"


def database_url() -> str:
    env = os.environ.get("RECONX_DATABASE_URL")
    if env:
        return env
    return f"sqlite:///{db_path()}"


def logs_dir() -> Path:
    return data_dir() / "logs"


def cache_dir() -> Path:
    return data_dir() / "cache"


def reports_dir() -> Path:
    return data_dir() / "reports"


def clients_dir() -> Path:
    return data_dir() / "clients"


def backups_dir() -> Path:
    return data_dir() / "backups"


def run_dir() -> Path:
    return data_dir() / "run"


def pid_file() -> Path:
    return run_dir() / "reconx.pid"


def lock_file() -> Path:
    return run_dir() / "reconx.lock"


def tools_manifest() -> Path:
    return tools_dir() / "manifest.json"


def ensure_data_dirs() -> None:
    """Create the mutable data directories and keep them owner-only (contains secrets/reports)."""
    for d in (data_dir(), logs_dir(), reports_dir(), backups_dir(), run_dir(), clients_dir()):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    # Config may hold future secrets; tighten an existing config directory too (never create it here).
    cfg = config_dir()
    if cfg.is_dir():
        try:
            os.chmod(cfg, 0o700)
        except OSError:
            pass
