"""Application configuration (config.toml + environment overrides)."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .paths import config_file

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@dataclass
class AppConfig:
    host: str = "127.0.0.1"
    port: int = 8000
    open_browser: bool = True
    log_level: str = "INFO"
    extra: dict = field(default_factory=dict)


def is_loopback_host(host: str) -> bool:
    return host.strip().lower() in LOOPBACK_HOSTS


def load_config(path: Path | None = None) -> AppConfig:
    """Load config.toml if present, then apply environment overrides.

    Missing or malformed values fall back to safe defaults (loopback only).
    """
    cfg = AppConfig()
    p = path or config_file()
    data: dict = {}
    if p.is_file():
        try:
            with p.open("rb") as fh:
                data = tomllib.load(fh)
        except (OSError, tomllib.TOMLDecodeError):
            data = {}

    server = data.get("server") or {}
    ui = data.get("ui") or {}
    logging_ = data.get("logging") or {}

    host = str(server.get("host", cfg.host)).strip() or cfg.host
    try:
        port = int(server.get("port", cfg.port))
    except (TypeError, ValueError):
        port = cfg.port
    if not (1 <= port <= 65535):
        port = cfg.port
    open_browser = bool(ui.get("open_browser", cfg.open_browser))
    log_level = str(logging_.get("level", cfg.log_level)).upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        log_level = "INFO"

    # Environment overrides (used by tests and advanced setups)
    host = os.environ.get("RECONX_HOST", host)
    if os.environ.get("RECONX_PORT"):
        try:
            p_env = int(os.environ["RECONX_PORT"])
            if 1 <= p_env <= 65535:
                port = p_env
        except ValueError:
            pass
    if os.environ.get("RECONX_OPEN_BROWSER") in {"0", "false", "no"}:
        open_browser = False
    if os.environ.get("RECONX_LOG_LEVEL"):
        log_level = os.environ["RECONX_LOG_LEVEL"].upper()

    return AppConfig(host=host, port=port, open_browser=open_browser,
                     log_level=log_level, extra=data)


DEFAULT_CONFIG_TOML = """\
# ReconX configuration
[server]
# Bind address. Keep 127.0.0.1 unless you really know what you are doing:
# the dashboard has no authentication and must never be exposed publicly.
host = "127.0.0.1"
port = 8000

[ui]
# Open the dashboard in the default browser after a successful health check.
open_browser = true

[logging]
level = "INFO"
"""
