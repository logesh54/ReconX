"""Logging configuration.

Files (under <data>/logs/):
  application.log  general app log
  backend.log      uvicorn stdout/stderr (redirected by the launcher)
  scan.log         per-module scan execution log
  error.log        ERROR and above
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from .paths import ensure_data_dirs, logs_dir

_FMT = "%(asctime)s %(levelname)s %(name)s %(message)s"
_handlers: list[logging.Handler] = []
_configured = False


def _rotating(path, level: int) -> RotatingFileHandler:
    h = RotatingFileHandler(path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    h.setLevel(level)
    h.setFormatter(logging.Formatter(_FMT))
    return h


def setup_logging(level: str = "INFO", *, console: bool = True, force: bool = False) -> None:
    """(Re)configure logging. Safe to call repeatedly (handlers are replaced)."""
    global _configured
    if _configured and not force:
        return
    ensure_data_dirs()
    logs = logs_dir()

    for h in list(_handlers):
        for name in ("", "reconx.scan"):
            logging.getLogger(name).removeHandler(h)
        try:
            h.close()
        except Exception:  # pragma: no cover - defensive
            pass
    _handlers.clear()

    root = logging.getLogger()
    root.setLevel(level)

    h_app = _rotating(logs / "application.log", getattr(logging, level, logging.INFO))
    h_err = _rotating(logs / "error.log", logging.ERROR)
    _handlers.extend([h_app, h_err])
    root.addHandler(h_app)
    root.addHandler(h_err)

    if console:
        h_con = logging.StreamHandler(sys.stderr)
        h_con.setLevel(getattr(logging, level, logging.INFO))
        h_con.setFormatter(logging.Formatter(_FMT))
        root.addHandler(h_con)
        _handlers.append(h_con)

    # Uvicorn access/error logs also land in application.log, less noisy on console
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.addHandler(h_app)
        lg.propagate = False

    # Dedicated scan log (also carries the scan_id / target / module fields in text)
    scan = logging.getLogger("reconx.scan")
    scan.setLevel(logging.INFO)
    scan.propagate = False
    h_scan = _rotating(logs / "scan.log", logging.INFO)
    scan.addHandler(h_scan)
    _handlers.append(h_scan)

    _configured = True
