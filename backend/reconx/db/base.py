"""Database engine/session helpers."""

from __future__ import annotations

import os
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker

from ..paths import data_dir, database_url, ensure_data_dirs


def _sqlite_pragmas(dbapi_conn, _record) -> None:  # pragma: no cover - exercised indirectly
    # NOTE: journal_mode=WAL is set once per database in make_engine(); issuing it
    # on every new connection can block on the write lock behind other sessions.
    cur = dbapi_conn.cursor()
    cur.execute("PRAGMA foreign_keys=ON")
    cur.execute("PRAGMA busy_timeout=5000")
    cur.execute("PRAGMA synchronous=NORMAL")
    cur.close()


def _sqlite_path(url: str) -> Path | None:
    if url.startswith("sqlite:///") and ":memory:" not in url:
        raw = url[len("sqlite:///"):]
        return Path(raw.split("?", 1)[0])
    return None


def _harden_sqlite_files(url: str) -> None:
    """Keep the database (which may hold API tokens) owner-readable only."""
    path = _sqlite_path(url)
    if path is None:
        return
    for suffix in ("", "-wal", "-shm"):
        target = Path(str(path) + suffix)
        try:
            if target.exists():
                os.chmod(target, 0o600)
        except OSError:
            pass


def make_engine(url: str | None = None) -> Engine:
    url = url or database_url()
    kwargs: dict = {"future": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
    engine = create_engine(url, **kwargs)
    if url.startswith("sqlite"):
        event.listen(engine, "connect", _sqlite_pragmas)
        if ":memory:" not in url:
            with engine.connect() as conn:
                conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            _harden_sqlite_files(url)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def prepare_sqlite_dir(url: str | None = None) -> None:
    """Make sure the directory for a sqlite database exists."""
    url = url or database_url()
    if url.startswith("sqlite:///") and ":memory:" not in url:
        ensure_data_dirs()
        data_dir().mkdir(parents=True, exist_ok=True)
