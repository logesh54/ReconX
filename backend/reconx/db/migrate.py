"""Migration helpers (Alembic) with automatic pre-migration backup."""

from __future__ import annotations

import logging
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

from ..paths import backend_dir, database_url, db_path, ensure_data_dirs

log = logging.getLogger(__name__)


class MigrationError(RuntimeError):
    pass


def _migrations_dir() -> Path:
    # <root>/backend/reconx/db/migrate.py -> <root>/backend/migrations
    return backend_dir() / "migrations"


def alembic_config(url: str | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(_migrations_dir()))
    cfg.set_main_option("sqlalchemy.url", url or database_url())
    cfg.set_main_option("render_as_batch", "true")
    return cfg


def _is_sqlite_url(url: str) -> bool:
    return url.startswith("sqlite")


def current_revision(url: str | None = None) -> str | None:
    """Return the applied Alembic revision, or None for a fresh database."""
    from .. import config as _cfg  # noqa: F401  (keeps import graph simple)

    url = url or database_url()
    if url.startswith("sqlite:///") and ":memory:" not in url and not db_path().exists():
        return None
    engine = create_engine(url, future=True)
    try:
        insp = inspect(engine)
        if "alembic_version" not in insp.get_table_names():
            return None
        with engine.connect() as conn:
            row = conn.execute(text("SELECT version_num FROM alembic_version")).first()
            return row[0] if row else None
    except Exception:  # pragma: no cover - defensive
        return None
    finally:
        engine.dispose()


def head_revision() -> str | None:
    from alembic.script import ScriptDirectory

    cfg = alembic_config()
    script = ScriptDirectory.from_config(cfg)
    return script.get_current_head()


def upgrade(url: str | None = None, *, auto_backup: bool = True, force_backup: bool = False) -> dict:
    """Run `alembic upgrade head`.

    If the database already exists and is behind head, a backup is written to
    <data>/backups/ before anything changes. `force_backup=True` (used by
    `reconx db migrate`) backs up whenever the database file exists.
    """
    url = url or database_url()
    ensure_data_dirs()

    before = current_revision(url)
    head = head_revision()
    backup_path = None

    sqlite_file = _is_sqlite_url(url)
    db_existed = db_path().exists() if sqlite_file and ":memory:" not in url else True

    if auto_backup and db_existed:
        needs_backup = force_backup or (before is not None and before != head)
        if needs_backup:
            from .backup import backup_database

            try:
                backup_path = backup_database(label="pre-migrate")
                log.info("Pre-migration backup written: %s", backup_path)
            except Exception as exc:  # pragma: no cover - disk/permission issues
                raise MigrationError(f"Pre-migration backup failed, aborting: {exc}") from exc

    cfg = alembic_config(url)
    try:
        command.upgrade(cfg, "head")
    except Exception as exc:
        raise MigrationError(str(exc)) from exc

    after = current_revision(url)
    return {"from": before, "to": after, "head": head, "backup": str(backup_path) if backup_path else None}


def schema_report(url: str | None = None) -> dict:
    """Return applied revision + table list for diagnostics."""
    url = url or database_url()
    engine = create_engine(url, future=True)
    try:
        tables = sorted(inspect(engine).get_table_names())
        return {"revision": current_revision(url), "head": head_revision(), "tables": tables}
    finally:
        engine.dispose()
