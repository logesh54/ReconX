"""Alembic environment (programmatic or CLI).

The database URL comes from:
  1. programmatic caller: cfg.set_main_option("sqlalchemy.url", ...)
  2. environment: RECONX_DATABASE_URL
  3. paths.database_url() (~/.local/share/reconx/reconx.db)
"""

from __future__ import annotations

import os
import sys

from alembic import context
from sqlalchemy import create_engine, pool

# Make `reconx` importable when alembic runs from backend/
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from reconx.db.models import Base  # noqa: E402
from reconx.paths import database_url, ensure_data_dirs  # noqa: E402

config = context.config
target_metadata = Base.metadata


def _url() -> str:
    url = config.get_main_option("sqlalchemy.url")
    return url or database_url()


def run_migrations_offline() -> None:
    context.configure(
        url=_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        render_as_batch=True,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    url = _url()
    if url.startswith("sqlite"):
        ensure_data_dirs()
    connectable = create_engine(url, poolclass=pool.NullPool, future=True)
    try:
        with connectable.connect() as connection:
            context.configure(
                connection=connection,
                target_metadata=target_metadata,
                render_as_batch=True,
                compare_type=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
