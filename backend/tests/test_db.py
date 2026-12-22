"""Database: schema migration, backup, restore, retention, audit trail."""

from __future__ import annotations

import sqlite3

import pytest
from sqlalchemy import select, text

from reconx.db.backup import BackupError, backup_database, list_backups, restore_database
from reconx.db.migrate import MigrationError, current_revision, head_revision, schema_report, upgrade
from reconx.db.models import ALL_TABLES, AuditLog, Scan, Target
from reconx.paths import backups_dir, db_path


def test_head_revision_is_0003():
    assert head_revision() == "0003"


def test_fresh_migration_creates_all_tables(app_env):
    assert current_revision() is None
    assert db_path().exists() is False
    res = upgrade()
    assert res["from"] is None
    assert res["to"] == "0003"
    assert res["head"] == "0003"
    assert res["backup"] is None  # nothing existed before, nothing to back up
    assert db_path().exists()

    rep = schema_report()
    assert rep["revision"] == "0003"
    for table in ALL_TABLES:
        assert table in rep["tables"], f"missing table {table}"
    assert "alembic_version" in rep["tables"]
    assert len(ALL_TABLES) == 30


def test_migration_is_idempotent(app_env):
    upgrade()
    res = upgrade()
    assert res["from"] == "0003" and res["to"] == "0003"
    assert res["backup"] is None  # already at head -> no backup needed


def test_migrate_force_backup_creates_backup(app_env):
    upgrade()
    res = upgrade(force_backup=True)
    assert res["backup"] is not None
    assert backups_dir().is_dir()
    assert list(backups_dir().glob("reconx-*-pre-migrate.db"))


def test_backup_and_list(app_env):
    upgrade()
    dest = backup_database(label="unit test")
    assert dest.is_file()
    assert dest.name.endswith("-unit_test.db")
    # integrity check via sqlite3
    con = sqlite3.connect(dest)
    try:
        assert con.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0003"
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert set(ALL_TABLES) <= tables
    finally:
        con.close()
    listed = list_backups()
    assert listed and listed[0]["name"] == dest.name
    assert listed[0]["size_bytes"] > 0


def test_backup_requires_existing_database(app_env):
    with pytest.raises(BackupError):
        backup_database()


def test_backup_retention_prunes_old_files(app_env):
    upgrade()
    first = backup_database(label="keep", keep=2)
    second = backup_database(label="keep", keep=2)
    third = backup_database(label="keep", keep=2)
    names = {b["name"] for b in list_backups()}
    assert first.name not in names
    assert second.name in names and third.name in names
    assert len(names) == 2


def test_same_second_backups_get_unique_names(app_env):
    upgrade()
    a = backup_database(label="dup", keep=10)
    b = backup_database(label="dup", keep=10)
    assert a.name != b.name
    assert a.is_file() and b.is_file()


def _insert_audit_row(action: str = "test.event") -> int:
    from reconx.db.base import make_engine, make_session_factory

    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            row = AuditLog(actor="test", action=action)
            db.add(row)
            db.commit()
            return row.id
    finally:
        engine.dispose()


def test_restore_rolls_back_to_backup_and_keeps_safety_copy(app_env):
    upgrade()
    snap = backup_database(label="snap")
    assert _insert_audit_row("after.snapshot") > 0

    from reconx.db.base import make_engine, make_session_factory

    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            assert db.scalar(select(AuditLog).where(AuditLog.action == "after.snapshot"))
    finally:
        engine.dispose()

    res = restore_database(snap)
    assert res["safety_backup"] and list(backups_dir().glob("reconx-*-pre-restore.db"))

    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            assert db.scalar(select(AuditLog).where(AuditLog.action == "after.snapshot")) is None
            assert db.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0003"
    finally:
        engine.dispose()


def test_restore_rejects_missing_or_invalid_file(app_env):
    upgrade()
    with pytest.raises(BackupError):
        restore_database("/nonexistent/backup.db")
    junk = app_env["tmp"] / "junk.db"
    junk.write_text("this is not a sqlite database")
    with pytest.raises(BackupError):
        restore_database(junk)
    # live DB untouched
    assert current_revision() == "0003"


def test_models_can_store_scan_rows(app_env):
    upgrade()
    from reconx.db.base import make_engine, make_session_factory

    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            from reconx.db.models import Client, Project, User
            user = db.scalar(select(User).where(User.username == "legacy-import"))
            client = db.scalar(select(Client).where(Client.slug == "legacy-unassigned"))
            project = db.scalar(select(Project).where(Project.slug == "legacy-unassigned"))
            assert user and client and project
            t = Target(kind="domain", value="example.com", client_id=client.id,
                       project_id=project.id)
            db.add(t)
            db.flush()
            s = Scan(target_id=t.id, target_value="example.com", target_kind="domain",
                     profile="quick_recon", mode="passive", status="queued",
                     client_id=client.id, project_id=project.id,
                     created_by_user_id=user.id)
            db.add(s)
            db.commit()
            assert s.id is not None and s.created_at is not None
            # deleting the scan cascades to nothing else here, but FK enforcement is on
            db.execute(text("PRAGMA foreign_keys=ON"))
            with pytest.raises(Exception):
                db.execute(text("INSERT INTO scans (target_id, target_value, target_kind, profile, mode, status, authorized, requested_by, cancel_requested) VALUES (999999, 'x', 'domain', 'p', 'passive', 'queued', 0, 'web', 0)"))
                db.commit()
            db.rollback()
    finally:
        engine.dispose()
