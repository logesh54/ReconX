"""SQLite backup / restore / retention helpers.

Uses the sqlite3 online-backup API so a backup is consistent even while the
server is running (WAL mode).
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from ..paths import backups_dir, database_url, db_path


class BackupError(RuntimeError):
    pass


def _require_sqlite(url: str | None = None) -> Path:
    url = url or database_url()
    if not url.startswith("sqlite"):
        raise BackupError("Database backup/restore via the CLI is supported for SQLite only.")
    return db_path()


def _pattern_files() -> list[Path]:
    bdir = backups_dir()
    if not bdir.is_dir():
        return []
    return sorted(
        (p for p in bdir.iterdir() if p.is_file() and p.name.startswith("reconx-") and p.suffix == ".db"),
        key=lambda p: p.stat().st_mtime,
    )


def backup_database(label: str = "manual", keep: int | None = None, url: str | None = None) -> Path:
    """Write a consistent copy of the live database; prune old backups."""
    src_path = _require_sqlite(url)
    if not src_path.exists():
        raise BackupError(f"No database found at {src_path}")

    backups_dir().mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_label = "".join(c if (c.isalnum() or c in "-_") else "_" for c in label).strip("_") or "manual"
    dest = backups_dir() / f"reconx-{stamp}-{backup_label}.db"
    counter = 1
    while dest.exists():
        dest = backups_dir() / f"reconx-{stamp}-{backup_label}-{counter}.db"
        counter += 1

    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=15)
    try:
        dst = sqlite3.connect(str(dest))
        try:
            src.backup(dst)
            dst.commit()
            ok = dst.execute("PRAGMA integrity_check").fetchone()[0]
            if ok != "ok":
                raise BackupError(f"Backup integrity check failed: {ok}")
        finally:
            dst.close()
    finally:
        src.close()
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass

    if keep is None:
        try:
            from ..core.settings import get_setting

            keep = int(get_setting(None, "backup.retention"))
        except Exception:
            keep = 10
    _prune(keep)
    return dest


def _prune(keep: int) -> None:
    if keep <= 0:
        return
    files = _pattern_files()
    if len(files) > keep:
        for p in files[: len(files) - keep]:
            try:
                p.unlink()
            except OSError:  # pragma: no cover
                pass


def list_backups() -> list[dict]:
    out = []
    for p in reversed(_pattern_files()):
        st = p.stat()
        out.append({
            "name": p.name,
            "path": str(p),
            "size_bytes": st.st_size,
            "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
        })
    return out


def restore_database(source: str | Path, *, keep_current: bool = True, url: str | None = None) -> dict:
    """Restore a backup over the live DB. The current DB is backed up first."""
    target = _require_sqlite(url)
    src = Path(source).expanduser()
    if not src.is_file():
        raise BackupError(f"Backup file not found: {src}")

    # Validate the backup before touching the live database
    try:
        chk = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=10)
        try:
            ok = chk.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            chk.close()
    except sqlite3.DatabaseError as exc:
        raise BackupError(f"Not a valid SQLite database: {exc}") from exc
    if ok != "ok":
        raise BackupError(f"Backup integrity check failed: {ok}")

    safety = None
    if target.exists() and keep_current:
        safety = backup_database(label="pre-restore")

    target.parent.mkdir(parents=True, exist_ok=True)
    # tmp copy in the same dir then atomic replace
    tmp = target.with_suffix(".restoring")
    shutil.copy2(src, tmp)
    os.chmod(tmp, 0o600)
    # Remove WAL/SHM sidecars so they cannot be replayed against the restored DB
    for suffix in ("-wal", "-shm"):
        side = Path(str(target) + suffix)
        if side.exists():
            side.unlink()
    os.replace(tmp, target)
    time.sleep(0.05)
    return {"restored": str(src), "target": str(target), "safety_backup": str(safety) if safety else None}
