"""Database maintenance CLI: `python -m reconx.db.cli <migrate|backup|backups|restore|status>`.

Invoked by the launcher through the application virtualenv (needs Alembic).
"""

from __future__ import annotations

import argparse
import json
import sys

from ..paths import backups_dir, data_dir, db_path, ensure_data_dirs
from .backup import BackupError, backup_database, list_backups, restore_database
from .migrate import MigrationError, schema_report, upgrade


def _audit(action: str, detail: dict) -> None:
    try:
        from ..core.audit import audit
        from .base import make_engine, make_session_factory

        engine = make_engine()
        try:
            sf = make_session_factory(engine)
            with sf() as db:
                audit(db, action, actor="cli", object_type="database", detail=detail)
                db.commit()
        finally:
            engine.dispose()
    except Exception:  # audit must never break maintenance
        pass


def cmd_migrate(args: argparse.Namespace) -> int:
    ensure_data_dirs()
    try:
        res = upgrade(auto_backup=not args.no_backup, force_backup=not args.no_backup)
    except MigrationError as exc:
        print(f"Migration failed: {exc}", file=sys.stderr)
        return 1
    _audit("db.migrate", {"from": res["from"], "to": res["to"], "backup": res["backup"]})
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"Database migrated: {res['from'] or '(new)'} -> {res['to']} "
            f"(head {res['head']})" + (f"; backup: {res['backup']}" if res["backup"] else "")
        )
    return 0


def cmd_backup(args: argparse.Namespace) -> int:
    ensure_data_dirs()
    try:
        dest = backup_database(label=args.label)
    except (BackupError, ValueError) as exc:
        print(f"Backup failed: {exc}", file=sys.stderr)
        return 1
    _audit("db.backup", {"file": str(dest), "label": args.label})
    if args.json:
        print(json.dumps({"backup": str(dest)}, indent=2))
    else:
        print(f"Backup written: {dest}")
    return 0


def cmd_backups(args: argparse.Namespace) -> int:
    items = list_backups()
    if args.json:
        print(json.dumps(items, indent=2))
        return 0
    if not items:
        print(f"No backups yet. Backup directory: {backups_dir()}")
        return 0
    print(f"{'CREATED':<26} {'SIZE':>10}  FILE")
    for b in items:
        print(f"{b['created_at']:<26} {b['size_bytes']:>10}  {b['path']}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    try:
        res = restore_database(args.file)
    except BackupError as exc:
        print(f"Restore failed: {exc}", file=sys.stderr)
        return 1
    _audit("db.restore", {"source": res["restored"], "safety_backup": res["safety_backup"]})
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"Restored {res['restored']} -> {res['target']}")
        if res["safety_backup"]:
            print(f"Previous database saved as: {res['safety_backup']}")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .models import ALL_TABLES

    rep = schema_report()
    tables = rep["tables"]
    missing = [t for t in ALL_TABLES if t not in tables]
    up_to_date = rep["revision"] is not None and rep["revision"] == rep["head"]
    exists = db_path().exists()
    if args.json:
        print(json.dumps({
            "database": str(db_path()), "exists": exists, "revision": rep["revision"],
            "head": rep["head"], "up_to_date": up_to_date,
            "table_count": len(tables), "missing_tables": missing,
            "data_dir": str(data_dir()),
        }, indent=2))
        return 0
    print(f"Database:  {db_path()} ({'exists' if exists else 'missing'})")
    print(f"Data dir:  {data_dir()}")
    print(f"Revision:  {rep['revision'] or '(none)'}  (head {rep['head']})"
          f"  {'- up to date' if up_to_date else '- migration required'}")
    print(f"Tables:    {len(tables)} ({len(ALL_TABLES) - len(missing)}/{len(ALL_TABLES)} expected)")
    if missing:
        print(f"Missing:   {', '.join(missing)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="reconx-db", description="ReconX database maintenance")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("migrate")
    p.add_argument("--no-backup", action="store_true")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_migrate)

    p = sub.add_parser("backup")
    p.add_argument("--label", default="manual")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("backups")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_backups)

    p = sub.add_parser("restore")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_status)

    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        # stdout closed early (e.g. piped to `head`)
        import os

        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        raise SystemExit(0) from None
