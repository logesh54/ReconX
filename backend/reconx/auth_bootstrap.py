"""Interactive bootstrap and CLI session commands (run inside the backend venv).

`reconx auth init --username <admin>` is the ONLY way to create the first
Super Admin. Passwords are read with getpass, never from argv/env/history.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from .core.auth import PasswordPolicyError, create_user, record_audit, validate_password
from .db.base import make_engine, make_session_factory
from .db.migrate import upgrade
from .paths import ensure_data_dirs, database_url


def _session_path() -> Path:
    from .paths import config_file
    return config_file().parent / "cli-session.json"


def cmd_init(args: argparse.Namespace) -> int:
    ensure_data_dirs()
    try:
        upgrade(auto_backup=True)
    except Exception as exc:
        print(f"Database migration failed: {exc}", file=sys.stderr)
        return 1
    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            p1 = getpass.getpass("Password for new Super Admin: ")
            p2 = getpass.getpass("Confirm password: ")
            if p1 != p2:
                print("Passwords do not match.", file=sys.stderr)
                return 2
            try:
                validate_password(p1)
                user = create_user(db, username=args.username, password=p1,
                                   display_name=args.username, is_super_admin=True)
            except (PasswordPolicyError, ValueError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            record_audit(db, "auth.bootstrap", actor=args.username, user_id=user.id,
                         object_type="user", object_id=str(user.id),
                         detail={"username": user.username, "role": "super_admin"})
            db.commit()
            print(f"Super Admin '{user.username}' created (id={user.id}).")
            print("Login at the ReconX dashboard; create clients/projects in the workspace admin panel.")
    finally:
        engine.dispose()
    return 0


def cmd_logout(_args: argparse.Namespace) -> int:
    p = _session_path()
    try:
        p.unlink()
        print("CLI session removed.")
    except FileNotFoundError:
        print("No CLI session stored.")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    import urllib.error
    import urllib.request
    from .config import load_config

    cfg = load_config()
    port = cfg.port
    try:
        from .cli.launcher import _read_state
        state, status = _read_state()
        if status == "ours" and state:
            port = int(state["port"])
    except Exception:
        pass
    base = f"http://{cfg.host}:{port}"
    cookie_jar = urllib.request.HTTPCookieProcessor()
    opener = urllib.request.build_opener(cookie_jar)
    try:
        with opener.open(f"{base}/api/auth/status", timeout=5) as resp:
            st = json.loads(resp.read().decode())
        csrf0 = st.get("csrf_token")
        password = getpass.getpass(f"Password for {args.username}: ")
        body = json.dumps({"username": args.username, "password": password}).encode()
        req = urllib.request.Request(
            f"{base}/api/auth/login", data=body, method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json",
                     "X-CSRF-Token": csrf0 or ""},
        )
        with opener.open(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        print(f"Login failed (HTTP {exc.code}).", file=sys.stderr)
        return 1
    except (urllib.error.URLError, OSError) as exc:
        print(f"Cannot reach ReconX backend at {base}: {exc}", file=sys.stderr)
        return 1
    cookies = {c.name: c.value for c in cookie_jar.cookiejar}
    sess = cookies.get("reconx_session")
    if not sess or not data.get("csrf_token"):
        print("Login failed: no session issued.", file=sys.stderr)
        return 1
    ws = data.get("workspaces", {}).get("clients", [])
    client_id = project_id = None
    if ws:
        client_id = ws[0]["client_id"]
        if ws[0].get("projects"):
            project_id = ws[0]["projects"][0]["project_id"]
    if args.client_id is not None:
        client_id = args.client_id
    if args.project_id is not None:
        project_id = args.project_id
    p = _session_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"session": sess, "csrf_token": data["csrf_token"],
                             "username": args.username, "client_id": client_id,
                             "project_id": project_id}))
    try:
        p.chmod(0o600)
    except OSError:
        pass
    print(f"Logged in as {data['user']['username']}. CLI session stored (mode 600): {p}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="reconx-auth")
    sub = p.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init")
    i.add_argument("--username", required=True)
    i.set_defaults(func=cmd_init)
    lo = sub.add_parser("login")
    lo.add_argument("--username", required=True)
    lo.add_argument("--client-id", type=int, default=None)
    lo.add_argument("--project-id", type=int, default=None)
    lo.set_defaults(func=cmd_login)
    q = sub.add_parser("logout")
    q.set_defaults(func=cmd_logout)
    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
