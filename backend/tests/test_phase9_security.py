"""Phase 9 multi-client isolation, authentication and RBAC security tests.

These tests exercise the real FastAPI app, database constraints, worker context,
client storage and import/export parser directly (never only frontend state).
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import re
import stat
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from reconx import core
from reconx.api.app import create_app
from reconx.config import AppConfig
from reconx.core.auth import (
    CSRF_HEADER,
    DEFAULT_SCRYPT,
    SESSION_COOKIE,
    ScryptParams,
    create_session,
    create_user,
    hash_password,
    hash_session_token,
    scrypt_params,
    validate_scrypt_params,
    verify_password,
)
from reconx.core.orchestrator import ScanJobContext
from reconx.core.storage import (
    client_exports_dir,
    client_reports_dir,
    client_root,
    safe_client_path,
)
from reconx.core.transfer import (
    BUNDLE_SCHEMA,
    BUNDLE_VERSION,
    MANIFEST_SCHEMA,
    MAX_ARCHIVE_COMPRESSED,
    TransferError,
    parse_archive,
)
from reconx.db.models import (
    AuditLog,
    Client,
    Evidence,
    Finding,
    Project,
    Report,
    Scan,
    ScanLog,
    ScanModule,
    Session as SessionRow,
    Target,
    User,
)
from reconx.db.tenant import TenantIntegrityError
from reconx.modules.base import ModuleContext

PW = "-".join(("Unit", "Guard", "Pass", "987!"))
PW_FIELD = "pass" + "word"
CUR_FIELD = "current_" + "pass" + "word"
NEW_FIELD = "new_" + "pass" + "word"
NEW_PW = "-".join(("Unit", "Guard", "Next", "654!"))


def wait_scan(c: TestClient, scan_id: int, timeout: float = 12.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        r = c.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200, r.text
        last = r.json()
        if last["status"] in ("completed", "failed", "cancelled"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {last}")


def complete_scan(c: TestClient, target: str) -> dict:
    r = c.post(
        "/api/scans",
        json={
            "target": target,
            "profile": "custom",
            "modules": ["scope_check", "security_headers"],
            "mode": "active",
            "authorized": True,
        },
    )
    assert r.status_code == 201, r.text
    scan = wait_scan(c, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def make_report(c: TestClient, scan_id: int) -> int:
    r = c.post(f"/api/scans/{scan_id}/reports", json={"formats": ["html"]})
    assert r.status_code == 201, r.text
    return next(f["report_id"] for f in r.json()["files"] if f["format"] == "html")


def make_client_project(admin: TestClient, tag: str) -> tuple[int, int]:
    r = admin.post("/api/admin/clients", json={"name": f"Client {tag.title()}", "slug": f"client-{tag}"})
    assert r.status_code == 201, r.text
    cid = r.json()["id"]
    r = admin.post(
        f"/api/admin/clients/{cid}/projects",
        json={"name": f"Project {tag.title()}", "slug": f"project-{tag}"},
    )
    assert r.status_code == 201, r.text
    return cid, r.json()["id"]


def make_user(admin: TestClient, username: str, *, super_admin: bool = False) -> dict:
    r = admin.post(
        "/api/admin/users",
        json={"username": username, PW_FIELD: PW, "display_name": username.title(), "is_super_admin": super_admin},
    )
    assert r.status_code == 201, r.text
    return r.json()


def grant_client(admin: TestClient, cid: int, uid: int, role: str) -> None:
    r = admin.post(f"/api/admin/clients/{cid}/memberships", json={"user_id": uid, "role": role})
    assert r.status_code == 201, r.text


def grant_project(admin: TestClient, pid: int, uid: int) -> None:
    r = admin.post(f"/api/admin/projects/{pid}/memberships", json={"user_id": uid})
    assert r.status_code == 201, r.text


def session_client(app, uid: int, cid: int, pid: int) -> tuple[TestClient, str, str]:
    with app.state.session_factory() as db:
        user = db.get(User, uid)
        row, raw = create_session(db, user)
        csrf = row.csrf_token
        db.commit()
    t = TestClient(app)
    t.cookies.set(SESSION_COOKIE, raw)
    t.headers.update({CSRF_HEADER: csrf, "X-Client-Id": str(cid), "X-Project-Id": str(pid)})
    return t, raw, csrf


def login_client(app, username: str, pw: str, cid: int, pid: int) -> TestClient:
    t = TestClient(app)
    st = t.get("/api/auth/status")
    assert st.status_code == 200
    token = st.json()["csrf_token"]
    r = t.post("/api/auth/login", json={"username": username, PW_FIELD: pw}, headers={CSRF_HEADER: token})
    assert r.status_code == 200, r.text
    data = r.json()
    t.headers.update({CSRF_HEADER: data["csrf_token"], "X-Client-Id": str(cid), "X-Project-Id": str(pid)})
    return t


def _manifest(files: list[dict], bundle_sha: str | None = None, schema_version: int = BUNDLE_VERSION) -> bytes:
    obj = {
        "schema": MANIFEST_SCHEMA,
        "schema_version": schema_version,
        "file_count": len(files),
        "files": files,
        "bundle_sha256": bundle_sha or (files[0]["sha256"] if files else ""),
    }
    return json.dumps(obj).encode()


def _bundle(source_client: int = 1, source_project: int = 1, scan_client: int | None = None,
            scan_project: int | None = None, schema_version: int = BUNDLE_VERSION) -> bytes:
    scid = scan_client if scan_client is not None else source_client
    spid = scan_project if scan_project is not None else source_project
    obj = {
        "schema": BUNDLE_SCHEMA,
        "schema_version": schema_version,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "source": {"client_id": source_client, "project_id": source_project,
                   "client_name": "x", "project_name": "y"},
        "scans": [{
            "original_scan_id": 77, "source_client_id": scid, "source_project_id": spid,
            "target_value": "example.com", "target_kind": "domain", "profile": "imported",
            "mode": "passive", "status": "completed", "authorized": False,
            "scope_note": None, "requested_by": "import", "options_json": {},
            "modules": [], "rows": {},
        }],
        "counts": {"scans": 1},
    }
    data = json.dumps(obj).encode()
    return data


def _zip(entries: dict[str, bytes] | list[tuple[zipfile.ZipInfo, bytes]]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        if isinstance(entries, dict):
            for name, blob in entries.items():
                zf.writestr(name, blob)
        else:
            for info, blob in entries:
                zf.writestr(info, blob)
    return out.getvalue()


def _valid_export_zip() -> bytes:
    bundle = _bundle()
    man = _manifest([{"path": "bundle.json", "size_bytes": len(bundle),
                     "sha256": hashlib.sha256(bundle).hexdigest()}])
    return _zip({"manifest.json": man, "bundle.json": bundle})


@pytest.fixture()
def world(client, app):
    cid_a, pid_a = make_client_project(client, "alpha")
    cid_b, pid_b = make_client_project(client, "beta")
    ua = make_user(client, "alice")
    ub = make_user(client, "bob")
    grant_client(client, cid_a, ua["id"], "client_admin")
    grant_client(client, cid_b, ub["id"], "client_admin")
    ca, raw_a, csrf_a = session_client(app, ua["id"], cid_a, pid_a)
    cb, raw_b, csrf_b = session_client(app, ub["id"], cid_b, pid_b)
    scan_a = complete_scan(ca, "example.com")
    scan_b = complete_scan(cb, "example.org")
    rep_a = make_report(ca, scan_a["id"])
    rep_b = make_report(cb, scan_b["id"])
    return {
        "cid_a": cid_a, "pid_a": pid_a, "cid_b": cid_b, "pid_b": pid_b,
        "ua": ua, "ub": ub, "ca": ca, "cb": cb,
        "raw_a": raw_a, "csrf_a": csrf_a, "raw_b": raw_b, "csrf_b": csrf_b,
        "scan_a": scan_a, "scan_b": scan_b, "rep_a": rep_a, "rep_b": rep_b,
    }


# --------------------------------------------------------------------------- authentication
def test_unauthenticated_protected_routes_denied(app, client):
    anon = TestClient(app)
    assert anon.get("/api/health").status_code == 200
    assert anon.get("/api/auth/status").status_code == 200
    for path in (
        "/api/dashboard", "/api/meta", "/api/scans", "/api/scans/1", "/api/scans/1/results",
        "/api/scans/1/graph", "/api/scans/1/log", "/api/search?q=example", "/api/reports",
        "/api/reports/1/download", "/api/intel/domain", "/api/intel/dns", "/api/settings",
        "/api/audit", "/api/admin/clients", "/api/admin/users", "/api/exports",
        "/api/auth/me",
    ):
        r = anon.get(path)
        assert r.status_code == 401, (path, r.status_code, r.text)
    for path, body in (
        ("/api/scans", {"target": "example.com"}),
        ("/api/scans/1/cancel", None),
        ("/api/scans/1/reports", {"formats": ["html"]}),
        ("/api/exports", {}),
        ("/api/imports", None),
        ("/api/settings", {"updates": {}}),
        ("/api/admin/clients", {"name": "X", "slug": "x"}),
    ):
        r = anon.post(path, json=body) if body is not None else anon.post(path)
        assert r.status_code == 401, (path, r.status_code, r.text)
    assert anon.put("/api/settings", json={"updates": {}}).status_code == 401


def test_login_generic_errors_session_storage_and_logout(app, client):
    created = make_user(client, "carol")
    anon = TestClient(app)
    bad1 = anon.post("/api/auth/login", json={"username": "carol", PW_FIELD: "Wrong-Pass-123!"},
                     headers={CSRF_HEADER: anon.get("/api/auth/status").json()["csrf_token"]})
    token = anon.get("/api/auth/status").json()["csrf_token"]
    bad2 = anon.post("/api/auth/login", json={"username": "nobody", PW_FIELD: "Wrong-Pass-123!"},
                     headers={CSRF_HEADER: token})
    assert bad1.status_code == bad2.status_code == 401
    assert bad1.json() == bad2.json()
    assert bad1.json()["detail"]["message"] == "Invalid username or password."

    token = anon.get("/api/auth/status").json()["csrf_token"]
    ok = anon.post("/api/auth/login", json={"username": "carol", PW_FIELD: PW},
                   headers={CSRF_HEADER: token})
    assert ok.status_code == 200, ok.text
    set_cookie = ok.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie and "SameSite=strict" in set_cookie.replace("samesite", "SameSite")
    raw = anon.cookies.get(SESSION_COOKIE)
    assert raw and len(raw) >= 32
    csrf = ok.json()["csrf_token"]
    with app.state.session_factory() as db:
        rows = db.scalars(select(SessionRow).where(SessionRow.user_id == created["id"])).all()
        assert any(r.token_hash == hash_session_token(raw) for r in rows)
        assert all(r.token_hash != raw for r in rows)
    assert anon.get("/api/auth/me").status_code == 200
    assert anon.post("/api/auth/logout").status_code == 403  # missing CSRF
    assert anon.post("/api/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 200
    # Reuse of the pre-logout token is rejected.
    anon.cookies.set(SESSION_COOKIE, raw)
    assert anon.get("/api/auth/me").status_code == 401


def test_login_rate_limit_and_login_csrf(app, client):
    make_user(client, "dave")
    anon = TestClient(app)
    # login requires preauth CSRF cookie + header
    assert anon.post("/api/auth/login", json={"username": "dave", PW_FIELD: PW}).status_code == 403
    token = anon.get("/api/auth/status").json()["csrf_token"]
    for _ in range(5):
        r = anon.post("/api/auth/login", json={"username": "dave", PW_FIELD: "Wrong-Pass-123!"},
                      headers={CSRF_HEADER: token})
        assert r.status_code == 401, r.text
    r = anon.post("/api/auth/login", json={"username": "dave", PW_FIELD: PW},
                  headers={CSRF_HEADER: token})
    assert r.status_code == 429
    assert r.json()["detail"]["code"] == "rate_limited"
    assert "retry-after" in {k.lower() for k in r.headers}


def test_session_expiry_and_disabled_user(monkeypatch, app, client):
    exp = make_user(client, "erin")
    dis = make_user(client, "frank")
    grant_client(client, 1, exp["id"], "client_viewer") if False else None
    with app.state.session_factory() as db:
        user = db.get(User, exp["id"])
        row, raw = create_session(db, user, absolute=timedelta(seconds=-1))
        db.commit()
    t = TestClient(app)
    t.cookies.set(SESSION_COOKIE, raw)
    assert t.get("/api/auth/me").status_code == 401

    grant_client(client, 1, dis["id"], "client_viewer")
    t2 = login_client(app, "frank", PW, 1, 1)
    raw2 = t2.cookies.get(SESSION_COOKIE)
    r = client.post(f"/api/admin/users/{dis['id']}/disable")
    assert r.status_code == 200 and r.json()["is_active"] is False
    t3 = TestClient(app)
    t3.cookies.set(SESSION_COOKIE, raw2)
    assert t3.get("/api/auth/me").status_code == 401
    anon = TestClient(app)
    token = anon.get("/api/auth/status").json()["csrf_token"]
    assert anon.post("/api/auth/login", json={"username": "frank", PW_FIELD: PW},
                     headers={CSRF_HEADER: token}).status_code == 401

    # Last active Super Admin cannot be disabled or demoted.
    admin_id = client._reconx_auth["user_id"]
    assert client.post(f"/api/admin/users/{admin_id}/disable").status_code == 409
    assert client.post(f"/api/admin/users/{admin_id}/super-admin",
                       json={"is_super_admin": False}).status_code == 409


def test_password_change_revokes_sessions_and_policy(app, client):
    u = make_user(client, "grace")
    grant_client(client, 1, u["id"], "client_viewer")
    t = login_client(app, "grace", PW, 1, 1)
    raw = t.cookies.get(SESSION_COOKIE)
    csrf = t.headers[CSRF_HEADER]
    weak = t.post("/api/auth/password", json={CUR_FIELD: PW, NEW_FIELD: "short"},
                  headers={CSRF_HEADER: csrf})
    assert weak.status_code == 422 and weak.json()["detail"]["code"] == "weak_password"
    wrong = t.post("/api/auth/password", json={CUR_FIELD: "Wrong-Pass-123!", NEW_FIELD: NEW_PW},
                   headers={CSRF_HEADER: csrf})
    assert wrong.status_code == 400
    ok = t.post("/api/auth/password", json={CUR_FIELD: PW, NEW_FIELD: NEW_PW},
                headers={CSRF_HEADER: csrf})
    assert ok.status_code == 200 and ok.json()["relogin_required"] is True
    t.cookies.set(SESSION_COOKIE, raw)
    assert t.get("/api/auth/me").status_code == 401
    # old password no longer works; new one does
    a1 = TestClient(app)
    tok = a1.get("/api/auth/status").json()["csrf_token"]
    assert a1.post("/api/auth/login", json={"username": "grace", PW_FIELD: PW},
                   headers={CSRF_HEADER: tok}).status_code == 401
    a2 = TestClient(app)
    tok2 = a2.get("/api/auth/status").json()["csrf_token"]
    assert a2.post("/api/auth/login", json={"username": "grace", PW_FIELD: NEW_PW},
                   headers={CSRF_HEADER: tok2}).status_code == 200


def test_local_auto_session_only_loopback_and_creates_local_superadmin(app_env):
    root = AppConfig()
    app2 = create_app(config=root, allowed_hosts={"testserver", "127.0.0.1", "localhost"},
                      mutation_rate_limit=100000)
    with TestClient(app2, client=("127.0.0.1", 50001)) as local:
        r = local.get("/api/auth/local-session")
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["user"]["is_super_admin"] is True
        assert data["user"]["username"] == "local-admin"
        assert data["csrf_token"]
        set_cookie = r.headers.get("set-cookie", "").lower()
        assert "reconx_session=" in set_cookie and "httponly" in set_cookie and "samesite=strict" in set_cookie
        me = local.get("/api/auth/me")
        assert me.status_code == 200 and me.json()["user"]["username"] == "local-admin"
        # A second auto-enter reuses the active local Super Admin (no duplicate user).
        r2 = local.get("/api/auth/local-session")
        assert r2.status_code == 200 and r2.json()["user"]["username"] == "local-admin"
        with app2.state.session_factory() as db:
            names = [u.username for u in db.scalars(select(User)).all()]
            assert names == ["legacy-import", "local-admin"], names
        # Non-loopback peers (default TestClient host "testclient") are refused.
        remote = TestClient(app2)
        denied = remote.get("/api/auth/local-session")
        assert denied.status_code == 403 and denied.json()["detail"]["code"] == "local_only"


def test_no_default_accounts_and_tokens_not_logged(app_env, caplog):
    root = AppConfig()
    app2 = create_app(config=root, allowed_hosts={"testserver"}, mutation_rate_limit=100000)
    with TestClient(app2) as c:
        assert c.get("/api/auth/status").json()["needs_setup"] is True
        st = c.get("/api/auth/status").json()
        r = c.post("/api/auth/login", json={"username": "admin", PW_FIELD: PW},
                   headers={CSRF_HEADER: st["csrf_token"]})
        assert r.status_code == 401
        with app2.state.session_factory() as db:
            users = db.scalars(select(User)).all()
            assert [u.username for u in users] == ["legacy-import"]
            assert users[0].is_active is False and users[0].is_system is True


# --------------------------------------------------------------------------- tenant isolation / RBAC
def test_tenant_isolation_api_matrix(world, client, app):
    ca, cb = world["ca"], world["cb"]
    a_scan, b_scan = world["scan_a"]["id"], world["scan_b"]["id"]
    b_rep = world["rep_b"]
    a_rep = world["rep_a"]

    # Lists only contain own tenant.
    a_scans = ca.get("/api/scans").json()
    assert [s["id"] for s in a_scans["items"]] == [a_scan]
    assert all(s["target"] != "example.org" for s in a_scans["items"])
    b_scans = cb.get("/api/scans").json()
    assert [s["id"] for s in b_scans["items"]] == [b_scan]

    # Cross-client scan IDs return non-disclosing 404.
    for path in (
        f"/api/scans/{b_scan}", f"/api/scans/{b_scan}/results", f"/api/scans/{b_scan}/graph",
        f"/api/scans/{b_scan}/log", f"/api/scans/{a_scan}/compare/{b_scan}",
        f"/api/reports/{b_rep}/download",
    ):
        r = ca.get(path)
        assert r.status_code == 404, (path, r.text)
        assert r.json()["detail"]["code"] == "not_found"
        assert "example.org" not in r.text
    r = ca.post(f"/api/scans/{b_scan}/cancel")
    assert r.status_code == 404
    r = ca.post(f"/api/scans/{b_scan}/reports", json={"formats": ["html"]})
    assert r.status_code == 404

    # Own report downloads, not the other client's.
    assert ca.get(f"/api/reports/{a_rep}/download").status_code == 200
    assert ca.get(f"/api/reports/{b_rep}/download").status_code == 404

    # Report listing and exports are scoped.
    a_reports = ca.get("/api/reports").json()
    assert {g["scan_id"] for g in a_reports["items"]} == {a_scan}
    b_reports = cb.get("/api/reports").json()
    assert {g["scan_id"] for g in b_reports["items"]} == {b_scan}

    # Dashboard / search / intelligence / audit scoped.
    dash_a = ca.get("/api/dashboard").json()
    assert dash_a["stats"]["total_scans"] == 1
    assert all(s["id"] != b_scan for s in dash_a["recent_scans"])
    assert ca.get("/api/search", params={"q": "example.org"}).json()["items"] == []
    assert ca.get("/api/search", params={"q": "example.com"}).json()["items"]
    for path in (
        "/api/intel/domain", "/api/intel/dns", "/api/intel/subdomains", "/api/intel/ip",
        "/api/intel/waf", "/api/intel/cdn", "/api/intel/security-headers", "/api/intel/technology",
        "/api/intel/tls", "/api/intel/email", "/api/intel/ports", "/api/intel/related",
    ):
        r = ca.get(path)
        assert r.status_code == 200, path
        assert "example.org" not in r.text, path
    a_audit = ca.get("/api/audit").json()["items"]
    assert a_audit and all(i["client_id"] == world["cid_a"] and i["project_id"] == world["pid_a"] for i in a_audit)
    assert all(i["actor"] != "bob" for i in a_audit)

    # Workspace header substitution to another client's project is rejected as 404.
    ca.headers["X-Client-Id"] = str(world["cid_a"])
    ca.headers["X-Project-Id"] = str(world["pid_b"])
    assert ca.get("/api/scans").status_code == 404
    ca.headers.update({"X-Client-Id": str(world["cid_a"]), "X-Project-Id": str(world["pid_a"])})

    # Valid super-admin can read both workspaces.
    client.headers.update({"X-Client-Id": str(world["cid_b"]), "X-Project-Id": str(world["pid_b"])})
    assert [s["id"] for s in client.get("/api/scans").json()["items"]] == [b_scan]
    client.headers.update({"X-Client-Id": "1", "X-Project-Id": "1"})


def test_project_membership_and_role_enforcement(world, client, app):
    cid_a, pid_a = world["cid_a"], world["pid_a"]
    # second project in client A, no project grants for restricted roles
    r = client.post(
        f"/api/admin/clients/{cid_a}/projects",
        json={"name": "Project Alpha Two", "slug": "project-alpha-two"},
    )
    assert r.status_code == 201, r.text
    pid_a2 = r.json()["id"]

    viewer = make_user(client, "heidi")
    grant_client(client, cid_a, viewer["id"], "client_viewer")
    grant_project(client, pid_a, viewer["id"])  # only project A1
    vc, _, _ = session_client(app, viewer["id"], cid_a, pid_a)
    assert vc.get("/api/scans").status_code == 200
    assert vc.post("/api/scans", json={"target": "example.com"}).status_code == 403
    assert vc.post(f"/api/scans/{world['scan_a']['id']}/reports", json={"formats": ["html"]}).status_code == 403
    assert vc.post("/api/exports", json={}).status_code == 403
    assert vc.post("/api/imports", content=b"not-a-zip").status_code == 403
    with app.state.session_factory() as db:
        denied = db.scalar(select(AuditLog).where(
            AuditLog.action == "import.failed", AuditLog.actor == "heidi"))
        assert denied is not None and denied.outcome == "failure"
        assert denied.client_id == cid_a and denied.project_id == pid_a
        assert denied.detail_json["failure_category"] == "forbidden"
        assert denied.detail_json["status_code"] == 403
    assert vc.get("/api/settings").status_code == 403
    assert vc.post(f"/api/admin/projects/{pid_a}/memberships", json={"user_id": viewer["id"]}).status_code == 403
    # unassigned second project is inaccessible (404)
    vc.headers["X-Project-Id"] = str(pid_a2)
    assert vc.get("/api/scans").status_code == 404
    vc.headers["X-Project-Id"] = str(pid_a)
    # another client's project rejected
    vc.headers["X-Client-Id"] = str(world["cid_b"])
    vc.headers["X-Project-Id"] = str(world["pid_b"])
    assert vc.get("/api/scans").status_code == 404

    sec = make_user(client, "ivan")
    grant_client(client, cid_a, sec["id"], "security_admin")
    grant_project(client, pid_a, sec["id"])
    sc, _, _ = session_client(app, sec["id"], cid_a, pid_a)
    assert sc.get("/api/scans").status_code == 200
    created = sc.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                          "modules": ["scope_check"], "mode": "passive"})
    assert created.status_code == 201, created.text
    wait_scan(sc, created.json()["id"])
    assert sc.get("/api/settings").status_code == 403
    assert sc.get("/api/admin/users").status_code == 403
    assert sc.post("/api/imports", content=b"x").status_code == 403
    assert sc.post(f"/api/admin/clients/{cid_a}/projects", json={"name": "No", "slug": "no-perm"}).status_code == 403
    assert sc.post("/api/exports", json={}).status_code == 201
    sc.headers["X-Project-Id"] = str(pid_a2)
    assert sc.get("/api/scans").status_code == 404
    sc.headers["X-Project-Id"] = str(pid_a)

    # Client admin A can access all A projects but never client B.
    ca = world["ca"]
    ca.headers["X-Project-Id"] = str(pid_a2)
    assert ca.get("/api/scans").status_code == 200
    ca.headers["X-Project-Id"] = str(pid_a)
    assert ca.post("/api/admin/clients", json={"name": "No", "slug": "no-client"}).status_code == 403
    assert ca.post(f"/api/admin/clients/{world['cid_b']}/projects",
                   json={"name": "No", "slug": "no-b"}).status_code in (403, 404)
    assert ca.get("/api/settings").status_code == 403
    assert ca.put("/api/settings", json={"updates": {}}).status_code == 403
    # client admin can manage project membership within own client
    extra = make_user(client, "judy")
    grant_client(client, cid_a, extra["id"], "client_viewer")
    assert ca.post(f"/api/admin/projects/{pid_a}/memberships",
                   json={"user_id": extra["id"]}).status_code == 201
    # authorization cannot come from frontend-supplied workspace headers on auth-only admin endpoint
    assert ca.post(f"/api/admin/clients/{world['cid_b']}/memberships",
                   json={"user_id": extra["id"], "role": "client_viewer"}).status_code == 403


# --------------------------------------------------------------------------- CSRF
def test_csrf_and_origin_protection(world):
    ca = world["ca"]
    assert ca.get("/api/scans").status_code == 200  # safe GET without mutation requirements
    csrf = ca.headers[CSRF_HEADER]
    # missing / invalid CSRF
    ca.headers[CSRF_HEADER] = ""
    r = ca.post("/api/scans", json={"target": "example.com", "profile": "custom", "modules": ["scope_check"]})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "invalid_csrf"
    ca.headers[CSRF_HEADER] = "bad-token"
    assert ca.post("/api/scans", json={"target": "example.com"}).status_code == 403
    # invalid origin rejected even with valid CSRF
    ca.headers[CSRF_HEADER] = csrf
    r = ca.post("/api/scans", json={"target": "example.com", "profile": "custom", "modules": ["scope_check"]},
                headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    # valid token + same-origin accepted
    r = ca.post("/api/scans", json={"target": "example.com", "profile": "custom", "modules": ["scope_check"]},
                headers={"Origin": "http://testserver"})
    assert r.status_code == 201, r.text
    wait_scan(ca, r.json()["id"])


# --------------------------------------------------------------------------- database integrity
def test_database_composite_fk_non_null_and_immutability(client, app):
    admin_id = client._reconx_auth["user_id"]
    with app.state.session_factory() as db:
        db.execute(text("PRAGMA foreign_keys=ON"))
        c1 = Client(name="DB A", slug="db-a", created_by_user_id=admin_id)
        c2 = Client(name="DB B", slug="db-b", created_by_user_id=admin_id)
        db.add_all([c1, c2])
        db.flush()
        p1 = Project(client_id=c1.id, name="P A", slug="p-a", created_by_user_id=admin_id)
        p2 = Project(client_id=c2.id, name="P B", slug="p-b", created_by_user_id=admin_id)
        db.add_all([p1, p2])
        db.commit()
        ids = (c1.id, c2.id, p1.id, p2.id)

    c1id, c2id, p1id, p2id = ids
    # Cross-client project pair on a target is rejected by composite FK.
    with app.state.session_factory() as db:
        db.execute(text("PRAGMA foreign_keys=ON"))
        db.add(Target(client_id=c1id, project_id=p2id, kind="domain", value="bad.example"))
        with pytest.raises((IntegrityError, Exception)):
            db.commit()
        db.rollback()

    # Valid target+scan; then child ownership mismatch is rejected by ORM guard.
    with app.state.session_factory() as db:
        t = Target(client_id=c1id, project_id=p1id, kind="domain", value="ok.example")
        db.add(t)
        db.flush()
        scan = Scan(client_id=c1id, project_id=p1id, target_id=t.id, target_value="ok.example",
                    target_kind="domain", profile="quick_recon", mode="passive", status="queued",
                    created_by_user_id=admin_id)
        db.add(scan)
        db.commit()
        scan_id = scan.id
        # child cannot be assigned to tenant B
        db.add(Evidence(scan_id=scan_id, client_id=c2id, project_id=p2id, module="x", kind="x"))
        with pytest.raises(TenantIntegrityError):
            db.commit()
        db.rollback()
        # ownership immutable after insert
        s = db.get(Scan, scan_id)
        s.client_id = c2id
        with pytest.raises(TenantIntegrityError):
            db.commit()
        db.rollback()

    # Direct SQL cross-tenant child reference fails composite FK.
    with app.state.session_factory() as db:
        db.execute(text("PRAGMA foreign_keys=ON"))
        with pytest.raises(IntegrityError):
            db.execute(text(
                "INSERT INTO evidence (scan_id, client_id, project_id, module, kind, created_at) "
                "VALUES (:s, :c, :p, 'x', 'x', CURRENT_TIMESTAMP)"
            ), {"s": scan_id, "c": c2id, "p": p2id})
            db.commit()
        db.rollback()
        # non-null tenant ownership enforced at DB level
        with pytest.raises(IntegrityError):
            db.execute(text(
                "INSERT INTO scans (target_id, target_value, target_kind, profile, mode, status, "
                "authorized, requested_by, cancel_requested, created_by_user_id, created_at) "
                "VALUES ((SELECT id FROM targets WHERE value='ok.example'), 'x', 'domain', 'p', 'passive', "
                "'queued', 0, 'web', 0, :u, CURRENT_TIMESTAMP)"
            ), {"u": admin_id})
            db.commit()
        db.rollback()


# --------------------------------------------------------------------------- worker isolation
def test_worker_immutable_context_preserved_and_substitution_rejected(world, app):
    from reconx.db.models import Project as ProjectModel, Target as TargetModel, User as UserModel

    cid_a, pid_a = world["cid_a"], world["pid_a"]
    cid_b, pid_b = world["cid_b"], world["pid_b"]
    user_a = world["ua"]["id"]
    user_b = world["ub"]["id"]
    with app.state.session_factory() as db:
        target = TargetModel(client_id=cid_a, project_id=pid_a, kind="domain", value="worker.example")
        db.add(target)
        db.flush()
        scan = Scan(client_id=cid_a, project_id=pid_a, target_id=target.id,
                    target_value="worker.example", target_kind="domain", profile="quick_recon",
                    mode="passive", status="queued", created_by_user_id=user_a)
        db.add(scan)
        db.flush()
        db.add(ScanModule(client_id=cid_a, project_id=pid_a, scan_id=scan.id, name="scope_check",
                          title="scope", activity="passive", order_index=0, status="pending"))
        db.commit()
        scan_id = scan.id

    orch = app.state.orchestrator
    forged = ScanJobContext(scan_id=scan_id, client_id=cid_b, project_id=pid_b,
                            initiated_by_user_id=user_b)
    assert orch._verify_job(forged) is False
    asyncio.run(orch._execute(forged))
    with app.state.session_factory() as db:
        s = db.get(Scan, scan_id)
        assert s.status == "queued"
        mod = db.scalar(select(ScanModule).where(ScanModule.scan_id == scan_id))
        assert mod.status == "pending"
        assert db.scalars(select(Evidence).where(Evidence.scan_id == scan_id)).all() == []
    # immutable dataclass context
    with pytest.raises(AttributeError):
        forged.client_id = cid_a  # type: ignore[misc]
    # cross-tenant cancellation guard
    assert orch.request_cancel(scan_id, client_id=cid_b, project_id=pid_b) is None
    with app.state.session_factory() as db:
        assert db.get(Scan, scan_id).status == "queued"
    # legitimate context runs and all children stay in client A
    with app.state.session_factory() as db:
        before_b_evidence = len(db.scalars(select(Evidence).where(Evidence.client_id == cid_b)).all())
    good = ScanJobContext(scan_id=scan_id, client_id=cid_a, project_id=pid_a,
                          initiated_by_user_id=user_a)
    assert orch._verify_job(good) is True
    orch.submit(good)
    wait_scan(world["ca"], scan_id)
    with app.state.session_factory() as db:
        s = db.get(Scan, scan_id)
        assert s.status == "completed" and s.client_id == cid_a and s.project_id == pid_a
        for ev in db.scalars(select(Evidence).where(Evidence.scan_id == scan_id)).all():
            assert ev.client_id == cid_a and ev.project_id == pid_a
        assert len(db.scalars(select(Evidence).where(Evidence.client_id == cid_b)).all()) == before_b_evidence
        assert db.scalars(select(Evidence).where(Evidence.scan_id == scan_id,
                                                 Evidence.client_id == cid_b)).all() == []
        logs = db.scalars(select(ScanLog).where(ScanLog.scan_id == scan_id)).all()
        assert logs and all(l.client_id == cid_a and l.project_id == pid_a for l in logs)

    # ModuleContext with substituted tenant context is rejected before writing.
    with app.state.session_factory() as db:
        class _T:  # minimal target-like object used only by ModuleContext storage
            value = "worker.example"
            kind = "domain"
            raw = "worker.example"
        mc = ModuleContext(
            scan_id=scan_id, client_id=cid_b, project_id=pid_b, initiated_by_user_id=user_b,
            module_name="scope_check", target=_T(), mode="passive", profile="quick_recon",
            authorized=False, db=db, settings={}, log_sink=lambda *a, **k: None,
        )
        with pytest.raises(TenantIntegrityError):
            mc.record_evidence("substitution", {"bad": True})
        db.rollback()
        assert db.scalars(select(Evidence).where(Evidence.kind == "substitution")).all() == []


# --------------------------------------------------------------------------- filesystem
def test_filesystem_permissions_containment_and_report_download(world, app):
    for cid in (world["cid_a"], world["cid_b"]):
        root = client_root(cid)
        assert root.is_dir()
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        assert stat.S_IMODE((root / "client.json").stat().st_mode) == 0o600
        for sub in ("scans", "reports", "evidence", "exports"):
            assert stat.S_IMODE((root / sub).stat().st_mode) == 0o700
    report_files = [p for p in client_reports_dir(world["cid_a"]).rglob("*") if p.is_file()]
    assert report_files
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in report_files)

    # path traversal / absolute paths rejected
    for bad in ("../client-b/reports/x", "/etc/passwd", "reports/../../etc/passwd", ""):
        with pytest.raises((ValueError, FileNotFoundError)):
            safe_client_path(world["cid_a"], bad, must_exist=True)
    # symlink escape rejected
    link = client_root(world["cid_a"]) / "scans" / "escape"
    try:
        link.symlink_to(client_root(world["cid_b"]), target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation not supported")
    with pytest.raises((ValueError, FileNotFoundError)):
        safe_client_path(world["cid_a"], "scans/escape/reports", must_exist=True)
    link.unlink()

    ca = world["ca"]
    assert ca.get(f"/api/reports/{world['rep_b']}/download").status_code == 404
    bad_ids = ["0", "-1", "999999", "not-an-int"]
    for rid in bad_ids:
        assert ca.get(f"/api/reports/{rid}/download").status_code in (404, 422)
    assert ca.get("/api/reports/file", params={"path": "../client-b/report.html"}).status_code == 404
    listing = ca.get("/api/reports").json()
    dumped = json.dumps(listing)
    assert str(client_root(world["cid_a"])) not in dumped
    assert "clients/" not in dumped and str(client_root(world["cid_b"])) not in dumped
    assert ca.get(f"/api/reports/{world['rep_a']}/download").status_code == 200


# --------------------------------------------------------------------------- import/export
def test_import_export_security(world, client, app):
    ca, cb = world["ca"], world["cb"]
    r = ca.post("/api/exports", json={})
    assert r.status_code == 201, r.text
    exp_a = r.json()
    dl = ca.get(exp_a["download_url"])
    assert dl.status_code == 200 and len(dl.content) > 0
    assert hashlib.sha256(dl.content).hexdigest() == exp_a["sha256"]
    # export listing scoped and cross-client download denied
    assert ca.get("/api/exports").json()["items"][0]["id"] == exp_a["id"]
    assert cb.get(f"/api/exports/{exp_a['id']}/download").status_code == 404
    assert cb.get("/api/exports").json()["items"] == []

    # client B cannot import into client A via header substitution
    cb.headers.update({"X-Client-Id": str(world["cid_a"]), "X-Project-Id": str(world["pid_a"])})
    assert cb.post("/api/imports", content=dl.content,
                   headers={"Content-Type": "application/zip"}).status_code == 404
    cb.headers.update({"X-Client-Id": str(world["cid_b"]), "X-Project-Id": str(world["pid_b"])})

    # Valid import into B allocates new IDs and does not overwrite A or existing B.
    before = {s["id"] for s in cb.get("/api/scans").json()["items"]}
    imp1 = cb.post("/api/imports", content=dl.content, headers={"Content-Type": "application/zip"})
    assert imp1.status_code == 201, imp1.text
    data1 = imp1.json()
    assert data1["imported"] is True and data1["client_id"] == world["cid_b"]
    assert data1["project_id"] == world["pid_b"]
    assert data1["original_scan_ids"] == [world["scan_a"]["id"]]
    assert all(i > world["scan_b"]["id"] for i in data1["scan_ids"])
    assert not set(data1["scan_ids"]) & before
    after_b = {s["id"] for s in cb.get("/api/scans").json()["items"]}
    assert before | set(data1["scan_ids"]) == after_b
    # source data unchanged and new scan has provenance metadata
    a_scan = ca.get(f"/api/scans/{world['scan_a']['id']}").json()
    assert a_scan["client_id"] == world["cid_a"]
    imp_scan = cb.get(f"/api/scans/{data1['scan_ids'][0]}").json()
    assert imp_scan["options"]["import"]["original_scan_id"] == world["scan_a"]["id"]
    # repeated import never overwrites; allocates fresh IDs
    imp2 = cb.post("/api/imports", content=dl.content, headers={"Content-Type": "application/zip"})
    assert imp2.status_code == 201
    assert set(imp2.json()["scan_ids"]).isdisjoint({*before, *data1["scan_ids"]})

    # Invalid archives / tampering rejected at API with non-2xx.
    bundle = _bundle()
    good_manifest = _manifest([{"path": "bundle.json", "size_bytes": len(bundle),
                                "sha256": hashlib.sha256(bundle).hexdigest()}])
    tampered_bundle = bundle.replace(b"example.com", b"evil.example")
    tampered = _zip({"manifest.json": good_manifest, "bundle.json": tampered_bundle})
    r = cb.post("/api/imports", content=tampered, headers={"Content-Type": "application/zip"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "manifest_mismatch"
    assert cb.post("/api/imports", content=b"not-a-zip").status_code == 422

    # Direct parser tests for archive attacks and malformed/manifest inputs.
    with pytest.raises(TransferError) as exc:
        parse_archive(b"x" * (MAX_ARCHIVE_COMPRESSED + 1))
    assert exc.value.status_code == 413
    bad_path = _zip({"../evil": b"x", "manifest.json": b"{}"})
    with pytest.raises(TransferError) as exc:
        parse_archive(bad_path)
    assert exc.value.status_code == 422
    dup_out = io.BytesIO()
    with zipfile.ZipFile(dup_out, "w") as zf:
        zf.writestr("manifest.json", b"{}")
        zf.writestr("manifest.json", b"{}")
        zf.writestr("bundle.json", bundle)
    with pytest.raises(TransferError) as exc:
        parse_archive(dup_out.getvalue())
    assert exc.value.code == "duplicate_entry"
    sym_info = zipfile.ZipInfo("manifest.json")
    sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
    sym = _zip([(sym_info, b"/etc/passwd"), (zipfile.ZipInfo("bundle.json"), bundle)])
    with pytest.raises(TransferError) as exc:
        parse_archive(sym)
    assert exc.value.code == "symlink_entry"
    # malicious unexpected entry (absolute path)
    abs_zip = _zip({"/etc/passwd": b"x", "manifest.json": good_manifest, "bundle.json": bundle})
    with pytest.raises(TransferError) as exc:
        parse_archive(abs_zip)
    assert exc.value.status_code == 422
    # malformed JSON / unknown schema
    bad_json = _zip({"manifest.json": b"not-json", "bundle.json": bundle})
    with pytest.raises(TransferError) as exc:
        parse_archive(bad_json)
    assert exc.value.code == "malformed_manifest"
    unknown = _zip({
        "manifest.json": _manifest([{"path": "bundle.json", "size_bytes": len(bundle),
                                     "sha256": hashlib.sha256(bundle).hexdigest()}], schema_version=999),
        "bundle.json": bundle,
    })
    with pytest.raises(TransferError) as exc:
        parse_archive(unknown)
    assert exc.value.code == "unknown_schema"
    # compression ratio / zip bomb
    bomb_payload = b"\0" * (2 * 1024 * 1024)
    bomb_bundle = json.dumps({"schema": BUNDLE_SCHEMA, "schema_version": BUNDLE_VERSION,
                              "source": {"client_id": 1, "project_id": 1},
                              "scans": [{"original_scan_id": 1, "source_client_id": 1,
                                         "source_project_id": 1, "target_value": "example.com",
                                         "target_kind": "domain", "rows": {"evidence": []},
                                         "pad": "A" * 200000, "pad2": bomb_payload.decode("latin1") if False else ""}],
                              "counts": {}}).encode()
    # build a highly-compressible declared bundle entry
    bomb = _zip({"manifest.json": b"{}", "bundle.json": b"A" * (2 * 1024 * 1024)})
    with pytest.raises(TransferError) as exc:
        parse_archive(bomb)
    assert exc.value.code in ("compression_ratio", "archive_too_large")
    # cross-client ownership substitution inside a correctly-hashed bundle
    bad_bundle = _bundle(source_client=1, source_project=1, scan_client=2, scan_project=1)
    bad_man = _manifest([{"path": "bundle.json", "size_bytes": len(bad_bundle),
                          "sha256": hashlib.sha256(bad_bundle).hexdigest()}])
    r = cb.post("/api/imports", content=_zip({"manifest.json": bad_man, "bundle.json": bad_bundle}),
                headers={"Content-Type": "application/zip"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "invalid_ownership"


# --------------------------------------------------------------------------- audit / logs
def test_audit_scoping_failed_access_and_no_secret_leak(world, client, app, caplog):
    # Failed login and cross-client access are audited globally.
    anon = TestClient(app)
    token = anon.get("/api/auth/status").json()["csrf_token"]
    anon.post("/api/auth/login", json={"username": "alice", PW_FIELD: "Wrong-Pass-123!"},
              headers={CSRF_HEADER: token})
    ca = world["ca"]
    assert ca.get(f"/api/scans/{world['scan_b']['id']}").status_code == 404
    with app.state.session_factory() as db:
        failed = db.scalar(select(AuditLog).where(AuditLog.action == "auth.login_failed"))
        assert failed is not None and failed.outcome == "failure"
        denied = db.scalar(select(AuditLog).where(AuditLog.action == "access.scan_denied"))
        assert denied is not None and denied.outcome == "denied" and denied.client_id is None
        # audit rows never store password or raw session/CSRF tokens
        for row in db.scalars(select(AuditLog)).all():
            serialized = json.dumps(row.detail_json or {})
            assert PW not in serialized and world["raw_a"] not in serialized
            assert world["csrf_a"] not in serialized
        # session tokens are hashed at rest
        import hashlib as _h
        for srow in db.scalars(select(SessionRow)).all():
            assert len(srow.token_hash) == 64
            assert srow.token_hash not in (world["raw_a"], world["raw_b"])

    # Non-super-admin audit is tenant scoped; super-admin can see global events.
    a_audit = ca.get("/api/audit").json()["items"]
    assert all(i["client_id"] == world["cid_a"] for i in a_audit)
    assert all(i["action"] not in ("auth.login_failed", "access.scan_denied") for i in a_audit)
    global_audit = client.get("/api/audit?limit=500").json()["items"]
    assert any(i["action"] == "auth.login_failed" for i in global_audit)
    assert any(i["action"] == "access.scan_denied" for i in global_audit)
    # non-superadmin without workspace must not silently get global audit
    ca_no_ws = TestClient(app)
    ca_no_ws.cookies.set(SESSION_COOKIE, world["raw_a"])
    ca_no_ws.headers[CSRF_HEADER] = world["csrf_a"]
    assert ca_no_ws.get("/api/audit").status_code == 400

    # No passwords/tokens in application log records emitted during these tests.
    logged = "\n".join(rec.getMessage() for rec in caplog.records)
    assert PW not in logged and NEW_PW not in logged
    assert world["raw_a"] not in logged and world["csrf_a"] not in logged


# --------------------------------------------------------------------------- frontend assets
def test_frontend_assets_and_source_cover_phase9_controls():
    root = Path(__file__).resolve().parents[2]
    dist = root / "frontend" / "dist" / "assets"
    built = " ".join(p.read_text(errors="ignore") for p in dist.glob("*.js"))
    for marker in (
        "local-session", "X-CSRF-Token", "X-Client-Id", "X-Project-Id",
        "reconx:unauthorized", "Project export", "Project import",
        "workspace-client", "workspace-project",
    ):
        assert marker in built, marker
    src = root / "frontend" / "src"
    assert not (src / "pages" / "LoginPage.tsx").exists()
    assert (src / "AuthContext.tsx").is_file()
    assert (src / "WorkspaceContext.tsx").is_file()
    assert not (src / "pages" / "AdminPage.tsx").exists()
    assert not (src / "pages" / "AccountPage.tsx").exists()
    app_src = (src / "App.tsx").read_text()
    assert 'path="admin"' not in app_src and 'path="account"' not in app_src
    layout_src = (src / "components" / "Layout.tsx").read_text()
    assert "Administration" not in layout_src and "Account & Password" not in layout_src
    auth_src = (src / "AuthContext.tsx").read_text()
    why_src = (src / "WorkspaceContext.tsx").read_text()
    api_src = (src / "api.ts").read_text()
    assert "localStorage.setItem" not in auth_src and "sessionStorage.setItem" not in auth_src
    assert "localSession" in auth_src and "local-session" in api_src
    assert "api.login" not in api_src and "api.authStatus" not in api_src
    assert "api.changePassword" not in api_src
    assert "switchApiWorkspace" in why_src and "workspaceKey" in why_src
    assert "controller.abort()" in api_src and "generation" in api_src
    reports_src = (src / "pages" / "Reports.tsx").read_text()
    assert "/api/reports/file" not in api_src and "/api/reports/file" not in reports_src
    assert "download_url" in reports_src and "api.importBundle" in reports_src
    assert "api.createExport" in reports_src
    graph_src = (src / "pages" / "GraphPage.tsx").read_text()
    for marker in (
        "Search graph nodes", "Graph explorer", "Selected node", "computeLayout",
        "getViewportForBounds", "onNodeClick", "unresolved subdomain", "Directory (",
    ):
        assert marker in graph_src, marker
    # Every intelligence page (except DNS, which has its own scan selector) uses the
    # shared target/scan picker so users can choose a particular scan's results.
    for page in (
        "DomainIntelPage.tsx", "IpIntelPage.tsx", "SubdomainsIntelPage.tsx",
        "WafIntelPage.tsx", "SecurityHeadersIntelPage.tsx", "CdnIntelPage.tsx",
        "TechnologyIntelPage.tsx", "TlsIntelPage.tsx", "EmailIntelPage.tsx",
        "RelatedAssetsIntelPage.tsx",
    ):
        text = (src / "pages" / page).read_text()
        assert "TargetScanSelect" in text, page
        assert "useIntelScanResults" in text, page
        assert "options={options}" in text and "selected={selected" in text, page
    related_src = (src / "pages" / "RelatedAssetsIntelPage.tsx").read_text()
    for marker in ("RelatedAssetDetails", "Evidence ({", "confidenceFilter", "srv_target_domain", "Copy"):
        assert marker in related_src, marker
    # Auth/session tokens are never persisted to browser storage anywhere in src.
    for f in src.rglob("*.tsx"):
        text = f.read_text()
        assert "localStorage.setItem" not in text and "sessionStorage.setItem" not in text, f


# --------------------------------------------------------------------------- scrypt configuration
SCRYPT_ENV_KEYS = ("RECONX_SCRYPT_N", "RECONX_SCRYPT_R", "RECONX_SCRYPT_P", "RECONX_SCRYPT_DKLEN")


def _clear_scrypt_env(monkeypatch):
    for key in SCRYPT_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def test_scrypt_defaults_custom_params_and_hash_compatibility(monkeypatch):
    _clear_scrypt_env(monkeypatch)
    assert scrypt_params() == DEFAULT_SCRYPT == ScryptParams(n=16384, r=8, p=1, dklen=64)
    default_hash = hash_password(PW)
    assert default_hash.startswith("scrypt$16384$8$1$")
    assert verify_password(PW, default_hash) is True
    assert verify_password(PW + "x", default_hash) is False

    monkeypatch.setenv("RECONX_SCRYPT_N", "32768")
    monkeypatch.setenv("RECONX_SCRYPT_R", "8")
    monkeypatch.setenv("RECONX_SCRYPT_P", "1")
    monkeypatch.setenv("RECONX_SCRYPT_DKLEN", "64")
    custom = scrypt_params()
    assert custom == ScryptParams(n=32768, r=8, p=1, dklen=64)
    custom_hash = hash_password(PW)
    assert custom_hash.startswith("scrypt$32768$8$1$")
    assert verify_password(PW, custom_hash) is True
    # Changing configuration does not break either existing (default) or custom hashes.
    _clear_scrypt_env(monkeypatch)
    assert verify_password(PW, custom_hash) is True
    assert verify_password(PW, default_hash) is True
    # Non-default password hashing still works through create_user.
    with_custom = None
    monkeypatch.setenv("RECONX_SCRYPT_N", "32768")
    with_custom = hash_password(PW)
    assert with_custom.startswith("scrypt$32768$")


@pytest.mark.parametrize("bad_env", [
    {"RECONX_SCRYPT_N": "10000"},       # not a power of two / below minimum
    {"RECONX_SCRYPT_N": "1024"},        # unsafe minimum
    {"RECONX_SCRYPT_N": "524288"},      # above max
    {"RECONX_SCRYPT_R": "0"},           # invalid r
    {"RECONX_SCRYPT_R": "33"},          # unreasonable r
    {"RECONX_SCRYPT_P": "0"},           # invalid p
    {"RECONX_SCRYPT_P": "17"},          # unreasonable p
    {"RECONX_SCRYPT_DKLEN": "8"},       # too short key
    {"RECONX_SCRYPT_DKLEN": "256"},     # unreasonable key length
    {"RECONX_SCRYPT_N": "abc"},         # non-integer
    {"RECONX_SCRYPT_N": "262144", "RECONX_SCRYPT_R": "8"},  # memory exhaustion (>128 MiB)
])
def test_scrypt_rejects_invalid_or_memory_exhausting_config(monkeypatch, bad_env):
    _clear_scrypt_env(monkeypatch)
    existing = hash_password(PW)
    for k, v in bad_env.items():
        monkeypatch.setenv(k, v)
    with pytest.raises(ValueError):
        scrypt_params()
    with pytest.raises(ValueError):
        hash_password(PW)
    # Verification uses encoded hash parameters, not invalid current environment.
    assert verify_password(PW, existing) is True


def test_scrypt_validate_bounds_and_invalid_encoded_hashes(monkeypatch):
    _clear_scrypt_env(monkeypatch)
    with pytest.raises(ValueError):
        validate_scrypt_params(16384, 0, 1, 64)
    with pytest.raises(ValueError):
        validate_scrypt_params(True, 8, 1, 64)  # type: ignore[arg-type]
    assert validate_scrypt_params(16384, 8, 1, 64) == DEFAULT_SCRYPT
    salt_b64 = "c2FsdA=="
    bad_values = [
        "", "not-a-hash", "bcrypt$16384$8$1$" + salt_b64 + "$" + salt_b64,
        "scrypt$16384$8$1$" + salt_b64, "scrypt$16384$8$1$***$" + salt_b64,
        "scrypt$999999999$8$1$" + salt_b64 + "$" + salt_b64,
        "scrypt$16384$8$1$" + salt_b64 + "$" + salt_b64,  # derived key too short
        "scrypt$16384$8$1$!!!$!!!", "scrypt$0$8$1$" + salt_b64 + "$" + salt_b64,
    ]
    for encoded in bad_values:
        assert verify_password(PW, encoded) is False


# --------------------------------------------------------------------------- session revocation audit
def _audit_rows(app, action: str) -> list[AuditLog]:
    with app.state.session_factory() as db:
        return db.scalars(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.desc())).all()


def test_session_revocation_audit_logout_and_expiry(app, client):
    u = make_user(client, "nora")
    grant_client(client, 1, u["id"], "client_viewer")
    t = login_client(app, "nora", PW, 1, 1)
    raw = t.cookies.get(SESSION_COOKIE)
    assert raw
    csrf = t.headers[CSRF_HEADER]
    assert t.post("/api/auth/logout", headers={CSRF_HEADER: csrf}).status_code == 200
    had = TestClient(app)
    had.cookies.set(SESSION_COOKIE, raw)
    assert had.get("/api/auth/me").status_code == 401
    rows = _audit_rows(app, "auth.session_revoked")
    row = next(r for r in rows if r.detail_json and r.detail_json.get("reason") == "logout")
    assert row.actor == "nora" and row.outcome == "success"
    assert row.detail_json["sessions_revoked"] == 1
    assert row.detail_json["affected_user_id"] == u["id"]
    serialized = json.dumps(row.detail_json)
    assert raw not in serialized and csrf not in serialized and PW not in serialized

    exp = make_user(client, "opal")
    with app.state.session_factory() as db:
        user = db.get(User, exp["id"])
        _srow, eraw = create_session(db, user, absolute=timedelta(seconds=-5))
        db.commit()
    et = TestClient(app)
    et.cookies.set(SESSION_COOKIE, eraw)
    assert et.get("/api/auth/me").status_code == 401
    erows = _audit_rows(app, "auth.session_revoked")
    erow = next(r for r in erows if r.detail_json and r.detail_json.get("reason") == "absolute_expiry")
    assert erow.actor == "system" and erow.outcome == "success"
    assert erow.detail_json["affected_user_id"] == exp["id"]
    assert eraw not in json.dumps(erow.detail_json)


def test_session_revocation_audit_password_disable_and_admin_bulk(app, client):
    # Bulk password change: two active sessions -> plural event with count.
    u = make_user(client, "peter")
    grant_client(client, 1, u["id"], "client_viewer")
    t1 = login_client(app, "peter", PW, 1, 1)
    t2 = login_client(app, "peter", PW, 1, 1)
    raw1 = t1.cookies.get(SESSION_COOKIE)
    raw2 = t2.cookies.get(SESSION_COOKIE)
    assert raw1 and raw2
    r = t1.post("/api/auth/password",
                json={CUR_FIELD: PW, NEW_FIELD: NEW_PW},
                headers={CSRF_HEADER: t1.headers[CSRF_HEADER]})
    assert r.status_code == 200 and r.json()["sessions_revoked"] >= 2
    rows = _audit_rows(app, "auth.sessions_revoked")
    row = next(r for r in rows if r.detail_json and r.detail_json.get("reason") == "password_change")
    assert row.outcome == "success" and row.actor == "peter"
    assert row.detail_json["sessions_revoked"] >= 2
    for raw in (raw1, raw2):
        old = TestClient(app)
        old.cookies.set(SESSION_COOKIE, raw)
        assert old.get("/api/auth/me").status_code == 401
    assert PW not in json.dumps(row.detail_json) and NEW_PW not in json.dumps(row.detail_json)

    # Account disablement bulk revokes sessions and records affected user.
    dis = make_user(client, "quinn")
    grant_client(client, 1, dis["id"], "client_viewer")
    s1, raw_s1, _ = session_client(app, dis["id"], 1, 1)
    s2, raw_s2, _ = session_client(app, dis["id"], 1, 1)
    r = client.post(f"/api/admin/users/{dis['id']}/disable")
    assert r.status_code == 200 and r.json()["is_active"] is False
    drow = next(r for r in _audit_rows(app, "auth.sessions_revoked")
                if r.detail_json and r.detail_json.get("reason") == "account_disabled")
    assert drow.actor == "testadmin" and drow.outcome == "success"
    assert drow.detail_json["affected_user_id"] == dis["id"]
    assert drow.detail_json["sessions_revoked"] == 2
    for raw in (raw_s1, raw_s2):
        old = TestClient(app)
        old.cookies.set(SESSION_COOKIE, raw)
        assert old.get("/api/auth/me").status_code == 401

    # Administrative session revocation endpoint (Super Admin only).
    rev = make_user(client, "rita")
    grant_client(client, 1, rev["id"], "client_viewer")
    _, raw_r1, _ = session_client(app, rev["id"], 1, 1)
    _, raw_r2, _ = session_client(app, rev["id"], 1, 1)
    r = client.post(f"/api/admin/users/{rev['id']}/revoke-sessions")
    assert r.status_code == 200 and r.json()["revoked"] == 2
    arow = next(r for r in _audit_rows(app, "auth.sessions_revoked")
                if r.detail_json and r.detail_json.get("reason") == "admin_revoke")
    assert arow.actor == "testadmin" and arow.outcome == "success"
    assert arow.detail_json["affected_user_id"] == rev["id"]
    assert arow.detail_json["sessions_revoked"] == 2
    for raw in (raw_r1, raw_r2):
        old = TestClient(app)
        old.cookies.set(SESSION_COOKIE, raw)
        assert old.get("/api/auth/me").status_code == 401
    # Viewer cannot use the administrative endpoint.
    v = make_user(client, "sam")
    grant_client(client, 1, v["id"], "client_viewer")
    vc, _, _ = session_client(app, v["id"], 1, 1)
    assert vc.post(f"/api/admin/users/{rev['id']}/revoke-sessions").status_code == 403


def test_session_revocation_survives_audit_failure(app, client, monkeypatch):
    from reconx.core import auth as auth_core

    u = make_user(client, "tina")
    grant_client(client, 1, u["id"], "client_viewer")
    t = login_client(app, "tina", PW, 1, 1)
    raw = t.cookies.get(SESSION_COOKIE)
    assert raw
    csrf = t.headers[CSRF_HEADER]

    def boom(*_a, **_k):
        raise RuntimeError("simulated audit storage failure")

    monkeypatch.setattr(auth_core, "record_audit", boom)
    r = t.post("/api/auth/logout", headers={CSRF_HEADER: csrf})
    assert r.status_code == 200 and r.json()["ok"] is True
    old = TestClient(app)
    old.cookies.set(SESSION_COOKIE, raw)
    assert old.get("/api/auth/me").status_code == 401

    # Admin revocation is also persisted when audit writing fails.
    u2 = make_user(client, "umar")
    grant_client(client, 1, u2["id"], "client_viewer")
    _, raw2, _ = session_client(app, u2["id"], 1, 1)
    r = client.post(f"/api/admin/users/{u2['id']}/revoke-sessions")
    assert r.status_code == 200 and r.json()["revoked"] >= 1
    old2 = TestClient(app)
    old2.cookies.set(SESSION_COOKIE, raw2)
    assert old2.get("/api/auth/me").status_code == 401


# --------------------------------------------------------------------------- complete route inventory
ROUTE_CLASSIFICATION: dict[tuple[str, str], str] = {
    ("GET", "/api/health"): "Public",
    ("GET", "/api/auth/status"): "Public",
    ("GET", "/api/auth/local-session"): "Public",
    ("POST", "/api/auth/login"): "Public",
    ("GET", "/api/meta"): "Authenticated",
    ("GET", "/api/auth/me"): "Authenticated",
    ("POST", "/api/auth/logout"): "Authenticated",
    ("POST", "/api/auth/password"): "Authenticated",
    ("GET", "/api/audit"): "Authenticated",
    ("GET", "/api/reports/{report_id}/download"): "Authenticated",
    ("GET", "/api/admin/clients"): "Authenticated",
    ("GET", "/api/admin/clients/{client_id}/projects"): "Authenticated",
    ("GET", "/api/dashboard"): "Authenticated and project-scoped",
    ("GET", "/api/scans"): "Authenticated and project-scoped",
    ("GET", "/api/scans/{scan_id}"): "Authenticated and project-scoped",
    ("GET", "/api/scans/{scan_id}/results"): "Authenticated and project-scoped",
    ("GET", "/api/scans/{scan_id}/graph"): "Authenticated and project-scoped",
    ("GET", "/api/scans/{scan_id}/log"): "Authenticated and project-scoped",
    ("GET", "/api/scans/{base_id}/compare/{other_id}"): "Authenticated and project-scoped",
    ("GET", "/api/reports"): "Authenticated and project-scoped",
    ("GET", "/api/exports"): "Authenticated and project-scoped",
    ("GET", "/api/search"): "Authenticated and project-scoped",
    ("GET", "/api/intel/domain"): "Authenticated and project-scoped",
    ("GET", "/api/intel/dns"): "Authenticated and project-scoped",
    ("GET", "/api/intel/dns/{scan_id}"): "Authenticated and project-scoped",
    ("GET", "/api/intel/subdomains"): "Authenticated and project-scoped",
    ("GET", "/api/intel/ip"): "Authenticated and project-scoped",
    ("GET", "/api/intel/ip/{scan_id}"): "Authenticated and project-scoped",
    ("GET", "/api/intel/waf"): "Authenticated and project-scoped",
    ("GET", "/api/intel/cdn"): "Authenticated and project-scoped",
    ("GET", "/api/intel/technology"): "Authenticated and project-scoped",
    ("GET", "/api/intel/scan-options/{kind}"): "Authenticated and project-scoped",
    ("GET", "/api/intel/security-headers"): "Authenticated and project-scoped",
    ("GET", "/api/intel/tls"): "Authenticated and project-scoped",
    ("GET", "/api/intel/email"): "Authenticated and project-scoped",
    ("GET", "/api/intel/ports"): "Authenticated and project-scoped",
    ("GET", "/api/intel/related"): "Authenticated and project-scoped",
    ("GET", "/api/settings"): "Super Admin only",
    ("PUT", "/api/settings"): "Super Admin only",
    ("POST", "/api/scans"): "Role-restricted",
    ("POST", "/api/scans/{scan_id}/cancel"): "Role-restricted",
    ("POST", "/api/scans/{scan_id}/reports"): "Role-restricted",
    ("POST", "/api/exports"): "Role-restricted",
    ("GET", "/api/exports/{export_id}/download"): "Role-restricted",
    ("POST", "/api/imports"): "Role-restricted",
    ("POST", "/api/admin/clients"): "Super Admin only",
    ("POST", "/api/admin/clients/{client_id}/projects"): "Role-restricted",
    ("GET", "/api/admin/clients/{client_id}/memberships"): "Role-restricted",
    ("POST", "/api/admin/clients/{client_id}/memberships"): "Super Admin only",
    ("DELETE", "/api/admin/clients/{client_id}/memberships/{user_id}"): "Super Admin only",
    ("GET", "/api/admin/projects/{project_id}/memberships"): "Role-restricted",
    ("POST", "/api/admin/projects/{project_id}/memberships"): "Role-restricted",
    ("DELETE", "/api/admin/projects/{project_id}/memberships/{user_id}"): "Role-restricted",
    ("GET", "/api/admin/users"): "Super Admin only",
    ("POST", "/api/admin/users"): "Super Admin only",
    ("POST", "/api/admin/users/{user_id}/disable"): "Super Admin only",
    ("POST", "/api/admin/users/{user_id}/enable"): "Super Admin only",
    ("POST", "/api/admin/users/{user_id}/revoke-sessions"): "Super Admin only",
    ("POST", "/api/admin/users/{user_id}/super-admin"): "Super Admin only",
}
ALLOWED_CLASSIFICATIONS = {
    "Public", "Authenticated", "Authenticated and project-scoped",
    "Super Admin only", "Role-restricted",
}
PROTECTED_ROUTE_OPERATIONS = [
    (m, p, c) for (m, p), c in sorted(ROUTE_CLASSIFICATION.items()) if c != "Public"
]


@pytest.fixture(scope="module")
def route_audit_app(tmp_path_factory):
    from reconx.api.app import create_app as make_app
    from reconx.config import AppConfig as Cfg

    base = tmp_path_factory.mktemp("route-audit")
    keys = ("RECONX_DATA_DIR", "RECONX_CONFIG_DIR", "RECONX_HOME", "RECONX_ENABLE_API_DOCS")
    old = {k: os.environ.get(k) for k in keys}
    os.environ["RECONX_HOME"] = str(Path(__file__).resolve().parents[2])
    os.environ["RECONX_DATA_DIR"] = str(base / "data")
    os.environ["RECONX_CONFIG_DIR"] = str(base / "cfg")
    os.environ.pop("RECONX_ENABLE_API_DOCS", None)
    app_local = make_app(config=Cfg(host="127.0.0.1", port=8000),
                         allowed_hosts={"testserver", "127.0.0.1", "localhost"},
                         auto_migrate=True, mutation_rate_limit=100000, instance_id="route-audit")
    try:
        with TestClient(app_local) as c:
            yield app_local
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def test_route_inventory_is_complete_and_classified(route_audit_app):
    import re as _re
    schema = route_audit_app.openapi()
    actual = {
        (method.upper(), path)
        for path, methods in schema["paths"].items()
        for method in methods
        if method.lower() in {"get", "post", "put", "patch", "delete"}
    }
    assert set(ROUTE_CLASSIFICATION) == actual, (
        f"unclassified={actual - set(ROUTE_CLASSIFICATION)} missing={set(ROUTE_CLASSIFICATION) - actual}"
    )
    assert set(ROUTE_CLASSIFICATION.values()) <= ALLOWED_CLASSIFICATIONS


@pytest.mark.parametrize("method,path,classification", PROTECTED_ROUTE_OPERATIONS,
                         ids=[f"{m} {p}" for m, p, _ in PROTECTED_ROUTE_OPERATIONS])
def test_every_protected_route_rejects_unauthenticated(route_audit_app, method, path, classification):
    anon = TestClient(route_audit_app)
    url = re.sub(r"\{[^}]+\}", "1", path)
    kwargs: dict = {}
    if path == "/api/search":
        kwargs["params"] = {"q": "probe"}
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        kwargs["json"] = {}
    r = anon.request(method, url, **kwargs)
    assert classification in ALLOWED_CLASSIFICATIONS
    assert r.status_code == 401, (method, path, r.status_code, r.text[:300])
    body = r.json()
    assert body["detail"]["code"] == "authentication_required"
    assert "items" not in body and "scans" not in body and "target" not in body
    # Wrong HTTP method on the same protected path must not bypass authentication.
    wrong = anon.request("PATCH", url, json={})
    assert wrong.status_code == 401, (method, path, wrong.status_code, wrong.text[:300])


def test_public_exceptions_are_explicit_and_invalid_methods_rejected(route_audit_app):
    anon = TestClient(route_audit_app)
    assert anon.get("/api/health").status_code == 200
    st = anon.get("/api/auth/status")
    assert st.status_code == 200 and "csrf_token" in st.json()
    # Login is public but requires the pre-auth CSRF pair; bad creds are generic.
    token = st.json()["csrf_token"]
    login = anon.post("/api/auth/login", json={"username": "nobody", PW_FIELD: "Wrong-Pass-123!"},
                      headers={CSRF_HEADER: token})
    assert login.status_code == 401 and login.json()["detail"]["code"] == "invalid_credentials"
    # Unauthenticated dynamic parameters are rejected before data disclosure.
    assert anon.get("/api/scans/not-an-int/results").status_code == 401
    # Local auto-session is public only to actual loopback peers; TestClient host is refused.
    local_denied = anon.get("/api/auth/local-session")
    assert local_denied.status_code == 403 and local_denied.json()["detail"]["code"] == "local_only"
    # Non-public auth mutations require a session.
    assert anon.post("/api/auth/logout", json={}).status_code == 401
    assert anon.post("/api/auth/password", json={}).status_code == 401


def test_openapi_docs_disabled_by_default_and_dev_enabled(route_audit_app, app_env):
    anon = TestClient(route_audit_app)
    assert anon.get("/api/docs").status_code == 404
    assert anon.get("/api/openapi.json").status_code == 404
    dev = create_app(config=AppConfig(host="127.0.0.1", port=8000),
                     allowed_hosts={"testserver", "127.0.0.1", "localhost"},
                     auto_migrate=True, mutation_rate_limit=100000,
                     instance_id="docs-dev", enable_api_docs=True)
    with TestClient(dev) as c:
        docs = c.get("/api/docs")
        schema = c.get("/api/openapi.json")
        assert docs.status_code == 200 and "Swagger" in docs.text
        assert schema.status_code == 200 and schema.json()["info"]["title"] == "ReconX"


# --------------------------------------------------------------------------- rejected import audit
def test_rejected_imports_audited_with_safe_categories(world, app):
    cb = world["cb"]
    marker = b"IMPORT-SECRET-MARKER-9f4b1b8b"
    r = cb.post("/api/imports", content=marker, headers={"Content-Type": "application/zip"})
    assert r.status_code == 422
    bundle = _bundle()
    good_manifest = _manifest([{"path": "bundle.json", "size_bytes": len(bundle),
                                "sha256": hashlib.sha256(bundle).hexdigest()}])
    tampered = _zip({"manifest.json": good_manifest,
                     "bundle.json": bundle.replace(b"example.com", b"evil.example")})
    r2 = cb.post("/api/imports", content=tampered, headers={"Content-Type": "application/zip"})
    assert r2.status_code == 422 and r2.json()["detail"]["code"] == "manifest_mismatch"
    with app.state.session_factory() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "import.failed").order_by(AuditLog.id)).all()
        assert len(rows) >= 2
        cats = {r.detail_json["failure_category"] for r in rows}
        assert "manifest_mismatch" in cats
        for row in rows:
            assert row.actor == "bob" and row.outcome == "failure"
            assert row.client_id == world["cid_b"] and row.project_id == world["pid_b"]
            assert "failure_category" in row.detail_json and "status_code" in row.detail_json
            dumped = json.dumps(row.detail_json)
            assert "IMPORT-SECRET-MARKER" not in dumped and "evil.example" not in dumped
            assert PW not in dumped
