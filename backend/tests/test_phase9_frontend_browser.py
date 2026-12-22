"""Automated browser integration test for workspace-switch stale-response isolation."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
SWITCH_PW = "-".join(("Browser", "Guard", "Pass", "321!"))
BROWSER_CANDIDATES = (
    os.environ.get("RECONX_TEST_CHROMIUM"),
    "/usr/bin/chromium", "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
)


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_workspace_switch_aborts_and_rejects_stale_response_in_browser(app_env):
    node = shutil.which("node")
    browser = next((p for p in BROWSER_CANDIDATES if p and Path(p).is_file()), None)
    if node is None or browser is None:
        pytest.skip("node and a Chromium/Chrome binary are required for the browser workspace-switch test")
    dist_js = list((REPO_ROOT / "frontend" / "dist" / "assets").glob("*.js"))
    if not dist_js:
        pytest.skip("frontend production build missing; run npm run build")

    from reconx.core.auth import ROLE_CLIENT_ADMIN, create_user
    from reconx.core.storage import ensure_client_storage
    from reconx.db.base import make_engine, make_session_factory
    from reconx.db.migrate import upgrade
    from reconx.db.models import Client, ClientMembership, Project

    upgrade()
    engine = make_engine()
    try:
        sf = make_session_factory(engine)
        with sf() as db:
            user = create_user(db, username="switchadmin", password=SWITCH_PW,
                               display_name="Switch Admin")
            ids = {}
            for tag, cname, pname in (
                ("a", "Switch Alpha", "Alpha Project"),
                ("b", "Switch Beta", "Beta Project"),
            ):
                c = Client(name=cname, slug=f"switch-{tag}", created_by_user_id=user.id)
                db.add(c)
                db.flush()
                p = Project(client_id=c.id, name=pname, slug=f"project-{tag}",
                            created_by_user_id=user.id)
                db.add(p)
                db.flush()
                ensure_client_storage(c.id, name=c.name, slug=c.slug)
                db.add(ClientMembership(user_id=user.id, client_id=c.id,
                                        role=ROLE_CLIENT_ADMIN, created_by_user_id=user.id))
                ids[tag] = (c.id, p.id)
            db.commit()
    finally:
        engine.dispose()

    port = _free_port()
    env = os.environ.copy()
    env.update({
        "RECONX_HOME": str(REPO_ROOT),
        "RECONX_DATA_DIR": str(app_env["data"]),
        "RECONX_CONFIG_DIR": str(app_env["config"]),
        "RECONX_PYTHON": sys.executable,
    })
    for key in ("RECONX_ENABLE_API_DOCS", "RECONX_DATABASE_URL", "RECONX_INSTANCE_ID",
                "RECONX_PORT", "RECONX_HOST"):
        env.pop(key, None)
    log_path = app_env["tmp"] / "browser-server.log"
    log_file = log_path.open("wb")
    proc = subprocess.Popen(
        [sys.executable, "-m", "reconx.server", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(BACKEND_DIR), env=env, stdout=log_file, stderr=subprocess.STDOUT,
    )
    try:
        deadline = time.monotonic() + 20
        ready = False
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=1) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                pass
            time.sleep(0.15)
        if not ready:
            log_file.flush()
            detail = log_path.read_text(errors="replace")[-2500:]
            raise AssertionError(f"temp browser server failed to start: {detail}")

        node_env = env.copy()
        node_env.update({
            "RECONX_TEST_URL": f"http://127.0.0.1:{port}",
            "RECONX_TEST_USER": "switchadmin",
            "RECONX_TEST_PASSWORD": SWITCH_PW,
            "RECONX_TEST_CLIENT_A": str(ids["a"][0]),
            "RECONX_TEST_PROJECT_A": str(ids["a"][1]),
            "RECONX_TEST_CLIENT_B": str(ids["b"][0]),
            "RECONX_TEST_PROJECT_B": str(ids["b"][1]),
            "RECONX_TEST_CHROMIUM": browser,
        })
        res = subprocess.run(
            [node, str(REPO_ROOT / "frontend" / "tests" / "workspace_switch_browser.mjs")],
            cwd=str(REPO_ROOT), env=node_env, capture_output=True, text=True, timeout=90,
        )
        assert res.returncode == 0, (
            f"browser workspace-switch test failed\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
        lines = [ln for ln in res.stdout.splitlines() if ln.strip().startswith("{")]
        assert lines, res.stdout
        result = json.loads(lines[-1])
        assert result["ok"] is True and result["staleARejected"] is True
        assert result["bDashboardRequests"] >= 1 and result["moduleRequestClientB"] is True
        assert result["finalClient"] == str(ids["b"][0])
        assert result["finalProject"] == str(ids["b"][1])
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        log_file.close()
