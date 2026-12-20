"""Shared pytest fixtures: every test gets an isolated data/config dir + database."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """Isolated XDG dirs and no stray RECONX_* overrides."""
    data = tmp_path / "data"
    cfg = tmp_path / "cfg"
    for key in ("RECONX_DATABASE_URL", "RECONX_INSTANCE_ID", "RECONX_PORT", "RECONX_HOST",
                "RECONX_BROWSER", "RECONX_PYTHON", "RECONX_TESTSSL", "RECONX_TOOL_DIRS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("RECONX_HOME", str(REPO_ROOT))
    monkeypatch.setenv("RECONX_DATA_DIR", str(data))
    monkeypatch.setenv("RECONX_CONFIG_DIR", str(cfg))
    import reconx.logging_setup as logging_setup

    logging_setup._configured = False
    return {"data": data, "config": cfg, "tmp": tmp_path}


@pytest.fixture()
def app(app_env):
    from reconx.api.app import create_app
    from reconx.config import AppConfig
    from reconx.core.tools import clear_tools_cache

    clear_tools_cache()
    application = create_app(
        config=AppConfig(host="127.0.0.1", port=8000),
        allowed_hosts={"testserver", "127.0.0.1", "localhost"},
        auto_migrate=True,
        mutation_rate_limit=100_000,
        instance_id="test-instance",
    )
    yield application
    from reconx.modules import registry

    for name in list(registry.registered_names()):
        if name.startswith("_"):
            registry.unregister(name)


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def session_factory(app):
    return app.state.session_factory


@pytest.fixture()
def venv_python() -> Path:
    py = REPO_ROOT / ".venv" / "bin" / "python"
    if not py.is_file():
        pytest.skip("run ./install.sh --user first (no .venv found)")
    return py
