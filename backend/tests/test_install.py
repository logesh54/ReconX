"""Installer / uninstaller / testssl fetcher tests.

The installer test performs a real install into a temporary prefix: copies the
backend, builds a venv (uv/pip), copies the built frontend, initializes the DB,
installs the launcher, starts the installed server, then uninstalls it.
"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import tarfile
import time
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PINNED_TESTSSL_SHA = "23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run(cmd: list[str], *, env: dict | None = None, cwd: str | None = None, timeout: int = 600):
    return subprocess.run(cmd, env=env, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def clean_env(tmp_path: Path, **extra) -> dict:
    env = os.environ.copy()
    for k in ("RECONX_HOME", "RECONX_PYTHON", "RECONX_PORT", "RECONX_HOST", "RECONX_DATABASE_URL",
              "RECONX_INSTANCE_ID", "RECONX_BROWSER", "RECONX_TESTSSL", "RECONX_TOOL_DIRS"):
        env.pop(k, None)
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env["HOME"] = str(home)
    env.update({k: str(v) for k, v in extra.items()})
    return env


# --------------------------------------------------------------------------- fetch_testssl.sh
def _make_fake_release(tmp_path: Path) -> tuple[Path, str]:
    src = tmp_path / "src"
    pkg = src / "testssl.sh-test"
    pkg.mkdir(parents=True)
    script = pkg / "testssl.sh"
    script.write_text("#!/usr/bin/env bash\necho 'testssl.sh fake 1.2.3'\n")
    script.chmod(0o755)
    (pkg / "README.md").write_text("fake release\n")
    tar_path = tmp_path / "fake-testssl.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(pkg, arcname="testssl.sh-test")
    sha = hashlib.sha256(tar_path.read_bytes()).hexdigest()
    return tar_path, sha


def test_fetch_testssl_verifies_checksum_and_installs(tmp_path):
    tar_path, sha = _make_fake_release(tmp_path)
    fetch = REPO_ROOT / "scripts" / "fetch_testssl.sh"
    tools = tmp_path / "tools"

    # wrong checksum -> refused, nothing extracted
    p = run(["bash", str(fetch), "--dest", str(tools), "--url", tar_path.as_uri(),
             "--sha256", "0" * 64, "--version", "test"])
    assert p.returncode == 4, p.stdout + p.stderr
    assert "MISMATCH" in p.stderr and "refusing to install" in p.stderr.lower()
    assert not (tools / "testssl.sh-test").exists()

    # malformed checksum -> usage error
    p = run(["bash", str(fetch), "--dest", str(tools), "--url", tar_path.as_uri(), "--sha256", "nope"])
    assert p.returncode == 2

    # correct checksum -> verified, extracted, manifest recorded
    manifest = tools / "manifest.json"
    p = run(["bash", str(fetch), "--dest", str(tools), "--url", tar_path.as_uri(),
             "--sha256", sha, "--version", "test", "--manifest", str(manifest)])
    assert p.returncode == 0, p.stderr
    assert "SHA-256 verified" in p.stdout
    target = tools / "testssl.sh-test"
    assert (target / "testssl.sh").is_file() and os.access(target / "testssl.sh", os.X_OK)
    assert (target / ".reconx-verified").is_file()
    assert (target / "README.md").is_file()
    entry = json.loads(manifest.read_text())["tools"][0]
    assert entry["name"] == "testssl" and entry["sha256"] == sha and entry["verified"] is True
    assert entry["path"] == str(target / "testssl.sh")

    # already installed -> skipped without downloading
    p = run(["bash", str(fetch), "--dest", str(tools), "--url", "file:///nonexistent.tar.gz",
             "--sha256", sha, "--version", "test"])
    assert p.returncode == 0 and "already installed" in p.stdout


def test_repo_pins_testssl_checksum_consistently(tmp_path):
    checks = (REPO_ROOT / "tools" / "checksums.txt").read_text()
    lines = [l for l in checks.splitlines() if "testssl.sh@" in l]
    assert len(lines) == 1
    sha, name, url = lines[0].split()
    assert sha == PINNED_TESTSSL_SHA and name == "testssl.sh@v3.2.5"
    assert url.endswith("/v3.2.5.tar.gz")
    fetch = (REPO_ROOT / "scripts" / "fetch_testssl.sh").read_text()
    assert PINNED_TESTSSL_SHA in fetch  # pinned default inside the fetcher


# --------------------------------------------------------------------------- installer
@pytest.mark.slow
def test_installer_prefix_install_start_and_uninstall(tmp_path):
    prefix = tmp_path / "opt" / "reconx"
    bin_dir = tmp_path / "bin"
    data = tmp_path / "data"
    cfg = tmp_path / "cfg"
    env = clean_env(tmp_path, RECONX_DATA_DIR=data, RECONX_CONFIG_DIR=cfg)

    p = run(
        ["bash", str(REPO_ROOT / "install.sh"), "--source", str(REPO_ROOT),
         "--prefix", str(prefix), "--bin-dir", str(bin_dir),
         "--skip-frontend-build", "--skip-testssl", "--quiet"],
        env=env, cwd=str(tmp_path),
    )
    assert p.returncode == 0, f"stdout:\n{p.stdout}\nstderr:\n{p.stderr}"

    wrapper = bin_dir / "reconx"
    assert wrapper.is_file() and os.access(wrapper, os.X_OK)
    assert "reconx-launcher" in wrapper.read_text()
    assert (prefix / "backend" / "reconx" / "server.py").is_file()
    assert (prefix / "backend" / "migrations" / "versions" / "0001_initial_schema.py").is_file()
    assert (prefix / "frontend" / "dist" / "index.html").is_file()
    assert (prefix / "venv" / "bin" / "python").is_file()
    assert (prefix / "scripts" / "fetch_testssl.sh").is_file()
    assert (prefix / "uninstall.sh").is_file() and os.access(prefix / "uninstall.sh", os.X_OK)
    assert (cfg / "config.toml").is_file()
    assert oct((cfg / "config.toml").stat().st_mode)[-3:] == "600"
    assert (data / "reconx.db").is_file()
    for sub in ("logs", "reports", "backups", "run"):
        assert (data / sub).is_dir()
    for d in (data, data / "logs", data / "reports", data / "backups", data / "run", cfg):
        assert oct(d.stat().st_mode)[-3:] == "700", (d, oct(d.stat().st_mode))

    con = sqlite3.connect(data / "reconx.db")
    try:
        assert con.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0001"
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"scans", "scan_modules", "targets", "application_settings"} <= tables
    finally:
        con.close()

    # installed launcher runs from the installed prefix
    from reconx import __version__

    v = run([str(wrapper), "--version"], env=env)
    assert v.returncode == 0 and __version__ in v.stdout
    st = run([str(wrapper), "status", "--json"], env=env)
    assert st.returncode == 3 and json.loads(st.stdout)["running"] is False

    port = free_port()
    start = run([str(wrapper), "start", "--no-browser", "--port", str(port)], env=env, timeout=90)
    assert start.returncode == 0, start.stdout + start.stderr
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=5) as r:
            h = json.loads(r.read())
        assert h["status"] == "ok" and h["pid"] > 0
        pid = h["pid"]
        environ = Path(f"/proc/{pid}/environ").read_bytes().decode(errors="replace")
        assert f"RECONX_HOME={prefix}" in environ  # installed runtime, not the source checkout
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().decode(errors="replace")
        assert str(prefix / "venv") in cmdline
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
            html = r.read().decode(errors="replace")
        assert "<div id=\"root\">" in html and "ReconX" in html
        # installed launcher can run a scan end-to-end
        sc = run([str(wrapper), "scan", "example.com", "--wait"], env=env, timeout=60)
        assert sc.returncode == 0 and "completed" in sc.stdout
        # a backup is created by `reconx db backup`
        bk = run([str(wrapper), "db", "backup", "--label", "installtest"], env=env)
        assert bk.returncode == 0 and list((data / "backups").glob("reconx-*-installtest.db"))
    finally:
        stop = run([str(wrapper), "stop"], env=env)
        assert stop.returncode == 0, stop.stderr

    # uninstall (no purge) removes program files, preserves data + config
    u = run(["bash", str(prefix / "uninstall.sh"), "--prefix", str(prefix),
             "--bin-dir", str(bin_dir), "--yes"], env=env)
    assert u.returncode == 0, u.stdout + u.stderr
    assert not prefix.exists() and not wrapper.exists()
    assert (data / "reconx.db").is_file()
    assert (cfg / "config.toml").is_file()

    # purge removes data + config
    u2 = run(["bash", str(REPO_ROOT / "uninstall.sh"), "--prefix", str(prefix),
              "--bin-dir", str(bin_dir), "--purge", "--yes"], env=env)
    assert u2.returncode == 0, u2.stdout + u2.stderr
    assert not data.exists() and not cfg.exists()


@pytest.mark.slow
def test_uninstaller_refuses_non_reconx_launcher(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    foreign = bin_dir / "reconx"
    foreign.write_text("#!/bin/sh\necho 'someone else'\n")
    prefix = tmp_path / "empty-prefix"
    env = clean_env(tmp_path, RECONX_DATA_DIR=tmp_path / "d", RECONX_CONFIG_DIR=tmp_path / "c")
    p = run(["bash", str(REPO_ROOT / "uninstall.sh"), "--prefix", str(prefix),
             "--bin-dir", str(bin_dir), "--yes"], env=env)
    assert p.returncode == 0
    assert "Not touching" in p.stdout
    assert foreign.is_file() and "someone else" in foreign.read_text()
