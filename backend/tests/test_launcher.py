"""Launcher CLI tests: real backend subprocess, isolated data dirs and ports.

Covers: start/status/stop/restart, duplicate-instance protection, stale PID
cleanup, foreign-PID safety (never signal unrelated processes), port fallback,
browser opening only after /api/health succeeds, scan/scans/tools/reports/db CLI.
"""

from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
VENV_PY = REPO_ROOT / ".venv" / "bin" / "python"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def rx(data: Path, cfg: Path, *args: str, env_extra: dict | None = None, timeout: int = 90,
       input_text: str | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for k in ("RECONX_DATABASE_URL", "RECONX_PORT", "RECONX_HOST", "RECONX_INSTANCE_ID",
              "RECONX_PYTHON", "RECONX_BROWSER", "RECONX_TESTSSL"):
        env.pop(k, None)
    env.update(
        RECONX_HOME=str(REPO_ROOT),
        RECONX_DATA_DIR=str(data),
        RECONX_CONFIG_DIR=str(cfg),
        RECONX_PYTHON=str(VENV_PY),
    )
    if env_extra:
        env.update({k: str(v) for k, v in env_extra.items()})
    return subprocess.run(
        [str(VENV_PY), "-m", "reconx.cli.launcher", *args],
        env=env, capture_output=True, text=True, timeout=timeout, cwd=str(REPO_ROOT),
        input=input_text,
    )


TEST_PW = "-".join(("Cli", "Guard", "Pass", "123!"))


def bootstrap_admin(data: Path, cfg: Path, username: str = "admin") -> None:
    p = rx(data, cfg, "auth", "init", "--username", username,
           input_text=f"{TEST_PW}\n{TEST_PW}\n")
    assert p.returncode == 0, p.stderr + p.stdout


def cli_login(data: Path, cfg: Path, username: str = "admin") -> None:
    p = rx(data, cfg, "auth", "login", "--username", username, input_text=f"{TEST_PW}\n")
    assert p.returncode == 0, p.stderr + p.stdout


def health(port: int) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=3) as r:
            return json.loads(r.read())
    except Exception:
        return None


def read_pidfile(data: Path) -> dict:
    return json.loads((data / "run" / "reconx.pid").read_text())


def wait_for(pred, timeout: float = 6.0, interval: float = 0.1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = pred()
        if val:
            return val
        time.sleep(interval)
    raise AssertionError("condition not met in time")


def _proc_count(port: int) -> int:
    count = 0
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            cmd = Path(f"/proc/{entry}/cmdline").read_bytes().decode(errors="replace")
        except OSError:
            continue
        if "reconx.server" in cmd and str(port) in cmd:
            count += 1
    return count


@pytest.fixture()
def env(tmp_path):
    data = tmp_path / "data"
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    yield {"data": data, "config": cfg, "tmp": tmp_path}
    rx(data, cfg, "stop", timeout=30)


# --------------------------------------------------------------------------- basics
def test_version_help_and_unknown_command(env):
    from reconx import __version__

    p = rx(env["data"], env["config"], "--version")
    assert p.returncode == 0 and f"reconx {__version__}" in p.stdout
    p = rx(env["data"], env["config"], "version")
    assert p.returncode == 0 and __version__ in p.stdout
    p = rx(env["data"], env["config"], "help")
    assert p.returncode == 0
    assert "Usage:" in p.stdout and "reconx scan <target>" in p.stdout and "reconx stop" in p.stdout
    p = rx(env["data"], env["config"], "frobnicate")
    assert p.returncode == 2  # argparse usage error


def test_status_when_stopped_exits_3(env):
    p = rx(env["data"], env["config"], "status")
    assert p.returncode == 3 and "not running" in p.stdout
    p = rx(env["data"], env["config"], "status", "--json")
    assert p.returncode == 3 and json.loads(p.stdout)["running"] is False
    p = rx(env["data"], env["config"], "stop")
    assert p.returncode == 0 and "not running" in p.stdout


def test_start_status_stop_lifecycle(env):
    data, cfg, port = env["data"], env["config"], free_port()
    p = rx(data, cfg, "start", "--no-browser", "--port", str(port))
    assert p.returncode == 0, p.stderr
    assert f"http://127.0.0.1:{port}" in p.stdout
    assert "started" in p.stdout
    assert "opened in the default browser" not in p.stdout

    state = read_pidfile(data)
    assert state["app"] == "reconx" and state["port"] == port and state["host"] == "127.0.0.1"
    assert state["pid"] > 0 and state["instance_id"] and state["started_at"]
    assert state["url"] == f"http://127.0.0.1:{port}"

    h = health(port)
    assert h and h["status"] == "ok" and h["instance_id"] == state["instance_id"]
    assert h["pid"] == state["pid"]

    s = rx(data, cfg, "status")
    assert s.returncode == 0
    assert "running" in s.stdout and f"http://127.0.0.1:{port}" in s.stdout
    assert "DB:        ok" in s.stdout

    sj = json.loads(rx(data, cfg, "status", "--json").stdout)
    assert sj["running"] is True and sj["pid"] == state["pid"] and sj["health"]["status"] == "ok"

    # logs exist
    for name in ("backend.log", "application.log"):
        assert (data / "logs" / name).is_file()
    assert "reconx.api" in (data / "logs" / "application.log").read_text()

    st = rx(data, cfg, "stop")
    assert st.returncode == 0 and f"pid {state['pid']}" in st.stdout
    assert not (data / "run" / "reconx.pid").exists()
    assert health(port) is None  # server really gone
    assert rx(data, cfg, "status").returncode == 3


def test_duplicate_start_does_not_spawn_second_process(env):
    data, cfg, port = env["data"], env["config"], free_port()
    assert rx(data, cfg, "start", "--no-browser", "--port", str(port)).returncode == 0
    first = read_pidfile(data)

    second = rx(data, cfg, "start", "--no-browser", "--port", str(port))
    assert second.returncode == 0
    assert "already running" in second.stdout
    assert f"pid {first['pid']}" in second.stdout
    assert read_pidfile(data)["pid"] == first["pid"]
    assert _proc_count(port) == 1
    assert health(port)["instance_id"] == first["instance_id"]


def test_restart_gets_new_pid(env):
    data, cfg, port = env["data"], env["config"], free_port()
    assert rx(data, cfg, "start", "--no-browser", "--port", str(port)).returncode == 0
    old = read_pidfile(data)["pid"]
    p = rx(data, cfg, "restart", "--no-browser", "--port", str(port))
    assert p.returncode == 0, p.stderr
    new = read_pidfile(data)["pid"]
    assert new != old
    assert not Path(f"/proc/{old}").exists() or read_pidfile(data)["pid"] == new
    h = health(port)
    assert h and h["status"] == "ok" and h["pid"] == new
    assert _proc_count(port) == 1


# --------------------------------------------------------------------------- pidfile safety
def test_stale_pidfile_is_cleaned_on_start(env):
    data, cfg, port = env["data"], env["config"], free_port()
    helper = subprocess.Popen(["true"])
    helper.wait()
    dead_pid = helper.pid
    (data / "run").mkdir(parents=True, exist_ok=True)
    (data / "run" / "reconx.pid").write_text(json.dumps({
        "app": "reconx", "pid": dead_pid, "port": port, "host": "127.0.0.1",
        "instance_id": "deadbeef" * 4, "started_at": "2026-01-01T00:00:00Z",
    }))
    p = rx(data, cfg, "start", "--no-browser", "--port", str(port))
    assert p.returncode == 0, p.stderr
    assert "stale PID file" in p.stdout
    assert read_pidfile(data)["pid"] != dead_pid
    assert health(port)["status"] == "ok"


def test_foreign_pid_file_never_signalled(env):
    data, cfg = env["data"], env["config"]
    victim = subprocess.Popen(["sleep", "120"])
    try:
        (data / "run").mkdir(parents=True, exist_ok=True)
        (data / "run" / "reconx.pid").write_text(json.dumps({
            "app": "reconx", "pid": victim.pid, "port": free_port(), "host": "127.0.0.1",
            "instance_id": "not-this-process", "started_at": "2026-01-01T00:00:00Z",
        }))
        p = rx(data, cfg, "stop")
        assert p.returncode == 1
        assert "Refusing to signal" in p.stderr and "not a ReconX process" in p.stderr
        assert victim.poll() is None  # stray process untouched
        assert not (data / "run" / "reconx.pid").exists()  # stale state removed

        # start must also leave the foreign process alone and ignore its stale state
        port = free_port()
        (data / "run" / "reconx.pid").write_text(json.dumps({
            "app": "reconx", "pid": victim.pid, "port": free_port(), "host": "127.0.0.1",
            "instance_id": "not-this-process", "started_at": "2026-01-01T00:00:00Z",
        }))
        s = rx(data, cfg, "start", "--no-browser", "--port", str(port))
        assert s.returncode == 0, s.stderr
        assert "Ignoring stale PID file" in s.stdout
        assert victim.poll() is None
        live = read_pidfile(data)
        assert live["pid"] != victim.pid and health(port)["status"] == "ok"
        rx(data, cfg, "stop")
        assert victim.poll() is None
    finally:
        if victim.poll() is None:
            victim.terminate()
            victim.wait(timeout=5)


# --------------------------------------------------------------------------- ports
def test_port_conflict_falls_back_or_errors_strictly(env):
    data, cfg = env["data"], env["config"]
    blocker = None
    busy = 0
    for _ in range(50):
        cand = free_port()
        if cand >= 65000:
            continue
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", cand + 1))
            probe.close()
        except OSError:
            probe.close()
            continue
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", cand))
        blocker.listen(1)
        busy = cand
        break
    assert blocker is not None, "no free port pair found"
    try:
        # configured default port is busy -> fallback to next free port
        cfg.joinpath("config.toml").write_text(f'[server]\nhost = "127.0.0.1"\nport = {busy}\n[ui]\nopen_browser = false\n')
        p = rx(data, cfg, "start", "--no-browser")
        assert p.returncode == 0, p.stderr
        assert f"Port {busy} is in use; using port {busy + 1}" in p.stdout
        state = read_pidfile(data)
        assert state["port"] == busy + 1
        assert health(busy + 1)["status"] == "ok"
        rx(data, cfg, "stop")

        # explicit --port is strict and must not touch the foreign listener
        p = rx(data, cfg, "start", "--no-browser", "--port", str(busy))
        assert p.returncode == 1
        assert f"Port {busy} is already in use" in p.stderr
        assert not (data / "run" / "reconx.pid").exists()
    finally:
        blocker.close()


# --------------------------------------------------------------------------- browser
def test_browser_opens_only_after_health_ok_and_not_twice(env):
    data, cfg, port = env["data"], env["config"], free_port()
    stub = env["tmp"] / "browser-stub.sh"
    out = env["tmp"] / "browser-called.log"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        'url="$1"\n'
        f'printf \'%s\\n\' "$url" >> "{out}"\n'
        f'curl -s -m 5 "$url/api/health" > "{out}.health" || echo \'{{"status":"unreachable"}}\' > "{out}.health"\n'
    )
    stub.chmod(0o755)
    extra = {"RECONX_BROWSER": str(stub)}

    p = rx(data, cfg, "start", "--port", str(port), env_extra=extra)
    assert p.returncode == 0, p.stderr
    assert "Dashboard opened in the default browser." in p.stdout
    assert f"http://127.0.0.1:{port}" in p.stdout
    wait_for(lambda: out.exists() and out.read_text().strip())
    assert out.read_text().splitlines() == [f"http://127.0.0.1:{port}"]

    # proof the browser was called only after the backend was healthy:
    probed = wait_for(lambda: Path(str(out) + ".health").read_text().strip() if Path(str(out) + ".health").exists() else None)
    assert json.loads(probed)["status"] == "ok"

    # second start: already running -> no new browser tab
    p2 = rx(data, cfg, "start", "--port", str(port), env_extra=extra)
    assert p2.returncode == 0 and "already running" in p2.stdout
    time.sleep(0.4)
    assert len(out.read_text().splitlines()) == 1

    # --no-browser never calls the browser
    rx(data, cfg, "stop")
    out.unlink()
    p3 = rx(data, cfg, "start", "--no-browser", "--port", str(port), env_extra=extra)
    assert p3.returncode == 0
    time.sleep(0.4)
    assert not out.exists()


def test_no_browser_without_display_or_override(env):
    data, cfg, port = env["data"], env["config"], free_port()
    env_clean = {"DISPLAY": "", "WAYLAND_DISPLAY": "", "RECONX_BROWSER": ""}
    p = rx(data, cfg, "start", "--port", str(port), env_extra=env_clean)
    assert p.returncode == 0, p.stderr
    assert "No graphical session detected" in p.stdout


# --------------------------------------------------------------------------- scan / reports / tools / db
def test_scan_cli_end_to_end(env):
    data, cfg, port = env["data"], env["config"], free_port()
    assert rx(data, cfg, "start", "--no-browser", "--port", str(port)).returncode == 0
    bootstrap_admin(data, cfg)
    cli_login(data, cfg)

    p = rx(data, cfg, "scan", "example.com", "--wait")
    assert p.returncode == 0, p.stderr
    assert "queued" in p.stdout and "scope_check: completed" in p.stdout
    assert "completed" in p.stdout

    p = rx(data, cfg, "scan", "10.0.0.5")
    assert p.returncode == 1 and "non-public address" in p.stderr

    p = rx(data, cfg, "scan", "example.com", "--active")
    assert p.returncode == 2 and "--authorize" in p.stderr

    p = rx(data, cfg, "scan", "example.com", "--active", "--authorize", "--wait")
    assert p.returncode == 0, p.stderr

    p = rx(data, cfg, "scan", "192.0.2.10", "--json")
    assert p.returncode == 0
    created = json.loads(p.stdout)
    assert created["target"] == "192.0.2.10" and created["modules"][0]["name"] == "scope_check"

    p = rx(data, cfg, "scans")
    assert p.returncode == 0 and "example.com" in p.stdout and "192.0.2.10" in p.stdout
    again = json.loads(rx(data, cfg, "scans", "--json").stdout)
    assert again["total"] == 3 and len(again["items"]) == 3

    p = rx(data, cfg, "reports")
    assert p.returncode == 0 and "No reports generated yet" in p.stdout

    p = rx(data, cfg, "tools")
    assert p.returncode == 0 and "subfinder" in p.stdout and "tools available" in p.stdout

    fake_root = env["tmp"] / "no-remote-root"
    fake_root.mkdir()
    subprocess.run(["git", "init", "-q", str(fake_root)], check=True)
    p = rx(data, cfg, "update", env_extra={"RECONX_HOME": str(fake_root)})
    assert p.returncode == 0 and "No git remote configured" in p.stdout

    logs = data / "logs"
    assert (logs / "scan.log").is_file() and "scan_id=" in (logs / "scan.log").read_text()
    assert (logs / "backend.log").is_file() and "reconx" in (logs / "backend.log").read_text().lower()


def test_scan_auto_starts_backend_headless(env):
    data, cfg = env["data"], env["config"]
    bootstrap_admin(data, cfg)
    port = free_port()
    assert rx(data, cfg, "start", "--no-browser", "--port", str(port)).returncode == 0
    cli_login(data, cfg)
    assert rx(data, cfg, "stop").returncode == 0
    p = rx(data, cfg, "scan", "example.com", "--wait")
    assert p.returncode == 0, p.stderr
    assert "not running - starting it (browser suppressed)" in p.stdout
    assert "scope_check: completed" in p.stdout
    assert read_pidfile(data)["pid"] > 0


def test_db_cli_migrate_backup_restore(env):
    data, cfg = env["data"], env["config"]
    p = rx(data, cfg, "db", "migrate")
    assert p.returncode == 0, p.stderr
    assert "0003" in p.stdout
    p = rx(data, cfg, "db", "status")
    assert p.returncode == 0 and "Revision:  0003" in p.stdout and "30/30 expected" in p.stdout

    p = rx(data, cfg, "db", "backup", "--label", "pytest")
    assert p.returncode == 0 and "Backup written" in p.stdout
    backups = sorted((data / "backups").glob("reconx-*-pytest.db"))
    assert len(backups) == 1
    p = rx(data, cfg, "db", "backups")
    assert p.returncode == 0 and backups[0].name in p.stdout

    # restore refused while server is running
    port = free_port()
    assert rx(data, cfg, "start", "--no-browser", "--port", str(port)).returncode == 0
    p = rx(data, cfg, "db", "restore", str(backups[0]))
    assert p.returncode == 1 and "stop ReconX" in p.stderr
    assert rx(data, cfg, "stop").returncode == 0

    p = rx(data, cfg, "db", "restore", str(backups[0]))
    assert p.returncode == 0, p.stderr
    assert "Restored" in p.stdout and "Previous database saved" in p.stdout
    assert list((data / "backups").glob("reconx-*-pre-restore.db"))
    assert rx(data, cfg, "db", "status").returncode == 0
