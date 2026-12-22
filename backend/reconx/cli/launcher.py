"""ReconX launcher CLI (`reconx`).

Runs with the *system* Python: standard library + `reconx.paths/config/tools`
(which are stdlib-only). The backend server is started with the application
virtualenv interpreter as a detached session (`start_new_session=True`).

Safety rules:
  * a PID file is trusted only if the process carries our random
    RECONX_INSTANCE_ID in its environment (and/or answers /api/health with the
    same instance id); anything else is treated as a foreign process and is
    NEVER signalled
  * stop terminates only the verified process group we spawned
  * the browser is opened only after /api/health reports status=ok
  * port conflicts auto-fallback (default port +1..+10); `--port N` is strict
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import shlex
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .. import __version__
from ..config import AppConfig, is_loopback_host, load_config
from ..paths import (
    app_root,
    backups_dir,
    config_file,
    data_dir,
    db_path,
    ensure_data_dirs,
    lock_file,
    logs_dir,
    pid_file,
    reports_dir,
)

HELP_TEXT = f"""\
ReconX {__version__} - local domain & IP intelligence reconnaissance platform

Usage:
  reconx                          Start ReconX and open the dashboard
  reconx start [--port N] [--no-browser]
                                  Start the backend (opens dashboard when ready)
  reconx stop                     Stop the running ReconX backend
  reconx restart [--port N] [--no-browser]
                                  Restart the backend
  reconx status [--json]          Show process/health status (exit 3 if stopped)
  reconx scan <target> [options]  Create a scan for a domain, IPv4 or IPv6 target
        --profile, -p <id>        quick_recon (default), full_passive, domain_intelligence,
                                  ip_intelligence, infrastructure_discovery, custom
        --active                  Active reconnaissance (requires --authorize)
        --authorize               Confirm you are authorized to test the target
        --note <text>             Scope/authorization note stored with the scan
        --wait                    Follow the scan until it finishes
        --json                    Machine-readable output
  reconx scans [--limit N] [--json]
                                  List recent scans
  reconx reports [--json]         List generated report files
  reconx db migrate [--no-backup] Run pending database migrations
  reconx db backup [--label L]    Back up the SQLite database
  reconx db backups [--json]      List database backups
  reconx db restore <file>        Restore a backup (stops not required, server must be stopped)
  reconx db status [--json]       Database revision / schema status
  reconx tools [--json]           External tool availability matrix
  reconx update                   Pull updates (git) and reinstall
  reconx version                  Print version
  reconx help                     Show this help

Files:
  data dir      {data_dir()}
  config        {config_file()}
  reports       {reports_dir()}
  logs          {logs_dir()}

Environment:
  RECONX_HOME        application root (set by the installed launcher)
  RECONX_DATA_DIR    override the data directory
  RECONX_CONFIG_DIR  override the config directory
  RECONX_BROWSER     command used to open the dashboard (default: xdg-open)
  RECONX_PORT        override configured port
"""

TERMINAL_SCAN_STATES = ("completed", "failed", "cancelled")


class LauncherError(RuntimeError):
    pass


class ApiError(RuntimeError):
    def __init__(self, status: int, message: str, detail: Any = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.detail = detail or {}


# --------------------------------------------------------------------------- utils
def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _log(message: str) -> None:
    """Append a launcher event to application.log (best effort)."""
    try:
        logs_dir().mkdir(parents=True, exist_ok=True)
        with open(logs_dir() / "application.log", "a", encoding="utf-8") as fh:
            fh.write(f"{_now_iso()} INFO reconx.launcher {message}\n")
    except OSError:
        pass


@contextlib.contextmanager
def _locked() -> Iterator[None]:
    ensure_data_dirs()
    fh = open(lock_file(), "a+")
    try:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise LauncherError("Another reconx command is already in progress.") from None
        try:
            yield
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _proc_has_env(pid: int, key: str, value: str) -> bool:
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError:
        return False
    return f"{key}={value}".encode() in raw.split(b"\0")


def _tail(path: Path, lines: int = 15) -> str:
    try:
        data = path.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(data[-lines:])
    except OSError:
        return "(no log output)"


def _cli_session_path() -> Path:
    return config_file().parent / "cli-session.json"


def _cli_session() -> dict | None:
    try:
        p = _cli_session_path()
        if p.is_file():
            data = json.loads(p.read_text())
            if isinstance(data, dict) and data.get("session"):
                return data
    except Exception:
        pass
    return None


def _auto_cli_session(port: int) -> dict | None:
    """No-login local CLI session: fetch the loopback auto-session and store it mode 600."""
    url = f"http://127.0.0.1:{port}/api/auth/local-session"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace") or "{}")
            set_cookies = resp.headers.get_all("Set-Cookie") or []
    except Exception:
        return None
    raw_token = None
    for header in set_cookies:
        first = header.split(";", 1)[0].strip()
        if first.startswith("reconx_session="):
            raw_token = first.split("=", 1)[1]
            break
    if not raw_token or not isinstance(data, dict) or not data.get("csrf_token"):
        return None
    user = data.get("user") or {}
    clients = (data.get("workspaces") or {}).get("clients") or []
    client_id = project_id = None
    if clients:
        client_id = clients[0].get("client_id")
        projects = clients[0].get("projects") or []
        if projects:
            project_id = projects[0].get("project_id")
    sess = {"session": raw_token, "csrf_token": data["csrf_token"],
            "username": user.get("username"), "client_id": client_id,
            "project_id": project_id}
    try:
        p = _cli_session_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(sess))
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        os.chmod(p, 0o600)
    except OSError:
        pass
    return sess


def _session_headers(mutating: bool = False, *, required: bool = True) -> dict:
    s = _cli_session()
    if not s:
        try:
            state, status = _read_state()
            if status == "ours" and state and state.get("port"):
                s = _auto_cli_session(int(state["port"]))
        except Exception:
            s = None
    if not s:
        if required:
            raise ApiError(401, "Local ReconX session unavailable. Start ReconX on this host and retry.")
        return {}
    h = {"Cookie": f"reconx_session={s['session']}"}
    if mutating:
        h["X-CSRF-Token"] = s.get("csrf_token", "")
    if s.get("client_id") is not None:
        h["X-Client-Id"] = str(s["client_id"])
    if s.get("project_id") is not None:
        h["X-Project-Id"] = str(s["project_id"])
    return h


def _http_json(method: str, url: str, *, body: dict | None = None, timeout: float = 10.0,
               headers: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        detail: Any = None
        try:
            payload = json.loads(raw)
            detail = payload.get("detail") if isinstance(payload, dict) else payload
        except ValueError:
            detail = raw[:400]
        msg = detail.get("message") if isinstance(detail, dict) else str(detail or f"HTTP {exc.code}")
        raise ApiError(exc.code, msg, detail) from None
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise ApiError(0, f"Cannot reach ReconX backend: {exc}") from None


def _health(port: int, *, timeout: float = 1.5, instance_id: str | None = None) -> dict | None:
    """Return /api/health JSON when the server answers and matches instance_id."""
    try:
        data = _http_json("GET", f"http://127.0.0.1:{port}/api/health", timeout=timeout)
    except ApiError:
        return None
    if not isinstance(data, dict) or data.get("app") != "reconx":
        return None
    if instance_id and data.get("instance_id") != instance_id:
        return None
    return data


def _port_free(port: int, host: str = "127.0.0.1") -> bool:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# --------------------------------------------------------------------------- state
def _read_state() -> tuple[dict | None, str]:
    """Return (state, status): status in none|corrupt|dead|ours|foreign."""
    p = pid_file()
    if not p.is_file():
        return None, "none"
    try:
        state = json.loads(p.read_text())
        pid = int(state["pid"])
        port = int(state["port"])
        assert state.get("app") == "reconx"
    except Exception:
        return None, "corrupt"
    if not _pid_alive(pid):
        return state, "dead"
    inst = state.get("instance_id") or ""
    if inst and (_proc_has_env(pid, "RECONX_INSTANCE_ID", inst) or _health(port, instance_id=inst)):
        return state, "ours"
    return state, "foreign"


def _clear_state() -> None:
    try:
        pid_file().unlink()
    except FileNotFoundError:
        pass
    except OSError:
        pass


def _state_url(state: dict) -> str:
    host = state.get("host") or "127.0.0.1"
    display = f"[{host}]" if ":" in host else host
    return f"http://{display}:{state['port']}"


def _write_state(state: dict) -> None:
    ensure_data_dirs()
    tmp = pid_file().with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    os.chmod(tmp, 0o600)
    os.replace(tmp, pid_file())


# --------------------------------------------------------------------------- process control
def _venv_python() -> Path:
    env = os.environ.get("RECONX_PYTHON")
    if env and Path(env).is_file():
        return Path(env)
    root = app_root()
    for rel in ("venv/bin/python", ".venv/bin/python"):
        cand = root / rel
        if cand.is_file():
            return cand
    raise LauncherError(
        "ReconX Python environment not found. Run ./install.sh --user (or sudo ./install.sh) first."
    )


def _server_env(instance_id: str) -> dict[str, str]:
    env = dict(os.environ)
    env["RECONX_HOME"] = str(app_root())
    env["RECONX_DATA_DIR"] = str(data_dir())
    env["RECONX_CONFIG_DIR"] = str(Path(config_file()).parent)
    env["RECONX_INSTANCE_ID"] = instance_id
    env["PYTHONUNBUFFERED"] = "1"
    backend = str(app_root() / "backend")
    env["PYTHONPATH"] = backend + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _signal_process(pid: int, sig: int) -> None:
    """Signal the process group we created (child is a session leader)."""
    try:
        pgid = os.getpgid(pid)
    except ProcessLookupError:
        return
    if pgid == pid:
        os.killpg(pgid, sig)
    else:
        os.kill(pid, sig)


def _terminate(pid: int, timeout: float = 10.0) -> bool:
    """SIGTERM the verified ReconX process group, escalate to SIGKILL after timeout."""
    if not _pid_alive(pid):
        return True
    try:
        _signal_process(pid, signal.SIGTERM)
    except ProcessLookupError:
        return True
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        _signal_process(pid, signal.SIGKILL)
    except ProcessLookupError:
        return True
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    return not _pid_alive(pid)


def open_browser(url: str) -> bool:
    override = os.environ.get("RECONX_BROWSER")
    if override:
        cmd = shlex.split(override) + [url]
    else:
        if sys.platform.startswith("linux") and not (
            os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
        ):
            print(f"No graphical session detected (DISPLAY unset). Open {url} manually.")
            return False
        cmd = ["xdg-open", url]
    try:
        subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
        )
        return True
    except OSError as exc:
        print(f"Could not launch browser ({exc}); open {url} manually.")
        return False


# --------------------------------------------------------------------------- start/stop
@dataclass
class StartOptions:
    port: int | None = None
    no_browser: bool = False
    wait_s: float = 30.0


def _choose_port(requested: int | None, cfg: AppConfig) -> tuple[int, bool]:
    if requested is not None:
        if not (1 <= requested <= 65535):
            raise LauncherError("Port must be between 1 and 65535.")
        if not _port_free(requested, cfg.host):
            raise LauncherError(f"Port {requested} is already in use.")
        return requested, False
    if _port_free(cfg.port, cfg.host):
        return cfg.port, False
    for p in range(cfg.port + 1, cfg.port + 11):
        if p <= 65535 and _port_free(p, cfg.host):
            return p, True
    raise LauncherError(
        f"Port {cfg.port} is in use and no free port was found in "
        f"{cfg.port + 1}-{cfg.port + 10}."
    )


def start_backend(opts: StartOptions | None = None, *, quiet: bool = False) -> dict:
    """Start the backend (idempotent). Returns the state dict."""
    opts = opts or StartOptions()
    cfg = load_config()
    if not is_loopback_host(cfg.host):
        raise LauncherError(
            f"Refusing to bind non-loopback host {cfg.host!r}: ReconX has no authentication and "
            "is loopback-only. Set [server].host = \"127.0.0.1\" (or localhost) in config.toml."
        )
    ensure_data_dirs()
    with _locked():
        state, status = _read_state()
        if status == "ours" and state is not None:
            h = _health(state["port"], instance_id=state["instance_id"])
            if h and h.get("status") == "ok":
                if not quiet:
                    print(f"ReconX is already running (pid {state['pid']}): {_state_url(state)}")
                return state
            raise LauncherError(
                f"A ReconX process exists (pid {state['pid']}) but its health check failed. "
                "Run 'reconx restart' or 'reconx stop' first."
            )
        if state is not None and status in ("dead", "foreign"):
            if status == "foreign":
                print(
                    f"Ignoring stale PID file pointing at pid {state.get('pid')} "
                    "(not a ReconX process; it will not be touched)."
                )
            else:
                print(f"Removing stale PID file (pid {state.get('pid')} is no longer running).")
            _clear_state()

        port, fell_back = _choose_port(opts.port, cfg)
        instance_id = uuid.uuid4().hex
        py = _venv_python()
        log_path = logs_dir() / "backend.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        cmd = [str(py), "-m", "reconx.server", "--host", cfg.host, "--port", str(port)]

        log_fh = open(log_path, "ab")
        try:
            log_fh.write(f"\n--- reconx start {_now_iso()} port={port} ---\n".encode())
            log_fh.flush()
            proc = subprocess.Popen(
                cmd, cwd=str(app_root()), env=_server_env(instance_id),
                stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT,
                start_new_session=True, close_fds=True,
            )
        finally:
            log_fh.close()

        deadline = time.monotonic() + opts.wait_s
        health: dict | None = None
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                tail = _tail(log_path, 20)
                raise LauncherError(
                    f"ReconX backend exited before becoming ready (code {rc}).\n"
                    f"Last lines of {log_path}:\n{tail}"
                )
            health = _health(port, timeout=1.0, instance_id=instance_id)
            if health and health.get("status") == "ok":
                break
            time.sleep(0.15)
        else:
            _terminate(proc.pid, timeout=5.0)
            tail = _tail(log_path, 20)
            raise LauncherError(
                f"ReconX backend did not become healthy within {opts.wait_s:.0f}s.\n"
                f"Last lines of {log_path}:\n{tail}"
            )

        state = {
            "app": "reconx",
            "version": __version__,
            "pid": proc.pid,
            "port": port,
            "host": cfg.host,
            "instance_id": instance_id,
            "started_at": _now_iso(),
            "url": "",
        }
        state["url"] = _state_url(state)
        _write_state(state)

        if fell_back:
            print(f"Port {cfg.port} is in use; using port {port} instead.")
        if not quiet:
            print(f"ReconX {__version__} started (pid {proc.pid}) at {state['url']}")
            print(f"Logs: {logs_dir()}")
        _log(f"started pid={proc.pid} port={port} instance={instance_id[:8]}")

        if not opts.no_browser and cfg.open_browser:
            if open_browser(state["url"]):
                if not quiet:
                    print("Dashboard opened in the default browser.")
        return state


def stop_backend(*, quiet: bool = False) -> int:
    with _locked():
        state, status = _read_state()
        if state is None and status in ("none", "corrupt"):
            if status == "corrupt":
                _clear_state()
                print("Removed corrupt PID file.")
            if not quiet:
                print("ReconX is not running.")
            return 0
        if status == "dead":
            _clear_state()
            if not quiet:
                print(f"ReconX is not running (removed stale PID file for pid {state.get('pid')}).")
            return 0
        if status == "foreign":
            _clear_state()
            print(
                f"Refusing to signal pid {state.get('pid')}: it is not a ReconX process. "
                "Removed the stale PID file.",
                file=sys.stderr,
            )
            return 1
        assert state is not None
        pid = int(state["pid"])
        if not _terminate(pid):
            print(f"Failed to stop ReconX (pid {pid}).", file=sys.stderr)
            return 1
        _clear_state()
        if not quiet:
            print(f"ReconX stopped (pid {pid}).")
        _log(f"stopped pid={pid}")
        return 0


def cmd_start(args: argparse.Namespace) -> int:
    opts = StartOptions(port=args.port, no_browser=bool(getattr(args, "no_browser", False)))
    state = start_backend(opts)
    if getattr(args, "json", False):
        print(json.dumps(state, indent=2))
    return 0


def cmd_stop(_args: argparse.Namespace) -> int:
    return stop_backend()


def cmd_restart(args: argparse.Namespace) -> int:
    stop_backend(quiet=True)
    opts = StartOptions(port=args.port, no_browser=bool(getattr(args, "no_browser", False)))
    state = start_backend(opts)
    if getattr(args, "json", False):
        print(json.dumps(state, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    state, status = _read_state()
    if status in ("none", "corrupt") or status == "dead":
        if getattr(args, "json", False):
            print(json.dumps({"running": False, "status": status, "url": None}, indent=2))
        else:
            print("ReconX is not running.")
        return 3
    if status == "foreign":
        if getattr(args, "json", False):
            print(json.dumps({"running": False, "status": "foreign_pid", "pid": state.get("pid")}, indent=2))
        else:
            print(f"ReconX is not running (PID file points at foreign pid {state.get('pid')}).")
        return 3
    assert state is not None
    health = _health(state["port"], instance_id=state["instance_id"])
    running = bool(health and health.get("status") == "ok")
    if getattr(args, "json", False):
        print(json.dumps({
            "running": running, "status": "running" if running else "unhealthy",
            "url": _state_url(state), "pid": state["pid"], "port": state["port"],
            "version": state.get("version"), "health": health,
        }, indent=2))
        return 0 if running else 1
    print(f"ReconX:    {'running' if running else 'UNHEALTHY'}")
    print(f"URL:       {_state_url(state)}")
    print(f"PID:       {state['pid']}")
    print(f"Version:   {state.get('version', __version__)}")
    print(f"Started:   {state.get('started_at')}")
    print(f"Data dir:  {data_dir()}")
    print(f"Database:  {db_path()}")
    print(f"Logs:      {logs_dir()}")
    if health:
        print(f"DB:        ok (revision {health.get('db', {}).get('revision')})")
        print(f"Uptime:    {health.get('uptime_s')}s")
        print(f"Active scans: {health.get('orchestrator', {}).get('active_scans')}")
        print(f"Health:    {health.get('status')}")
    else:
        print("Health:    backend did not answer /api/health")
    return 0 if running else 1


# --------------------------------------------------------------------------- scan commands
def _require_running(port: int | None = None) -> dict:
    state, status = _read_state()
    if status == "ours" and state is not None:
        h = _health(state["port"], instance_id=state["instance_id"])
        if h and h.get("status") == "ok":
            return state
    raise LauncherError("ReconX is not running. Start it with 'reconx start'.")


def _print_scan_wait(port: int, scan_id: int) -> int:
    base = f"http://127.0.0.1:{port}"
    last: dict[int, str] = {}
    final: dict | None = None
    started = time.monotonic()
    while True:
        try:
            scan = _http_json("GET", f"{base}/api/scans/{scan_id}", timeout=5,
                              headers=_session_headers())
        except ApiError as exc:
            print(f"Error polling scan: {exc.message}", file=sys.stderr)
            return 1
        for m in scan.get("modules", []):
            if last.get(m["id"]) != m["status"]:
                last[m["id"]] = m["status"]
                dur = f" ({m['duration_ms']} ms)" if m.get("duration_ms") is not None else ""
                extra = ""
                if m["status"] == "failed" and m.get("error"):
                    extra = f" - {m['error']}"
                elif m["status"] == "completed" and m.get("summary"):
                    extra = f" - {m['summary']}"
                print(f"  [{m['order_index'] + 1}/{scan['progress']['total']}] {m['name']}: {m['status']}{dur}{extra}")
        if scan["status"] in TERMINAL_SCAN_STATES:
            final = scan
            break
        if time.monotonic() - started > 3600:
            print("Timed out waiting for scan.", file=sys.stderr)
            return 1
        time.sleep(0.25)
    print(f"Scan #{scan_id} {final['status']} in {final.get('duration_ms') or 0} ms")
    if final.get("error"):
        print(f"Scan error: {final['error']}")
    return 0 if final["status"] == "completed" else 1


def cmd_scan(args: argparse.Namespace) -> int:
    if args.active and not args.authorize:
        print(
            "Error: active reconnaissance requires explicit authorization confirmation.\n"
            "Only scan systems you are authorized to test; re-run with --authorize.",
            file=sys.stderr,
        )
        return 2
    state, status = _read_state()
    if status != "ours" or state is None or not _health(state["port"], instance_id=state.get("instance_id")):
        print("ReconX backend is not running - starting it (browser suppressed).")
        state = start_backend(StartOptions(no_browser=True), quiet=True)
    port = int(state["port"])
    payload = {
        "target": args.target,
        "profile": args.profile or None,
        "mode": "active" if args.active else "passive",
        "authorized": bool(args.authorize),
        "scope_note": args.note,
        "requested_by": "cli",
    }
    if payload["profile"] is None:
        payload.pop("profile")
    try:
        hdrs = _session_headers(mutating=True)
        scan = _http_json("POST", f"http://127.0.0.1:{port}/api/scans", body=payload,
                          timeout=15, headers=hdrs)
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    if args.json and not args.wait:
        print(json.dumps(scan, indent=2))
        return 0
    print(f"Scan #{scan['id']} queued: {scan['target']} (profile={scan['profile']}, mode={scan['mode']})")
    print(f"Track: {_state_url(state)}/scans/{scan['id']}")
    if not args.wait:
        return 0
    rc = _print_scan_wait(port, scan["id"])
    if args.json:
        try:
            final = _http_json("GET", f"http://127.0.0.1:{port}/api/scans/{scan['id']}", timeout=5,
                               headers=_session_headers())
            print(json.dumps(final, indent=2))
        except ApiError:
            pass
    return rc


def cmd_scans(args: argparse.Namespace) -> int:
    state = _require_running()
    port = int(state["port"])
    try:
        data = _http_json("GET", f"http://127.0.0.1:{port}/api/scans?limit={args.limit}", timeout=10,
                          headers=_session_headers())
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    items = data.get("items", [])
    if not items:
        print("No scans yet. Run: reconx scan example.com")
        return 0
    print(f"{'ID':>4}  {'TARGET':<32} {'PROFILE':<24} {'MODE':<8} {'STATUS':<10} {'PROGRESS':>8}  CREATED")
    for s in items:
        print(
            f"{s['id']:>4}  {s['target']:<32.32} {s['profile']:<24.24} {s['mode']:<8} "
            f"{s['status']:<10} {s['progress']['percent']:>7}%  {s['created_at']}"
        )
    return 0


def cmd_reports(args: argparse.Namespace) -> int:
    state = _require_running()
    port = int(state["port"])
    try:
        data = _http_json("GET", f"http://127.0.0.1:{port}/api/reports", timeout=10,
                          headers=_session_headers())
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    items = data.get("items", [])
    if args.json:
        print(json.dumps(data, indent=2))
        return 0
    if not items:
        print("No reports generated yet.")
        return 0
    for e in items:
        print(f"{e['target']} / scan-{e['scan_id']:03d}")
        for f in e["files"]:
            print(f"  {f['id']:>5} {f['name']:<28} {f['size_bytes']:>10} bytes")
    return 0


# --------------------------------------------------------------------------- db / tools / update
def _run_db_module(args: list[str]) -> int:
    py = _venv_python()
    env = _server_env("cli")
    proc = subprocess.run([str(py), "-m", "reconx.db.cli", *args], env=env)
    return proc.returncode


def cmd_db(args: argparse.Namespace) -> int:
    action = args.db_command
    if action in ("migrate", "restore"):
        state, status = _read_state()
        if status == "ours" and not getattr(args, "force", False):
            print(
                "Error: stop ReconX before running this database operation "
                "('reconx stop'), or pass --force if you know the server is idle.",
                file=sys.stderr,
            )
            return 1
    passthrough: list[str] = [action]
    if action == "migrate" and getattr(args, "no_backup", False):
        passthrough.append("--no-backup")
    if action == "backup":
        if getattr(args, "label", None):
            passthrough += ["--label", args.label]
        if getattr(args, "json", False):
            passthrough.append("--json")
    if action in ("backups", "status") and getattr(args, "json", False):
        passthrough.append("--json")
    if action == "restore":
        passthrough.append(args.file)
        if getattr(args, "json", False):
            passthrough.append("--json")
    return _run_db_module(passthrough)


def cmd_auth(args: argparse.Namespace) -> int:
    """Dispatch auth bootstrap/login/logout inside the application virtualenv."""
    action = args.auth_command
    cmd = [str(_venv_python()), "-m", "reconx.auth_bootstrap", action]
    if action in ("init", "login"):
        cmd += ["--username", args.username]
    if action == "login":
        if getattr(args, "client_id", None) is not None:
            cmd += ["--client-id", str(args.client_id)]
        if getattr(args, "project_id", None) is not None:
            cmd += ["--project-id", str(args.project_id)]
    return subprocess.run(cmd, env=_server_env("cli")).returncode


def cmd_tools(args: argparse.Namespace) -> int:
    from ..core.tools import clear_tools_cache, discover_tools  # stdlib-only

    if getattr(args, "refresh", False):
        clear_tools_cache()
    tools = discover_tools(refresh=True)
    if args.json:
        print(json.dumps(tools, indent=2))
        return 0
    print(f"{'TOOL':<12} {'STATUS':<10} {'VERSION':<10} {'PATH'}")
    for t in tools:
        print(
            f"{t['name']:<12} {('available' if t['available'] else 'missing'):<10} "
            f"{(t['version'] or '-'):<10} {t['path'] or '-'}"
        )
    avail = sum(1 for t in tools if t["available"])
    print(f"\n{avail}/{len(tools)} tools available.")
    return 0


def cmd_update(_args: argparse.Namespace) -> int:
    root = app_root()
    if not (root / ".git").is_dir():
        print(
            f"No git checkout at {root}; this looks like a packaged install.\n"
            "Update by replacing the application files and re-running the installer."
        )
        return 0
    remote = subprocess.run(["git", "-C", str(root), "remote"], capture_output=True, text=True)
    if not remote.stdout.strip():
        print(
            f"No git remote configured for {root}. This is a local build: update the source "
            "manually (git pull) and re-run ./install.sh --user."
        )
        return 0
    pull = subprocess.run(["git", "-C", str(root), "pull", "--ff-only"], capture_output=True, text=True)
    if pull.returncode != 0:
        print("Update failed:\n" + (pull.stderr or pull.stdout).strip(), file=sys.stderr)
        return 1
    print(pull.stdout.strip() or "Already up to date.")
    if "Already up to date" in (pull.stdout or ""):
        return 0
    is_user = (root / ".venv").is_dir()
    if is_user:
        installer = root / "install.sh"
        print("Rebuilding with install.sh --user ...")
        rc = subprocess.run(["bash", str(installer), "--user", "--quiet"]).returncode
        if rc != 0:
            print("Reinstall failed.", file=sys.stderr)
            return rc
        state, status = _read_state()
        if status == "ours":
            print("Restarting ReconX ...")
            stop_backend(quiet=True)
            start_backend(StartOptions(no_browser=True), quiet=True)
        return 0
    print("Source updated. Re-run the installer (sudo ./install.sh), then 'reconx restart'.")
    return 0


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"reconx {__version__}")
    return 0


def cmd_help(_args: argparse.Namespace | None = None) -> int:
    print(HELP_TEXT)
    return 0


# --------------------------------------------------------------------------- parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="reconx", add_help=False)
    p.add_argument("-h", "--help", action="store_true")
    p.add_argument("-V", "--version", action="store_true")
    sub = p.add_subparsers(dest="command")

    sp = sub.add_parser("start", help="Start ReconX")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-browser", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_start)

    sp = sub.add_parser("stop", help="Stop ReconX")
    sp.set_defaults(func=cmd_stop)

    sp = sub.add_parser("restart", help="Restart ReconX")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--no-browser", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_restart)

    sp = sub.add_parser("status", help="Show status (exit 3 when stopped)")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("scan", help="Create a scan")
    sp.add_argument("target")
    sp.add_argument("--profile", "-p", default=None)
    sp.add_argument("--active", action="store_true")
    sp.add_argument("--authorize", action="store_true")
    sp.add_argument("--note", default=None)
    sp.add_argument("--wait", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("scans", help="List recent scans")
    sp.add_argument("--limit", type=int, default=20)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_scans)

    sp = sub.add_parser("reports", help="List generated reports")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_reports)

    sp = sub.add_parser("auth", help="Authentication bootstrap / CLI login")
    auth_sub = sp.add_subparsers(dest="auth_command", required=True)
    a = auth_sub.add_parser("init", help="Create the first Super Admin (interactive password)")
    a.add_argument("--username", required=True)
    a = auth_sub.add_parser("login", help="Log the CLI in (interactive password)")
    a.add_argument("--username", required=True)
    a.add_argument("--client-id", type=int, default=None)
    a.add_argument("--project-id", type=int, default=None)
    a = auth_sub.add_parser("logout", help="Remove the stored CLI session")
    sp.set_defaults(func=cmd_auth)

    sp = sub.add_parser("db", help="Database maintenance (migrate/backup/restore)")
    db_sub = sp.add_subparsers(dest="db_command", required=True)
    d = db_sub.add_parser("migrate", help="Run pending migrations")
    d.add_argument("--no-backup", action="store_true")
    d.add_argument("--force", action="store_true")
    d = db_sub.add_parser("backup", help="Back up the database")
    d.add_argument("--label", default="manual")
    d.add_argument("--json", action="store_true")
    d = db_sub.add_parser("backups", help="List backups")
    d.add_argument("--json", action="store_true")
    d = db_sub.add_parser("restore", help="Restore a backup file")
    d.add_argument("file")
    d.add_argument("--force", action="store_true")
    d.add_argument("--json", action="store_true")
    d = db_sub.add_parser("status", help="Schema / revision status")
    d.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_db)

    sp = sub.add_parser("tools", help="External tool availability")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--refresh", action="store_true")
    sp.set_defaults(func=cmd_tools)

    sp = sub.add_parser("update", help="Pull updates and rebuild")
    sp.set_defaults(func=cmd_update)

    sp = sub.add_parser("version", help="Print version")
    sp.set_defaults(func=cmd_version)

    sp = sub.add_parser("help", help="Show help")
    sp.set_defaults(func=cmd_help)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not argv:
        # `reconx` -> start and open the browser
        try:
            start_backend(StartOptions())
            return 0
        except LauncherError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
    args = parser.parse_args(argv)
    if getattr(args, "help", False) and not getattr(args, "func", None):
        return cmd_help()
    if getattr(args, "version", False) and not getattr(args, "func", None):
        return cmd_version(args)
    func = getattr(args, "func", None)
    if func is None:
        return cmd_help()
    try:
        return int(func(args) or 0)
    except LauncherError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except BrokenPipeError:
        # stdout closed early (e.g. `reconx ... | head`): exit quietly
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        raise SystemExit(0) from None
