"""Security audit regression tests (v0.7.0 release verification).

Covers the fixes made during the final audit:
  * SSRF/DNS-rebinding: probes connect to the vetted IP literal, never re-resolve.
  * External CLI tools are forced through a loopback scope-pinning proxy.
  * Origin/Host protections and loopback-only server binding.
  * Private data directory permissions.
  * Report HTML escaping, CSV/XLSX formula neutralisation, symlink/traversal refusal.
  * Configured API tokens are masked and never written to results/reports/logs.
  * testssl.sh never executes when the apex host fails scope resolution.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import stat
import threading
import time

import httpx
import pytest
from openpyxl import load_workbook
from sqlalchemy import select

from reconx import server as server_mod
from reconx.core import reporting, validation
from reconx.db.models import Domain
from reconx.modules import web_utils as web
from reconx.modules.builtin import tls_analysis as tls
from reconx.paths import reports_dir


class _LocalHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def do_GET(self):  # noqa: N802 - stdlib callback name
        type(self).seen.append({"path": self.path, "host": self.headers.get("Host")})
        body = b"RECONX-LOCAL-OK"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, format, *args):  # noqa: A002 - silence test server
        return


class _LocalServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@pytest.fixture()
def local_http():
    _LocalHandler.seen = []
    srv = _LocalServer(("127.0.0.1", 0), _LocalHandler)
    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(timeout=2.0)


def _recv_all(sock: socket.socket) -> bytes:
    sock.settimeout(3.0)
    chunks: list[bytes] = []
    while True:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def wait_scan(client, scan_id: int, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200
        last = r.json()
        if last["status"] in ("completed", "failed", "cancelled"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {last}")


# --------------------------------------------------------------------------- SSRF / DNS rebinding
def test_probe_url_connects_to_pinned_ip_without_resolving_hostname(local_http, monkeypatch):
    port = local_http
    target = validation.validate_target("example.com")
    lookups: list[str] = []
    real_getaddrinfo = socket.getaddrinfo

    def guarded_getaddrinfo(host, *args, **kwargs):
        host_text = host.decode() if isinstance(host, bytes) else str(host)
        lookups.append(host_text)
        if host_text not in ("127.0.0.1", "::1", "localhost"):
            raise AssertionError(f"unexpected DNS lookup for {host_text!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["127.0.0.1"], None))
    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)
    res = web.probe_url(f"http://example.com:{port}/pinned?x=1", target=target,
                        follow=False, timeout=3.0)
    assert res["error"] is None and res["status"] == 200
    assert "RECONX-LOCAL-OK" in res["body_snippet"]
    assert "example.com" not in lookups
    assert _LocalHandler.seen[-1] == {"path": "/pinned?x=1", "host": f"example.com:{port}"}


def test_probe_url_pins_ipv6_with_host_header_and_sni(monkeypatch):
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["2001:db8::10"], None))
    with httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False) as client:
        res = web.probe_url("https://example.com/a?b=1",
                            target=validation.validate_target("example.com"),
                            client=client, follow=False)
    assert res["error"] is None and res["status"] == 200
    assert seen == {"url": "https://[2001:db8::10]/a?b=1", "host": "example.com",
                    "sni": "example.com"}


def test_scope_proxy_forwards_in_scope_http_and_connect_but_blocks_others(local_http, monkeypatch):
    port = local_http
    target = validation.validate_target("example.com")

    def resolve(host: str, **kw):
        if host == "example.com":
            return (["127.0.0.1"], None)
        return ([], "unresolved")

    monkeypatch.setattr(web, "safe_resolve_ips", resolve)
    with web.pinned_proxy(target) as proxy_url:
        proxy_port = int(proxy_url.rsplit(":", 1)[1])

        # Absolute-form HTTP request for an in-scope host is forwarded to the vetted IP.
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as s:
            s.sendall((f"GET http://example.com:{port}/proxied HTTP/1.1\r\n"
                       f"Host: example.com:{port}\r\nConnection: close\r\n\r\n").encode())
            resp = _recv_all(s)
        assert b" 200 " in resp and b"RECONX-LOCAL-OK" in resp
        assert _LocalHandler.seen[-1] == {"path": "/proxied", "host": f"example.com:{port}"}
        seen_count = len(_LocalHandler.seen)

        # Out-of-scope absolute request is denied before any upstream connection.
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as s:
            s.sendall(b"GET http://evil.example.org/ HTTP/1.1\r\nHost: evil.example.org\r\n"
                      b"Connection: close\r\n\r\n")
            resp = _recv_all(s)
        assert resp.startswith(b"HTTP/1.1 403")
        assert len(_LocalHandler.seen) == seen_count

        # CONNECT tunnel for the in-scope host works; out-of-scope metadata target is denied.
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as s:
            s.sendall((f"CONNECT example.com:{port} HTTP/1.1\r\n"
                       f"Host: example.com:{port}\r\n\r\n").encode())
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
            assert buf.startswith(b"HTTP/1.1 200 Connection Established")
            s.sendall(b"GET /tunnelled HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            resp = _recv_all(s)
        assert b" 200 " in resp and b"RECONX-LOCAL-OK" in resp
        assert _LocalHandler.seen[-1]["path"] == "/tunnelled"

        with socket.create_connection(("127.0.0.1", proxy_port), timeout=3) as s:
            s.sendall(b"CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n")
            resp = _recv_all(s)
        assert resp.startswith(b"HTTP/1.1 403")


def test_public_get_pins_external_host_and_keeps_logical_url(monkeypatch):
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((str(request.url), request.headers.get("host", "")))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "/next"})
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(web, "_resolve_public_host",
                        lambda host: (["192.0.2.20"], None) if host == "rdap.example.test"
                        else ([], "blocked non-public address"))
    res = web.public_get("https://rdap.example.test/start",
                         headers={"Accept": "application/rdap+json"}, timeout=3.0,
                         transport=httpx.MockTransport(handler))
    assert res.status_code == 200 and res.json() == {"ok": True}
    assert res.url == "https://rdap.example.test/next"
    assert calls == [("https://192.0.2.20/start", "rdap.example.test"),
                     ("https://192.0.2.20/next", "rdap.example.test")]


def test_public_get_refuses_redirect_to_private_or_metadata(monkeypatch):
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    real_resolve = web._resolve_public_host

    def fake_resolve(host: str):
        if host == "rdap.example.test":
            return (["192.0.2.20"], None)
        return real_resolve(host)

    monkeypatch.setattr(web, "_resolve_public_host", fake_resolve)
    with pytest.raises(web.ExternalFetchError, match="169.254.169.254"):
        web.public_get("https://rdap.example.test/start", timeout=3.0,
                       transport=httpx.MockTransport(handler))
    assert calls == ["https://192.0.2.20/start"]

    # IPv4-mapped metadata literal and private literals are never resolved/contacted.
    for url in ("http://[::ffff:169.254.169.254]/", "http://127.0.0.1/", "http://[fd00:ec2::254]/"):
        with pytest.raises(web.ExternalFetchError):
            web.public_get(url, timeout=3.0, transport=httpx.MockTransport(handler))
    assert len(calls) == 1


# --------------------------------------------------------------------------- API access assumptions
def test_origin_null_foreign_origin_and_foreign_host_rejected(client):
    r = client.post("/api/scans", json={"target": "example.com"}, headers={"Origin": "null"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "invalid_origin"
    r = client.post("/api/scans", json={"target": "example.com"},
                    headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "invalid_origin"
    r = client.post("/api/scans", json={"target": "example.com"},
                    headers={"Origin": "http://testserver", "Host": "evil.example"})
    assert r.status_code == 421 and r.json()["detail"]["code"] == "invalid_host"
    # A permitted origin passes the origin guard and reaches normal target validation.
    r = client.post("/api/scans", json={"target": "not a domain"},
                    headers={"Origin": "http://testserver"})
    assert r.status_code == 422


def test_server_refuses_non_loopback_hosts(app_env, capsys):
    assert server_mod.main(["--host", "0.0.0.0"]) == 2
    assert "loopback-only" in capsys.readouterr().err
    assert server_mod.main(["--host", "192.168.1.10"]) == 2
    assert "loopback-only" in capsys.readouterr().err


def test_data_dirs_are_created_private(client, app_env):
    base = app_env["data"]
    for sub in ("", "logs", "reports", "backups", "run"):
        d = base / sub if sub else base
        assert d.is_dir(), d
        mode = stat.S_IMODE(d.stat().st_mode)
        assert mode & 0o077 == 0, f"{d} mode {oct(mode)} must not be accessible to group/other"
    db = base / "reconx.db"
    assert db.is_file()
    assert stat.S_IMODE(db.stat().st_mode) & 0o077 == 0, oct(db.stat().st_mode)
    from reconx import paths as paths_mod

    cfg = app_env["config"]
    cfg.mkdir(parents=True, exist_ok=True)
    cfg.chmod(0o755)
    paths_mod.ensure_data_dirs()
    assert stat.S_IMODE(cfg.stat().st_mode) == 0o700


# --------------------------------------------------------------------------- TLS scope gating
def test_tls_runner_skips_testssl_when_apex_scope_resolution_blocked(client, monkeypatch):
    called: list[int] = []
    monkeypatch.setattr(tls, "resolve_apex_target", lambda host: ([], "no public address resolved"))
    monkeypatch.setattr(tls, "run_testssl", lambda *a, **k: called.append(1) or {})
    r = client.post("/api/scans", json={
        "target": "example.com", "profile": "custom", "modules": ["tls_analysis"],
        "mode": "active", "authorized": True, "note": "security audit test",
    })
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "tls_analysis")
    assert called == []
    assert mod["details"]["testssl"] == {"ran": False, "issues": 0,
                                         "note": "testssl.sh skipped: no public address resolved"}


# --------------------------------------------------------------------------- report injection/traversal
def test_report_escapes_html_neutralises_formulas_and_blocks_traversal(client, app_env):
    r = client.post("/api/scans", json={
        "target": "example.com", "profile": "custom", "modules": ["domain_intel", "dns_intel"],
    })
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed"
    sid = scan["id"]
    payload = '=HYPERLINK("http://evil.invalid","click") <img src=x onerror=alert(1)>'
    with client.app.state.session_factory() as db:
        domain = db.scalars(select(Domain).where(Domain.scan_id == sid)).first()
        assert domain is not None
        domain.registrar = payload
        db.commit()

    gen = client.post(f"/api/scans/{sid}/reports")
    assert gen.status_code == 201, gen.text
    generated = gen.json()["files"]
    assert len(generated) == len({f["rel_path"] for f in generated})
    assert sum(1 for f in generated if f["name"] == "manifest.json") == 1
    from reconx.core.storage import client_reports_dir
    root = client_reports_dir(client._reconx_auth["client_id"]) / "example.com" / f"scan-{sid:03d}"
    manifest = json.loads((root / "manifest.json").read_text())
    assert {f["path"] for f in manifest["files"]} == {f["rel_path"].split(f"example.com/scan-{sid:03d}/", 1)[1]
                                                      for f in generated if f["name"] != "manifest.json"}

    html = (root / "report.html").read_text(encoding="utf-8")
    assert payload not in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html

    csv_text = (root / "domain.csv").read_text(encoding="utf-8")
    assert "'=HYPERLINK" in csv_text
    wb = load_workbook(root / "report.xlsx")
    cells = [c.value for row in wb["Domain"].iter_rows() for c in row if isinstance(c.value, str)]
    matches = [v for v in cells if "HYPERLINK" in v]
    assert matches and all(v.startswith("'=") for v in matches)
    assert reporting._csv_safe_text("  =SUM(A1)").startswith("'")
    assert reporting._csv_safe_text("-cmd").startswith("'")

    outside = app_env["tmp"] / "outside-secret.txt"
    outside.write_text("OUTSIDE-SECRET", encoding="utf-8")
    os.symlink(outside, root / "escape.txt")
    resp = client.get("/api/reports/file", params={"path": f"example.com/scan-{sid:03d}/escape.txt"})
    assert resp.status_code == 404 and "OUTSIDE-SECRET" not in resp.text
    assert client.get("/api/reports/file", params={"path": str(outside)}).status_code == 404


# --------------------------------------------------------------------------- secrets
def test_configured_ipinfo_token_masked_and_not_leaked(client, app_env):
    token = "test-token"
    r = client.put("/api/settings", json={"updates": {"api.ipinfo_token": token}})
    assert r.status_code == 200 and token not in r.text
    item = next(i for i in r.json()["items"] if i["key"] == "api.ipinfo_token")
    assert item["value"] == "••••••••" and item["is_set"] is True

    r = client.post("/api/scans", json={
        "target": "example.com", "profile": "custom", "modules": ["ip_intel"],
    })
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed"
    sid = scan["id"]
    res = client.get(f"/api/scans/{sid}/results")
    assert token not in res.text
    kinds = [e["kind"] for e in res.json()["evidence"]]
    assert "ipinfo_lookup" in kinds

    gen = client.post(f"/api/scans/{sid}/reports")
    assert gen.status_code == 201, gen.text
    from reconx.core.storage import client_reports_dir
    root = client_reports_dir(client._reconx_auth["client_id"]) / "example.com" / f"scan-{sid:03d}"
    for path in root.rglob("*"):
        if path.is_file() and path.suffix in (".html", ".json", ".csv", ".jsonl", ".txt"):
            assert token not in path.read_text(encoding="utf-8", errors="replace"), path
    wb = load_workbook(root / "report.xlsx")
    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if isinstance(cell.value, str):
                    assert token not in cell.value, (ws.title, cell.coordinate)
    logs = app_env["data"] / "logs"
    if logs.is_dir():
        for path in logs.rglob("*"):
            if path.is_file():
                assert token not in path.read_text(encoding="utf-8", errors="replace"), path
