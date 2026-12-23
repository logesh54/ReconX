"""Phase 4: HTTP/HTTPS analysis - web_utils probing safety, security headers, runner."""

from __future__ import annotations

import socket
import time

import httpx
import pytest
from conftest import REAL_WEB_PROBE_HOST, REAL_WEB_PROBE_URL

from reconx.core.validation import validate_target
from reconx.modules import web_utils as web
from reconx.modules.builtin import http_analysis, tech_fingerprint, waf_detection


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


def post_active_scan(client, modules: list[str], target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules,
                                        "mode": "active", "authorized": True})
    assert r.status_code == 201, r.text
    return r.json()


def _ok_resolver(monkeypatch, mapping: dict[str, tuple[list[str], str | None]] | None = None):
    def fake(host: str):
        if mapping and host in mapping:
            return mapping[host]
        return ["192.0.2.10"], None
    monkeypatch.setattr(web, "safe_resolve_ips", fake)


# --------------------------------------------------------------------------- helpers
@pytest.mark.parametrize("raw,expected", [
    (["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"], [
        {"name": "sid", "secure": True, "httponly": True, "samesite": "Lax",
         "domain": None, "path": "/"}]),
    (["pref=1; Path=/", "notacookie", "=x; Secure"], [
        {"name": "pref", "secure": False, "httponly": False, "samesite": None,
         "domain": None, "path": "/"}]),
    (["a=b; Domain=.example.com; SameSite=None; Secure"], [
        {"name": "a", "secure": True, "httponly": False, "samesite": "None",
         "domain": ".example.com", "path": None}]),
    ([], []),
])
def test_parse_cookies(raw, expected):
    assert web.parse_cookies(raw) == expected


def test_extract_security_headers():
    hdrs = {"Strict-Transport-Security": "max-age=31536000", "Content-Type": "text/html",
            "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff"}
    sec = web.extract_security(hdrs, [{"name": "sid", "secure": True, "httponly": True,
                                       "samesite": "Lax", "domain": None, "path": "/"}])
    assert sec["headers"]["strict_transport_security"] == "max-age=31536000"
    assert sec["headers"]["x_frame_options"] == "DENY"
    assert sec["present"] == ["strict_transport_security", "x_frame_options", "x_content_type_options"]
    assert sec["missing"] == ["content_security_policy", "referrer_policy", "permissions_policy"]
    assert sec["cookies"][0]["name"] == "sid"
    empty = web.extract_security({})
    assert empty["present"] == [] and len(empty["missing"]) == 6


def test_summarize_headers_bounds_values():
    out = web.summarize_headers({"server": "nginx", "set-cookie": "secret=1",
                                 "x-big": "a" * 900})
    assert out["server"] == "nginx" and "set-cookie" not in out
    assert len(out["x-big"]) == 500


def test_probe_url_capture_body_and_custom_body_limit(monkeypatch):
    target = validate_target("example.com")
    monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["192.0.2.10"], None))
    body = b"<html><head><title>Big</title></head><body>" + b"a" * 120000 + b"</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, content=body)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        side = web.probe_url("https://example.com/", target=target, client=client,
                             max_body_bytes=100000, capture_body=90000)
    assert side["status"] == 200 and side["error"] is None
    assert len(side["body_snippet"]) == 4000
    assert len(side["body_text"]) == 90000
    assert side["body_bytes"] == 100000


def test_host_in_scope():
    dom = validate_target("example.com")
    ip = validate_target("192.0.2.10")
    assert web.host_in_scope("example.com", dom) is True
    assert web.host_in_scope("www.example.com", dom) is True
    assert web.host_in_scope("notexample.com", dom) is False
    assert web.host_in_scope("example.com.evil.test", dom) is False
    assert web.host_in_scope("", dom) is False
    assert web.host_in_scope("192.0.2.10", ip) is True
    assert web.host_in_scope("192.0.2.11", ip) is False


def test_safe_resolve_ips_public_private_and_errors(monkeypatch):
    def fake_getaddrinfo(host, port, proto=None):
        if host == "public.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.15", 0))]
        if host == "private.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))]
        if host == "mixed.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        if host == "empty.example.com":
            return []
        raise socket.gaierror("NXDOMAIN")

    monkeypatch.setattr(web.socket, "getaddrinfo", fake_getaddrinfo)
    assert web.safe_resolve_ips("public.example.com") == (["93.184.215.14", "93.184.215.15"], None)
    ips, err = web.safe_resolve_ips("private.example.com")
    assert ips == ["10.0.0.5"] and err == "blocked: 10.0.0.5 is not a public routable address"
    ips, err = web.safe_resolve_ips("mixed.example.com")
    assert ips == ["169.254.169.254"] and err and err.startswith("blocked: 169.254.169.254")
    assert web.safe_resolve_ips("empty.example.com") == ([], "no addresses resolved")
    ips, err = web.safe_resolve_ips("gone.example.com")
    assert ips == [] and "DNS resolution failed" in err
    assert web.safe_resolve_ips("bad host/../x") == ([], "invalid host")
    assert web.safe_resolve_ips("") == ([], "invalid host")


# --------------------------------------------------------------------------- probe_url / probe_host
TARGET = validate_target("example.com")


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_probe_url_ok(monkeypatch):
    _ok_resolver(monkeypatch)
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host", "")
        seen["sni"] = request.extensions.get("sni_hostname")
        seen["ua"] = request.headers.get("user-agent", "")
        return httpx.Response(200, headers=[
            (b"server", b"nginx/1.24.0"), (b"content-type", b"text/html"),
            (b"x-frame-options", b"DENY"),
            (b"set-cookie", b"sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
            (b"set-cookie", b"pref=1; Path=/"),
        ], text="<html><head><title>Hello  World</title></head><body>hi</body></html>")

    res = REAL_WEB_PROBE_URL("https://example.com/", target=TARGET, client=_client(handler))
    assert res["status"] == 200 and res["error"] is None
    assert res["final_url"] == "https://example.com/" and res["title"] == "Hello World"
    assert res["server"] == "nginx/1.24.0" and res["content_type"] == "text/html"
    assert res["headers"]["x-frame-options"] == "DENY"
    assert len(res["set_cookies"]) == 2
    assert res["body_bytes"] > 0 and "Hello" in res["body_snippet"]
    assert res["redirect_chain"] == [{"url": "https://example.com/", "status": 200, "location": None}]
    assert res["redirect_blocked"] is None and isinstance(res["elapsed_ms"], int)
    # connection pinned to the validated IP while Host + SNI keep the logical hostname
    assert seen["url"] == "https://192.0.2.10/" and seen["host"] == "example.com"
    assert seen["sni"] == "example.com" and "ReconX/" in seen["ua"]


def test_probe_url_follows_in_scope_relative_redirect(monkeypatch):
    _ok_resolver(monkeypatch)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/next"})
        return httpx.Response(200, text="<html><title>Next</title></html>")

    res = REAL_WEB_PROBE_URL("http://example.com/", target=TARGET, client=_client(handler))
    assert res["status"] == 200 and res["final_url"] == "http://example.com/next"
    assert res["title"] == "Next"
    assert res["redirect_chain"] == [
        {"url": "http://example.com/", "status": 302, "location": "/next"},
        {"url": "http://example.com/next", "status": 200, "location": None},
    ]
    assert calls == ["http://192.0.2.10/", "http://192.0.2.10/next"]
    assert res["redirect_blocked"] is None


def test_probe_url_blocks_out_of_scope_redirect(monkeypatch):
    _ok_resolver(monkeypatch)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://evil.test/landing"})

    res = REAL_WEB_PROBE_URL("https://example.com/", target=TARGET, client=_client(handler))
    assert res["status"] == 302
    assert res["redirect_blocked"] == "redirect to out-of-scope host evil.test not followed"
    assert res["final_url"] == "https://evil.test/landing"
    assert calls == ["https://192.0.2.10/"]  # never fetched


def test_probe_url_blocks_metadata_redirect(monkeypatch):
    _ok_resolver(monkeypatch)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(301, headers={"location": "http://169.254.169.254/latest/meta-data/"})

    res = REAL_WEB_PROBE_URL("https://example.com/", target=TARGET, client=_client(handler))
    assert res["status"] == 301 and "out-of-scope host 169.254.169.254" in res["redirect_blocked"]
    assert calls == ["https://192.0.2.10/"]


def test_probe_url_max_redirects(monkeypatch):
    _ok_resolver(monkeypatch)
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"location": "/loop"})

    res = REAL_WEB_PROBE_URL("https://example.com/start", target=TARGET, client=_client(handler),
                             max_redirects=2)
    assert res["redirect_blocked"] == "max redirects (2) exceeded"
    assert len(res["redirect_chain"]) == 3 and len(calls) == 3


def test_probe_url_no_follow_returns_redirect(monkeypatch):
    _ok_resolver(monkeypatch)
    res = REAL_WEB_PROBE_URL("http://example.com/", target=TARGET, client=_client(
        lambda r: httpx.Response(301, headers={"location": "https://example.com/"})), follow=False)
    assert res["status"] == 301 and res["redirect_chain"][0]["location"] == "https://example.com/"
    assert res["final_url"] == "http://example.com/" and res["redirect_blocked"] is None


def test_probe_url_blocked_resolution_and_errors(monkeypatch):
    calls = []
    _ok_resolver(monkeypatch, {"internal.example.com": ([], "blocked: 10.0.0.5 is not a public routable address")})

    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, text="never")

    res = REAL_WEB_PROBE_URL("https://internal.example.com/", target=TARGET, client=_client(handler))
    assert res["status"] is None and res["error"] == "blocked: 10.0.0.5 is not a public routable address"
    assert calls == []

    _ok_resolver(monkeypatch)

    def boom(request):
        raise httpx.ConnectError("connection refused")

    res = REAL_WEB_PROBE_URL("https://example.com/", target=TARGET, client=_client(boom))
    assert res["status"] is None and "ConnectError: connection refused" in res["error"]

    # out-of-scope host never touched
    res = REAL_WEB_PROBE_URL("https://other.test/", target=TARGET, client=_client(handler))
    assert res["error"] == "out-of-scope host: other.test"
    assert calls == []

    # unhosted / malformed URL
    res = REAL_WEB_PROBE_URL("not-a-url", target=TARGET, client=_client(handler))
    assert res["status"] is None and res["error"]


def test_probe_host_https_and_redirect(monkeypatch):
    _ok_resolver(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            return httpx.Response(200, headers=[
                (b"server", b"nginx/1.24.0"), (b"content-security-policy", b"default-src 'self'"),
                (b"x-frame-options", b"DENY"),
                (b"set-cookie", b"sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
                (b"set-cookie", b"pref=1; Path=/"),
            ], text="<html><head><title>Hi</title></head></html>")
        return httpx.Response(301, headers={"location": "https://example.com/"})

    res = REAL_WEB_PROBE_HOST("example.com", target=TARGET, client=_client(handler))
    assert res["host"] == "example.com"
    assert res["https_available"] is True and res["http_available"] is True
    assert res["http_redirects_to_https"] is True
    assert res["final_status"] == 200 and res["uses_https"] is True
    assert res["server"] == "nginx/1.24.0" and res["title"] == "Hi"
    sec = res["security"]
    assert sec["present"] == ["content_security_policy", "x_frame_options"]
    assert len(sec["missing"]) == 4 and sec["cookies"][0]["name"] == "sid"
    assert sec["cookies"][1]["secure"] is False
    https = res["https"]
    assert https["redirect_chain"] == [{"url": "https://example.com/", "status": 200, "location": None}]
    assert res["http"]["redirect_chain"][0]["status"] == 301
    # response headers / cookies survive the compact projection (used by evidence, CDN and WAF modules)
    assert https["headers"]["server"] == "nginx/1.24.0"
    assert https["headers"]["content-security-policy"] == "default-src 'self'"
    assert len(https["set_cookies"]) == 2
    assert res["http"]["headers"]["server"] == "nginx/1.24.0"


def test_probe_host_https_down_uses_http(monkeypatch):
    _ok_resolver(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.scheme == "https":
            raise httpx.ConnectError("connection refused")
        return httpx.Response(200, headers={"server": "cloudflare"}, text="<title>Plain</title>")

    res = REAL_WEB_PROBE_HOST("api.example.com", target=TARGET, client=_client(handler))
    assert res["https_available"] is False and res["http_available"] is True
    assert res["http_redirects_to_https"] is False
    assert res["uses_https"] is False and res["final_status"] == 200
    assert res["server"] == "cloudflare" and res["title"] == "Plain"
    assert res["security"]["present"] == [] and len(res["security"]["missing"]) == 6
    assert "ConnectError" in (res["https"]["error"] or "")


# --------------------------------------------------------------------------- runner
def test_runner_http_analysis_pipeline(client):
    created = post_active_scan(client, ["subdomain_discovery", "ip_intel", "http_analysis"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "http_analysis")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"hosts": 5, "https_hosts": 4, "http_redirect_hosts": 3,
                             "missing_header_hosts": 5, "evidence": 6, "findings": 7}
    assert mod["summary"] == ("5 host(s) probed; 4 serve HTTPS; 3 redirect HTTP→HTTPS; "
                              "5 with missing security headers")
    hosts_detail = {h["host"]: h for h in mod["details"]["hosts"]}
    assert sorted(hosts_detail) == ["api.example.com", "dev.example.com", "example.com",
                                    "ghost.example.com", "www.example.com"]
    assert hosts_detail["example.com"]["missing_security_headers"] == [
        "strict_transport_security", "permissions_policy"]
    assert hosts_detail["www.example.com"]["cookie_count"] == 1
    assert hosts_detail["example.com"]["insecure_cookie_names"] == ["pref"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    probes = {p["host"]: p for p in res["http_analysis"]}
    assert sorted(probes) == sorted(hosts_detail)
    ex = probes["example.com"]
    assert ex["https_available"] is True and ex["http_redirects_to_https"] is True
    assert ex["https"]["status"] == 200 and ex["https"]["title"] == "Example Domain"
    assert ex["https"]["headers"]["content-security-policy"] == "default-src 'self'"
    assert ex["security"]["missing"] == ["strict_transport_security", "permissions_policy"]
    assert ex["insecure_cookies"] == ["pref"]
    api = probes["api.example.com"]
    assert api["https_available"] is False and api["http_available"] is True
    assert "ConnectError" in (api["https"]["error"] or "")
    assert api["missing_security_headers"] == [
        "strict_transport_security", "content_security_policy", "x_frame_options",
        "x_content_type_options", "referrer_policy", "permissions_policy"]
    www = probes["www.example.com"]
    assert www["http_redirects_to_https"] is False
    assert www["insecure_cookies"] == ["wp-settings-1"]

    ev = res["evidence"]
    kinds = [e["kind"] for e in ev]
    assert kinds.count("http_probe") == 5 and kinds.count("http_analysis") == 1
    probe_ev = next(e for e in ev if e["kind"] == "http_probe" and e["payload_json"]["host"] == "example.com")
    assert probe_ev["source"].startswith("HTTP probe (httpx")
    assert probe_ev["source_url"] == "https://example.com/"
    assert "https=up" in probe_ev["note"] and "http=up" in probe_ev["note"]
    summary_ev = next(e for e in ev if e["kind"] == "http_analysis")
    assert summary_ev["source"] == "reconx.http_analysis"
    assert summary_ev["payload_json"]["https_available"] == 4
    assert len(summary_ev["payload_json"]["hosts"]) == 5

    findings = {f["title"]: f for f in res["findings"]}
    http_titles = sorted(t for t, f in findings.items() if f["module"] == "http_analysis")
    assert http_titles == [
        "HTTP does not redirect to HTTPS on www.example.com",
        "HTTPS not available on api.example.com",
        "Security header observations for api.example.com",
        "Security header observations for dev.example.com",
        "Security header observations for example.com",
        "Security header observations for ghost.example.com",
        "Security header observations for www.example.com",
    ]
    ex_finding = findings["Security header observations for example.com"]
    assert ex_finding["classification"] == "observation" and ex_finding["severity"] == "info"
    assert ex_finding["confidence"] == "high" and ex_finding["category"] == "http_headers"
    desc = ex_finding["description"]
    assert "Present: content_security_policy, x_frame_options, x_content_type_options, referrer_policy." in desc
    assert "Not present: strict_transport_security, permissions_policy." in desc
    assert "without Secure: pref" in desc and "without HttpOnly: pref" in desc and "without SameSite: pref" in desc
    assert "not confirmed vulnerabilities" in desc
    assert "Observation only" in findings["HTTP does not redirect to HTTPS on www.example.com"]["description"]
    assert findings["HTTPS not available on api.example.com"]["category"] == "http_tls"
    assert ex_finding["evidence_id"] == probe_ev["id"]


def test_runner_passive_mode_filters_contact_modules(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["http_analysis"]})
    assert r.status_code == 201, r.text
    created = r.json()
    assert [m["name"] for m in created["modules"]] == ["scope_check"]
    assert created["options"]["filtered_modules"] == ["http_analysis"]
    assert created["options"]["requested_modules"] == ["http_analysis"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["http_analysis"] == []
    assert not any(e["kind"] == "http_probe" for e in res["evidence"])


class _NoCtx:
    authorized = False
    scan_id = 1
    target = TARGET
    db = None
    settings: dict = {}

    def log(self, *a, **k):
        pass


@pytest.mark.parametrize("module", [http_analysis, tech_fingerprint, waf_detection])
def test_contact_modules_refuse_without_authorization(module):
    res = module.run(_NoCtx())
    assert res.status == "skipped" and "Authorization required" in res.summary
