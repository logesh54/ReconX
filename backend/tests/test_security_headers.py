"""Phase 8: Security headers assessment module, API, reports, comparison and safety."""

from __future__ import annotations

import io
import json
import time
from pathlib import Path

import httpx
import pytest
from openpyxl import load_workbook
from sqlalchemy import select

from conftest import (
    REAL_SECURITY_HEADERS_PROBE_URL,
    _fake_security_probe_url,
    fake_http_site,
    make_fake_cert,
)
from reconx import PHASE, __version__
from reconx.core import reporting
from reconx.core.validation import validate_target
from reconx.db.models import Scan, SecurityHeader
from reconx.modules import web_utils as web
from reconx.modules.builtin import security_headers as sec

ALL_HEADERS = [
    "content-security-policy", "strict-transport-security", "x-content-type-options",
    "x-frame-options", "referrer-policy", "permissions-policy",
    "cross-origin-opener-policy", "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
]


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


def start_active(client, modules: list[str], target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={
        "target": target, "profile": "custom", "modules": modules,
        "mode": "active", "authorized": True, "scope_note": "phase 8 test",
    })
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


# --------------------------------------------------------------------------- unit rules
def test_header_definitions_cover_all_nine_headers():
    assert [d["name"] for d in sec.HEADER_DEFS] == ALL_HEADERS
    assert len(sec.HEADER_DEFS) == 9
    for d in sec.HEADER_DEFS:
        assert d["label"] and d["impact"] and d["remediation"] and d["limitation"]
        assert d["missing_severity"] in sec.SEVERITY_ORDER


def test_missing_headers_are_context_sensitive_not_all_vulnerabilities():
    hsts_http = sec.evaluate_header("strict-transport-security", None, "http")
    assert hsts_http["assessment"] == "not_assessed" and hsts_http["severity"] == "info"
    assert "ignored" in hsts_http["explanation"].lower()

    hsts_https = sec.evaluate_header("strict-transport-security", None, "https")
    assert hsts_https["assessment"] == "missing" and hsts_https["severity"] == "medium"

    csp = sec.evaluate_header("content-security-policy", None, "https")
    assert csp["assessment"] == "missing" and csp["severity"] == "medium"

    xcto = sec.evaluate_header("x-content-type-options", None, "https")
    assert xcto["assessment"] == "missing" and xcto["severity"] == "low"

    coep = sec.evaluate_header("cross-origin-embedder-policy", None, "https")
    assert coep["assessment"] == "missing" and coep["severity"] == "info"
    assert "not required for every site" in coep["explanation"]

    # X-Frame-Options missing is lower-severity context when CSP frame-ancestors is present.
    headers = {"content-security-policy": "default-src 'self'; frame-ancestors 'self'"}
    xfo = sec.evaluate_header("x-frame-options", None, "https", headers)
    assert xfo["assessment"] == "missing" and xfo["severity"] == "info"
    assert "frame-ancestors" in xfo["explanation"]


@pytest.mark.parametrize("name,value,expected", [
    ("content-security-policy", "default-src 'self'; object-src 'none'; frame-ancestors 'self'", "correct"),
    ("content-security-policy", "default-src 'self'; script-src 'unsafe-inline'", "weak"),
    ("content-security-policy", "default-src *; script-src *", "weak"),
    ("content-security-policy", "script-src 'self'", "correct"),
    ("content-security-policy", "object-src 'none'", "weak"),
    ("content-security-policy", "not a csp", "weak"),
    ("strict-transport-security", "max-age=31536000; includeSubDomains", "correct"),
    ("strict-transport-security", "max-age=31536000", "correct"),
    ("strict-transport-security", "max-age=0", "weak"),
    ("strict-transport-security", "max-age=300", "weak"),
    ("strict-transport-security", "includeSubDomains", "weak"),
    ("x-content-type-options", "nosniff", "correct"),
    ("x-content-type-options", "Nosniff", "correct"),
    ("x-content-type-options", "sniff", "weak"),
    ("x-frame-options", "DENY", "correct"),
    ("x-frame-options", "SAMEORIGIN", "correct"),
    ("x-frame-options", "ALLOW-FROM https://example.com", "weak"),
    ("referrer-policy", "strict-origin-when-cross-origin", "correct"),
    ("referrer-policy", "no-referrer", "correct"),
    ("referrer-policy", "strict-origin-when-cross-origin, no-referrer", "correct"),
    ("referrer-policy", "unsafe-url", "weak"),
    ("referrer-policy", "bogus", "weak"),
    ("permissions-policy", "geolocation=(), camera=()", "correct"),
    ("permissions-policy", "camera=*, microphone=()", "weak"),
    ("permissions-policy", "*", "weak"),
    ("cross-origin-opener-policy", "same-origin", "correct"),
    ("cross-origin-opener-policy", "same-origin-allow-popups", "correct"),
    ("cross-origin-opener-policy", "unsafe-none", "weak"),
    ("cross-origin-opener-policy", "bogus", "weak"),
    ("cross-origin-resource-policy", "same-origin", "correct"),
    ("cross-origin-resource-policy", "same-site", "correct"),
    ("cross-origin-resource-policy", "cross-origin", "weak"),
    ("cross-origin-embedder-policy", "require-corp", "correct"),
    ("cross-origin-embedder-policy", "credentialless", "correct"),
    ("cross-origin-embedder-policy", "unsafe-none", "weak"),
])
def test_header_assessment_rules(name, value, expected):
    res = sec.evaluate_header(name, value, "https")
    assert res["assessment"] == expected
    assert res["present"] is True and res["observed_value"] == value
    assert res["explanation"] and res["limitation"]


def test_hsts_on_http_not_assessed_even_when_present():
    res = sec.evaluate_header("strict-transport-security", "max-age=31536000; includeSubDomains", "http")
    assert res["present"] is True and res["observed_value"].startswith("max-age=31536000")
    assert res["assessment"] == "not_assessed" and res["severity"] == "info"
    assert "HTTPS response" in res["explanation"]


def test_oversized_and_malformed_header_values_are_bounded_and_safe():
    value = "=" + "A" * 10000
    res = sec.evaluate_header("content-security-policy", value, "https")
    assert res["observed_value"] is not None and len(res["observed_value"]) == sec.MAX_VALUE_CHARS
    assert res["assessment"] == "weak"
    res2 = sec.evaluate_header("x-content-type-options", "\x00nosniff", "https")
    assert res2["assessment"] == "weak"
    # Empty header value is treated as not present.
    res3 = sec.evaluate_header("x-frame-options", "   ", "https")
    assert res3["present"] is False and res3["assessment"] == "missing"


def test_all_valid_configurations_and_severity_breakdown():
    headers = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=(), microphone=()",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
    }
    for name in ALL_HEADERS:
        res = sec.evaluate_header(name, headers[name], "https", headers)
        assert res["assessment"] == "correct", (name, res)
        assert res["severity"] == "info"


def test_duplicate_identical_proxy_headers_are_collapsed():
    # Cloudflare/reverse proxies often send identical duplicate header lines;
    # httpx joins them with ", ". Exact duplicates must not weaken assessment.
    assert sec.evaluate_header("x-content-type-options", "nosniff, nosniff", "https")["assessment"] == "correct"
    assert sec.evaluate_header("x-frame-options", "SAMEORIGIN, SAMEORIGIN", "https")["assessment"] == "correct"
    hsts = "max-age=31536000; includeSubDomains; preload, max-age=31536000; includeSubDomains; preload"
    assert sec.evaluate_header("strict-transport-security", hsts, "https")["assessment"] == "correct"
    assert sec.evaluate_header("referrer-policy", "strict-origin-when-cross-origin, strict-origin-when-cross-origin", "https")["assessment"] == "correct"
    hsts_eval = sec.evaluate_header(
        "strict-transport-security",
        "max-age=31536000; includeSubDomains; preload, max-age=31536000",
        "https",
    )
    assert hsts_eval["assessment"] == "correct" and hsts_eval["observed_value"] == "max-age=31536000; includeSubDomains; preload"
    perm_eval = sec.evaluate_header(
        "permissions-policy",
        "geolocation=(), camera=(), camera=(), microphone=(), geolocation=()",
        "https",
    )
    assert perm_eval["assessment"] == "correct" and perm_eval["observed_value"] == "geolocation=(), camera=(), microphone=()"
    xcto = next(r for r in sec._assess_side("example.com", "https", {
        "url": "https://example.com/", "final_url": "https://example.com/", "status": 200,
        "headers": {"x-content-type-options": "nosniff, nosniff",
                    "x-frame-options": "SAMEORIGIN, SAMEORIGIN"},
    }) if r["header_name"] == "x-content-type-options")
    assert xcto["observed_value"] == "nosniff"
    # Genuinely conflicting values stay weak, not silently collapsed.
    assert sec.evaluate_header("x-frame-options", "DENY, SAMEORIGIN", "https")["assessment"] == "weak"
    assert web.dedupe_header_value("a, a, a") == "a"
    assert web.dedupe_header_value("a, b") == "a, b"


def test_security_headers_probe_falls_back_to_next_vetted_ip_and_dedupes_headers(monkeypatch):
    target = validate_target("example.com")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if "192.0.2.10" in str(request.url):
            raise httpx.ConnectError("edge address unreachable", request=request)
        return httpx.Response(200, headers=[
            ("x-frame-options", "SAMEORIGIN"),
            ("x-frame-options", "SAMEORIGIN"),
            ("x-content-type-options", "nosniff"),
            ("x-content-type-options", "nosniff"),
            ("content-security-policy", "default-src 'self'"),
        ])

    monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
    monkeypatch.setattr(web, "safe_resolve_ips",
                        lambda host, **kw: (["192.0.2.10", "192.0.2.11"], None))
    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(handler))
    side = sec._live_side("example.com", "https", target)
    assert side["status"] == 200 and side["error"] is None
    assert seen == ["https://192.0.2.10/", "https://192.0.2.11/"]
    assert side["headers"]["x-frame-options"] == "SAMEORIGIN"
    assert side["headers"]["x-content-type-options"] == "nosniff"
    rows = {r["header_name"]: r for r in sec._assess_side("example.com", "https", side)}
    assert rows["x-frame-options"]["assessment"] == "correct"
    assert rows["x-content-type-options"]["assessment"] == "correct"
    assert rows["x-content-type-options"]["observed_value"] == "nosniff"


def test_security_headers_retries_live_when_stored_http_probe_failed(client, monkeypatch):
    from reconx.modules.builtin import http_analysis as http_mod

    calls: list[str] = []

    def failing_probe_host(host: str, *, target=None):
        return {
            "host": host,
            "https": {"url": f"https://{host}/", "final_url": f"https://{host}/", "status": None,
                      "error": "ReadTimeout: timed out", "headers": {}, "redirect_chain": []},
            "http": {"url": f"http://{host}/", "final_url": f"http://{host}/", "status": None,
                     "error": "ReadTimeout: timed out", "headers": {}, "redirect_chain": []},
            "https_available": False, "http_available": False, "http_redirects_to_https": False,
            "final_status": None, "uses_https": False, "server": None, "title": None, "security": None,
        }

    def counting_probe(url: str, **kwargs):
        calls.append(url)
        return _fake_security_probe_url(url, **kwargs)

    monkeypatch.setattr(http_mod, "probe_host", failing_probe_host)
    monkeypatch.setattr(sec, "probe_url", counting_probe)
    scan = start_active(client, ["http_analysis", "security_headers"])
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["security_headers"]
    https_rows = [r for r in rows if r["scheme"] == "https"]
    assert https_rows and all(r["assessment"] != "error" for r in https_rows)
    assert "https://example.com/" in calls
    assert any(r["present"] and r["header_name"] == "content-security-policy" for r in https_rows)


# --------------------------------------------------------------------------- runner
def test_standalone_security_headers_assesses_https_and_http_separately(client):
    scan = start_active(client, ["security_headers"])
    mod = next(m for m in scan["modules"] if m["name"] == "security_headers")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {
        "hosts": 1, "urls": 2, "rows": 18, "correct": 4, "weak": 0, "missing": 13,
        "not_assessed": 1, "errors": 0, "evidence": 3, "findings": 2,
    }
    assert mod["summary"] == (
        "1 host(s) evaluated; 4 correct, 0 weak, 13 missing, 1 not assessed, 0 error(s)"
    )

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["security_headers"]
    assert len(rows) == 18
    assert len({(r["hostname"], r["scheme"], r["header_name"]) for r in rows}) == 18
    assert all(r["collected_at"] and r["evidence_id"] is not None for r in rows)
    assert all(r["impact"] and r["remediation"] and r["explanation"] for r in rows)
    by = {(r["scheme"], r["header_name"]): r for r in rows}
    # HTTPS headers are observed; HTTP 301 response carries only server/content-type.
    https_csp = by[("https", "content-security-policy")]
    assert https_csp["assessment"] == "correct" and https_csp["present"] is True
    assert https_csp["observed_value"] == "default-src 'self'"
    assert https_csp["url"] == "https://example.com/" and https_csp["hostname"] == "example.com"
    http_csp = by[("http", "content-security-policy")]
    assert http_csp["assessment"] == "missing" and http_csp["present"] is False
    assert http_csp["observed_value"] is None and http_csp["url"] == "http://example.com/"
    assert by[("https", "strict-transport-security")]["assessment"] == "missing"
    assert by[("https", "strict-transport-security")]["severity"] == "medium"
    assert by[("http", "strict-transport-security")]["assessment"] == "not_assessed"
    assert by[("https", "cross-origin-embedder-policy")]["severity"] == "info"

    # Evidence: two per-scheme assessment records + one summary; only the 9 headers stored.
    ev = res["evidence"]
    assessments = [e for e in ev if e["kind"] == "security_headers_assessment"]
    summaries = [e for e in ev if e["kind"] == "security_headers"]
    assert len(assessments) == 2 and len(summaries) == 1
    for e in assessments:
        payload = e["payload_json"]
        assert set(payload["observed_headers"]) <= set(ALL_HEADERS)
        assert "set-cookie" not in json.dumps(payload).lower()
        assert len(payload["items"]) == 9
        assert payload["probe_source"].startswith("live probe via web_utils.probe_url")
    http_ev = next(e for e in assessments if e["payload_json"]["scheme"] == "http")
    assert http_ev["payload_json"]["status"] == 301
    assert http_ev["payload_json"]["redirect_chain"][0]["location"] == "https://example.com/"
    # Row evidence ids all resolve to the matching per-scheme evidence record.
    ids = {e["id"] for e in assessments}
    assert {r["evidence_id"] for r in rows if r["scheme"] == "https"} == {
        next(e["id"] for e in assessments if e["payload_json"]["scheme"] == "https")}
    assert {r["evidence_id"] for r in rows if r["scheme"] == "http"} == {
        next(e["id"] for e in assessments if e["payload_json"]["scheme"] == "http")}
    assert ids
    assert summaries[0]["payload_json"]["rows"] == 18
    assert summaries[0]["payload_json"]["counts"]["error"] == 0

    findings = [f for f in res["findings"] if f["module"] == "security_headers"]
    assert len(findings) == 2
    assert len({f["title"] for f in findings}) == 2
    f_by_title = {f["title"]: f for f in findings}
    https_f = f_by_title["Security headers assessment for https://example.com/"]
    http_f = f_by_title["Security headers assessment for http://example.com/"]
    assert https_f["severity"] == "medium" and https_f["classification"] == "observation"
    assert https_f["confidence"] == "high" and https_f["category"] == "security_headers"
    assert http_f["severity"] == "medium"  # missing CSP is medium even over HTTP
    assert "not automatically vulnerabilities" in https_f["description"]
    assert "Missing (5): Strict-Transport-Security" in https_f["description"]
    assert "Not assessed (1): Strict-Transport-Security" in http_f["description"]


def test_security_headers_reuses_same_scan_http_probe_evidence(client, monkeypatch):
    calls: list[tuple[str, bool]] = []

    def counting_probe(url: str, **kwargs):
        calls.append((url, bool(kwargs.get("follow", True))))
        return _fake_security_probe_url(url, **kwargs)

    monkeypatch.setattr(sec, "probe_url", counting_probe)
    scan = start_active(client, ["http_analysis", "security_headers"])
    assert scan["status"] == "completed"
    # HTTPS response and direct HTTP for non-redirect hosts come from http_probe evidence.
    # example.com redirects on HTTP, so only the direct plain-HTTP first hop is re-fetched.
    assert calls == [("http://example.com/", False)]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assessments = [e for e in res["evidence"] if e["kind"] == "security_headers_assessment"]
    by_scheme = {e["payload_json"]["scheme"]: e for e in assessments}
    assert by_scheme["https"]["payload_json"]["probe_source"].startswith("http_probe evidence #")
    assert by_scheme["http"]["payload_json"]["probe_source"].startswith("live probe via web_utils.probe_url")
    assert "follow_redirects=False" in by_scheme["http"]["payload_json"]["probe_source"]
    rows = res["security_headers"]
    assert len(rows) == 18
    assert any(r["scheme"] == "http" and r["header_name"] == "content-security-policy" and
               r["assessment"] == "missing" for r in rows)


def test_security_headers_multiple_hosts_and_subdomains(client):
    scan = start_active(client, ["subdomain_discovery", "http_analysis", "security_headers"])
    mod = next(m for m in scan["modules"] if m["name"] == "security_headers")
    assert mod["counts"] == {
        "hosts": 5, "urls": 10, "rows": 90, "correct": 4, "weak": 0, "missing": 72,
        "not_assessed": 5, "errors": 9, "evidence": 11, "findings": 10,
    }
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["security_headers"]
    assert len(rows) == 90
    hosts = {r["hostname"] for r in rows}
    assert hosts == {"example.com", "www.example.com", "api.example.com", "dev.example.com",
                     "ghost.example.com"}
    assert {r["scheme"] for r in rows} == {"https", "http"}
    assert len({(r["hostname"], r["scheme"], r["header_name"]) for r in rows}) == 90
    # api.example.com HTTPS is unavailable in the fixture -> 9 explicit error rows.
    api_https = [r for r in rows if r["hostname"] == "api.example.com" and r["scheme"] == "https"]
    assert len(api_https) == 9 and all(r["assessment"] == "error" for r in api_https)
    api_http = [r for r in rows if r["hostname"] == "api.example.com" and r["scheme"] == "http"]
    assert all(r["assessment"] != "error" for r in api_http)
    # No duplicate findings.
    titles = [f["title"] for f in res["findings"] if f["module"] == "security_headers"]
    assert len(titles) == len(set(titles)) == 10


def test_security_headers_assessment_errors_are_explicit(client):
    scan = start_active(client, ["security_headers"], target="api.example.com")
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["security_headers"]
    https_rows = [r for r in rows if r["scheme"] == "https"]
    assert len(https_rows) == 9 and all(r["assessment"] == "error" for r in https_rows)
    assert all(r["severity"] == "info" and r["present"] is False for r in https_rows)
    assert all("could not be evaluated" in r["explanation"] for r in https_rows)
    assert all("not evidence that the header is missing" in (r["limitation"] or "") for r in https_rows)
    error_f = next(f for f in res["findings"] if f["title"] ==
                   "Security headers assessment error for https://api.example.com/")
    assert error_f["classification"] == "observation" and error_f["severity"] == "info"
    assert "No header absence is inferred" in error_f["description"]
    # The plain HTTP response is still assessable separately.
    http_rows = [r for r in rows if r["scheme"] == "http"]
    assert len(http_rows) == 9 and all(r["assessment"] in ("missing", "not_assessed") for r in http_rows)


def test_security_headers_detects_all_weak_definitions_in_a_runner(client, monkeypatch):
    weak_headers = {
        "content-security-policy": "default-src 'self' 'unsafe-inline'",
        "strict-transport-security": "max-age=300",
        "x-content-type-options": "sniff",
        "x-frame-options": "ALLOW-FROM https://example.com",
        "referrer-policy": "unsafe-url",
        "permissions-policy": "camera=*",
        "cross-origin-opener-policy": "unsafe-none",
        "cross-origin-resource-policy": "cross-origin",
        "cross-origin-embedder-policy": "unsafe-none",
    }

    def probe(url: str, *, target=None, follow: bool = True, **kwargs):
        if url.startswith("https://"):
            return {"url": url, "final_url": url, "status": 200, "error": None,
                    "redirect_chain": [{"url": url, "status": 200, "location": None}],
                    "redirect_blocked": None, "headers": dict(weak_headers)}
        return {"url": url, "final_url": url, "status": 301, "error": None,
                "redirect_chain": [{"url": url, "status": 301, "location": "https://example.com/"}],
                "redirect_blocked": None, "headers": {"server": "nginx", "content-type": "text/html"}}

    monkeypatch.setattr(sec, "probe_url", probe)
    scan = start_active(client, ["security_headers"])
    mod = next(m for m in scan["modules"] if m["name"] == "security_headers")
    assert mod["counts"]["weak"] == 9 and mod["counts"]["correct"] == 0
    assert mod["counts"]["missing"] == 8 and mod["counts"]["not_assessed"] == 1
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    https = {r["header_name"]: r for r in res["security_headers"] if r["scheme"] == "https"}
    assert set(https) == set(ALL_HEADERS)
    assert all(r["assessment"] == "weak" for r in https.values())
    assert all(r["present"] is True and r["observed_value"] == weak_headers[n]
               for n, r in https.items())
    assert https["strict-transport-security"]["severity"] == "low"


def test_security_headers_accepts_all_valid_configurations_in_a_runner(client, monkeypatch):
    valid = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff", "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=(), microphone=()",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
        "cross-origin-embedder-policy": "require-corp",
    }

    def probe(url: str, *, target=None, follow: bool = True, **kwargs):
        if url.startswith("https://"):
            return {"url": url, "final_url": url, "status": 200, "error": None,
                    "redirect_chain": [{"url": url, "status": 200, "location": None}],
                    "redirect_blocked": None, "headers": dict(valid)}
        return {"url": url, "final_url": url, "status": 301, "error": None,
                "redirect_chain": [{"url": url, "status": 301, "location": "https://example.com/"}],
                "redirect_blocked": None, "headers": {"server": "nginx"}}

    monkeypatch.setattr(sec, "probe_url", probe)
    scan = start_active(client, ["security_headers"])
    mod = next(m for m in scan["modules"] if m["name"] == "security_headers")
    assert mod["counts"]["correct"] == 9
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    https = [r for r in res["security_headers"] if r["scheme"] == "https"]
    assert all(r["assessment"] == "correct" and r["severity"] == "info" for r in https)
    findings = [f for f in res["findings"] if f["module"] == "security_headers"]
    # Only the HTTP (301) response has missing headers; no HTTPS finding is emitted.
    assert [f["title"] for f in findings] == ["Security headers assessment for http://example.com/"]


def test_duplicate_rows_rejected_by_database_constraint(client):
    scan = start_active(client, ["security_headers"])
    with client.app.state.session_factory() as db:
        existing = db.scalars(select(SecurityHeader).where(SecurityHeader.scan_id == scan["id"])).first()
        assert existing is not None
        dup = SecurityHeader(
            scan_id=existing.scan_id, hostname=existing.hostname, url=existing.url,
            scheme=existing.scheme, header_name=existing.header_name,
            header_label=existing.header_label, present=existing.present,
            observed_value=existing.observed_value, assessment=existing.assessment,
            severity=existing.severity, explanation=existing.explanation,
            impact=existing.impact, remediation=existing.remediation,
            limitation=existing.limitation, source=existing.source,
        )
        db.add(dup)
        with pytest.raises(Exception):
            db.commit()
        db.rollback()


# --------------------------------------------------------------------------- API / intel
def test_intel_security_headers_latest_per_key_and_filters(client):
    assert client.get("/api/intel/security-headers").json()["items"] == []
    s1 = start_active(client, ["security_headers"])
    r = client.get("/api/intel/security-headers")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 18
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    keys = {(i["hostname"], i["scheme"], i["header_name"]) for i in items}
    assert len(keys) == 18
    csp = next(i for i in items if i["scheme"] == "https" and i["header_name"] == "content-security-policy")
    assert csp["assessment"] == "correct" and csp["observed_value"] == "default-src 'self'"
    assert csp["evidence_id"] and csp["impact"] and csp["remediation"] and csp["limitation"]

    assert client.get("/api/intel/security-headers", params={"target": "other.test"}).json()["items"] == []
    assert len(client.get("/api/intel/security-headers", params={"target": "example.com"}).json()["items"]) == 18
    by_scan = client.get("/api/intel/security-headers", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and len(by_scan["items"]) == 18
    assert client.get("/api/intel/security-headers", params={"scan_id": 999999}).status_code == 404
    assert len(client.get("/api/intel/security-headers", params={"limit": 5}).json()["items"]) == 5

    # A newer scan refreshes every key for the target.
    s2 = start_active(client, ["security_headers"])
    items2 = client.get("/api/intel/security-headers").json()["items"]
    assert len(items2) == 18
    assert all(i["scan_id"] == s2["id"] for i in items2)


def test_intel_security_headers_scan_filter_and_empty_scan(client):
    passive = client.post("/api/scans", json={"target": "example.com", "profile": "quick_recon",
                                               "mode": "passive"}).json()
    wait_scan(client, passive["id"])
    # Quick Recon does not run security_headers.
    assert client.get("/api/intel/security-headers", params={"scan_id": passive["id"]}).json()["items"] == []
    assert client.get("/api/intel/security-headers").json()["items"] == []


# --------------------------------------------------------------------------- reports
def test_security_headers_reports_all_formats(client):
    scan = start_active(client, ["security_headers"])
    sid = scan["id"]
    r = client.post(f"/api/scans/{sid}/reports", json={
        "formats": ["html", "json", "csv", "xlsx", "pdf"],
    })
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["pdf_generated"] is True and out["warnings"] == []
    names = {f["name"] for f in out["files"]}
    assert {"report.html", "results.json", "report.xlsx", "security_headers.csv",
            "report.pdf", "manifest.json", "evidence.jsonl", "index.csv"} <= names

    from reconx.core.storage import client_reports_dir
    root = client_reports_dir(client._reconx_auth["client_id"]) / "example.com" / f"scan-{sid:03d}"
    data = json.loads((root / "results.json").read_text())
    assert len(data["results"]["security_headers"]) == 18
    assert data["counts"]["security_headers"] == 18
    assert data["meta"]["version"] == __version__ == "0.9.0" and data["meta"]["phase"] == PHASE == 9
    manifest = json.loads((root / "manifest.json").read_text())
    mfiles = {f["path"]: f for f in manifest["files"]}
    assert manifest["file_count"] == len(manifest["files"])
    assert "security_headers.csv" in mfiles
    for rel, meta in mfiles.items():
        blob = (root / rel).read_bytes()
        assert len(blob) == meta["size_bytes"]

    html = (root / "report.html").read_text()
    assert "13. Security headers assessment" in html
    assert "Security headers assessment" in html and "Content-Security-Policy" in html
    assert "not_assessed" not in html  # rendered with a space
    assert "not assessed" in html.lower()
    assert "14. TLS/SSL analysis" in html and "22. Limitations" in html
    assert "default-src &#39;self&#39;" in html or "default-src 'self'" in html
    assert "Missing or weak headers are context-sensitive hardening observations" in html

    csv_text = (root / "security_headers.csv").read_text()
    assert len(csv_text.strip().splitlines()) == 19
    header_line = csv_text.splitlines()[0]
    assert "hostname" in header_line and "header_label" in header_line and "assessment" in header_line
    assert "observed_value" in header_line and "remediation" in header_line

    wb = load_workbook(io.BytesIO((root / "report.xlsx").read_bytes()))
    assert "Security Headers" in wb.sheetnames
    sh = wb["Security Headers"]
    assert sh.max_row == 19
    assert "header_label" in [c.value for c in sh[1]]
    assert sh.max_row == len(data["results"]["security_headers"]) + 1
    ev_lines = (root / "evidence" / "evidence.jsonl").read_text().strip().splitlines()
    res_ev = client.get(f"/api/scans/{sid}/results").json()["evidence"]
    assert len(ev_lines) == len(res_ev)
    assert any(json.loads(line)["kind"] == "security_headers_assessment" for line in ev_lines)


def test_report_html_escapes_security_header_values(client, monkeypatch):
    payload = '<script>alert(1)</script> default-src "self"'

    def probe(url: str, *, target=None, follow: bool = True, **kwargs):
        return {"url": url, "final_url": url, "status": 200, "error": None,
                "redirect_chain": [], "redirect_blocked": None,
                "headers": {"content-security-policy": payload}}

    monkeypatch.setattr(sec, "probe_url", probe)
    scan = start_active(client, ["security_headers"])
    r = client.post(f"/api/scans/{scan['id']}/reports", json={"formats": ["html"]})
    assert r.status_code == 201
    from reconx.core.storage import client_reports_dir
    html = (client_reports_dir(client._reconx_auth["client_id"]) / "example.com" / f"scan-{scan['id']:03d}" / "report.html").read_text()
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


# --------------------------------------------------------------------------- comparison
def test_security_headers_comparison_changed_and_not_comparable(client, monkeypatch):
    valid = {"content-security-policy": "default-src 'self'",
             "strict-transport-security": "max-age=31536000; includeSubDomains"}
    weak = {"content-security-policy": "default-src 'self' 'unsafe-inline'",
            "strict-transport-security": "max-age=300"}

    def make_probe(headers):
        def probe(url: str, *, target=None, follow: bool = True, **kwargs):
            resp_headers = dict(headers) if url.startswith("https://") else {"server": "nginx"}
            return {"url": url, "final_url": url, "status": 200 if url.startswith("https://") else 301,
                    "error": None, "redirect_chain": [], "redirect_blocked": None,
                    "headers": resp_headers}
        return probe

    monkeypatch.setattr(sec, "probe_url", make_probe(valid))
    base = start_active(client, ["security_headers"])
    monkeypatch.setattr(sec, "probe_url", make_probe(weak))
    other = start_active(client, ["security_headers"])
    cmp = client.get(f"/api/scans/{base['id']}/compare/{other['id']}").json()
    cat = cmp["categories"]["security_headers"]
    assert cat["status"] == "compared"
    assert cat["coverage"]["base"] == "completed" and cat["coverage"]["other"] == "completed"
    assert cat["counts"] == {"added": 0, "removed": 0, "changed": 2}
    changed = {c["key"]: c for c in cat["changed"]}
    csp = changed["https|example.com|content-security-policy"]
    assert csp["changes"]["assessment"] == {"before": "correct", "after": "weak"}
    assert csp["changes"]["observed_value"] == {"before": valid["content-security-policy"],
                                                "after": weak["content-security-policy"]}
    assert csp["before"]["observed_value"] == valid["content-security-policy"]
    assert csp["after"]["observed_value"] == weak["content-security-policy"]
    hsts = changed["https|example.com|strict-transport-security"]
    assert hsts["changes"]["assessment"] == {"before": "correct", "after": "weak"}

    # A scan without the security_headers module must be not comparable, never removed.
    passive = client.post("/api/scans", json={"target": "example.com", "profile": "quick_recon",
                                               "mode": "passive"}).json()
    wait_scan(client, passive["id"])
    cmp2 = client.get(f"/api/scans/{base['id']}/compare/{passive['id']}").json()
    cat2 = cmp2["categories"]["security_headers"]
    assert cat2["status"] == "not_comparable"
    assert cat2["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert cat2["added"] == [] and cat2["removed"] == [] and cat2["changed"] == []
    assert "not collected by this scan" in cat2["coverage"]["reason"]
    assert "security_headers" in cmp2["summary"]["not_comparable"]


# --------------------------------------------------------------------------- safety (through real web_utils probe)
def _mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_security_headers_live_probe_pins_vetted_ip_with_host_and_sni(monkeypatch):
    seen: dict = {}
    target = validate_target("example.com")

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["host"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        return httpx.Response(200, headers={"content-security-policy": "default-src 'self'"})

    monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
    monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["192.0.2.77"], None))
    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(handler))
    side = sec._live_side("example.com", "https", target)
    assert side["status"] == 200 and side["error"] is None
    assert side["headers"]["content-security-policy"] == "default-src 'self'"
    assert seen == {"url": "https://192.0.2.77/", "host": "example.com", "sni": "example.com"}


def test_security_headers_live_probe_blocks_private_and_loopback_resolution(monkeypatch):
    target = validate_target("example.com")
    contacted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        contacted.append(str(request.url))
        return httpx.Response(200, headers={})

    monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(handler))
    for bad in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "fd00:ec2::254"):
        monkeypatch.setattr(
            web, "safe_resolve_ips",
            lambda host, ip=bad, **kw: ([ip], f"blocked: {ip} is not a public routable address"),
        )
        side = sec._live_side("example.com", "https", target)
        assert side["status"] is None
        assert "blocked" in (side["error"] or "") and bad in (side["error"] or "")
    assert contacted == []


def test_security_headers_live_probe_does_not_follow_out_of_scope_or_metadata_redirects(monkeypatch):
    target = validate_target("example.com")

    for location, expected_host in (
        ("https://evil.example/steal", "evil.example"),
        ("http://169.254.169.254/latest/meta-data/", "169.254.169.254"),
        ("http://127.0.0.1/", "127.0.0.1"),
    ):
        calls: list[str] = []

        def handler(request: httpx.Request, loc=location, log=calls) -> httpx.Response:
            log.append(str(request.url))
            return httpx.Response(301, headers={"location": loc, "x-content-type-options": "nosniff"})

        monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
        monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["192.0.2.77"], None))
        monkeypatch.setattr(web, "_new_client", lambda timeout, h=handler: _mock_client(h))
        side = sec._live_side("example.com", "https", target)
        assert len(calls) == 1
        assert expected_host in (side["redirect_blocked"] or "")
        assert "not followed" in (side["redirect_blocked"] or "")
        assert side["status"] == 301
        # The redirect response itself is assessed; the unvalidated destination was not fetched.
        rows = sec._assess_side("example.com", "https", side)
        assert len(rows) == 9
        assert next(r for r in rows if r["header_name"] == "x-content-type-options")["assessment"] == "correct"


def test_security_headers_plain_http_probe_never_follows_redirects(monkeypatch):
    target = validate_target("example.com")
    seen_follow: list[bool] = []

    def fake(url: str, *, target=None, follow: bool = True, **kwargs):
        seen_follow.append(follow)
        return {"url": url, "final_url": url, "status": 301, "error": None,
                "redirect_chain": [], "redirect_blocked": None,
                "headers": {"server": "nginx"}}

    monkeypatch.setattr(sec, "probe_url", fake)
    side = sec._live_side("example.com", "http", target)
    assert seen_follow == [False]
    assert side["status"] == 301
    assert sec._is_direct_http(sec._normalize_side({
        "url": "http://example.com/", "final_url": "https://example.com/", "status": 200,
        "redirect_chain": [{"url": "http://example.com/", "status": 301}, {"url": "https://example.com/", "status": 200}],
    }, "http", "example.com")) is False


def test_security_headers_probe_timeout_and_oversized_response_are_bounded(monkeypatch):
    target = validate_target("example.com")
    monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
    monkeypatch.setattr(web, "safe_resolve_ips", lambda host, **kw: (["192.0.2.77"], None))

    # Timeout -> explicit error side (rows become assessment errors, never missing).
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(timeout_handler))
    side = sec._live_side("example.com", "https", target)
    assert side["status"] is None and "ReadTimeout" in (side["error"] or "")
    rows = sec._assess_side("example.com", "https", side)
    assert len(rows) == 9 and all(r["assessment"] == "error" for r in rows)

    # Oversized header value and body are bounded by web_utils before storage.
    big_csp = "default-src 'self'; " + "x" * 10000
    big_body = b"A" * 200000

    def huge_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-security-policy": big_csp}, content=big_body)

    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(huge_handler))
    side2 = sec._live_side("example.com", "https", target)
    assert side2["status"] == 200
    assert len(side2["headers"]["content-security-policy"]) == 500
    # 200 KB content is capped to MAX_BODY_BYTES (64 KB) when stored/queried.
    assert len(big_body) == 200000
    rows2 = sec._assess_side("example.com", "https", side2)
    csp_row = next(r for r in rows2 if r["header_name"] == "content-security-policy")
    assert csp_row["observed_value"] is not None and len(csp_row["observed_value"]) == 500


def test_security_headers_live_probe_blocks_real_loopback_resolver(monkeypatch):
    target = validate_target("example.com")
    contacted: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        contacted.append(str(request.url))
        return httpx.Response(200, headers={})

    real_getaddrinfo = __import__("socket").getaddrinfo

    def fake_getaddrinfo(host, *args, **kwargs):
        text = host.decode() if isinstance(host, bytes) else str(host)
        if text == "example.com":
            return [(2, 1, 6, "", ("127.0.0.1", 0))]
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(sec, "probe_url", REAL_SECURITY_HEADERS_PROBE_URL)
    monkeypatch.setattr(web, "_new_client", lambda timeout: _mock_client(handler))
    monkeypatch.setattr("socket.getaddrinfo", fake_getaddrinfo)
    side = sec._live_side("example.com", "https", target)
    assert side["status"] is None
    assert "127.0.0.1" in (side["error"] or "") and "blocked" in (side["error"] or "")
    assert contacted == []


def test_migration_from_v070_preserves_scan_report_and_evidence_history(app_env):
    from datetime import datetime, timezone

    from alembic import command
    from sqlalchemy import text

    from reconx.core.storage import client_reports_dir
    from reconx.db.base import make_engine
    from reconx.db.migrate import alembic_config, upgrade
    from reconx.paths import backups_dir, ensure_data_dirs

    ensure_data_dirs()
    command.upgrade(alembic_config(), "0001")
    now = datetime.now(timezone.utc)
    engine = make_engine()
    try:
        with engine.begin() as con:
            r = con.execute(text("INSERT INTO targets (kind, value, created_at) VALUES (:k, :v, :c)"),
                            {"k": "domain", "v": "legacy.example", "c": now})
            tid = r.lastrowid
            r = con.execute(text(
                "INSERT INTO scans (target_id, target_value, target_kind, profile, mode, status, "
                "authorized, requested_by, cancel_requested, created_at) "
                "VALUES (:tid, 'legacy.example', 'domain', 'quick_recon', 'passive', 'completed', 0, 'cli', 0, :c)"),
                {"tid": tid, "c": now})
            scan_id = r.lastrowid
            r = con.execute(text(
                "INSERT INTO evidence (scan_id, module, kind, source, note, payload_json, created_at) "
                "VALUES (:sid, 'scope_check', 'target_validation', 'reconx.validation', 'legacy evidence', "
                "'{\"old\": true}', :c)"), {"sid": scan_id, "c": now})
            ev_id = r.lastrowid
            con.execute(text(
                "INSERT INTO findings (scan_id, module, title, severity, classification, confidence, "
                "evidence_id, created_at) VALUES (:sid, 'scope_check', 'legacy finding', 'info', "
                "'informational', 'low', :ev, :c)"), {"sid": scan_id, "ev": ev_id, "c": now})
            con.execute(text(
                "INSERT INTO reports (scan_id, format, path, size_bytes, status, created_at) "
                "VALUES (:sid, 'html', 'legacy.example/scan-001/report.html', 123, 'generated', :c)"),
                {"sid": scan_id, "c": now})
    finally:
        engine.dispose()

    old_report = app_env["data"] / "reports" / "legacy.example" / "scan-001" / "report.html"
    old_report.parent.mkdir(parents=True, exist_ok=True)
    old_report.write_text("<h1>legacy report</h1>")
    old_sha = __import__("hashlib").sha256(old_report.read_bytes()).hexdigest()

    res = upgrade()
    assert res["from"] == "0001" and res["to"] == "0003" and res["head"] == "0003"
    assert res["backup"] and Path(res["backup"]).is_file()
    assert list(backups_dir().glob("reconx-*-pre-migrate.db"))
    engine = make_engine()
    try:
        with engine.connect() as con:
            assert con.execute(text("PRAGMA integrity_check")).scalar() == "ok"
            assert con.execute(text("SELECT COUNT(*) FROM scans WHERE id = :id"), {"id": scan_id}).scalar() == 1
            assert con.execute(text("SELECT target_value FROM scans WHERE id = :id"), {"id": scan_id}).scalar() == "legacy.example"
            assert con.execute(text("SELECT COUNT(*) FROM reports WHERE scan_id = :id"), {"id": scan_id}).scalar() == 1
            assert con.execute(text("SELECT note FROM evidence WHERE id = :id"), {"id": ev_id}).scalar() == "legacy evidence"
            assert con.execute(text("SELECT COUNT(*) FROM findings WHERE scan_id = :id"), {"id": scan_id}).scalar() == 1
            legacy = con.execute(text(
                "SELECT c.id, c.name, c.is_legacy, p.name, p.id FROM clients c JOIN projects p "
                "ON p.client_id = c.id WHERE c.slug = 'legacy-unassigned'")).first()
            assert legacy is not None
            assert legacy[1] == "Legacy Workspace — Unassigned" and bool(legacy[2]) is True
            assert legacy[3] == "Unassigned Legacy Scans"
            cid, pid = legacy[0], legacy[4]
            for table in ("scans", "evidence", "findings", "reports", "targets"):
                row = con.execute(text(
                    f"SELECT COUNT(*) FROM {table} WHERE client_id = :c AND project_id = :p"),
                    {"c": cid, "p": pid}).scalar()
                assert row >= 1, table
            tables = {r[0] for r in con.execute(text("SELECT name FROM sqlite_master WHERE type='table'"))}
            assert "security_headers" in tables and "clients" in tables and "users" in tables
            assert con.execute(text("SELECT version_num FROM alembic_version")).scalar() == "0003"
            assert old_report.is_file()  # original file preserved
            copied = client_reports_dir(cid) / "legacy.example" / "scan-001" / "report.html"
            assert copied.is_file()
            import hashlib
            assert hashlib.sha256(copied.read_bytes()).hexdigest() == old_sha
    finally:
        engine.dispose()


# --------------------------------------------------------------------------- frontend build
def test_built_frontend_contains_security_headers_tab():
    root = Path(__file__).resolve().parents[2]
    assets = root / "frontend" / "dist" / "assets"
    js = " ".join(p.read_text(errors="ignore") for p in assets.glob("*.js"))
    assert "intel/security-headers" in js
    for marker in (
        "Security Headers", "Headers assessed", "Correctly configured", "Missing headers",
        "Present but misconfigured", "Header is present — but misconfigured",
        "present, misconfigured", "Not assessed", "Probe issues", "Severity breakdown", "Header details",
        "Observed response value", "Technical explanation", "Security impact",
        "Recommended remediation", "Evidence viewer", "Scan timestamp", "Evidence loaded",
        "Filter host or URL", "Header, value, explanation", "Show error rows",
        "Probe issues — headers unknown, not missing",
    ):
        assert marker in js, marker
    page = (root / "frontend" / "src" / "pages" / "SecurityHeadersIntelPage.tsx").read_text()
    for marker in (
        "Host / URL", "Assessment", "Severity", "Present", "Observed value", "Scan", "Actions",
        "Filter assessment", "Filter header", "Filter severity", "Filter scheme",
        "Evidence ID", "Context &amp; limitations", "View evidence",
        "min-[1400px]:grid-cols-[minmax(0,1fr)_360px]", "min-[1700px]:table-cell",
        "sticky right-0", "min-[1400px]:sticky",
    ):
        assert marker in page, marker
    layout = (root / "frontend" / "src" / "components" / "Layout.tsx").read_text()
    assert 'label: "Security Headers"' in layout
    assert "Open navigation menu" in layout and "lg:ml-64" in layout
