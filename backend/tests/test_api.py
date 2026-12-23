"""API integration tests (FastAPI TestClient against a real temp SQLite DB)."""

from __future__ import annotations

import time

import pytest


def wait_scan(client, scan_id: int, timeout: float = 10.0) -> dict:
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


def create_scan(client, **body) -> dict:
    payload = {"target": "example.com", "profile": "quick_recon", "mode": "passive", "authorized": False}
    payload.update(body)
    r = client.post("/api/scans", json=payload)
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- system
def test_health(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    h = r.json()
    assert h["status"] == "ok" and h["app"] == "reconx"
    assert h["instance_id"] == "test-instance"
    assert h["db"]["ok"] is True and h["db"]["revision"] == "0003"
    assert h["phase"] == 9 and h["version"] == "0.9.0"
    assert isinstance(h["pid"], int) and h["pid"] > 0


def test_meta_profiles_modules_tools(client):
    r = client.get("/api/meta")
    assert r.status_code == 200
    m = r.json()
    ids = [p["id"] for p in m["profiles"]]
    assert ids == ["quick_recon", "full_passive", "domain_intelligence",
                   "ip_intelligence", "infrastructure_discovery", "custom"]
    quick = next(p for p in m["profiles"] if p["id"] == "quick_recon")
    assert quick["modules"] == ["scope_check", "domain_intel", "dns_intel"]
    assert quick["unavailable"] == []
    full = next(p for p in m["profiles"] if p["id"] == "full_passive")
    assert full["modules"] == ["scope_check", "domain_intel", "dns_intel",
                               "subdomain_discovery", "ip_intel", "cdn_detection", "email_security",
                               "related_assets"]
    assert full["unavailable"] == []
    ip_prof = next(p for p in m["profiles"] if p["id"] == "ip_intelligence")
    assert ip_prof["modules"] == ["scope_check", "ip_intel"]
    assert ip_prof["unavailable"] == []
    infra = next(p for p in m["profiles"] if p["id"] == "infrastructure_discovery")
    assert infra["modules"] == ["scope_check", "subdomain_discovery", "http_analysis",
                                "security_headers", "tech_fingerprint", "cdn_detection",
                                "waf_detection", "tls_analysis", "port_service"]
    assert infra["unavailable"] == []
    assert [mod["name"] for mod in m["modules"]] == [
        "scope_check", "domain_intel", "dns_intel", "subdomain_discovery", "ip_intel",
        "http_analysis", "security_headers", "tech_fingerprint", "cdn_detection", "waf_detection",
        "tls_analysis", "email_security", "port_service", "related_assets"]
    assert [mod["activity"] for mod in m["modules"]] == [
        "passive", "passive", "passive", "passive", "passive",
        "contact", "contact", "contact", "passive", "contact", "contact", "passive", "contact", "passive"]
    assert [mod["phase"] for mod in m["modules"]] == [1, 2, 2, 3, 3, 4, 8, 4, 4, 4, 5, 5, 6, 6]
    auth = {mod["name"]: mod["needs_authorization"] for mod in m["modules"]}
    assert auth["http_analysis"] is True and auth["security_headers"] is True and auth["cdn_detection"] is False
    assert auth["waf_detection"] is True and auth["ip_intel"] is False
    assert auth["tls_analysis"] is True and auth["email_security"] is False
    assert auth["port_service"] is True and auth["related_assets"] is False
    tool_names = {t["name"] for t in m["tools"]}
    assert {"subfinder", "httpx", "testssl", "nmap", "amass"} <= tool_names
    for t in m["tools"]:
        assert set(t) >= {"name", "available", "path", "version", "phase", "purpose"}


def test_dashboard_starts_empty_and_is_real(client):
    r = client.get("/api/dashboard")
    assert r.status_code == 200
    d = r.json()
    assert d["stats"]["total_scans"] == 0
    assert d["stats"]["domains_analyzed"] == 0
    assert d["recent_scans"] == []
    assert len(d["activity"]) == 14
    assert all(day["scans"] == 0 for day in d["activity"])


# --------------------------------------------------------------------------- scans
def test_scan_lifecycle_and_results(client):
    created = create_scan(client)
    assert created["target"] == "example.com"
    assert [m["name"] for m in created["modules"]] == ["scope_check", "domain_intel", "dns_intel"]
    assert created["status"] in ("queued", "running", "completed")

    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    assert scan["progress"] == {"total": 3, "done": 3, "percent": 100}
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["scope_check"]["status"] == "completed"
    assert "validated" in mods["scope_check"]["summary"]
    assert mods["domain_intel"]["status"] == "completed"
    assert "Example Registrar, Inc." in mods["domain_intel"]["summary"]
    assert mods["dns_intel"]["status"] == "completed"
    assert "DNS resolved" in mods["dns_intel"]["summary"]
    for m in scan["modules"]:
        assert m["duration_ms"] is not None
        assert m["started_at"] and m["finished_at"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["scan"]["id"] == scan["id"]
    ev = res["evidence"][0]
    assert ev["kind"] == "target_validation"
    assert ev["source"] == "reconx.validation"
    assert ev["module"] == "scope_check"
    assert ev["collected_at"]
    assert ev["payload_json"]["target"]["value"] == "example.com"
    assert ev["payload_json"]["mode"] == "passive"

    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("target_validation") == 1
    assert kinds.count("rdap_domain") == 1
    assert kinds.count("dns_response") == 13
    assert kinds.count("dns_analysis") == 1
    assert res["domain"]["registrar"] == "Example Registrar, Inc."
    assert len(res["dns_records"]) == 13
    assert res["findings"] == []  # the fixture domain has clean DNS signals
    for key in ("subdomains", "ip_addresses", "technologies",
                "waf_detections", "cdn_detections", "open_ports"):
        assert res[key] == []

    log = client.get(f"/api/scans/{scan['id']}/log").json()["items"]
    msgs = " | ".join(i["message"] for i in log)
    assert "Module started" in msgs and "Scan finished: status=completed" in msgs
    assert "RDAP: registrar=Example Registrar, Inc." in msgs
    assert "DNS: status=resolved" in msgs

    graph = client.get(f"/api/scans/{scan['id']}/graph").json()
    assert graph["nodes"][0]["id"] == "target:example.com"
    assert graph["edges"] == []


def test_ipv4_documentation_target_scan(client):
    created = create_scan(client, target="192.0.2.10")
    assert created["target_kind"] == "ipv4"
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mods = {m["name"]: m for m in scan["modules"]}
    assert "ipv4" in mods["scope_check"]["summary"]
    assert mods["domain_intel"]["status"] == "skipped"
    assert mods["dns_intel"]["status"] == "skipped"
    assert scan["progress"]["percent"] == 100


def test_ipv6_target_scan(client):
    scan = wait_scan(client, create_scan(client, target="2001:db8::1")["id"])
    assert scan["target_kind"] == "ipv6" and scan["status"] == "completed"


@pytest.mark.parametrize("payload,code", [
    ({"target": "not a domain"}, "invalid_domain"),
    ({"target": "https://example.com"}, "invalid_target"),
    ({"target": ""}, "validation_error"),
    ({"target": "10.1.2.3"}, "target_not_allowed"),
    ({"target": "192.168.1.1"}, "target_not_allowed"),
    ({"target": "169.254.169.254"}, "metadata_endpoint"),
    ({"target": "example.com", "mode": "active"}, "authorization_required"),
    ({"target": "example.com", "profile": "nope"}, "unknown_profile"),
    ({"target": "example.com", "modules": ["not_a_module"]}, "unknown_module"),
])
def test_invalid_scan_requests(client, payload, code):
    r = client.post("/api/scans", json=payload)
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == code
    assert r.json()["detail"]["message"]


def test_active_scan_requires_authorization_and_runs(client):
    created = create_scan(client, mode="active", authorized=True)
    assert created["authorized"] is True and created["mode"] == "active"
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    ev = client.get(f"/api/scans/{scan['id']}/results").json()["evidence"][0]
    assert ev["payload_json"]["authorized"] is True
    assert ev["payload_json"]["mode"] == "active"


def test_allowlist_settings_unlock_private_targets(client):
    r = client.put("/api/settings", json={"updates": {"security.allowed_targets": ["10.9.0.0/16", "*.lab.internal"]}})
    assert r.status_code == 200
    item = next(i for i in r.json()["items"] if i["key"] == "security.allowed_targets")
    assert item["value"] == ["10.9.0.0/16", "*.lab.internal"]

    scan = wait_scan(client, create_scan(client, target="10.9.1.5")["id"])
    assert scan["status"] == "completed"
    assert scan["mode"] == "passive"

    r = client.post("/api/scans", json={"target": "10.10.0.1"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "target_not_allowed"

    scan = wait_scan(client, create_scan(client, target="app.lab.internal")["id"])
    assert scan["status"] == "completed"


def test_dashboard_and_history_reflect_real_scans(client):
    wait_scan(client, create_scan(client, target="example.com")["id"])
    wait_scan(client, create_scan(client, target="example.org")["id"])

    d = client.get("/api/dashboard").json()
    assert d["stats"]["total_scans"] == 2
    assert d["stats"]["domains_analyzed"] == 2
    assert d["stats"]["dns_records"] == 26  # 13 DNS record sets per domain scan (real DB count)
    assert d["stats"]["ip_addresses"] == 0  # nothing discovered -> not fabricated
    assert len(d["recent_scans"]) == 2
    assert d["recent_scans"][0]["target"] == "example.org"
    assert sum(day["scans"] for day in d["activity"]) == 2
    assert {x["name"] for x in d["latest_domains"]} == {"example.com", "example.org"}
    assert all(x["registrar"] == "Example Registrar, Inc." for x in d["latest_domains"])

    lst = client.get("/api/scans?limit=1").json()
    assert lst["total"] == 2 and len(lst["items"]) == 1 and lst["items"][0]["target"] == "example.org"
    assert client.get("/api/scans?target=example.com").json()["total"] == 1
    assert client.get("/api/scans?status=completed").json()["total"] == 2


def test_cancel_rules(client):
    assert client.get("/api/scans/9999").status_code == 404
    assert client.post("/api/scans/9999/cancel").status_code == 404

    scan = wait_scan(client, create_scan(client)["id"])
    r = client.post(f"/api/scans/{scan['id']}/cancel")
    assert r.status_code == 409
    assert r.json()["detail"]["code"] == "not_cancellable"


def test_scan_create_and_cancel_are_audited(client):
    scan = wait_scan(client, create_scan(client)["id"])
    items = client.get("/api/audit?limit=10").json()["items"]
    actions = [a["action"] for a in items]
    assert "scan.create" in actions
    create = next(a for a in items if a["action"] == "scan.create")
    assert create["detail"]["target"] == "example.com"
    assert create["detail"]["modules"] == ["scope_check", "domain_intel", "dns_intel"]
    assert create["actor"] == "testadmin"


# --------------------------------------------------------------------------- settings
def test_settings_secrets_are_never_returned(client):
    r = client.get("/api/settings")
    assert r.status_code == 200
    items = {i["key"]: i for i in r.json()["items"]}
    assert items["security.allowed_targets"]["type"] == "list_str"
    assert items["api.ipinfo_token"]["is_secret"] is True
    assert items["api.ipinfo_token"]["value"] == ""
    assert items["api.ipinfo_token"]["is_set"] is False

    token = "super-secret-token-abc123"
    r = client.put("/api/settings", json={"updates": {"api.ipinfo_token": token}})
    assert r.status_code == 200
    item = next(i for i in r.json()["items"] if i["key"] == "api.ipinfo_token")
    assert item["value"] == "••••••••"
    assert item["is_set"] is True
    assert token not in r.text

    # audit detail must not contain the secret value either
    audit = client.get("/api/audit?limit=5")
    assert token not in audit.text
    assert "settings.update" in audit.text


@pytest.mark.parametrize("updates,key", [
    ({"security.allowed_targets": 5}, "security.allowed_targets"),
    ({"scan.max_concurrent_scans": 999}, "scan.max_concurrent_scans"),
    ({"scan.max_concurrent_scans": "lots"}, "scan.max_concurrent_scans"),
    ({"scan.default_profile": "bogus"}, "scan.default_profile"),
    ({"unknown.key": "x"}, "unknown.key"),
])
def test_invalid_settings_rejected(client, updates, key):
    r = client.put("/api/settings", json={"updates": updates})
    assert r.status_code == 422, r.text
    assert r.json()["detail"]["code"] == "invalid_setting"


def test_save_existing_secret_keeps_it(client):
    client.put("/api/settings", json={"updates": {"api.ipinfo_token": "first-token"}})
    r = client.put("/api/settings", json={"updates": {"scan.max_concurrent_scans": 3}})
    assert r.status_code == 200
    item = next(i for i in r.json()["items"] if i["key"] == "api.ipinfo_token")
    assert item["is_set"] is True and item["value"] == "••••••••"


# --------------------------------------------------------------------------- reports
def test_reports_listing_and_download(client, app_env):
    r = client.get("/api/reports")
    assert r.status_code == 200 and r.json()["items"] == []
    scan = wait_scan(client, create_scan(client)["id"])
    gen = client.post(f"/api/scans/{scan['id']}/reports", json={"formats": ["html"]})
    assert gen.status_code == 201, gen.text
    files = gen.json()["files"]
    html = next(f for f in files if f["name"] == "report.html")
    assert html["rel_path"] == f"example.com/scan-{scan['id']:03d}/report.html"
    assert html["download_url"] == f"/api/reports/{html['report_id']}/download"

    items = client.get("/api/reports").json()["items"]
    assert items and items[0]["target"] == "example.com"
    assert items[0]["files"][0]["rel_path"] == files[0]["rel_path"]

    dl = client.get(html["download_url"])
    assert dl.status_code == 200 and "ReconX" in dl.text and "<html" in dl.text.lower()

    # The legacy path-based downloader no longer exists; arbitrary paths are 404.
    bad = client.get("/api/reports/file", params={"path": "../../etc/passwd"})
    assert bad.status_code == 404
    bad2 = client.get("/api/reports/999999/download")
    assert bad2.status_code == 404


# --------------------------------------------------------------------------- security middleware
def test_host_header_dns_rebinding_protection(client):
    r = client.get("/api/health", headers={"host": "evil.example"})
    assert r.status_code == 421
    assert r.json()["detail"]["code"] == "invalid_host"
    assert client.get("/api/health", headers={"host": "localhost:7070"}).status_code == 200


def test_default_port_is_7070(app_env):
    from reconx.config import AppConfig, DEFAULT_CONFIG_TOML, load_config

    assert AppConfig().port == 7070
    assert load_config().port == 7070
    assert 'port = 7070' in DEFAULT_CONFIG_TOML


def test_cross_origin_writes_blocked(client):
    r = client.post("/api/scans", json={"target": "example.com"}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "invalid_origin"
    # same-origin writes are fine
    r = client.post("/api/scans", json={"target": "example.com"}, headers={"Origin": "http://testserver"})
    assert r.status_code == 201


def test_security_headers_present(client):
    r = client.get("/api/health")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_write_rate_limit(app_env):
    from fastapi.testclient import TestClient

    from conftest import _seed_test_auth
    from reconx.api.app import create_app
    from reconx.config import AppConfig

    app2 = create_app(config=AppConfig(), allowed_hosts={"testserver"}, mutation_rate_limit=2)
    with TestClient(app2) as c:
        info = _seed_test_auth(app2)
        c.cookies.set(info["cookie_name"], info["cookie"])
        c.headers.update({info["csrf_header"]: info["csrf"],
                          "X-Client-Id": str(info["client_id"]),
                          "X-Project-Id": str(info["project_id"])})
        assert c.post("/api/scans", json={"target": "bad target"}).status_code == 422
        assert c.post("/api/scans", json={"target": "bad target"}).status_code == 422
        r = c.post("/api/scans", json={"target": "bad target"})
        assert r.status_code == 429
        assert r.json()["detail"]["code"] == "rate_limited"
        # GET requests are not rate limited
        assert c.get("/api/health").status_code == 200


def test_unknown_api_route_and_spa_fallback(client):
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404 and r.json()["detail"]["code"] == "not_found"
    r = client.get("/api")
    assert r.status_code == 404
    from pathlib import Path

    dist_index = Path(__file__).resolve().parents[2] / "frontend" / "dist" / "index.html"
    if dist_index.is_file():
        r = client.get("/")
        assert r.status_code == 200 and "text/html" in r.headers["content-type"]
        assert "ReconX" in r.text
        r = client.get("/scans/42")  # SPA route
        assert r.status_code == 200 and "text/html" in r.headers["content-type"]
