"""Phase 2: RDAP domain intelligence - parser, bootstrap, fetching and module runner."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx
import pytest
from conftest import REAL_FETCH_RDAP

from reconx.modules.builtin import domain_intel
from reconx.modules.builtin.domain_intel import (
    RdapResult,
    fetch_rdap_domain,
    get_bootstrap,
    parse_rdap_domain,
    rdap_base_from_bootstrap,
)

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str):
    return json.loads((FIXTURES / name).read_text())


def wait_scan(client, scan_id: int, timeout: float = 15.0) -> dict:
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


def post_custom(client, target: str, modules: list[str]) -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- parser
def test_parse_real_example_com_fixture():
    parsed = parse_rdap_domain(load("rdap_domain_example_com.json"), "example.com")
    assert parsed["name"] == "example.com"
    assert parsed["registrar"] == "RESERVED-Internet Assigned Numbers Authority"
    assert parsed["registrar_iana_id"] == "376"
    assert parsed["created_date"] == "1995-08-14T04:00:00Z"
    assert parsed["updated_date"] == "2026-08-14T08:01:43Z"
    assert parsed["expiration_date"] == "2027-08-13T04:00:00Z"
    assert parsed["statuses"] == [
        "client delete prohibited", "client transfer prohibited", "client update prohibited",
    ]
    assert parsed["nameservers"] == ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"]
    assert parsed["dnssec"] is True
    assert parsed["redacted"] is False
    assert parsed["events"]["registration"] == "1995-08-14T04:00:00Z"


def test_parse_redacted_domain_is_flagged():
    parsed = parse_rdap_domain(load("rdap_domain_redacted.json"), "redacted.example")
    assert parsed["name"] == "redacted.example"
    assert parsed["registrar"] is None and parsed["registrar_iana_id"] is None
    assert parsed["created_date"] is None and parsed["expiration_date"] is None
    assert parsed["statuses"] == ["active"]
    assert parsed["nameservers"] == []
    assert parsed["dnssec"] is False
    assert parsed["redacted"] is True


def test_parse_partial_domain_without_events():
    parsed = parse_rdap_domain(load("rdap_domain_partial.json"), "partial.example")
    assert parsed["registrar"] == "Partial Registrar LLC"
    assert parsed["registrar_url"] == "https://registrar.example.test"  # from vCard url entry
    assert parsed["registrar_iana_id"] is None
    assert parsed["created_date"] == "2019-05-05T00:00:00Z"
    assert parsed["expiration_date"] is None
    assert parsed["updated_date"] is None
    assert parsed["nameservers"] == []
    assert parsed["dnssec"] is True
    assert parsed["redacted"] is False  # registrar + registration date present


def test_parse_empty_payload_is_redacted_not_invented():
    parsed = parse_rdap_domain({}, "example.com")
    assert parsed["name"] == "example.com"
    assert parsed["registrar"] is None and parsed["created_date"] is None
    assert parsed["dnssec"] is None
    assert parsed["redacted"] is True
    assert parsed["statuses"] == [] and parsed["nameservers"] == []


def test_parse_is_robust_to_malformed_fields():
    parsed = parse_rdap_domain({
        "ldhName": "WEIRD.EXAMPLE.",
        "entities": "not-a-list",
        "events": [None, {"eventAction": None}, {"eventAction": "registration", "eventDate": ""}],
        "nameservers": [None, {"ldhName": 123}, {"unicodeName": "NS.WEIRD.EXAMPLE"}],
        "secureDNS": "yes",
        "status": "active",
    }, "weird.example")
    assert parsed["name"] == "weird.example"
    assert parsed["registrar"] is None and parsed["redacted"] is True
    assert parsed["nameservers"] == ["ns.weird.example"]
    assert parsed["statuses"] == []
    assert parsed["dnssec"] is None
    assert parsed["created_date"] is None


def test_registrar_with_redacted_name_is_flagged():
    data = {
        "ldhName": "privacy.example",
        "events": [{"eventAction": "registration", "eventDate": "2024-01-01T00:00:00Z"},
                   {"eventAction": "expiration", "eventDate": "2026-01-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"]]]}],
    }
    parsed = parse_rdap_domain(data, "privacy.example")
    assert parsed["redacted"] is True


# --------------------------------------------------------------------------- bootstrap
def test_bootstrap_longest_suffix_lookup():
    boot = load("rdap_bootstrap.json")
    assert rdap_base_from_bootstrap("example.com", boot) == "https://rdap.verisign.com/com/v1/"
    assert rdap_base_from_bootstrap("sub.example.com", boot) == "https://rdap.verisign.com/com/v1/"
    org = rdap_base_from_bootstrap("example.org", boot)
    assert org == "https://rdap.publicinterestregistry.org/rdap/"
    assert rdap_base_from_bootstrap("unknown.zzz", boot) is None
    assert rdap_base_from_bootstrap("example.com", None) is None

    synthetic = {"services": [
        [["com"], ["https://tld.example/"]],
        [["example.com"], ["https://specific.example/"]],
    ]}
    assert rdap_base_from_bootstrap("www.example.com", synthetic) == "https://specific.example/"
    assert rdap_base_from_bootstrap("other.com", synthetic) == "https://tld.example/"
    assert rdap_base_from_bootstrap("example.com", {"services": "bad"}) is None
    assert rdap_base_from_bootstrap("example.com", {"services": [[["com"], ["http://insecure.example/"]]]}) == "http://insecure.example/"


class FakeResp:
    def __init__(self, status_code: int, payload=None, url: str = "https://rdap.test/"):
        self.status_code = status_code
        self._payload = payload
        self.url = url

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class FakeHttpClient:
    """Minimal httpx.Client stand-in for get_bootstrap tests."""

    def __init__(self, resp=None, exc=None, **_kwargs):
        self._resp = resp
        self._exc = exc
        FakeHttpClient.last_kwargs = _kwargs

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get(self, url, **_kw):
        if self._exc is not None:
            raise self._exc
        return self._resp


def test_get_bootstrap_uses_fresh_cache_without_network(app_env, monkeypatch):
    cache = app_env["data"] / "cache" / "rdap-bootstrap.json"
    monkeypatch.setattr(domain_intel, "bootstrap_cache_file", lambda: cache)
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"services": [[["com", "net"], ["https://rdap.test/"]]]}))
    calls = {"n": 0}

    def boom(**_kw):
        calls["n"] += 1
        raise AssertionError("network must not be used with a fresh cache")

    monkeypatch.setattr(domain_intel.httpx, "Client", boom)
    data = get_bootstrap()
    assert data["services"][0][0] == ["com", "net"]
    assert calls["n"] == 0


def test_get_bootstrap_fetches_and_caches(app_env, monkeypatch):
    cache = app_env["data"] / "cache" / "rdap-bootstrap.json"
    monkeypatch.setattr(domain_intel, "bootstrap_cache_file", lambda: cache)
    payload = {"version": "1.0", "services": [[["com"], ["https://rdap.verisign.com/com/v1/"]]]}
    monkeypatch.setattr(domain_intel.httpx, "Client",
                        lambda **kw: FakeHttpClient(FakeResp(200, payload)))
    data = get_bootstrap()
    assert data == payload
    assert cache.is_file() and json.loads(cache.read_text()) == payload


def test_get_bootstrap_falls_back_to_stale_cache_on_network_failure(app_env, monkeypatch):
    cache = app_env["data"] / "cache" / "rdap-bootstrap.json"
    monkeypatch.setattr(domain_intel, "bootstrap_cache_file", lambda: cache)
    cache.parent.mkdir(parents=True)
    stale = {"services": [[["com"], ["https://stale.example/"]]]}
    cache.write_text(json.dumps(stale))
    old = time.time() - domain_intel.BOOTSTRAP_TTL_S - 100
    os.utime(cache, (old, old))
    monkeypatch.setattr(domain_intel.httpx, "Client",
                        lambda **kw: FakeHttpClient(exc=httpx.ConnectError("down")))
    assert get_bootstrap() == stale  # stale cache better than nothing


def test_get_bootstrap_returns_none_without_cache_or_network(app_env, monkeypatch):
    cache = app_env["data"] / "cache" / "rdap-bootstrap.json"
    monkeypatch.setattr(domain_intel, "bootstrap_cache_file", lambda: cache)
    monkeypatch.setattr(domain_intel.httpx, "Client",
                        lambda **kw: FakeHttpClient(exc=httpx.ConnectError("down")))
    assert get_bootstrap() is None


# --------------------------------------------------------------------------- fetch
class FakeClient:
    """Route-based httpx.Client stand-in; records requested URLs."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.calls: list[str] = []

    def get(self, url: str, **_kw):
        self.calls.append(url)
        for key, value in self.routes.items():
            if key in url:
                if isinstance(value, Exception):
                    raise value
                return value
        return FakeResp(404, {"errorCode": 404}, url=url)


BOOT = load("rdap_bootstrap.json")
EXAMPLE_RDAP = load("rdap_domain_example_com.json")


def test_fetch_uses_bootstrap_endpoint_first():
    fake = FakeClient({"rdap.verisign.com": FakeResp(200, EXAMPLE_RDAP, "https://rdap.verisign.com/com/v1/domain/example.com")})
    res = REAL_FETCH_RDAP("example.com", client=fake, bootstrap=BOOT)
    assert res.status == 200 and res.data == EXAMPLE_RDAP
    assert res.url == "https://rdap.verisign.com/com/v1/domain/example.com"
    assert fake.calls == ["https://rdap.verisign.com/com/v1/domain/example.com"]


def test_fetch_falls_back_to_rdap_org_on_server_error():
    fake = FakeClient({
        "rdap.verisign.com": FakeResp(503, {}, "https://rdap.verisign.com/com/v1/domain/example.com"),
        "rdap.org": FakeResp(200, EXAMPLE_RDAP, "https://rdap.verisign.com/com/v1/domain/example.com"),
    })
    res = REAL_FETCH_RDAP("example.com", client=fake, bootstrap=BOOT)
    assert res.status == 200 and res.data == EXAMPLE_RDAP
    assert len(fake.calls) == 2 and "rdap.org/domain/example.com" in fake.calls[1]


def test_fetch_404_is_authoritative_no_fallback():
    fake = FakeClient({"rdap.verisign.com": FakeResp(404, {"errorCode": 404}, "https://rdap.verisign.com/com/v1/domain/missing.com")})
    res = REAL_FETCH_RDAP("missing.com", client=fake, bootstrap=BOOT)
    assert res.status == 404 and res.data is None and res.error == "HTTP 404"
    assert fake.calls == ["https://rdap.verisign.com/com/v1/domain/missing.com"]


def test_fetch_handles_network_error_bad_json_and_total_failure():
    fake = FakeClient({
        "rdap.verisign.com": httpx.ConnectError("connection refused"),
        "rdap.org": FakeResp(200, ValueError("not json"), "https://rdap.org/domain/example.com"),
    })
    res = REAL_FETCH_RDAP("example.com", client=fake, bootstrap=BOOT)
    assert res.status == 200 and res.data is None and "not JSON" in (res.error or "")

    fake = FakeClient({"rdap.verisign.com": httpx.ConnectError("x"), "rdap.org": httpx.ConnectError("y")})
    res = REAL_FETCH_RDAP("example.com", client=fake, bootstrap=BOOT)
    assert res.status == 0 and res.data is None and "ConnectError" in (res.error or "")


def test_fetch_without_bootstrap_uses_rdap_org_only():
    fake = FakeClient({"rdap.org": FakeResp(200, EXAMPLE_RDAP, "https://rdap.org/domain/example.com")})
    res = REAL_FETCH_RDAP("example.com", client=fake, bootstrap=None)
    assert res.status == 200
    assert fake.calls == ["https://rdap.org/domain/example.com"]


# --------------------------------------------------------------------------- module runner
def test_runner_collects_domain_and_evidence(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "domain_intelligence"})
    assert r.status_code == 201
    created = r.json()
    assert [m["name"] for m in created["modules"]] == ["scope_check", "domain_intel", "dns_intel",
                                                        "email_security", "related_assets"]

    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["domain_intel"]["status"] == "completed"
    assert "Example Registrar, Inc." in mods["domain_intel"]["summary"]
    assert mods["domain_intel"]["counts"] == {"domains": 1, "evidence": 1, "nameservers": 2, "registrar": 1}

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    dom = res["domain"]
    assert dom["name"] == "example.com"
    assert dom["registrar"] == "Example Registrar, Inc."
    assert dom["registrar_iana_id"] == "9999"
    assert dom["created_date"] == "2020-01-02T00:00:00Z"
    assert dom["updated_date"] == "2025-06-01T12:00:00Z"
    assert dom["expiration_date"] == "2030-01-02T00:00:00Z"
    assert dom["statuses"] == ["client transfer prohibited"]
    assert dom["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert dom["dnssec"] is True and dom["redacted"] is False
    assert dom["source_url"] == "https://rdap.example.test/domain/example.com"
    assert dom["fetched_at"]

    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("rdap_domain") == 1
    rdap_ev = next(e for e in res["evidence"] if e["kind"] == "rdap_domain")
    assert rdap_ev["module"] == "domain_intel"
    assert rdap_ev["source_url"] == "https://rdap.example.test/domain/example.com"
    assert rdap_ev["payload_json"]["ldhName"] == "EXAMPLE.COM"
    assert rdap_ev["collected_at"]


def test_runner_404_is_completed_without_domain_row(client, monkeypatch):
    monkeypatch.setattr(domain_intel, "fetch_rdap_domain",
                        lambda domain, **kw: RdapResult(404, f"https://rdap.example.test/domain/{domain}", error="HTTP 404"))
    created = post_custom(client, "missing.example", ["domain_intel"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "domain_intel")
    assert mod["status"] == "completed"
    assert "No RDAP registration data" in mod["summary"]
    assert mod["counts"]["domains"] == 0 and mod["counts"]["evidence"] == 1

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["domain"] is None
    ev = next(e for e in res["evidence"] if e["kind"] == "rdap_lookup")
    assert ev["payload_json"]["http_status"] == 404
    assert ev["payload_json"]["domain"] == "missing.example"


def test_runner_transient_failure_marks_only_module_failed(client, monkeypatch):
    monkeypatch.setattr(domain_intel, "fetch_rdap_domain",
                        lambda domain, **kw: RdapResult(503, "https://rdap.example.test/", error="HTTP 503"))
    created = post_custom(client, "flaky.example", ["domain_intel"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"  # scope_check still succeeded
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["scope_check"]["status"] == "completed"
    assert mods["domain_intel"]["status"] == "failed"
    assert "RDAP lookup failed" in mods["domain_intel"]["error"]
    assert "HTTP 503" in mods["domain_intel"]["error"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["domain"] is None


def test_runner_redacted_domain_is_flagged_not_fabricated(client, monkeypatch):
    redacted = load("rdap_domain_redacted.json")
    monkeypatch.setattr(domain_intel, "fetch_rdap_domain",
                        lambda domain, **kw: RdapResult(200, "https://rdap.example.test/domain/redacted.example", data=redacted))
    created = post_custom(client, "redacted.example", ["domain_intel"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "domain_intel")
    assert "redacted or partial" in mod["summary"]
    assert mod["counts"]["registrar"] == 0
    dom = client.get(f"/api/scans/{scan['id']}/results").json()["domain"]
    assert dom["redacted"] is True
    assert dom["registrar"] is None and dom["created_date"] is None and dom["expiration_date"] is None
    assert dom["statuses"] == ["active"]
    assert dom["dnssec"] is False


def test_ip_target_skips_domain_and_dns_modules(client):
    created = client.post("/api/scans", json={"target": "192.0.2.10", "profile": "quick_recon"}).json()
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mods = {m["name"]: m for m in scan["modules"]}
    assert mods["scope_check"]["status"] == "completed"
    assert mods["domain_intel"]["status"] == "skipped"
    assert mods["domain_intel"]["summary"] == "Domain intelligence applies to domain targets only"
    assert mods["dns_intel"]["status"] == "skipped"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["domain"] is None and res["dns_records"] == []
