"""Phase 6: Related assets - base-domain extraction, scope rules, passive derivation."""

from __future__ import annotations

import time

import pytest
from conftest import REAL_RELATED_REGISTRABLE

from reconx.modules.builtin import related_assets as rel
from reconx.modules.builtin.related_assets import in_scope_name, registrable_domain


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


def start_scan(client, modules: list[str], target: str = "example.com", *,
               mode: str = "passive", authorized: bool = False) -> dict:
    body = {"target": target, "profile": "custom", "modules": modules, "mode": mode}
    if authorized:
        body["authorized"] = True
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- helpers
@pytest.mark.parametrize("host,expected", [
    ("www.example.com", "example.com"),
    ("ns1.example-dns.net", "example-dns.net"),
    ("a.b.c.example.com", "example.com"),
    ("ns1.example.co.uk", "example.co.uk"),
    ("mail.example.com.au", "example.com.au"),
    ("WWW.Example.COM.", "example.com"),
    ("example.com", "example.com"),
    ("localhost", None),
    ("192.0.2.1", None),
    ("2001:db8::1", None),
    ("", None),
])
def test_registrable_domain(host, expected):
    assert REAL_RELATED_REGISTRABLE(host) == expected


@pytest.mark.parametrize("name,kind,target,expected", [
    ("example.com", "domain", "example.com", True),
    ("www.example.com", "domain", "example.com", True),
    ("example-dns.net", "domain", "example.com", False),
    ("www.example.com.evil.net", "domain", "example.com", False),
    ("192.0.2.5", "ipv4", "192.0.2.5", True),
    ("192.0.2.6", "ipv4", "192.0.2.5", False),
    ("", "domain", "example.com", True),
])
def test_in_scope_name(name, kind, target, expected):
    assert in_scope_name(name, kind, target) is expected


# --------------------------------------------------------------------------- runner (passive chain)
def test_related_assets_passive_chain(client):
    created = start_scan(client, ["domain_intel", "dns_intel", "subdomain_discovery", "ip_intel",
                                  "cdn_detection", "related_assets"])
    assert [m["name"] for m in created["modules"]] == [
        "scope_check", "domain_intel", "dns_intel", "subdomain_discovery", "ip_intel",
        "cdn_detection", "related_assets"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed", scan
    mod = next(m for m in scan["modules"] if m["name"] == "related_assets")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"assets": 10, "nameserver_domains": 1, "mail_domains": 1,
                             "cname_targets": 3, "certificate_names": 0, "asns": 5,
                             "truncated": 0, "evidence": 1, "findings": 1}
    assert mod["summary"] == ("example.com: 10 related asset(s) — 1 nameserver domain(s); "
                              "1 mail domain(s); 3 CNAME target(s); 5 ASN(s); 1 finding(s)")
    assert mod["details"]["breakdown"] == {"nameserver_domain": 1, "mail_exchange_domain": 1,
                                            "cname_target": 3, "ip_network": 5}

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["related_assets"]
    assert len(rows) == 10
    by_key = {(r["asset"], r["relationship_type"]): r for r in rows}
    ns = by_key[("example-dns.net", "nameserver_domain")]
    assert ns["asset_type"] == "domain" and ns["confidence"] == "medium"
    assert ns["discovery_source"] == "dns_intel,rdap_domain"
    assert ns["evidence"]["hosts"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert ns["evidence"]["record_type"] == "NS"
    mx = by_key[("example-dns.net", "mail_exchange_domain")]
    assert mx["evidence"]["hosts"] == ["mail.example-dns.net"]
    cdn_cname = by_key[("example.com.cdn.cloudflare.net", "cname_target")]
    assert cdn_cname["discovery_source"] == "cdn_detection" and cdn_cname["confidence"] == "high"
    assert cdn_cname["evidence"]["hostname"] == "example.com" and cdn_cname["evidence"]["provider"] == "Cloudflare"
    assert ("www.example.com.akamaiedge.net", "cname_target") in by_key
    sd_cname = by_key[("edge.example-cdn.net", "cname_target")]
    assert sd_cname["discovery_source"] == "subdomain_discovery"
    assert sd_cname["evidence"]["hostname"] == "api.example.com"
    for asn in ("AS64500", "AS64501", "AS64502", "AS64503", "AS64504"):
        row = by_key[(asn, "ip_network")]
        assert row["asset_type"] == "asn" and row["confidence"] == "high"
        assert row["discovery_source"] == "ip_intel"
        assert row["evidence"]["asn"] == asn and row["evidence"]["ips"]
    assert by_key[("AS64502", "ip_network")]["evidence"]["ips"] == ["192.0.2.82"]
    assert "Example Hosting" in (by_key[("AS64500", "ip_network")]["evidence"]["as_name"] or "")

    ev = next(e for e in res["evidence"] if e["kind"] == "related_assets_analysis")
    assert len(ev["payload_json"]["assets"]) == 10
    assert "cdn_detection" in ev["payload_json"]["sources"] and "rdap_domain" in ev["payload_json"]["sources"]
    assert "no new network requests" in ev["payload_json"]["note"].lower() or "No new network requests" in ev["payload_json"]["note"]

    findings = [f for f in res["findings"] if f["module"] == "related_assets"]
    assert len(findings) == 1
    f = findings[0]
    assert f["title"] == "Related infrastructure assets identified for example.com (10)"
    assert f["severity"] == "info" and f["classification"] == "informational"
    assert f["category"] == "related" and f["evidence_id"] == ev["id"]
    assert "example-dns.net [nameserver_domain, medium]" in f["description"]
    assert "does not imply ownership" in f["description"]
    # nothing derived here is inside the target scope
    assert all(r["asset"] != "example.com" and not r["asset"].endswith(".example.com")
               for r in rows if r["asset_type"] == "domain")


def test_related_assets_certificate_sans_with_tls_chain(client):
    created = start_scan(client, ["dns_intel", "subdomain_discovery", "tls_analysis", "related_assets"],
                         mode="active", authorized=True)
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed", scan
    mod = next(m for m in scan["modules"] if m["name"] == "related_assets")
    # nameserver_domain + mail_exchange_domain + subdomain CNAME + external cert SAN (dev.example.com)
    assert mod["counts"] == {"assets": 4, "nameserver_domains": 1, "mail_domains": 1,
                             "cname_targets": 1, "certificate_names": 1, "asns": 0,
                             "truncated": 0, "evidence": 1, "findings": 2}
    assert mod["summary"] == ("example.com: 4 related asset(s) — 1 nameserver domain(s); "
                              "1 mail domain(s); 1 CNAME target(s); 1 certificate name(s); 2 finding(s)")
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["related_assets"]
    assert sorted(r["relationship_type"] for r in rows) == [
        "certificate_san", "cname_target", "mail_exchange_domain", "nameserver_domain"]
    san_row = next(r for r in rows if r["relationship_type"] == "certificate_san")
    assert san_row["asset"] == "other.example.net" and san_row["asset_type"] == "domain"
    assert san_row["confidence"] == "high" and san_row["discovery_source"] == "tls_analysis"
    assert san_row["evidence"]["presented_for"] == "dev.example.com"
    assert san_row["evidence"]["san"] == "other.example.net"
    assert san_row["evidence"]["issuer"].startswith("commonName=Example TLS CA")
    # in-scope SANs (example.com, *.example.com, www/api) are not stored
    assert all(r["asset"] not in ("example.com", "www.example.com", "api.example.com") for r in rows)

    findings = [f for f in res["findings"] if f["module"] == "related_assets"]
    assert len(findings) == 2
    cert_f = next(f for f in findings if f["title"].startswith("Certificate SAN references external"))
    assert cert_f["title"] == "Certificate SAN references external name(s) for example.com"
    assert cert_f["classification"] == "observation" and cert_f["severity"] == "info"
    assert "other.example.net (for dev.example.com)" in cert_f["description"]
    assert "shared/multi-domain certificates are common" in cert_f["description"]


def test_related_assets_empty_when_no_evidence(client):
    created = start_scan(client, ["related_assets"])
    assert [m["name"] for m in created["modules"]] == ["scope_check", "related_assets"]
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "related_assets")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"assets": 0, "nameserver_domains": 0, "mail_domains": 0,
                             "cname_targets": 0, "certificate_names": 0, "asns": 0,
                             "truncated": 0, "evidence": 1, "findings": 0}
    assert mod["summary"] == "example.com: no related assets derived from collected evidence"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["related_assets"] == [] and res["findings"] == []
    ev = next(e for e in res["evidence"] if e["kind"] == "related_assets_analysis")
    assert ev["payload_json"]["assets"] == [] and ev["payload_json"]["sources"] == []


def test_related_assets_dedupe_and_cap(client, monkeypatch):
    monkeypatch.setattr(rel, "MAX_RELATED", 3)
    created = start_scan(client, ["dns_intel", "related_assets"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "related_assets")
    # dns_intel alone yields nameserver_domain + mail_exchange_domain (same asset, different relations)
    assert mod["counts"]["assets"] == 2 and mod["counts"]["truncated"] == 0
    assert mod["details"]["breakdown"] == {"nameserver_domain": 1, "mail_exchange_domain": 1}


def test_related_assets_ignores_in_scope_and_registrable_edge_cases():
    assert registrable_domain("ns1.example.com") == "example.com"
    assert rel.in_scope_name("a.b.example.co.uk", "domain", "example.co.uk") is True
