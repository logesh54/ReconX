"""Comparison coverage rules: missing/incomplete data is never a confirmed removal."""

from __future__ import annotations

import time

from sqlalchemy import select

from conftest import make_fake_cert, make_fake_dns, make_fake_email_table

from reconx.db.models import ScanModule
from reconx.modules.builtin import dns_intel as dns_mod
from reconx.modules.builtin import email_security as email_mod
from reconx.modules.builtin import tls_analysis as tls_mod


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


def create(client, modules: list[str], *, active: bool = False, target: str = "example.com") -> dict:
    body = {"target": target, "profile": "custom", "modules": modules,
            "mode": "active" if active else "passive"}
    if active:
        body["authorized"] = True
        body["note"] = "comparison audit test"
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def test_different_profiles_do_not_turn_missing_collection_into_removals(client):
    full = create(client, ["subdomain_discovery", "dns_intel", "ip_intel", "tls_analysis",
                           "related_assets"], active=True)
    narrow = create(client, ["dns_intel"])
    r = client.get(f"/api/scans/{full['id']}/compare/{narrow['id']}")
    assert r.status_code == 200, r.text
    cmp = r.json()
    cats = cmp["categories"]

    for name in ("subdomains", "ip_addresses", "tls_certificates", "related_assets"):
        cat = cats[name]
        assert cat["status"] == "not_comparable", name
        assert cat["counts"] == {"added": 0, "removed": 0, "changed": 0}, name
        assert cat["added"] == [] and cat["removed"] == [] and cat["changed"] == [], name
        assert cat["coverage"]["base"] == "completed"
        assert cat["coverage"]["other"] == "not_collected"
        assert "not collected by this scan" in cat["coverage"]["reason"]

    assert cats["dns_records"]["status"] == "compared"
    assert cats["dns_records"]["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert cats["findings"]["status"] == "partial"
    assert "Only modules completed in both scans" in cats["findings"]["coverage"]["reason"]

    summary = cmp["summary"]
    assert set(summary["not_comparable"]) >= {"subdomains", "ip_addresses", "tls_certificates",
                                               "related_assets"}
    assert "findings" in summary["partial"]
    assert summary["totals"] == {"added": 0, "removed": 0, "changed": 0}


def test_incomplete_module_status_is_not_comparable(client):
    base = create(client, ["dns_intel"])
    other = create(client, ["dns_intel"])
    with client.app.state.session_factory() as db:
        mod = db.scalars(select(ScanModule).where(
            ScanModule.scan_id == other["id"], ScanModule.name == "dns_intel")).first()
        assert mod is not None
        mod.status = "failed"
        db.commit()
    cmp = client.get(f"/api/scans/{base['id']}/compare/{other['id']}").json()
    cat = cmp["categories"]["dns_records"]
    assert cat["status"] == "not_comparable"
    assert cat["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert cat["coverage"]["base"] == "completed" and cat["coverage"]["other"] == "failed"
    assert "newer scan: module failed" in cat["coverage"]["reason"]
    assert cat["added"] == [] and cat["removed"] == []


def test_unobserved_baseline_certificate_is_expired_but_not_newly_expired(client, monkeypatch):
    def patched_collect(host: str, port: int = 443) -> dict:
        if host == "example.com":
            return make_fake_cert(host, valid_until="2026-01-01T00:00:00Z")
        return make_fake_cert(host)

    monkeypatch.setattr(tls_mod, "collect_certificate", patched_collect)
    baseline = create(client, ["domain_intel"])          # no TLS collection in baseline
    newer = create(client, ["tls_analysis"], active=True)
    cmp = client.get(f"/api/scans/{baseline['id']}/compare/{newer['id']}").json()
    tls_cat = cmp["categories"]["tls_certificates"]
    assert tls_cat["status"] == "not_comparable"
    assert tls_cat["counts"] == {"added": 0, "removed": 0, "changed": 0}
    expired = {e["hostname"]: e for e in cmp["expired_certificates"]}
    assert "example.com" in expired
    assert expired["example.com"]["newly_expired"] is False
    assert any("Newly expired" in note for note in cmp["notes"])


def test_dns_ttl_and_rotating_answers_are_changed_records_only(client, monkeypatch):
    base = create(client, ["dns_intel"])

    def rotated(domain: str, **kwargs):
        col = make_fake_dns(domain)
        for q in col.queries:
            if q.qname == domain and q.rdtype == "A":
                q.records = [{"text": "192.0.2.99", "ttl": 60}]
            elif q.qname == domain and q.rdtype == "TXT":
                q.records = [{**r, "ttl": 123} for r in q.records]
        return col

    monkeypatch.setattr(dns_mod, "collect_dns", rotated)
    other = create(client, ["dns_intel"])
    cmp = client.get(f"/api/scans/{base['id']}/compare/{other['id']}").json()
    cat = cmp["categories"]["dns_records"]
    assert cat["status"] == "compared"
    changed = {c["key"]: c["changes"] for c in cat["changed"]}
    assert "A|example.com" in changed and "values" in changed["A|example.com"]
    assert "TXT|example.com" in changed and changed["TXT|example.com"]["ttl"] == {"before": 300, "after": 123}
    assert any("TTL" in n and "not security vulnerabilities" in n for n in cmp["notes"])
    # DNS rotation/TTL differences stay data changes; comparison invents no findings/severity.
    assert cmp["categories"]["findings"]["counts"] == {"added": 0, "removed": 0, "changed": 0}
    for item in cat["changed"]:
        assert "severity" not in item and "vulnerability" not in str(item).lower()


def test_empty_collection_is_compared_honestly(client):
    a = create(client, ["subdomain_discovery"], target="empty.test")
    b = create(client, ["subdomain_discovery"], target="empty.test")
    cmp = client.get(f"/api/scans/{a['id']}/compare/{b['id']}").json()
    sub = cmp["categories"]["subdomains"]
    assert sub["status"] == "compared"
    assert sub["coverage"]["base"] == "completed" and sub["coverage"]["other"] == "completed"
    assert sub["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert sub["added"] == [] and sub["removed"] == [] and sub["changed"] == []
    assert cmp["categories"]["dns_records"]["status"] == "not_comparable"
    assert cmp["summary"]["totals"] == {"added": 0, "removed": 0, "changed": 0}


def test_email_security_category_is_compared_and_before_after_preserved(client, monkeypatch):
    table = make_fake_email_table()

    def fake_lookup(name: str, rdtype: str, *, timeout: float = 5.0):
        key = (str(name).rstrip(".").lower(), str(rdtype).upper())
        if key in table:
            return table[key]
        base = ".".join(key[0].split(".")[-2:])
        if any(k[0].endswith(base) or k[0] == base for k in table):
            return ("NODATA", [])
        return ("NXDOMAIN", [])

    monkeypatch.setattr(email_mod, "dns_lookup", fake_lookup)
    base = create(client, ["email_security"])
    table[("example.com", "TXT")] = ("NOERROR", ["v=spf1 +all"])
    other = create(client, ["email_security"])
    cmp = client.get(f"/api/scans/{base['id']}/compare/{other['id']}").json()
    cat = cmp["categories"]["email_security"]
    assert cat["status"] == "compared"
    assert cat["coverage"]["base"] == "completed" and cat["coverage"]["other"] == "completed"
    changed = next(c for c in cat["changed"] if c["key"] == "example.com")
    assert changed["changes"]["spf"] == {"before": "hardfail", "after": "pass_all"}
    assert changed["before"]["spf"] == "hardfail" and changed["after"]["spf"] == "pass_all"
