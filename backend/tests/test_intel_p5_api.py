"""Phase 5 API: TLS and email intelligence endpoints, result serializers, dashboard counters."""

from __future__ import annotations

import time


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


def create_tls_chain(client) -> dict:
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["subdomain_discovery", "tls_analysis"],
                                        "mode": "active", "authorized": True})
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def create_email_scan(client, target: str) -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": ["email_security"]})
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def test_intel_tls_latest_per_hostname_and_filters(client):
    s1 = create_tls_chain(client)
    items = client.get("/api/intel/tls").json()["items"]
    assert len(items) == 4
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    by_host = {i["hostname"]: i for i in items}
    assert sorted(by_host) == ["api.example.com", "dev.example.com", "example.com", "www.example.com"]

    ex = by_host["example.com"]
    assert ex["port"] == 443 and ex["subject"] == "commonName=example.com"
    assert ex["issuer"] == "commonName=Example TLS CA, organizationName=Example Trust"
    assert ex["san"] == ["example.com"] and ex["valid_until"] == "2028-06-01T00:00:00Z"
    assert ex["hsts"] is False and ex["signature_algorithm"] == "sha256WithRSAEncryption"
    assert ex["key_bits"] == 2048 and len(ex["chain"]) == 2
    assert [p["version"] for p in ex["protocols"]] == ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    assert [p["supported"] for p in ex["protocols"]] == [False, False, True, True]
    assert ex["ciphers"] == ["ECDHE-RSA-AES256-GCM-SHA384", "TLS_AES_256_GCM_SHA384"]
    assert ex["evidence"]["serial"] == "1001" and ex["evidence"]["status"]["expired"] is False
    assert "raw_json" not in ex and "san_json" not in ex
    api = by_host["api.example.com"]
    assert api["valid_until"] == "2020-01-01T00:00:00Z" and api["hsts"] is False
    assert api["evidence"]["status"]["expired"] is True
    dev = by_host["dev.example.com"]
    assert dev["san"] == ["other.example.net"] and dev["hsts"] is True
    assert by_host["www.example.com"]["hsts"] is True

    assert len(client.get("/api/intel/tls", params={"target": "example.com"}).json()["items"]) == 4
    assert client.get("/api/intel/tls", params={"target": "other.test"}).json()["items"] == []
    by_scan = client.get("/api/intel/tls", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and by_scan["target"] == "example.com" and len(by_scan["items"]) == 4
    assert client.get("/api/intel/tls", params={"scan_id": 999999}).status_code == 404
    assert len(client.get("/api/intel/tls", params={"limit": 2}).json()["items"]) == 2

    # second TLS scan checks only the apex -> latest snapshot for example.com moves, others stay
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["tls_analysis"], "mode": "active", "authorized": True})
    assert r.status_code == 201
    s2 = wait_scan(client, r.json()["id"])
    items2 = client.get("/api/intel/tls").json()["items"]
    assert len(items2) == 4
    by_host2 = {i["hostname"]: i for i in items2}
    assert by_host2["example.com"]["scan_id"] == s2["id"]
    assert by_host2["www.example.com"]["scan_id"] == s1["id"]


def test_intel_email_latest_per_domain_and_filters(client):
    s_weak = create_email_scan(client, "weak.test")
    s_missing = create_email_scan(client, "missing.test")
    s_nx = create_email_scan(client, "nxdomain.test")

    items = client.get("/api/intel/email").json()["items"]
    assert len(items) == 3
    by_domain = {i["domain"]: i for i in items}
    assert sorted(by_domain) == ["missing.test", "nxdomain.test", "weak.test"]
    assert by_domain["weak.test"]["scan_id"] == s_weak["id"]
    assert by_domain["missing.test"]["scan_id"] == s_missing["id"]
    assert by_domain["nxdomain.test"]["scan_id"] == s_nx["id"]
    for item in items:
        assert item["target"] == item["domain"] and item["scan_created_at"]

    weak = by_domain["weak.test"]
    assert weak["mx"] == [] and weak["dnssec"] is False
    assert weak["spf"]["all"] == "pass_all" and weak["spf"]["records"] == 2
    assert weak["dmarc"]["policy"] == "none" and weak["dmarc"]["pct"] == 50
    assert weak["dkim"] == []
    assert len(weak["observations"]["findings"]) == 8
    assert weak["observations"]["issues"][0]["code"] == "multiple_records"
    assert "spf_json" not in weak and "dmarc_json" not in weak

    missing = by_domain["missing.test"]
    assert missing["spf"] is None and missing["dmarc"] is None
    assert missing["mx"] == [{"preference": 5, "exchange": "mx.missing.test"}]
    assert missing["observations"]["issues"] == []

    assert len(client.get("/api/intel/email", params={"target": "weak.test"}).json()["items"]) == 1
    assert client.get("/api/intel/email", params={"target": "nope.test"}).json()["items"] == []
    by_scan = client.get("/api/intel/email", params={"scan_id": s_weak["id"]}).json()
    assert by_scan["scan_id"] == s_weak["id"] and by_scan["target"] == "weak.test"
    assert len(by_scan["items"]) == 1 and by_scan["items"][0]["domain"] == "weak.test"
    assert client.get("/api/intel/email", params={"scan_id": 999999}).status_code == 404
    assert len(client.get("/api/intel/email", params={"limit": 1}).json()["items"]) == 1

    # a clean scan plus a newer weak.test scan: example.com appears; weak.test latest wins
    create_email_scan(client, "example.com")
    s_weak2 = create_email_scan(client, "weak.test")
    items2 = client.get("/api/intel/email").json()["items"]
    assert len(items2) == 4
    by_domain2 = {i["domain"]: i for i in items2}
    ex = by_domain2["example.com"]
    assert ex["spf"]["all"] == "hardfail" and ex["dmarc"]["policy"] == "reject"
    assert ex["dnssec"] is True and ex["dkim"][0]["selector"] == "default"
    assert ex["observations"]["findings"] == []
    assert by_domain2["weak.test"]["scan_id"] == s_weak2["id"]


def test_phase5_results_serializers_and_dashboard(client):
    s_tls = create_tls_chain(client)
    create_email_scan(client, "weak.test")
    create_email_scan(client, "example.com")
    create_email_scan(client, "missing.test")

    res = client.get(f"/api/scans/{s_tls['id']}/results").json()
    assert len(res["tls_certificates"]) == 4 and res["email_security"] == []
    tls_row = res["tls_certificates"][0]
    assert set(tls_row) >= {"id", "scan_id", "hostname", "port", "subject", "issuer", "san", "valid_from",
                            "valid_until", "signature_algorithm", "public_key_type", "key_bits", "chain",
                            "protocols", "ciphers", "hsts", "source", "evidence", "collected_at"}
    assert isinstance(tls_row["san"], list) and isinstance(tls_row["protocols"], list)
    assert tls_row["protocols"][0]["version"] == "TLSv1"
    assert isinstance(tls_row["evidence"], dict)

    email_res = client.get(f"/api/scans/{client.get('/api/intel/email', params={'target': 'example.com'}).json()['items'][0]['scan_id']}/results").json()
    erow = email_res["email_security"][0]
    assert set(erow) >= {"id", "scan_id", "domain", "mx", "spf", "dmarc", "dkim", "dnssec", "observations",
                         "collected_at"}
    assert erow["domain"] == "example.com" and erow["observations"] == {"issues": [], "findings": []}
    assert email_res["tls_certificates"] == []

    d = client.get("/api/dashboard").json()
    stats = d["stats"]
    assert stats["tls_hosts"] == 4
    assert stats["email_domains"] == 3
    assert stats["email_dmarc_missing"] == 1
    assert d["phase"] == 8 and d["version"] == "0.8.0"
