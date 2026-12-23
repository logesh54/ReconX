"""Phase 2: intelligence read APIs (/api/intel/domain, /api/intel/dns) + dashboard widgets."""

from __future__ import annotations

import time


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


def run_scan(client, target: str, profile: str = "quick_recon") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": profile})
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


# --------------------------------------------------------------------------- intel/domain
def test_intel_domain_latest_snapshot_per_domain(client):
    s1 = run_scan(client, "example.com")
    s2 = run_scan(client, "example.org")
    s3 = run_scan(client, "example.com", profile="domain_intelligence")  # rescan -> becomes latest

    r = client.get("/api/intel/domain")
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["name"] for i in items] == ["example.com", "example.org"]  # deduped, newest first
    first = items[0]
    assert first["scan_id"] == s3["id"]
    assert first["target"] == "example.com"
    assert first["registrar"] == "Example Registrar, Inc."
    assert first["registrar_iana_id"] == "9999"
    assert first["created_date"] == "2020-01-02T00:00:00Z"
    assert first["updated_date"] == "2025-06-01T12:00:00Z"
    assert first["expiration_date"] == "2030-01-02T00:00:00Z"
    assert first["statuses"] == ["client transfer prohibited"]
    assert first["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert first["dnssec"] is True and first["redacted"] is False
    assert first["source_url"] == "https://rdap.example.test/domain/example.com"
    assert first["fetched_at"] and first["scan_created_at"]
    assert items[1]["scan_id"] == s2["id"]

    only = client.get("/api/intel/domain", params={"target": "example.org"}).json()["items"]
    assert len(only) == 1 and only[0]["name"] == "example.org"

    # scan_id selects one particular scan's snapshot, including older scans for the same target
    old = client.get("/api/intel/domain", params={"scan_id": s1["id"]}).json()
    assert old["scan_id"] == s1["id"] and old["target"] == "example.com"
    assert len(old["items"]) == 1 and old["items"][0]["scan_id"] == s1["id"]
    assert old["items"][0]["name"] == "example.com" and old["items"][0]["target"] == "example.com"
    missing = client.get("/api/intel/domain", params={"scan_id": 999999})
    assert missing.status_code == 404

    s1_scan = client.get(f"/api/scans/{s1['id']}").json()
    assert s1_scan["status"] == "completed"


def test_intel_domain_empty(client):
    assert client.get("/api/intel/domain").json()["items"] == []


# --------------------------------------------------------------------------- intel/dns
def test_intel_dns_summaries_detail_and_exports_data(client):
    s1 = run_scan(client, "example.com")
    s2 = run_scan(client, "example.org")
    s3 = run_scan(client, "example.com", profile="domain_intelligence")

    r = client.get("/api/intel/dns")
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["target"] for i in items] == ["example.com", "example.org"]  # latest per domain
    top = items[0]
    assert top["scan_id"] == s3["id"]
    assert top["record_sets"] == 13
    assert top["records"] == 15
    assert sum(top["types"].values()) == 13
    assert top["types"] == {"A": 3, "AAAA": 1, "CAA": 1, "DS": 1, "MX": 1, "NS": 1, "PTR": 1, "SOA": 1, "TXT": 3}
    assert top["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert top["provider"] is None
    assert top["dnssec"] is True
    assert top["dns_status"] == "resolved"
    assert top["spf"] == "v=spf1 include:_spf.example-dns.net -all"
    assert top["dmarc"].startswith("v=DMARC1")
    assert top["dkim"] == [{
        "selector": "default",
        "record": "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDfake",
        "key_present": True,
    }]
    assert top["collected_at"] and top["scan_created_at"]
    assert items[1]["scan_id"] == s2["id"]

    only = client.get("/api/intel/dns", params={"target": "example.org"}).json()["items"]
    assert len(only) == 1 and only[0]["target"] == "example.org"

    # detail for a specific scan
    det = client.get(f"/api/intel/dns/{s3['id']}").json()
    assert det["scan_id"] == s3["id"] and det["target"] == "example.com"
    assert len(det["records"]) == 13
    types_sorted = [rec["record_type"] for rec in det["records"]]
    assert types_sorted == sorted(types_sorted)
    a_row = det["records"][0]
    assert a_row["record_type"] == "A" and a_row["name"] == "example.com"
    assert a_row["values"] == ["192.0.2.55", "192.0.2.56"]
    assert a_row["ttl"] == 300 and a_row["source"] == "system-resolver"
    assert any(rec["name"] == "_dmarc.example.com" and rec["record_type"] == "TXT" for rec in det["records"])
    an = det["analysis"]
    assert an["domain"] == "example.com"
    assert an["dns_status"] == "resolved" and an["dnssec"] is True
    assert an["a"] == ["192.0.2.55", "192.0.2.56"]
    assert an["aaaa"] == ["2001:db8::55"]
    assert an["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert an["nameserver_ips"]["ns1.example-dns.net"] == ["198.51.100.53"]
    assert an["spf"].startswith("v=spf1")
    assert an["dmarc"].startswith("v=DMARC1")
    assert an["email_signals"] == {"spf": True, "dmarc": True, "dkim_selectors": ["default"]}
    assert an["ptr"]["55.2.0.192.in-addr.arpa"] == ["host.example-dns.net."]

    # older scan still addressable
    det1 = client.get(f"/api/intel/dns/{s1['id']}").json()
    assert det1["scan_id"] == s1["id"] and len(det1["records"]) == 13

    assert client.get("/api/intel/dns/99999").status_code == 404


def test_intel_dns_ignores_scans_without_dns_rows(client):
    run_scan(client, "192.0.2.10")  # IP target: domain/dns modules are skipped
    assert client.get("/api/intel/dns").json()["items"] == []
    assert client.get("/api/intel/domain").json()["items"] == []
    # detail for that scan is still valid, with empty records and no analysis
    scans = client.get("/api/scans").json()["items"]
    det = client.get(f"/api/intel/dns/{scans[0]['id']}").json()
    assert det["records"] == [] and det["analysis"] is None


# --------------------------------------------------------------------------- dashboard
def test_dashboard_dns_and_domain_widgets(client):
    run_scan(client, "example.com")
    run_scan(client, "example.org")

    d = client.get("/api/dashboard").json()
    assert d["stats"]["dns_records"] == 26  # 13 rows per domain scan, real DB count
    assert d["stats"]["domains_analyzed"] == 2
    assert d["stats"]["findings"] == 0
    assert d["stats"]["ip_addresses"] == 0

    latest = d["latest_domains"]
    assert {x["name"] for x in latest} == {"example.com", "example.org"}
    for x in latest:
        assert x["registrar"] == "Example Registrar, Inc."
        assert x["expiration_date"] == "2030-01-02T00:00:00Z"
        assert x["scan_id"] > 0 and x["fetched_at"]
