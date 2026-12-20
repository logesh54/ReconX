"""Phase 3 API: /api/intel/subdomains, /api/intel/ip, dashboard counters, results normalization."""

from __future__ import annotations

import time


def wait_scan(client, scan_id: int, timeout: float = 20.0) -> dict:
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


def run_combined(client, target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom",
                                        "modules": ["subdomain_discovery", "ip_intel"]})
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def test_intel_subdomains_latest_per_hostname_and_filters(client):
    s1 = run_combined(client)

    r = client.get("/api/intel/subdomains")
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["hostname"] for i in items] == [
        "api.example.com", "dev.example.com", "ghost.example.com",
        "mail.example.com", "staging.example.com", "www.example.com"]
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    ghost = next(i for i in items if i["hostname"] == "ghost.example.com")
    assert ghost["is_wildcard"] is True and ghost["ip_addresses"] == ["203.0.113.250"]
    assert ghost["discovery_sources"] == ["crt.sh"] and ghost["dns_status"] == "resolved"
    assert ghost["first_seen_at"] and ghost["last_seen_at"] and ghost["resolved_at"]
    assert ghost["evidence"]["wildcard_ips"] == ["203.0.113.250"]
    www = next(i for i in items if i["hostname"] == "www.example.com")
    assert www["ip_addresses"] == ["192.0.2.81", "2001:db8::81"]
    assert www["discovery_sources"] == ["crt.sh", "subfinder"]

    # target + scan_id filters
    assert client.get("/api/intel/subdomains", params={"target": "example.com"}).json()["items"] == items
    assert client.get("/api/intel/subdomains", params={"target": "other.test"}).json()["items"] == []
    by_scan = client.get("/api/intel/subdomains", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and by_scan["target"] == "example.com"
    assert len(by_scan["items"]) == 6
    assert client.get("/api/intel/subdomains", params={"scan_id": 99999}).status_code == 404
    limited = client.get("/api/intel/subdomains", params={"limit": 2}).json()["items"]
    assert [i["hostname"] for i in limited] == ["api.example.com", "dev.example.com"]

    # second scan -> latest snapshot wins, still one row per hostname
    s2 = run_combined(client)
    items2 = client.get("/api/intel/subdomains").json()["items"]
    assert len(items2) == 6
    assert all(i["scan_id"] == s2["id"] for i in items2)
    # first_seen carried across scans
    first_seen_old = {i["hostname"]: i["first_seen_at"] for i in items}
    for i in items2:
        assert i["first_seen_at"] == first_seen_old[i["hostname"]]


def test_intel_ip_latest_per_ip_and_filters(client):
    s1 = run_combined(client)

    r = client.get("/api/intel/ip")
    assert r.status_code == 200
    items = r.json()["items"]
    assert sorted(i["ip"] for i in items) == [
        "192.0.2.55", "192.0.2.56", "192.0.2.81", "192.0.2.82",
        "2001:db8::55", "2001:db8::81", "203.0.113.250"]
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["collected_at"] and i["scan_created_at"] for i in items)
    by_ip = {i["ip"]: i for i in items}
    assert by_ip["192.0.2.56"]["cloud_provider"] == "DigitalOcean"
    assert by_ip["192.0.2.56"]["asn"] == "64501" and by_ip["192.0.2.56"]["prefix"] == "192.0.2.0/24"
    assert by_ip["192.0.2.56"]["sources"] == ["rdap", "cymru"]
    assert by_ip["203.0.113.250"]["country"] == "DE" and by_ip["203.0.113.250"]["asn"] == "64503"

    assert client.get("/api/intel/ip", params={"target": "example.com"}).json()["items"] == items
    assert client.get("/api/intel/ip", params={"target": "nope.test"}).json()["items"] == []
    by_scan = client.get("/api/intel/ip", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and len(by_scan["items"]) == 7
    assert client.get("/api/intel/ip", params={"scan_id": 99999}).status_code == 404

    det = client.get(f"/api/intel/ip/{s1['id']}").json()
    assert det["scan_id"] == s1["id"] and det["target"] == "example.com"
    assert len(det["items"]) == 7 and det["scan_created_at"]
    assert client.get("/api/intel/ip/99999").status_code == 404

    # second scan replaces the latest snapshot for each IP
    s2 = run_combined(client)
    items2 = client.get("/api/intel/ip").json()["items"]
    assert len(items2) == 7 and all(i["scan_id"] == s2["id"] for i in items2)
    # older scan still addressable
    old = client.get(f"/api/intel/ip/{s1['id']}").json()
    assert len(old["items"]) == 7 and all(i["scan_id"] == s1["id"] for i in old["items"])


def test_intel_p3_empty(client):
    assert client.get("/api/intel/subdomains").json()["items"] == []
    assert client.get("/api/intel/ip").json()["items"] == []


def test_dashboard_counts_subdomains_and_ips(client):
    run_combined(client)
    d = client.get("/api/dashboard").json()
    assert d["stats"]["subdomains"] == 6
    assert d["stats"]["live_hosts"] == 4
    assert d["stats"]["ip_addresses"] == 7
    assert d["stats"]["domains_analyzed"] == 1
    assert d["stats"]["findings"] == 3  # 1 wildcard observation + 2 cloud-provider informational
    assert d["stats"]["dns_records"] == 0
    assert d["stats"]["waf_providers"] == 0 and d["stats"]["cdn_providers"] == 0

    latest_subs = d["latest_subdomains"]
    assert len(latest_subs) == 6
    assert {s["hostname"] for s in latest_subs} == {
        "api.example.com", "dev.example.com", "ghost.example.com",
        "mail.example.com", "staging.example.com", "www.example.com"}
    for s in latest_subs:
        assert s["scan_id"] and s["last_seen_at"] and "dns_status" in s

    latest_ips = d["latest_ip_addresses"]
    assert len(latest_ips) == 7
    assert {i["ip"] for i in latest_ips} == {
        "192.0.2.55", "192.0.2.56", "192.0.2.81", "192.0.2.82",
        "2001:db8::55", "2001:db8::81", "203.0.113.250"}
    for i in latest_ips:
        assert i["scan_id"] and i["collected_at"] and "asn" in i and "asn_org" in i


def test_ip_target_scan_results_shape(client):
    r = client.post("/api/scans", json={"target": "192.0.2.56", "profile": "ip_intelligence"})
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["subdomains"] == [] and res["dns_records"] == []
    assert len(res["ip_addresses"]) == 1 and len(res["asn_information"]) == 1
    # normalized keys only (no raw *_json columns)
    row = res["ip_addresses"][0]
    assert "raw_json" not in row and "sources" in row and "asn_org" in row
    asn = res["asn_information"][0]
    assert "raw_json" not in asn and asn["registry"] == "arin"
    d = client.get("/api/dashboard").json()
    assert d["stats"]["ip_addresses"] == 1 and d["stats"]["subdomains"] == 0
