"""Phase 4 API: HTTP/WAF/CDN/technology results shape, /api/intel endpoints, dashboard counters."""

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


def start_scan(client, *, modules: list[str], target: str = "example.com",
               mode: str = "passive", authorized: bool = False) -> dict:
    body = {"target": target, "profile": "custom", "modules": modules, "mode": mode,
            "authorized": authorized}
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def run_chain(client, target: str = "example.com") -> dict:
    mods = ["subdomain_discovery", "ip_intel", "http_analysis", "tech_fingerprint",
            "cdn_detection", "waf_detection"]
    created = start_scan(client, modules=mods, target=target, mode="active", authorized=True)
    assert [m["name"] for m in created["modules"]] == [
        "scope_check", "subdomain_discovery", "ip_intel", "http_analysis",
        "tech_fingerprint", "cdn_detection", "waf_detection"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed", scan
    return scan


def test_full_phase4_chain_counts_and_results(client):
    scan = run_chain(client)
    counts = {m["name"]: m["counts"] for m in scan["modules"]}
    assert counts["http_analysis"] == {"hosts": 5, "https_hosts": 4, "http_redirect_hosts": 3,
                                       "missing_header_hosts": 5, "evidence": 6, "findings": 7}
    assert counts["tech_fingerprint"] == {"hosts": 5, "technologies": 12, "confirmed": 7,
                                          "probable": 5, "evidence": 11, "findings": 2}
    assert counts["cdn_detection"] == {"hosts": 1, "detected": 1, "providers": 1,
                                       "not_detected": 0, "evidence": 1, "findings": 1}
    assert counts["waf_detection"] == {"urls": 1, "detections": 1, "providers": 1,
                                       "not_detected_urls": 0, "evidence": 1, "findings": 1}

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert len(res["http_analysis"]) == 5
    assert res["subdomains"], "subdomains are still discovered and stored"
    assert len(res["waf_detections"]) == 1
    assert len(res["cdn_detections"]) == 1
    assert len(res["technologies"]) == 12
    assert res["tls_certificates"] == [] and res["email_security"] == [] and res["open_ports"] == []

    # normalized rows only (no *_json / raw_json columns)
    for coll in ("waf_detections", "cdn_detections", "technologies"):
        for row in res[coll]:
            assert "raw_json" not in row and "evidence_json" not in row
            assert "evidence" in row and row["collected_at"]
    assert res["waf_detections"][0]["evidence"]["wafw00f"] is not None
    assert "candidates" in res["cdn_detections"][0]["evidence"]
    assert "sources" in res["technologies"][0]["evidence"]

    findings_by_mod: dict[str, int] = {}
    for f in res["findings"]:
        findings_by_mod[f["module"]] = findings_by_mod.get(f["module"], 0) + 1
    assert findings_by_mod == {"subdomain_discovery": 1, "ip_intel": 2, "http_analysis": 7,
                               "tech_fingerprint": 2, "cdn_detection": 1, "waf_detection": 1}
    assert len(res["findings"]) == 14
    assert all(f["classification"] in ("observation", "informational") for f in res["findings"])

    d = client.get("/api/dashboard").json()
    assert d["stats"]["total_scans"] == 1
    assert d["stats"]["waf_providers"] == 1 and d["stats"]["cdn_providers"] == 1
    assert d["stats"]["technologies"] == 8
    assert d["stats"]["findings"] == 14
    assert d["stats"]["subdomains"] == 6 and d["stats"]["ip_addresses"] == 7
    assert d["stats"]["live_hosts"] == 4


def test_intel_waf_latest_per_url_and_filters(client):
    s1 = run_chain(client)
    r = client.get("/api/intel/waf")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1
    by_url = {i["url"]: i for i in items}
    assert set(by_url) == {"https://example.com/"}
    ex = by_url["https://example.com/"]
    assert ex["scan_id"] == s1["id"] and ex["target"] == "example.com" and ex["scan_created_at"]
    assert ex["provider"] == "Cloudflare" and ex["confidence"] == "confirmed"

    assert client.get("/api/intel/waf", params={"target": "nope.test"}).json()["items"] == []
    assert len(client.get("/api/intel/waf", params={"target": "example.com"}).json()["items"]) == 1
    by_scan = client.get("/api/intel/waf", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and len(by_scan["items"]) == 1
    assert client.get("/api/intel/waf", params={"scan_id": 99999}).status_code == 404

    # second scan re-evaluates the target URL -> latest wins
    created = start_scan(client, modules=["waf_detection"], mode="active", authorized=True)
    s2 = wait_scan(client, created["id"])
    r2 = client.get("/api/intel/waf").json()["items"]
    assert len(r2) == 1
    assert r2[0]["url"] == "https://example.com/" and r2[0]["scan_id"] == s2["id"]


def test_intel_cdn_latest_per_hostname_and_filters(client):
    s1 = run_chain(client)
    items = client.get("/api/intel/cdn").json()["items"]
    assert len(items) == 1
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    by_host = {i["hostname"]: i for i in items}
    assert sorted(by_host) == ["example.com"]
    assert by_host["example.com"]["provider"] == "Cloudflare"

    assert client.get("/api/intel/cdn", params={"target": "other.test"}).json()["items"] == []
    one = client.get("/api/intel/cdn", params={"scan_id": s1["id"]}).json()
    assert one["scan_id"] == s1["id"] and len(one["items"]) == 1
    assert client.get("/api/intel/cdn", params={"scan_id": 424242}).status_code == 404

    # passive second scan re-evaluates the target -> its row becomes the latest snapshot
    created = start_scan(client, modules=["cdn_detection"])
    s2 = wait_scan(client, created["id"])
    items2 = client.get("/api/intel/cdn").json()["items"]
    assert len(items2) == 1
    by_host2 = {i["hostname"]: i for i in items2}
    assert by_host2["example.com"]["scan_id"] == s2["id"]
    assert by_host2["example.com"]["provider"] == "Cloudflare"
    only2 = client.get("/api/intel/cdn", params={"scan_id": s2["id"]}).json()["items"]
    assert [i["hostname"] for i in only2] == ["example.com"]


def test_intel_technology_latest_per_url_name_and_filters(client):
    s1 = run_chain(client)
    r = client.get("/api/intel/technology")
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 12
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    by = {(i["url"], i["name"]): i for i in items}
    nginx = by[("https://example.com/", "Nginx")]
    assert nginx["version"] == "1.24.0" and nginx["confidence"] == "confirmed"
    assert by[("https://www.example.com/", "Apache HTTP Server")]["version"] == "2.4.58"
    assert by[("http://api.example.com/", "Cloudflare")]["confidence"] == "confirmed"

    assert client.get("/api/intel/technology", params={"target": "other.test"}).json()["items"] == []
    by_scan = client.get("/api/intel/technology", params={"scan_id": s1["id"]}).json()
    assert by_scan["scan_id"] == s1["id"] and len(by_scan["items"]) == 12
    assert client.get("/api/intel/technology", params={"scan_id": 777777}).status_code == 404
    limited = client.get("/api/intel/technology", params={"limit": 3}).json()["items"]
    assert len(limited) == 3

    # second active tech-only scan: example.com rows refresh, others stay from scan 1
    created = start_scan(client, modules=["tech_fingerprint"], mode="active", authorized=True)
    s2 = wait_scan(client, created["id"])
    items2 = client.get("/api/intel/technology").json()["items"]
    assert len(items2) == 12
    ex_rows = [i for i in items2 if i["url"] == "https://example.com/"]
    assert len(ex_rows) == 5 and all(i["scan_id"] == s2["id"] for i in ex_rows)
    other_rows = [i for i in items2 if i["url"] != "https://example.com/"]
    assert len(other_rows) == 7 and all(i["scan_id"] == s1["id"] for i in other_rows)


def test_intel_p4_empty(client):
    assert client.get("/api/intel/waf").json()["items"] == []
    assert client.get("/api/intel/cdn").json()["items"] == []
    assert client.get("/api/intel/technology").json()["items"] == []


def test_phase4_active_profile_requires_authorization(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "infrastructure_discovery",
                                        "mode": "active"})
    assert r.status_code == 422
    assert r.json()["detail"]["code"] == "authorization_required"

    r = client.post("/api/scans", json={"target": "example.com", "profile": "infrastructure_discovery",
                                        "mode": "active", "authorized": True})
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["mode"] == "active" and created["authorized"] is True
    assert [m["name"] for m in created["modules"]] == [
        "scope_check", "subdomain_discovery", "http_analysis", "security_headers",
        "tech_fingerprint", "cdn_detection", "waf_detection", "tls_analysis", "port_service"]


def test_intel_scan_options_counts_match_full_scans(client):
    scan = run_chain(client)
    checks = {
        "subdomains": "/api/intel/subdomains", "ip": "/api/intel/ip",
        "technology": "/api/intel/technology", "waf": "/api/intel/waf",
        "cdn": "/api/intel/cdn",
    }
    opts_res = client.get("/api/intel/scan-options/technology")
    assert opts_res.status_code == 200
    for kind, path in checks.items():
        full = client.get(path, params={"scan_id": scan["id"]})
        assert full.status_code == 200, path
        rows = full.json()["items"]
        opts = client.get(f"/api/intel/scan-options/{kind}").json()["items"]
        item = next(o for o in opts if o["scan_id"] == scan["id"])
        assert item["count"] == len(rows), (kind, item, len(rows))
        assert item["target"] == "example.com" and item["scan_created_at"] and item["collected_at"]
        # newest scan first
        assert [o["scan_id"] for o in opts] == sorted([o["scan_id"] for o in opts], reverse=True)
    bad = client.get("/api/intel/scan-options/not-a-kind")
    assert bad.status_code == 404 and bad.json()["detail"]["code"] == "not_found"
