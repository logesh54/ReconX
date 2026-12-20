"""Phase 4: CDN detection - CNAME/header/ownership evidence, passive runner, confidence."""

from __future__ import annotations

import time

import pytest

from reconx.modules.builtin import cdn_detection as cdn
from reconx.modules.builtin.cdn_detection import (
    CDN_PROVIDERS,
    analyze_host,
    cname_matches,
    header_signals,
    org_signals,
)

PROVIDER = {p["provider"]: p for p in CDN_PROVIDERS}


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


# --------------------------------------------------------------------------- matching helpers
@pytest.mark.parametrize("cname,provider,expected", [
    ("cdn.cloudflare.net", "Cloudflare", True),
    ("example.com.cdn.cloudflare.net", "Cloudflare", True),
    ("xcloudflare.net", "Cloudflare", False),
    ("cdn.cloudflare.net.attacker.test", "Cloudflare", False),
    ("www.example.com.akamaiedge.net", "Akamai", True),
    ("d1234.cloudfront.net", "Amazon CloudFront", True),
    ("my.azurefd.net", "Azure Front Door", True),
    ("edge.b-cdn.net", "Bunny CDN", True),
    ("something.example.com", "Cloudflare", False),
])
def test_cname_matches_boundaries(cname, provider, expected):
    assert cname_matches(cname, PROVIDER[provider]) is expected


@pytest.mark.parametrize("headers,expected", [
    ({"cf-ray": "8abc-LAX"}, ["Cloudflare"]),
    ({"cf-cache-status": "HIT"}, ["Cloudflare"]),
    ({"server": "cloudflare"}, ["Cloudflare"]),
    ({"x-amz-cf-id": "abc"}, ["Amazon CloudFront"]),
    ({"x-akamai-transformed": "9-0"}, ["Akamai"]),
    ({"server": "AkamaiGHost"}, ["Akamai"]),
    ({"x-fastly-request-id": "abc"}, ["Fastly"]),
    ({"x-azure-ref": "abc"}, ["Azure Front Door"]),
    ({"x-goog-generation": "1"}, ["Google Cloud CDN"]),
    ({"cdn-pullzone": "1"}, ["Bunny CDN"]),
    ({"x-iinfo": "9-1"}, ["Imperva"]),
    ({"x-keycdn-request-id": "x"}, ["KeyCDN"]),
    ({"server": "nginx"}, []),
    ({}, []),
])
def test_header_signals(headers, expected):
    sigs = header_signals(headers)
    assert [s["provider"] for s in sigs] == expected
    assert all(s["signal"] for s in sigs)


def test_header_signals_single_per_provider():
    sigs = header_signals({"server": "cloudflare", "cf-ray": "abc"})
    assert len(sigs) == 1 and sigs[0]["provider"] == "Cloudflare"
    assert sigs[0]["signal"] == "header cf-ray: abc"


@pytest.mark.parametrize("asn_org,expected", [
    ("CLOUDFLARENET - Cloudflare, Inc., US", ["Cloudflare"]),
    ("AMAZON-02 - Amazon.com, Inc.", ["Amazon CloudFront"]),
    ("AKAMAI-AS - Akamai Technologies", ["Akamai"]),
    ("FASTLY - Fastly", ["Fastly"]),
    ("MICROSOFT-CORP-MSN-AS-BLOCK", ["Azure Front Door"]),
    ("GOOGLE-CLOUD-PLATFORM - Google LLC", ["Google Cloud CDN"]),
    ("BUNNY-AS - BunnyWay", ["Bunny CDN"]),
    ("IMPERVA - Imperva Inc", ["Imperva"]),
    ("KEYCDN - KeyCDN", ["KeyCDN"]),
    ("DIGITALOCEAN-ASN - DigitalOcean, LLC", []),
    ("EXAMPLE-HOSTING - Example Hosting LLC", []),
])
def test_org_signals(asn_org, expected):
    sigs = org_signals([{"ip": "192.0.2.1", "asn_org": asn_org, "cloud_provider": None, "isp": None}])
    assert [s["provider"] for s in sigs] == expected
    if sigs:
        assert "ASN/ownership" in sigs[0]["signal"] and "192.0.2.1" in sigs[0]["signal"]


def test_org_signals_uses_cloud_provider_and_dedupes():
    rows = [
        {"ip": "1.1.1.1", "asn_org": None, "cloud_provider": "Cloudflare", "isp": None},
        {"ip": "1.0.0.1", "asn_org": "CLOUDFLARENET", "cloud_provider": "Cloudflare", "isp": None},
        {"ip": "8.8.8.8", "asn_org": "GOOGLE-CLOUD", "cloud_provider": "Google Cloud", "isp": None},
    ]
    sigs = org_signals(rows)
    assert [s["provider"] for s in sigs] == ["Cloudflare", "Google Cloud CDN"]
    assert "1.1.1.1" in sigs[0]["signal"]


# --------------------------------------------------------------------------- analyze_host
class _Row:
    def __init__(self, ip, asn_org=None, cloud_provider=None):
        self.ip = ip
        self.asn_org = asn_org
        self.cloud_provider = cloud_provider
        self.isp = None


def test_analyze_host_confirmed_beats_probable():
    out = analyze_host(
        "www.example.com",
        ["www.example.com.akamaiedge.net"],
        {"server": "AkamaiGHost", "x-amz-cf-id": "abc"},
        [_Row("192.0.2.81", "GOOGLE-CLOUD-PLATFORM"), _Row("2001:db8::81", cloud_provider="Google Cloud")],
    )
    assert out["detected"] is True and out["confidence"] == "confirmed"
    # two confirmed providers (Akamai cname, Amazon CloudFront header) sorted by evidence count then name
    names = [c["provider"] for c in out["candidates"]]
    assert set(names) >= {"Akamai", "Amazon CloudFront", "Google Cloud CDN"}
    assert out["provider"] in ("Akamai", "Amazon CloudFront")
    types = {e["type"] for c in out["candidates"] if c["provider"] == out["provider"] for e in c["evidence"]}
    assert "cname" in types or "header" in types
    akamai = next(c for c in out["candidates"] if c["provider"] == "Akamai")
    assert akamai["confidence"] == "confirmed"
    gc = next(c for c in out["candidates"] if c["provider"] == "Google Cloud CDN")
    assert gc["confidence"] == "probable"
    assert out["cname"] == "www.example.com.akamaiedge.net"
    assert out["ips"] == ["192.0.2.81", "2001:db8::81"]
    assert out["header_signals"] and out["org_signals"]


def test_analyze_host_ownership_only_is_probable():
    out = analyze_host("www.example.com", [], {}, [_Row("104.20.23.154", "CLOUDFLARENET")])
    assert out["detected"] is True and out["provider"] == "Cloudflare"
    assert out["confidence"] == "probable"
    assert out["candidates"][0]["evidence"][0]["type"] == "asn_ownership"


def test_analyze_host_no_evidence():
    out = analyze_host("cdn.example.com", [], {"server": "nginx"}, [_Row("192.0.2.5", "EXAMPLE-AS")])
    assert out["detected"] is False and out["provider"] is None
    assert out["confidence"] == "not_detected" and out["candidates"] == []


# --------------------------------------------------------------------------- runner
def test_runner_cdn_pipeline_with_http_and_ip_evidence(client):
    created = post_active_scan(client, ["subdomain_discovery", "ip_intel", "http_analysis", "cdn_detection"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "cdn_detection")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"hosts": 5, "detected": 3, "providers": 2,
                             "not_detected": 2, "evidence": 1, "findings": 3}
    assert mod["summary"] == ("5 host(s) evaluated; CDN indicators: Akamai (1 host); "
                              "Cloudflare (2 hosts); 2 without CDN evidence")
    assert mod["details"]["providers"] == ["Akamai", "Cloudflare"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = {r["hostname"]: r for r in res["cdn_detections"]}
    assert sorted(rows) == ["api.example.com", "dev.example.com", "example.com",
                            "ghost.example.com", "www.example.com"]

    ex = rows["example.com"]
    assert ex["provider"] == "Cloudflare" and ex["detected"] is True and ex["confidence"] == "confirmed"
    assert ex["cname"] == "example.com.cdn.cloudflare.net"
    assert ex["ips"] == ["192.0.2.55", "192.0.2.56", "2001:db8::55"]
    ex_cands = {c["provider"]: c for c in ex["evidence"]["candidates"]}
    assert ex_cands["Cloudflare"]["confidence"] == "confirmed"
    assert ex_cands["Google Cloud CDN"]["confidence"] == "probable"
    assert ex["evidence"]["header_checked"] is True
    assert ex["evidence"]["cname_error"] is None
    assert ex["source"] == "reconx.cdn_detection"

    www = rows["www.example.com"]
    assert www["provider"] == "Akamai" and www["confidence"] == "confirmed"
    assert www["cname"] == "www.example.com.akamaiedge.net"
    assert sorted(www["ips"]) == ["192.0.2.81", "2001:db8::81"]
    www_cands = {c["provider"]: c for c in www["evidence"]["candidates"]}
    assert www_cands["Akamai"]["evidence"][0]["type"] == "cname"
    assert "Google Cloud CDN" in www_cands

    api = rows["api.example.com"]
    assert api["provider"] == "Cloudflare" and api["confidence"] == "confirmed"
    assert api["cname"] is None and api["ips"] == ["192.0.2.82"]
    assert any("cf-ray" in s["signal"] for s in api["evidence"]["header_signals"])
    assert api["evidence"]["candidates"][0]["evidence"][0]["type"] == "header"

    dev = rows["dev.example.com"]
    assert dev["detected"] is False and dev["provider"] is None and dev["confidence"] == "not_detected"
    assert dev["evidence"]["header_checked"] is True and dev["evidence"]["candidates"] == []
    ghost = rows["ghost.example.com"]
    assert ghost["detected"] is False and ghost["ips"] == ["203.0.113.250"]

    ev = [e for e in res["evidence"] if e["kind"] == "cdn_analysis"]
    assert len(ev) == 1 and ev[0]["source"] == "reconx.cdn_detection"
    assert len(ev[0]["payload_json"]["hosts"]) == 5
    assert "no origin IP is claimed" in ev[0]["payload_json"]["note"]

    findings = {f["title"]: f for f in res["findings"] if f["module"] == "cdn_detection"}
    assert sorted(findings) == [
        "CDN provider indicator: Akamai (www.example.com)",
        "CDN provider indicator: Cloudflare (api.example.com)",
        "CDN provider indicator: Cloudflare (example.com)",
    ]
    ex_f = findings["CDN provider indicator: Cloudflare (example.com)"]
    assert ex_f["classification"] == "informational" and ex_f["confidence"] == "high"
    assert ex_f["category"] == "cdn" and ex_f["severity"] == "info"
    assert ex_f["evidence_id"] == ev[0]["id"]
    assert "cname: CNAME → example.com.cdn.cloudflare.net" in ex_f["description"]
    assert "CDN detection is separate from WAF detection" in ex_f["description"]
    assert "origin server IP was not identified" in ex_f["description"]

    # summary evidence current counts
    assert any(f["title"].endswith("Cloudflare (api.example.com)") and
               f["classification"] == "informational" for f in findings.values())


def test_runner_ownership_only_finding_is_probable_observation(client, monkeypatch):
    # only example.com: CNAME resolves to nothing, http evidence absent, ASN ownership says Cloudflare
    monkeypatch.setattr(cdn, "cname_lookup", lambda host: ([], None))
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["subdomain_discovery", "ip_intel", "cdn_detection"]})
    assert r.status_code == 201
    scan = wait_scan(client, r.json()["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "cdn_detection")
    assert mod["status"] == "completed"
    # example.com + api/dev/www/ghost subdomains: only IP ownership signals exist
    #  - example.com: 192.0.2.55 (EXAMPLE-HOSTING), 192.0.2.56 (DIGITALOCEAN-ASN), 2001:db8::55 (GOOGLE-CLOUD) -> Google Cloud CDN
    #  - www.example.com: 2001:db8::81 (GOOGLE-CLOUD) -> Google Cloud CDN
    #  - api/dev .82 (WILDCARD-HOST); ghost 203.0.113.250 (WILDCARD-NET)
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = {r["hostname"]: r for r in res["cdn_detections"]}
    ex = rows["example.com"]
    assert ex["provider"] == "Google Cloud CDN" and ex["confidence"] == "probable"
    assert ex["evidence"]["header_checked"] is False
    f = next(f for f in res["findings"] if f["category"] == "cdn" and "(example.com)" in f["title"])
    assert "(probable, ownership heuristic)" in f["title"]
    assert f["classification"] == "observation" and f["confidence"] == "medium"
    assert "Only IP ownership/ASN naming matched" in f["description"]
    assert rows["dev.example.com"]["detected"] is False
    assert mod["counts"]["detected"] == 2 and mod["counts"]["findings"] == 2


def test_runner_passive_cdn_without_other_data(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["cdn_detection"]})
    assert r.status_code == 201
    created = r.json()
    assert [m["name"] for m in created["modules"]] == ["scope_check", "cdn_detection"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "cdn_detection")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"hosts": 1, "detected": 1, "providers": 1,
                             "not_detected": 0, "evidence": 1, "findings": 1}
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["cdn_detections"][0]
    assert row["hostname"] == "example.com" and row["provider"] == "Cloudflare"
    assert row["confidence"] == "confirmed" and row["ips"] == []
    assert row["evidence"]["header_checked"] is False


def test_runner_cname_lookup_exception_is_contained(client, monkeypatch):
    def boom(host):
        raise RuntimeError("resolver exploded")

    monkeypatch.setattr(cdn, "cname_lookup", boom)
    r = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                        "modules": ["cdn_detection"]})
    scan = wait_scan(client, r.json()["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "cdn_detection")
    assert mod["status"] == "completed"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["cdn_detections"][0]
    assert row["detected"] is False and row["confidence"] == "not_detected"
    assert "RuntimeError: resolver exploded" in row["evidence"]["cname_error"]
