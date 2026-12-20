"""Phase 3: IP intelligence - RDAP-IP, Team Cymru, ipinfo gating, heuristics, runner."""

from __future__ import annotations

import socket
import time

import httpx
import pytest
from conftest import (
    REAL_IP_FETCH_RDAP,
    REAL_IP_IPINFO_LOOKUP,
    REAL_IP_LOOKUP_CYMRU,
    make_fake_cymru,
    make_fake_rdap_ip,
)

from reconx.modules.builtin import ip_intel as ip_mod
from reconx.modules.builtin.ip_intel import (
    RdapIpResult,
    cloud_provider_from,
    fetch_rdap_ip,
    ipinfo_lookup,
    is_analyzable_ip,
    is_hosting_name,
    lookup_cymru,
    parse_cymru,
    parse_rdap_ip,
    rdap_ip_base_from_bootstrap,
)

# Real-world shaped fixture (ARIN RDAP for 8.8.8.0/24, trimmed)
ARIN_SAMPLE = {
    "objectClassName": "ip network",
    "handle": "NET-8-8-8-0-2",
    "name": "GOGL",
    "type": "DIRECT ALLOCATION",
    "startAddress": "8.8.8.0",
    "endAddress": "8.8.8.255",
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    "events": [
        {"eventAction": "last changed", "eventDate": "2023-12-28T17:24:56-05:00"},
        {"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"},
    ],
    "entities": [{
        "objectClassName": "entity", "handle": "GOGL", "roles": ["registrant"],
        "vcardArray": ["vcard", [
            ["version", {}, "text", "4.0"],
            ["fn", {}, "text", "Google LLC"],
            ["adr", {}, "text", ["", "", "", "", "", "", "US"]],
        ]],
    }],
    "arin_originas0_originautnums": [15169],
}

CYMRU_VERBOSE = (
    "AS      | IP               | BGP Prefix          | CC | Registry | Allocated  | AS Name\n"
    "13335   | 1.1.1.1          | 1.1.1.0/24          | AU | apnic    | 2011-08-11 | CLOUDFLARENET - Cloudflare, Inc., US\n"
)
CYMRU_SHORT = (
    "AS      | IP               | AS Name\n"
    "13335   | 1.1.1.1          | CLOUDFLARENET - Cloudflare, Inc., US\n"
)

# Real IANA IP bootstrap shape: entries are service roots; the query path is <root>/ip/<ip>.
V4_BOOT = {"services": [
    [["8.0.0.0/8"], ["http://insecure.example/", "https://rdap.arin.net/registry/"]],
    [["1.0.0.0/8"], ["https://rdap.apnic.net/"]],
]}
V6_BOOT = {"services": [[["2001:db8::/32"], ["https://rdap.example-v6.test/"]]]}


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


def post_scan(client, target: str, *, profile: str | None = None, modules: list[str] | None = None) -> dict:
    body: dict = {"target": target}
    if modules:
        body.update(profile="custom", modules=modules)
    else:
        body.update(profile=profile or "ip_intelligence")
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- heuristics / parsing
@pytest.mark.parametrize("texts,provider", [
    (("GOOGLE-CLOUD-PLATFORM - Google LLC",), "Google Cloud"),
    (("CLOUDFLARENET - Cloudflare, Inc.",), "Cloudflare"),
    (("AMAZON-02 - Amazon.com, Inc.",), "Amazon AWS"),
    (("DIGITALOCEAN-ASN - DigitalOcean, LLC",), "DigitalOcean"),
    (("MICROSOFT-CORP-MSN-AS-BLOCK",), "Microsoft Azure"),
    (("AKAMAI-LINODE-AP",), "Akamai (Linode)"),  # akamai before linode
    (("HETZNER-AS",), "Hetzner"),
    (("ORACLE-BMC-31898",), "Oracle Cloud"),
    (("FASTLY, US",), "Fastly"),
    (("EXAMPLE-HOSTING - Example Hosting LLC",), None),
    (("", None, "unrelated"), None),
    ((), None),
])
def test_cloud_provider_from(texts, provider):
    assert cloud_provider_from(*texts) == provider


@pytest.mark.parametrize("texts,expected", [
    (("EXAMPLE-HOSTING - Example Hosting LLC",), True),
    (("AMAZON-02 - Amazon.com, Inc.",), False),
    (("DIGITALOCEAN-ASN - DigitalOcean, LLC",), False),
    (("HOSTINGER - Hostinger International",), True),
    (("WILDCARD-NET - Example Wildcard GmbH",), False),
    (("", None), False),
])
def test_is_hosting_name(texts, expected):
    assert is_hosting_name(*texts) is expected


@pytest.mark.parametrize("ip,expected", [
    ("8.8.8.8", True), ("192.0.2.55", True), ("203.0.113.250", True), ("2001:db8::55", True),
    ("10.0.0.1", False), ("127.0.0.1", False), ("169.254.169.254", False),
    ("192.168.1.1", False), ("fe80::1", False), ("not-an-ip", False),
])
def test_is_analyzable_ip(ip, expected):
    assert is_analyzable_ip(ip) is expected


def test_parse_rdap_ip_real_shape():
    parsed = parse_rdap_ip(ARIN_SAMPLE, "8.8.8.8")
    assert parsed == {
        "ip": "8.8.8.8",
        "handle": "NET-8-8-8-0-2",
        "network_name": "GOGL",
        "type": "DIRECT ALLOCATION",
        "start_address": "8.8.8.0",
        "end_address": "8.8.8.255",
        "country": "US",
        "org": "Google LLC",
        "cidrs": ["8.8.8.0/24"],
        "parent_handle": None,
        "events": {"last changed": "2023-12-28T17:24:56-05:00", "registration": "2023-12-28T17:24:33-05:00"},
        "origin_asns": ["15169"],
    }


def test_parse_rdap_ip_missing_fields_and_precedence():
    assert parse_rdap_ip({}, "1.2.3.4")["org"] is None
    assert parse_rdap_ip({}, "1.2.3.4")["cidrs"] == []
    data = {
        "country": "NL", "entities": [
            {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse Desk"]]]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Real Org"],
                                                               ["adr", {}, "text", ["", "", "", "", "", "", "DE"]]]]},
        ],
        "cidr0_cidrs": [{"v6prefix": "2001:db8::", "length": 48}, {"v4prefix": "10.0.0.0"}],
        "events": [{"eventAction": "registration"}],
    }
    parsed = parse_rdap_ip(data, "2001:db8::1")
    assert parsed["country"] == "NL"  # top-level country wins over vcard
    assert parsed["org"] == "Real Org"  # registrant preferred
    assert parsed["cidrs"] == ["2001:db8::/48"]
    assert parsed["events"] == {}


def test_parse_cymru_variants():
    full = parse_cymru(CYMRU_VERBOSE, "1.1.1.1")
    assert full == {"asn": "13335", "prefix": "1.1.1.0/24", "country": "AU", "registry": "apnic",
                    "allocated": "2011-08-11", "as_name": "CLOUDFLARENET - Cloudflare, Inc., US"}
    short = parse_cymru(CYMRU_SHORT, "1.1.1.1")
    assert short["asn"] == "13335" and short["as_name"] == "CLOUDFLARENET - Cloudflare, Inc., US"
    assert short["prefix"] is None and short["registry"] is None
    na = parse_cymru("NA | 10.0.0.1 | NA | NA | NA | NA | NA\n", "10.0.0.1")
    assert na == {"asn": None, "prefix": None, "country": None, "registry": None,
                  "allocated": None, "as_name": None}
    assert parse_cymru(CYMRU_SHORT, "9.9.9.9")["asn"] is None  # other IP
    assert parse_cymru("garbage\n", "1.1.1.1")["asn"] is None
    assert parse_cymru("", "1.1.1.1")["asn"] is None


def test_lookup_cymru_wraps_socket(monkeypatch):
    monkeypatch.setattr(ip_mod, "cymru_whois", lambda ip: CYMRU_VERBOSE)
    res = REAL_IP_LOOKUP_CYMRU("1.1.1.1")
    assert res["ok"] is True and res["asn"] == "13335" and res["error"] is None
    assert "CLOUDFLARENET" in res["raw"]

    monkeypatch.setattr(ip_mod, "cymru_whois", lambda ip: "AS | IP | AS Name\n\n")
    res = REAL_IP_LOOKUP_CYMRU("1.1.1.1")
    assert res["ok"] is False and res["asn"] is None and res["error"] == "no ASN mapping returned"

    def boom(ip):
        raise socket.timeout("timed out")

    monkeypatch.setattr(ip_mod, "cymru_whois", boom)
    res = REAL_IP_LOOKUP_CYMRU("1.1.1.1")
    assert res["ok"] is False and "TimeoutError: timed out" in res["error"] and res["raw"] is None


def test_cymru_whois_real_socket_roundtrip():
    """Exercise the real TCP client against a local fake whois server."""
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    received: list[bytes] = []

    def serve():
        conn, _ = srv.accept()
        with conn:
            received.append(conn.recv(1024))
            conn.sendall(CYMRU_VERBOSE.encode())
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    raw = ip_mod.cymru_whois("1.1.1.1", host="127.0.0.1", port=port, timeout=3.0)
    t.join(timeout=3.0)
    assert received == [b" -v 1.1.1.1\r\n"]
    assert parse_cymru(raw, "1.1.1.1")["asn"] == "13335"


def test_rdap_ip_base_from_bootstrap():
    assert rdap_ip_base_from_bootstrap("8.8.8.8", V4_BOOT) == "https://rdap.arin.net/registry/"
    assert rdap_ip_base_from_bootstrap("1.1.1.1", V4_BOOT) == "https://rdap.apnic.net/"
    assert rdap_ip_base_from_bootstrap("2001:db8::1", V4_BOOT) is None
    assert rdap_ip_base_from_bootstrap("2001:db8::1", V6_BOOT) == "https://rdap.example-v6.test/"
    assert rdap_ip_base_from_bootstrap("9.9.9.9", V4_BOOT) is None
    assert rdap_ip_base_from_bootstrap("8.8.8.8", None) is None
    assert rdap_ip_base_from_bootstrap("8.8.8.8", {"services": "bad"}) is None
    assert rdap_ip_base_from_bootstrap("8.8.8.8", {"services": [["bad"], [["8.0.0.0/8"], ["https://x/"]]]}) == "https://x/"
    assert rdap_ip_base_from_bootstrap("not-an-ip", V4_BOOT) is None


def test_fetch_rdap_ip_bootstrap_success():
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200, json=ARIN_SAMPLE,
                              headers={"content-type": "application/rdap+json"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = REAL_IP_FETCH_RDAP("8.8.8.8", client=client, bootstrap=V4_BOOT)
    assert res.status == 200 and res.error is None
    assert res.url == "https://rdap.arin.net/registry/ip/8.8.8.8"
    assert calls == ["https://rdap.arin.net/registry/ip/8.8.8.8"]
    assert res.data["handle"] == "NET-8-8-8-0-2"

    # service root without a path segment: <root>/ip/<ip> (APNIC-shaped bootstrap)
    calls.clear()
    res = REAL_IP_FETCH_RDAP("1.1.1.1", client=client, bootstrap=V4_BOOT)
    assert res.status == 200 and calls == ["https://rdap.apnic.net/ip/1.1.1.1"]
    assert res.url == "https://rdap.apnic.net/ip/1.1.1.1"


def test_fetch_rdap_ip_fallback_and_404():
    calls: list[str] = []

    def handler_500_then_ok(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if "rdap.arin.net" in str(request.url):
            return httpx.Response(500, text="boom")
        return httpx.Response(200, json=ARIN_SAMPLE)

    client = httpx.Client(transport=httpx.MockTransport(handler_500_then_ok))
    res = REAL_IP_FETCH_RDAP("8.8.8.8", client=client, bootstrap=V4_BOOT)
    assert res.status == 200 and res.url == "https://rdap.org/ip/8.8.8.8"
    assert len(calls) == 2

    calls.clear()

    def handler_404(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(404, text="not found")

    client = httpx.Client(transport=httpx.MockTransport(handler_404))
    res = REAL_IP_FETCH_RDAP("192.0.2.99", client=client, bootstrap=V4_BOOT)
    assert res.status == 404 and res.data is None and res.error == "not found"
    assert len(calls) == 1  # authoritative 404: no fallback


def test_fetch_rdap_ip_all_fail_invalid_json_and_bad_ip():
    def raiser(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route")

    client = httpx.Client(transport=httpx.MockTransport(raiser))
    res = REAL_IP_FETCH_RDAP("8.8.8.8", client=client, bootstrap=V4_BOOT)
    assert res.status == 0 and "ConnectError" in res.error and res.data is None

    calls = {"n": 0}

    def invalid_then_ok(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(200, text="<html>not json</html>")
        return httpx.Response(200, json=ARIN_SAMPLE)

    client = httpx.Client(transport=httpx.MockTransport(invalid_then_ok))
    res = REAL_IP_FETCH_RDAP("8.8.8.8", client=client, bootstrap=V4_BOOT)
    assert res.status == 200 and res.url == "https://rdap.org/ip/8.8.8.8"

    bad = REAL_IP_FETCH_RDAP("not-an-ip", client=httpx.Client())
    assert bad.status == 0 and bad.error == "invalid IP address"

    # no bootstrap -> rdap.org only (get_rdap_ip_bootstrap patched to None in tests)
    calls2: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls2.append(str(request.url))
        return httpx.Response(200, json=ARIN_SAMPLE)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = REAL_IP_FETCH_RDAP("8.8.8.8", client=client)
    assert calls2 == ["https://rdap.org/ip/8.8.8.8"] and res.status == 200


def test_ipinfo_lookup_requires_token_and_handles_errors():
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        assert request.url.params.get("token") == "tok123"
        return httpx.Response(200, json={"city": "Los Angeles", "region": "California",
                                         "country": "US", "org": "AS64500 Example Org"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = REAL_IP_IPINFO_LOOKUP("8.8.8.8", "tok123", client=client)
    assert res == {"city": "Los Angeles", "region": "California", "country": "US",
                   "org": "AS64500 Example Org", "hostname": None}
    assert str(calls[0].url).startswith("https://ipinfo.io/8.8.8.8/json")

    # no token -> no request at all
    assert REAL_IP_IPINFO_LOOKUP("8.8.8.8", "", client=client) is None
    assert len(calls) == 1

    client = httpx.Client(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"error": {"title": "Rate limit exceeded"}})))
    assert REAL_IP_IPINFO_LOOKUP("8.8.8.8", "tok", client=client) is None

    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(429, text="slow down")))
    assert REAL_IP_IPINFO_LOOKUP("8.8.8.8", "tok", client=client) is None

    def raiser(request):
        raise httpx.ConnectTimeout("timeout")

    client = httpx.Client(transport=httpx.MockTransport(raiser))
    assert REAL_IP_IPINFO_LOOKUP("8.8.8.8", "tok", client=client) is None


# --------------------------------------------------------------------------- runner (API)
def test_runner_ip_target_profile(client):
    created = post_scan(client, "192.0.2.56")
    assert [m["name"] for m in created["modules"]] == ["scope_check", "ip_intel"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"ips": 1, "asn": 1, "rdap": 1, "cloud_providers": 1,
                             "hosting": 1, "evidence": 2, "findings": 1}
    assert mod["summary"] == ("1 IP(s) analyzed; 1 with ASN data; 1 RDAP network record(s); "
                              "cloud/hosting indicators: DigitalOcean")
    assert mod["details"]["providers"] == ["DigitalOcean"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["ip_addresses"][0]
    assert row["ip"] == "192.0.2.56" and row["version"] == 4 and row["is_global"] is True
    assert row["ptr"] == "host2.example-dns.net"
    assert row["asn"] == "64501"
    assert row["asn_org"] == "DIGITALOCEAN-ASN - DigitalOcean, LLC"
    assert row["isp"] == "DIGITALOCEAN-ASN - DigitalOcean, LLC"
    assert row["prefix"] == "192.0.2.0/24"
    assert row["country"] == "US"
    assert row["region"] is None and row["city"] is None
    assert row["is_hosting"] is True and row["cloud_provider"] == "DigitalOcean"
    assert row["sources"] == ["rdap", "cymru"]
    assert row["collected_at"]

    asn = res["asn_information"]
    assert len(asn) == 1
    assert asn[0]["asn"] == "64501" and asn[0]["ip"] == "192.0.2.56"
    assert asn[0]["name"] == "DIGITALOCEAN-ASN - DigitalOcean, LLC"
    assert asn[0]["registry"] == "arin" and asn[0]["prefix"] == "192.0.2.0/24"
    assert asn[0]["source"] == "team-cymru" and asn[0]["country"] == "US"

    ev = res["evidence"]
    assert [e["kind"] for e in ev] == ["target_validation", "rdap_ip", "cymru_lookup"]
    rdap_ev = next(e for e in ev if e["kind"] == "rdap_ip")
    assert rdap_ev["payload_json"]["status"] == 200
    assert rdap_ev["payload_json"]["data"]["name"] == "EXAMPLE-NET"
    assert rdap_ev["source"] == "RDAP (rdap.example.test)"
    assert rdap_ev["source_url"] == "https://rdap.example.test/ip/192.0.2.56"
    cymru_ev = next(e for e in ev if e["kind"] == "cymru_lookup")
    assert cymru_ev["payload_json"]["parsed"]["asn"] == "64501"
    assert "BGP Prefix" in cymru_ev["payload_json"]["raw"]
    assert cymru_ev["source"] == "Team Cymru whois (whois.cymru.com)"

    assert len(res["findings"]) == 1
    f = res["findings"][0]
    assert f["title"] == "Cloud provider indicator: DigitalOcean"
    assert f["classification"] == "informational" and f["confidence"] == "medium"
    assert f["severity"] == "info" and f["category"] == "hosting" and f["module"] == "ip_intel"
    assert "Heuristic inference" in f["description"]
    assert f["evidence_id"] == rdap_ev["id"]

    graph = client.get(f"/api/scans/{scan['id']}/graph").json()
    ids = {n["id"] for n in graph["nodes"]}
    assert {"target:192.0.2.56", "ip:192.0.2.56"} <= ids
    assert graph["edges"] == [{"id": "scanned_address:target:192.0.2.56->ip:192.0.2.56",
                               "source": "target:192.0.2.56", "target": "ip:192.0.2.56",
                               "label": "scanned_address",
                               "data": {"relationship": "scanned_address", "evidence": "ip_intel"}}]


def test_runner_ipv6_target(client):
    created = post_scan(client, "2001:db8::55")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["counts"]["ips"] == 1 and mod["counts"]["rdap"] == 1
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["ip_addresses"][0]
    assert row["ip"] == "2001:db8::55" and row["version"] == 6
    assert row["asn"] == "64504" and row["cloud_provider"] == "Google Cloud"
    assert row["prefix"] == "2001:db8::/32" and row["country"] == "US"
    assert row["is_hosting"] is True


def test_runner_domain_then_subdomains_combined(client):
    created = post_scan(client, "example.com", modules=["subdomain_discovery", "ip_intel"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    assert [m["name"] for m in scan["modules"]] == ["scope_check", "subdomain_discovery", "ip_intel"]
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"ips": 7, "asn": 7, "rdap": 7, "cloud_providers": 2,
                             "hosting": 6, "evidence": 14, "findings": 2}
    assert mod["summary"] == ("7 IP(s) analyzed; 7 with ASN data; 7 RDAP network record(s); "
                              "cloud/hosting indicators: DigitalOcean, Google Cloud")

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    ips = {r["ip"]: r for r in res["ip_addresses"]}
    assert sorted(ips) == ["192.0.2.55", "192.0.2.56", "192.0.2.81", "192.0.2.82",
                           "2001:db8::55", "2001:db8::81", "203.0.113.250"]
    # apex IPs resolved from DNS (origin=dns) vs subdomain-derived IPs
    assert ips["192.0.2.55"]["asn"] == "64500" and ips["192.0.2.55"]["is_hosting"] is True
    assert ips["192.0.2.55"]["cloud_provider"] is None
    assert ips["192.0.2.55"]["ptr"] == "host.example-dns.net"
    assert ips["192.0.2.55"]["asn_org"] == "EXAMPLE-HOSTING - Example Hosting LLC"
    assert ips["2001:db8::55"]["cloud_provider"] == "Google Cloud"
    assert ips["192.0.2.81"]["asn"] == "64502"
    assert ips["203.0.113.250"]["country"] == "DE" and ips["203.0.113.250"]["is_hosting"] is False
    assert ips["203.0.113.250"]["cloud_provider"] is None

    # ASN rows deduped per (asn, prefix): 5 rows for 7 IPs
    asns = [(a["asn"], a["prefix"], a["name"]) for a in res["asn_information"]]
    assert asns == [
        ("64500", "192.0.2.0/24", "EXAMPLE-HOSTING - Example Hosting LLC"),
        ("64501", "192.0.2.0/24", "DIGITALOCEAN-ASN - DigitalOcean, LLC"),
        ("64502", "192.0.2.0/24", "WILDCARD-HOST - Example Hosting LLC"),
        ("64503", "203.0.113.0/24", "WILDCARD-NET - Example Wildcard GmbH"),
        ("64504", "2001:db8::/32", "GOOGLE-CLOUD-PLATFORM - Google LLC"),
    ]

    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("rdap_ip") == 7 and kinds.count("cymru_lookup") == 7
    assert kinds.count("ipinfo_lookup") == 0  # no token configured

    titles = sorted(f["title"] for f in res["findings"])
    assert titles == ["Cloud provider indicator: DigitalOcean",
                      "Cloud provider indicator: Google Cloud",
                      "Wildcard DNS detected for *.example.com"]
    for f in res["findings"]:
        assert f["severity"] == "info"
        if f["category"] == "hosting":
            assert f["classification"] == "informational"

    graph = client.get(f"/api/scans/{scan['id']}/graph").json()
    node_ids = {n["id"] for n in graph["nodes"]}
    assert {"target:example.com", "subdomain:www.example.com", "ip:192.0.2.55",
            "ip:2001:db8::81", "ip:203.0.113.250"} <= node_ids
    labels = {}
    for e in graph["edges"]:
        labels[e["label"]] = labels.get(e["label"], 0) + 1
    assert labels == {"subdomain_of": 6, "resolves_to": 8}
    apex_edges = [e for e in graph["edges"] if e["label"] == "resolves_to" and e["source"] == "target:example.com"]
    assert {e["target"] for e in apex_edges} == {"ip:192.0.2.55", "ip:192.0.2.56", "ip:2001:db8::55"}
    ip_node = next(n for n in graph["nodes"] if n["id"] == "ip:192.0.2.56")
    assert ip_node["data"]["asn"] == "64501" and ip_node["data"]["cloud_provider"] == "DigitalOcean"


def test_runner_rdap_404_is_honest_null_row(client):
    created = post_scan(client, "192.0.2.99")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"ips": 1, "asn": 0, "rdap": 0, "cloud_providers": 0,
                             "hosting": 0, "evidence": 2, "findings": 0}
    assert mod["summary"] == ("1 IP(s) analyzed; 0 with ASN data; 0 RDAP network record(s); "
                              "cloud/hosting indicators: none")
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["ip_addresses"][0]
    assert row["ip"] == "192.0.2.99" and row["asn"] is None and row["asn_org"] is None
    assert row["prefix"] is None and row["cloud_provider"] is None and row["is_hosting"] is None
    assert row["sources"] == ["rdap", "cymru"]
    rdap_ev = next(e for e in res["evidence"] if e["kind"] == "rdap_ip")
    assert rdap_ev["payload_json"] == {"ip": "192.0.2.99", "status": 404,
                                       "url": "https://rdap.example.test/ip/192.0.2.99",
                                       "data": None, "error": "not found"}
    cymru_ev = next(e for e in res["evidence"] if e["kind"] == "cymru_lookup")
    assert cymru_ev["payload_json"]["error"] == "no ASN mapping returned"


def test_runner_rdap_failure_recorded_but_asn_still_used(client):
    created = post_scan(client, "192.0.2.250")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["status"] == "completed"
    assert mod["counts"]["ips"] == 1 and mod["counts"]["rdap"] == 0 and mod["counts"]["asn"] == 1
    assert mod["details"]["errors"] == ["192.0.2.250: RDAP ReadTimeout: fake"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["ip_addresses"][0]
    assert row["asn"] == "64505" and row["prefix"] == "192.0.2.0/24"
    assert row["asn_org"] == "FAILTEST - Unreachable Registry Example"
    rdap_ev = next(e for e in res["evidence"] if e["kind"] == "rdap_ip")
    assert rdap_ev["payload_json"]["status"] == 0 and rdap_ev["payload_json"]["error"] == "ReadTimeout: fake"
    assert rdap_ev["payload_json"]["data"] is None


def test_runner_ipinfo_enrichment_only_with_token(client):
    r = client.put("/api/settings", json={"updates": {"api.ipinfo_token": "test-token"}})
    assert r.status_code == 200, r.text
    created = post_scan(client, "192.0.2.55")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["counts"]["ips"] == 1 and mod["counts"]["evidence"] == 3
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    row = res["ip_addresses"][0]
    assert row["region"] == "California" and row["city"] == "Los Angeles"
    assert row["isp"] == "Example Org"
    assert row["asn_org"] == "EXAMPLE-HOSTING - Example Hosting LLC"  # Cymru wins for org
    assert row["sources"] == ["rdap", "cymru", "ipinfo"]
    ipinfo_ev = next(e for e in res["evidence"] if e["kind"] == "ipinfo_lookup")
    assert ipinfo_ev["payload_json"]["data"]["city"] == "Los Angeles"
    assert ipinfo_ev["source"] == "IPinfo API (token configured)"


def test_runner_no_resolved_ips_is_honest(client):
    created = post_scan(client, "nxdomain.test", modules=["ip_intel"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "ip_intel")
    assert mod["status"] == "completed"
    assert mod["summary"] == "No IP addresses resolved for target; IP intelligence skipped"
    assert mod["counts"]["ips"] == 0
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["ip_addresses"] == [] and res["asn_information"] == [] and res["findings"] == []
