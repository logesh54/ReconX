"""Phase 2: DNS intelligence - collection, analysis, provider inference, runner."""

from __future__ import annotations

import time

import pytest
from conftest import REAL_COLLECT_DNS, make_fake_dns

from reconx.modules.builtin import dns_intel
from reconx.modules.builtin.dns_intel import (
    DnsCollection,
    DnsQueryResult,
    _clean_host,
    _txt_value,
    analyze_dns,
    collect_dns,
    infer_dns_provider,
)

DOMAIN = "example.com"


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


def post_dns_scan(client, target: str = DOMAIN, modules: list[str] | None = None) -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules or ["dns_intel"]})
    assert r.status_code == 201, r.text
    return r.json()


def fake_query_from_collection(collection: DnsCollection):
    """Build a query_func backed by a prepared DnsCollection."""
    answers = {(q.qname.lower().rstrip("."), q.rdtype): q for q in collection.queries}
    calls: list[tuple[str, str]] = []

    def query(qname: str, rdtype: str) -> DnsQueryResult:
        calls.append((qname, rdtype))
        hit = answers.get((qname.lower().rstrip("."), rdtype))
        if hit is None:
            return DnsQueryResult(qname=qname, rdtype=rdtype, rcode="NODATA", source="fake")
        return DnsQueryResult(qname=hit.qname, rdtype=hit.rdtype, rcode=hit.rcode,
                              records=list(hit.records), raw=hit.raw, source="fake")

    return query, calls


def make_collection(pairs: list[tuple[str, str, str, list[str]]], domain: str = DOMAIN) -> DnsCollection:
    """pairs: (qname, rdtype, rcode, [record texts])"""
    qs = []
    for qname, rdtype, rcode, texts in pairs:
        qs.append(DnsQueryResult(qname=qname, rdtype=rdtype, rcode=rcode,
                                 records=[{"text": t, "ttl": 300} for t in texts]))
    return DnsCollection(domain=domain, queries=qs)


# --------------------------------------------------------------------------- helpers
@pytest.mark.parametrize("raw,expected", [
    ('"v=spf1 -all"', "v=spf1 -all"),
    ('"part1" "part2"', "part1part2"),
    ('"v=DKIM1; p="', "v=DKIM1; p="),
    ("plain text", "plain text"),
    ("", ""),
    ('"quote \\" inside"', 'quote " inside'),
])
def test_txt_value_unquoting(raw, expected):
    assert _txt_value(raw) == expected


def test_clean_host():
    assert _clean_host("NS1.Example.COM.") == "ns1.example.com"


@pytest.mark.parametrize("nameservers,provider", [
    (["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"], "Cloudflare"),
    (["ns-123.awsdns-45.com", "ns-456.awsdns-12.org"], "Amazon Route 53"),
    (["ns01.domaincontrol.com"], "GoDaddy"),
    (["dns1.registrar-servers.com"], "Namecheap"),
    (["ns1.google.com"], "Google Cloud DNS"),
    (["ns1-01.azure-dns.com"], "Azure DNS"),
    (["ns1.digitalocean.com"], "DigitalOcean"),
    (["dns1.p01.nsone.net"], "NS1"),
    (["ns1.example-dns.net"], None),
    ([], None),
])
def test_infer_dns_provider(nameservers, provider):
    assert infer_dns_provider(nameservers) == provider


def test_infer_dns_provider_requires_label_boundary():
    # "notcloudflare.com" is not a Cloudflare nameserver
    assert infer_dns_provider(["ns1.notcloudflare.com"]) is None
    assert infer_dns_provider(["ns1.cloudflare.com.evil.test"]) is None


# --------------------------------------------------------------------------- collect
def test_collect_dns_query_plan_and_dedupe():
    query, calls = fake_query_from_collection(make_fake_dns(DOMAIN))
    collection = REAL_COLLECT_DNS(DOMAIN, query_func=query)

    # 8 base types + 10 SRV + _dmarc + 10 DKIM selectors + 2 NS x (A, AAAA) + 5 PTR = 38
    assert len(collection.queries) == 38
    assert len(calls) == 38
    keys = [(q.qname, q.rdtype) for q in collection.queries]
    assert len(set(keys)) == 38  # no duplicate queries
    ptr = [q for q in collection.queries if q.rdtype == "PTR"]
    assert len(ptr) == 5
    assert "55.2.0.192.in-addr.arpa" in {q.qname for q in ptr}
    srv = [q for q in collection.queries if q.rdtype == "SRV"]
    assert len(srv) == 10 and "_sip._tcp.example.com" in {q.qname for q in srv}
    dkim = [q for q in collection.queries if q.rdtype == "TXT" and "_domainkey." in q.qname]
    assert len(dkim) == 10
    assert any(q.qname == "_dmarc.example.com" for q in collection.queries)
    # nameserver addresses were queried
    assert ("ns1.example-dns.net", "A") in calls and ("ns2.example-dns.net", "AAAA") in calls


def test_collect_dns_respects_deadline():
    query, calls = fake_query_from_collection(make_fake_dns(DOMAIN))
    collection = REAL_COLLECT_DNS(DOMAIN, query_func=query, deadline_s=-1)
    assert collection.queries == [] and calls == []


def test_collect_dns_isolates_query_exceptions():
    base = make_fake_dns(DOMAIN)
    query, _ = fake_query_from_collection(base)

    def flaky(qname: str, rdtype: str) -> DnsQueryResult:
        if rdtype == "A" and qname == DOMAIN:
            raise RuntimeError("resolver blew up")
        return query(qname, rdtype)

    collection = REAL_COLLECT_DNS(DOMAIN, query_func=flaky)
    a_results = [q for q in collection.queries if q.rdtype == "A" and q.qname == DOMAIN]
    assert len(a_results) == 1
    assert a_results[0].rcode == "ERROR:RuntimeError"
    assert len(collection.queries) > 20  # the rest of the plan still ran


# --------------------------------------------------------------------------- analysis
def test_analyze_full_fake_collection():
    collection = make_fake_dns(DOMAIN)
    a = analyze_dns(DOMAIN, collection.queries)
    assert a["dns_status"] == "resolved"
    assert a["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert a["nameserver_ips"]["ns1.example-dns.net"] == ["198.51.100.53"]
    assert a["nameserver_ips"]["ns2.example-dns.net"] == ["198.51.100.54"]
    assert a["a"] == ["192.0.2.55", "192.0.2.56"]
    assert a["aaaa"] == ["2001:db8::55"]
    assert a["mx"] == ["10 mail.example-dns.net."]
    assert a["caa"] == ['0 issue "letsencrypt.org"']
    assert a["dnssec"] is True and a["ds_records"]
    assert a["provider"] is None
    assert a["spf"] == "v=spf1 include:_spf.example-dns.net -all"
    assert a["dmarc"].startswith("v=DMARC1")
    assert a["dkim"] == [{
        "selector": "default",
        "record": "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDfake",
        "key_present": True,
    }]
    assert a["email_signals"] == {"spf": True, "dmarc": True, "dkim_selectors": ["default"]}
    assert a["ptr"]["55.2.0.192.in-addr.arpa"] == ["host.example-dns.net."]
    assert a["queries"] == 13


def test_analyze_nxdomain_collection():
    a = analyze_dns("nxdomain.test", make_fake_dns("nxdomain.test", nxdomain=True).queries)
    assert a["dns_status"] == "nxdomain"
    assert a["nameservers"] == [] and a["a"] == [] and a["aaaa"] == []
    assert a["provider"] is None and a["dnssec"] is False
    assert a["spf"] is None and a["dmarc"] is None and a["dkim"] == []


def test_analyze_provider_and_missing_email_signals():
    collection = make_collection([
        (DOMAIN, "NS", "NOERROR", ["elliott.ns.cloudflare.com.", "hera.ns.cloudflare.com."]),
        (DOMAIN, "A", "NOERROR", ["203.0.113.10"]),
    ])
    a = analyze_dns(DOMAIN, collection.queries)
    assert a["provider"] == "Cloudflare"
    assert a["dns_status"] == "resolved"
    assert a["dnssec"] is False
    assert a["spf"] is None and a["dmarc"] is None and a["dkim"] == []
    assert a["nameserver_ips"] == {}


def test_analyze_dkim_empty_key_is_flagged_as_no_key():
    collection = make_collection([
        (DOMAIN, "A", "NOERROR", ["203.0.113.10"]),
        (f"s1._domainkey.{DOMAIN}", "TXT", "NOERROR", ['"v=DKIM1; p="']),
    ])
    a = analyze_dns(DOMAIN, collection.queries)
    assert a["dkim"][0]["selector"] == "s1"
    assert a["dkim"][0]["key_present"] is False
    assert a["email_signals"]["dkim_selectors"] == ["s1"]


def test_analyze_status_error_and_no_answer():
    a = analyze_dns(DOMAIN, make_collection([(DOMAIN, "A", "TIMEOUT", [])]).queries)
    assert a["dns_status"] == "error"
    a = analyze_dns(DOMAIN, make_collection([(DOMAIN, "A", "NODATA", [])]).queries)
    assert a["dns_status"] == "no_answer"
    a = analyze_dns(DOMAIN, make_collection([]).queries)
    assert a["dns_status"] == "no_answer"


def test_analyze_srv_records():
    collection = make_collection([
        (DOMAIN, "A", "NOERROR", ["203.0.113.10"]),
        ("_sip._tcp.example.com", "SRV", "NOERROR", ["10 60 5060 sip.example.com."]),
    ])
    a = analyze_dns(DOMAIN, collection.queries)
    assert a["srv"] == [{"name": "_sip._tcp.example.com", "target": "10 60 5060 sip.example.com."}]


# --------------------------------------------------------------------------- runner
def test_runner_full_dns_pipeline_with_real_collect(client, monkeypatch):
    """collect_dns + analyze_dns + DB/evidence persistence, with a fake resolver."""
    fake = make_fake_dns(DOMAIN)
    query, _ = fake_query_from_collection(fake)
    monkeypatch.setattr(dns_intel, "collect_dns", lambda domain, **kw: REAL_COLLECT_DNS(domain, query_func=query))

    created = post_dns_scan(client)
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "dns_intel")
    assert mod["status"] == "completed"
    assert mod["counts"]["record_sets"] == 13
    assert mod["counts"]["records"] == 15
    assert mod["counts"]["findings"] == 0  # fake domain has SPF+DMARC+DKIM+DS+no provider match
    assert mod["counts"]["nameservers"] == 2
    assert "DNS resolved" in mod["summary"] and "DNSSEC enabled" in mod["summary"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["dns_records"]
    assert len(rows) == 13
    by_type: dict[str, list[dict]] = {}
    for row in rows:
        by_type.setdefault(row["record_type"], []).append(row)
    assert sorted(by_type) == ["A", "AAAA", "CAA", "DS", "MX", "NS", "PTR", "SOA", "TXT"]
    assert len(by_type["TXT"]) == 3
    assert by_type["A"][0]["values"] == ["192.0.2.55", "192.0.2.56"]
    assert by_type["A"][0]["ttl"] == 300
    dmarc_row = next(r for r in by_type["TXT"] if r["name"] == "_dmarc.example.com")
    assert dmarc_row["values"][0].startswith('"v=DMARC1')
    assert by_type["PTR"][0]["name"] == "55.2.0.192.in-addr.arpa"

    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("dns_response") == 13
    assert kinds.count("dns_analysis") == 1
    analysis_ev = next(e for e in res["evidence"] if e["kind"] == "dns_analysis")
    assert analysis_ev["source"] == "reconx.dns_intel"
    assert analysis_ev["payload_json"]["nameservers"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert analysis_ev["payload_json"]["email_signals"]["spf"] is True
    resp_ev = next(e for e in res["evidence"] if e["kind"] == "dns_response")
    assert resp_ev["source"].startswith("DNS (") and resp_ev["payload_json"]["response"]
    assert res["findings"] == []


def test_runner_nxdomain_observation(client, monkeypatch):
    monkeypatch.setattr(dns_intel, "collect_dns",
                        lambda domain, **kw: make_fake_dns(domain, nxdomain=True))
    created = post_dns_scan(client, "nxdomain.test")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "dns_intel")
    assert mod["status"] == "completed"
    assert "nxdomain" in mod["summary"]
    assert mod["counts"]["record_sets"] == 0

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["dns_records"] == []
    titles = {f["title"] for f in res["findings"]}
    assert "Domain does not resolve in DNS (NXDOMAIN)" in titles
    f = next(f for f in res["findings"] if f["title"].startswith("Domain does not resolve"))
    assert f["classification"] == "observation" and f["confidence"] == "high"
    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("dns_response") == 1  # the primary A query documented
    assert kinds.count("dns_analysis") == 1


def test_runner_emits_provider_dnssec_email_observations(client, monkeypatch):
    collection = make_collection([
        (DOMAIN, "NS", "NOERROR", ["elliott.ns.cloudflare.com.", "hera.ns.cloudflare.com."]),
        (DOMAIN, "A", "NOERROR", ["203.0.113.10"]),
    ])
    monkeypatch.setattr(dns_intel, "collect_dns", lambda domain, **kw: collection)
    created = post_dns_scan(client)
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "dns_intel")
    assert mod["status"] == "completed"
    assert mod["counts"]["findings"] == 4
    assert "provider Cloudflare" in mod["summary"] and "DNSSEC not detected" in mod["summary"]

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    by_title = {f["title"]: f for f in res["findings"]}
    assert "DNS provider identified: Cloudflare" in by_title
    assert "DNSSEC not enabled" in by_title
    assert "No SPF record found" in by_title
    assert "No DMARC record found" in by_title
    prov = by_title["DNS provider identified: Cloudflare"]
    assert prov["classification"] == "informational" and prov["confidence"] == "medium"
    assert "heuristic" in (prov["description"] or "").lower()
    for f in res["findings"]:
        assert f["classification"] in ("informational", "observation")  # never "confirmed" vulns here
        assert f["severity"] == "info"
        assert f["module"] == "dns_intel" and f["evidence_id"]
    # nameserver rows from NS query were stored (NS + A)
    assert {r["record_type"] for r in res["dns_records"]} == {"NS", "A"}


def test_runner_dkim_empty_key_observation(client, monkeypatch):
    collection = make_collection([
        (DOMAIN, "A", "NOERROR", ["203.0.113.10"]),
        (DOMAIN, "TXT", "NOERROR", ['"v=spf1 -all"']),
        (f"_dmarc.{DOMAIN}", "TXT", "NOERROR", ['"v=DMARC1; p=reject"']),
        (DOMAIN, "DS", "NOERROR", ["1 13 2 ABCD"]),
        (f"default._domainkey.{DOMAIN}", "TXT", "NOERROR", ['"v=DKIM1; p="']),
    ])
    monkeypatch.setattr(dns_intel, "collect_dns", lambda domain, **kw: collection)
    created = post_dns_scan(client)
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "dns_intel")
    assert mod["counts"]["findings"] == 1
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    f = res["findings"][0]
    assert f["title"] == "DKIM record(s) present without a public key (default)"
    assert f["classification"] == "observation" and f["confidence"] == "high"
