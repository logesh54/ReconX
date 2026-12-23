"""Phase 6 API: ports and related-assets endpoints, result serializers, dashboard, graph enrichment."""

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


def create_scan(client, modules: list[str], target: str = "example.com", *,
                mode: str = "passive", authorized: bool = False) -> dict:
    body = {"target": target, "profile": "custom", "modules": modules, "mode": mode}
    if authorized:
        body["authorized"] = True
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def run_port_chain(client) -> dict:
    return create_scan(client, ["subdomain_discovery", "port_service"], mode="active", authorized=True)


def run_related_chain(client) -> dict:
    return create_scan(client, ["domain_intel", "dns_intel", "subdomain_discovery", "ip_intel",
                                "cdn_detection", "related_assets"])


def test_intel_ports_latest_and_filters(client):
    s1 = run_port_chain(client)
    items = client.get("/api/intel/ports").json()["items"]
    assert len(items) == 6
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    by_key = {(i["ip"], i["port"]): i for i in items}
    assert sorted(by_key) == [("192.0.2.55", 80), ("192.0.2.55", 443), ("192.0.2.55", 8443),
                              ("192.0.2.56", 22), ("192.0.2.56", 80), ("192.0.2.82", 8443)]
    p = by_key[("192.0.2.55", 443)]
    assert p["protocol"] == "tcp" and p["state"] == "open" and p["service"] == "https"
    assert p["product"] == "nginx" and p["version"] == "1.24.0" and p["banner"] == "https nginx 1.24.0"
    assert p["source"] == "naabu+nmap" and p["collected_at"]
    assert "evidence_json" not in p

    assert len(client.get("/api/intel/ports", params={"target": "example.com"}).json()["items"]) == 6
    assert client.get("/api/intel/ports", params={"target": "other.test"}).json()["items"] == []
    one = client.get("/api/intel/ports", params={"scan_id": s1["id"]}).json()
    assert one["scan_id"] == s1["id"] and one["target"] == "example.com" and len(one["items"]) == 6
    assert client.get("/api/intel/ports", params={"scan_id": 999999}).status_code == 404
    assert len(client.get("/api/intel/ports", params={"limit": 2}).json()["items"]) == 2

    # second scan only scans the apex IPs -> those keys move to s2; 192.0.2.82:8443 stays from s1
    s2 = create_scan(client, ["port_service"], mode="active", authorized=True)
    items2 = client.get("/api/intel/ports").json()["items"]
    assert len(items2) == 6
    by_key2 = {(i["ip"], i["port"]): i for i in items2}
    assert by_key2[("192.0.2.55", 443)]["scan_id"] == s2["id"]
    assert by_key2[("192.0.2.56", 22)]["scan_id"] == s2["id"]
    assert by_key2[("192.0.2.82", 8443)]["scan_id"] == s1["id"]


def test_intel_related_latest_and_filters(client):
    s1 = run_related_chain(client)
    payload = client.get("/api/intel/related").json()
    items = payload["items"]
    assert len(items) == 9
    assert all(i["scan_id"] == s1["id"] and i["target"] == "example.com" for i in items)
    assert all(i["scan_created_at"] for i in items)
    by_key = {(i["asset"], i["relationship_type"]): i for i in items}
    ns = by_key[("example-dns.net", "nameserver_domain")]
    assert ns["asset_type"] == "domain" and ns["confidence"] == "medium"
    assert ns["discovery_source"] == "dns_intel,rdap_domain"
    assert ns["evidence"]["hosts"] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert by_key[("edge.example-cdn.net", "cname_target")]["evidence"]["hostname"] == "api.example.com"
    assert ("www.example.com.akamaiedge.net", "cname_target") not in by_key
    assert by_key[("AS64502", "ip_network")]["asset_type"] == "asn"
    assert "evidence_json" not in ns

    assert len(client.get("/api/intel/related", params={"target": "example.com"}).json()["items"]) == 9
    assert client.get("/api/intel/related", params={"target": "other.test"}).json()["items"] == []
    one = client.get("/api/intel/related", params={"scan_id": s1["id"]}).json()
    assert one["scan_id"] == s1["id"] and one["target"] == "example.com" and len(one["items"]) == 9
    assert client.get("/api/intel/related", params={"scan_id": 999999}).status_code == 404
    assert len(client.get("/api/intel/related", params={"limit": 3}).json()["items"]) == 3

    # a narrower second scan for the same target only refreshes its own relationships
    s2 = create_scan(client, ["dns_intel", "related_assets"])
    items2 = client.get("/api/intel/related").json()["items"]
    assert len(items2) == 9
    by_key2 = {(i["asset"], i["relationship_type"]): i for i in items2}
    assert by_key2[("example-dns.net", "nameserver_domain")]["scan_id"] == s2["id"]
    assert by_key2[("example-dns.net", "mail_exchange_domain")]["scan_id"] == s2["id"]
    assert by_key2[("edge.example-cdn.net", "cname_target")]["scan_id"] == s1["id"]
    assert by_key2[("AS64500", "ip_network")]["scan_id"] == s1["id"]

    # a different target's rows stay separate
    s3 = create_scan(client, ["domain_intel", "dns_intel", "related_assets"], target="strong.test")
    assert s3["status"] == "completed"
    all_items = client.get("/api/intel/related").json()["items"]
    assert len([i for i in all_items if i["target"] == "strong.test"]) == 2
    assert len([i for i in all_items if i["target"] == "example.com"]) == 9


def test_p6_results_serializers_dashboard_and_graph(client):
    s_ports = run_port_chain(client)
    s_rel = create_scan(client, ["dns_intel", "related_assets"])

    res = client.get(f"/api/scans/{s_ports['id']}/results").json()
    assert len(res["open_ports"]) == 6 and res["related_assets"] == []
    prow = res["open_ports"][0]
    assert set(prow) >= {"id", "scan_id", "ip", "port", "protocol", "state", "service", "product",
                         "version", "banner", "source", "collected_at"}
    rel_res = client.get(f"/api/scans/{s_rel['id']}/results").json()
    assert len(rel_res["related_assets"]) == 2 and rel_res["open_ports"] == []
    rrow = rel_res["related_assets"][0]
    assert set(rrow) >= {"id", "scan_id", "asset", "asset_type", "relationship_type",
                         "discovery_source", "evidence", "confidence", "collected_at"}
    assert isinstance(rrow["evidence"], dict)

    d = client.get("/api/dashboard").json()
    assert d["stats"]["open_ports"] == 6
    assert d["stats"]["related_assets"] == 1  # one distinct asset value (example-dns.net)
    assert d["phase"] == 9 and d["version"] == "0.9.0"

    # graph enrichment: one shared port node per protocol/port linked from every
    # exposing IP (no repeated "80/tcp" / "443/tcp" cards)
    g = client.get(f"/api/scans/{s_ports['id']}/graph").json()
    node_ids = {n["id"] for n in g["nodes"]}
    port_ids = {i for i in node_ids if i.startswith("port:")}
    assert port_ids == {"port:tcp:22", "port:tcp:80", "port:tcp:443", "port:tcp:8443"}
    assert "ip:192.0.2.55" in node_ids
    pnode = next(n for n in g["nodes"] if n["id"] == "port:tcp:443")
    assert pnode["type"] == "port" and pnode["label"] == "443/tcp https"
    assert pnode["data"]["product"] == "nginx" and pnode["data"]["version"] == "1.24.0"
    assert pnode["data"]["host_count"] == 1 and pnode["data"]["ips"] == ["192.0.2.55"]
    p80 = next(n for n in g["nodes"] if n["id"] == "port:tcp:80")
    assert p80["label"] == "80/tcp http"
    assert p80["data"]["host_count"] == 2
    assert p80["data"]["ips"] == ["192.0.2.55", "192.0.2.56"]
    p8443 = next(n for n in g["nodes"] if n["id"] == "port:tcp:8443")
    assert p8443["data"]["host_count"] == 2
    assert p8443["data"]["ips"] == ["192.0.2.55", "192.0.2.82"]
    exposes = [e for e in g["edges"] if e["label"] == "exposes"]
    assert len(exposes) == 6
    assert {e["target"] for e in exposes} == port_ids
    assert any(e["source"] == "ip:192.0.2.55" and e["target"] == "port:tcp:80" for e in exposes)
    assert any(e["source"] == "ip:192.0.2.56" and e["target"] == "port:tcp:80" for e in exposes)
    # no duplicate port node ids or duplicate edge triples
    assert len(node_ids) == len(g["nodes"])
    edge_keys = [(e["source"], e["target"], e["label"]) for e in g["edges"]]
    assert len(edge_keys) == len(set(edge_keys))

    # graph enrichment: related assets under the target node
    g2 = client.get(f"/api/scans/{s_rel['id']}/graph").json()
    rnode = next(n for n in g2["nodes"] if n["id"] == "related:domain:example-dns.net")
    assert rnode["type"] == "related" and rnode["label"] == "example-dns.net"
    assert rnode["data"]["asset_type"] == "domain"
    rel_edges = {(e["label"], e["source"], e["target"]) for e in g2["edges"] if e["source"] == "target:example.com"}
    assert ("nameserver_domain", "target:example.com", "related:domain:example-dns.net") in rel_edges
    assert ("mail_exchange_domain", "target:example.com", "related:domain:example-dns.net") in rel_edges


def test_p6_graph_enrichment_cdn_waf_tech_tls(client):
    scan = create_scan(client, ["subdomain_discovery", "tls_analysis", "cdn_detection",
                                "waf_detection", "tech_fingerprint", "http_analysis"],
                       mode="active", authorized=True)
    g = client.get(f"/api/scans/{scan['id']}/graph").json()
    ids = {n["id"] for n in g["nodes"]}
    labels = {(e["label"], e["target"]) for e in g["edges"]}
    assert "certificate:" in " ".join(ids) or any(i.startswith("certificate:") for i in ids)
    certs = [i for i in ids if i.startswith("certificate:")]
    assert len(certs) == 4  # api, dev, example, www (ghost had no TLS)
    assert any(i.startswith("cdn:Cloudflare") or i == "cdn:Cloudflare" for i in ids)
    assert "waf:Cloudflare" in ids
    assert any(i.startswith("tech:") for i in ids)
    assert any(lbl == "presents_certificate" for lbl, _ in labels)
    assert ("served_via_cdn", "cdn:Cloudflare") in labels
    assert ("protected_by_waf", "waf:Cloudflare") in labels
    assert any(lbl == "uses_technology" for lbl, _ in labels)


def test_intel_technology_grouped_across_hosts(client):
    scan = create_scan(client, ["subdomain_discovery", "http_analysis", "tech_fingerprint"],
                       mode="active", authorized=True)
    raw = client.get("/api/intel/technology", params={"scan_id": scan["id"]}).json()["items"]
    assert len(raw) == 12
    grouped_res = client.get("/api/intel/technology", params={"scan_id": scan["id"], "group": 1})
    assert grouped_res.status_code == 200
    grouped = grouped_res.json()["items"]
    names = [i["name"].lower() for i in grouped]
    assert len(names) == len(set(names))
    assert len(grouped) < len(raw)
    raw_names = {i["name"].lower() for i in raw}
    assert set(names) == raw_names
    raw_counts: dict[str, set[str]] = {}
    for row in raw:
        raw_counts.setdefault(row["name"].lower(), set()).add(row["url"])
    for item in grouped:
        key = item["name"].lower()
        assert item["host_count"] == len(item["hosts"])
        assert item["url_count"] == len(item["urls"])
        assert set(item["urls"]) == raw_counts[key]
        assert item["urls"] and item["hosts"] and item["sources"]
        assert isinstance(item["evidence"]["evidence"], list)
        assert item["confidence"] in ("confirmed", "probable")
        assert item["source"] == "+".join(item["sources"])
    cf = next(i for i in grouped if i["name"] == "Cloudflare")
    assert cf["confidence"] == "confirmed"
    assert cf["sources"] and "whatweb" in cf["sources"]
    assert "api.example.com" in cf["hosts"]
    # Generic latest view stays compatible, grouped view also filters by target.
    latest_grouped = client.get("/api/intel/technology", params={"group": 1}).json()["items"]
    assert len({i["name"].lower() for i in latest_grouped}) == len(latest_grouped)
    assert client.get("/api/intel/technology", params={"target": "other.test", "group": 1}).json()["items"] == []
