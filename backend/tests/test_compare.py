"""Phase 7: Historical scan comparison - asset category diffs and error handling."""

from __future__ import annotations

import time

from conftest import (REAL_TECH_FINGERPRINT_HTTP, _fake_lookup_cymru, _fake_probe_host,
                      _fake_sub_sources, _fake_wafw00f_scan, _fake_whatweb_scan, make_fake_cert, make_fake_dns)

from reconx.modules.builtin import cdn_detection as cdn_mod
from reconx.modules.builtin import dns_intel as dns_mod
from reconx.modules.builtin import http_analysis as http_mod
from reconx.modules.builtin import ip_intel as ip_mod
from reconx.modules.builtin import port_service as port_mod
from reconx.modules.builtin import subdomain_discovery as sub_mod
from reconx.modules.builtin import tech_fingerprint as tech_mod
from reconx.modules.builtin import tls_analysis as tls_mod
from reconx.modules.builtin import waf_detection as waf_mod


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
    body = {"target": target, "profile": "custom", "modules": modules, "mode": "active" if active else "passive"}
    if active:
        body["authorized"] = True
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    scan = wait_scan(client, r.json()["id"])
    assert scan["status"] == "completed", scan
    return scan


def test_compare_categories_added_removed_changed(client, monkeypatch):
    chain = ["dns_intel", "subdomain_discovery", "ip_intel", "http_analysis", "tech_fingerprint",
             "waf_detection", "cdn_detection", "tls_analysis", "related_assets"]
    s1 = create(client, chain, active=True)

    # ---- mutate the deterministic fakes for the second scan ----
    def patched_sources(domain: str) -> list[dict]:
        res = _fake_sub_sources(domain)
        for src in res:
            if src["source"] in ("crt.sh", "subfinder") and isinstance(src.get("hosts"), list):
                src["hosts"] = [h for h in src["hosts"] if not h.startswith("dev.")]
            if src["source"] == "crt.sh":
                src["hosts"].append(f"new.{domain}")
        return res

    def patched_collect(domain: str, **kwargs):
        col = make_fake_dns(domain)
        for q in col.queries:
            if q.qname == domain and q.rdtype == "TXT":
                q.records = [{"text": '"v=spf1 include:new.example-dns.net -all"', "ttl": 300}]
        return col

    def patched_cymru(ip: str) -> dict:
        base = _fake_lookup_cymru(ip)
        if ip == "192.0.2.55":
            base = {**base, "as_name": "EXAMPLE-HOSTING RENAMED"}
        return base

    def patched_whatweb(url: str, *, timeout_s: float = 35.0, **kwargs) -> dict:
        out = _fake_whatweb_scan(url, timeout_s=timeout_s)
        return out

    def patched_httpx(url: str, *, timeout_s: float = 25.0, **kwargs) -> dict:
        out = tech_mod_real_httpx(url, timeout_s=timeout_s)
        if url == "https://example.com/":
            out["candidates"].append({"name": "Drupal", "category": "CMS", "version": "10.2",
                                      "confidence": "probable", "source": "httpx-cli",
                                      "evidence": {"tech": "Drupal", "webserver": "nginx"}})
        return out

    def patched_fp(headers, body=None, set_cookies=None, url=None, assets=None, **kwargs):
        cands = REAL_TECH_FINGERPRINT_HTTP(headers, body, set_cookies, url)
        out = []
        for c in cands:
            if c.get("name") == "Google Tag Manager":
                continue
            if c.get("name") == "Nginx":
                c = {**c, "version": "1.25.0"}
            out.append(c)
        return out

    def patched_waf(url: str, *, timeout_s: float = 75.0, **kwargs) -> dict:
        if url == "https://example.com/":
            base = _fake_wafw00f_scan(url, timeout_s=timeout_s)
            return {**base, "entries": []}
        return _fake_wafw00f_scan(url, timeout_s=timeout_s)

    def patched_tls(host: str, port: int = 443) -> dict:
        if host == "example.com":
            return make_fake_cert(host, valid_until="2026-01-01T00:00:00Z")
        return tls_mod_real_collect(host, port)

    def patched_probe(host: str, *, target=None, client=None) -> dict:
        res = _fake_probe_host(host, target=target, client=client)
        if host == "example.com":
            for side in ("https", "http"):
                hdr = dict(res[side].get("headers") or {})
                hdr["permissions-policy"] = "geolocation=()"
                res[side]["headers"] = hdr
            sec = res.get("security") or {}
            res["security"] = {
                **sec,
                "present": sorted(set(sec.get("present") or []) | {"permissions-policy"}),
                "missing": [m for m in (sec.get("missing") or []) if m != "permissions-policy"],
                "headers": {**(sec.get("headers") or {}), "permissions_policy": "geolocation=()"},
            }
        return res

    tech_mod_real_httpx = tech_mod.httpx_cli_scan
    tls_mod_real_collect = tls_mod.collect_certificate

    monkeypatch.setattr(sub_mod, "collect_sources", patched_sources)
    monkeypatch.setattr(dns_mod, "collect_dns", patched_collect)
    monkeypatch.setattr(ip_mod, "lookup_cymru", patched_cymru)
    monkeypatch.setattr(tech_mod, "whatweb_scan", patched_whatweb)
    monkeypatch.setattr(tech_mod, "httpx_cli_scan", patched_httpx)
    monkeypatch.setattr(tech_mod, "fingerprint_from_http", patched_fp)
    monkeypatch.setattr(waf_mod, "wafw00f_scan", patched_waf)
    monkeypatch.setattr(tls_mod, "collect_certificate", patched_tls)
    monkeypatch.setattr(http_mod, "probe_host", patched_probe)

    s2 = create(client, chain, active=True)
    r = client.get(f"/api/scans/{s1['id']}/compare/{s2['id']}")
    assert r.status_code == 200, r.text
    cmp = r.json()
    assert cmp["target"] == "example.com"
    assert cmp["base"]["id"] == s1["id"] and cmp["other"]["id"] == s2["id"]
    cats = cmp["categories"]
    assert set(cats) == {"subdomains", "dns_records", "ip_addresses", "asns", "technologies", "cdn",
                         "waf", "security_headers", "tls_certificates", "http_headers", "open_ports",
                         "related_assets", "email_security", "findings"}
    assert cats["security_headers"]["status"] == "not_comparable"

    sub = cats["subdomains"]
    added_hosts = {s["hostname"] for s in sub["added"]}
    removed_hosts = {s["hostname"] for s in sub["removed"]}
    assert "new.example.com" in added_hosts
    assert "dev.example.com" in removed_hosts
    assert sub["counts"] == {"added": len(sub["added"]), "removed": len(sub["removed"]), "changed": len(sub["changed"])}

    dns = cats["dns_records"]
    assert dns["changed"], dns
    ch = next(c for c in dns["changed"] if c["key"] == "TXT|example.com")
    assert any("new.example-dns.net" in str(v) for v in ch["changes"]["values"]["after"])
    assert any("example-dns.net." in str(v) or "example-dns.net" in str(v)
               for v in ch["changes"]["values"]["before"])

    ips = cats["ip_addresses"]
    ch_ip = next(c for c in ips["changed"] if c["key"] == "192.0.2.55")
    assert ch_ip["changes"]["asn_org"] == {"before": "EXAMPLE-HOSTING - Example Hosting LLC",
                                          "after": "EXAMPLE-HOSTING RENAMED"}

    tech = cats["technologies"]
    added_tech_names = {t["name"] for t in tech["added"]}
    removed_tech_names = {t["name"] for t in tech["removed"]}
    assert "Drupal" in added_tech_names
    assert "Google Tag Manager" in removed_tech_names
    assert any(c["after"]["version"] == "1.25.0" for c in tech["changed"])

    waf = cats["waf"]
    waf_ch = next(c for c in waf["changed"] if c["key"] == "https://example.com/")
    assert waf_ch["changes"]["detected"] == {"before": True, "after": False}
    assert waf_ch["changes"]["provider"] == {"before": "Cloudflare", "after": ""}

    tls = cats["tls_certificates"]
    tls_ch = next(c for c in tls["changed"] if c["key"] == "example.com")
    assert tls_ch["changes"]["expired"] == {"before": False, "after": True}
    assert tls_ch["changes"]["valid_until"] == {"before": "2028-06-01T00:00:00Z",
                                                "after": "2026-01-01T00:00:00Z"}
    exp = {e["hostname"]: e for e in cmp["expired_certificates"]}
    assert exp["example.com"]["newly_expired"] is True
    assert exp["example.com"]["valid_until"] == "2026-01-01T00:00:00Z"
    assert exp["api.example.com"]["newly_expired"] is False   # already expired in both

    headers = cats["http_headers"]
    hdr_ch = next(c for c in headers["changed"] if c["key"] == "example.com")
    assert "permissions-policy" in hdr_ch["changes"]["present"]["after"]
    assert "permissions-policy" not in hdr_ch["changes"]["present"]["before"]
    assert "permissions-policy" in hdr_ch["changes"]["missing"]["before"]
    assert "permissions-policy" not in hdr_ch["changes"]["missing"]["after"]

    # findings changed as a consequence (waf detections removed, GTM etc.)
    assert cats["findings"]["removed"], "expected removed findings after WAF/fingerprint changes"

    totals = cmp["summary"]["totals"]
    assert totals == {k: sum(c["counts"][k] for c in cats.values()) for k in ("added", "removed", "changed")}
    assert totals["added"] >= 2 and totals["removed"] >= 2 and totals["changed"] >= 4
    # categories with no collected rows stay empty
    assert cats["open_ports"]["counts"] == {"added": 0, "removed": 0, "changed": 0}
    assert cats["related_assets"]["counts"]["added"] == 0


def test_compare_ports_and_related_assets(client, monkeypatch):
    # --- related assets: adding subdomain_discovery yields a new CNAME-derived related asset
    r1 = create(client, ["dns_intel", "related_assets"])
    r2 = create(client, ["dns_intel", "subdomain_discovery", "related_assets"])
    r = client.get(f"/api/scans/{r1['id']}/compare/{r2['id']}")
    assert r.status_code == 200, r.text
    rel = r.json()["categories"]["related_assets"]
    added_assets = {(a["asset"], a["relationship_type"]) for a in rel["added"]}
    assert ("edge.example-cdn.net", "cname_target") in added_assets
    assert rel["removed"] == []

    # --- open ports: changed discovery results on the same target
    p1 = create(client, ["port_service"], active=True)
    g1 = client.get(f"/api/scans/{p1['id']}/results").json()["open_ports"]
    assert len(g1) == 5

    def naabu2(ip: str, *, timeout_s: float = 60.0) -> dict:
        table = {"192.0.2.55": [80, 8080], "192.0.2.56": [80]}
        ports = list(table.get(ip, []))
        return {"tool": "naabu", "installed": True, "ok": True, "ports": ports, "error": None, "argv": []}

    services = {80: ("http", "nginx", "1.24.0"), 8080: ("http-proxy", "nginx", "1.25.0")}

    def nmap2(ip: str, ports=None, *, timeout_s: float = 110.0) -> dict:
        requested = sorted(set(ports)) if ports else [80]
        out_ports = []
        for port in requested:
            svc, prod, ver = services.get(port, ("unknown", "", ""))
            out_ports.append({"port": port, "protocol": "tcp", "state": "open", "service": svc,
                              "product": prod or None, "version": ver or None, "banner": f"{svc} {prod}"})
        return {"tool": "nmap", "installed": True, "ok": True, "ports": out_ports, "error": None, "argv": []}

    monkeypatch.setattr(port_mod, "run_naabu", naabu2)
    monkeypatch.setattr(port_mod, "run_nmap", nmap2)
    p2 = create(client, ["port_service"], active=True)
    r2_res = client.get(f"/api/scans/{p2['id']}/results").json()["open_ports"]
    assert len(r2_res) == 3

    r = client.get(f"/api/scans/{p1['id']}/compare/{p2['id']}")
    assert r.status_code == 200, r.text
    ports = r.json()["categories"]["open_ports"]
    assert {p["key"] for p in ports["added"]} == {"192.0.2.55:8080/tcp"}
    assert {p["key"] for p in ports["removed"]} == {"192.0.2.55:443/tcp", "192.0.2.55:8443/tcp",
                                                    "192.0.2.56:22/tcp"}
    assert ports["changed"] == []
    added = ports["added"][0]
    assert added["service"] == "http-proxy" and added["version"] == "1.25.0"


def test_compare_self_and_errors(client):
    s = create(client, ["dns_intel"])
    self_cmp = client.get(f"/api/scans/{s['id']}/compare/{s['id']}").json()
    assert self_cmp["summary"]["totals"] == {"added": 0, "removed": 0, "changed": 0}
    assert all(c["counts"] == {"added": 0, "removed": 0, "changed": 0}
               for c in self_cmp["categories"].values())

    other = create(client, ["dns_intel"], target="other.test")
    r = client.get(f"/api/scans/{s['id']}/compare/{other['id']}")
    assert r.status_code == 422 and r.json()["detail"]["code"] == "different_target"
    assert "same target" in r.json()["detail"]["message"]

    r2 = client.get(f"/api/scans/999999/compare/{s['id']}")
    assert r2.status_code == 404 and r2.json()["detail"]["code"] == "not_found"
    r3 = client.get(f"/api/scans/{s['id']}/compare/999999")
    assert r3.status_code == 404 and r3.json()["detail"]["code"] == "not_found"


def test_compare_requires_completed_scans(client):
    from reconx.db.models import Scan

    s = create(client, ["dns_intel"])
    with client.app.state.session_factory() as db:
        base = db.get(Scan, s["id"])
        pending = Scan(target_id=base.target_id, target_value="example.com", target_kind="domain",
                       profile="quick_recon", mode="passive", status="running",
                       requested_by="web", authorized=False,
                       client_id=base.client_id, project_id=base.project_id,
                       created_by_user_id=base.created_by_user_id)
        db.add(pending)
        db.commit()
        pid = pending.id
    r = client.get(f"/api/scans/{s['id']}/compare/{pid}")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "scan_not_completed"
