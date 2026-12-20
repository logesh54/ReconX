"""Phase 5: Email security - SPF / DMARC / DKIM / MX parsers, analysis and runner."""

from __future__ import annotations

import time

import pytest
from conftest import (REAL_EMAIL_ANALYZE, REAL_EMAIL_PARSE_DKIM, REAL_EMAIL_PARSE_DMARC,
                      REAL_EMAIL_PARSE_MX, REAL_EMAIL_PARSE_SPF)

from reconx.modules.builtin import email_security as email_mod
from reconx.modules.builtin.email_security import (DKIM_SELECTORS, analyze_email, collect_email_records,
                                                    parse_dkim, parse_dmarc, parse_mx, parse_spf)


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


def start_scan(client, target: str, modules: list[str] | None = None) -> dict:
    body = {"target": target, "profile": "custom", "modules": modules or ["email_security"]}
    r = client.post("/api/scans", json=body)
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- MX
def test_parse_mx_sorts_and_normalizes():
    out = parse_mx(["20 mail2.example.com.", "10 Mail.Example.COM", "bogus", "x mail3.example.com"])
    assert out == [{"preference": 10, "exchange": "mail.example.com"},
                   {"preference": 20, "exchange": "mail2.example.com"}]
    assert parse_mx([]) == []
    assert parse_mx(None) == []


# --------------------------------------------------------------------------- SPF
def test_parse_spf_hardfail_full():
    rec = "v=spf1 include:_spf.example.com mx:mail.example.com a ptr ip4:192.0.2.10 -all"
    spf = parse_spf([rec])
    assert spf is not None
    assert spf["all"] == "hardfail" and spf["all_qualifier"] == "-"
    assert spf["lookups"] == 4  # include, mx:, a, ptr (ip4 is not a DNS-lookup mechanism)
    assert spf["lookup_limit_exceeded"] is False
    assert spf["issues"] == []
    assert spf["record"] == rec
    assert spf["records"] == 1


def test_parse_spf_hardfail_exact_lookups():
    rec = "v=spf1 include:a.test include:b.test a mx:mx.test ptr exists:%{i}.x.test ip4:192.0.2.1 -all"
    spf = parse_spf([rec])
    assert spf["lookups"] == 6  # include x2, a, mx:, ptr, exists:
    assert spf["issues"] == []


@pytest.mark.parametrize("record,expected_all,expected_code", [
    ("v=spf1 mx -all", "hardfail", None),
    ("v=spf1 mx ~all", "softfail", "softfail_policy"),
    ("v=spf1 mx ?all", "neutral", "neutral_policy"),
    ("v=spf1 mx +all", "pass_all", "allow_all"),
    ("v=spf1 mx all", "pass_all", "allow_all"),
    ("v=spf1 mx", "none", "no_all_mechanism"),
])
def test_parse_spf_all_qualifiers(record, expected_all, expected_code):
    spf = parse_spf([record])
    assert spf["all"] == expected_all
    codes = [i["code"] for i in spf["issues"]]
    if expected_code:
        assert expected_code in codes
    else:
        assert codes == []


def test_parse_spf_multiple_records_and_lookup_limit():
    recs = ["v=spf1 include:s1.test -all", "v=spf1 include:s2.test ~all"]
    spf = parse_spf(recs)
    assert spf["records"] == 2 and spf["all"] == "hardfail"
    assert [i["code"] for i in spf["issues"]] == ["multiple_records"]

    includes = " ".join(f"include:h{i}.test" for i in range(11))
    spf2 = parse_spf([f"v=spf1 {includes} redirect=_spf.example.com"])
    assert spf2["lookups"] == 12 and spf2["lookup_limit_exceeded"] is True
    assert any(i["code"] == "lookup_limit_exceeded" for i in spf2["issues"])


def test_parse_spf_missing_and_non_spf_txt():
    assert parse_spf([]) is None
    assert parse_spf(["google-site-verification=abc", "v=dmarc1; p=none"]) is None
    assert parse_spf(["  V=SPF1 -all "])["all"] == "hardfail"


# --------------------------------------------------------------------------- DMARC
def test_parse_dmarc_full_reject():
    rec = "v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com; adkim=s; aspf=r; fo=1"
    d = parse_dmarc([rec])
    assert d["policy"] == "reject" and d["subdomain_policy"] == "quarantine"
    assert d["pct"] == 100 and d["adkim"] == "s" and d["aspf"] == "r"
    assert d["rua"] == "mailto:dmarc@example.com"
    assert d["tags"]["fo"] == "1" and d["records"] == 1 and d["issues"] == []


def test_parse_dmarc_none_and_missing_policy():
    d = parse_dmarc(["v=DMARC1; p=none; pct=50"])
    assert d["policy"] == "none" and d["pct"] == 50 and d["issues"] == []
    d2 = parse_dmarc(["v=DMARC1; rua=mailto:x@example.com"])
    assert d2["policy"] is None
    assert [i["code"] for i in d2["issues"]] == ["missing_policy"]
    assert d2["pct"] is None


def test_parse_dmarc_invalid_policy_pct_and_multi():
    d = parse_dmarc(["v=DMARC1; p=bogus; pct=abc"])
    codes = [i["code"] for i in d["issues"]]
    assert codes == ["invalid_policy", "invalid_pct"]
    assert d["policy"] == "bogus" and d["pct"] is None
    d2 = parse_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"])
    assert d2["records"] == 2
    assert [i["code"] for i in d2["issues"]] == ["multiple_records"]


def test_parse_dmarc_missing_and_case():
    assert parse_dmarc([]) is None
    assert parse_dmarc(["v=DMARC2; p=none"]) is None
    d = parse_dmarc(["  V=DMARC1 ; P = Reject ;"])
    assert d["policy"] == "reject"


# --------------------------------------------------------------------------- DKIM
def test_parse_dkim_valid_and_tags():
    out = parse_dkim({"default": ["v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG"], "google": ["v=DKIM1; p=abc; k=ed25519"]})
    assert [d["selector"] for d in out] == ["default", "google"]
    d = out[0]
    assert d["key_present"] is True and d["key_type"] == "rsa" and d["hash"] == "sha256"
    assert d["record"].startswith("v=DKIM1")
    assert out[1]["key_type"] == "ed25519"


def test_parse_dkim_empty_key_revoked_and_non_dkim():
    out = parse_dkim({"default": ["v=DKIM1; k=rsa; p="], "bad": ["v=DKIM2; p=abc"], "junk": ["hello world"]})
    assert len(out) == 1 and out[0]["selector"] == "default" and out[0]["key_present"] is False
    assert parse_dkim({}) == []
    # record without v= but with p= is accepted; second record for a selector is ignored
    out2 = parse_dkim({"s1": ["v=spf1 -all", "k=rsa; p=XYZ"], "s2": ["p=first", "p=second"]})
    by_sel = {d["selector"]: d for d in out2}
    assert by_sel["s1"]["key_present"] is True and by_sel["s2"]["record"] == "p=first"


# --------------------------------------------------------------------------- analyze_email (with real fakes table)
def test_analyze_example_com_clean():
    raw = collect_email_records("example.com")
    a = REAL_EMAIL_ANALYZE("example.com", raw)
    assert a["spf"]["all"] == "hardfail" and a["spf"]["lookups"] == 1
    assert a["dmarc"]["policy"] == "reject" and a["dmarc"]["pct"] == 100
    assert len(a["dkim"]) == 1 and a["dkim"][0]["selector"] == "default"
    assert a["dnssec"] is True
    assert a["mx"] == [{"preference": 10, "exchange": "mail.example.com"}]
    assert a["findings"] == []


def test_analyze_strong_test_clean():
    a = analyze_email("strong.test", collect_email_records("strong.test"))
    assert a["spf"]["all"] == "hardfail" and a["dmarc"]["policy"] == "quarantine"
    assert a["dkim"] and a["dnssec"] is True and a["findings"] == []


def test_analyze_weak_test_findings():
    a = analyze_email("weak.test", collect_email_records("weak.test"))
    assert a["spf"]["all"] == "pass_all" and a["spf"]["records"] == 2
    assert a["dmarc"]["policy"] == "none" and a["dmarc"]["pct"] == 50
    assert a["dnssec"] is False and a["dkim"] == []
    by_title = {f["title"]: f for f in a["findings"]}
    assert len(by_title) == 8
    assert "Multiple SPF records found for weak.test" in by_title
    assert "SPF record allows all senders (+all) for weak.test" in by_title
    assert "DMARC policy is monitor-only (p=none) for weak.test" in by_title
    assert "DMARC applies to only 50% of messages for weak.test" in by_title
    assert "No DKIM TXT records found at common selectors for weak.test" in by_title
    assert "DNSSEC not enabled for weak.test" in by_title
    assert "No MX records published for weak.test" in by_title
    assert "Potential email spoofing exposure for weak.test" in by_title
    exp = by_title["Potential email spoofing exposure for weak.test"]
    assert exp["severity"] == "medium" and exp["classification"] == "observation"
    assert "multiple SPF records" in exp["description"] and "DMARC p=none" in exp["description"]
    assert "not proof of exploitability" in exp["description"]
    assert by_title["Multiple SPF records found for weak.test"]["classification"] == "confirmed"
    assert by_title["DMARC applies to only 50% of messages for weak.test"]["classification"] == "observation"


def test_analyze_missing_test_findings():
    a = analyze_email("missing.test", collect_email_records("missing.test"))
    assert a["spf"] is None and a["dmarc"] is None and a["dkim"] == [] and a["dnssec"] is False
    titles = [f["title"] for f in a["findings"]]
    assert "No SPF record found for missing.test" in titles
    assert "No DMARC record found for missing.test" in titles
    assert "No DKIM TXT records found at common selectors for missing.test" in titles
    assert "DNSSEC not enabled for missing.test" in titles
    assert "No MX records published for missing.test" not in titles
    assert "Potential email spoofing exposure for missing.test" in titles
    assert len(titles) == 5
    no_spf = next(f for f in a["findings"] if f["title"].startswith("No SPF record"))
    assert no_spf["classification"] == "confirmed" and no_spf["severity"] == "low"


def test_analyze_nxdomain_domain():
    raw = collect_email_records("nxdomain.test")
    assert len(raw["queries"]) == 14  # MX, TXT, _dmarc, 10 DKIM selectors, DS
    assert all(q["rcode"] == "NXDOMAIN" for q in raw["queries"])
    a = analyze_email("nxdomain.test", raw)
    assert a["mx"] == [] and a["spf"] is None and a["dmarc"] is None and a["dnssec"] is False
    titles = [f["title"] for f in a["findings"]]
    assert "No MX records published for nxdomain.test" in titles
    assert "Potential email spoofing exposure for nxdomain.test" in titles
    assert len(titles) == 6


def test_analyze_revoked_dkim_and_softfail_and_policy_edge_cases():
    raw = {"mx": [], "ds": [],
           "txt": ["v=spf1 mx ~all"],
           "dmarc_txt": ["v=DMARC1; rua=mailto:x@example.com"],
           "dkim": {"default": ["v=DKIM1; k=rsa; p="]}}
    a = analyze_email("edge.test", raw)
    titles = {f["title"]: f for f in a["findings"]}
    assert "SPF policy uses softfail (~all) for edge.test" in titles
    assert titles["SPF policy uses softfail (~all) for edge.test"]["severity"] == "info"
    assert "DKIM selector 'default' has an empty public key (edge.test)" in titles
    assert titles["DKIM selector 'default' has an empty public key (edge.test)"]["classification"] == "confirmed"
    assert "DMARC record has no policy tag for edge.test" in titles
    # softfail alone does not count as spoofing exposure, but missing DMARC policy does
    assert "Potential email spoofing exposure for edge.test" in titles


def test_analyze_multiple_empty_dkim_records_collapse_to_one_finding():
    raw = {"mx": [{"10 mx.edge.test"}], "ds": ["1 2 3 4"], "txt": ["v=spf1 -all"],
           "dmarc_txt": ["v=DMARC1; p=reject"],
           "dkim": {"default": ["v=DKIM1; p="], "google": ["v=DKIM1; p="], "s1": ["v=DKIM1; p="]}}
    raw["mx"] = ["10 mx.edge.test"]
    a = analyze_email("edge.test", raw)
    assert len(a["dkim"]) == 3
    dkim_findings = [f for f in a["findings"] if "DKIM" in f["title"]]
    assert len(dkim_findings) == 1
    f = dkim_findings[0]
    assert f["title"] == "DKIM records for 3 selectors have an empty public key (edge.test)"
    assert "default, google, s1" in f["description"]
    assert f["severity"] == "low" and f["classification"] == "confirmed"


def test_runner_summary_for_wildcard_empty_dkim(client, monkeypatch):
    from conftest import _fake_email_dns_lookup

    def lookup(name, rdtype, *, timeout=5.0):
        if name.endswith("_domainkey.wild.test"):
            return "NOERROR", ["v=DKIM1; p="]
        table = {("wild.test", "MX"): ("NOERROR", ["10 mx.wild.test"]),
                 ("wild.test", "TXT"): ("NOERROR", ["v=spf1 -all"]),
                 ("_dmarc.wild.test", "TXT"): ("NOERROR", ["v=DMARC1; p=reject"]),
                 ("wild.test", "DS"): ("NOERROR", ["1 2 3 4"])}
        return table.get((name, rdtype), ("NODATA", []))

    monkeypatch.setattr(email_mod, "dns_lookup", lookup)
    scan = wait_scan(client, start_scan(client, "wild.test")["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "email_security")
    assert mod["counts"]["dkim_selectors"] == 10 and mod["counts"]["dkim_with_keys"] == 0
    assert mod["counts"]["findings"] == 1
    assert mod["summary"] == ("wild.test: 1 MX; SPF hardfail (-all); DMARC reject; "
                              "DKIM 10 selector record(s) without public key; DNSSEC enabled; 1 finding(s)")


# --------------------------------------------------------------------------- dkim selector list sanity
def test_dkim_selectors_unique_and_lowercase():
    assert len(DKIM_SELECTORS) == len(set(DKIM_SELECTORS)) == 10
    assert all(s == s.lower() for s in DKIM_SELECTORS)


# --------------------------------------------------------------------------- runner via API
def test_email_security_runner_example_com(client):
    created = start_scan(client, "example.com")
    assert [m["name"] for m in created["modules"]] == ["scope_check", "email_security"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "email_security")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"mx_records": 1, "spf": True, "spf_policy": "hardfail", "dmarc": True,
                             "dmarc_policy": "reject", "dkim_selectors": 1, "dkim_with_keys": 1,
                             "dnssec": True, "issues": 0, "evidence": 2, "findings": 0}
    assert mod["summary"] == ("example.com: 1 MX; SPF hardfail (-all); DMARC reject; DKIM 1 selector(s); "
                              "DNSSEC enabled; 0 finding(s)")

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["email_security"]
    assert len(rows) == 1
    row = rows[0]
    assert row["domain"] == "example.com" and row["dnssec"] is True
    assert row["mx"] == [{"preference": 10, "exchange": "mail.example.com"}]
    assert row["spf"]["all"] == "hardfail"
    assert row["dmarc"]["policy"] == "reject"
    assert row["dkim"][0]["selector"] == "default" and row["dkim"][0]["key_present"] is True
    assert row["observations"]["issues"] == [] and row["observations"]["findings"] == []
    assert res["tls_certificates"] == []

    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("email_dns") == 1 and kinds.count("email_analysis") == 1
    dns_ev = next(e for e in res["evidence"] if e["kind"] == "email_dns")
    assert len(dns_ev["payload_json"]["queries"]) == 14
    assert dns_ev["payload_json"]["queries"][0]["name"] == "example.com"
    assert dns_ev["payload_json"]["queries"][0]["rdtype"] == "MX"
    an_ev = next(e for e in res["evidence"] if e["kind"] == "email_analysis")
    assert an_ev["payload_json"]["spf"]["all"] == "hardfail"
    assert res["findings"] == []


def test_email_security_runner_weak_and_missing(client):
    scan = wait_scan(client, start_scan(client, "weak.test")["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "email_security")
    assert mod["counts"] == {"mx_records": 0, "spf": True, "spf_policy": "pass_all", "dmarc": True,
                             "dmarc_policy": "none", "dkim_selectors": 0, "dkim_with_keys": 0,
                             "dnssec": False, "issues": 2, "evidence": 2, "findings": 8}
    assert mod["summary"] == ("weak.test: 0 MX; SPF pass-all (+all); DMARC none; DKIM none at common selectors; "
                              "DNSSEC not enabled; 8 finding(s)")

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    findings = res["findings"]
    assert len(findings) == 8
    assert all(f["module"] == "email_security" and f["category"] == "email" for f in findings)
    exposure = next(f for f in findings if f["title"].startswith("Potential email spoofing exposure"))
    assert exposure["severity"] == "medium" and exposure["classification"] == "observation"
    assert exposure["confidence"] == "medium"
    an_ev = next(e for e in res["evidence"] if e["kind"] == "email_analysis")
    assert exposure["evidence_id"] == an_ev["id"]
    assert all(f["evidence_id"] == an_ev["id"] for f in findings)

    scan2 = wait_scan(client, start_scan(client, "missing.test")["id"])
    mod2 = next(m for m in scan2["modules"] if m["name"] == "email_security")
    assert mod2["counts"]["findings"] == 5 and mod2["counts"]["spf"] is False
    assert mod2["counts"]["dmarc"] is False and mod2["counts"]["spf_policy"] is None
    assert "SPF missing; DMARC missing" in mod2["summary"]
    row2 = client.get(f"/api/scans/{scan2['id']}/results").json()["email_security"][0]
    assert row2["spf"] is None and row2["dmarc"] is None and row2["mx"][0]["exchange"] == "mx.missing.test"


def test_email_security_skips_ip_target_and_remains_passive(client):
    r = client.post("/api/scans", json={"target": "1.1.1.1", "profile": "quick_recon"})
    assert r.status_code == 201
    # domain-only module must not be planned for an IP quick recon; add it explicitly instead
    r2 = client.post("/api/scans", json={"target": "1.1.1.1", "profile": "custom", "modules": ["email_security"]})
    assert r2.status_code == 201, r2.text
    scan = wait_scan(client, r2.json()["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "email_security")
    assert mod["status"] == "skipped"
    assert mod["summary"] == "Email security analysis applies to domain targets"
    assert client.get(f"/api/scans/{scan['id']}/results").json()["email_security"] == []
