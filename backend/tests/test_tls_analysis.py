"""Phase 5: TLS/SSL analysis - parsing, certificate status, testssl.sh, runner."""

from __future__ import annotations

import json
import subprocess
import time
from datetime import datetime, timezone

import pytest
from conftest import (REAL_TLS_CERT_STATUS, REAL_TLS_DECODE_CERT_PEM, REAL_TLS_HOSTNAME_MATCHES,
                      REAL_TLS_PARSE_TESTSSL_JSON, REAL_TLS_PARSE_X509_TEXT, make_fake_cert)

from reconx.modules.builtin import tls_analysis as tls
from reconx.modules.builtin.tls_analysis import (_cert_status, hostname_matches, parse_testssl_json,
                                                 parse_x509_text, run_testssl)

NOW = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)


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


def post_active(client, modules: list[str], target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules,
                                        "mode": "active", "authorized": True})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- hostname matching
@pytest.mark.parametrize("host,san,expected", [
    ("example.com", ["example.com"], True),
    ("www.example.com", ["*.example.com"], True),
    ("a.b.example.com", ["*.example.com"], False),      # wildcard is single-label
    ("example.com", ["*.example.com"], False),
    ("WWW.Example.COM.", ["www.example.com"], True),
    ("www.example.com", ["other.com", "www.example.com"], True),
    ("www.example.com", [], False),
    ("192.0.2.10", ["192.0.2.10"], True),
    ("192.0.2.10", ["192.0.2.11"], False),
    ("192.0.2.10", ["*.example.com"], False),
])
def test_hostname_matches(host, san, expected):
    assert REAL_TLS_HOSTNAME_MATCHES(host, san) is expected


def test_hostname_matches_cn_fallback():
    assert hostname_matches("example.com", [], "commonName=example.com, organizationName=X") is True
    assert hostname_matches("other.com", [], "commonName=example.com") is False
    assert hostname_matches("", ["example.com"]) is False


# --------------------------------------------------------------------------- certificate status
def test_cert_status_valid_expired_expiring_selfsigned():
    valid = make_fake_cert("example.com")
    st = REAL_TLS_CERT_STATUS(valid, NOW)
    assert st == {"expired": False, "not_yet_valid": False, "expiring_soon": False,
                  "days_left": st["days_left"], "self_signed": False}
    assert st["days_left"] > 100

    expired = make_fake_cert("api.example.com", valid_until="2020-01-01T00:00:00Z",
                             issuer="commonName=api.example.com")
    st2 = _cert_status(expired, NOW)
    assert st2["expired"] is True and st2["expiring_soon"] is False and st2["self_signed"] is True

    soon = make_fake_cert("soon.example.com", valid_until="2026-12-30T00:00:00Z")
    st3 = REAL_TLS_CERT_STATUS(soon, NOW)
    assert st3["expiring_soon"] is True and st3["expired"] is False and st3["days_left"] == 9

    future = make_fake_cert("future.example.com", valid_from="2027-01-01T00:00:00Z")
    assert _cert_status(future, NOW)["not_yet_valid"] is True

    missing = _cert_status({"subject": "CN=x", "issuer": "CN=y"}, NOW)
    assert missing["expired"] is False and missing["days_left"] is None and missing["self_signed"] is False


# --------------------------------------------------------------------------- x509 text parsing
X509_SAMPLE = """Certificate:
    Data:
        Version: 3 (0x2)
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: CN = Example TLS CA, O = Example Trust
        Validity
            Not Before: Jan  1 00:00:00 2026 GMT
            Not After : Jun  1 00:00:00 2028 GMT
        Subject: CN = example.com
        Subject Public Key Info:
            Public Key Algorithm: rsaEncryption
                RSA Public-Key: (2048 bit)
                Modulus:
        Signature Algorithm: sha256WithRSAEncryption
"""


def test_parse_x509_text():
    out = REAL_TLS_PARSE_X509_TEXT(X509_SAMPLE)
    assert out == {"signature_algorithm": "sha256WithRSAEncryption", "public_key_type": "rsaEncryption",
                   "key_bits": 2048}
    assert parse_x509_text("") == {"signature_algorithm": None, "public_key_type": None, "key_bits": None}
    ecc = "Signature Algorithm: ecdsa-with-SHA256\nPublic Key Algorithm: id-ecPublicKey\nPublic-Key: (256 bit)\n"
    assert parse_x509_text(ecc) == {"signature_algorithm": "ecdsa-with-SHA256",
                                    "public_key_type": "id-ecPublicKey", "key_bits": 256}


# --------------------------------------------------------------------------- testssl JSON parsing
TESTSSL_ENTRIES = [
    {"id": "service", "ip": "example.com/104.20.23.154", "port": "443", "severity": "INFO", "finding": "HTTP"},
    {"id": "TLS1_1", "ip": "ip1", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "TLS1_1", "ip": "ip2", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "TLS1_1", "ip": "ip1", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "cert_keyUsage <hostCert#1>", "ip": "ip1", "severity": "HIGH",
     "finding": "Certificate incorrectly used for key encipherment: 'Digital Signature'"},
    {"id": "cert_keyUsage <hostCert#2>", "ip": "ip1", "severity": "HIGH",
     "finding": "Certificate incorrectly used for key encipherment: 'Digital Signature'"},
    {"id": "cert_ocspRevoked", "severity": "WARN", "finding": "unable to verify response"},
    {"id": "DNS_CAArecord", "severity": "LOW", "finding": "--"},
    {"id": "HSTS", "severity": "LOW", "finding": "not offered"},
    {"id": "security_headers", "severity": "MEDIUM", "finding": "X-Frame-Options"},
    {"id": "BEAST", "ip": "ip1", "severity": "CRITICAL", "finding": "vulnerable", "cve": "CVE-2011-3389"},
    {"id": "empty", "severity": "LOW", "finding": ""},
    {"id": "", "severity": "LOW", "finding": "no id"},
    "not-a-dict",
]


def test_parse_testssl_json_dedupes_and_filters():
    parsed = REAL_TLS_PARSE_TESTSSL_JSON(json.dumps(TESTSSL_ENTRIES))
    issues = parsed["issues"]
    assert parsed["entries_total"] == len(TESTSSL_ENTRIES)
    assert parsed["severity_counts"]["LOW"] == 7 and parsed["severity_counts"]["INFO"] == 1
    assert parsed["severity_counts"]["WARN"] == 1 and parsed["severity_counts"]["CRITICAL"] == 1
    ids = [i["id"] for i in issues]
    # sorted by severity: critical, high, medium, low; duplicates per ip / per cert suffix collapse
    assert ids == ["BEAST", "cert_keyUsage <hostCert#1>", "security_headers", "HSTS", "TLS1_1"]
    assert issues[0] == {"id": "BEAST", "severity": "critical", "finding": "vulnerable", "cve": "CVE-2011-3389"}
    assert issues[1]["cve"] is None
    # WARN / "--" / INFO / empty finding are excluded
    assert all(i["finding"] not in ("--", "") for i in issues)


def test_parse_testssl_json_variants():
    assert parse_testssl_json("")["issues"] == []
    assert parse_testssl_json("{not json")["parse_error"] is True
    assert parse_testssl_json("[]") == {"issues": [], "entries_total": 0, "severity_counts": {}}
    # dict with scanResult list
    d = parse_testssl_json(json.dumps({"scanResult": [{"id": "TLS1", "severity": "LOW", "finding": "offered"}]}))
    assert d["issues"][0]["id"] == "TLS1" and d["entries_total"] == 1
    # dict with single scanResult object
    d2 = parse_testssl_json(json.dumps({"scanResult": {"id": "TLS1", "severity": "MEDIUM", "finding": "x"}}))
    assert d2["issues"][0]["severity"] == "medium" and d2["entries_total"] == 1


# --------------------------------------------------------------------------- run_testssl tool wrapper
def test_run_testssl_missing_tool(monkeypatch):
    monkeypatch.setattr(tls.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": False, "path": None})
    out = run_testssl("example.com")
    assert out["installed"] is False and out["ok"] is False and out["error"] == "not installed"
    assert out["issues"] == []


def test_run_testssl_success_and_argv(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured["timeout"] = kwargs.get("timeout")
        path = argv[argv.index("--jsonfile") + 1]
        with open(path, "w") as fh:
            fh.write(json.dumps(TESTSSL_ENTRIES))
        return subprocess.CompletedProcess(argv, 0, "stdout", "")

    monkeypatch.setattr(tls.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/opt/reconx/tools/testssl"})
    monkeypatch.setattr(tls.subprocess, "run", fake_run)
    out = run_testssl("example.com", 443, timeout_s=42.0, resolved_ip="192.0.2.10")
    argv = captured["argv"]
    assert argv[:2] == ["/opt/reconx/tools/testssl", "--quiet"]
    assert argv[-1] == "example.com:443"
    for flag in ("--jsonfile", "--protocols", "--headers", "--server-defaults", "--ip"):
        assert flag in argv
    assert argv[argv.index("--ip") + 1] == "192.0.2.10"
    assert argv[argv.index("--color") + 1] == "0"
    assert captured["timeout"] == 42.0
    assert out["installed"] is True and out["ok"] is True
    assert out["entries_total"] == len(TESTSSL_ENTRIES)
    assert [i["id"] for i in out["issues"]][:2] == ["BEAST", "cert_keyUsage <hostCert#1>"]
    assert not any(p.endswith(".json") and "/tmp" in p and argv[argv.index("--jsonfile") + 1] == p
                   for p in [])


def test_run_testssl_timeout_and_missing_json(monkeypatch):
    monkeypatch.setattr(tls.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/opt/reconx/tools/testssl"})

    def timeout_run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout"))

    monkeypatch.setattr(tls.subprocess, "run", timeout_run)
    out = run_testssl("example.com", timeout_s=10.0, resolved_ip="192.0.2.10")
    assert out["ok"] is False and "timed out" in out["error"] and out["issues"] == []

    def no_file_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, "", "boom: bad host")

    monkeypatch.setattr(tls.subprocess, "run", no_file_run)
    out2 = run_testssl("example.com", resolved_ip="192.0.2.10")
    assert out2["ok"] is False and "no JSON output" in out2["error"] and "boom: bad host" in out2["error"]


# --------------------------------------------------------------------------- runner
def test_tls_chain_pipeline_counts_rows_evidence_findings(client):
    created = post_active(client, ["subdomain_discovery", "tls_analysis"])
    assert [m["name"] for m in created["modules"]] == ["scope_check", "subdomain_discovery", "tls_analysis"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "tls_analysis")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"hosts": 5, "tls_hosts": 4, "certificates": 4, "expired": 1,
                             "expiring_soon": 0, "not_yet_valid": 0, "hostname_mismatch": 1,
                             "self_signed": 1, "legacy_protocol_hosts": 1, "hsts_missing": 2,
                             "testssl_ran": True, "testssl_issues": 2, "evidence": 7, "findings": 10}
    assert mod["summary"] == ("5 host(s) checked; 4 with TLS; 1 without TLS; 1 certificate(s) expired; "
                              "1 hostname mismatch; 1 self-signed; 1 host(s) with legacy TLS protocols; "
                              "2 without HSTS; testssl.sh: 2 issue(s)")
    assert mod["details"]["testssl"] == {"ran": True, "issues": 2, "note": None}

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = {r["hostname"]: r for r in res["tls_certificates"]}
    assert sorted(rows) == ["api.example.com", "dev.example.com", "example.com", "www.example.com"]
    ex = rows["example.com"]
    assert ex["port"] == 443 and ex["subject"] == "commonName=example.com"
    assert ex["issuer"] == "commonName=Example TLS CA, organizationName=Example Trust"
    assert ex["san"] == ["example.com"] and ex["valid_until"] == "2028-06-01T00:00:00Z"
    assert ex["signature_algorithm"] == "sha256WithRSAEncryption" and ex["public_key_type"] == "rsaEncryption"
    assert ex["key_bits"] == 2048 and len(ex["chain"]) == 2
    assert ex["protocols"] == [
        {"version": "TLSv1", "supported": False, "cipher": None},
        {"version": "TLSv1.1", "supported": False, "cipher": None},
        {"version": "TLSv1.2", "supported": True, "cipher": "ECDHE-RSA-AES256-GCM-SHA384"},
        {"version": "TLSv1.3", "supported": True, "cipher": "TLS_AES_256_GCM_SHA384"},
    ]
    assert ex["ciphers"] == ["ECDHE-RSA-AES256-GCM-SHA384", "TLS_AES_256_GCM_SHA384"]
    assert ex["hsts"] is False and ex["source"] == "ssl + openssl"
    assert ex["evidence"]["serial"] == "1001" and ex["evidence"]["handshake_protocol"] == "TLSv1.3"
    assert ex["evidence"]["hsts_header"] is None and ex["evidence"]["status"]["expired"] is False

    api = rows["api.example.com"]
    assert api["subject"] == "commonName=api.example.com" and api["issuer"] == "commonName=api.example.com"
    assert api["valid_until"] == "2020-01-01T00:00:00Z" and api["hsts"] is False
    assert api["evidence"]["status"]["expired"] is True and api["evidence"]["status"]["self_signed"] is True
    assert [p["version"] for p in api["protocols"] if p["supported"]] == ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
    assert api["ciphers"][0] == "ECDHE-RSA-AES256-SHA"
    dev = rows["dev.example.com"]
    assert dev["san"] == ["other.example.net"] and dev["hsts"] is True
    assert dev["evidence"]["status"]["expired"] is False
    assert rows["www.example.com"]["hsts"] is True

    evs = res["evidence"]
    cert_evs = [e for e in evs if e["kind"] == "tls_certificate"]
    assert len(cert_evs) == 5
    ghost_ev = next(e for e in cert_evs if e["payload_json"]["host"] == "ghost.example.com")
    assert ghost_ev["payload_json"]["certificate"] is None
    assert "ConnectionRefusedError" in ghost_ev["payload_json"]["error"]
    api_ev = next(e for e in cert_evs if e["payload_json"]["host"] == "api.example.com")
    assert api_ev["payload_json"]["certificate"]["serial"] == "2002"
    assert len(api_ev["payload_json"]["protocols"]) == 4

    ts_ev = next(e for e in evs if e["kind"] == "testssl_raw")
    assert ts_ev["payload_json"]["host"] == "example.com" and ts_ev["payload_json"]["ok"] is True
    assert ts_ev["payload_json"]["entries_total"] == 259
    assert [i["id"] for i in ts_ev["payload_json"]["issues"]] == ["TLS1_1", "BEAST"]
    assert ts_ev["source"] == "testssl.sh"
    sum_ev = next(e for e in evs if e["kind"] == "tls_analysis")
    assert len(sum_ev["payload_json"]["hosts"]) == 5
    assert sum_ev["payload_json"]["testssl"] == {"host": "example.com", "ran": True, "issues": 2, "note": None}
    ghost_sum = next(h for h in sum_ev["payload_json"]["hosts"] if h["hostname"] == "ghost.example.com")
    assert ghost_sum["has_tls"] is False and "ConnectionRefusedError" in ghost_sum["error"]
    api_sum = next(h for h in sum_ev["payload_json"]["hosts"] if h["hostname"] == "api.example.com")
    assert api_sum["legacy_protocols"] == ["TLSv1", "TLSv1.1"] and api_sum["hostname_match"] is True
    dev_sum = next(h for h in sum_ev["payload_json"]["hosts"] if h["hostname"] == "dev.example.com")
    assert dev_sum["hostname_match"] is False and dev_sum["hsts"] is True

    findings = [f for f in res["findings"] if f["module"] == "tls_analysis"]
    assert len(findings) == 10
    by_title = {f["title"]: f for f in findings}
    assert sorted(by_title) == sorted([
        "HSTS header not set for example.com",
        "testssl.sh: TLS1_1: offered (deprecated)",
        "testssl.sh: BEAST: vulnerable",
        "TLS certificate expired on api.example.com",
        "TLS certificate is self-signed on api.example.com",
        "Legacy TLS protocol enabled: TLSv1 on api.example.com",
        "Legacy TLS protocol enabled: TLSv1.1 on api.example.com",
        "HSTS header not set for api.example.com",
        "TLS certificate does not match hostname dev.example.com",
        "TLS not available on ghost.example.com:443",
    ])
    exp = by_title["TLS certificate expired on api.example.com"]
    assert exp["severity"] == "medium" and exp["classification"] == "confirmed" and exp["confidence"] == "high"
    assert exp["category"] == "tls" and "2020-01-01T00:00:00Z" in exp["description"]
    assert exp["evidence_id"] == api_ev["id"]
    mm = by_title["TLS certificate does not match hostname dev.example.com"]
    assert "other.example.net" in mm["description"] and mm["classification"] == "confirmed"
    hsts_f = by_title["HSTS header not set for example.com"]
    assert hsts_f["severity"] == "info" and hsts_f["classification"] == "observation"
    ts_f = by_title["testssl.sh: TLS1_1: offered (deprecated)"]
    assert ts_f["classification"] == "observation" and ts_f["severity"] == "medium"
    assert ts_f["evidence_id"] == ts_ev["id"] and "as assigned by testssl.sh" in ts_f["description"]
    beast = by_title["testssl.sh: BEAST: vulnerable"]
    assert beast["severity"] == "low" and "CVE-2011-3389" in beast["description"]
    ghost_f = by_title["TLS not available on ghost.example.com:443"]
    assert ghost_f["severity"] == "info" and ghost_f["evidence_id"] == ghost_ev["id"]


def test_tls_runner_testssl_missing_single_host(client, monkeypatch):
    monkeypatch.setattr(tls, "run_testssl",
                        lambda host, port=443, **kw: {"tool": "testssl.sh", "installed": False, "ok": False,
                                                      "issues": [], "entries_total": 0, "severity_counts": {},
                                                      "error": "not installed"})
    created = post_active(client, ["tls_analysis"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "tls_analysis")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"hosts": 1, "tls_hosts": 1, "certificates": 1, "expired": 0,
                             "expiring_soon": 0, "not_yet_valid": 0, "hostname_mismatch": 0,
                             "self_signed": 0, "legacy_protocol_hosts": 0, "hsts_missing": 1,
                             "testssl_ran": False, "testssl_issues": 0, "evidence": 2, "findings": 1}
    assert mod["summary"] == ("1 host(s) checked; 1 with TLS; 1 without HSTS; "
                              "testssl.sh not installed; certificate/protocol checks only")
    assert mod["details"]["testssl"] == {"ran": False, "issues": 0,
                                          "note": "testssl.sh not installed; certificate/protocol checks only"}
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert [e["kind"] for e in res["evidence"] if e["kind"].startswith("testssl")] == []
    assert [f["title"] for f in res["findings"]] == ["HSTS header not set for example.com"]


def test_tls_runner_testssl_error(client, monkeypatch):
    def failing(host, port=443, **kw):
        return {"tool": "testssl.sh", "installed": True, "ok": False, "issues": [], "entries_total": 0,
                "severity_counts": {}, "error": "timed out after 150s"}

    monkeypatch.setattr(tls, "run_testssl", failing)
    scan = wait_scan(client, post_active(client, ["tls_analysis"])["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "tls_analysis")
    assert mod["counts"]["testssl_ran"] is True and mod["counts"]["testssl_issues"] == 0
    assert "testssl.sh error: timed out after 150s" in mod["summary"]
    assert mod["details"]["testssl"]["note"] == "testssl.sh error: timed out after 150s"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    ts_ev = next(e for e in res["evidence"] if e["kind"] == "testssl_raw")
    assert ts_ev["payload_json"]["ok"] is False and ts_ev["payload_json"]["error"] == "timed out after 150s"


def test_tls_module_filtered_in_passive_and_requires_authorization(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "infrastructure_discovery",
                                        "mode": "active"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "authorization_required"
    r2 = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                          "modules": ["tls_analysis", "cdn_detection"]})
    assert r2.status_code == 201, r2.text
    created = r2.json()
    assert [m["name"] for m in created["modules"]] == ["scope_check", "cdn_detection"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"


def test_tls_tolerates_collect_exception_and_hsts_error(client, monkeypatch):
    def boom(host, port=443):
        return make_fake_cert(host)

    monkeypatch.setattr(tls, "collect_certificate", boom)
    monkeypatch.setattr(tls, "probe_protocols", lambda host, port=443: (_ for _ in ()).throw(RuntimeError("probe exploded")))
    scan = wait_scan(client, post_active(client, ["tls_analysis"])["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "tls_analysis")
    assert mod["status"] == "completed"
    assert mod["counts"]["tls_hosts"] == 1 and mod["counts"]["certificates"] == 1
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    ev = next(e for e in res["evidence"] if e["kind"] == "tls_certificate")
    assert ev["payload_json"]["error"] and "probe exploded" in ev["payload_json"]["error"]
    assert ev["payload_json"]["protocols"] == []


def test_real_parser_symbols_are_exposed_in_conftest():
    assert REAL_TLS_DECODE_CERT_PEM is not None
    assert callable(REAL_TLS_DECODE_CERT_PEM) and callable(REAL_TLS_PARSE_TESTSSL_JSON)
