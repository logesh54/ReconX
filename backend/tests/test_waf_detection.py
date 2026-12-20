"""Phase 4: WAF detection - wafw00f parser, header heuristics, provider normalisation, runner."""

from __future__ import annotations

import time

import pytest
from conftest import REAL_WAF_PARSE, REAL_WAF_WAFW00F_SCAN

from reconx.modules.builtin import waf_detection as waf
from reconx.modules.builtin.waf_detection import (
    header_waf_signals,
    normalize_provider,
    parse_wafw00f_output,
)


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


# wafw00f -o - -f json sample (real output shape from the probe run)
WAFW00F_REAL = '''[
  {
    "detected": true,
    "firewall": "Cloudflare",
    "manufacturer": "Cloudflare Inc.",
    "trigger_url": "https://example.com/?ipynkggh=%3Cscript%3E",
    "url": "https://example.com"
  }
]'''


@pytest.mark.parametrize("raw,expected", [
    ("Cloudflare", "Cloudflare"),
    ("cloudflare (Cloudflare Inc.)", "Cloudflare"),
    ("AWS WAF", "AWS WAF"),
    ("Amazon WAF", "AWS WAF"),
    ("AwsWaf", "AWS WAF"),
    ("Azure Web Application Firewall", "Azure WAF"),
    ("Kona Site Defender", "Akamai"),
    ("Incapsula", "Imperva"),
    ("F5 BIG-IP ASM", "F5 BIG-IP ASM"),
    ("Fortinet FortiWeb", "Fortinet FortiWeb"),
    ("Barracuda WAF", "Barracuda"),
    ("Sucuri (CloudProxy)", "Sucuri"),
    ("Fastly WAF", "Fastly"),
    ("Wallarm", "Wallarm"),
    ("ModSecurity", "ModSecurity"),
    ("SomeCustomWAF v2", "SomeCustomWAF v2"),
    ("Generic", None),
    ("None", None),
    ("", None),
    (None, None),
])
def test_normalize_provider(raw, expected):
    assert normalize_provider(raw) == expected


def test_parse_wafw00f_output_real_shape():
    entries = REAL_WAF_PARSE(WAFW00F_REAL)
    assert entries == [{"detected": True, "firewall": "Cloudflare",
                        "manufacturer": "Cloudflare Inc.", "url": "https://example.com"}]
    assert parse_wafw00f_output('prefix [ {"detected": true, "firewall": "Sucuri"}]') == [
        {"detected": True, "firewall": "Sucuri", "manufacturer": None, "url": None}]
    assert parse_wafw00f_output('[{"detected": false, "firewall": null}]') == [
        {"detected": False, "firewall": None, "manufacturer": None, "url": None}]
    assert parse_wafw00f_output("") == []
    assert parse_wafw00f_output("not json") == []
    assert parse_wafw00f_output("[]") == []


@pytest.mark.parametrize("headers,expected", [
    ({"cf-ray": "8abc-LAX"}, [("Cloudflare", "header cf-ray: 8abc-LAX")]),
    ({"server": "cloudflare"}, [("Cloudflare", "server header: cloudflare")]),
    ({"server": "Cloudflare", "cf-ray": "x"}, [("Cloudflare", "header cf-ray: x")]),
    ({"x-amzn-waf-action": "CAPTCHA"}, [("AWS WAF", "header x-amzn-waf-action: CAPTCHA")]),
    ({"x-sucuri-id": "12345"}, [("Sucuri", "header x-sucuri-id: 12345")]),
    ({"x-iinfo": "9-12345"}, [("Imperva", "header x-iinfo: 9-12345")]),
    ({"x-cdn": "Imperva"}, [("Imperva", "header x-cdn: Imperva")]),
    ({"akamai-grn": "0.abc"}, [("Akamai", "header akamai-grn: 0.abc")]),
    ({"server": "AkamaiGHost"}, [("Akamai", "server header: AkamaiGHost")]),
    ({"x-azure-waf": "1"}, [("Azure WAF", "header x-azure-waf: 1")]),
    ({"x-wa-info": "blocked"}, [("F5 BIG-IP ASM", "header x-wa-info: blocked")]),
    ({"x-fw-add": "1"}, [("Fortinet FortiWeb", "header x-fw-add: 1")]),
    ({"x-barracuda": "1"}, [("Barracuda", "header x-barracuda: 1")]),
    ({"server": "nginx"}, []),
    ({}, []),
])
def test_header_waf_signals(headers, expected):
    sigs = header_waf_signals(headers)
    assert [(s["provider"], s["signal"]) for s in sigs] == expected


def test_header_waf_signals_ignores_generic_x_cdn():
    assert header_waf_signals({"x-cdn": "Cloudflare"}) == []
    assert header_waf_signals({"x-cdn": "Incapsula"}) == [{"provider": "Imperva",
                                                           "signal": "header x-cdn: Incapsula"}]


def test_wafw00f_scan_missing_and_runs(monkeypatch):
    monkeypatch.setattr(waf.tools_mod, "find_tool", lambda name: {"name": name, "available": False, "path": None})
    res = REAL_WAF_WAFW00F_SCAN("https://example.com/")
    assert res["installed"] is False and res["error"] == "not installed" and res["entries"] == []

    monkeypatch.setattr(waf.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/tools/wafw00f"})
    calls = []

    def fake_run(argv, timeout_s):
        calls.append((argv, timeout_s))
        return WAFW00F_REAL, "", 0, False

    monkeypatch.setattr(waf, "_run_binary", fake_run)
    res = REAL_WAF_WAFW00F_SCAN("https://example.com/")
    assert res["installed"] is True and res["ok"] is True and res["error"] is None
    assert res["entries"][0]["firewall"] == "Cloudflare"
    assert calls[0][0] == [f"/tools/wafw00f", "--no-colors", "-r", "-o", "-", "-f", "json",
                           "https://example.com/"]
    assert calls[0][1] == waf.WAFW00F_TIMEOUT_S

    monkeypatch.setattr(waf, "_run_binary", lambda argv, t: ("", "", 0, False))
    res = REAL_WAF_WAFW00F_SCAN("https://example.com/")
    assert res["entries"] == [] and res["error"] is None and res["ok"] is True

    monkeypatch.setattr(waf, "_run_binary", lambda argv, t: ("", "boom", 2, False))
    res = REAL_WAF_WAFW00F_SCAN("https://example.com/")
    assert res["error"] == "exit code 2: boom" and res["ok"] is False

    monkeypatch.setattr(waf, "_run_binary", lambda argv, t: ("", "", None, True))
    res = REAL_WAF_WAFW00F_SCAN("https://example.com/")
    assert res["error"] == f"timed out after {waf.WAFW00F_TIMEOUT_S:g}s"


# --------------------------------------------------------------------------- runner
def test_runner_waf_detection_pipeline(client):
    created = post_active_scan(client, ["subdomain_discovery", "ip_intel", "http_analysis", "waf_detection"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "waf_detection")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"urls": 3, "detections": 2, "providers": 1,
                             "not_detected_urls": 1, "evidence": 3, "findings": 2}
    assert mod["summary"] == "3 URL(s) tested; WAF detected: Cloudflare (2 URLs); 1 without detection"
    assert mod["details"]["providers"] == ["Cloudflare"]
    assert mod["details"]["wafw00f_installed"] is True

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["waf_detections"]
    assert len(rows) == 3
    by_url = {r["url"]: r for r in rows}
    ex = by_url["https://example.com/"]
    assert ex["provider"] == "Cloudflare" and ex["detected"] is True
    assert ex["confidence"] == "confirmed" and ex["detection_method"] == "wafw00f"
    assert ex["source"] == "wafw00f"
    assert ex["evidence"]["wafw00f"][0]["firewall"] == "Cloudflare"
    assert ex["evidence"]["wafw00f"][0]["manufacturer"] == "Cloudflare Inc."
    api = by_url["http://api.example.com/"]
    assert api["provider"] == "Cloudflare" and api["detected"] is True
    assert api["confidence"] == "probable" and api["detection_method"] == "header_heuristic"
    assert any("cf-ray" in s for s in api["evidence"]["header_signals"])
    dev = by_url["https://dev.example.com/"]
    assert dev["detected"] is False and dev["provider"] is None
    assert dev["confidence"] == "not_detected" and dev["detection_method"] == "wafw00f"
    assert dev["evidence"]["wafw00f"]["entries"] == []

    ev = res["evidence"]
    waf_ev = [e for e in ev if e["kind"] == "waf_scan"]
    assert len(waf_ev) == 3
    ex_ev = next(e for e in waf_ev if e["payload_json"]["url"] == "https://example.com/")
    assert ex_ev["payload_json"]["detections"] == [
        {"provider": "Cloudflare", "confidence": "confirmed", "methods": ["wafw00f"]}]
    assert ex_ev["payload_json"]["not_detected"] is False
    api_ev = next(e for e in waf_ev if e["payload_json"]["url"] == "http://api.example.com/")
    assert api_ev["payload_json"]["header_signals"][0]["provider"] == "Cloudflare"
    assert "WAF detection for https://example.com/: Cloudflare (confirmed)" in ex_ev["note"]
    dev_ev = next(e for e in waf_ev if e["payload_json"]["url"] == "https://dev.example.com/")
    assert dev_ev["payload_json"]["not_detected"] is True

    findings = {f["title"]: f for f in res["findings"] if f["module"] == "waf_detection"}
    assert sorted(findings) == ["WAF detected: Cloudflare (api.example.com)",
                                "WAF detected: Cloudflare (example.com)"]
    ex_f = findings["WAF detected: Cloudflare (example.com)"]
    assert ex_f["classification"] == "informational" and ex_f["confidence"] == "high"
    assert ex_f["category"] == "waf" and ex_f["severity"] == "info"
    assert ex_f["evidence_id"] == ex_ev["id"]
    assert "wafw00f reported this firewall by signature." in ex_f["description"]
    assert "distinct from CDN detection" in ex_f["description"]
    api_f = findings["WAF detected: Cloudflare (api.example.com)"]
    assert api_f["classification"] == "observation" and api_f["confidence"] == "medium"
    assert "Response header indicator(s): header cf-ray" in api_f["description"]


def test_runner_wafw00f_missing_uses_headers_only(client, monkeypatch):
    monkeypatch.setattr(waf, "wafw00f_scan",
                        lambda url, **kw: {"tool": "wafw00f", "url": url, "installed": False,
                                           "ok": False, "entries": [], "error": "not installed"})
    created = post_active_scan(client, ["subdomain_discovery", "ip_intel", "http_analysis", "waf_detection"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "waf_detection")
    assert mod["status"] == "completed"
    assert mod["counts"]["detections"] == 1 and mod["counts"]["not_detected_urls"] == 2
    assert mod["details"]["wafw00f_installed"] is False
    assert mod["summary"] == "3 URL(s) tested; WAF detected: Cloudflare (1 URL); 2 without detection"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = {r["url"]: r for r in res["waf_detections"]}
    api = rows["http://api.example.com/"]
    assert api["provider"] == "Cloudflare" and api["confidence"] == "probable"
    assert api["detection_method"] == "header_heuristic"
    dev = rows["https://dev.example.com/"]
    assert dev["confidence"] == "not_detected" and dev["detection_method"] is None
    assert dev["source"] is None
    assert dev["evidence"]["wafw00f"]["installed"] is False


def test_runner_no_waf_at_all_summary(client, monkeypatch):
    monkeypatch.setattr(waf, "wafw00f_scan",
                        lambda url, **kw: {"tool": "wafw00f", "url": url, "installed": False,
                                           "ok": False, "entries": [], "error": "not installed"})
    created = post_active_scan(client, ["waf_detection"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "waf_detection")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"urls": 1, "detections": 0, "providers": 0,
                             "not_detected_urls": 1, "evidence": 1, "findings": 0}
    assert mod["summary"] == ("1 URL(s) tested; no WAF detected (wafw00f unavailable; header heuristics only)")
