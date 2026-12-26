"""Phase 3: subdomain discovery - parsing, DNS/wildcard logic, sources, runner, failures."""

from __future__ import annotations

import json
import time

import httpx
import pytest
from conftest import (
    REAL_SUB_COLLECT_SOURCES,
    REAL_SUB_DETECT_WILDCARD,
    REAL_SUB_RESOLVE_HOST,
    _fake_sub_dns_lookup,
)

from reconx.modules.builtin import subdomain_discovery as sd
from reconx.modules.builtin.subdomain_discovery import (
    detect_wildcard,
    in_scope_subdomain,
    normalize_candidate,
    parse_crt_sh_entries,
    parse_tool_lines,
    resolve_host,
    resolve_hosts,
)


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


def post_sub_scan(client, target: str = "example.com", modules: list[str] | None = None) -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom",
                                        "modules": modules or ["subdomain_discovery"]})
    assert r.status_code == 201, r.text
    return r.json()


# --------------------------------------------------------------------------- normalization / scope
@pytest.mark.parametrize("raw,expected", [
    ("WWW.Example.COM", ("www.example.com", None)),
    ("www.example.com.", ("www.example.com", None)),
    ("*.example.com", (None, "example.com")),
    ("*.sub.example.com", (None, "sub.example.com")),
    ("subjectname@example.com", (None, None)),
    ("as207960 test intermediate - example.com", (None, None)),
    ("m.testexample.com", ("m.testexample.com", None)),
    ("-bad.example.com", (None, None)),
    ("bad-.example.com", (None, None)),
    ("a..example.com", (None, None)),
    ("x" * 64 + ".example.com", (None, None)),
    ("example.com", ("example.com", None)),
    ("", (None, None)),
    ("   ", (None, None)),
    (None, (None, None)),
    ("1.2.3.4", (None, None)),
    ("under_score.example.com", (None, None)),
    ("*.bad_label.example.com", (None, None)),
])
def test_normalize_candidate(raw, expected):
    assert normalize_candidate(raw) == expected


@pytest.mark.parametrize("host,expected", [
    ("www.example.com", True),
    ("a.b.example.com", True),
    ("example.com", False),
    ("notexample.com", False),
    ("example.com.evil.test", False),
    ("www.example.com.evil.test", False),
    ("WWW.EXAMPLE.COM.", True),
])
def test_in_scope_subdomain(host, expected):
    assert in_scope_subdomain(host, "example.com") is expected


# --------------------------------------------------------------------------- parsing
def test_parse_crt_sh_entries_real_shape():
    entries = [
        {"id": 101, "common_name": "example.com", "name_value": "*.example.com\nexample.com",
         "not_before": "2024-01-01", "not_after": "2024-12-31", "issuer_name": "Example CA"},
        {"id": 102, "common_name": "www.example.com",
         "name_value": "www.example.com\nAPI.example.com\nm.testexample.com\nsubjectname@example.com\nas207960 test intermediate - example.com"},
        {"id": 103, "common_name": "api.example.com", "name_value": "api.example.com\nwww.example.com"},
        {"id": 104, "common_name": "*.dev.example.com", "name_value": "*.dev.example.com\ndev.example.com"},
        {"id": 105, "common_name": "outside.test", "name_value": "outside.test\nwww.outside.test"},
        "not-a-dict",
        {"id": 106, "name_value": None, "common_name": None},
    ]
    parsed = parse_crt_sh_entries(entries, "example.com")
    assert parsed["hosts"] == ["api.example.com", "dev.example.com", "www.example.com"]
    assert parsed["wildcards"] == ["dev.example.com", "example.com"]
    assert parsed["cert_ids"]["www.example.com"] == [102, 103]
    assert parsed["cert_ids"]["api.example.com"] == [102, 103]
    assert parsed["names_seen"] == 18


def test_parse_crt_sh_entries_rejects_garbage():
    assert parse_crt_sh_entries(None, "example.com")["hosts"] == []
    assert parse_crt_sh_entries({"not": "a list"}, "example.com")["hosts"] == []


def test_parse_tool_lines_plain_and_json():
    plain = "www.example.com\nAPI.example.com.\nnotexample.com\n\n junk line \n*.example.com\n"
    hosts, sources = parse_tool_lines(plain, "example.com")
    assert hosts == ["api.example.com", "www.example.com"] and sources == {}

    json_text = "\n".join([
        json.dumps({"host": "www.example.com", "input": "example.com", "source": "crtsh"}),
        json.dumps({"host": "api.example.com", "source": "crtsh"}),
        json.dumps({"host": "dev.example.com", "source": "anubis"}),
        json.dumps({"host": "evil.test", "source": "crtsh"}),
        json.dumps({"nope": 1}),
        "not-json",
        "",
    ])
    hosts, sources = parse_tool_lines(json_text, "example.com", json_lines=True)
    assert hosts == ["api.example.com", "dev.example.com", "www.example.com"]
    assert sources == {"crtsh": 3, "anubis": 1}


# --------------------------------------------------------------------------- sources (mocked transports)
def test_source_crtsh_ok_uses_client():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["ua"] = request.headers.get("user-agent", "")
        return httpx.Response(200, json=[
            {"id": 1, "name_value": "*.example.com\nwww.example.com", "common_name": "example.com",
             "not_before": "2024-01-01", "not_after": "2024-12-29", "issuer_name": "Example CA"},
            {"id": 2, "name_value": "api.example.com", "common_name": "api.example.com",
             "not_before": "2024-02-01", "not_after": "2024-12-29", "issuer_name": "Example CA"},
        ])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    res = sd.source_crtsh("example.com", client=client)
    assert res["source"] == "crt.sh" and res["error"] is None
    assert res["hosts"] == ["api.example.com", "www.example.com"]
    assert res["wildcards"] == ["example.com"]
    assert res["url"] == "https://crt.sh/?q=%25.example.com&output=json"
    assert "reconx" in seen["ua"].lower() or "ReconX" in seen["ua"]
    assert res["raw"]["entries"] == 2 and res["raw"]["names_seen"] == 5
    assert res["raw"]["sample"][0]["id"] == 1


def test_source_crtsh_http_error_and_bad_json():
    calls = {"n": 0}

    def handler_503(request):
        calls["n"] += 1
        return httpx.Response(503, text="unavailable")

    client = httpx.Client(transport=httpx.MockTransport(handler_503))
    res = sd.source_crtsh("example.com", client=client)
    assert res["error"] == "HTTP 503" and res["hosts"] == []
    assert calls["n"] == 2  # one retry

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text="<html>")))
    res = sd.source_crtsh("example.com", client=client)
    assert res["error"] and "JSONDecodeError" in res["error"] and res["hosts"] == []

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"oops": 1})))
    res = sd.source_crtsh("example.com", client=client)
    assert res["error"] == "unexpected JSON payload"

    def boom(request):
        raise httpx.ConnectTimeout("connect timed out")

    client = httpx.Client(transport=httpx.MockTransport(boom))
    res = sd.source_crtsh("example.com", client=client)
    assert res["error"] and "ConnectTimeout" in res["error"]


def test_source_certspotter_ok_and_errors():
    def ok(request):
        assert "api.certspotter.com/v1/issuances" in str(request.url)
        assert "include_subdomains=true" in str(request.url)
        return httpx.Response(200, json=[
            {"id": "101", "dns_names": ["*.example.com", "www.example.com", "api.example.com", "out.example.org"],
             "not_before": "2024-01-01", "not_after": "2024-12-31"},
            {"id": "102", "dns_names": ["example.com", "*.dev.example.com", "mail.example.com"],
             "not_before": "2024-02-01", "not_after": "2024-12-31"},
        ])

    client = httpx.Client(transport=httpx.MockTransport(ok))
    res = sd.source_certspotter("example.com", client=client)
    assert res["source"] == "certspotter" and res["error"] is None
    assert res["hosts"] == ["api.example.com", "mail.example.com", "www.example.com"]
    assert res["wildcards"] == ["dev.example.com", "example.com"]
    assert res["raw"]["entries"] == 2 and res["raw"]["names_seen"] == 7
    assert res["url"].startswith("https://api.certspotter.com/v1/issuances?")

    calls = {"n": 0}

    def down(request):
        calls["n"] += 1
        return httpx.Response(504, text="gateway timeout")

    client = httpx.Client(transport=httpx.MockTransport(down))
    res = sd.source_certspotter("example.com", client=client)
    assert res["error"] == "HTTP 504" and res["hosts"] == [] and calls["n"] == 2

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"code": "bad"})))
    res = sd.source_certspotter("example.com", client=client)
    assert res["error"] == "unexpected JSON payload" and res["hosts"] == []

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text="<html>")))
    res = sd.source_certspotter("example.com", client=client)
    assert res["error"] and "JSONDecodeError" in res["error"]


def test_source_hackertarget_ok_and_errors():
    text = ("www.example.com,192.0.2.81\n"
            "api.example.com,192.0.2.82\n"
            "out.example.org,192.0.2.99\n"
            "mail.example.com,192.0.2.83\n")
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text=text)))
    res = sd.source_hackertarget("example.com", client=client)
    assert res["source"] == "hackertarget" and res["error"] is None
    assert res["hosts"] == ["api.example.com", "mail.example.com", "www.example.com"]
    assert res["raw"]["lines"] == 4 and res["raw"]["sample"][0].startswith("www.example.com")
    assert res["url"] == "https://api.hackertarget.com/hostsearch/?q=example.com"

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text="error invalid host")))
    res = sd.source_hackertarget("example.com", client=client)
    assert res["error"] == "error invalid host" and res["hosts"] == []

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(429, text="slow down")))
    res = sd.source_hackertarget("example.com", client=client)
    assert res["error"] == "HTTP 429" and res["hosts"] == []

    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, text="")))
    res = sd.source_hackertarget("example.com", client=client)
    assert res["error"] is None and res["hosts"] == [] and res["raw"]["lines"] == 0


@pytest.mark.parametrize("source,argv_expected", [
    ("subfinder", ["/tools/subfinder", "-d", "example.com", "-json", "-silent", "-timeout", "20"]),
    ("amass", ["/tools/amass", "enum", "-passive", "-d", "example.com", "-silent"]),
    ("assetfinder", ["/tools/assetfinder", "--subs-only", "example.com"]),
])
def test_cli_sources_run_parsed(monkeypatch, source, argv_expected):
    calls = []

    def fake_find(name):
        return {"name": name, "available": True, "path": f"/tools/{name}", "version": "1.2.3"}

    def fake_run(argv, timeout_s):
        calls.append((argv, timeout_s))
        if source == "subfinder":
            return ('{"host":"www.example.com","source":"crtsh"}\n{"host":"api.example.com","source":"wayback"}\n',
                    "", 0, False)
        if source == "assetfinder":
            return "api.example.com\nOUT.example.org\n", "", 0, False
        return "", "www.example.com\n", 0, False

    monkeypatch.setattr(sd.tools_mod, "find_tool", fake_find)
    monkeypatch.setattr(sd, "_run_binary", fake_run)
    res = getattr(sd, f"source_{source}")("example.com")
    assert res["source"] == source and res["error"] is None
    assert calls[0][0] == argv_expected
    if source == "subfinder":
        assert res["hosts"] == ["api.example.com", "www.example.com"]
        assert res["raw"]["sub_sources"] == {"crtsh": 1, "wayback": 1}
        assert res["raw"]["version"] == "1.2.3"
    elif source == "assetfinder":
        assert res["hosts"] == ["api.example.com"]  # out-of-scope filtered
    else:
        assert res["hosts"] == ["www.example.com"]  # parsed from stderr


@pytest.mark.parametrize("source", ["subfinder", "amass", "assetfinder"])
def test_cli_sources_missing_tool_is_not_fatal(monkeypatch, source):
    monkeypatch.setattr(sd.tools_mod, "find_tool", lambda name: {"name": name, "available": False, "path": None})
    res = getattr(sd, f"source_{source}")("example.com")
    assert res == {"source": source, "hosts": [], "error": "not installed", "url": None, "raw": {}}


def test_cli_source_exit_code_and_timeout(monkeypatch):
    monkeypatch.setattr(sd.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/tools/subfinder", "version": "1"})

    monkeypatch.setattr(sd, "_run_binary", lambda argv, timeout_s: ("", "boom", 2, False))
    res = sd.source_subfinder("example.com")
    assert res["error"] == "exit code 2: boom" and res["hosts"] == []

    monkeypatch.setattr(sd, "_run_binary",
                        lambda argv, timeout_s: ('{"host":"www.example.com","source":"x"}\n', "", None, True))
    res = sd.source_subfinder("example.com")
    assert res["error"] is None and res["hosts"] == ["www.example.com"]  # partial results kept
    assert res["raw"]["timed_out"] is True

    monkeypatch.setattr(sd, "_run_binary", lambda argv, timeout_s: ("", "", None, True))
    res = sd.source_assetfinder("example.com")
    assert res["error"] == f"timed out after {sd.ASSETFINDER_TIMEOUT_S:g}s"


def test_run_binary_real_process():
    out, err, rc, to = sd._run_binary(["/bin/sh", "-c", "echo hello; echo warn >&2"], 5.0)
    assert out.strip() == "hello" and err.strip() == "warn" and rc == 0 and to is False

    out, err, rc, to = sd._run_binary(["/bin/sleep", "3"], 1.0)
    assert to is True and rc is None

    out, err, rc, to = sd._run_binary(["/nonexistent/binary-xyz"], 2.0)
    assert rc is None and to is False and "FileNotFoundError" in err


def test_collect_sources_isolates_crashing_source(monkeypatch):
    monkeypatch.setattr(sd, "source_crtsh", lambda d: {"source": "crt.sh", "hosts": ["www.example.com"],
                                                        "error": None, "url": None, "raw": {}})

    def crash(domain):
        raise RuntimeError("boom")

    monkeypatch.setattr(sd, "source_certspotter",
                        lambda d: {"source": "certspotter", "hosts": ["ct.example.com"], "error": None,
                                   "url": None, "raw": {}})
    monkeypatch.setattr(sd, "source_hackertarget", lambda d: sd._empty_source("hackertarget"))
    monkeypatch.setattr(sd, "source_subfinder", crash)
    monkeypatch.setattr(sd, "source_amass", lambda d: sd._empty_source("amass", "not installed"))
    monkeypatch.setattr(sd, "source_assetfinder",
                        lambda d: {"source": "assetfinder", "hosts": ["api.example.com"], "error": None,
                                   "url": None, "raw": {}})
    res = REAL_SUB_COLLECT_SOURCES("example.com")
    assert [r["source"] for r in res] == [
        "crt.sh", "certspotter", "hackertarget", "subfinder", "amass", "assetfinder"]
    assert res[0]["hosts"] == ["www.example.com"]
    assert res[1]["hosts"] == ["ct.example.com"]
    assert res[2]["hosts"] == []
    assert res[3]["error"] and "RuntimeError: boom" in res[3]["error"] and res[3]["hosts"] == []
    assert res[4]["error"] == "not installed"
    assert res[5]["hosts"] == ["api.example.com"]


# --------------------------------------------------------------------------- DNS resolution / wildcard
def test_resolve_host_statuses():
    def lookup(table):
        return lambda name, rdtype: table.get((name, rdtype), ("NXDOMAIN", []))

    res = resolve_host("www.example.com", lookup=lookup({
        ("www.example.com", "A"): ("NOERROR", ["192.0.2.81"]),
        ("www.example.com", "AAAA"): ("NOERROR", ["2001:db8::81"]),
        ("www.example.com", "CNAME"): ("NOERROR", ["Edge.Example-CDN.net."]),
    }))
    assert res["dns_status"] == "resolved"
    assert res["ips"] == ["192.0.2.81", "2001:db8::81"]
    assert res["cname"] == ["edge.example-cdn.net"] and res["error"] is None

    res = resolve_host("gone.example.com", lookup=lookup({}))
    assert res["dns_status"] == "nxdomain" and res["ips"] == []

    res = resolve_host("staging.example.com", lookup=lookup({
        ("staging.example.com", "A"): ("NOERROR", []),
        ("staging.example.com", "AAAA"): ("NOERROR", []),
        ("staging.example.com", "CNAME"): ("NOERROR", []),
    }))
    assert res["dns_status"] == "nodata"

    res = resolve_host("slow.example.com", lookup=lookup({
        ("slow.example.com", "A"): ("TIMEOUT", []),
        ("slow.example.com", "AAAA"): ("TIMEOUT", []),
    }))
    assert res["dns_status"] == "error" and res["error"] == "TIMEOUT"

    def exploding(name, rdtype):
        raise RuntimeError("resolver down")

    res = resolve_host("x.example.com", lookup=exploding)
    assert res["dns_status"] == "error" and "RuntimeError" in res["error"]


def test_resolve_host_real_function_with_fake_lookup():
    res = REAL_SUB_RESOLVE_HOST("api.example.com", lookup=_fake_sub_dns_lookup)
    assert res["dns_status"] == "resolved" and res["ips"] == ["192.0.2.82"]
    assert res["cname"] == ["edge.example-cdn.net"]
    assert REAL_SUB_RESOLVE_HOST("mail.example.com", lookup=_fake_sub_dns_lookup)["dns_status"] == "nxdomain"
    assert REAL_SUB_RESOLVE_HOST("staging.example.com", lookup=_fake_sub_dns_lookup)["dns_status"] == "nodata"


def test_detect_wildcard_real_with_lookup():
    res = REAL_SUB_DETECT_WILDCARD("example.com", lookup=_fake_sub_dns_lookup)
    assert res["wildcard"] is True and res["ips"] == ["203.0.113.250"]
    assert len(res["samples"]) == 2
    assert res["samples"][0]["name"].startswith("reconx-wc-") and res["samples"][0]["a"] == ["203.0.113.250"]

    res = detect_wildcard("example.com", lookup=lambda name, rdtype: ("NXDOMAIN", []))
    assert res == {"wildcard": False, "ips": [], "samples": res["samples"]}
    assert all(s["rcode"] in ("NXDOMAIN", "NODATA") for s in res["samples"])

    def blowing_up(name, rdtype):
        raise OSError("dns down")

    res = detect_wildcard("example.com", lookup=blowing_up)
    assert res["wildcard"] is False and res["samples"][0]["rcode"] == "ERROR:OSError"


def test_resolve_hosts_flags_wildcard_and_exceptions():
    def resolver(host):
        if host == "ghost.example.com":
            return {"hostname": host, "dns_status": "resolved", "ips": ["203.0.113.250"], "cname": []}
        if host == "real.example.com":
            return {"hostname": host, "dns_status": "resolved",
                    "ips": ["203.0.113.250", "192.0.2.10"], "cname": []}
        if host == "crash.example.com":
            raise RuntimeError("nope")
        return {"hostname": host, "dns_status": "nxdomain", "ips": [], "cname": []}

    res = resolve_hosts(["ghost.example.com", "real.example.com", "crash.example.com", "gone.example.com"],
                        wildcard_ips=["203.0.113.250"], resolver=resolver)
    assert list(res) == ["ghost.example.com", "real.example.com", "crash.example.com", "gone.example.com"]
    assert res["ghost.example.com"]["is_wildcard"] is True
    assert res["real.example.com"]["is_wildcard"] is False   # has a non-wildcard IP too
    assert res["crash.example.com"]["dns_status"] == "error"
    assert "RuntimeError: nope" in res["crash.example.com"]["error"]
    assert res["gone.example.com"]["is_wildcard"] is False
    assert resolve_hosts([]) == {}


def test_resolve_hosts_deadline_marks_pending_timeout():
    def slow(host):
        if host == "slow.example.com":
            time.sleep(0.6)
            return {"hostname": host, "dns_status": "resolved", "ips": ["192.0.2.1"], "cname": []}
        return {"hostname": host, "dns_status": "resolved", "ips": ["192.0.2.2"], "cname": []}

    t0 = time.monotonic()
    res = resolve_hosts(["fast.example.com", "slow.example.com"], deadline_s=0.15, resolver=slow)
    assert time.monotonic() - t0 < 1.0
    assert res["fast.example.com"]["dns_status"] == "resolved"
    assert res["slow.example.com"]["dns_status"] == "timeout"
    assert res["slow.example.com"]["error"] == "resolution deadline exceeded"


# --------------------------------------------------------------------------- runner (API)
def test_runner_subdomain_discovery_pipeline(client):
    created = post_sub_scan(client)
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "completed", mod
    c = mod["counts"]
    assert c == {"discovered": 6, "stored": 6, "resolved": 4, "wildcard_matches": 1,
                 "sources_ok": 5, "sources_failed": 1, "evidence": 8, "findings": 1}
    assert "6 subdomain(s) discovered from 5 source(s) (1 unavailable/failed)" in mod["summary"]
    assert "4 resolved" in mod["summary"] and "wildcard DNS detected" in mod["summary"]
    assert mod["details"]["wildcard_ips"] == ["203.0.113.250"]
    assert mod["details"]["truncated"] is False
    srcs = {s["source"]: s for s in mod["details"]["sources"]}
    assert srcs["crt.sh"]["found"] == 5 and srcs["subfinder"]["found"] == 2
    assert srcs["certspotter"]["found"] == 0 and srcs["hackertarget"]["found"] == 0
    assert srcs["amass"]["error"] == "not installed" and srcs["assetfinder"]["found"] == 2

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    subs = {s["hostname"]: s for s in res["subdomains"]}
    assert sorted(subs) == ["api.example.com", "dev.example.com", "ghost.example.com",
                            "mail.example.com", "staging.example.com", "www.example.com"]
    www = subs["www.example.com"]
    assert www["discovery_sources"] == ["crt.sh", "subfinder"]
    assert www["dns_status"] == "resolved" and www["ip_addresses"] == ["192.0.2.81", "2001:db8::81"]
    assert www["cname"] == [] and www["is_wildcard"] is False
    assert www["first_seen_at"] and www["last_seen_at"] and www["resolved_at"]
    assert www["evidence"]["cert_ids"] == []

    api = subs["api.example.com"]
    assert api["discovery_sources"] == ["assetfinder", "crt.sh"]
    assert api["ip_addresses"] == ["192.0.2.82"] and api["cname"] == ["edge.example-cdn.net"]
    assert subs["mail.example.com"]["dns_status"] == "nxdomain"
    assert subs["staging.example.com"]["dns_status"] == "nodata"
    ghost = subs["ghost.example.com"]
    assert ghost["is_wildcard"] is True and ghost["ip_addresses"] == ["203.0.113.250"]
    assert ghost["evidence"]["wildcard_ips"] == ["203.0.113.250"]
    assert subs["dev.example.com"]["discovery_sources"] == ["subfinder"]

    ev = res["evidence"]
    kinds = [e["kind"] for e in ev]
    assert kinds.count("subdomain_source") == 6
    assert kinds.count("wildcard_check") == 1
    assert kinds.count("subdomain_resolution") == 1
    src_ev = {e["payload_json"]["source"]: e for e in ev if e["kind"] == "subdomain_source"}
    assert src_ev["crt.sh"]["payload_json"]["found"] == 5
    assert src_ev["crt.sh"]["payload_json"]["url"].startswith("https://crt.sh/")
    assert src_ev["crt.sh"]["payload_json"]["hosts"] == [
        "www.example.com", "api.example.com", "mail.example.com", "ghost.example.com", "staging.example.com"]
    assert src_ev["amass"]["payload_json"]["error"] == "not installed"
    # raw source output is preserved in evidence; out-of-scope names never become rows
    assert "out.example.org" in src_ev["assetfinder"]["payload_json"]["hosts"]
    assert "out.example.org" not in subs
    assert src_ev["crt.sh"]["source"] == "subdomain source: crt.sh"
    wc = next(e for e in ev if e["kind"] == "wildcard_check")
    assert wc["payload_json"]["wildcard"] is True and wc["source"] == "reconx.subdomain_discovery"
    assert "Wildcard DNS detected: 203.0.113.250" in wc["note"]
    res_ev = next(e for e in ev if e["kind"] == "subdomain_resolution")
    assert len(res_ev["payload_json"]["hosts"]) == 6
    assert res_ev["source"] == "DNS (system-resolver)"

    assert len(res["findings"]) == 1
    f = res["findings"][0]
    assert f["title"] == "Wildcard DNS detected for *.example.com"
    assert f["classification"] == "observation" and f["severity"] == "info" and f["confidence"] == "high"
    assert f["category"] == "dns_wildcard" and f["module"] == "subdomain_discovery"
    assert f["evidence_id"] == wc["id"]
    assert "203.0.113.250" in f["description"] and "1 discovered hostname(s)" in f["description"]


def test_runner_no_wildcard_variant(client):
    created = post_sub_scan(client, "nowild.example")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "completed"
    assert mod["counts"]["wildcard_matches"] == 0 and mod["counts"]["findings"] == 0
    assert "wildcard DNS not detected" in mod["summary"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["findings"] == []
    assert all(s["is_wildcard"] is False for s in res["subdomains"])


def test_runner_all_sources_failed_marks_module_failed(client):
    created = post_sub_scan(client, "sourcesfail.test")
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"  # scope_check succeeded; module failure is isolated
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "failed"
    assert mod["summary"].startswith("All subdomain sources failed")
    assert "crt.sh: HTTP 503" in mod["summary"] and "assetfinder: timed out" in mod["summary"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["subdomains"] == [] and res["findings"] == []
    assert [e["kind"] for e in res["evidence"]] == ["target_validation"]
    logs = client.get(f"/api/scans/{scan['id']}/log").json()["items"]
    assert any("All subdomain sources failed" in i["message"] for i in logs)


def test_runner_some_sources_empty_and_missing(client):
    created = post_sub_scan(client, "empty.test")
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "completed"
    assert mod["counts"]["discovered"] == 0 and mod["counts"]["sources_ok"] == 3
    assert mod["counts"]["sources_failed"] == 3
    assert "0 subdomain(s) discovered from 3 source(s) (3 unavailable/failed); 0 resolved" in mod["summary"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["subdomains"] == [] and res["findings"] == []
    kinds = [e["kind"] for e in res["evidence"]]
    assert kinds.count("subdomain_source") == 6 and kinds.count("wildcard_check") == 1
    assert kinds.count("subdomain_resolution") == 1


def test_runner_truncates_to_cap(client, monkeypatch):
    monkeypatch.setattr(sd, "MAX_SUBDOMAINS", 3)
    created = post_sub_scan(client)
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "completed"
    assert mod["counts"]["discovered"] == 6 and mod["counts"]["stored"] == 3
    assert mod["details"]["truncated"] is True
    assert "3 truncated" in mod["summary"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert [r["hostname"] for r in res["subdomains"]] == [
        "api.example.com", "dev.example.com", "www.example.com"]
    # common service labels are prioritised; hex/numeric CT noise goes last
    res_ev = next(e for e in res["evidence"] if e["kind"] == "subdomain_resolution")
    assert res_ev["payload_json"]["truncated"] is True and res_ev["payload_json"]["discovered_total"] == 6


def test_runner_first_seen_carries_across_scans(client, session_factory):
    from sqlalchemy import update

    from reconx.db.models import Subdomain

    from datetime import datetime, timezone

    first = post_sub_scan(client)
    scan1 = wait_scan(client, first["id"])
    with session_factory() as db:
        db.execute(update(Subdomain).where(Subdomain.scan_id == scan1["id"]).values(
            first_seen_at=datetime(2020, 1, 1, tzinfo=timezone.utc),
            last_seen_at=datetime(2020, 1, 1, tzinfo=timezone.utc)))
        db.commit()

    second = post_sub_scan(client)
    scan2 = wait_scan(client, second["id"])
    res = client.get(f"/api/scans/{scan2['id']}/results").json()
    for row in res["subdomains"]:
        assert row["first_seen_at"].startswith("2020-01-01T00:00:00"), row
        assert row["last_seen_at"].startswith("2026-")  # current run
    assert scan1["id"] != scan2["id"]


def test_runner_skips_ip_target(client):
    created = post_sub_scan(client, "192.0.2.10")
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "skipped"
    assert mod["summary"] == "Subdomain discovery applies to domain targets only"
    assert scan["status"] == "completed"


def test_host_priority_orders_noise_last():
    from reconx.modules.builtin.subdomain_discovery import host_priority

    hosts = ["0a3c4c.example.com", "0.example.com", "www.example.com", "m.example.com",
             "1010-buster-64-minimal.example.com", "0000-forbidden.example.com", "edge.example.com"]
    ordered = sorted(hosts, key=lambda h: host_priority(h, set()))
    # common labels first (shortest first), alpha labels next, hex/numeric noise last
    assert ordered[:3] == ["m.example.com", "www.example.com", "edge.example.com"]
    assert ordered[-2:] == ["0.example.com", "0a3c4c.example.com"]
    # trusted source lifts a random-looking hostname above plain alpha labels
    pair = ["0a3c4c.example.com", "zebra.example.com"]
    key = lambda h: host_priority(h, {"crt.sh"} if h.startswith("0a") else {"subfinder"})
    assert sorted(pair, key=key) == pair
    assert sorted(pair, key=lambda h: host_priority(h, {"subfinder"})) == list(reversed(pair))


def test_runner_builtin_fallbacks_survive_crt_failure_without_tools(client, monkeypatch):
    def fallback_sources(domain: str) -> list[dict]:
        return [
            {"source": "crt.sh", "hosts": [], "error": "ConnectError: [Errno 104] Connection reset by peer",
             "url": "https://crt.sh/?q=%25.example.com&output=json", "raw": {}},
            {"source": "certspotter", "hosts": ["www.example.com", "api.example.com"],
             "wildcards": [], "error": None,
             "url": "https://api.certspotter.com/v1/issuances?domain=example.com&include_subdomains=true&expand=dns_names",
             "raw": {"entries": 2, "sample": []}},
            {"source": "hackertarget", "hosts": ["www.example.com"], "wildcards": [], "error": None,
             "url": "https://api.hackertarget.com/hostsearch/?q=example.com", "raw": {"lines": 1}},
            {"source": "subfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "amass", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "assetfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
        ]

    monkeypatch.setattr(sd, "collect_sources", fallback_sources)
    created = post_sub_scan(client)
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "subdomain_discovery")
    assert mod["status"] == "completed", mod
    assert mod["counts"]["discovered"] == 2 and mod["counts"]["stored"] == 2
    assert mod["counts"]["sources_ok"] == 2 and mod["counts"]["sources_failed"] == 4
    assert "2 subdomain(s) discovered from 2 source(s) (4 unavailable/failed)" in mod["summary"]
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    by = {s["hostname"]: s for s in res["subdomains"]}
    assert set(by) == {"www.example.com", "api.example.com"}
    assert by["www.example.com"]["discovery_sources"] == ["certspotter", "hackertarget"]
    assert by["api.example.com"]["discovery_sources"] == ["certspotter"]
    srcs = {e["payload_json"]["source"]: e for e in res["evidence"] if e["kind"] == "subdomain_source"}
    assert srcs["crt.sh"]["payload_json"]["error"].startswith("ConnectError")
    assert srcs["certspotter"]["payload_json"]["found"] == 2
    assert srcs["hackertarget"]["payload_json"]["found"] == 1
