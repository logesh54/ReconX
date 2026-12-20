"""Phase 6: Port & service discovery - parsers, tool wrappers, scope-aware resolution, runner."""

from __future__ import annotations

import socket
import subprocess
import time

import pytest
from conftest import (REAL_PORT_PARSE_NAABU, REAL_PORT_PARSE_NMAP, REAL_PORT_RESOLVE_IPS,
                      REAL_PORT_RUN_NAABU, REAL_PORT_RUN_NMAP, make_fake_nmap_xml)

from reconx.modules.builtin import port_service as port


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


# --------------------------------------------------------------------------- parsers
def test_parse_naabu_json_variants():
    text = "\n".join([
        "",
        "not json",
        '{"host":"example.com","ip":"192.0.2.55","port":443,"protocol":"tcp"}',
        '{"port":80}',
        '{"port":443,"protocol":"tcp"}',
        '{"port":53,"protocol":"udp"}',
        '{"port":"8080"}',
        '{"port":70000}',
        '{"port":0}',
        '["list"]',
    ])
    assert REAL_PORT_PARSE_NAABU(text) == [80, 443]
    assert port.parse_naabu_json("") == []


def test_parse_nmap_xml_open_ports_only():
    xml = (
        '<?xml version="1.0"?><nmaprun scanner="nmap">'
        '<host><address addr="192.0.2.55" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/>'
        '<service name="http" product="nginx" version="1.24.0" extrainfo="Ubuntu" method="probed"/></port>'
        '<port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>'
        '<port protocol="tcp" portid="8080"><state state="filtered"/></port>'
        '<port protocol="tcp" portid="99999"><state state="open"/></port>'
        '</ports></host></nmaprun>'
    )
    out = REAL_PORT_PARSE_NMAP(xml)
    assert [p["port"] for p in out] == [80, 443]
    p80, p443 = out
    assert p80 == {"port": 80, "protocol": "tcp", "state": "open", "service": "http",
                   "product": "nginx", "version": "1.24.0", "banner": "http nginx 1.24.0 (Ubuntu)"}
    assert p443["service"] == "https" and p443["product"] is None and p443["version"] is None
    assert p443["banner"] == "https"
    assert port.parse_nmap_xml("garbage") == []
    assert port.parse_nmap_xml("<nmaprun><host></nmaprun>") == []  # malformed XML
    assert port.parse_nmap_xml('<?xml version="1.0"?><nmaprun><host/></nmaprun>') == []


def test_make_fake_nmap_xml_roundtrip():
    xml = make_fake_nmap_xml([(8443, "tcp", "https-alt", "Jetty", "11.0.18")])
    out = REAL_PORT_PARSE_NMAP(xml)
    assert out == [{"port": 8443, "protocol": "tcp", "state": "open", "service": "https-alt",
                    "product": "Jetty", "version": "11.0.18", "banner": "https-alt Jetty 11.0.18"}]


# --------------------------------------------------------------------------- scope-aware resolution
def _fake_gai_for(ip: str):
    def gai(host, port, *a, **k):
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 0))]
    return gai


@pytest.mark.parametrize("ip,allowlist,expect_allowed", [
    ("93.184.216.34", None, True),                      # public allowed without allowlist
    ("10.0.0.5", None, False),                          # private needs allowlist
    ("127.0.0.1", None, False),                         # loopback needs allowlist
    ("127.0.0.1", ["127.0.0.1"], True),
    ("10.0.0.5", ["10.0.0.0/8"], True),
    ("169.254.169.254", ["169.254.169.254", "169.254.0.0/16"], False),   # metadata never allowed
    ("169.254.170.2", ["169.254.0.0/16"], False),
])
def test_resolve_host_ips_scope_rules(monkeypatch, ip, allowlist, expect_allowed):
    monkeypatch.setattr(port.socket, "getaddrinfo", _fake_gai_for(ip))
    allowed, blocked, err = REAL_PORT_RESOLVE_IPS("target.example", allowlist=allowlist)
    if expect_allowed:
        assert allowed == [ip] and blocked == [] and err is None
    else:
        assert allowed == [] and blocked == [ip] and "blocked" in (err or "")


def test_resolve_host_ips_mixed_and_errors(monkeypatch):
    def mixed(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]

    monkeypatch.setattr(port.socket, "getaddrinfo", mixed)
    allowed, blocked, err = REAL_PORT_RESOLVE_IPS("mixed.example", allowlist=None)
    assert allowed == ["93.184.216.34"] and blocked == ["10.1.2.3"]
    assert err is None  # allowed list usable; blocked addresses recorded separately

    def gaierror(host, port, *a, **k):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(port.socket, "getaddrinfo", gaierror)
    assert REAL_PORT_RESOLVE_IPS("nope.example") == ([], [], REAL_PORT_RESOLVE_IPS("nope.example")[2])
    assert "DNS resolution failed" in REAL_PORT_RESOLVE_IPS("nope.example")[2]

    def empty(host, port, *a, **k):
        return []

    monkeypatch.setattr(port.socket, "getaddrinfo", empty)
    assert REAL_PORT_RESOLVE_IPS("empty.example") == ([], [], "no addresses resolved")
    assert REAL_PORT_RESOLVE_IPS("bad host") == ([], [], "invalid host")


# --------------------------------------------------------------------------- tool wrappers
def test_run_naabu_missing_and_success_and_timeout(monkeypatch):
    monkeypatch.setattr(port.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": False, "path": None})
    out = REAL_PORT_RUN_NAABU("192.0.2.55")
    assert out["installed"] is False and out["ok"] is False and out["error"] == "not installed"

    monkeypatch.setattr(port.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/usr/bin/naabu"})
    captured = {}

    def fake_run(argv, timeout_s):
        captured["argv"], captured["timeout"] = argv, timeout_s
        return ('{"host":"192.0.2.55","ip":"192.0.2.55","port":443,"protocol":"tcp"}\n'
                '{"port":80}\n'), "", 0, False

    monkeypatch.setattr(port, "_run_binary", fake_run)
    out2 = REAL_PORT_RUN_NAABU("192.0.2.55", timeout_s=33.0)
    argv = captured["argv"]
    assert captured["timeout"] == 33.0
    assert argv[:4] == ["/usr/bin/naabu", "-host", "192.0.2.55", "-top-ports"] and argv[4] == "100"
    for flag in ("-scan-type", "-json", "-silent", "-rate", "-timeout"):
        assert flag in argv
    assert out2["ok"] is True and out2["ports"] == [80, 443] and out2["error"] is None

    monkeypatch.setattr(port, "_run_binary", lambda argv, timeout_s: ("", "", None, True))
    out3 = REAL_PORT_RUN_NAABU("192.0.2.55", timeout_s=5.0)
    assert out3["ok"] is False and "timed out" in out3["error"] and out3["ports"] == []

    monkeypatch.setattr(port, "_run_binary", lambda argv, timeout_s: ("", "boom", 2, False))
    out4 = REAL_PORT_RUN_NAABU("192.0.2.55")
    assert out4["ok"] is False and "exit code 2" in out4["error"]


def test_run_nmap_missing_success_ports_and_timeout(monkeypatch):
    monkeypatch.setattr(port.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": False, "path": None})
    out = REAL_PORT_RUN_NMAP("192.0.2.55", [80])
    assert out["installed"] is False and out["error"] == "not installed"

    monkeypatch.setattr(port.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": "/usr/bin/nmap"})
    captured = {}

    def fake_run(argv, timeout_s):
        captured["argv"], captured["timeout"] = argv, timeout_s
        return make_fake_nmap_xml([(80, "tcp", "http", "nginx", "1.24.0"), (443, "tcp", "https", "nginx", "1.24.0")]), \
            "warning", 0, False

    monkeypatch.setattr(port, "_run_binary", fake_run)
    out2 = REAL_PORT_RUN_NMAP("192.0.2.55", [443, 80, 443], timeout_s=100.0)
    argv = captured["argv"]
    assert argv[:6] == ["/usr/bin/nmap", "-sT", "-Pn", "-n", "-sV", "--version-light"]
    assert argv[-1] == "192.0.2.55"
    assert argv[argv.index("-p") + 1] == "80,443"
    assert argv[argv.index("--host-timeout") + 1] == "80s"
    assert captured["timeout"] == 100.0
    assert out2["ok"] is True and [p["port"] for p in out2["ports"]] == [80, 443]

    out3 = REAL_PORT_RUN_NMAP("192.0.2.55", None)
    assert "--top-ports" in captured["argv"] and "100" in captured["argv"] and "-p" not in captured["argv"]

    monkeypatch.setattr(port, "_run_binary", lambda argv, timeout_s: ("", "", None, True))
    out4 = REAL_PORT_RUN_NMAP("192.0.2.55", [80], timeout_s=9.0)
    assert out4["ok"] is False and "timed out" in out4["error"]

    monkeypatch.setattr(port, "_run_binary", lambda argv, timeout_s: ("", "no host", 1, False))
    out5 = REAL_PORT_RUN_NMAP("192.0.2.55", [80])
    assert out5["ok"] is False and "no XML output" in out5["error"] and "no host" in out5["error"]


# --------------------------------------------------------------------------- runner
def test_port_runner_pipeline(client):
    created = post_active(client, ["subdomain_discovery", "port_service"])
    assert [m["name"] for m in created["modules"]] == ["scope_check", "subdomain_discovery", "port_service"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "port_service")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"hosts": 3, "ips_scanned": 3, "ips_blocked": 0, "open_ports": 6,
                             "hosts_with_open_ports": 3, "evidence": 4, "findings": 3}
    assert mod["summary"] == ("3 host(s)/3 IP(s) scanned; 6 open port(s) on 3 host(s); "
                              "discovery: naabu; service detection: nmap -sV")
    assert mod["details"]["tools"] == {"naabu": True, "nmap": True}
    assert len(mod["details"]["ips"]) == 3

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    ports = res["open_ports"]
    assert len(ports) == 6
    by_key = {(p["ip"], p["port"]): p for p in ports}
    assert sorted(by_key) == [("192.0.2.55", 80), ("192.0.2.55", 443), ("192.0.2.55", 8443),
                              ("192.0.2.56", 22), ("192.0.2.56", 80), ("192.0.2.82", 8443)]
    p443 = by_key[("192.0.2.55", 443)]
    assert p443["protocol"] == "tcp" and p443["state"] == "open" and p443["service"] == "https"
    assert p443["product"] == "nginx" and p443["version"] == "1.24.0" and p443["source"] == "naabu+nmap"
    assert by_key[("192.0.2.56", 22)]["service"] == "ssh" and by_key[("192.0.2.56", 22)]["version"] == "9.1"
    assert by_key[("192.0.2.82", 8443)]["product"] == "Jetty"
    assert all(p["collected_at"] for p in ports)

    evs = res["evidence"]
    scan_evs = [e for e in evs if e["kind"] == "port_scan"]
    assert len(scan_evs) == 3
    ex_ev = next(e for e in scan_evs if e["payload_json"]["host"] == "example.com")
    assert ex_ev["payload_json"]["open_ports"] == 5
    assert [i["ip"] for i in ex_ev["payload_json"]["ips"]] == ["192.0.2.55", "192.0.2.56"]
    assert ex_ev["payload_json"]["ips"][0]["discovery"] == "naabu"
    dev_ev = next(e for e in scan_evs if e["payload_json"]["host"] == "dev.example.com")
    assert dev_ev["payload_json"]["ips"][0]["reused"] is True and dev_ev["payload_json"]["open_ports"] == 1
    sum_ev = next(e for e in evs if e["kind"] == "port_analysis")
    assert len(sum_ev["payload_json"]["ips"]) == 3 and sum_ev["payload_json"]["tools"] == {"naabu": True, "nmap": True}

    findings = [f for f in res["findings"] if f["module"] == "port_service"]
    assert [f["title"] for f in findings] == ["Open ports observed on example.com (5)",
                                              "Open ports observed on api.example.com (1)",
                                              "Open ports observed on dev.example.com (1)"]
    ex_f = findings[0]
    assert ex_f["severity"] == "info" and ex_f["classification"] == "informational"
    assert ex_f["confidence"] == "high" and ex_f["category"] == "ports" and ex_f["evidence_id"] == ex_ev["id"]
    assert "192.0.2.55: 80/tcp http (nginx 1.24.0), 443/tcp https (nginx 1.24.0), 8443/tcp https-alt (Jetty 11.0.18)" in ex_f["description"]
    assert "not a vulnerability finding" in ex_f["description"]


def test_port_runner_naabu_missing_falls_back_to_nmap(client, monkeypatch):
    monkeypatch.setattr(port, "run_naabu",
                        lambda ip, **kw: {"tool": "naabu", "installed": False, "ok": False, "ports": [],
                                          "error": "not installed", "argv": []})
    scan = wait_scan(client, post_active(client, ["port_service"])["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "port_service")
    assert mod["counts"] == {"hosts": 1, "ips_scanned": 2, "ips_blocked": 0, "open_ports": 8,
                             "hosts_with_open_ports": 1, "evidence": 2, "findings": 1}
    assert mod["summary"] == ("1 host(s)/2 IP(s) scanned; 8 open port(s) on 1 host(s); "
                              "discovery: nmap --top-ports 100; service detection: nmap -sV")
    assert mod["details"]["tools"] == {"naabu": False, "nmap": True}
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert len(res["open_ports"]) == 8
    assert all(p["source"] == "nmap" for p in res["open_ports"])


def test_port_runner_nmap_failure_keeps_naabu_ports_without_service(client, monkeypatch):
    monkeypatch.setattr(port, "run_nmap",
                        lambda ip, ports, **kw: {"tool": "nmap", "installed": True, "ok": False, "ports": [],
                                                 "error": "timed out after 110s", "argv": []})
    scan = wait_scan(client, post_active(client, ["port_service"])["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "port_service")
    assert mod["counts"]["open_ports"] == 5 and mod["counts"]["findings"] == 1
    assert mod["summary"] == "1 host(s)/2 IP(s) scanned; 5 open port(s) on 1 host(s); discovery: naabu"
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["open_ports"]
    assert len(rows) == 5 and all(r["service"] is None and r["source"] == "naabu" for r in rows)
    ev = next(e for e in res["evidence"] if e["kind"] == "port_scan")
    assert ev["payload_json"]["ips"][0]["error"] == "nmap service detection failed: timed out after 110s"
    f = next(f for f in res["findings"] if f["module"] == "port_service")
    assert "22/tcp unknown, 80/tcp unknown" in f["description"]


def test_port_runner_blocked_scope_records_observation(client, monkeypatch):
    monkeypatch.setattr(port, "resolve_host_ips",
                        lambda host, **kw: ([], ["10.9.8.7"],
                                            "blocked: resolved address(es) 10.9.8.7 are outside the allowlisted scope"))
    scan = wait_scan(client, post_active(client, ["port_service"])["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "port_service")
    assert mod["counts"] == {"hosts": 1, "ips_scanned": 0, "ips_blocked": 1, "open_ports": 0,
                             "hosts_with_open_ports": 0, "evidence": 2, "findings": 1}
    assert mod["summary"] == ("1 host(s)/0 IP(s) scanned; 1 IP(s) blocked by scope; "
                              "0 open port(s) on 0 host(s); discovery: nmap --top-ports 100")
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    assert res["open_ports"] == []
    f = res["findings"][0]
    assert f["title"] == "Port scan skipped for example.com"
    assert f["classification"] == "observation" and f["severity"] == "info"
    assert "outside the allowlisted scope" in f["description"]
    scan_ev = next(e for e in res["evidence"] if e["kind"] == "port_scan")
    assert scan_ev["payload_json"]["blocked_ips"] == ["10.9.8.7"]


def test_port_runner_authorization_and_passive_filtering(client):
    r = client.post("/api/scans", json={"target": "example.com", "profile": "infrastructure_discovery",
                                        "mode": "active"})
    assert r.status_code == 422 and r.json()["detail"]["code"] == "authorization_required"
    r2 = client.post("/api/scans", json={"target": "example.com", "profile": "custom",
                                          "modules": ["port_service", "related_assets"]})
    assert r2.status_code == 201, r2.text
    created = r2.json()
    assert [m["name"] for m in created["modules"]] == ["scope_check", "related_assets"]
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    assert client.get(f"/api/scans/{scan['id']}/results").json()["open_ports"] == []


def test_real_parser_symbols_exposed():
    assert callable(REAL_PORT_RUN_NAABU) and callable(REAL_PORT_RUN_NMAP)
    assert callable(REAL_PORT_PARSE_NAABU) and callable(REAL_PORT_PARSE_NMAP)
