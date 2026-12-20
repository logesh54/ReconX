"""Shared pytest fixtures: every test gets an isolated data/config dir + database."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIST = REPO_ROOT / "frontend" / "dist"


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """Isolated XDG dirs and no stray RECONX_* overrides."""
    data = tmp_path / "data"
    cfg = tmp_path / "cfg"
    for key in ("RECONX_DATABASE_URL", "RECONX_INSTANCE_ID", "RECONX_PORT", "RECONX_HOST",
                "RECONX_BROWSER", "RECONX_PYTHON", "RECONX_TESTSSL", "RECONX_TOOL_DIRS"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("RECONX_HOME", str(REPO_ROOT))
    monkeypatch.setenv("RECONX_DATA_DIR", str(data))
    monkeypatch.setenv("RECONX_CONFIG_DIR", str(cfg))
    import reconx.logging_setup as logging_setup

    logging_setup._configured = False
    return {"data": data, "config": cfg, "tmp": tmp_path}


@pytest.fixture()
def app(app_env):
    from reconx.api.app import create_app
    from reconx.config import AppConfig
    from reconx.core.tools import clear_tools_cache

    clear_tools_cache()
    application = create_app(
        config=AppConfig(host="127.0.0.1", port=8000),
        allowed_hosts={"testserver", "127.0.0.1", "localhost"},
        auto_migrate=True,
        mutation_rate_limit=100_000,
        instance_id="test-instance",
    )
    yield application
    from reconx.modules import registry

    for name in list(registry.registered_names()):
        if name.startswith("_"):
            registry.unregister(name)


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def session_factory(app):
    return app.state.session_factory


@pytest.fixture()
def venv_python() -> Path:
    py = REPO_ROOT / ".venv" / "bin" / "python"
    if not py.is_file():
        pytest.skip("run ./install.sh --user first (no .venv found)")
    return py


# --------------------------------------------------------------------------- Phase 2 fakes
# Real network integrations (RDAP HTTP + DNS) are replaced by deterministic
# fakes for every test. Unit tests that need the real functions import the
# captured originals below.
from reconx.modules.builtin import dns_intel as _dns_intel_mod  # noqa: E402
from reconx.modules.builtin import domain_intel as _domain_intel_mod  # noqa: E402

REAL_FETCH_RDAP = _domain_intel_mod.fetch_rdap_domain
REAL_COLLECT_DNS = _dns_intel_mod.collect_dns


def make_fake_rdap(domain: str) -> dict:
    return {
        "objectClassName": "domain",
        "handle": "TEST-DOMAIN-1",
        "ldhName": domain.upper(),
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-02T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2025-06-01T12:00:00Z"},
        ],
        "nameservers": [
            {"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE-DNS.NET"},
            {"objectClassName": "nameserver", "ldhName": "NS2.EXAMPLE-DNS.NET"},
        ],
        "secureDNS": {"delegationSigned": True},
        "entities": [{
            "objectClassName": "entity",
            "handle": "TEST-REG",
            "roles": ["registrar"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "Example Registrar, Inc."],
            ]],
            "publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
        }],
    }


def make_fake_dns(domain: str, *, nxdomain: bool = False, nameservers: tuple[str, ...] | None = None):
    from reconx.modules.builtin.dns_intel import DnsCollection, DnsQueryResult

    ns = nameservers or ("ns1.example-dns.net.", "ns2.example-dns.net.")
    queries: list[DnsQueryResult] = []

    def add(qname: str, rdtype: str, texts: list[str]):
        if nxdomain:
            rcode, recs = "NXDOMAIN", []
        elif texts:
            rcode, recs = "NOERROR", [{"text": t, "ttl": 300} for t in texts]
        else:
            rcode, recs = "NODATA", []
        queries.append(DnsQueryResult(
            qname=qname, rdtype=rdtype, rcode=rcode, records=recs,
            raw=f";; fake response for {qname} {rdtype}\n",
        ))

    add(domain, "A", ["192.0.2.55", "192.0.2.56"])
    add(domain, "AAAA", ["2001:db8::55"])
    add(domain, "MX", ["10 mail.example-dns.net."])
    add(domain, "NS", list(ns))
    add(domain, "TXT", ['"v=spf1 include:_spf.example-dns.net -all"'])
    add(domain, "SOA", ["ns1.example-dns.net. hostmaster.example-dns.net. 2025010101 7200 900 1209600 300"])
    add(domain, "CAA", ['0 issue "letsencrypt.org"'])
    add(domain, "DS", ["12345 13 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"])
    add(f"_dmarc.{domain}", "TXT", ['"v=DMARC1; p=quarantine; rua=mailto:dmarc@example-dns.net"'])
    add(f"default._domainkey.{domain}", "TXT",
        ['"v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDfake"'])
    add("ns1.example-dns.net", "A", ["198.51.100.53"])
    add("ns2.example-dns.net", "A", ["198.51.100.54"])
    add("55.2.0.192.in-addr.arpa", "PTR", ["host.example-dns.net."])
    return DnsCollection(domain=domain, queries=queries)


@pytest.fixture(autouse=True)
def offline_intel(monkeypatch):
    """Replace RDAP/DNS network calls with deterministic fixtures for all tests."""
    from reconx.modules.builtin import dns_intel, domain_intel

    def fake_fetch(domain, *, client=None, bootstrap=None):
        return domain_intel.RdapResult(
            status=200, url=f"https://rdap.example.test/domain/{domain}",
            data=make_fake_rdap(domain),
        )

    def fake_collect(domain, **kwargs):
        return make_fake_dns(domain, nxdomain=domain.startswith("nxdomain."))

    # no IANA bootstrap fetch in tests: the fetch is faked, so bootstrap is irrelevant
    monkeypatch.setattr(domain_intel, "get_bootstrap", lambda **kw: None)
    monkeypatch.setattr(domain_intel, "fetch_rdap_domain", fake_fetch)
    monkeypatch.setattr(dns_intel, "collect_dns", fake_collect)


# --------------------------------------------------------------------------- Phase 3 fakes
# Subdomain discovery + IP intelligence network integrations are replaced by
# deterministic fakes for every test (offline suite). Originals are captured so
# unit tests can exercise the real parsing/collection functions directly.
from reconx.modules.builtin import ip_intel as _ip_mod  # noqa: E402
from reconx.modules.builtin import subdomain_discovery as _sub_mod  # noqa: E402

REAL_SUB_COLLECT_SOURCES = _sub_mod.collect_sources
REAL_SUB_RESOLVE_HOST = _sub_mod.resolve_host
REAL_SUB_DETECT_WILDCARD = _sub_mod.detect_wildcard
REAL_IP_LOOKUP_CYMRU = _ip_mod.lookup_cymru
REAL_IP_FETCH_RDAP = _ip_mod.fetch_rdap_ip
REAL_IP_IPINFO_LOOKUP = _ip_mod.ipinfo_lookup
REAL_IP_PARSE_CYMRU = _ip_mod.parse_cymru

FAKE_DNS_TABLE: dict[tuple[str, str], tuple[str, list[str]]] = {
    ("www.example.com", "A"): ("NOERROR", ["192.0.2.81"]),
    ("www.example.com", "AAAA"): ("NOERROR", ["2001:db8::81"]),
    ("www.example.com", "CNAME"): ("NODATA", []),
    ("api.example.com", "A"): ("NOERROR", ["192.0.2.82"]),
    ("api.example.com", "AAAA"): ("NODATA", []),
    ("api.example.com", "CNAME"): ("NOERROR", ["edge.example-cdn.net."]),
    ("mail.example.com", "A"): ("NXDOMAIN", []),
    ("mail.example.com", "AAAA"): ("NXDOMAIN", []),
    ("mail.example.com", "CNAME"): ("NXDOMAIN", []),
    ("ghost.example.com", "A"): ("NOERROR", ["203.0.113.250"]),
    ("ghost.example.com", "AAAA"): ("NODATA", []),
    ("ghost.example.com", "CNAME"): ("NODATA", []),
    ("staging.example.com", "A"): ("NOERROR", []),
    ("staging.example.com", "AAAA"): ("NOERROR", []),
    ("staging.example.com", "CNAME"): ("NOERROR", []),
    ("dev.example.com", "A"): ("NOERROR", ["192.0.2.82"]),
    ("dev.example.com", "AAAA"): ("NODATA", []),
    ("dev.example.com", "CNAME"): ("NODATA", []),
}


def make_fake_rdap_ip(ip: str) -> dict:
    v6 = ":" in ip
    if v6:
        cidr = {"v6prefix": "2001:db8::", "length": 32}
        start, end = "2001:db8::", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
    else:
        parts = ip.split(".")
        cidr = {"v4prefix": ".".join(parts[:3] + ["0"]), "length": 24}
        start, end = ".".join(parts[:3] + ["0"]), ".".join(parts[:3] + ["255"])
    return {
        "objectClassName": "ip network",
        "handle": f"NET-{ip}",
        "name": "EXAMPLE-NET",
        "type": "ASSIGNMENT",
        "startAddress": start,
        "endAddress": end,
        "cidr0_cidrs": [cidr],
        "events": [
            {"eventAction": "registration", "eventDate": "2019-01-02T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-06-01T00:00:00Z"},
        ],
        "entities": [{
            "objectClassName": "entity",
            "handle": "ORG-EX1",
            "roles": ["registrant"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text",
                 "Example Wildcard GmbH" if ip.startswith("203.0.113.") else "Example Hosting LLC"],
            ]],
        }],
    }


def make_fake_cymru(ip: str) -> dict:
    table = {
        "192.0.2.55": (64500, "192.0.2.0/24", "US", "arin", "2020-01-01", "EXAMPLE-HOSTING - Example Hosting LLC"),
        "192.0.2.56": (64501, "192.0.2.0/24", "US", "arin", "2021-02-02", "DIGITALOCEAN-ASN - DigitalOcean, LLC"),
        "192.0.2.81": (64502, "192.0.2.0/24", "US", "arin", "2021-03-03", "WILDCARD-HOST - Example Hosting LLC"),
        "192.0.2.82": (64502, "192.0.2.0/24", "US", "arin", "2021-03-03", "WILDCARD-HOST - Example Hosting LLC"),
        "203.0.113.250": (64503, "203.0.113.0/24", "DE", "ripe", "2022-04-04", "WILDCARD-NET - Example Wildcard GmbH"),
        "2001:db8::55": (64504, "2001:db8::/32", "US", "arin", "2023-05-05", "GOOGLE-CLOUD-PLATFORM - Google LLC"),
        "2001:db8::81": (64504, "2001:db8::/32", "US", "arin", "2023-05-05", "GOOGLE-CLOUD-PLATFORM - Google LLC"),
        "192.0.2.250": (64505, "192.0.2.0/24", "US", "arin", "2018-08-08", "FAILTEST - Unreachable Registry Example"),
    }
    if ip not in table:
        return {"asn": None, "prefix": None, "country": None, "registry": None,
                "allocated": None, "as_name": None}
    asn, prefix, cc, reg, allocated, name = table[ip]
    return {"asn": str(asn), "prefix": prefix, "country": cc, "registry": reg,
            "allocated": allocated, "as_name": name}


def _fake_sub_sources(domain: str) -> list[dict]:
    if domain == "sourcesfail.test":
        return [
            {"source": "crt.sh", "hosts": [], "error": "HTTP 503", "url": None, "raw": {}},
            {"source": "subfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "amass", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "assetfinder", "hosts": [], "error": "timed out after 30s", "url": None, "raw": {}},
        ]
    if domain == "empty.test":
        return [
            {"source": "crt.sh", "hosts": [], "wildcards": [], "error": None, "url": None, "raw": {"entries": 0}},
            {"source": "subfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "amass", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "assetfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
        ]
    return [
        {"source": "crt.sh",
         "hosts": [f"www.{domain}", f"api.{domain}", f"mail.{domain}", f"ghost.{domain}", f"staging.{domain}"],
         "wildcards": [domain], "error": None,
         "url": f"https://crt.sh/?q=%25.{domain}&output=json",
         "raw": {"entries": 3, "names_seen": 9, "wildcards": [domain],
                 "sample": [{"id": 1, "name_value": f"*.{domain}\nwww.{domain}", "not_before": "2024-01-01",
                             "not_after": "2025-01-01", "issuer_name": "Example CA"}]}},
        {"source": "subfinder", "hosts": [f"www.{domain}", f"dev.{domain}"],
         "error": None, "url": None,
         "raw": {"sub_sources": {"crtsh": 2}, "timed_out": False, "lines": 2, "version": "2.17.0"}},
        {"source": "amass", "hosts": [], "error": "not installed", "url": None, "raw": {}},
        {"source": "assetfinder", "hosts": [f"api.{domain}", "out.example.org"],
         "error": None, "url": None,
         "raw": {"timed_out": False, "version": "1.0"}},
    ]


def _fake_sub_dns_lookup(name: str, rdtype: str) -> tuple[str, list[str]]:
    key = (name, rdtype)
    if key in FAKE_DNS_TABLE:
        return FAKE_DNS_TABLE[key]
    if name.startswith("reconx-wc-") and rdtype == "A":
        return "NOERROR", ["203.0.113.250"]
    if name.startswith("reconx-wc-"):
        return "NODATA", []
    return "NXDOMAIN", []


def _fake_detect_wildcard(domain: str, **kwargs) -> dict:
    if domain.startswith("nowild.") or domain == "empty.test":
        return {"wildcard": False, "ips": [], "samples": []}
    sample = f"reconx-wc-abcd1234.{domain}"
    return {"wildcard": True, "ips": ["203.0.113.250"],
            "samples": [{"name": sample, "a": ["203.0.113.250"], "aaaa": [], "rcode": "NOERROR"}]}


def _fake_resolve_domain_ips(domain: str) -> list[str]:
    if domain.startswith("nxdomain."):
        return []
    return ["192.0.2.55", "192.0.2.56", "2001:db8::55"]


def _fake_reverse_ptr(ip: str) -> str | None:
    return {
        "192.0.2.55": "host.example-dns.net",
        "192.0.2.56": "host2.example-dns.net",
    }.get(ip)


def _fake_lookup_cymru(ip: str) -> dict:
    parsed = make_fake_cymru(ip)
    ok = bool(parsed["asn"])
    return {**parsed, "ok": ok, "raw": f"AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n"
            f"{parsed['asn']} | {ip} | {parsed['prefix']} | {parsed['country']} | {parsed['registry']} | "
            f"{parsed['allocated']} | {parsed['as_name']}\n",
            "error": None if ok else "no ASN mapping returned"}


def _fake_fetch_rdap_ip(ip: str, *, client=None, bootstrap=None):
    url = f"https://rdap.example.test/ip/{ip}"
    if ip.endswith(".99"):
        return _ip_mod.RdapIpResult(status=404, url=url, data=None, error="not found")
    if ip == "192.0.2.250":
        return _ip_mod.RdapIpResult(status=0, url=url, data=None, error="ReadTimeout: fake")
    return _ip_mod.RdapIpResult(status=200, url=url, data=make_fake_rdap_ip(ip))


def _fake_ipinfo_lookup(ip: str, token: str, *, client=None) -> dict | None:
    if token != "test-token":
        return None
    return {"city": "Los Angeles", "region": "California", "country": "US",
            "org": "Example Org", "hostname": None}


@pytest.fixture(autouse=True)
def offline_phase3(monkeypatch):
    """Replace Phase 3 network/tool calls with deterministic fakes for all tests."""
    monkeypatch.setattr(_sub_mod, "collect_sources", _fake_sub_sources)
    monkeypatch.setattr(_sub_mod, "detect_wildcard", _fake_detect_wildcard)
    monkeypatch.setattr(_sub_mod, "_dns_lookup", _fake_sub_dns_lookup)
    monkeypatch.setattr(_ip_mod, "get_rdap_ip_bootstrap", lambda *a, **k: None)
    monkeypatch.setattr(_ip_mod, "resolve_domain_ips", _fake_resolve_domain_ips)
    monkeypatch.setattr(_ip_mod, "reverse_ptr", _fake_reverse_ptr)
    monkeypatch.setattr(_ip_mod, "lookup_cymru", _fake_lookup_cymru)
    monkeypatch.setattr(_ip_mod, "fetch_rdap_ip", _fake_fetch_rdap_ip)
    monkeypatch.setattr(_ip_mod, "ipinfo_lookup", _fake_ipinfo_lookup)


# --------------------------------------------------------------------------- Phase 4 fakes
# Web-facing modules (http_analysis / tech_fingerprint / waf_detection / cdn_detection)
# never touch the network in tests: deterministic site fixtures + fakes for every seam.
from reconx.modules import web_utils as _web_utils  # noqa: E402
from reconx.modules.builtin import cdn_detection as _cdn_mod  # noqa: E402
from reconx.modules.builtin import http_analysis as _http_mod  # noqa: E402
from reconx.modules.builtin import tech_fingerprint as _tech_mod  # noqa: E402
from reconx.modules.builtin import waf_detection as _waf_mod  # noqa: E402

REAL_WEB_PROBE_URL = _web_utils.probe_url
REAL_WEB_PROBE_HOST = _web_utils.probe_host
REAL_TECH_FINGERPRINT_HTTP = _tech_mod.fingerprint_from_http
REAL_TECH_PARSE_WHATWEB = _tech_mod.parse_whatweb_json
REAL_TECH_WHATWEB_SCAN = _tech_mod.whatweb_scan
REAL_TECH_HTTPX_CLI_SCAN = _tech_mod.httpx_cli_scan
REAL_WAF_PARSE = _waf_mod.parse_wafw00f_output
REAL_WAF_WAFW00F_SCAN = _waf_mod.wafw00f_scan


def fake_http_site(host: str) -> dict:
    """Deterministic per-host web fixtures used by http/tech/cdn/waf fakes."""
    if host == "example.com":
        return {
            "title": "Example Domain",
            "https_headers": {
                "server": "nginx/1.24.0", "content-type": "text/html; charset=UTF-8",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY", "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
            },
            "http_headers": {"server": "nginx/1.24.0", "content-type": "text/html"},
            "set_cookies": ["sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax",
                            "pref=1; Path=/"],
            "body": ('<html><head><title>Example Domain</title>'
                     '<meta name="generator" content="WordPress 6.4.3">'
                     '<link rel="stylesheet" href="/wp-content/themes/x/style.css"></head>'
                     '<body><div data-reactroot></div>'
                     '<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>'
                     '<script async src="https://www.googletagmanager.com/gtag/js"></script>'
                     '</body></html>'),
            "http_scheme": "redirect_https",
        }
    if host == "www.example.com":
        return {
            "title": "WWW Example",
            "https_headers": {"server": "Apache/2.4.58", "x-powered-by": "PHP/8.2.1",
                              "content-type": "text/html"},
            "http_headers": {"server": "Apache/2.4.58", "content-type": "text/html"},
            "set_cookies": ["wp-settings-1=abc; Path=/"],
            "body": ('<html><head><title>WWW Example</title></head><body>'
                     '<script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>'
                     '</body></html>'),
            "http_scheme": "ok",
        }
    if host == "api.example.com":
        return {
            "title": "API",
            "https_headers": {},
            "http_headers": {"server": "cloudflare", "cf-ray": "8abc123-LAX",
                             "content-type": "application/json"},
            "set_cookies": [],
            "body": '<html><body>{"ok": true}</body></html>',
            "http_scheme": "ok",
            "https_down": True,
        }
    return {
        "title": f"Host {host}",
        "https_headers": {"server": "nginx", "content-type": "text/html"},
        "http_headers": {"server": "nginx", "content-type": "text/html"},
        "set_cookies": [],
        "body": f"<html><head><title>Host {host}</title></head><body>dev</body></html>",
        "http_scheme": "redirect_https",
    }


def _fake_web_scheme_for(host: str) -> str:
    return fake_http_site(host)["http_scheme"]


def _fake_probe_host(host: str, *, target=None, client=None) -> dict:
    site = fake_http_site(host)
    https_down = bool(site.get("https_down"))
    https_headers = site["https_headers"]
    http_headers = site["http_headers"]
    if https_down:
        https = {"url": f"https://{host}/", "final_url": f"https://{host}/", "status": None,
                 "error": "ConnectError: connection refused", "redirect_chain": [],
                 "redirect_blocked": None, "server": None, "content_type": None,
                 "body_bytes": 0, "title": None, "elapsed_ms": 5, "headers": {}}
    else:
        https = {"url": f"https://{host}/", "final_url": f"https://{host}/", "status": 200,
                 "error": None, "redirect_chain": [{"url": f"https://{host}/", "status": 200, "location": None}],
                 "redirect_blocked": None, "server": https_headers.get("server"),
                 "content_type": https_headers.get("content-type"), "body_bytes": 1024,
                 "title": site["title"], "elapsed_ms": 42, "headers": dict(https_headers)}
    scheme = site["http_scheme"]
    if scheme == "redirect_https":
        http = {"url": f"http://{host}/", "final_url": f"https://{host}/", "status": 200,
                "error": None, "redirect_chain": [
                    {"url": f"http://{host}/", "status": 301, "location": f"https://{host}/"},
                    {"url": f"https://{host}/", "status": 200, "location": None}],
                "redirect_blocked": None, "server": https_headers.get("server"),
                "content_type": https_headers.get("content-type"), "body_bytes": 1024,
                "title": site["title"], "elapsed_ms": 30, "headers": dict(https_headers)}
    else:
        http = {"url": f"http://{host}/", "final_url": f"http://{host}/", "status": 200,
                "error": None, "redirect_chain": [{"url": f"http://{host}/", "status": 200, "location": None}],
                "redirect_blocked": None, "server": http_headers.get("server"),
                "content_type": http_headers.get("content-type"), "body_bytes": 512,
                "title": site["title"], "elapsed_ms": 20, "headers": dict(http_headers)}
    https_ok = not https_down
    http_redirect = scheme == "redirect_https"
    primary_headers = https_headers if https_ok else http_headers
    security = _web_utils.extract_security(primary_headers,
                                           _web_utils.parse_cookies(site["set_cookies"]))
    return {
        "host": host, "https": https, "http": http,
        "https_available": https_ok, "http_available": True,
        "http_redirects_to_https": http_redirect,
        "final_status": 200, "uses_https": https_ok,
        "server": https_headers.get("server") if https_ok else http_headers.get("server"),
        "title": site["title"], "security": security,
    }


def _fake_fetch_page(url: str, target=None) -> dict:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    site = fake_http_site(host)
    if host == "api.example.com":
        headers = dict(site["http_headers"])
    else:
        headers = dict(site["https_headers"])
    return {"url": url, "final_url": url, "status": 200, "error": None, "headers": headers,
            "set_cookies": list(site["set_cookies"]), "body_snippet": site["body"],
            "title": site["title"], "content_type": headers.get("content-type"),
            "body_bytes": len(site["body"]), "elapsed_ms": 25, "redirect_chain": [],
            "redirect_blocked": None}


def _fake_whatweb_scan(url: str, *, timeout_s: float = 35.0) -> dict:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    cands = []
    if host == "example.com":
        cands = [
            {"name": "Nginx", "category": "Web server", "version": "1.24.0", "confidence": "probable",
             "source": "whatweb", "evidence": {"plugin": "HTTPServer", "strings": ["nginx/1.24.0"],
                                               "versions": ["1.24.0"], "module": ["1.24.0"]}},
            {"name": "WordPress", "category": "CMS", "version": "6.4.3", "confidence": "probable",
             "source": "whatweb", "evidence": {"plugin": "WordPress", "strings": ["6.4.3"],
                                               "versions": ["6.4.3"], "module": []}},
        ]
    elif host == "www.example.com":
        cands = [
            {"name": "Apache HTTP Server", "category": "Web server", "version": "2.4.58",
             "confidence": "probable", "source": "whatweb",
             "evidence": {"plugin": "Apache", "strings": ["2.4.58"], "versions": ["2.4.58"], "module": []}},
            {"name": "PHP", "category": "Programming language", "version": "8.2.1",
             "confidence": "probable", "source": "whatweb",
             "evidence": {"plugin": "PHP", "strings": ["8.2.1"], "versions": ["8.2.1"], "module": []}},
        ]
    elif host == "api.example.com":
        cands = [
            {"name": "Cloudflare", "category": "CDN / Reverse proxy", "version": None,
             "confidence": "probable", "source": "whatweb",
             "evidence": {"plugin": "HTTPServer", "strings": ["cloudflare"], "versions": [], "module": []}},
        ]
    return {"tool": "whatweb", "url": url, "ok": True, "candidates": cands, "error": None,
            "raw": [{"target": url, "plugins": {c["name"]: {"string": c["evidence"].get("strings") or []}
                                                for c in cands}}] if cands else []}


def _fake_httpx_cli_scan(url: str, *, timeout_s: float = 25.0) -> dict:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    cands = []
    if host == "example.com":
        cands = [
            {"name": "Nginx", "category": "Web server", "version": None, "confidence": "probable",
             "source": "httpx-cli", "evidence": {"tech": "Nginx", "webserver": "nginx"}},
            {"name": "React", "category": "Framework / Library", "version": None, "confidence": "probable",
             "source": "httpx-cli", "evidence": {"tech": "React", "webserver": "nginx"}},
        ]
    elif host == "api.example.com":
        cands = [
            {"name": "Cloudflare", "category": "CDN / Reverse proxy", "version": None,
             "confidence": "probable", "source": "httpx-cli",
             "evidence": {"tech": "Cloudflare", "webserver": "cloudflare"}},
        ]
    return {"tool": "httpx", "url": url, "ok": True, "candidates": cands, "error": None,
            "raw": {"tech": [c["name"] for c in cands], "webserver": None, "status_code": 200} if cands else None}


def _fake_wafw00f_scan(url: str, *, timeout_s: float = 75.0) -> dict:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    entries = []
    if host == "example.com":
        entries = [{"detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc.",
                    "url": url}]
    return {"tool": "wafw00f", "url": url, "installed": True, "ok": True,
            "entries": entries, "error": None}


def _fake_cname_lookup(host: str) -> tuple[list[str], str | None]:
    table = {
        "example.com": ["example.com.cdn.cloudflare.net"],
        "www.example.com": ["www.example.com.akamaiedge.net"],
    }
    return list(table.get(host, [])), None


@pytest.fixture(autouse=True)
def offline_phase4(monkeypatch):
    """Replace Phase 4 web/tool integrations with deterministic fakes for all tests."""
    monkeypatch.setattr(_http_mod, "probe_host", _fake_probe_host)
    monkeypatch.setattr(_tech_mod, "fetch_page", _fake_fetch_page)
    monkeypatch.setattr(_tech_mod, "whatweb_scan", _fake_whatweb_scan)
    monkeypatch.setattr(_tech_mod, "httpx_cli_scan", _fake_httpx_cli_scan)
    monkeypatch.setattr(_waf_mod, "wafw00f_scan", _fake_wafw00f_scan)
    monkeypatch.setattr(_cdn_mod, "cname_lookup", _fake_cname_lookup)
