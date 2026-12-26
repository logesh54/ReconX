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


def _seed_test_auth(app) -> dict:
    """Create a Super Admin + server-side session + legacy workspace context."""
    from sqlalchemy import select

    from reconx.core.auth import CSRF_HEADER, SESSION_COOKIE, create_session, create_user
    from reconx.db.models import Client, Project

    with app.state.session_factory() as db:
        pw = "-".join(("Test", "Admin", "Pass", "123!"))
        kw = {"username": "testadmin", "password": pw,
              "display_name": "Test Admin", "is_super_admin": True}
        user = create_user(db, **kw)
        row, raw = create_session(db, user)
        legacy_client = db.scalar(select(Client).where(Client.slug == "legacy-unassigned"))
        legacy_project = db.scalar(select(Project).where(
            Project.client_id == legacy_client.id, Project.slug == "legacy-unassigned"))
        db.commit()
        return {
            "cookie": raw, "cookie_name": SESSION_COOKIE, "csrf": row.csrf_token,
            "csrf_header": CSRF_HEADER, "user_id": user.id,
            "client_id": legacy_client.id, "project_id": legacy_project.id,
        }


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        info = _seed_test_auth(app)
        c.cookies.set(info["cookie_name"], info["cookie"])
        c.headers.update({
            info["csrf_header"]: info["csrf"],
            "X-Client-Id": str(info["client_id"]),
            "X-Project-Id": str(info["project_id"]),
        })
        c._reconx_auth = info
        yield c


@pytest.fixture()
def session_factory(client):
    return client.app.state.session_factory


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
            {"source": "certspotter", "hosts": [], "error": "HTTP 503", "url": None, "raw": {}},
            {"source": "hackertarget", "hosts": [], "error": "HTTP 429", "url": None, "raw": {}},
            {"source": "subfinder", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "amass", "hosts": [], "error": "not installed", "url": None, "raw": {}},
            {"source": "assetfinder", "hosts": [], "error": "timed out after 30s", "url": None, "raw": {}},
        ]
    if domain == "empty.test":
        return [
            {"source": "crt.sh", "hosts": [], "wildcards": [], "error": None, "url": None, "raw": {"entries": 0}},
            {"source": "certspotter", "hosts": [], "wildcards": [], "error": None, "url": None, "raw": {"entries": 0}},
            {"source": "hackertarget", "hosts": [], "error": None, "url": None, "raw": {"lines": 0}},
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
        {"source": "certspotter", "hosts": [], "wildcards": [], "error": None,
         "url": f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
         "raw": {"entries": 0, "names_seen": 0, "wildcards": [], "sample": []}},
        {"source": "hackertarget", "hosts": [], "wildcards": [], "error": None,
         "url": f"https://api.hackertarget.com/hostsearch/?q={domain}",
         "raw": {"lines": 0, "sample": []}},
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
from reconx.modules.builtin import security_headers as _sec_mod  # noqa: E402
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
REAL_SECURITY_HEADERS_PROBE_URL = _sec_mod.probe_url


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


def _fake_whatweb_scan(url: str, *, timeout_s: float = 35.0, proxy_url: str | None = None) -> dict:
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


def _fake_httpx_cli_scan(url: str, *, timeout_s: float = 25.0, proxy_url: str | None = None) -> dict:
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


def _fake_wafw00f_scan(url: str, *, timeout_s: float = 75.0, proxy_url: str | None = None) -> dict:
    from urllib.parse import urlparse

    host = (urlparse(url).hostname or "").lower()
    entries = []
    if host == "example.com":
        entries = [{"detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc.",
                    "url": url}]
    return {"tool": "wafw00f", "url": url, "installed": True, "ok": True,
            "entries": entries, "error": None}


def _fake_security_probe_url(url: str, *, target=None, follow: bool = True,
                             max_redirects: int = 3, timeout: float = 8.0) -> dict:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    scheme = (parsed.scheme or "").lower()
    full = _fake_probe_host(host, target=target)
    if scheme == "https":
        side = dict(full["https"])
        return side
    if follow:
        return dict(full["http"])
    # Direct plain-HTTP response without following redirects (assessment evidence).
    site = fake_http_site(host)
    headers = dict(site["http_headers"])
    redirect = site.get("http_scheme") == "redirect_https"
    status = 301 if redirect else 200
    return {
        "url": url, "final_url": url, "status": status, "error": None,
        "redirect_chain": [{"url": url, "status": status,
                            "location": f"https://{host}/" if redirect else None}],
        "redirect_blocked": None, "headers": headers,
        "set_cookies": list(site.get("set_cookies") or []),
        "server": headers.get("server"), "content_type": headers.get("content-type"),
        "body_bytes": 0, "body_snippet": None,
        "title": None, "elapsed_ms": 10,
    }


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
    monkeypatch.setattr(_sec_mod, "probe_url", _fake_security_probe_url)


# ===================================================================== Phase 5
from reconx.modules.builtin import tls_analysis as _tls_mod  # noqa: E402
from reconx.modules.builtin import email_security as _email_mod  # noqa: E402

REAL_TLS_DECODE_CERT_PEM = _tls_mod.decode_cert_pem
REAL_TLS_PARSE_X509_TEXT = _tls_mod.parse_x509_text
REAL_TLS_PARSE_TESTSSL_JSON = _tls_mod.parse_testssl_json
REAL_TLS_HOSTNAME_MATCHES = _tls_mod.hostname_matches
REAL_TLS_CERT_STATUS = _tls_mod._cert_status
REAL_TLS_COLLECT_CERTIFICATE = _tls_mod.collect_certificate
REAL_TLS_PROBE_PROTOCOLS = _tls_mod.probe_protocols
REAL_TLS_CHECK_HSTS = _tls_mod.check_hsts
REAL_TLS_RUN_TESTSSL = _tls_mod.run_testssl
REAL_EMAIL_DNS_LOOKUP = _email_mod.dns_lookup
REAL_EMAIL_PARSE_MX = _email_mod.parse_mx
REAL_EMAIL_PARSE_SPF = _email_mod.parse_spf
REAL_EMAIL_PARSE_DMARC = _email_mod.parse_dmarc
REAL_EMAIL_PARSE_DKIM = _email_mod.parse_dkim
REAL_EMAIL_ANALYZE = _email_mod.analyze_email

_VALID_FROM = "2026-01-01T00:00:00Z"
_VALID_UNTIL = "2028-06-01T00:00:00Z"


def make_fake_cert(host: str, **overrides) -> dict:
    """Build a default valid TLS certificate dict for `host` with optional overrides."""
    cert = {
        "host": host, "port": 443,
        "subject": f"commonName={host}",
        "issuer": "commonName=Example TLS CA, organizationName=Example Trust",
        "san": [host], "valid_from": _VALID_FROM, "valid_until": _VALID_UNTIL,
        "serial": "1001", "version": 3,
        "signature_algorithm": "sha256WithRSAEncryption", "public_key_type": "rsaEncryption",
        "key_bits": 2048,
        "chain": [
            {"subject": f"commonName={host}", "issuer": "commonName=Example TLS CA, organizationName=Example Trust",
             "valid_from": _VALID_FROM, "valid_until": _VALID_UNTIL},
            {"subject": "commonName=Example TLS CA, organizationName=Example Trust",
             "issuer": "commonName=Example Trust Root", "valid_from": _VALID_FROM, "valid_until": _VALID_UNTIL},
        ],
        "handshake_protocol": "TLSv1.3", "handshake_cipher": "TLS_AES_256_GCM_SHA384",
    }
    cert.update(overrides)
    return cert


def _fake_collect_certificate(host: str, port: int = 443) -> dict:
    if host == "ghost.example.com":
        raise RuntimeError("ConnectionRefusedError: [Errno 111] Connection refused")
    if host == "api.example.com":
        return make_fake_cert(
            host, subject="commonName=api.example.com", issuer="commonName=api.example.com",
            valid_from="2019-01-01T00:00:00Z", valid_until="2020-01-01T00:00:00Z",
            san=["api.example.com"], serial="2002",
            chain=[{"subject": "commonName=api.example.com", "issuer": "commonName=api.example.com",
                    "valid_from": "2019-01-01T00:00:00Z", "valid_until": "2020-01-01T00:00:00Z"}],
        )
    if host == "dev.example.com":
        return make_fake_cert(host, san=["other.example.net"], serial="3003")
    return make_fake_cert(host)


def _fake_probe_protocols(host: str, port: int = 443) -> list[dict]:
    if host == "api.example.com":
        return [
            {"version": "TLSv1", "supported": True, "cipher": "ECDHE-RSA-AES256-SHA", "error": None},
            {"version": "TLSv1.1", "supported": True, "cipher": "ECDHE-RSA-AES128-SHA", "error": None},
            {"version": "TLSv1.2", "supported": True, "cipher": "ECDHE-RSA-AES256-GCM-SHA384", "error": None},
            {"version": "TLSv1.3", "supported": True, "cipher": "TLS_AES_256_GCM_SHA384", "error": None},
        ]
    return [
        {"version": "TLSv1", "supported": False, "cipher": None, "error": "SSLError: no protocols available"},
        {"version": "TLSv1.1", "supported": False, "cipher": None, "error": "SSLError: no protocols available"},
        {"version": "TLSv1.2", "supported": True, "cipher": "ECDHE-RSA-AES256-GCM-SHA384", "error": None},
        {"version": "TLSv1.3", "supported": True, "cipher": "TLS_AES_256_GCM_SHA384", "error": None},
    ]


def _fake_check_hsts(host: str, port: int = 443, *, target=None) -> dict:
    if host in ("example.com", "api.example.com"):
        return {"hsts": False, "header": None, "status": 200, "error": None}
    if host == "www.example.com":
        return {"hsts": True, "header": "max-age=31536000; includeSubDomains", "status": 200, "error": None}
    if host == "dev.example.com":
        return {"hsts": True, "header": "max-age=63072000", "status": 200, "error": None}
    return {"hsts": True, "header": "max-age=31536000", "status": 200, "error": None}


def _fake_run_testssl(host: str, port: int = 443, *, timeout_s: float = 150.0,
                      resolved_ip: str | None = None) -> dict:
    if host == "example.com":
        return {"tool": "testssl.sh", "installed": True, "ok": True,
                "issues": [
                    {"id": "TLS1_1", "severity": "medium", "finding": "offered (deprecated)", "cve": None},
                    {"id": "BEAST", "severity": "low", "finding": "vulnerable", "cve": "CVE-2011-3389"},
                ],
                "entries_total": 259,
                "severity_counts": {"INFO": 165, "OK": 76, "LOW": 10, "WARN": 4, "HIGH": 2, "MEDIUM": 2},
                "error": None}
    return {"tool": "testssl.sh", "installed": True, "ok": True, "issues": [],
            "entries_total": 40, "severity_counts": {}, "error": None}


def make_fake_email_table() -> dict:
    """DNS fixture table keyed by (fqdn, rdtype) -> rcode, records."""
    def ok(*records: str) -> tuple[str, list[str]]:
        return "NOERROR", list(records)

    nodata = ("NODATA", [])
    return {
        ("example.com", "MX"): ok("10 mail.example.com"),
        ("example.com", "TXT"): ok("v=spf1 include:_spf.example.com -all"),
        ("_dmarc.example.com", "TXT"): ok("v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@example.com"),
        ("default._domainkey.example.com", "TXT"): ok("v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDfakekeymaterial"),
        ("example.com", "DS"): ok("12345 13 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"),

        ("strong.test", "MX"): ok("10 mx.strong.test"),
        ("strong.test", "TXT"): ok("v=spf1 mx -all"),
        ("_dmarc.strong.test", "TXT"): ok("v=DMARC1; p=quarantine; rua=mailto:dmarc@strong.test"),
        ("default._domainkey.strong.test", "TXT"): ok("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"),
        ("strong.test", "DS"): ok("23456 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),

        ("weak.test", "MX"): nodata,
        ("weak.test", "TXT"): ok("v=spf1 include:a.test include:b.test +all", "v=spf1 ~all"),
        ("_dmarc.weak.test", "TXT"): ok("v=DMARC1; p=none; pct=50"),
        ("weak.test", "DS"): nodata,

        ("missing.test", "MX"): ok("5 mx.missing.test"),
        ("missing.test", "TXT"): nodata,
        ("_dmarc.missing.test", "TXT"): nodata,
        ("missing.test", "DS"): nodata,
    }


def _fake_email_dns_lookup(name: str, rdtype: str, *, timeout: float = 5.0) -> tuple[str, list[str]]:
    key = (str(name).rstrip(".").lower(), str(rdtype).upper())
    table = make_fake_email_table()
    if key in table:
        return table[key]
    base = ".".join(key[0].split(".")[-2:])
    if any(k[0].endswith(base) or k[0] == base for k in table):
        return ("NODATA", [])
    return ("NXDOMAIN", [])


@pytest.fixture(autouse=True)
def offline_phase5(monkeypatch):
    """Replace Phase 5 TLS/email network seams with deterministic fakes for all tests."""
    monkeypatch.setattr(_tls_mod, "collect_certificate", _fake_collect_certificate)
    monkeypatch.setattr(_tls_mod, "probe_protocols", _fake_probe_protocols)
    monkeypatch.setattr(_tls_mod, "check_hsts", _fake_check_hsts)
    monkeypatch.setattr(_tls_mod, "run_testssl", _fake_run_testssl)
    monkeypatch.setattr(_tls_mod, "resolve_apex_target", lambda host: (["192.0.2.10"], None))
    monkeypatch.setattr(_email_mod, "dns_lookup", _fake_email_dns_lookup)


# ===================================================================== Phase 6
from reconx.modules.builtin import port_service as _port_mod  # noqa: E402
from reconx.modules.builtin import related_assets as _related_mod  # noqa: E402

REAL_PORT_RESOLVE_IPS = _port_mod.resolve_host_ips
REAL_PORT_PARSE_NAABU = _port_mod.parse_naabu_json
REAL_PORT_PARSE_NMAP = _port_mod.parse_nmap_xml
REAL_PORT_RUN_NAABU = _port_mod.run_naabu
REAL_PORT_RUN_NMAP = _port_mod.run_nmap
REAL_RELATED_REGISTRABLE = _related_mod.registrable_domain


def make_fake_nmap_xml(ports: list[tuple[int, str, str, str, str]]) -> str:
    """Build minimal nmap XML: (port, proto, service, product, version) -> open port."""
    chunks = []
    for port, proto, svc, prod, ver in ports:
        chunks.append(
            f'<port protocol="{proto}" portid="{port}"><state state="open" reason="syn-ack"/>'
            f'<service name="{svc}" product="{prod}" version="{ver}" method="probed" conf="10"/>'
            f'<script id="probe" output="x"/></port>'
        )
    return ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap -sT">'
            '<host starttime="1"><status state="up"/><address addr="192.0.2.55" addrtype="ipv4"/>'
            '<ports>' + "".join(chunks) + '</ports></host></nmaprun>')


def _fake_port_resolve(host: str, *, allowlist=None) -> tuple[list[str], list[str], str | None]:
    table = {
        "example.com": (["192.0.2.55", "192.0.2.56"], [], None),
        "www.example.com": (["192.0.2.81"], [], None),
        "api.example.com": (["192.0.2.82"], [], None),
        "dev.example.com": (["192.0.2.82"], [], None),
        "ghost.example.com": ([], ["203.0.113.250"],
                              "blocked: resolved address(es) 203.0.113.250 are outside the allowlisted scope"),
    }
    return table.get(host, (["192.0.2.99"], [], None))


def _fake_run_naabu(ip: str, *, timeout_s: float = 60.0) -> dict:
    table = {"192.0.2.55": [80, 443, 8443], "192.0.2.56": [22, 80], "192.0.2.82": [8443]}
    ports = list(table.get(ip, []))
    return {"tool": "naabu", "installed": True, "ok": True, "ports": ports, "error": None,
            "argv": ["naabu", "-host", ip]}


def _fake_run_nmap(ip: str, ports: list[int] | None = None, *, timeout_s: float = 110.0) -> dict:
    services = {
        22: ("ssh", "OpenSSH", "9.1"),
        80: ("http", "nginx", "1.24.0"),
        443: ("https", "nginx", "1.24.0"),
        8443: ("https-alt", "Jetty", "11.0.18"),
    }
    requested = sorted(set(ports)) if ports else [22, 80, 443, 8443]
    out = []
    for port in requested:
        if port in services:
            svc, prod, ver = services[port]
            out.append({"port": port, "protocol": "tcp", "state": "open", "service": svc,
                        "product": prod, "version": ver, "banner": f"{svc} {prod} {ver}"[:200]})
    return {"tool": "nmap", "installed": True, "ok": True, "ports": out, "error": None,
            "argv": ["nmap", "-sT", ip]}


@pytest.fixture(autouse=True)
def offline_phase6(monkeypatch):
    """Replace Phase 6 port-scan network seams with deterministic fakes for all tests."""
    monkeypatch.setattr(_port_mod, "resolve_host_ips", _fake_port_resolve)
    monkeypatch.setattr(_port_mod, "run_naabu", _fake_run_naabu)
    monkeypatch.setattr(_port_mod, "run_nmap", _fake_run_nmap)


# ===================================================================== Phase 7
from reconx.core import reporting as _reporting_mod  # noqa: E402

REAL_REPORT_RENDER_PDF = _reporting_mod.render_pdf
REAL_REPORT_RENDER_HTML = _reporting_mod.render_html


def _fake_render_pdf(html: str) -> bytes:
    return b"%PDF-1.4\n% fake PDF produced by the offline test suite\n"


@pytest.fixture(autouse=True)
def offline_phase7(monkeypatch):
    """PDF rendering is replaced by deterministic bytes; one unit test calls REAL_REPORT_RENDER_PDF."""
    monkeypatch.setattr(_reporting_mod, "render_pdf", _fake_render_pdf)
