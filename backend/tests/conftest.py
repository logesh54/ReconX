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
