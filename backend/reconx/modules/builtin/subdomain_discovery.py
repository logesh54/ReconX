"""Subdomain discovery - passive enumeration, DNS resolution, wildcard detection (Phase 3).

Passive by design: queries built-in public passive sources (crt.sh, Cert Spotter,
HackerTarget) over HTTPS and runs local passive sources (subfinder / amass -passive /
assetfinder) when installed. No local binary is required: crt.sh, Cert Spotter and
HackerTarget work on a fresh installation.
No packets are sent to the discovered hosts; DNS resolution uses the system
resolver only.

Pipeline:
  1. run every available source concurrently (missing tools are recorded, not fatal)
  2. normalize + validate hostnames strictly inside `<domain>` (dedupe)
  3. wildcard-DNS baseline via random labels (A/AAAA)
  4. resolve A / AAAA / CNAME for each hostname with a global deadline
  5. persist one `subdomains` row per hostname (+ per-source, wildcard-check and
     resolution evidence); `first_seen_at` is carried across scans of the hostname

The module never performs intrusive testing against discovered hosts.
"""

from __future__ import annotations

import concurrent.futures as cf
import json
import logging
import os
import re
import secrets
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import dns.exception
import dns.resolver
import httpx
from sqlalchemy import func, select

from ... import __version__
from ...core import tools as tools_mod
from ...db.models import Subdomain, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.subdomain_discovery")

SPEC = ModuleSpec(
    name="subdomain_discovery",
    title="Subdomain discovery",
    description="Passive subdomain enumeration (built-in crt.sh, Cert Spotter, HackerTarget + optional subfinder/amass/assetfinder), dedupe, DNS resolution, wildcard detection.",
    activity="passive",
    phase=3,
    order=30,
    timeout_s=200,
)

USER_AGENT = f"ReconX/{__version__} (local reconnaissance; passive subdomain discovery)"
CRT_SH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/?q={domain}"
CRT_SH_TIMEOUT_S = 25.0
CERTSPOTTER_TIMEOUT_S = 25.0
HACKERTARGET_TIMEOUT_S = 20.0
SUBFINDER_TIMEOUT_S = 60.0
ASSETFINDER_TIMEOUT_S = 30.0
AMASS_TIMEOUT_S = 30.0

MAX_SUBDOMAINS = 250
RESOLVE_WORKERS = 8
RESOLVE_DEADLINE_S = 70.0
DNS_QUERY_LIFETIME_S = 2.5
WILDCARD_SAMPLES = 2

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_HEX_LABEL_RE = re.compile(r"^[0-9a-f]{4,}$")

SOURCE_NAMES: tuple[str, ...] = ("crt.sh", "certspotter", "hackertarget", "subfinder", "amass", "assetfinder")
TRUSTED_SOURCES: frozenset[str] = frozenset({"crt.sh", "certspotter", "amass", "assetfinder"})

# Common service labels used only to prioritise which discovered hostnames get
# resolved first when a large CT result set exceeds the per-scan cap.
COMMON_LABELS: frozenset[str] = frozenset("""
www mail smtp mx imap pop pop3 webmail email api dev development staging stage test testing uat
prod production app apps portal admin administrator auth login sso account accounts my dashboard
cdn static assets img images media files download downloads docs documentation wiki blog shop
store news status monitor health vpn remote ftp git gitlab jenkins ci cd build registry docker
k8s kubernetes ns ns1 ns2 dns autodiscover autoconfig m mobile support help crm erp intranet
internal secure cloud edge proxy gateway ws socket realtime demo sandbox
""".split())


# --------------------------------------------------------------------------- hostname validation
def normalize_candidate(raw: str) -> tuple[str | None, str | None]:
    """Return (hostname, wildcard_base) for a raw certificate / tool name.

    * `*.example.com` (wildcard certificate name) -> (None, "example.com")
    * invalid names (emails, spaces, paths, `*.` mid-name) -> (None, None)
    """
    if not isinstance(raw, str):
        return None, None
    name = raw.strip().lower().rstrip(".")
    if not name or len(name) > 253:
        return None, None
    if name.startswith("*."):
        base = name[2:]
        return (None, base) if _labels_valid(base) else (None, None)
    if not _labels_valid(name):
        return None, None
    return name, None


def _labels_valid(name: str) -> bool:
    if not name or "." not in name:
        return False
    labels = name.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        return False
    if labels[-1].isdigit():
        return False
    return True


def host_priority(host: str, sources: set[str] | None = None) -> tuple[int, int, int, str]:
    """Sort key for capping large result sets: trusted sources and recognisable
    service labels first, random hex / numeric labels last."""
    first = host.split(".", 1)[0]
    if first in COMMON_LABELS or (sources and (set(sources) & TRUSTED_SOURCES)):
        score = 0
    elif first.isdigit() or _HEX_LABEL_RE.match(first):
        score = 2
    else:
        score = 1
    return (score, host.count("."), len(host), host)


def in_scope_subdomain(host: str, domain: str) -> bool:
    """True when `host` is a strict subdomain of `domain` (label boundary safe)."""
    host = host.lower().rstrip(".")
    domain = domain.lower().rstrip(".")
    return host != domain and host.endswith("." + domain)


# --------------------------------------------------------------------------- source parsing
def parse_crt_sh_entries(entries: Any, domain: str) -> dict[str, Any]:
    """Extract in-scope subdomains + wildcard names from crt.sh JSON rows."""
    hosts: set[str] = set()
    wildcards: set[str] = set()
    cert_ids: dict[str, list[int]] = {}
    total_names = 0
    if not isinstance(entries, list):
        return {"hosts": [], "wildcards": [], "cert_ids": {}, "names_seen": 0}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cid = entry.get("id")
        names: list[str] = []
        nv = entry.get("name_value")
        if isinstance(nv, str):
            names.extend(nv.splitlines())
        cn = entry.get("common_name")
        if isinstance(cn, str):
            names.append(cn)
        for raw in names:
            total_names += 1
            host, wild_base = normalize_candidate(raw)
            if wild_base is not None and in_scope_subdomain("x." + wild_base, domain):
                wildcards.add(wild_base)
                continue
            if host is None or not in_scope_subdomain(host, domain):
                continue
            hosts.add(host)
            if isinstance(cid, int):
                cert_ids.setdefault(host, []).append(cid)
    return {
        "hosts": sorted(hosts),
        "wildcards": sorted(wildcards),
        "cert_ids": {h: sorted(set(ids))[:10] for h, ids in cert_ids.items()},
        "names_seen": total_names,
    }


def parse_certspotter_entries(entries: Any, domain: str) -> dict[str, Any]:
    """Extract in-scope subdomains + wildcard names from Cert Spotter JSON rows."""
    hosts: set[str] = set()
    wildcards: set[str] = set()
    total_names = 0
    if not isinstance(entries, list):
        return {"hosts": [], "wildcards": [], "names_seen": 0}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        names: list[str] = []
        dns_names = entry.get("dns_names")
        if isinstance(dns_names, list):
            names.extend(n for n in dns_names if isinstance(n, str))
        common_name = entry.get("common_name")
        if isinstance(common_name, str):
            names.append(common_name)
        for raw in names:
            total_names += 1
            host, wild_base = normalize_candidate(raw)
            if wild_base is not None and in_scope_subdomain("x." + wild_base, domain):
                wildcards.add(wild_base)
                continue
            if host is not None and in_scope_subdomain(host, domain):
                hosts.add(host)
    return {"hosts": sorted(hosts), "wildcards": sorted(wildcards), "names_seen": total_names}


def parse_hackertarget_lines(text: str, domain: str) -> tuple[list[str], int]:
    """Parse HackerTarget hostsearch lines (`host,ip`) into in-scope hostnames."""
    hosts: set[str] = set()
    lines = 0
    if not isinstance(text, str):
        return [], 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        lines += 1
        if "," not in line:
            continue
        candidate = line.split(",", 1)[0].strip()
        host, _ = normalize_candidate(candidate)
        if host is not None and in_scope_subdomain(host, domain):
            hosts.add(host)
    return sorted(hosts), lines


def parse_tool_lines(text: str, domain: str, *, json_lines: bool = False) -> tuple[list[str], dict[str, int]]:
    """Parse plain hostname lines (assetfinder/amass) or subfinder JSON lines."""
    hosts: set[str] = set()
    sub_sources: dict[str, int] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        candidate = line
        if json_lines:
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if not isinstance(obj, dict) or not isinstance(obj.get("host"), str):
                continue
            candidate = obj["host"]
            src = obj.get("source")
            if isinstance(src, str) and src:
                sub_sources[src] = sub_sources.get(src, 0) + 1
        host, _ = normalize_candidate(candidate)
        if host is not None and in_scope_subdomain(host, domain):
            hosts.add(host)
    return sorted(hosts), sub_sources


# --------------------------------------------------------------------------- subprocess helper
def _tool_env() -> dict[str, str]:
    env = dict(os.environ)
    extra = str(Path.home() / "go" / "bin")
    if extra not in env.get("PATH", "").split(os.pathsep):
        env["PATH"] = env.get("PATH", "") + os.pathsep + extra
    return env


def _run_binary(argv: list[str], timeout_s: float) -> tuple[str, str, int | None, bool]:
    """Run a subprocess with a hard timeout. Returns (stdout, stderr, rc, timed_out)."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=max(1.0, timeout_s), env=_tool_env())
    except subprocess.TimeoutExpired as exc:
        def _txt(v: Any) -> str:
            if v is None:
                return ""
            return v if isinstance(v, str) else v.decode("utf-8", "replace")
        return _txt(exc.stdout), _txt(exc.stderr), None, True
    except OSError as exc:
        return "", f"{type(exc).__name__}: {exc}", None, False
    return proc.stdout or "", proc.stderr or "", proc.returncode, False


# --------------------------------------------------------------------------- sources
def _empty_source(name: str, error: str | None = None, url: str | None = None) -> dict[str, Any]:
    return {"source": name, "hosts": [], "error": error, "url": url, "raw": {}}


def source_crtsh(domain: str, *, client: httpx.Client | None = None,
                 timeout_s: float = CRT_SH_TIMEOUT_S) -> dict[str, Any]:
    """Certificate Transparency lookup via crt.sh (public HTTP API, no key)."""
    url = CRT_SH_URL.format(domain=domain)
    last_error: str | None = None
    for attempt in range(2):
        try:
            headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
            if client is not None:
                resp = client.get(url, headers=headers, timeout=timeout_s)
            else:
                with httpx.Client(timeout=timeout_s, follow_redirects=True, headers=headers,
                                  trust_env=False) as c:
                    resp = c.get(url)
            if resp.status_code != 200:
                last_error = f"HTTP {resp.status_code}"
                continue
            data = resp.json()
            if not isinstance(data, list):
                return _empty_source("crt.sh", "unexpected JSON payload", url)
            parsed = parse_crt_sh_entries(data, domain)
            raw = {
                "entries": len(data),
                "names_seen": parsed["names_seen"],
                "wildcards": parsed["wildcards"],
                "sample": [
                    {"id": e.get("id"), "name_value": (e.get("name_value") or "")[:300],
                     "not_before": e.get("not_before"), "not_after": e.get("not_after"),
                     "issuer_name": (e.get("issuer_name") or "")[:160]}
                    for e in data[:40] if isinstance(e, dict)
                ],
            }
            return {"source": "crt.sh", "hosts": parsed["hosts"], "wildcards": parsed["wildcards"],
                    "cert_ids": parsed["cert_ids"], "error": None, "url": url, "raw": raw}
        except (httpx.HTTPError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"[:200]
    return _empty_source("crt.sh", last_error or "request failed", url)


def source_certspotter(domain: str, *, client: httpx.Client | None = None,
                       timeout_s: float = CERTSPOTTER_TIMEOUT_S) -> dict[str, Any]:
    """Certificate Transparency fallback via Cert Spotter (public API, no key)."""
    url = CERTSPOTTER_URL.format(domain=domain)
    last_error: str | None = None
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    for attempt in range(2):
        try:
            if client is not None:
                resp = client.get(url, headers=headers, timeout=timeout_s)
            else:
                with httpx.Client(timeout=timeout_s, follow_redirects=True, headers=headers,
                                  trust_env=False) as c:
                    resp = c.get(url)
            if resp.status_code != 200:
                last_error = f"HTTP {resp.status_code}"
                continue
            data = resp.json()
            if not isinstance(data, list):
                return _empty_source("certspotter", "unexpected JSON payload", url)
            parsed = parse_certspotter_entries(data, domain)
            raw = {
                "entries": len(data),
                "names_seen": parsed["names_seen"],
                "wildcards": parsed["wildcards"],
                "sample": [
                    {"id": e.get("id"), "dns_names": (e.get("dns_names") or [])[:20],
                     "not_before": e.get("not_before"), "not_after": e.get("not_after")}
                    for e in data[:20] if isinstance(e, dict)
                ],
            }
            return {"source": "certspotter", "hosts": parsed["hosts"],
                    "wildcards": parsed["wildcards"], "error": None, "url": url, "raw": raw}
        except (httpx.HTTPError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"[:200]
    return _empty_source("certspotter", last_error or "request failed", url)


def source_hackertarget(domain: str, *, client: httpx.Client | None = None,
                        timeout_s: float = HACKERTARGET_TIMEOUT_S) -> dict[str, Any]:
    """Passive DNS fallback via HackerTarget hostsearch (public API, no key)."""
    url = HACKERTARGET_URL.format(domain=domain)
    last_error: str | None = None
    headers = {"User-Agent": USER_AGENT, "Accept": "text/plain"}
    for attempt in range(2):
        try:
            if client is not None:
                resp = client.get(url, headers=headers, timeout=timeout_s)
            else:
                with httpx.Client(timeout=timeout_s, follow_redirects=True, headers=headers,
                                  trust_env=False) as c:
                    resp = c.get(url)
            if resp.status_code != 200:
                last_error = f"HTTP {resp.status_code}"
                continue
            text = resp.text or ""
            low = text.strip().lower()
            if low.startswith("error") or "api count exceeded" in low:
                return _empty_source("hackertarget", text.strip()[:200] or "query error", url)
            hosts, lines = parse_hackertarget_lines(text, domain)
            raw = {"lines": lines, "sample": [ln.strip()[:200] for ln in text.splitlines()[:20] if ln.strip()]}
            return {"source": "hackertarget", "hosts": hosts, "wildcards": [],
                    "error": None, "url": url, "raw": raw}
        except (httpx.HTTPError, ValueError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"[:200]
    return _empty_source("hackertarget", last_error or "request failed", url)


def source_subfinder(domain: str, *, timeout_s: float = SUBFINDER_TIMEOUT_S) -> dict[str, Any]:
    tool = tools_mod.find_tool("subfinder")
    if not tool or not tool.get("available") or not tool.get("path"):
        return _empty_source("subfinder", "not installed")
    argv = [str(tool["path"]), "-d", domain, "-json", "-silent", "-timeout", "20"]
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    hosts, sub_sources = parse_tool_lines(out, domain, json_lines=True)
    error = None
    if rc not in (0, None) and not hosts:
        error = f"exit code {rc}: {err.strip()[:160]}" if err.strip() else f"exit code {rc}"
    if timed_out and not hosts:
        error = f"timed out after {timeout_s:g}s"
    return {"source": "subfinder", "hosts": hosts, "error": error, "url": None,
            "raw": {"sub_sources": sub_sources, "timed_out": timed_out,
                    "lines": len(out.splitlines()), "version": tool.get("version")}}


def source_amass(domain: str, *, timeout_s: float = AMASS_TIMEOUT_S) -> dict[str, Any]:
    tool = tools_mod.find_tool("amass")
    if not tool or not tool.get("available") or not tool.get("path"):
        return _empty_source("amass", "not installed")
    argv = [str(tool["path"]), "enum", "-passive", "-d", domain, "-silent"]
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    hosts, _ = parse_tool_lines(out, domain)
    if not hosts:
        hosts, _ = parse_tool_lines(err, domain)  # some versions log names to stderr
    error = None
    if rc not in (0, None) and not hosts and not timed_out:
        error = f"exit code {rc}"
    if timed_out and not hosts:
        error = f"timed out after {timeout_s:g}s"
    return {"source": "amass", "hosts": hosts, "error": error, "url": None,
            "raw": {"timed_out": timed_out, "version": tool.get("version")}}


def source_assetfinder(domain: str, *, timeout_s: float = ASSETFINDER_TIMEOUT_S) -> dict[str, Any]:
    tool = tools_mod.find_tool("assetfinder")
    if not tool or not tool.get("available") or not tool.get("path"):
        return _empty_source("assetfinder", "not installed")
    argv = [str(tool["path"]), "--subs-only", domain]
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    hosts, _ = parse_tool_lines(out, domain)
    error = None
    if rc not in (0, None) and not hosts:
        error = f"exit code {rc}: {err.strip()[:160]}" if err.strip() else f"exit code {rc}"
    if timed_out and not hosts:
        error = f"timed out after {timeout_s:g}s"
    return {"source": "assetfinder", "hosts": hosts, "error": error, "url": None,
            "raw": {"timed_out": timed_out, "version": tool.get("version")}}


def collect_sources(domain: str) -> list[dict[str, Any]]:
    """Run every passive source concurrently; a failing source never aborts the rest."""
    funcs: list[tuple[str, Callable[[str], dict[str, Any]]]] = [
        ("crt.sh", source_crtsh), ("certspotter", source_certspotter),
        ("hackertarget", source_hackertarget),
        ("subfinder", source_subfinder), ("amass", source_amass),
        ("assetfinder", source_assetfinder),
    ]
    results: dict[str, dict[str, Any]] = {}
    with cf.ThreadPoolExecutor(max_workers=len(funcs), thread_name_prefix="reconx-src") as pool:
        futures = {pool.submit(fn, domain): label for label, fn in funcs}
        for fut in cf.as_completed(futures):
            label = futures[fut]
            try:
                res = fut.result()
                if not isinstance(res, dict):
                    raise TypeError("source returned non-dict")
            except Exception as exc:  # defensive: one source must never break the scan
                log.warning("Subdomain source %s crashed: %s", label, exc)
                res = _empty_source(label, f"{type(exc).__name__}: {exc}"[:160])
            results[str(res.get("source") or label)] = res
    order = {name: i for i, name in enumerate(SOURCE_NAMES)}
    return sorted(results.values(), key=lambda r: order.get(str(r.get("source")), 99))


# --------------------------------------------------------------------------- DNS helpers
def _dns_lookup(name: str, rdtype: str, *, lifetime: float = DNS_QUERY_LIFETIME_S) -> tuple[str, list[str]]:
    """System-resolver lookup -> (rcode, [rdata text]). Never raises DNS errors."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = lifetime
    resolver.timeout = min(2.0, lifetime)
    try:
        answer = resolver.resolve(name, rdtype, lifetime=lifetime, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", []
    except dns.resolver.NoAnswer:
        return "NODATA", []
    except dns.resolver.LifetimeTimeout:
        return "TIMEOUT", []
    except dns.resolver.NoNameservers:
        return "SERVFAIL", []
    except dns.exception.DNSException as exc:
        return f"ERROR:{type(exc).__name__}", []
    rrset = getattr(answer, "rrset", None)
    if rrset is None:
        return "NODATA", []
    return "NOERROR", [rdata.to_text() for rdata in rrset]


def _clean_target(text: str) -> str:
    return text.strip().lower().rstrip(".")


def resolve_host(host: str, *, lookup: Callable[[str, str], tuple[str, list[str]]] | None = None) -> dict[str, Any]:
    """Resolve A / AAAA / CNAME for one hostname."""
    look = lookup or _dns_lookup
    out: dict[str, Any] = {"hostname": host, "dns_status": "nodata", "ips": [], "cname": [], "error": None}
    try:
        rc_a, a_vals = look(host, "A")
        rc_aaaa, aaaa_vals = look(host, "AAAA")
        rc_cn, cn_vals = look(host, "CNAME")
    except Exception as exc:  # defensive: injected/failed resolver
        out["dns_status"] = "error"
        out["error"] = f"{type(exc).__name__}: {exc}"[:200]
        return out
    ips: list[str] = []
    for v in [*a_vals, *aaaa_vals]:
        v = v.strip()
        if v and v not in ips:
            ips.append(v)
    out["ips"] = sorted(ips)
    out["cname"] = sorted({_clean_target(x) for x in cn_vals if x.strip()})
    rcodes = [rc_a, rc_aaaa]
    if out["ips"]:
        out["dns_status"] = "resolved"
    elif any(rc.startswith("ERROR") or rc in ("TIMEOUT", "SERVFAIL") for rc in rcodes):
        out["dns_status"] = "error"
        out["error"] = next(rc for rc in rcodes if rc.startswith("ERROR") or rc in ("TIMEOUT", "SERVFAIL"))
    elif rc_a == "NXDOMAIN" and rc_aaaa in ("NXDOMAIN", "NODATA"):
        out["dns_status"] = "nxdomain"
    else:
        out["dns_status"] = "nodata"
    return out


def detect_wildcard(domain: str, *, lookup: Callable[[str, str], tuple[str, list[str]]] | None = None,
                    samples: int = WILDCARD_SAMPLES) -> dict[str, Any]:
    """Probe random labels: if they resolve, the zone has wildcard DNS."""
    look = lookup or _dns_lookup
    probed: list[dict[str, Any]] = []
    ips: set[str] = set()
    for _ in range(max(1, samples)):
        label = f"reconx-wc-{secrets.token_hex(4)}"
        qname = f"{label}.{domain}"
        entry: dict[str, Any] = {"name": qname, "a": [], "aaaa": [], "rcode": "NODATA"}
        try:
            rc_a, a_vals = look(qname, "A")
            rc_aaaa, aaaa_vals = look(qname, "AAAA")
            entry["a"] = [v.strip() for v in a_vals if v.strip()]
            entry["aaaa"] = [v.strip() for v in aaaa_vals if v.strip()]
            entry["rcode"] = rc_a if (entry["a"] or entry["aaaa"]) else (rc_aaaa if rc_aaaa != "NOERROR" else rc_a)
            ips.update(entry["a"])
            ips.update(entry["aaaa"])
        except Exception as exc:
            entry["rcode"] = f"ERROR:{type(exc).__name__}"
        probed.append(entry)
    return {"wildcard": bool(ips), "ips": sorted(ips), "samples": probed}


def resolve_hosts(hosts: list[str], *, wildcard_ips: list[str] | None = None,
                  deadline_s: float = RESOLVE_DEADLINE_S,
                  resolver: Callable[[str], dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
    """Resolve many hostnames concurrently within a global deadline."""
    resolv = resolver or resolve_host
    wc = set(wildcard_ips or [])
    results: dict[str, dict[str, Any]] = {}
    if not hosts:
        return results
    deadline = time.monotonic() + max(0.1, float(deadline_s))
    pool = cf.ThreadPoolExecutor(max_workers=min(RESOLVE_WORKERS, len(hosts)),
                                 thread_name_prefix="reconx-resolve")
    try:
        futures = {pool.submit(resolv, h): h for h in hosts}
        done, pending = cf.wait(futures, timeout=max(0.0, deadline - time.monotonic()))
        for fut in done:
            host = futures[fut]
            try:
                res = fut.result()
                if not isinstance(res, dict):
                    raise TypeError("resolver returned non-dict")
            except Exception as exc:
                res = {"hostname": host, "dns_status": "error", "ips": [], "cname": [],
                       "error": f"{type(exc).__name__}: {exc}"[:200]}
            ips = list(res.get("ips") or [])
            res["is_wildcard"] = bool(ips and wc and set(ips) <= wc)
            results[host] = res
        for fut in pending:
            host = futures[fut]
            fut.cancel()
            results[host] = {"hostname": host, "dns_status": "timeout", "ips": [], "cname": [],
                             "is_wildcard": False, "error": "resolution deadline exceeded"}
    finally:
        # do not block the module on stragglers past the global deadline
        pool.shutdown(wait=False, cancel_futures=True)
    return {h: results[h] for h in hosts if h in results}


# --------------------------------------------------------------------------- runner
def _prior_first_seen(db, scan_id: int, hosts: list[str]) -> dict[str, datetime]:
    if not hosts:
        return {}
    rows = db.execute(
        select(Subdomain.hostname, func.min(Subdomain.first_seen_at))
        .where(Subdomain.hostname.in_(hosts), Subdomain.scan_id != scan_id)
        .group_by(Subdomain.hostname)
    ).all()
    return {str(h): dt for h, dt in rows if dt is not None}


def run(ctx: ModuleContext) -> ModuleResult:
    target = ctx.target
    if target.kind != "domain":
        ctx.log(f"Skipping subdomain discovery: {target.value} is a {target.kind} target, not a domain.")
        return ModuleResult(status="skipped", summary="Subdomain discovery applies to domain targets only")

    domain = target.value
    started = time.monotonic()

    sources = collect_sources(domain)
    if not sources:
        return ModuleResult(status="failed", summary="No discovery sources were available")

    errors = [f"{s.get('source')}: {s.get('error')}" for s in sources if s.get("error")]
    ok_sources = [s for s in sources if not s.get("error")]
    if not ok_sources:
        ctx.log(f"All subdomain sources failed: {'; '.join(errors)}", level="ERROR")
        return ModuleResult(status="failed", summary=f"All subdomain sources failed ({'; '.join(errors)})"[:1900])

    host_sources: dict[str, set[str]] = {}
    cert_ids_by_host: dict[str, list[int]] = {}
    for src in sources:
        name = str(src.get("source"))
        for h in src.get("hosts") or []:
            if not in_scope_subdomain(str(h), domain):
                continue
            host_sources.setdefault(str(h), set()).add(name)
        for h, ids in (src.get("cert_ids") or {}).items():
            cert_ids_by_host.setdefault(str(h), [])
            cert_ids_by_host[str(h)].extend(int(i) for i in ids if isinstance(i, int))
    # Prio: trustworthy sources + recognisable service labels first, random
    # hex/numeric CT noise last (large domains can yield tens of thousands).
    all_hosts = sorted(host_sources, key=lambda h: host_priority(h, host_sources.get(h)))
    discovered_total = len(all_hosts)
    hosts = all_hosts[:MAX_SUBDOMAINS]
    truncated = discovered_total > len(hosts)

    wildcard = detect_wildcard(domain)
    resolved = resolve_hosts(hosts, wildcard_ips=wildcard["ips"])

    now = utcnow()
    prior_first = _prior_first_seen(ctx.db, ctx.scan_id, hosts)

    for h in hosts:
        r = resolved.get(h) or {"dns_status": "error", "ips": [], "cname": [], "error": "not resolved"}
        ctx.db.add(Subdomain(
            scan_id=ctx.scan_id,
            hostname=h,
            discovery_sources_json=sorted(host_sources.get(h, set())),
            dns_status=r.get("dns_status"),
            ip_addresses_json=list(r.get("ips") or []),
            cname_json=list(r.get("cname") or []),
            is_wildcard=bool(r.get("is_wildcard")),
            first_seen_at=prior_first.get(h) or now,
            last_seen_at=now,
            resolved_at=now,
            evidence_json={
                "wildcard_ips": wildcard["ips"] if r.get("is_wildcard") else [],
                "cert_ids": sorted(set(cert_ids_by_host.get(h, [])))[:10],
                "resolution_error": r.get("error"),
            },
        ))

    evidence_count = 0
    for src in sources:
        src_name = str(src.get("source"))
        ctx.record_evidence(
            "subdomain_source",
            {
                "source": src_name,
                "url": src.get("url"),
                "error": src.get("error"),
                "found": len(src.get("hosts") or []),
                "hosts": list(src.get("hosts") or [])[:MAX_SUBDOMAINS],
                "wildcards": src.get("wildcards") or [],
                "raw": src.get("raw") or {},
            },
            source=f"subdomain source: {src_name}",
            source_url=src.get("url"),
            note=(f"{src_name}: {len(src.get('hosts') or [])} hostname(s)"
                  + (f" (error: {src.get('error')})" if src.get("error") else "")),
            collected_at=now,
        )
        evidence_count += 1

    wc_ev = ctx.record_evidence(
        "wildcard_check",
        {"domain": domain, **wildcard},
        source="reconx.subdomain_discovery",
        note=("Wildcard DNS detected: " + ", ".join(wildcard["ips"])) if wildcard["wildcard"]
             else "No wildcard DNS detected",
        collected_at=now,
    )
    evidence_count += 1

    res_rows = [
        {"hostname": h, "dns_status": (resolved.get(h) or {}).get("dns_status"),
         "ips": list((resolved.get(h) or {}).get("ips") or []),
         "cname": list((resolved.get(h) or {}).get("cname") or []),
         "is_wildcard": bool((resolved.get(h) or {}).get("is_wildcard")),
         "sources": sorted(host_sources.get(h, set()))}
        for h in hosts
    ]
    ctx.record_evidence(
        "subdomain_resolution",
        {"domain": domain, "wildcard_ips": wildcard["ips"], "hosts": res_rows,
         "truncated": truncated, "discovered_total": discovered_total},
        source="DNS (system-resolver)",
        note=f"DNS resolution for {len(res_rows)} candidate subdomain(s)",
        collected_at=now,
    )
    evidence_count += 1

    findings = 0
    resolved_count = sum(1 for r in res_rows if r["dns_status"] == "resolved")
    wildcard_matches = sum(1 for r in res_rows if r["is_wildcard"])
    if wildcard["wildcard"]:
        ctx.add_finding(
            f"Wildcard DNS detected for *.{domain}",
            description=(
                "Random non-existent labels resolved to "
                + ", ".join(wildcard["ips"])
                + f". {wildcard_matches} discovered hostname(s) resolve only to the wildcard address(es) "
                "and are flagged as wildcard matches rather than confirmed distinct assets."
            ),
            severity="info", classification="observation", confidence="high",
            category="dns_wildcard", evidence_id=wc_ev,
        )
        findings += 1

    bad_sources = len(errors)
    summary = (
        f"{len(hosts)} subdomain(s) discovered from {len(ok_sources)} source(s)"
        + (f" ({bad_sources} unavailable/failed)" if bad_sources else "")
        + f"; {resolved_count} resolved; wildcard DNS "
        + ("detected" if wildcard["wildcard"] else "not detected")
        + (f"; {discovered_total - len(hosts)} truncated" if truncated else "")
    )
    ctx.log(
        f"Subdomains: discovered={discovered_total} stored={len(hosts)} resolved={resolved_count} "
        f"wildcard={wildcard['wildcard']} wildcard_matches={wildcard_matches} "
        f"sources_ok={len(ok_sources)} sources_failed={bad_sources} "
        f"evidence={evidence_count} findings={findings} elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "discovered": discovered_total,
            "stored": len(hosts),
            "resolved": resolved_count,
            "wildcard_matches": wildcard_matches,
            "sources_ok": len(ok_sources),
            "sources_failed": bad_sources,
            "evidence": evidence_count,
            "findings": findings,
        },
        details={
            "wildcard_ips": wildcard["ips"],
            "truncated": truncated,
            "sources": [{"source": s.get("source"), "found": len(s.get("hosts") or []),
                         "error": s.get("error")} for s in sources],
        },
    )


register(SPEC, run)
