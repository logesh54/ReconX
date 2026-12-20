"""CDN detection - CNAME patterns, response headers, IP ownership (Phase 4).

Passive module: relies on DNS CNAME lookups (system resolver), stored IP
ownership/ASN intelligence from this scan (`ip_intel` rows) and - when an
authorized contact phase has already stored `http_probe` evidence for the same
scan - the observed response headers. No packets are sent to the target.

Evidence hierarchy per hostname:
  * `confirmed` - CNAME points at a provider domain (e.g. *.cloudfront.net) or a
    provider-specific response header is present (cf-ray, x-amz-cf-id, ...)
  * `probable`  - only IP-ownership / ASN organization naming matches a provider
    (e.g. CLOUDFLARENET) - heuristic, shared infrastructure never proves ownership
A hostname with no matching evidence is stored as `not_detected`.

CDN presence is kept separate from WAF detection. The module never claims an
origin IP was discovered.
"""

from __future__ import annotations

import logging
import time
from typing import Any

import dns.exception
import dns.resolver
from sqlalchemy import select

from ...db.models import CdnDetection, Evidence, IpAddress, Subdomain, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.cdn_detection")

SPEC = ModuleSpec(
    name="cdn_detection",
    title="CDN detection",
    description="CDN provider indicators from DNS CNAME patterns, response headers and IP ownership/ASN intelligence.",
    activity="passive",
    phase=4,
    order=65,
    timeout_s=120,
)

DNS_LIFETIME_S = 3.0
MAX_CDN_HOSTS = 20

# provider -> cname suffixes, dedicated header keys, server tokens, org/ASN tokens
CDN_PROVIDERS: tuple[dict[str, Any], ...] = (
    {"provider": "Cloudflare",
     "cnames": ("cdn.cloudflare.net", "cloudflare.net", "cloudflare.com"),
     "headers": ("cf-ray", "cf-cache-status"),
     "server_tokens": ("cloudflare",),
     "org_tokens": ("cloudflare",)},
    {"provider": "Amazon CloudFront",
     "cnames": ("cloudfront.net",),
     "headers": ("x-amz-cf-id", "x-amz-cf-pop"),
     "server_tokens": (),
     "org_tokens": ("cloudfront", "amazon", "amazonaws")},
    {"provider": "Akamai",
     "cnames": ("akamai.net", "akamaiedge.net", "akamaihd.net", "edgesuite.net", "edgekey.net"),
     "headers": ("x-akamai-transformed", "akamai-grn", "x-akamai-request-id"),
     "server_tokens": ("akamaighost",),
     "org_tokens": ("akamai",)},
    {"provider": "Fastly",
     "cnames": ("fastly.net", "fastlylb.net", "global.ssl.fastly.net"),
     "headers": ("x-fastly-request-id", "fastly-debug-digest"),
     "server_tokens": ("fastly",),
     "org_tokens": ("fastly",)},
    {"provider": "Azure Front Door",
     "cnames": ("azurefd.net", "azureedge.net", "trafficmanager.net"),
     "headers": ("x-azure-ref", "x-fd-healthprobe"),
     "server_tokens": (),
     "org_tokens": ("microsoft", "azure")},
    {"provider": "Google Cloud CDN",
     "cnames": ("googleusercontent.com", "gvt1.com"),
     "headers": ("x-goog-generation", "x-goog-metageneration"),
     "server_tokens": ("gfe",),
     "org_tokens": ("google",)},
    {"provider": "Bunny CDN",
     "cnames": ("b-cdn.net", "b-cdn.com"),
     "headers": ("cdn-pullzone", "cdn-uid", "cdn-requestid"),
     "server_tokens": ("bunnycdn",),
     "org_tokens": ("bunny",)},
    {"provider": "Imperva",
     "cnames": ("incapdns.net",),
     "headers": ("x-iinfo",),
     "server_tokens": ("incap",),
     "org_tokens": ("imperva", "incapsula")},
    {"provider": "KeyCDN",
     "cnames": ("kxcdn.com",),
     "headers": ("x-keycdn-request-id",),
     "server_tokens": ("keycdn",),
     "org_tokens": ("keycdn",)},
)

_PROVIDER_NAMES = [p["provider"] for p in CDN_PROVIDERS]


# --------------------------------------------------------------------------- DNS CNAME lookup
def _dns_cname(host: str) -> tuple[list[str], str | None]:
    """System-resolver CNAME chain for a hostname -> (canonical names, error)."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = DNS_LIFETIME_S
    resolver.timeout = 2.0
    try:
        answer = resolver.resolve(host, "CNAME", lifetime=DNS_LIFETIME_S, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return [], None
    except dns.resolver.NoAnswer:
        return [], None
    except dns.resolver.LifetimeTimeout:
        return [], "timeout"
    except dns.resolver.NoNameservers:
        return [], "servfail"
    except dns.exception.DNSException as exc:
        return [], f"error:{type(exc).__name__}"
    names: list[str] = []
    rrset = getattr(answer, "rrset", None)
    if rrset is not None:
        for rdata in rrset:
            canon = getattr(rdata, "target", None)
            if canon is not None:
                names.append(str(canon).lower().rstrip("."))
    return names, None


# module-level seam for tests
cname_lookup = _dns_cname


def cname_matches(cname: str, provider: dict[str, Any]) -> bool:
    c = cname.lower().rstrip(".")
    return any(c == suffix or c.endswith("." + suffix) for suffix in provider["cnames"])


def header_signals(headers: dict[str, str] | None) -> list[dict[str, str]]:
    """Provider-specific CDN header fingerprints."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    out: list[dict[str, str]] = []
    for prov in CDN_PROVIDERS:
        for key in prov["headers"]:
            if key in h:
                out.append({"provider": prov["provider"], "signal": f"header {key}: {h[key][:80]}"})
                break
        server = h.get("server", "").lower()
        if server and any(tok in server for tok in prov["server_tokens"]):
            if not any(o["provider"] == prov["provider"] for o in out):
                out.append({"provider": prov["provider"], "signal": f"server header: {h['server'][:80]}"})
    return out


def org_signals(ip_rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Provider indicator from IP ownership/ASN organization naming (heuristic)."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for row in ip_rows or []:
        text_parts = [str(row.get("cloud_provider") or ""), str(row.get("asn_org") or ""),
                      str(row.get("isp") or "")]
        text = " | ".join(p for p in text_parts if p).lower()
        if not text:
            continue
        for prov in CDN_PROVIDERS:
            if any(tok in text for tok in prov["org_tokens"]):
                provider = prov["provider"]
                if provider in seen:
                    continue
                seen.add(provider)
                out.append({"provider": provider,
                            "signal": f"ASN/ownership: {row.get('asn_org') or row.get('cloud_provider')} ({row.get('ip')})"})
    return out


# --------------------------------------------------------------------------- host / data gathering
def _http_headers_map(db, scan_id: int) -> dict[str, dict[str, str]]:
    rows = db.scalars(
        select(Evidence).where(Evidence.scan_id == scan_id, Evidence.kind == "http_probe").order_by(Evidence.id)
    ).all()
    out: dict[str, dict[str, str]] = {}
    for ev in rows:
        p = ev.payload_json if isinstance(ev.payload_json, dict) else {}
        host = p.get("host")
        if not host or str(host) in out:
            continue
        hdrs: dict[str, str] = {}
        if p.get("https_available"):
            hdrs = (p.get("https") or {}).get("headers") or {}
        elif p.get("http_available"):
            hdrs = (p.get("http") or {}).get("headers") or {}
        if isinstance(hdrs, dict) and hdrs:
            out[str(host)] = {str(k).lower(): str(v) for k, v in hdrs.items()}
    return out


def _ip_rows_for_scan(db, scan_id: int) -> list[IpAddress]:
    return list(db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id).order_by(IpAddress.id)).all())


def _collect_hosts(ctx) -> tuple[list[str], dict[str, list[str]], dict[str, list[IpAddress]]]:
    """Return (hosts, host->ips, host->ip rows) for the scan."""
    hosts: list[str] = []
    host_ips: dict[str, list[str]] = {}
    host_rows: dict[str, list[IpAddress]] = {}
    ip_rows = _ip_rows_for_scan(ctx.db, ctx.scan_id)
    by_ip = {r.ip: r for r in ip_rows}

    target = ctx.target
    if target.kind in ("ipv4", "ipv6"):
        ip = target.value
        hosts.append(ip)
        host_ips[ip] = [ip]
        host_rows[ip] = [by_ip[ip]] if ip in by_ip else []
        return hosts, host_ips, host_rows

    apex = target.value
    hosts.append(apex)
    apex_ips: list[str] = []
    apex_rows: list[IpAddress] = []
    for r in ip_rows:
        raw = r.raw_json if isinstance(r.raw_json, dict) else {}
        if raw.get("origin") == "dns":
            apex_ips.append(r.ip)
            apex_rows.append(r)
    host_ips[apex] = apex_ips
    host_rows[apex] = apex_rows

    sub_rows = ctx.db.scalars(select(Subdomain).where(Subdomain.scan_id == ctx.scan_id)).all()
    subs = [s for s in sub_rows if s.dns_status == "resolved" and (s.ip_addresses_json or [])]
    subs.sort(key=lambda s: (bool(s.is_wildcard), s.hostname))
    for s in subs:
        if s.hostname in host_ips:
            continue
        ips = [str(ip) for ip in (s.ip_addresses_json or [])]
        hosts.append(s.hostname)
        host_ips[s.hostname] = ips
        host_rows[s.hostname] = [by_ip[ip] for ip in ips if ip in by_ip]
        if len(hosts) >= MAX_CDN_HOSTS:
            break
    return hosts[:MAX_CDN_HOSTS], host_ips, host_rows


def analyze_host(host: str, cnames: list[str], headers: dict[str, str] | None,
                 rows: list[IpAddress]) -> dict[str, Any]:
    """Combine CNAME / header / ownership signals for one hostname."""
    candidates: dict[str, dict[str, Any]] = {}
    cname_ev: list[dict[str, str]] = []
    for cname in cnames:
        for prov in CDN_PROVIDERS:
            if cname_matches(cname, prov):
                prov_name = prov["provider"]
                cand = candidates.setdefault(prov_name, {"provider": prov_name,
                                                         "confidence": "confirmed", "evidence": []})
                cand["evidence"].append({"type": "cname", "signal": f"CNAME → {cname}",
                                         "confidence": "confirmed"})
                cname_ev.append({"provider": prov_name, "cname": cname})
    hdr = header_signals(headers)
    for sig in hdr:
        p = sig["provider"]
        c = candidates.setdefault(p, {"provider": p, "confidence": "confirmed", "evidence": []})
        c["confidence"] = "confirmed"
        c["evidence"].append({"type": "header", "signal": sig["signal"], "confidence": "confirmed"})
    row_dicts = [{"ip": r.ip, "asn_org": r.asn_org, "cloud_provider": r.cloud_provider, "isp": r.isp}
                 for r in rows]
    orgs = org_signals(row_dicts)
    for sig in orgs:
        p = sig["provider"]
        c = candidates.setdefault(p, {"provider": p, "confidence": "probable", "evidence": []})
        c["evidence"].append({"type": "asn_ownership", "signal": sig["signal"], "confidence": "probable"})

    rank = {"confirmed": 2, "probable": 1}
    ordered = sorted(candidates.values(),
                     key=lambda c: (-rank.get(c["confidence"], 0), -len(c["evidence"]), c["provider"]))
    best = ordered[0] if ordered else None
    return {
        "hostname": host,
        "provider": best["provider"] if best else None,
        "detected": best is not None,
        "confidence": best["confidence"] if best else "not_detected",
        "cname": cnames[0] if cnames else None,
        "cnames": cnames,
        "ips": [r.ip for r in rows],
        "candidates": ordered,
        "header_signals": hdr,
        "cname_matches": cname_ev,
        "org_signals": orgs,
    }


def run(ctx: ModuleContext) -> ModuleResult:
    started = time.monotonic()
    hosts, host_ips, host_rows = _collect_hosts(ctx)
    headers_map = _http_headers_map(ctx.db, ctx.scan_id)
    now = utcnow()

    analyses: list[dict[str, Any]] = []
    evidence_count = 0
    findings = 0
    detections = 0
    without = 0
    provider_counts: dict[str, int] = {}

    for host in hosts:
        cnames: list[str] = []
        cname_error: str | None = None
        if ctx.target.kind == "domain":
            try:
                cnames, cname_error = cname_lookup(host)
            except Exception as exc:  # lookup must never crash the module
                cnames, cname_error = [], f"{type(exc).__name__}: {exc}"
        headers = headers_map.get(host)
        analysis = analyze_host(host, cnames, headers, host_rows.get(host) or [])
        analysis["cname_error"] = cname_error
        analysis["header_checked"] = headers is not None
        analyses.append(analysis)

        ctx.db.add(CdnDetection(
            scan_id=ctx.scan_id,
            hostname=host,
            provider=analysis["provider"],
            detected=analysis["detected"],
            confidence=analysis["confidence"],
            cname=analysis["cname"],
            ips_json=analysis["ips"],
            evidence_json={
                "candidates": analysis["candidates"],
                "cnames": analysis["cnames"],
                "cname_error": cname_error,
                "header_signals": analysis["header_signals"],
                "header_checked": headers is not None,
                "org_signals": analysis["org_signals"],
                "ips_considered": host_ips.get(host, []),
            },
            source="reconx.cdn_detection",
            collected_at=now,
        ))
        if analysis["detected"]:
            detections += 1
            provider_counts[analysis["provider"]] = provider_counts.get(analysis["provider"], 0) + 1
        else:
            without += 1

    summary_rows = [
        {"hostname": a["hostname"], "provider": a["provider"], "detected": a["detected"],
         "confidence": a["confidence"], "cname": a["cname"], "ips": a["ips"],
         "evidence": a["candidates"], "header_signals": a["header_signals"],
         "org_signals": a["org_signals"], "cname_error": a.get("cname_error"),
         "header_checked": a.get("header_checked")}
        for a in analyses
    ]
    ev_id = ctx.record_evidence(
        "cdn_analysis",
        {"hosts": summary_rows, "providers": sorted(provider_counts),
         "note": "CDN indicators are derived from CNAME patterns, response headers and ASN/ownership naming; "
                 "no origin IP is claimed."},
        source="reconx.cdn_detection",
        note=f"CDN analysis for {len(analyses)} host(s): "
             + (", ".join(f"{p}×{n}" for p, n in sorted(provider_counts.items())) if provider_counts else "no indicators"),
        collected_at=now,
    )
    evidence_count += 1

    for a in analyses:
        if not a["detected"]:
            continue
        confirmed = a["confidence"] == "confirmed"
        sig_text = "; ".join(f"{e['type']}: {e['signal']}" for c in a["candidates"] if c["provider"] == a["provider"]
                             for e in c["evidence"])
        title_suffix = "" if confirmed else " (probable, ownership heuristic)"
        ctx.add_finding(
            f"CDN provider indicator: {a['provider']} ({a['hostname']}){title_suffix}",
            description=(
                f"Evidence for {a['hostname']}: {sig_text}. "
                + ("Dedicated CNAME/header fingerprints are strong evidence the hostname is served via the provider; "
                   if confirmed else
                   "Only IP ownership/ASN naming matched - shared infrastructure does not prove the site is behind "
                   "this CDN. ")
                + "The origin server IP was not identified and no ownership beyond the evidence is assumed. "
                  "CDN detection is separate from WAF detection."
            ),
            severity="info",
            classification="informational" if confirmed else "observation",
            confidence="high" if confirmed else "medium",
            category="cdn", evidence_id=ev_id,
        )
        findings += 1

    if provider_counts:
        det_part = "; ".join(f"{p} ({n} host{'s' if n != 1 else ''})" for p, n in sorted(provider_counts.items()))
        summary = f"{len(hosts)} host(s) evaluated; CDN indicators: {det_part}" + (
            f"; {without} without CDN evidence" if without else "")
    else:
        summary = f"{len(hosts)} host(s) evaluated; no CDN indicators found"

    ctx.log(
        f"CDN detection: hosts={len(hosts)} detected={detections} providers={sorted(provider_counts)} "
        f"without={without} evidence={evidence_count} findings={findings} "
        f"elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={"hosts": len(hosts), "detected": detections, "providers": len(provider_counts),
                "not_detected": without, "evidence": evidence_count, "findings": findings},
        details={"hosts": summary_rows, "providers": sorted(provider_counts), "summary_evidence_id": ev_id},
    )


register(SPEC, run)
