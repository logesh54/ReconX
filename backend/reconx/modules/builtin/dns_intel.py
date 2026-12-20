"""DNS intelligence - record collection and analysis (Phase 2).

Passive: only DNS resolver queries (no packets to the target's web services).
Collects A, AAAA, MX, NS, TXT, SOA, CAA, DS, common SRV services, DMARC TXT,
well-known DKIM selector TXT records, nameserver addresses and PTR records for
resolved addresses.

For every record set:
  * normalized row in `dns_records` (values_json = normalized rdata, raw_json = raw response)
  * raw response as `evidence` (kind="dns_response", source, timestamp)
  * one derived `dns_analysis` evidence row (provider, DNSSEC, SPF/DMARC/DKIM, status)

Findings are emitted as `informational` / `observation` only - Phase 2 draws no
vulnerability conclusions from DNS data.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import dns.exception
import dns.flags
import dns.name
import dns.rdatatype
import dns.resolver
import dns.reversename

from ...db.models import DnsRecord, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.dns_intel")

SPEC = ModuleSpec(
    name="dns_intel",
    title="DNS intelligence",
    description="A/AAAA/MX/NS/TXT/SOA/CAA/SRV/DS records, DMARC + DKIM TXT, PTR, DNSSEC and DNS provider indicators.",
    activity="passive",
    phase=2,
    order=20,
    timeout_s=100,
)

BASE_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "DS")

# Well-known SRV service prefixes (RFC 2782). SRV records only exist under
# application-specific labels, so this is a bounded probe of common services.
SRV_SERVICES: tuple[str, ...] = (
    "_sip._tcp", "_sip._tls", "_xmpp-server._tcp", "_autodiscover._tcp",
    "_imaps._tcp", "_submissions._tcp", "_caldavs._tcp", "_carddavs._tcp",
    "_ldap._tcp", "_kerberos._tcp",
)

# Common DKIM selectors tried at <selector>._domainkey.<domain>
DKIM_SELECTORS: tuple[str, ...] = (
    "default", "google", "selector1", "selector2", "k1", "k2", "mail", "s1", "s2", "dkim",
)

DNS_TIMEOUT_S = 5.0
COLLECT_DEADLINE_S = 75.0

# (pattern, provider) - suffix patterns (containing a dot) are matched on label
# boundaries, bare keywords are matched as substrings of a nameserver hostname.
PROVIDER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("cloudflare.com", "Cloudflare"),
    ("awsdns", "Amazon Route 53"),
    ("domaincontrol.com", "GoDaddy"),
    ("registrar-servers.com", "Namecheap"),
    ("nsone.net", "NS1"),
    ("ultradns", "UltraDNS (Vercara)"),
    ("dnsmadeeasy.com", "DNS Made Easy"),
    ("googledomains.com", "Google Cloud DNS"),
    ("google.com", "Google Cloud DNS"),
    ("azure-dns", "Azure DNS"),
    ("digitalocean.com", "DigitalOcean"),
    ("gandi.net", "Gandi"),
    ("ovh.net", "OVHcloud"),
    ("he.net", "Hurricane Electric"),
    ("dnspod.net", "DNSPod (Tencent)"),
    ("alidns.com", "Alibaba Cloud DNS"),
    ("cloudns.net", "ClouDNS"),
    ("wordpress.com", "WordPress.com"),
    ("netlify.com", "Netlify DNS"),
    ("vercel-dns.com", "Vercel DNS"),
    ("wixdns.net", "Wix DNS"),
)


@dataclass
class DnsQueryResult:
    qname: str
    rdtype: str
    rcode: str  # NOERROR | NODATA | NXDOMAIN | TIMEOUT | SERVFAIL | SKIPPED_TIMEOUT | ERROR:<Type>
    records: list[dict[str, Any]] = field(default_factory=list)  # [{"text": str, "ttl": int}]
    raw: str | None = None
    source: str = "system-resolver"


@dataclass
class DnsCollection:
    domain: str
    queries: list[DnsQueryResult]


# --------------------------------------------------------------------------- helpers
def _clean_host(text: str) -> str:
    return text.strip().lower().rstrip(".")


def _txt_value(text: str) -> str:
    """Join and unquote a TXT rdata text representation."""
    if not text:
        return ""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
    if parts:
        return "".join(parts).replace('\\"', '"').replace("\\\\", "\\")
    return text.strip()


def infer_dns_provider(nameservers: list[str]) -> str | None:
    """Heuristic provider inference from authoritative NS hostnames."""
    for ns in nameservers or []:
        low = _clean_host(str(ns))
        if not low:
            continue
        for pattern, provider in PROVIDER_PATTERNS:
            if "." in pattern:
                if low == pattern or low.endswith("." + pattern):
                    return provider
            elif pattern in low:
                return provider
    return None


# --------------------------------------------------------------------------- query / collect
def query_dns(qname: str, rdtype: str, *, lifetime: float = DNS_TIMEOUT_S) -> DnsQueryResult:
    """Single DNS query using the system resolver (DNSSEC OK bit set)."""
    qname = qname.rstrip(".")
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = lifetime
    resolver.timeout = min(3.0, lifetime)
    try:
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=1232)
    except Exception:  # pragma: no cover - resolver without EDNS support
        pass
    try:
        answer = resolver.resolve(qname, rdtype, lifetime=lifetime, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return DnsQueryResult(qname=qname, rdtype=rdtype, rcode="NXDOMAIN")
    except dns.resolver.NoAnswer:
        return DnsQueryResult(qname=qname, rdtype=rdtype, rcode="NODATA")
    except dns.resolver.LifetimeTimeout:
        return DnsQueryResult(qname=qname, rdtype=rdtype, rcode="TIMEOUT")
    except dns.resolver.NoNameservers:
        return DnsQueryResult(qname=qname, rdtype=rdtype, rcode="SERVFAIL")
    except dns.exception.DNSException as exc:
        return DnsQueryResult(qname=qname, rdtype=rdtype, rcode=f"ERROR:{type(exc).__name__}")

    records: list[dict[str, Any]] = []
    raw_text: str | None = None
    rrset = getattr(answer, "rrset", None)
    if rrset is not None:
        for rdata in rrset:
            records.append({"text": rdata.to_text(), "ttl": int(rrset.ttl)})
    try:
        response = getattr(answer, "response", None)
        if response is not None:
            raw_text = response.to_text()
    except Exception:  # pragma: no cover - raw text is best effort
        raw_text = None
    return DnsQueryResult(qname=qname, rdtype=rdtype,
                          rcode="NOERROR" if records else "NODATA",
                          records=records, raw=raw_text)


def collect_dns(domain: str, *, query_func: Callable[[str, str], DnsQueryResult] | None = None,
                deadline_s: float = COLLECT_DEADLINE_S) -> DnsCollection:
    """Run all Phase 2 DNS queries for a domain. One failing query never aborts the rest."""
    q = query_func or query_dns
    domain = domain.lower().rstrip(".")
    started = time.monotonic()
    queries: list[DnsQueryResult] = []
    seen: set[tuple[str, str]] = set()

    def run(qname: str, rdtype: str) -> DnsQueryResult | None:
        key = (qname.lower().rstrip("."), rdtype)
        if key in seen:
            return next((x for x in queries
                         if (x.qname.lower().rstrip("."), x.rdtype) == key), None)
        seen.add(key)
        if time.monotonic() - started > deadline_s:
            return None  # stop issuing new queries; partial data is still useful
        try:
            res = q(key[0], rdtype)
        except Exception as exc:  # defensive: query_dns already catches DNS errors
            res = DnsQueryResult(qname=key[0], rdtype=rdtype, rcode=f"ERROR:{type(exc).__name__}")
        queries.append(res)
        return res

    for rdtype in BASE_TYPES:
        run(domain, rdtype)
    for prefix in SRV_SERVICES:
        run(f"{prefix}.{domain}", "SRV")
    run(f"_dmarc.{domain}", "TXT")
    for selector in DKIM_SELECTORS:
        run(f"{selector}._domainkey.{domain}", "TXT")

    # IP addresses of the authoritative nameservers (max 4 nameservers)
    ns_result = next((x for x in queries
                      if x.rdtype == "NS" and x.qname.lower().rstrip(".") == domain), None)
    if ns_result is not None:
        ns_hosts = sorted({_clean_host(r["text"]) for r in ns_result.records} - {""})[:4]
        for ns in ns_hosts:
            run(ns, "A")
            run(ns, "AAAA")

    # PTR lookups for resolved A/AAAA addresses (best effort, max 10 addresses)
    ips: list[str] = []
    for x in queries:
        if x.rdtype in ("A", "AAAA"):
            for r in x.records:
                if r["text"] not in ips:
                    ips.append(r["text"])
    for ip in ips[:10]:
        try:
            rev = str(dns.reversename.from_address(ip))
        except Exception:
            continue
        run(rev, "PTR")

    return DnsCollection(domain=domain, queries=queries)


# --------------------------------------------------------------------------- analysis
def analyze_dns(domain: str, queries: list[DnsQueryResult]) -> dict[str, Any]:
    """Derive provider, DNSSEC, email-record signals and resolution status from raw queries."""
    domain = domain.lower().rstrip(".")

    def find(qname: str, rdtype: str) -> DnsQueryResult | None:
        key = (qname.lower().rstrip("."), rdtype)
        return next((x for x in queries if (x.qname.lower().rstrip("."), x.rdtype) == key), None)

    def recs(qname: str, rdtype: str) -> list[dict[str, Any]]:
        res = find(qname, rdtype)
        return res.records if res is not None else []

    nameservers = sorted({_clean_host(r["text"]) for r in recs(domain, "NS")} - {""})
    nameserver_ips: dict[str, list[str]] = {}
    for ns in nameservers:
        ips = [r["text"] for r in recs(ns, "A")] + [r["text"] for r in recs(ns, "AAAA")]
        if ips:
            nameserver_ips[ns] = ips

    a_records = [r["text"] for r in recs(domain, "A")]
    aaaa_records = [r["text"] for r in recs(domain, "AAAA")]
    a_query = find(domain, "A")
    if a_records or aaaa_records:
        dns_status = "resolved"
    elif a_query is not None and a_query.rcode == "NXDOMAIN":
        dns_status = "nxdomain"
    elif a_query is not None and (a_query.rcode.startswith("ERROR")
                                  or a_query.rcode in ("TIMEOUT", "SERVFAIL")):
        dns_status = "error"
    else:
        dns_status = "no_answer"

    txt_values = [_txt_value(r["text"]) for r in recs(domain, "TXT")]
    spf = next((t for t in txt_values if t.lower().startswith("v=spf1")), None)
    dmarc = next(
        (_txt_value(r["text"]) for r in recs(f"_dmarc.{domain}", "TXT")
         if _txt_value(r["text"]).upper().startswith("V=DMARC1")),
        None,
    )

    dkim: list[dict[str, Any]] = []
    for selector in DKIM_SELECTORS:
        vals = [_txt_value(r["text"]) for r in recs(f"{selector}._domainkey.{domain}", "TXT")]
        record = next((v for v in vals if "v=dkim1" in v.lower() or "p=" in v.lower()), None)
        if record is not None:
            match = re.search(r"(?:^|;)\s*p=([^;]*)", record)
            key_present = bool(match and match.group(1).strip())
            dkim.append({"selector": selector, "record": record[:500], "key_present": key_present})

    ds_records = [r["text"] for r in recs(domain, "DS")]
    srv = [
        {"name": q.qname.rstrip(".").lower(), "target": r["text"]}
        for q in queries if q.rdtype == "SRV"
        for r in q.records
    ]
    ptr = {
        q.qname.rstrip(".").lower(): [r["text"] for r in q.records]
        for q in queries if q.rdtype == "PTR" and q.records
    }
    mx = [r["text"] for r in recs(domain, "MX")]

    return {
        "domain": domain,
        "dns_status": dns_status,
        "provider": infer_dns_provider(nameservers),
        "nameservers": nameservers,
        "nameserver_ips": nameserver_ips,
        "a": a_records,
        "aaaa": aaaa_records,
        "mx": mx,
        "soa": [r["text"] for r in recs(domain, "SOA")],
        "caa": [r["text"] for r in recs(domain, "CAA")],
        "srv": srv,
        "ptr": ptr,
        "dnssec": bool(ds_records),
        "ds_records": ds_records,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "txt": txt_values,
        "email_signals": {
            "spf": bool(spf),
            "dmarc": bool(dmarc),
            "dkim_selectors": [d["selector"] for d in dkim],
        },
        "queries": len(queries),
    }


# --------------------------------------------------------------------------- runner
def run(ctx: ModuleContext) -> ModuleResult:
    target = ctx.target
    if target.kind != "domain":
        ctx.log(f"Skipping DNS intelligence: {target.value} is a {target.kind} target, not a domain.")
        return ModuleResult(status="skipped", summary="DNS intelligence applies to domain targets only")

    domain = target.value
    collection = collect_dns(domain)
    analysis = analyze_dns(domain, collection.queries)
    now = utcnow()

    record_sets = 0
    resource_records = 0
    evidence_count = 0

    for q in collection.queries:
        if not q.records:
            continue
        ctx.db.add(DnsRecord(
            scan_id=ctx.scan_id,
            domain_name=domain,
            record_type=q.rdtype,
            name=q.qname.rstrip(".").lower(),
            ttl=min(int(r.get("ttl") or 0) for r in q.records),
            values_json=[r["text"] for r in q.records],
            raw_json={"rcode": q.rcode, "response": q.raw},
            source=q.source,
            collected_at=now,
        ))
        record_sets += 1
        resource_records += len(q.records)
        ctx.record_evidence(
            "dns_response",
            {"qname": q.qname.rstrip("."), "rdtype": q.rdtype, "rcode": q.rcode,
             "records": q.records, "response": q.raw},
            source=f"DNS ({q.source})",
            note=f"{q.rdtype} {q.qname.rstrip('.')} ({len(q.records)} record(s))",
            collected_at=now,
        )
        evidence_count += 1

    # Always document the primary A resolution result, even when empty (NXDOMAIN / NODATA).
    primary = next((q for q in collection.queries
                    if q.rdtype == "A" and q.qname.rstrip(".").lower() == domain), None)
    if primary is not None and not primary.records:
        ctx.record_evidence(
            "dns_response",
            {"qname": domain, "rdtype": "A", "rcode": primary.rcode,
             "records": [], "response": primary.raw},
            source=f"DNS ({primary.source})",
            note=f"A {domain} -> {primary.rcode}",
            collected_at=now,
        )
        evidence_count += 1

    analysis_id = ctx.record_evidence(
        "dns_analysis", analysis,
        source="reconx.dns_intel",
        note="Derived DNS analysis: provider, DNSSEC, SPF/DMARC/DKIM signals, resolution status",
        collected_at=now,
    )
    evidence_count += 1

    # Findings: informational / observation only (no vulnerability claims at this stage)
    findings = 0
    if analysis["dns_status"] == "nxdomain":
        ctx.add_finding(
            "Domain does not resolve in DNS (NXDOMAIN)",
            description="DNS queries for this name returned NXDOMAIN; no records were stored. "
                        "Observation from live DNS lookups at scan time.",
            severity="info", classification="observation", confidence="high",
            category="dns_resolution", evidence_id=analysis_id,
        )
        findings += 1
    else:
        if analysis["provider"]:
            ctx.add_finding(
                f"DNS provider identified: {analysis['provider']}",
                description=(
                    "Authoritative nameservers (" + ", ".join(analysis["nameservers"]) + ") match "
                    f"known {analysis['provider']} hostname patterns. This is a heuristic inference "
                    "from NS names, not confirmed ownership."
                ),
                severity="info", classification="informational", confidence="medium",
                category="dns_provider", evidence_id=analysis_id,
            )
            findings += 1
        if analysis["dnssec"] is False:
            ctx.add_finding(
                "DNSSEC not enabled",
                description="No DS record was returned for this domain, so DNSSEC validation is "
                            "not active for it. Informational observation; not a vulnerability by itself.",
                severity="info", classification="observation", confidence="high",
                category="dnssec", evidence_id=analysis_id,
            )
            findings += 1
        if not analysis["spf"]:
            ctx.add_finding(
                "No SPF record found",
                description="No apex TXT record starting with 'v=spf1' was returned. "
                            "Observation only; full email-security analysis follows in Phase 5.",
                severity="info", classification="observation", confidence="high",
                category="email_security", evidence_id=analysis_id,
            )
            findings += 1
        if not analysis["dmarc"]:
            ctx.add_finding(
                "No DMARC record found",
                description="No TXT record starting with 'v=DMARC1' was returned at _dmarc.<domain>. "
                            "Observation only; full email-security analysis follows in Phase 5.",
                severity="info", classification="observation", confidence="high",
                category="email_security", evidence_id=analysis_id,
            )
            findings += 1
        if analysis["dkim"] and not any(d["key_present"] for d in analysis["dkim"]):
            selectors = ", ".join(d["selector"] for d in analysis["dkim"])
            ctx.add_finding(
                f"DKIM record(s) present without a public key ({selectors})",
                description="DKIM TXT record(s) were found but the p= tag is empty, so the selector "
                            "cannot validate signatures. Observation from DNS data only.",
                severity="info", classification="observation", confidence="high",
                category="email_security", evidence_id=analysis_id,
            )
            findings += 1

    ctx.log(
        f"DNS: status={analysis['dns_status']} nameservers={len(analysis['nameservers'])} "
        f"provider={analysis['provider'] or 'unknown'} dnssec={analysis['dnssec']} "
        f"spf={bool(analysis['spf'])} dmarc={bool(analysis['dmarc'])} "
        f"dkim={[d['selector'] for d in analysis['dkim']]} record_sets={record_sets} "
        f"records={resource_records} findings={findings}"
    )
    summary = "; ".join([
        f"DNS {analysis['dns_status']}",
        f"{resource_records} records in {record_sets} sets",
        f"provider {analysis['provider'] or 'unknown'}",
        "DNSSEC enabled" if analysis["dnssec"] else "DNSSEC not detected",
    ])
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "records": resource_records,
            "record_sets": record_sets,
            "evidence": evidence_count,
            "findings": findings,
            "nameservers": len(analysis["nameservers"]),
        },
        details={"analysis": analysis, "analysis_evidence_id": analysis_id},
    )


register(SPEC, run)
