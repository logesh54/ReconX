"""Related assets - external infrastructure derived from evidence already collected (Phase 6).

Passive module. Makes **no** network requests: it mines the scan's own stored rows
(RDAP domain nameservers, DNS records, subdomain CNAMEs, CDN detections, TLS
certificate SANs, ASN records) and extracts names/ASNs that are related to the
target but outside its scope.

Relationships recorded per asset:
  * `nameserver_domain`      - base domain of NS hostnames (dns_intel / rdap_domain)
  * `mail_exchange_domain`   - base domain of MX exchange hostnames (dns_intel)
  * `cname_target`           - CNAME targets from CDN detection and subdomain resolution
  * `certificate_san`        - SAN names on presented certificates that are not in scope
  * `ip_network`             - ASNs of analysed IP addresses (ip_intel)

Each row stores the relationship, source, confidence (`high` for direct record facts,
`medium` for derived base domains) and an evidence payload. Findings are informational
(one summary) plus an observation when a certificate SAN references external names.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from sqlalchemy import select

from ...db.models import (AsnInformation, CdnDetection, DnsRecord, Domain, RelatedAsset, Subdomain,
                          TlsCertificate, utcnow)
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.related_assets")

SPEC = ModuleSpec(
    name="related_assets",
    title="Related assets",
    description="External nameserver/mail/CNAME domains, certificate SANs and ASNs linked by collected evidence.",
    activity="passive",
    phase=6,
    order=95,
    timeout_s=60,
)

MAX_RELATED = 150

# Common multi-label public suffixes (enough to avoid e.g. ns1.example.co.uk -> co.uk)
_MULTI_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "org.br", "net.br", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.sg", "com.hk", "com.tw", "com.mx", "com.tr", "com.ar", "com.co",
    "com.my", "com.ph", "co.id", "co.kr", "co.in", "co.za", "co.nz", "com.ua",
    "com.vn", "co.il", "co.th", "com.pk", "com.eg", "com.ng", "com.pe", "com.ve",
})

_REL_ORDER = {"nameserver_domain": 0, "mail_exchange_domain": 1, "cname_target": 2,
              "certificate_san": 3, "ip_network": 4}


def _clean_host(value: Any) -> str:
    s = str(value or "").strip().strip('"').strip("'").rstrip(".").lower()
    if s.startswith("*."):
        s = s[2:]
    return s[:253]


def _is_ip_literal(value: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def registrable_domain(host: str) -> str | None:
    """Reduce a hostname to its registrable base domain (last 2 labels, or 3 for known suffixes)."""
    h = _clean_host(host)
    if not h or _is_ip_literal(h):
        return None
    labels = [lab for lab in h.split(".") if lab]
    if len(labels) < 2:
        return None
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def in_scope_name(name: str, target_kind: str, target_value: str) -> bool:
    """True when `name` equals the target or is a subdomain of the target domain / one of its IPs."""
    n = _clean_host(name)
    tv = str(target_value or "").strip().lower()
    if not n:
        return True
    if target_kind in ("ipv4", "ipv6"):
        return n == tv
    if n == tv:
        return True
    return n.endswith("." + tv)


def _extract_host_from_mx(value: Any) -> str:
    s = str(value or "").strip()
    parts = s.split()
    host = parts[-1] if parts else ""
    return _clean_host(host)


def _records_by_type(db, scan_id: int, rtype: str) -> list[DnsRecord]:
    return list(db.scalars(
        select(DnsRecord).where(DnsRecord.scan_id == scan_id, DnsRecord.record_type == rtype).order_by(DnsRecord.id)
    ).all())


def collect_related_assets(ctx: ModuleContext) -> tuple[list[dict[str, Any]], int]:
    """Build related asset rows from the scan's stored evidence. Returns (rows, truncated_count)."""
    db = ctx.db
    scan_id = ctx.scan_id
    target = ctx.target
    entries: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []

    def add(asset: Any, asset_type: str, relationship: str, source: str, confidence: str,
            evidence: dict[str, Any]) -> None:
        value = _clean_host(asset) if asset_type == "domain" else str(asset or "").strip()
        if not value:
            return
        if asset_type == "domain" and in_scope_name(value, target.kind, target.value):
            return
        if asset_type == "asn" and not value.upper().startswith("AS"):
            value = f"AS{value}"
        key = (value.lower(), relationship)
        existing = entries.get(key)
        if existing is not None:
            # merge evidence hints (hosts lists, presented_for lists)
            for k, v in evidence.items():
                if v is None:
                    continue
                cur = existing["evidence"].get(k)
                if cur is None:
                    existing["evidence"][k] = v
                elif isinstance(cur, list) and isinstance(v, list):
                    merged = list(dict.fromkeys([*cur, *v]))
                    existing["evidence"][k] = merged[:40]
                elif isinstance(cur, str) and isinstance(v, str) and v != cur:
                    existing["evidence"].setdefault("also_seen", [])
                    if v not in existing["evidence"]["also_seen"]:
                        existing["evidence"]["also_seen"].append(v)
            if source not in str(existing.get("discovery_source") or ""):
                existing["discovery_source"] = f"{existing['discovery_source']},{source}"[:96]
            if confidence == "high":
                existing["confidence"] = "high"
            return
        row = {"asset": value, "asset_type": asset_type, "relationship_type": relationship,
               "discovery_source": source[:96], "confidence": confidence,
               "evidence": {k: v for k, v in evidence.items() if v is not None}}
        entries[key] = row
        order.append(key)

    # 1. DNS records: NS, MX, CNAME (and SRV targets)
    ns_hosts: list[str] = []
    mx_hosts: list[str] = []
    for rec in _records_by_type(db, scan_id, "NS"):
        for value in rec.values_json or []:
            host = _clean_host(value)
            if host:
                ns_hosts.append(host)
    for host in ns_hosts:
        base = registrable_domain(host)
        if base:
            add(base, "domain", "nameserver_domain", "dns_intel", "medium",
                {"hosts": [host], "record_type": "NS", "query_name": target.value})
    for rec in _records_by_type(db, scan_id, "MX"):
        for value in rec.values_json or []:
            host = _extract_host_from_mx(value)
            if host:
                mx_hosts.append(host)
    for host in mx_hosts:
        base = registrable_domain(host)
        if base:
            add(base, "domain", "mail_exchange_domain", "dns_intel", "medium",
                {"hosts": [host], "record_type": "MX", "query_name": target.value})
    for rec in _records_by_type(db, scan_id, "CNAME"):
        for value in rec.values_json or []:
            host = _clean_host(value)
            if host and not in_scope_name(host, target.kind, target.value):
                add(host, "domain", "cname_target", "dns_intel", "high",
                    {"record_type": "CNAME", "query_name": rec.name})
    for rec in _records_by_type(db, scan_id, "SRV"):
        for value in rec.values_json or []:
            host = _clean_host(str(value).split()[-1] if str(value).split() else "")
            if not host or not host.endswith((".", "net", "com", "org", "io", "dev", "test")):
                continue
            base = registrable_domain(host)
            if base:
                add(base, "domain", "srv_target_domain", "dns_intel", "medium",
                    {"hosts": [host], "record_type": "SRV", "query_name": rec.name})

    # 2. RDAP domain nameservers (merge into nameserver_domain rows)
    domain_row = db.scalars(select(Domain).where(Domain.scan_id == scan_id).order_by(Domain.id.desc())).first()
    if domain_row is not None:
        for ns in domain_row.nameservers_json or []:
            host = _clean_host(ns)
            base = registrable_domain(host)
            if base:
                add(base, "domain", "nameserver_domain", "rdap_domain", "medium",
                    {"hosts": [host], "record_type": "NS", "rdap_source": domain_row.rdap_source})

    # 3. CDN detections: CNAME targets
    for cdn in db.scalars(select(CdnDetection).where(CdnDetection.scan_id == scan_id).order_by(CdnDetection.id)).all():
        cname = _clean_host(cdn.cname)
        if cname and not in_scope_name(cname, target.kind, target.value):
            add(cname, "domain", "cname_target", "cdn_detection", "high",
                {"hostname": cdn.hostname, "cname": cname, "provider": cdn.provider})

    # 4. Subdomain CNAMEs
    for sd in db.scalars(select(Subdomain).where(Subdomain.scan_id == scan_id).order_by(Subdomain.id)).all():
        for value in sd.cname_json or []:
            cname = _clean_host(value)
            if cname and not in_scope_name(cname, target.kind, target.value):
                add(cname, "domain", "cname_target", "subdomain_discovery", "high",
                    {"hostname": sd.hostname, "cname": cname})

    # 5. TLS certificate SANs that are outside the target scope
    for cert in db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == scan_id)
                           .order_by(TlsCertificate.id)).all():
        for san in cert.san_json or []:
            raw_san = str(san).strip()
            if not raw_san:
                continue
            wildcard = raw_san.startswith("*.")
            value = _clean_host(raw_san)
            if not value:
                continue
            if _is_ip_literal(value):
                if in_scope_name(value, target.kind, target.value):
                    continue
                asset_type = "ip"
                asset_value = value
            else:
                if in_scope_name(value, target.kind, target.value):
                    continue
                asset_type = "domain"
                base = registrable_domain(value)
                if wildcard:
                    # "*.other.net" is represented by its base domain
                    asset_value = base or value
                else:
                    asset_value = value if len(value.split(".")) <= 3 else (base or value)
            add(asset_value, asset_type, "certificate_san", "tls_analysis", "high",
                {"presented_for": cert.hostname, "san": raw_san,
                 "issuer": cert.issuer, "valid_until": cert.valid_until})

    # 6. ASNs from analysed IPs
    by_asn: dict[str, dict[str, Any]] = {}
    for row in db.scalars(select(AsnInformation).where(AsnInformation.scan_id == scan_id)
                          .order_by(AsnInformation.id)).all():
        if not row.asn:
            continue
        key = str(row.asn).strip().upper().removeprefix("AS")
        if not key.isdigit():
            continue
        bucket = by_asn.setdefault(key, {"as_name": row.name or row.description, "prefixes": [], "ips": [],
                                         "country": row.country, "registry": row.registry_name})
        if row.prefix and row.prefix not in bucket["prefixes"]:
            bucket["prefixes"].append(row.prefix)
        if row.ip and row.ip not in bucket["ips"]:
            bucket["ips"].append(row.ip)
        if (row.name or row.description) and not bucket.get("as_name"):
            bucket["as_name"] = row.name or row.description
    for asn, info in by_asn.items():
        add(f"AS{asn}", "asn", "ip_network", "ip_intel", "high",
            {"asn": f"AS{asn}", "as_name": info.get("as_name"), "prefixes": info["prefixes"][:10],
             "country": info.get("country"), "registry": info.get("registry"),
             "ips": info["ips"][:12]})

    rows = [entries[k] for k in order]
    rows.sort(key=lambda r: (_REL_ORDER.get(r["relationship_type"], 9), r["asset"]))
    truncated = max(0, len(rows) - MAX_RELATED)
    return rows[:MAX_RELATED], truncated


def run(ctx: ModuleContext) -> ModuleResult:
    started = time.monotonic()
    now = utcnow()
    target = ctx.target
    rows, truncated = collect_related_assets(ctx)

    breakdown: dict[str, int] = {}
    for r in rows:
        breakdown[r["relationship_type"]] = breakdown.get(r["relationship_type"], 0) + 1
        ctx.db.add(RelatedAsset(
            scan_id=ctx.scan_id, asset=r["asset"], asset_type=r["asset_type"],
            relationship_type=r["relationship_type"], discovery_source=r["discovery_source"],
            evidence_json=r["evidence"], confidence=r["confidence"], collected_at=now,
        ))

    ev_id = ctx.record_evidence(
        "related_assets_analysis",
        {"target": target.value, "assets": rows, "truncated": truncated,
         "sources": sorted({s for r in rows for s in str(r["discovery_source"]).split(",")}),
         "note": "Derived only from stored scan evidence (DNS, RDAP, CDN, TLS, ASN); relationship "
                 "does not imply ownership. No new network requests were made."},
        source="reconx.related_assets",
        note=f"Related assets for {target.value}: {len(rows)} row(s)"
             + (f", {truncated} truncated" if truncated else ""),
        collected_at=now,
    )
    evidence_count = 1
    findings = 0

    if rows:
        parts = []
        labels = {"nameserver_domain": "nameserver domain(s)", "mail_exchange_domain": "mail domain(s)",
                  "cname_target": "CNAME target(s)", "certificate_san": "certificate name(s)",
                  "srv_target_domain": "SRV target domain(s)", "ip_network": "ASN(s)"}
        for rel in sorted(breakdown, key=lambda k: _REL_ORDER.get(k, 9)):
            parts.append(f"{breakdown[rel]} {labels.get(rel, rel)}")
        ctx.add_finding(
            f"Related infrastructure assets identified for {target.value} ({len(rows)})",
            description=(
                f"Assets outside the target scope linked by collected evidence: "
                + "; ".join(f"{r['asset']} [{r['relationship_type']}, {r['confidence']}]" for r in rows[:12])
                + (f"; … +{len(rows) - 12} more" if len(rows) > 12 else "")
                + ". Derived passively from DNS records, RDAP nameservers, CDN/subdomain CNAMEs, "
                  "certificate SANs and ASN data in this scan; a relationship does not imply ownership."
            ),
            severity="info", classification="informational", confidence="high",
            category="related", evidence_id=ev_id,
        )
        findings += 1

        ext_cert = [r for r in rows if r["relationship_type"] == "certificate_san"]
        if ext_cert:
            names = ", ".join(f"{r['asset']} (for {r['evidence'].get('presented_for')})" for r in ext_cert[:8])
            ctx.add_finding(
                f"Certificate SAN references external name(s) for {target.value}",
                description=(
                    f"Presented certificates include subject alternative names outside the target scope: {names}. "
                    "This is an informational observation: shared/multi-domain certificates are common, but they "
                    "are worth reviewing during scope discovery."
                ),
                severity="info", classification="observation", confidence="high",
                category="related", evidence_id=ev_id,
            )
            findings += 1

    if rows:
        breakdown_text = "; ".join(
            f"{breakdown[rel]} {labels.get(rel, rel)}" for rel in sorted(breakdown, key=lambda k: _REL_ORDER.get(k, 9))
        )
        summary = f"{target.value}: {len(rows)} related asset(s) — {breakdown_text}; {findings} finding(s)"
    else:
        summary = f"{target.value}: no related assets derived from collected evidence"

    ctx.log(
        f"Related assets: target={target.value} rows={len(rows)} breakdown={breakdown} "
        f"truncated={truncated} findings={findings} elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "assets": len(rows),
            "nameserver_domains": breakdown.get("nameserver_domain", 0),
            "mail_domains": breakdown.get("mail_exchange_domain", 0),
            "cname_targets": breakdown.get("cname_target", 0),
            "certificate_names": breakdown.get("certificate_san", 0),
            "asns": breakdown.get("ip_network", 0),
            "truncated": truncated,
            "evidence": evidence_count,
            "findings": findings,
        },
        details={"assets": rows, "breakdown": breakdown, "truncated": truncated, "summary_evidence_id": ev_id},
    )


register(SPEC, run)
