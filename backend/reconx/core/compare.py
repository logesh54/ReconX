"""Historical scan comparison (Phase 7).

Compares two completed scans of the same target and reports added / removed /
changed assets per category: subdomains, DNS records, IP addresses, technologies,
CDN indicators, WAF indicators, TLS certificates (incl. newly expired), HTTP
security headers, open ports, related assets, email security and findings.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..api.serialize import iso
from ..db.models import (AsnInformation, CdnDetection, DnsRecord, EmailSecurity, Evidence, Finding,
                         IpAddress, OpenPort, RelatedAsset, Scan, Subdomain, Technology, TlsCertificate,
                         WafDetection)
from .reporting import SECURITY_HEADERS


class CompareError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def _host(url: str | None) -> str:
    from urllib.parse import urlparse

    try:
        return (urlparse(url or "").hostname or "").lower()
    except ValueError:
        return ""


def _sorted_list(v: Any) -> list:
    return sorted(v or [], key=lambda x: str(x))


def _subdomains(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for s in db.scalars(select(Subdomain).where(Subdomain.scan_id == sid)).all():
        out[s.hostname] = {"hostname": s.hostname, "dns_status": s.dns_status or "",
                           "ip_addresses": _sorted_list(s.ip_addresses_json),
                           "cname": _sorted_list(s.cname_json),
                           "is_wildcard": bool(s.is_wildcard),
                           "sources": _sorted_list(s.discovery_sources_json)}
    return out


def _dns(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(DnsRecord).where(DnsRecord.scan_id == sid)).all():
        key = f"{r.record_type}|{r.name}"
        out[key] = {"record_type": r.record_type, "name": r.name,
                    "values": _sorted_list(r.values_json), "ttl": r.ttl}
    return out


def _ips(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(IpAddress).where(IpAddress.scan_id == sid)).all():
        out[r.ip] = {"ip": r.ip, "asn": r.asn or "", "asn_org": r.asn_org or "",
                     "prefix": r.prefix or "", "country": r.country or "",
                     "ptr": r.ptr or "", "cloud_provider": r.cloud_provider or ""}
    return out


def _technologies(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(Technology).where(Technology.scan_id == sid)).all():
        key = f"{r.url or ''}|{(r.name or '').lower()}"
        out[key] = {"url": r.url or "", "name": r.name, "version": r.version or "",
                    "category": r.category or "", "confidence": r.confidence or ""}
    return out


def _cdn(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(CdnDetection).where(CdnDetection.scan_id == sid)).all():
        out[r.hostname] = {"hostname": r.hostname, "provider": r.provider or "",
                           "detected": bool(r.detected), "confidence": r.confidence or "",
                           "cname": r.cname or ""}
    return out


def _waf(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(WafDetection).where(WafDetection.scan_id == sid)).all():
        out[r.url] = {"url": r.url, "provider": r.provider or "", "detected": bool(r.detected),
                      "confidence": r.confidence or "", "detection_method": r.detection_method or ""}
    return out


def _tls(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == sid)).all():
        status = (r.raw_json or {}).get("status") or {}
        supported = [p.get("version") for p in (r.protocols_json or []) if p.get("supported")]
        out[r.hostname] = {"hostname": r.hostname, "subject": r.subject or "", "issuer": r.issuer or "",
                           "valid_until": r.valid_until or "", "san": _sorted_list(r.san_json),
                           "protocols": _sorted_list(supported), "hsts": r.hsts,
                           "expired": bool(status.get("expired"))}
    return out


def _http_headers(db: Session, sid: int) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for e in db.scalars(select(Evidence).where(Evidence.scan_id == sid, Evidence.kind == "http_probe")).all():
        payload = e.payload_json if isinstance(e.payload_json, dict) else {}
        host = str(payload.get("host") or "").lower()
        if not host:
            continue
        https = payload.get("https") if isinstance(payload.get("https"), dict) else {}
        headers = https.get("headers") if isinstance(https.get("headers"), dict) else {}
        lowered = {str(k).lower(): v for k, v in headers.items()}
        present = sorted(h for h in SECURITY_HEADERS if h in lowered and lowered[h])
        out[host] = {"host": host, "https_available": bool(payload.get("https_available")),
                     "server": str(payload.get("server") or ""),
                     "present": present,
                     "missing": sorted(h for h in SECURITY_HEADERS if h not in present)}
    return out


def _ports(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(OpenPort).where(OpenPort.scan_id == sid)).all():
        key = f"{r.ip}:{r.port}/{r.protocol}"
        out[key] = {"ip": r.ip, "port": r.port, "protocol": r.protocol, "state": r.state,
                    "service": r.service or "", "product": r.product or "", "version": r.version or ""}
    return out


def _related(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == sid)).all():
        key = f"{r.asset.lower()}|{r.relationship_type or ''}"
        out[key] = {"asset": r.asset, "asset_type": r.asset_type or "",
                    "relationship_type": r.relationship_type or "",
                    "confidence": r.confidence or "", "source": r.discovery_source or ""}
    return out


def _email(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for r in db.scalars(select(EmailSecurity).where(EmailSecurity.scan_id == sid)).all():
        spf = r.spf_json or {}
        dmarc = r.dmarc_json or {}
        dkim = r.dkim_json or []
        out[r.domain] = {"domain": r.domain, "spf": spf.get("all") or "missing",
                         "spf_lookups": spf.get("lookups") if spf else None,
                         "dmarc": dmarc.get("policy") or ("none" if dmarc else "missing"),
                         "dmarc_pct": dmarc.get("pct") if dmarc else None,
                         "dkim_selectors": len(dkim),
                         "dkim_with_keys": sum(1 for d in dkim if d.get("key_present")),
                         "dnssec": bool(r.dnssec), "mx_count": len(r.mx_json or [])}
    return out


def _findings(db: Session, sid: int) -> dict[str, dict]:
    out = {}
    for f in db.scalars(select(Finding).where(Finding.scan_id == sid)).all():
        key = f"{f.module or ''}|{f.title}"
        out[key] = {"module": f.module or "", "title": f.title, "severity": f.severity or "info",
                    "classification": f.classification or "", "confidence": f.confidence or "",
                    "category": f.category or ""}
    return out


def _asns(db: Session, sid: int) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for a in db.scalars(select(AsnInformation).where(AsnInformation.scan_id == sid)).all():
        key = f"AS{a.asn}"
        rec = out.setdefault(key, {"asn": key, "name": a.name or "", "description": a.description or "",
                                   "country": a.country or "", "prefixes": []})
        if a.prefix and a.prefix not in rec["prefixes"]:
            rec["prefixes"].append(a.prefix)
    return out


def diff_maps(a: dict[str, dict], b: dict[str, dict], fields: list[str]) -> dict[str, Any]:
    added = [{"key": k, **b[k]} for k in sorted(b) if k not in a]
    removed = [{"key": k, **a[k]} for k in sorted(a) if k not in b]
    changed = []
    for k in sorted(b):
        if k not in a:
            continue
        changes = {f: {"before": a[k].get(f), "after": b[k].get(f)} for f in fields if a[k].get(f) != b[k].get(f)}
        if changes:
            changed.append({"key": k, "changes": changes,
                            "before": {f: a[k].get(f) for f in fields},
                            "after": {f: b[k].get(f) for f in fields}})
    return {"added": added, "removed": removed, "changed": changed,
            "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)}}


def compare_scans(db: Session, base_id: int, other_id: int) -> dict[str, Any]:
    base = db.get(Scan, base_id)
    other = db.get(Scan, other_id)
    if base is None:
        raise CompareError("not_found", f"Scan {base_id} not found.", 404)
    if other is None:
        raise CompareError("not_found", f"Scan {other_id} not found.", 404)
    if base.target_value.lower() != other.target_value.lower():
        raise CompareError("different_target",
                           f"Scans target different values ({base.target_value} vs {other.target_value}); "
                           "comparison requires the same target.", 422)
    if base.status != "completed" or other.status != "completed":
        raise CompareError("scan_not_completed", "Both scans must be completed before comparison.", 409)

    categories = {
        "subdomains": diff_maps(_subdomains(db, base_id), _subdomains(db, other_id),
                                ["dns_status", "ip_addresses", "cname", "is_wildcard", "sources"]),
        "dns_records": diff_maps(_dns(db, base_id), _dns(db, other_id), ["values", "ttl"]),
        "ip_addresses": diff_maps(_ips(db, base_id), _ips(db, other_id),
                                  ["asn", "asn_org", "prefix", "country", "ptr", "cloud_provider"]),
        "asns": diff_maps(_asns(db, base_id), _asns(db, other_id), ["name", "description", "country", "prefixes"]),
        "technologies": diff_maps(_technologies(db, base_id), _technologies(db, other_id),
                                  ["version", "category", "confidence"]),
        "cdn": diff_maps(_cdn(db, base_id), _cdn(db, other_id), ["provider", "detected", "confidence", "cname"]),
        "waf": diff_maps(_waf(db, base_id), _waf(db, other_id), ["provider", "detected", "confidence", "detection_method"]),
        "tls_certificates": diff_maps(_tls(db, base_id), _tls(db, other_id),
                                      ["subject", "issuer", "valid_until", "san", "protocols", "hsts", "expired"]),
        "http_headers": diff_maps(_http_headers(db, base_id), _http_headers(db, other_id),
                                  ["https_available", "server", "present", "missing"]),
        "open_ports": diff_maps(_ports(db, base_id), _ports(db, other_id),
                                ["state", "service", "product", "version"]),
        "related_assets": diff_maps(_related(db, base_id), _related(db, other_id),
                                    ["asset_type", "confidence", "source"]),
        "email_security": diff_maps(_email(db, base_id), _email(db, other_id),
                                    ["spf", "spf_lookups", "dmarc", "dmarc_pct", "dkim_selectors",
                                     "dkim_with_keys", "dnssec", "mx_count"]),
        "findings": diff_maps(_findings(db, base_id), _findings(db, other_id),
                              ["severity", "classification", "confidence"]),
    }

    base_tls = _tls(db, base_id)
    other_tls = _tls(db, other_id)
    expired = []
    for host, cert in sorted(other_tls.items()):
        if cert["expired"]:
            expired.append({"hostname": host, "valid_until": cert["valid_until"],
                            "newly_expired": not bool((base_tls.get(host) or {}).get("expired"))})

    totals = {"added": 0, "removed": 0, "changed": 0}
    per_category = {}
    for name, cat in categories.items():
        per_category[name] = cat["counts"]
        for k in totals:
            totals[k] += cat["counts"][k]

    def scan_head(s: Scan) -> dict:
        return {"id": s.id, "target": s.target_value, "profile": s.profile, "mode": s.mode,
                "created_at": iso(s.created_at), "finished_at": iso(s.finished_at),
                "duration_ms": int((s.finished_at - s.started_at).total_seconds() * 1000)
                if s.started_at and s.finished_at else None}

    return {
        "base": scan_head(base), "other": scan_head(other),
        "target": base.target_value,
        "generated_at": iso(now_utc()),
        "summary": {"totals": totals, "per_category": per_category},
        "categories": categories,
        "expired_certificates": expired,
        "notes": [
            "Comparison covers stored rows of both scans; a category is empty when neither scan collected it.",
            "“added” = present in the newer scan only, “removed” = present in the older scan only, "
            "“changed” = present in both with differing fields.",
        ],
    }


def now_utc():
    from ..db.models import utcnow

    return utcnow()
