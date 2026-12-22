"""Historical scan comparison (Phase 7).

Compares two completed scans of the same target and reports added / removed /
changed assets per category: subdomains, DNS records, IP addresses, technologies,
CDN indicators, WAF indicators, security headers, TLS certificates (incl. newly expired),
HTTP security headers, open ports, related assets, email security and findings.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..api.serialize import iso
from ..db.models import (AsnInformation, CdnDetection, DnsRecord, EmailSecurity, Evidence, Finding,
                         IpAddress, OpenPort, RelatedAsset, Scan, ScanModule, SecurityHeader, Subdomain,
                         Technology, TlsCertificate, WafDetection)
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


def _security_headers(db: Session, sid: int) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for r in db.scalars(select(SecurityHeader).where(SecurityHeader.scan_id == sid)).all():
        key = f"{r.scheme}|{r.hostname}|{r.header_name}"
        out[key] = {
            "hostname": r.hostname, "url": r.url, "scheme": r.scheme,
            "header_name": r.header_name, "header_label": r.header_label,
            "present": bool(r.present), "observed_value": r.observed_value or "",
            "assessment": r.assessment or "", "severity": r.severity or "",
        }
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


def _findings(db: Session, sid: int, allowed_modules: set[str] | None = None) -> dict[str, dict]:
    out = {}
    for f in db.scalars(select(Finding).where(Finding.scan_id == sid)).all():
        if allowed_modules is not None and (f.module or "") not in allowed_modules:
            continue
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


CATEGORY_MODULES: dict[str, tuple[str, ...]] = {
    "subdomains": ("subdomain_discovery",),
    "dns_records": ("dns_intel",),
    "ip_addresses": ("ip_intel",),
    "asns": ("ip_intel",),
    "technologies": ("tech_fingerprint",),
    "cdn": ("cdn_detection",),
    "waf": ("waf_detection",),
    "security_headers": ("security_headers",),
    "tls_certificates": ("tls_analysis",),
    "http_headers": ("http_analysis",),
    "open_ports": ("port_service",),
    "related_assets": ("related_assets",),
    "email_security": ("email_security",),
}

_CATEGORY_FIELDS: dict[str, list[str]] = {
    "subdomains": ["dns_status", "ip_addresses", "cname", "is_wildcard", "sources"],
    "dns_records": ["values", "ttl"],
    "ip_addresses": ["asn", "asn_org", "prefix", "country", "ptr", "cloud_provider"],
    "asns": ["name", "description", "country", "prefixes"],
    "technologies": ["version", "category", "confidence"],
    "cdn": ["provider", "detected", "confidence", "cname"],
    "waf": ["provider", "detected", "confidence", "detection_method"],
    "security_headers": ["present", "observed_value", "assessment", "severity"],
    "tls_certificates": ["subject", "issuer", "valid_until", "san", "protocols", "hsts", "expired"],
    "http_headers": ["https_available", "server", "present", "missing"],
    "open_ports": ["state", "service", "product", "version"],
    "related_assets": ["asset_type", "confidence", "source"],
    "email_security": ["spf", "spf_lookups", "dmarc", "dmarc_pct", "dkim_selectors",
                       "dkim_with_keys", "dnssec", "mx_count"],
}
_FINDING_FIELDS = ["severity", "classification", "confidence"]


def _empty_diff() -> dict[str, Any]:
    return {"added": [], "removed": [], "changed": [],
            "counts": {"added": 0, "removed": 0, "changed": 0}}


def _module_states(db: Session, scan_id: int) -> dict[str, str]:
    """Module name -> status for the modules the scan planned (missing = never ran)."""
    out: dict[str, str] = {}
    for m in db.scalars(select(ScanModule).where(ScanModule.scan_id == scan_id)).all():
        out[m.name] = m.status or ""
    return out


def _coverage_state(modules: tuple[str, ...], states: dict[str, str]) -> str:
    values = [states.get(m) for m in modules]
    if all(v == "completed" for v in values):
        return "completed"
    if any(v is None for v in values):
        return "not_collected"
    if len(values) == 1:
        return values[0] or "not_collected"
    return "incomplete"


def _state_label(state: str) -> str:
    return {
        "completed": "collected",
        "not_collected": "not collected by this scan",
        "not_run": "module not run",
        "failed": "module failed",
        "skipped": "module skipped",
        "cancelled": "module cancelled",
        "pending": "module not finished",
        "running": "module not finished",
        "incomplete": "some modules did not complete",
    }.get(state, state or "not collected")


def compare_scans(db: Session, base_id: int, other_id: int) -> dict[str, Any]:
    base = db.get(Scan, base_id)
    other = db.get(Scan, other_id)
    if base is None:
        raise CompareError("not_found", f"Scan {base_id} not found.", 404)
    if other is None:
        raise CompareError("not_found", f"Scan {other_id} not found.", 404)
    if base.client_id != other.client_id or base.project_id != other.project_id:
        raise CompareError("not_found", f"Scan {other_id} not found.", 404)
    if base.target_value.lower() != other.target_value.lower():
        raise CompareError("different_target",
                           f"Scans target different values ({base.target_value} vs {other.target_value}); "
                           "comparison requires the same target.", 422)
    if base.status != "completed" or other.status != "completed":
        raise CompareError("scan_not_completed", "Both scans must be completed before comparison.", 409)

    base_mods = _module_states(db, base_id)
    other_mods = _module_states(db, other_id)
    builders = {
        "subdomains": _subdomains, "dns_records": _dns, "ip_addresses": _ips, "asns": _asns,
        "technologies": _technologies, "cdn": _cdn, "waf": _waf,
        "security_headers": _security_headers, "tls_certificates": _tls,
        "http_headers": _http_headers, "open_ports": _ports, "related_assets": _related,
        "email_security": _email,
    }
    categories: dict[str, dict[str, Any]] = {}
    for name, mods in CATEGORY_MODULES.items():
        base_state = _coverage_state(mods, base_mods)
        other_state = _coverage_state(mods, other_mods)
        if base_state == "completed" and other_state == "completed":
            cat = diff_maps(builders[name](db, base_id), builders[name](db, other_id), _CATEGORY_FIELDS[name])
            cat["status"] = "compared"
            cat["coverage"] = {"base": base_state, "other": other_state, "modules": list(mods), "reason": None}
        else:
            cat = _empty_diff()
            cat["status"] = "not_comparable"
            reason = (f"Base scan: {_state_label(base_state)}; newer scan: {_state_label(other_state)}. "
                      "Missing data is not treated as added or removed.")
            cat["coverage"] = {"base": base_state, "other": other_state, "modules": list(mods),
                               "reason": reason}
        categories[name] = cat

    # Findings span modules: compare only modules that completed in BOTH scans so a
    # narrower profile never turns un-run module findings into false removals.
    base_completed = {m for m, st in base_mods.items() if st == "completed"}
    other_completed = {m for m, st in other_mods.items() if st == "completed"}
    common_modules = base_completed & other_completed
    if common_modules:
        findings_cat = diff_maps(_findings(db, base_id, common_modules),
                                 _findings(db, other_id, common_modules), _FINDING_FIELDS)
        findings_cat["status"] = "compared" if base_completed == other_completed else "partial"
        reason = None if base_completed == other_completed else (
            "Only modules completed in both scans are compared; findings from modules run by one scan only "
            "are not treated as added or removed.")
        findings_cat["coverage"] = {"base": "completed", "other": "completed",
                                    "modules": sorted(common_modules),
                                    "base_modules": sorted(base_completed),
                                    "other_modules": sorted(other_completed), "reason": reason}
    else:
        findings_cat = _empty_diff()
        findings_cat["status"] = "not_comparable"
        reason = ("No module completed in both scans; findings cannot be compared across different "
                  "profiles.")
        findings_cat["coverage"] = {"base": "not_collected", "other": "not_collected", "modules": [],
                                    "base_modules": sorted(base_completed),
                                    "other_modules": sorted(other_completed), "reason": reason}
    categories["findings"] = findings_cat

    # Expired certificates: only call one "newly expired" when the baseline TLS scan actually
    # observed the host as not-expired. A missing baseline row is never proof of new expiry.
    base_tls_ok = _coverage_state(CATEGORY_MODULES["tls_certificates"], base_mods) == "completed"
    other_tls_ok = _coverage_state(CATEGORY_MODULES["tls_certificates"], other_mods) == "completed"
    base_tls = _tls(db, base_id) if base_tls_ok else {}
    other_tls = _tls(db, other_id) if other_tls_ok else {}
    expired = []
    for host, cert in sorted(other_tls.items()):
        if cert["expired"]:
            prev = base_tls.get(host)
            newly_expired = bool(base_tls_ok and prev is not None and not prev.get("expired"))
            expired.append({"hostname": host, "valid_until": cert["valid_until"],
                            "newly_expired": newly_expired})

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
        "summary": {
            "totals": totals,
            "per_category": per_category,
            "not_comparable": sorted(n for n, c in categories.items() if c["status"] == "not_comparable"),
            "partial": sorted(n for n, c in categories.items() if c["status"] == "partial"),
        },
        "categories": categories,
        "expired_certificates": expired,
        "notes": [
            "Comparison covers stored rows of both scans; categories are only compared when the matching "
            "module completed in both scans. Missing data is never interpreted as a confirmed removal.",
            "“added” = present in the newer scan only, “removed” = present in the older scan only, "
            "“changed” = present in both with differing fields.",
            "DNS TTL and rotating answer changes are recorded as changed DNS records only; they are not "
            "security vulnerabilities.",
            "Newly expired certificates require the baseline TLS scan to have observed the same hostname "
            "as not expired.",
        ],
    }


def now_utc():
    from ..db.models import utcnow

    return utcnow()
