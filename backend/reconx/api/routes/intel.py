"""Domain / DNS intelligence read APIs backing the Domain & DNS dashboard pages."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.models import (CdnDetection, DnsRecord, Domain, EmailSecurity, Evidence, IpAddress, OpenPort,
                         RelatedAsset, Scan, SecurityHeader, Subdomain, Technology, TlsCertificate,
                         WafDetection)
from ..deps import get_db
from ..serialize import (cdn_to_dict, email_to_dict, ip_to_dict, iso, open_port_to_dict,
                         related_asset_to_dict, security_header_to_dict, subdomain_to_dict,
                         technology_to_dict, tls_to_dict, waf_to_dict)

router = APIRouter(tags=["intel"])


def _not_found(message: str) -> None:
    raise HTTPException(status_code=404, detail={"code": "not_found", "message": message})


def _dns_analysis(db: Session, scan_id: int) -> dict | None:
    ev = db.scalar(
        select(Evidence)
        .where(Evidence.scan_id == scan_id, Evidence.kind == "dns_analysis")
        .order_by(Evidence.id.desc())
    )
    if ev is not None and isinstance(ev.payload_json, dict):
        return ev.payload_json
    return None


@router.get("/intel/domain")
def intel_domain(limit: int = Query(50, ge=1, le=200), target: str | None = Query(None, max_length=253),
                 db: Session = Depends(get_db)) -> dict:
    """Latest stored RDAP snapshot per domain (all real rows from the domains table)."""
    q = select(Domain).order_by(Domain.fetched_at.desc(), Domain.id.desc())
    if target:
        q = q.where(Domain.name == target.strip().lower())
    rows = db.scalars(q.limit(limit * 4)).all()
    items: list[dict] = []
    seen: set[str] = set()
    for d in rows:
        if d.name in seen:
            continue
        seen.add(d.name)
        scan = db.get(Scan, d.scan_id)
        items.append({
            "id": d.id,
            "scan_id": d.scan_id,
            "target": scan.target_value if scan else d.name,
            "name": d.name,
            "registrar": d.registrar,
            "registrar_iana_id": d.registrar_iana_id,
            "registrar_url": d.registrar_url,
            "created_date": d.created_date,
            "updated_date": d.updated_date,
            "expiration_date": d.expiration_date,
            "statuses": d.statuses_json or [],
            "nameservers": d.nameservers_json or [],
            "dnssec": d.dnssec,
            "redacted": bool(d.redacted),
            "source_url": d.rdap_source,
            "fetched_at": iso(d.fetched_at),
            "scan_created_at": iso(scan.created_at) if scan else None,
        })
        if len(items) >= limit:
            break
    return {"items": items}


@router.get("/intel/dns")
def intel_dns(limit: int = Query(50, ge=1, le=200), target: str | None = Query(None, max_length=253),
              db: Session = Depends(get_db)) -> dict:
    """Latest DNS snapshot per domain (summaries derived from dns_records + dns_analysis evidence)."""
    scan_ids = list(db.scalars(
        select(DnsRecord.scan_id).distinct().order_by(DnsRecord.scan_id.desc())
    ).all())
    items: list[dict] = []
    seen: set[str] = set()
    for scan_id in scan_ids:
        scan = db.get(Scan, scan_id)
        if scan is None or scan.target_value in seen:
            continue
        if target and scan.target_value != target.strip().lower():
            continue
        seen.add(scan.target_value)
        rows = db.scalars(select(DnsRecord).where(DnsRecord.scan_id == scan_id)).all()
        type_counts = Counter(r.record_type for r in rows)
        analysis = _dns_analysis(db, scan_id) or {}
        collected = [r.collected_at for r in rows if r.collected_at is not None]
        items.append({
            "scan_id": scan_id,
            "target": scan.target_value,
            "record_sets": len(rows),
            "records": sum(len(r.values_json or []) for r in rows),
            "types": dict(sorted(type_counts.items())),
            "nameservers": analysis.get("nameservers", []),
            "provider": analysis.get("provider"),
            "dns_status": analysis.get("dns_status"),
            "dnssec": analysis.get("dnssec"),
            "spf": analysis.get("spf"),
            "dmarc": analysis.get("dmarc"),
            "dkim": analysis.get("dkim", []),
            "collected_at": iso(max(collected)) if collected else None,
            "scan_created_at": iso(scan.created_at),
        })
        if len(items) >= limit:
            break
    return {"items": items}


@router.get("/intel/dns/{scan_id}")
def intel_dns_detail(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Normalized DNS records + analysis for one scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        _not_found(f"Scan {scan_id} not found.")
    rows = db.scalars(
        select(DnsRecord).where(DnsRecord.scan_id == scan_id)
        .order_by(DnsRecord.record_type, DnsRecord.name, DnsRecord.id)
    ).all()
    return {
        "scan_id": scan_id,
        "target": scan.target_value,
        "scan_created_at": iso(scan.created_at),
        "analysis": _dns_analysis(db, scan_id),
        "records": [
            {
                "id": r.id,
                "name": r.name,
                "record_type": r.record_type,
                "ttl": r.ttl,
                "values": r.values_json or [],
                "source": r.source,
                "collected_at": iso(r.collected_at),
            }
            for r in rows
        ],
    }


# --------------------------------------------------------------------------- Phase 3: subdomains / IP
def _sub_item(s: Subdomain, scan: Scan | None) -> dict:
    item = subdomain_to_dict(s)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/subdomains")
def intel_subdomains(limit: int = Query(500, ge=1, le=2000), target: str | None = Query(None, max_length=253),
                     scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest snapshot per hostname (or all rows of one scan) from the subdomains table."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(
            select(Subdomain).where(Subdomain.scan_id == scan_id).order_by(Subdomain.hostname)
        ).all()
        return {"items": [_sub_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(select(Subdomain.scan_id).distinct().order_by(Subdomain.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(Subdomain).where(Subdomain.scan_id == sid).order_by(Subdomain.hostname)).all()
        for r in rows:
            if r.hostname in seen:
                continue
            seen.add(r.hostname)
            items.append(_sub_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _ip_item(r: IpAddress, scan: Scan | None) -> dict:
    item = ip_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/ip")
def intel_ip(limit: int = Query(200, ge=1, le=1000), target: str | None = Query(None, max_length=253),
             scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest snapshot per IP address (or all rows of one scan)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id).order_by(IpAddress.id)).all()
        return {"items": [_ip_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(select(IpAddress.scan_id).distinct().order_by(IpAddress.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == sid).order_by(IpAddress.id)).all()
        for r in rows:
            if r.ip in seen:
                continue
            seen.add(r.ip)
            items.append(_ip_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


@router.get("/intel/ip/{scan_id}")
def intel_ip_scan(scan_id: int, db: Session = Depends(get_db)) -> dict:
    scan = db.get(Scan, scan_id)
    if scan is None:
        _not_found(f"Scan {scan_id} not found.")
    rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id).order_by(IpAddress.id)).all()
    return {"scan_id": scan_id, "target": scan.target_value,
            "scan_created_at": iso(scan.created_at),
            "items": [_ip_item(r, scan) for r in rows]}



# --------------------------------------------------------------------------- Phase 4: WAF / CDN / technology
def _waf_item(r: WafDetection, scan: Scan | None) -> dict:
    item = waf_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/waf")
def intel_waf(limit: int = Query(300, ge=1, le=1000), target: str | None = Query(None, max_length=253),
              scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest WAF evaluation per URL (all provider rows of the newest scan that saw the URL)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(WafDetection).where(WafDetection.scan_id == scan_id).order_by(WafDetection.id)).all()
        return {"items": [_waf_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[tuple[int, dict]] = []
    seen_urls: set[str] = set()
    scan_ids = list(db.scalars(select(WafDetection.scan_id).distinct().order_by(WafDetection.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(WafDetection).where(WafDetection.scan_id == sid).order_by(WafDetection.id)).all()
        for r in rows:
            if r.url in seen_urls:
                continue
            items.append((r.id, _waf_item(r, scan)))
            # only mark URL seen once all rows of this scan for it were collected
        scanned_urls = {r.url for r in rows}
        seen_urls.update(scanned_urls)
        if len(items) >= limit:
            break
    return {"items": [i for _, i in items[:limit]]}


def _cdn_item(r: CdnDetection, scan: Scan | None) -> dict:
    item = cdn_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/cdn")
def intel_cdn(limit: int = Query(500, ge=1, le=2000), target: str | None = Query(None, max_length=253),
              scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest CDN evaluation per hostname (or all rows of one scan)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(CdnDetection).where(CdnDetection.scan_id == scan_id).order_by(CdnDetection.hostname)).all()
        return {"items": [_cdn_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(select(CdnDetection.scan_id).distinct().order_by(CdnDetection.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(CdnDetection).where(CdnDetection.scan_id == sid).order_by(CdnDetection.hostname)).all()
        for r in rows:
            if r.hostname in seen:
                continue
            seen.add(r.hostname)
            items.append(_cdn_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _tech_item(r: Technology, scan: Scan | None) -> dict:
    item = technology_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/technology")
def intel_technology(limit: int = Query(1000, ge=1, le=5000), target: str | None = Query(None, max_length=253),
                     scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest detection per (url, technology name) or every row of one scan."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(Technology).where(Technology.scan_id == scan_id).order_by(Technology.id)).all()
        return {"items": [_tech_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[tuple[str, str]] = set()
    scan_ids = list(db.scalars(select(Technology.scan_id).distinct().order_by(Technology.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(Technology).where(Technology.scan_id == sid).order_by(Technology.id)).all()
        for r in rows:
            key = (r.url or "", r.name.lower())
            if key in seen:
                continue
            seen.add(key)
            items.append(_tech_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _security_header_item(r: SecurityHeader, scan: Scan | None) -> dict:
    item = security_header_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/security-headers")
def intel_security_headers(
    limit: int = Query(3000, ge=1, le=10000),
    target: str | None = Query(None, max_length=253),
    scan_id: int | None = Query(None, ge=1),
    db: Session = Depends(get_db),
) -> dict:
    """Latest assessment per (scheme, hostname, header) or every row of one scan."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(
            select(SecurityHeader).where(SecurityHeader.scan_id == scan_id)
            .order_by(SecurityHeader.hostname, SecurityHeader.scheme, SecurityHeader.id)
        ).all()
        return {"items": [_security_header_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    scan_ids = list(db.scalars(
        select(SecurityHeader.scan_id).distinct().order_by(SecurityHeader.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(
            select(SecurityHeader).where(SecurityHeader.scan_id == sid)
            .order_by(SecurityHeader.hostname, SecurityHeader.scheme, SecurityHeader.id)
        ).all()
        for r in rows:
            key = (scan.target_value, r.hostname.lower(), r.scheme, r.header_name)
            if key in seen:
                continue
            seen.add(key)
            items.append(_security_header_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _tls_item(r: TlsCertificate, scan: Scan | None) -> dict:
    item = tls_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/tls")
def intel_tls(limit: int = Query(200, ge=1, le=1000), target: str | None = Query(None, max_length=253),
              scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest TLS certificate per hostname (or all rows of one scan)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == scan_id)
                          .order_by(TlsCertificate.hostname)).all()
        return {"items": [_tls_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(select(TlsCertificate.scan_id).distinct().order_by(TlsCertificate.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == sid)
                          .order_by(TlsCertificate.hostname)).all()
        for r in rows:
            if r.hostname in seen:
                continue
            seen.add(r.hostname)
            items.append(_tls_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _email_item(r: EmailSecurity, scan: Scan | None) -> dict:
    item = email_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/email")
def intel_email(limit: int = Query(200, ge=1, le=1000), target: str | None = Query(None, max_length=253),
                scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest email security analysis per domain (or all rows of one scan)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(EmailSecurity).where(EmailSecurity.scan_id == scan_id)
                          .order_by(EmailSecurity.domain)).all()
        return {"items": [_email_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(select(EmailSecurity.scan_id).distinct().order_by(EmailSecurity.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(EmailSecurity).where(EmailSecurity.scan_id == sid)
                          .order_by(EmailSecurity.domain)).all()
        for r in rows:
            if r.domain in seen:
                continue
            seen.add(r.domain)
            items.append(_email_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _port_item(r: OpenPort, scan: Scan | None) -> dict:
    item = open_port_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/ports")
def intel_ports(limit: int = Query(1000, ge=1, le=5000), target: str | None = Query(None, max_length=253),
                scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest observation per (ip, port, protocol) (or all rows of one scan)."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(OpenPort).where(OpenPort.scan_id == scan_id)
                          .order_by(OpenPort.ip, OpenPort.port)).all()
        return {"items": [_port_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[tuple[str, str, int, str]] = set()
    scan_ids = list(db.scalars(select(OpenPort.scan_id).distinct().order_by(OpenPort.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(OpenPort).where(OpenPort.scan_id == sid)
                          .order_by(OpenPort.ip, OpenPort.port)).all()
        for r in rows:
            key = (scan.target_value, r.ip, r.port, r.protocol)
            if key in seen:
                continue
            seen.add(key)
            items.append(_port_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


def _related_item(r: RelatedAsset, scan: Scan | None) -> dict:
    item = related_asset_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/related")
def intel_related(limit: int = Query(500, ge=1, le=2000), target: str | None = Query(None, max_length=253),
                  scan_id: int | None = Query(None, ge=1), db: Session = Depends(get_db)) -> dict:
    """Latest related-asset rows per (asset, relationship) or every row of one scan."""
    if scan_id is not None:
        scan = db.get(Scan, scan_id)
        if scan is None:
            _not_found(f"Scan {scan_id} not found.")
        rows = db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == scan_id)
                          .order_by(RelatedAsset.asset)).all()
        return {"items": [_related_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}

    items: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    scan_ids = list(db.scalars(select(RelatedAsset.scan_id).distinct()
                               .order_by(RelatedAsset.scan_id.desc())).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == sid)
                          .order_by(RelatedAsset.asset)).all()
        for r in rows:
            key = (scan.target_value, r.asset.lower(), r.relationship_type or "")
            if key in seen:
                continue
            seen.add(key)
            items.append(_related_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}
