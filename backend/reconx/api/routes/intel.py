"""Tenant-scoped domain / DNS / intel read APIs backing the intelligence pages."""

from __future__ import annotations

from collections import Counter
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core.auth import record_access_denied
from ...db.models import (
    CdnDetection, DnsRecord, Domain, EmailSecurity, Evidence, IpAddress, OpenPort,
    RelatedAsset, Scan, SecurityHeader, Subdomain, Technology, TlsCertificate, WafDetection,
)
from ..deps import get_db, get_workspace, peer_of
from ..serialize import (
    cdn_to_dict, email_to_dict, ip_to_dict, iso, open_port_to_dict, related_asset_to_dict,
    security_header_to_dict, subdomain_to_dict, technology_to_dict, tls_to_dict, waf_to_dict,
)

router = APIRouter(tags=["intel"])


def _not_found(message: str) -> None:
    raise HTTPException(status_code=404, detail={"code": "not_found", "message": message})


def _tw(model, ws) -> tuple:
    return (model.client_id == ws.client_id, model.project_id == ws.project_id)


def _ws_scan(db: Session, ws, scan_id: int, request: Request) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or scan.client_id != ws.client_id or scan.project_id != ws.project_id:
        if scan is not None:
            record_access_denied(db, ws.user, "access.scan_denied", "scan", scan_id,
                                 attempted_client_id=scan.client_id,
                                 attempted_project_id=scan.project_id, peer=peer_of(request))
            db.commit()
        _not_found(f"Scan {scan_id} not found.")
    return scan


def _dns_analysis(db: Session, scan_id: int, ws) -> dict | None:
    ev = db.scalar(
        select(Evidence)
        .where(Evidence.scan_id == scan_id, *_tw(Evidence, ws), Evidence.kind == "dns_analysis")
        .order_by(Evidence.id.desc())
    )
    if ev is not None and isinstance(ev.payload_json, dict):
        return ev.payload_json
    return None


def _domain_item(d: Domain, scan: Scan | None) -> dict:
    return {
        "id": d.id, "scan_id": d.scan_id, "target": scan.target_value if scan else d.name,
        "name": d.name, "registrar": d.registrar, "registrar_iana_id": d.registrar_iana_id,
        "registrar_url": d.registrar_url, "created_date": d.created_date,
        "updated_date": d.updated_date, "expiration_date": d.expiration_date,
        "statuses": d.statuses_json or [], "nameservers": d.nameservers_json or [],
        "dnssec": d.dnssec, "redacted": bool(d.redacted), "source_url": d.rdap_source,
        "fetched_at": iso(d.fetched_at),
        "scan_created_at": iso(scan.created_at) if scan else None,
    }


@router.get("/intel/domain")
def intel_domain(limit: int = Query(50, ge=1, le=200), target: str | None = Query(None, max_length=253),
                 scan_id: int | None = Query(None, ge=1), request: Request = None,
                 workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    """Latest stored RDAP snapshot per domain, or all snapshots for one scan."""
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(
            select(Domain).where(Domain.scan_id == scan_id, *_tw(Domain, workspace))
            .order_by(Domain.fetched_at.desc(), Domain.id.desc())
        ).all()
        items: list[dict] = []
        seen: set[str] = set()
        for d in rows:
            if d.name in seen:
                continue
            seen.add(d.name)
            items.append(_domain_item(d, scan))
            if len(items) >= limit:
                break
        return {"items": items, "scan_id": scan_id, "target": scan.target_value}

    q = select(Domain).where(*_tw(Domain, workspace)).order_by(Domain.fetched_at.desc(), Domain.id.desc())
    if target:
        q = q.where(Domain.name == target.strip().lower())
    rows = db.scalars(q.limit(limit * 4)).all()
    items = []
    seen = set()
    for d in rows:
        if d.name in seen:
            continue
        seen.add(d.name)
        scan = db.get(Scan, d.scan_id)
        items.append(_domain_item(d, scan))
        if len(items) >= limit:
            break
    return {"items": items}


@router.get("/intel/dns")
def intel_dns(limit: int = Query(50, ge=1, le=200), target: str | None = Query(None, max_length=253),
              workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    """Latest DNS snapshot per target in the active workspace."""
    scan_ids = list(db.scalars(
        select(DnsRecord.scan_id).where(*_tw(DnsRecord, workspace)).distinct().order_by(DnsRecord.scan_id.desc())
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
        rows = db.scalars(select(DnsRecord).where(DnsRecord.scan_id == scan_id, *_tw(DnsRecord, workspace))).all()
        type_counts = Counter(r.record_type for r in rows)
        analysis = _dns_analysis(db, scan_id, workspace) or {}
        collected = [r.collected_at for r in rows if r.collected_at is not None]
        items.append({
            "scan_id": scan_id, "target": scan.target_value, "record_sets": len(rows),
            "records": sum(len(r.values_json or []) for r in rows),
            "types": dict(sorted(type_counts.items())), "nameservers": analysis.get("nameservers", []),
            "provider": analysis.get("provider"), "dns_status": analysis.get("dns_status"),
            "dnssec": analysis.get("dnssec"), "spf": analysis.get("spf"),
            "dmarc": analysis.get("dmarc"), "dkim": analysis.get("dkim", []),
            "collected_at": iso(max(collected)) if collected else None,
            "scan_created_at": iso(scan.created_at),
        })
        if len(items) >= limit:
            break
    return {"items": items}


@router.get("/intel/dns/{scan_id}")
def intel_dns_detail(scan_id: int, request: Request, workspace=Depends(get_workspace),
                     db: Session = Depends(get_db)) -> dict:
    scan = _ws_scan(db, workspace, scan_id, request)
    rows = db.scalars(
        select(DnsRecord).where(DnsRecord.scan_id == scan_id, *_tw(DnsRecord, workspace))
        .order_by(DnsRecord.record_type, DnsRecord.name, DnsRecord.id)
    ).all()
    return {
        "scan_id": scan_id, "target": scan.target_value,
        "scan_created_at": iso(scan.created_at),
        "analysis": _dns_analysis(db, scan_id, workspace),
        "records": [
            {"id": r.id, "name": r.name, "record_type": r.record_type, "ttl": r.ttl,
             "values": r.values_json or [], "source": r.source, "collected_at": iso(r.collected_at)}
            for r in rows
        ],
    }


def _sub_item(s: Subdomain, scan: Scan | None) -> dict:
    item = subdomain_to_dict(s)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/subdomains")
def intel_subdomains(limit: int = Query(500, ge=1, le=2000), target: str | None = Query(None, max_length=253),
                     scan_id: int | None = Query(None, ge=1), request: Request = None,
                     workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(
            select(Subdomain).where(Subdomain.scan_id == scan_id, *_tw(Subdomain, workspace))
            .order_by(Subdomain.hostname)
        ).all()
        return {"items": [_sub_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(
        select(Subdomain.scan_id).where(*_tw(Subdomain, workspace)).distinct().order_by(Subdomain.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(Subdomain).where(Subdomain.scan_id == sid, *_tw(Subdomain, workspace))
                          .order_by(Subdomain.hostname)).all()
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
             scan_id: int | None = Query(None, ge=1), request: Request = None,
             workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id, *_tw(IpAddress, workspace))
                          .order_by(IpAddress.id)).all()
        return {"items": [_ip_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(
        select(IpAddress.scan_id).where(*_tw(IpAddress, workspace)).distinct().order_by(IpAddress.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == sid, *_tw(IpAddress, workspace))
                          .order_by(IpAddress.id)).all()
        for r in rows:
            if r.ip in seen:
                continue
            seen.add(r.ip)
            items.append(_ip_item(r, scan))
            if len(items) >= limit:
                return {"items": items}
    return {"items": items}


@router.get("/intel/ip/{scan_id}")
def intel_ip_scan(scan_id: int, request: Request, workspace=Depends(get_workspace),
                  db: Session = Depends(get_db)) -> dict:
    scan = _ws_scan(db, workspace, scan_id, request)
    rows = db.scalars(select(IpAddress).where(IpAddress.scan_id == scan_id, *_tw(IpAddress, workspace))
                      .order_by(IpAddress.id)).all()
    return {"scan_id": scan_id, "target": scan.target_value, "scan_created_at": iso(scan.created_at),
            "items": [_ip_item(r, scan) for r in rows]}


def _waf_item(r: WafDetection, scan: Scan | None) -> dict:
    item = waf_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/waf")
def intel_waf(limit: int = Query(300, ge=1, le=1000), target: str | None = Query(None, max_length=253),
              scan_id: int | None = Query(None, ge=1), request: Request = None,
              workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(WafDetection).where(WafDetection.scan_id == scan_id, *_tw(WafDetection, workspace))
                          .order_by(WafDetection.id)).all()
        return {"items": [_waf_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen_urls: set[str] = set()
    scan_ids = list(db.scalars(
        select(WafDetection.scan_id).where(*_tw(WafDetection, workspace)).distinct()
        .order_by(WafDetection.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(WafDetection).where(WafDetection.scan_id == sid, *_tw(WafDetection, workspace))
                          .order_by(WafDetection.id)).all()
        for r in rows:
            if r.url in seen_urls:
                continue
            items.append(_waf_item(r, scan))
        seen_urls.update(r.url for r in rows)
        if len(items) >= limit:
            break
    return {"items": items[:limit]}


def _cdn_item(r: CdnDetection, scan: Scan | None) -> dict:
    item = cdn_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/cdn")
def intel_cdn(limit: int = Query(500, ge=1, le=2000), target: str | None = Query(None, max_length=253),
              scan_id: int | None = Query(None, ge=1), request: Request = None,
              workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(CdnDetection).where(CdnDetection.scan_id == scan_id, *_tw(CdnDetection, workspace))
                          .order_by(CdnDetection.hostname)).all()
        return {"items": [_cdn_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(
        select(CdnDetection.scan_id).where(*_tw(CdnDetection, workspace)).distinct()
        .order_by(CdnDetection.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(CdnDetection).where(CdnDetection.scan_id == sid, *_tw(CdnDetection, workspace))
                          .order_by(CdnDetection.hostname)).all()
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


CONFIDENCE_RANK_ORDER = {"confirmed": 2, "probable": 1}

# WhatWeb meta/security plugins may exist in historical rows; they are not technologies.
_NON_TECH_NAMES = {
    "hsts", "httponly", "x-ua-compatible", "x-xss-protection", "strict-transport-security",
    "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy",
    "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
}


def _group_technologies(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse one row per host into one row per technology name for display.

    The raw scan results keep one row per (url, technology) so evidence stays
    attributable; the intelligence view groups the same technology across hosts,
    keeps the strongest confidence/version, and lists every host/URL + evidence.
    """
    groups: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in items:
        name = str(item.get("name") or "").strip()
        if not name or name.lower() in _NON_TECH_NAMES:
            continue
        key = name.lower()
        url = str(item.get("url") or "")
        host = ""
        if url:
            try:
                host = urlparse(url).hostname or ""
            except ValueError:
                host = ""
        ev = item.get("evidence")
        ev = ev if isinstance(ev, dict) else {}
        src_list = [str(s) for s in (ev.get("sources") or []) if s]
        raw_items = ev.get("evidence")
        ev_items: list[Any] = raw_items if isinstance(raw_items, list) else []
        if not src_list and item.get("source"):
            src_list = str(item["source"]).split("+")
        g = groups.get(key)
        if g is None:
            g = dict(item)
            g["urls"] = [url] if url else []
            g["hosts"] = [host] if host else []
            g["sources"] = list(src_list)
            g["evidence"] = {"sources": list(src_list), "evidence": list(ev_items[:8])}
            groups[key] = g
            order.append(key)
            continue
        if url and url not in g["urls"]:
            g["urls"].append(url)
        if host and host not in g["hosts"]:
            g["hosts"].append(host)
        # Prefer confirmed over probable, and keep a version when either row has one.
        if CONFIDENCE_RANK_ORDER.get(item.get("confidence", ""), 0) > CONFIDENCE_RANK_ORDER.get(g.get("confidence", ""), 0):
            for field in ("confidence", "category", "name", "id", "scan_id", "url", "collected_at"):
                if item.get(field) not in (None, ""):
                    g[field] = item[field]
        if item.get("version") and not g.get("version"):
            g["version"] = item["version"]
        for s in src_list:
            if s not in g["sources"]:
                g["sources"].append(s)
        seen_ev = {repr(x) for x in g["evidence"]["evidence"]}
        for x in ev_items:
            rp = repr(x)
            if rp not in seen_ev and len(g["evidence"]["evidence"]) < 8:
                g["evidence"]["evidence"].append(x)
                seen_ev.add(rp)
    out: list[dict[str, Any]] = []
    for key in order:
        g = groups[key]
        g["source"] = "+".join(g["sources"]) if g["sources"] else g.get("source")
        g["evidence"] = {"sources": g["sources"], "evidence": g["evidence"]["evidence"]}
        g["url_count"] = len(g["urls"])
        g["host_count"] = len(g["hosts"])
        out.append(g)
    # confirmed first, then alphabetical; stable and easy to scan in the UI
    out.sort(key=lambda x: (-CONFIDENCE_RANK_ORDER.get(x.get("confidence", ""), 0), str(x.get("name", "")).lower()))
    return out


_INTEL_KIND_MODELS = {
    "domain": Domain, "ip": IpAddress, "subdomains": Subdomain, "dns": DnsRecord,
    "waf": WafDetection, "security-headers": SecurityHeader, "cdn": CdnDetection,
    "technology": Technology, "tls": TlsCertificate, "email": EmailSecurity,
    "related": RelatedAsset, "ports": OpenPort,
}


@router.get("/intel/scan-options/{kind}")
def intel_scan_options(kind: str, request: Request = None, workspace=Depends(get_workspace),
                       db: Session = Depends(get_db)) -> dict:
    """Row counts for every scan in this workspace that has data for an intel tab.

    Used by the shared Target scan selector so counts reflect the complete scan
    (not just the rows that survived the latest-per-host view) and older scans
    with overridden rows stay selectable.
    """
    model = _INTEL_KIND_MODELS.get(kind)
    if model is None:
        _not_found("Unknown intelligence kind")
    time_col = getattr(model, "collected_at", None) or getattr(model, "created_at", None)
    stmt = select(model.scan_id, func.count(model.id))
    if time_col is not None:
        stmt = stmt.add_columns(func.max(time_col))
    stmt = stmt.where(*_tw(model, workspace)).group_by(model.scan_id)
    rows = db.execute(stmt).all()
    items: list[dict[str, Any]] = []
    for row in rows:
        sid, count = row[0], row[1]
        collected = row[2] if len(row) > 2 else None
        scan = db.get(Scan, int(sid))
        if scan is None or scan.client_id != workspace.client_id or scan.project_id != workspace.project_id:
            continue
        items.append({
            "scan_id": int(sid),
            "target": scan.target_value,
            "count": int(count),
            "scan_created_at": iso(scan.created_at),
            "collected_at": iso(collected) if collected else None,
        })
    items.sort(key=lambda x: (x["scan_created_at"] or "", x["scan_id"]), reverse=True)
    return {"items": items}


@router.get("/intel/technology")
def intel_technology(limit: int = Query(1000, ge=1, le=5000), target: str | None = Query(None, max_length=253),
                     scan_id: int | None = Query(None, ge=1), group: bool = Query(False),
                     request: Request = None,
                     workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(Technology).where(Technology.scan_id == scan_id, *_tw(Technology, workspace))
                          .order_by(Technology.id)).all()
        items = [_tech_item(r, scan) for r in rows]
        if group:
            items = _group_technologies(items)
        return {"items": items[:limit], "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[tuple[str, str]] = set()
    scan_ids = list(db.scalars(
        select(Technology.scan_id).where(*_tw(Technology, workspace)).distinct()
        .order_by(Technology.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(Technology).where(Technology.scan_id == sid, *_tw(Technology, workspace))
                          .order_by(Technology.id)).all()
        for r in rows:
            key = (r.url or "", r.name.lower())
            if key in seen:
                continue
            seen.add(key)
            items.append(_tech_item(r, scan))
            if not group and len(items) >= limit:
                return {"items": items}
    if group:
        items = _group_technologies(items)
    return {"items": items[:limit]}


def _security_header_item(r: SecurityHeader, scan: Scan | None) -> dict:
    item = security_header_to_dict(r)
    item["target"] = scan.target_value if scan else None
    item["scan_created_at"] = iso(scan.created_at) if scan else None
    return item


@router.get("/intel/security-headers")
def intel_security_headers(
    limit: int = Query(3000, ge=1, le=10000), target: str | None = Query(None, max_length=253),
    scan_id: int | None = Query(None, ge=1), request: Request = None,
    workspace=Depends(get_workspace), db: Session = Depends(get_db),
) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(
            select(SecurityHeader).where(SecurityHeader.scan_id == scan_id, *_tw(SecurityHeader, workspace))
            .order_by(SecurityHeader.hostname, SecurityHeader.scheme, SecurityHeader.id)
        ).all()
        return {"items": [_security_header_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[tuple[str, str, str, str]] = set()
    scan_ids = list(db.scalars(
        select(SecurityHeader.scan_id).where(*_tw(SecurityHeader, workspace)).distinct()
        .order_by(SecurityHeader.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(
            select(SecurityHeader).where(SecurityHeader.scan_id == sid, *_tw(SecurityHeader, workspace))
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
              scan_id: int | None = Query(None, ge=1), request: Request = None,
              workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == scan_id, *_tw(TlsCertificate, workspace))
                          .order_by(TlsCertificate.hostname)).all()
        return {"items": [_tls_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(
        select(TlsCertificate.scan_id).where(*_tw(TlsCertificate, workspace)).distinct()
        .order_by(TlsCertificate.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(TlsCertificate).where(TlsCertificate.scan_id == sid, *_tw(TlsCertificate, workspace))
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
                scan_id: int | None = Query(None, ge=1), request: Request = None,
                workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(EmailSecurity).where(EmailSecurity.scan_id == scan_id, *_tw(EmailSecurity, workspace))
                          .order_by(EmailSecurity.domain)).all()
        return {"items": [_email_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[str] = set()
    scan_ids = list(db.scalars(
        select(EmailSecurity.scan_id).where(*_tw(EmailSecurity, workspace)).distinct()
        .order_by(EmailSecurity.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(EmailSecurity).where(EmailSecurity.scan_id == sid, *_tw(EmailSecurity, workspace))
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
                scan_id: int | None = Query(None, ge=1), request: Request = None,
                workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(OpenPort).where(OpenPort.scan_id == scan_id, *_tw(OpenPort, workspace))
                          .order_by(OpenPort.ip, OpenPort.port)).all()
        return {"items": [_port_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[tuple[str, str, int, str]] = set()
    scan_ids = list(db.scalars(
        select(OpenPort.scan_id).where(*_tw(OpenPort, workspace)).distinct().order_by(OpenPort.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(OpenPort).where(OpenPort.scan_id == sid, *_tw(OpenPort, workspace))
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
                  scan_id: int | None = Query(None, ge=1), request: Request = None,
                  workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    if scan_id is not None:
        scan = _ws_scan(db, workspace, scan_id, request)
        rows = db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == scan_id, *_tw(RelatedAsset, workspace))
                          .order_by(RelatedAsset.asset)).all()
        return {"items": [_related_item(r, scan) for r in rows[:limit]],
                "scan_id": scan_id, "target": scan.target_value}
    items: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    scan_ids = list(db.scalars(
        select(RelatedAsset.scan_id).where(*_tw(RelatedAsset, workspace)).distinct()
        .order_by(RelatedAsset.scan_id.desc())
    ).all())
    want = target.strip().lower() if target else None
    for sid in scan_ids:
        scan = db.get(Scan, sid)
        if scan is None or (want and scan.target_value != want):
            continue
        rows = db.scalars(select(RelatedAsset).where(RelatedAsset.scan_id == sid, *_tw(RelatedAsset, workspace))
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
