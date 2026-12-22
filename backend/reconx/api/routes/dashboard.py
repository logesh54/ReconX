"""Dashboard aggregate statistics - every number comes from stored scan data in the active workspace."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ... import PHASE, __version__
from ...db.models import (
    CdnDetection,
    DnsRecord,
    Domain,
    EmailSecurity,
    Finding,
    IpAddress,
    OpenPort,
    RelatedAsset,
    Scan,
    ScanModule,
    Subdomain,
    Technology,
    TlsCertificate,
    WafDetection,
)
from ..deps import get_db, get_workspace
from ..serialize import iso

router = APIRouter(tags=["dashboard"])


def _tenant_where(model, ws) -> tuple:
    return (model.client_id == ws.client_id, model.project_id == ws.project_id)


def _count_distinct(db: Session, col, *where) -> int:
    q = select(func.count(func.distinct(col)))
    for w in where:
        q = q.where(w)
    return int(db.scalar(q) or 0)


def _recent_scans(db: Session, ws, limit: int = 8) -> list[dict]:
    scans = db.scalars(
        select(Scan).where(*_tenant_where(Scan, ws)).order_by(Scan.id.desc()).limit(limit)
    ).all()
    out = []
    for s in scans:
        mods = db.scalars(select(ScanModule).where(
            ScanModule.scan_id == s.id, *_tenant_where(ScanModule, ws)
        )).all()
        done = sum(1 for m in mods if m.status in ("completed", "failed", "skipped", "cancelled"))
        failed = sum(1 for m in mods if m.status == "failed")
        out.append({
            "id": s.id,
            "target": s.target_value,
            "target_kind": s.target_kind,
            "profile": s.profile,
            "mode": s.mode,
            "status": s.status,
            "created_at": iso(s.created_at),
            "finished_at": iso(s.finished_at),
            "modules_total": len(mods),
            "modules_done": done,
            "modules_failed": failed,
            "progress_percent": 0 if not mods else int(round(done * 100 / len(mods))),
        })
    return out


def _activity(db: Session, ws, days: int = 14) -> list[dict]:
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    buckets = {start + timedelta(days=i): {"date": (start + timedelta(days=i)).isoformat(),
                                           "scans": 0, "completed": 0} for i in range(days)}
    since = datetime.combine(start, datetime.min.time(), tzinfo=timezone.utc)
    rows = db.scalars(select(Scan).where(Scan.created_at >= since, *_tenant_where(Scan, ws))).all()
    for s in rows:
        dt = s.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        day = dt.astimezone(timezone.utc).date()
        if day in buckets:
            buckets[day]["scans"] += 1
            if s.status == "completed":
                buckets[day]["completed"] += 1
    return list(buckets.values())


@router.get("/dashboard")
def dashboard(workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    recent = _recent_scans(db, workspace, limit=8)
    latest_subdomains = db.scalars(
        select(Subdomain).where(*_tenant_where(Subdomain, workspace))
        .order_by(Subdomain.id.desc()).limit(8)
    ).all()
    latest_ips = db.scalars(
        select(IpAddress).where(*_tenant_where(IpAddress, workspace))
        .order_by(IpAddress.id.desc()).limit(8)
    ).all()
    latest_domains: list[dict] = []
    seen_domains: set[str] = set()
    for d in db.scalars(
        select(Domain).where(*_tenant_where(Domain, workspace)).order_by(Domain.id.desc()).limit(40)
    ).all():
        if d.name in seen_domains:
            continue
        seen_domains.add(d.name)
        latest_domains.append({
            "name": d.name, "registrar": d.registrar,
            "expiration_date": d.expiration_date, "scan_id": d.scan_id,
            "fetched_at": iso(d.fetched_at),
        })
        if len(latest_domains) >= 6:
            break

    tw = _tenant_where(Scan, workspace)
    return {
        "version": __version__,
        "phase": PHASE,
        "client_id": workspace.client_id,
        "project_id": workspace.project_id,
        "stats": {
            "total_scans": int(db.scalar(select(func.count(Scan.id)).where(*tw)) or 0),
            "scans_running": int(db.scalar(
                select(func.count(Scan.id)).where(*tw, Scan.status.in_(("queued", "running")))
            ) or 0),
            "domains_analyzed": _count_distinct(
                db, Scan.target_value, *tw, Scan.target_kind == "domain"
            ),
            "ip_addresses": _count_distinct(db, IpAddress.ip, *_tenant_where(IpAddress, workspace)),
            "subdomains": _count_distinct(db, Subdomain.hostname, *_tenant_where(Subdomain, workspace)),
            "live_hosts": _count_distinct(
                db, Subdomain.hostname, *_tenant_where(Subdomain, workspace),
                Subdomain.dns_status == "resolved"
            ),
            "waf_providers": _count_distinct(
                db, WafDetection.provider, *_tenant_where(WafDetection, workspace),
                WafDetection.detected.is_(True), WafDetection.provider.is_not(None),
            ),
            "cdn_providers": _count_distinct(
                db, CdnDetection.provider, *_tenant_where(CdnDetection, workspace),
                CdnDetection.detected.is_(True), CdnDetection.provider.is_not(None),
            ),
            "technologies": _count_distinct(db, Technology.name, *_tenant_where(Technology, workspace)),
            "tls_hosts": _count_distinct(db, TlsCertificate.hostname, *_tenant_where(TlsCertificate, workspace)),
            "email_domains": _count_distinct(db, EmailSecurity.domain, *_tenant_where(EmailSecurity, workspace)),
            "email_dmarc_missing": sum(
                1 for r in db.scalars(select(EmailSecurity).where(*_tenant_where(EmailSecurity, workspace))).all()
                if not r.dmarc_json
            ),
            "open_ports": int(db.scalar(
                select(func.count(OpenPort.id)).where(*_tenant_where(OpenPort, workspace))
            ) or 0),
            "related_assets": _count_distinct(db, RelatedAsset.asset, *_tenant_where(RelatedAsset, workspace)),
            "findings": int(db.scalar(
                select(func.count(Finding.id)).where(*_tenant_where(Finding, workspace))
            ) or 0),
            "dns_records": int(db.scalar(
                select(func.count(DnsRecord.id)).where(*_tenant_where(DnsRecord, workspace))
            ) or 0),
        },
        "recent_scans": recent,
        "latest_domains": latest_domains,
        "latest_subdomains": [
            {"hostname": s.hostname, "dns_status": s.dns_status, "scan_id": s.scan_id,
             "last_seen_at": iso(s.last_seen_at or s.created_at)}
            for s in latest_subdomains
        ],
        "latest_ip_addresses": [
            {"ip": i.ip, "asn": i.asn, "asn_org": i.asn_org, "country": i.country,
             "scan_id": i.scan_id, "collected_at": iso(i.collected_at or i.created_at)}
            for i in latest_ips
        ],
        "activity": _activity(db, workspace, days=14),
    }
