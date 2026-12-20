"""Domain / DNS intelligence read APIs backing the Domain & DNS dashboard pages."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.models import DnsRecord, Domain, Evidence, Scan
from ..deps import get_db
from ..serialize import iso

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
