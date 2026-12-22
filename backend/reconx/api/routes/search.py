"""Workspace-scoped search API (no global/tenant-crossing results)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import String, cast, or_, select
from sqlalchemy.orm import Session

from ...db.models import (
    DnsRecord,
    Domain,
    Evidence,
    Finding,
    IpAddress,
    Scan,
    Subdomain,
    Technology,
)
from ..deps import get_db, get_workspace
from ..serialize import iso

router = APIRouter(tags=["search"])


def _like(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/search")
def search_workspace(q: str = Query(..., min_length=1, max_length=120),
                     limit: int = Query(50, ge=1, le=200),
                     workspace=Depends(get_workspace), db: Session = Depends(get_db)) -> dict:
    query = q.strip()
    if not query:
        return {"items": []}
    pat = _like(query.lower())
    cid, pid = workspace.client_id, workspace.project_id
    per_kind = max(1, min(limit, 200))

    def base(model):
        return select(model).where(model.client_id == cid, model.project_id == pid)

    items: list[dict] = []

    for s in db.scalars(base(Scan).where(Scan.target_value.ilike(pat, escape="\\"))
                        .order_by(Scan.id.desc()).limit(per_kind)).all():
        items.append({"type": "scan", "id": s.id, "scan_id": s.id, "value": s.target_value,
                      "detail": f"scan #{s.id} · {s.profile} · {s.status}",
                      "created_at": iso(s.created_at)})
    for d in db.scalars(base(Domain).where(Domain.name.ilike(pat, escape="\\"))
                        .order_by(Domain.id.desc()).limit(per_kind)).all():
        items.append({"type": "domain", "id": d.id, "scan_id": d.scan_id, "value": d.name,
                      "detail": d.registrar, "created_at": iso(d.created_at)})
    for r in db.scalars(base(DnsRecord).where(or_(
                DnsRecord.name.ilike(pat, escape="\\"),
                cast(DnsRecord.values_json, String).ilike(pat, escape="\\")))
            .order_by(DnsRecord.id.desc()).limit(per_kind)).all():
        items.append({"type": "dns_record", "id": r.id, "scan_id": r.scan_id,
                      "value": f"{r.record_type} {r.name}", "detail": r.source,
                      "created_at": iso(r.created_at)})
    for h in db.scalars(base(Subdomain).where(Subdomain.hostname.ilike(pat, escape="\\"))
                        .order_by(Subdomain.id.desc()).limit(per_kind)).all():
        items.append({"type": "subdomain", "id": h.id, "scan_id": h.scan_id,
                      "value": h.hostname, "detail": h.dns_status,
                      "created_at": iso(h.created_at)})
    for ip in db.scalars(base(IpAddress).where(or_(
                IpAddress.ip.ilike(pat, escape="\\"),
                IpAddress.ptr.ilike(pat, escape="\\"),
                IpAddress.asn_org.ilike(pat, escape="\\")))
            .order_by(IpAddress.id.desc()).limit(per_kind)).all():
        items.append({"type": "ip", "id": ip.id, "scan_id": ip.scan_id, "value": ip.ip,
                      "detail": ip.asn_org or ip.ptr, "created_at": iso(ip.created_at)})
    for t in db.scalars(base(Technology).where(or_(
                Technology.name.ilike(pat, escape="\\"),
                Technology.version.ilike(pat, escape="\\")))
            .order_by(Technology.id.desc()).limit(per_kind)).all():
        items.append({"type": "technology", "id": t.id, "scan_id": t.scan_id,
                      "value": t.name, "detail": t.version or t.category,
                      "created_at": iso(t.created_at)})
    for f in db.scalars(base(Finding).where(or_(
                Finding.title.ilike(pat, escape="\\"),
                Finding.description.ilike(pat, escape="\\"),
                Finding.category.ilike(pat, escape="\\")))
            .order_by(Finding.id.desc()).limit(per_kind)).all():
        items.append({"type": "finding", "id": f.id, "scan_id": f.scan_id,
                      "value": f.title, "detail": f"{f.severity} · {f.classification}",
                      "created_at": iso(f.created_at)})
    for e in db.scalars(base(Evidence).where(or_(
                Evidence.note.ilike(pat, escape="\\"),
                Evidence.kind.ilike(pat, escape="\\"),
                Evidence.source.ilike(pat, escape="\\")))
            .order_by(Evidence.id.desc()).limit(per_kind)).all():
        items.append({"type": "evidence", "id": e.id, "scan_id": e.scan_id,
                      "value": e.kind, "detail": e.note or e.source,
                      "created_at": iso(e.created_at)})
    return {"items": items[:limit], "query": query, "client_id": cid, "project_id": pid}
