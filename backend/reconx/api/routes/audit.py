"""Audit log API (read-only)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.models import AuditLog
from ..deps import get_db
from ..serialize import iso

router = APIRouter(tags=["audit"])


@router.get("/audit")
def list_audit(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()
    return {
        "items": [
            {
                "id": r.id,
                "ts": iso(r.created_at),
                "actor": r.actor,
                "action": r.action,
                "object_type": r.object_type,
                "object_id": r.object_id,
                "detail": r.detail_json,
                "client": r.client,
            }
            for r in rows
        ]
    }
