"""Audit log API (tenant-scoped for non-Super-Admins)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from ...db.models import AuditLog
from ..deps import get_auth, get_db, get_optional_workspace
from ..serialize import iso

router = APIRouter(tags=["audit"])


@router.get("/audit")
def list_audit(limit: int = Query(50, ge=1, le=500), auth=Depends(get_auth),
               workspace=Depends(get_optional_workspace), db: Session = Depends(get_db)) -> dict:
    q = select(AuditLog)
    if auth.is_super_admin:
        # Global visibility is restricted to Super Admin. When a workspace is
        # selected, the query narrows to that tenant; events with NULL tenant
        # columns remain visible in the unfiltered super-admin view.
        if workspace is not None:
            q = q.where(or_(
                and_(AuditLog.client_id == workspace.client_id,
                     AuditLog.project_id == workspace.project_id),
                and_(AuditLog.client_id == workspace.client_id,
                     AuditLog.project_id.is_(None)),
                AuditLog.client_id.is_(None),
            ))
    else:
        if workspace is None:
            raise HTTPException(status_code=400, detail={
                "code": "workspace_required",
                "message": "X-Client-Id and X-Project-Id workspace headers are required.",
            })
        q = q.where(AuditLog.client_id == workspace.client_id,
                    AuditLog.project_id == workspace.project_id)
    rows = db.scalars(q.order_by(AuditLog.id.desc()).limit(limit)).all()
    return {
        "items": [
            {
                "id": r.id, "ts": iso(r.created_at), "actor": r.actor,
                "action": r.action, "object_type": r.object_type, "object_id": r.object_id,
                "detail": r.detail_json, "client": r.client,
                "user_id": r.user_id, "client_id": r.client_id, "project_id": r.project_id,
                "outcome": r.outcome,
            }
            for r in rows
        ]
    }
