"""Audit logging helper (tenant-aware)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .auth import record_audit


def audit(db: Session, action: str, *, actor: str = "system", object_type: str | None = None,
          object_id: str | int | None = None, detail: dict | None = None,
          client: str | None = None, user_id: int | None = None,
          client_id: int | None = None, project_id: int | None = None,
          outcome: str = "success") -> None:
    """Append an audit row (caller commits). `client` is the legacy peer string."""
    record_audit(
        db, action, actor=actor, user_id=user_id, object_type=object_type,
        object_id=object_id, detail=detail, peer=client,
        client_id=client_id, project_id=project_id, outcome=outcome,
    )
