"""Audit logging helper."""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..db.models import AuditLog


def audit(db: Session, action: str, *, actor: str = "system", object_type: str | None = None,
          object_id: str | int | None = None, detail: dict | None = None,
          client: str | None = None) -> None:
    """Append an audit row (caller commits)."""
    db.add(AuditLog(
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=None if object_id is None else str(object_id),
        detail_json=detail,
        client=client,
    ))
