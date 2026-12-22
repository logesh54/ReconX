"""Tenant ownership enforcement for ORM writes.

The database composite foreign keys are the final integrity boundary. This
flush-time guard ensures every ORM write carries the owning client/project and
that child rows inherit ownership from their immutable scan row. Background
workers use the same guard even though they never receive request headers.
"""

from __future__ import annotations

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .models import (
    Export,
    ProjectMembership,
    Scan,
    ScanComparison,
    TENANT_MODELS,
    Target,
)

_TENANT_MODEL_SET = tuple(TENANT_MODELS)
_NO_SCAN_EXPLICIT = (Target, ProjectMembership, Export, ScanComparison)


class TenantIntegrityError(RuntimeError):
    """Raised when an ORM write violates non-null or immutable tenant ownership."""


def _scan_owner(session: Session, scan_id: int) -> tuple[int, int] | None:
    cache = session.info.setdefault("_tenant_scan_owner_cache", {})
    if scan_id in cache:
        return cache[scan_id]
    scan = session.get(Scan, scan_id)
    if scan is None:
        return None
    val = (scan.client_id, scan.project_id)
    cache[scan_id] = val
    return val


@event.listens_for(Session, "before_flush")
def _enforce_tenant_ownership(session: Session, flush_context, instances) -> None:  # noqa: ARG001
    # Existing rows: ownership is immutable outside a controlled migration.
    for obj in list(session.dirty):
        if isinstance(obj, _TENANT_MODEL_SET):
            state = inspect(obj)
            for field in ("client_id", "project_id"):
                if field in state.committed_state and getattr(obj, field) != state.committed_state[field]:
                    raise TenantIntegrityError(f"{type(obj).__name__}.{field} is immutable after insert")

    # New rows: inherit from the owning scan or require explicit ownership.
    for obj in list(session.new):
        if not isinstance(obj, _TENANT_MODEL_SET):
            continue
        if isinstance(obj, Scan):
            if not obj.client_id or not obj.project_id:
                raise TenantIntegrityError("Scan requires explicit client_id and project_id")
            if not getattr(obj, "created_by_user_id", None):
                raise TenantIntegrityError("Scan requires an initiating user")
            continue
        if isinstance(obj, _NO_SCAN_EXPLICIT):
            if not getattr(obj, "client_id", None) or not getattr(obj, "project_id", None):
                raise TenantIntegrityError(f"{type(obj).__name__} requires explicit client_id and project_id")
            continue
        scan_id = getattr(obj, "scan_id", None)
        if scan_id is None:
            if not getattr(obj, "client_id", None) or not getattr(obj, "project_id", None):
                raise TenantIntegrityError(f"{type(obj).__name__} requires client_id and project_id")
            continue
        with session.no_autoflush:
            owner = _scan_owner(session, int(scan_id))
        if owner is None:
            raise TenantIntegrityError(f"{type(obj).__name__} references missing scan {scan_id}")
        cid, pid = owner
        explicit_c = getattr(obj, "client_id", None)
        explicit_p = getattr(obj, "project_id", None)
        if explicit_c is not None and explicit_c != cid:
            raise TenantIntegrityError(f"{type(obj).__name__} client_id does not match scan owner")
        if explicit_p is not None and explicit_p != pid:
            raise TenantIntegrityError(f"{type(obj).__name__} project_id does not match scan owner")
        obj.client_id = cid
        obj.project_id = pid
