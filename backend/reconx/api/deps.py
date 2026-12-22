"""FastAPI dependencies: DB session, authenticated user, workspace RBAC."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..core.auth import (
    ROLE_SUPER_ADMIN,
    AuthError,
    AuthUser,
    CSRF_HEADER,
    SESSION_COOKIE,
    WORKSPACE_CLIENT_HEADER,
    WORKSPACE_PROJECT_HEADER,
    WorkspaceAccess,
    auth_user_from,
    effective_role_for_scan,
    lookup_session,
    record_access_denied,
    record_audit,
    require_role,
    resolve_workspace,
)
from ..db.models import Scan


def get_db(request: Request) -> Iterator[Session]:
    sf = request.app.state.session_factory
    db = sf()
    try:
        yield db
    finally:
        db.close()


def get_orchestrator(request: Request):
    return request.app.state.orchestrator


def peer_of(request: Request) -> str | None:
    return request.client.host if request.client else None


def _auth_http_error(exc: AuthError) -> HTTPException:
    return HTTPException(status_code=exc.status_code,
                         detail={"code": exc.code, "message": exc.message})


def get_auth(request: Request, db: Session = Depends(get_db)) -> AuthUser:
    """Resolve the current authenticated user from the server-side session cookie."""
    raw = request.cookies.get(SESSION_COOKIE)
    result = lookup_session(db, raw)
    if result is None:
        raise HTTPException(status_code=401, detail={
            "code": "authentication_required",
            "message": "Authentication is required.",
        })
    user, row = result
    return auth_user_from(user, row)


def workspace_headers(request: Request) -> tuple[str | None, str | None]:
    return request.headers.get(WORKSPACE_CLIENT_HEADER), request.headers.get(WORKSPACE_PROJECT_HEADER)


def get_workspace(
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthUser = Depends(get_auth),
) -> WorkspaceAccess:
    """Require a valid workspace selected by headers AND authorized by membership."""
    raw_c, raw_p = workspace_headers(request)
    if not raw_c or not raw_p:
        raise HTTPException(status_code=400, detail={
            "code": "workspace_required",
            "message": "X-Client-Id and X-Project-Id workspace headers are required.",
        })
    try:
        cid, pid = int(raw_c), int(raw_p)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail={
            "code": "workspace_required",
            "message": "Valid integer workspace headers are required.",
        }) from None
    try:
        return resolve_workspace(db, auth, cid, pid)
    except AuthError as exc:
        if exc.code == "not_found":
            record_access_denied(db, auth, "access.workspace_denied", "project", pid,
                                 attempted_client_id=cid, attempted_project_id=pid,
                                 peer=peer_of(request))
            db.commit()
        raise _auth_http_error(exc) from None


def get_optional_workspace(
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthUser = Depends(get_auth),
) -> WorkspaceAccess | None:
    """Resolve workspace when headers are supplied; None if they are absent."""
    raw_c, raw_p = workspace_headers(request)
    if not raw_c and not raw_p:
        return None
    if not raw_c or not raw_p:
        raise HTTPException(status_code=400, detail={
            "code": "workspace_required",
            "message": "Both X-Client-Id and X-Project-Id are required together.",
        })
    try:
        cid, pid = int(raw_c), int(raw_p)
        return resolve_workspace(db, auth, cid, pid)
    except (ValueError, AuthError) as exc:
        if isinstance(exc, AuthError):
            if exc.code == "not_found":
                try:
                    cid_i, pid_i = int(raw_c), int(raw_p)
                except ValueError:
                    cid_i, pid_i = None, None
                record_access_denied(db, auth, "access.workspace_denied", "project", pid_i,
                                     attempted_client_id=cid_i, attempted_project_id=pid_i,
                                     peer=peer_of(request))
                db.commit()
            raise _auth_http_error(exc) from None
        raise HTTPException(status_code=400, detail={
            "code": "workspace_required",
            "message": "Valid integer workspace headers are required.",
        }) from None


def get_superadmin(
    request: Request,
    db: Session = Depends(get_db),
    auth: AuthUser = Depends(get_auth),
) -> AuthUser:
    if not auth.is_super_admin:
        record_audit(db, "access.admin_denied", actor=auth.username, user_id=auth.id,
                     object_type="system", detail={"action": "super_admin_required"},
                     peer=peer_of(request), outcome="denied")
        db.commit()
        raise HTTPException(status_code=403, detail={
            "code": "forbidden", "message": "Super Admin permission is required.",
        })
    return auth


def require_workspace_role(access: WorkspaceAccess, allowed: set[str], *, db: Session,
                           action: str, object_type: str = "workspace",
                           object_id: int | None = None, request: Request | None = None) -> None:
    """Return 403 and audit a denied role check on an authorized workspace."""
    try:
        require_role(access, allowed, action)
    except AuthError as exc:
        record_audit(db, "access.permission_denied", actor=access.user.username,
                     user_id=access.user.id, object_type=object_type,
                     object_id=object_id if object_id is not None else access.project_id,
                     detail={"required_any": sorted(allowed), "action": action},
                     peer=peer_of(request) if request is not None else None,
                     client_id=access.client_id, project_id=access.project_id,
                     outcome="denied")
        db.commit()
        raise _auth_http_error(exc) from None


def authorize_scan(db: Session, auth: AuthUser, scan_id: int, *, action: str = "access",
                   peer: str | None = None, allowed_roles: set[str] | None = None,
                   request: Request | None = None) -> tuple[Scan, str]:
    """Resolve a scan and enforce database ownership + role.

    Cross-tenant/inaccessible scan IDs raise a non-disclosing 404 and are audited.
    Missing role on an accessible scan raises 403.
    """
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail={
            "code": "not_found", "message": f"Scan {scan_id} not found.",
        })
    role = effective_role_for_scan(db, auth, scan)
    if role is None:
        record_access_denied(db, auth, "access.scan_denied", "scan", scan.id,
                             attempted_client_id=scan.client_id,
                             attempted_project_id=scan.project_id, peer=peer)
        db.commit()
        raise HTTPException(status_code=404, detail={
            "code": "not_found", "message": f"Scan {scan_id} not found.",
        })
    if allowed_roles is not None and role != ROLE_SUPER_ADMIN and role not in allowed_roles:
        record_audit(db, "access.permission_denied", actor=auth.username, user_id=auth.id,
                     object_type="scan", object_id=scan.id,
                     detail={"required_any": sorted(allowed_roles), "action": action},
                     peer=peer, client_id=scan.client_id, project_id=scan.project_id,
                     outcome="denied")
        db.commit()
        raise HTTPException(status_code=403, detail={
            "code": "forbidden", "message": f"Your role is not permitted to {action}.",
        })
    return scan, role
