"""Client, project, user and membership administration (RBAC-enforced)."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core.auth import (
    ADMIN_ROLES,
    ROLE_CLIENT_ADMIN,
    ROLE_LABELS,
    ROLE_SUPER_ADMIN,
    AuthError,
    PasswordPolicyError,
    accessible_workspaces,
    audit_session_revocation,
    best_effort_audit,
    create_user,
    record_access_denied,
    record_audit,
    revoke_all_user_sessions,
    validate_password,
)
from ...core.storage import ensure_client_storage
from ...db.models import Client, ClientMembership, Project, ProjectMembership, User, utcnow
from ..deps import get_auth, get_db, get_superadmin, peer_of
from ..schemas import (
    ClientCreate,
    ClientMembershipCreate,
    ProjectCreate,
    ProjectMembershipCreate,
    UserCreate,
    UserSuperAdminUpdate,
)
from ..serialize import iso

router = APIRouter(prefix="/admin", tags=["admin"])

_SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")


def _fail(status: int, code: str, message: str) -> None:
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _validate_slug(slug: str, what: str) -> str:
    s = (slug or "").strip().lower()
    if not _SLUG.fullmatch(s):
        _fail(422, "invalid_slug", f"{what} slug must be 2-64 lowercase letters, digits or '-'.")
    return s


def _validate_name(name: str, what: str) -> str:
    n = (name or "").strip()
    if not n or len(n) > 160:
        _fail(422, "invalid_name", f"{what} name must be 1-160 characters.")
    return n


def _user_dict(u: User) -> dict:
    return {
        "id": u.id, "username": u.username, "display_name": u.display_name,
        "is_super_admin": bool(u.is_super_admin), "is_active": bool(u.is_active),
        "is_system": bool(u.is_system), "last_login_at": iso(u.last_login_at),
        "created_at": iso(u.created_at),
    }


def _client_dict(c: Client) -> dict:
    return {"id": c.id, "name": c.name, "slug": c.slug, "description": c.description,
            "is_legacy": bool(c.is_legacy), "created_at": iso(c.created_at)}


def _project_dict(p: Project) -> dict:
    return {"id": p.id, "client_id": p.client_id, "name": p.name, "slug": p.slug,
            "description": p.description, "is_legacy": bool(p.is_legacy),
            "created_at": iso(p.created_at)}


def _require_own_client_admin_or_super(db: Session, auth, client_id: int, request: Request,
                                       action: str) -> Client:
    client = db.get(Client, client_id)
    if client is None:
        _fail(404, "not_found", f"Client {client_id} not found.")
    if auth.is_super_admin:
        return client
    membership = db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == auth.id, ClientMembership.client_id == client_id
    ))
    if membership is None:
        record_access_denied(db, auth, "access.admin_denied", "client", client_id,
                             attempted_client_id=client_id, peer=peer_of(request))
        db.commit()
        _fail(404, "not_found", f"Client {client_id} not found.")
    if membership.role != ROLE_CLIENT_ADMIN:
        record_audit(db, "access.permission_denied", actor=auth.username, user_id=auth.id,
                     object_type="client", object_id=client_id,
                     detail={"action": action, "required_any": ["client_admin", "super_admin"]},
                     peer=peer_of(request), client_id=client_id, project_id=None,
                     outcome="denied")
        db.commit()
        _fail(403, "forbidden", f"Your role is not permitted to {action}.")
    return client


def _require_project_admin(db: Session, auth, project_id: int, request: Request,
                           action: str) -> Project:
    project = db.get(Project, project_id)
    if project is None:
        _fail(404, "not_found", f"Project {project_id} not found.")
    if auth.is_super_admin:
        return project
    membership = db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == auth.id, ClientMembership.client_id == project.client_id
    ))
    if membership is None:
        record_access_denied(db, auth, "access.admin_denied", "project", project_id,
                             attempted_client_id=project.client_id,
                             attempted_project_id=project_id, peer=peer_of(request))
        db.commit()
        _fail(404, "not_found", f"Project {project_id} not found.")
    if membership.role != ROLE_CLIENT_ADMIN:
        record_audit(db, "access.permission_denied", actor=auth.username, user_id=auth.id,
                     object_type="project", object_id=project_id,
                     detail={"action": action, "required_any": ["client_admin", "super_admin"]},
                     peer=peer_of(request), client_id=project.client_id,
                     project_id=project.id, outcome="denied")
        db.commit()
        _fail(403, "forbidden", f"Your role is not permitted to {action}.")
    return project


# --------------------------------------------------------------------------- accessible lists
@router.get("/clients")
def list_clients(auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    # Same membership-derived list as /auth/me, with admin fields for authorized roles.
    workspaces = accessible_workspaces(db, db.get(User, auth.id))["clients"]
    return {"items": workspaces}


@router.post("/clients", status_code=201)
def create_client(payload: ClientCreate, request: Request,
                  auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    name = _validate_name(payload.name, "Client")
    slug = _validate_slug(payload.slug, "Client")
    if db.scalar(select(Client).where(Client.slug == slug)) is not None:
        _fail(409, "slug_exists", "A client with that slug already exists.")
    c = Client(name=name, slug=slug, description=payload.description,
               created_by_user_id=auth.id)
    db.add(c)
    db.flush()
    ensure_client_storage(c.id, name=c.name, slug=c.slug)
    record_audit(db, "client.create", actor=auth.username, user_id=auth.id,
                 object_type="client", object_id=c.id, detail={"name": c.name, "slug": c.slug},
                 peer=peer_of(request), client_id=c.id)
    db.commit()
    return _client_dict(c)


@router.get("/clients/{client_id}/projects")
def list_client_projects(client_id: int, auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    client = db.get(Client, client_id)
    if client is None:
        _fail(404, "not_found", "Client not found.")
    if auth.is_super_admin:
        projects = db.scalars(select(Project).where(Project.client_id == client_id).order_by(Project.id)).all()
    else:
        membership = db.scalar(select(ClientMembership).where(
            ClientMembership.user_id == auth.id, ClientMembership.client_id == client_id
        ))
        if membership is None:
            _fail(404, "not_found", "Client not found.")
        if membership.role == ROLE_CLIENT_ADMIN:
            projects = db.scalars(select(Project).where(Project.client_id == client_id).order_by(Project.id)).all()
        else:
            projects = db.scalars(
                select(Project).join(ProjectMembership, ProjectMembership.project_id == Project.id)
                .where(Project.client_id == client_id, ProjectMembership.user_id == auth.id,
                       ProjectMembership.client_id == client_id).order_by(Project.id)
            ).all()
    return {"items": [_project_dict(p) for p in projects]}


@router.post("/clients/{client_id}/projects", status_code=201)
def create_project(client_id: int, payload: ProjectCreate, request: Request,
                   auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    client = _require_own_client_admin_or_super(db, auth, client_id, request, "manage client projects")
    name = _validate_name(payload.name, "Project")
    slug = _validate_slug(payload.slug, "Project")
    if db.scalar(select(Project).where(Project.client_id == client_id, Project.slug == slug)) is not None:
        _fail(409, "slug_exists", "A project with that slug already exists for this client.")
    project = Project(client_id=client.id, name=name, slug=slug, description=payload.description,
                      created_by_user_id=auth.id)
    db.add(project)
    db.flush()
    record_audit(db, "project.create", actor=auth.username, user_id=auth.id,
                 object_type="project", object_id=project.id,
                 detail={"client_id": client_id, "name": name, "slug": slug},
                 peer=peer_of(request), client_id=client_id, project_id=project.id)
    db.commit()
    return _project_dict(project)


# --------------------------------------------------------------------------- users
@router.get("/users")
def list_users(auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    rows = db.scalars(select(User).order_by(User.id)).all()
    return {"items": [_user_dict(u) for u in rows]}


@router.post("/users", status_code=201)
def create_user_route(payload: UserCreate, request: Request,
                      auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    try:
        validate_password(payload.password, username=payload.username)
        user = create_user(db, username=payload.username, password=payload.password,
                           display_name=payload.display_name,
                           is_super_admin=payload.is_super_admin)
    except PasswordPolicyError as exc:
        _fail(422, "weak_password", str(exc))
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code,
                            detail={"code": exc.code, "message": exc.message}) from None
    record_audit(db, "user.create", actor=auth.username, user_id=auth.id,
                 object_type="user", object_id=user.id,
                 detail={"username": user.username, "is_super_admin": user.is_super_admin},
                 peer=peer_of(request))
    db.commit()
    return _user_dict(user)


@router.post("/users/{user_id}/disable")
def disable_user(user_id: int, request: Request,
                 auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        _fail(404, "not_found", "User not found.")
    if user.is_system:
        _fail(400, "system_user", "System users cannot be modified.")
    if user.is_super_admin and user.is_active:
        active_super = int(db.scalar(select(func.count(User.id)).where(
            User.is_super_admin.is_(True), User.is_active.is_(True), User.is_system.is_(False)
        )) or 0)
        if active_super <= 1:
            _fail(409, "last_super_admin", "Cannot disable the last active Super Admin.")
    if user.is_active:
        user.is_active = False
        revoked = revoke_all_user_sessions(db, user.id, "account_disabled")
        db.commit()  # persist disablement + revocation before best-effort audit
        best_effort_audit(db, "user.disable", actor=auth.username, user_id=auth.id,
                          object_type="user", object_id=user.id,
                          detail={"username": user.username, "sessions_revoked": revoked},
                          peer=peer_of(request))
        audit_session_revocation(
            db, reason="account_disabled", affected_user_id=user.id,
            actor=auth.username, actor_user_id=auth.id, count=revoked,
            affected_username=user.username,
        )
    return _user_dict(user)


@router.post("/users/{user_id}/revoke-sessions")
def revoke_user_sessions(user_id: int, request: Request,
                         auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    """Administrative revocation of every active session for a user."""
    user = db.get(User, user_id)
    if user is None:
        _fail(404, "not_found", "User not found.")
    if user.is_system:
        _fail(400, "system_user", "System users cannot be modified.")
    revoked = revoke_all_user_sessions(db, user.id, "admin_revoke")
    db.commit()  # revocation persists even if audit write fails
    audit_session_revocation(
        db, reason="admin_revoke", affected_user_id=user.id,
        actor=auth.username, actor_user_id=auth.id, count=revoked,
        affected_username=user.username,
    )
    return {"user_id": user.id, "revoked": revoked}


@router.post("/users/{user_id}/enable")
def enable_user(user_id: int, request: Request,
                auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        _fail(404, "not_found", "User not found.")
    if user.is_system:
        _fail(400, "system_user", "System users cannot be modified.")
    if not user.is_active:
        user.is_active = True
        record_audit(db, "user.enable", actor=auth.username, user_id=auth.id,
                     object_type="user", object_id=user.id,
                     detail={"username": user.username}, peer=peer_of(request))
        db.commit()
    return _user_dict(user)


@router.post("/users/{user_id}/super-admin")
def set_super_admin(user_id: int, payload: UserSuperAdminUpdate, request: Request,
                    auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        _fail(404, "not_found", "User not found.")
    if user.is_system:
        _fail(400, "system_user", "System users cannot be modified.")
    if bool(user.is_super_admin) == bool(payload.is_super_admin):
        return _user_dict(user)
    if not payload.is_super_admin and user.is_super_admin:
        active_super = int(db.scalar(select(func.count(User.id)).where(
            User.is_super_admin.is_(True), User.is_active.is_(True), User.is_system.is_(False)
        )) or 0)
        if active_super <= 1:
            _fail(409, "last_super_admin", "Cannot remove the last active Super Admin.")
    user.is_super_admin = bool(payload.is_super_admin)
    record_audit(db, "user.role_changed", actor=auth.username, user_id=auth.id,
                 object_type="user", object_id=user.id,
                 detail={"username": user.username, "is_super_admin": user.is_super_admin},
                 peer=peer_of(request))
    db.commit()
    return _user_dict(user)


# --------------------------------------------------------------------------- client memberships
@router.get("/clients/{client_id}/memberships")
def list_client_memberships(client_id: int, auth=Depends(get_auth),
                            db: Session = Depends(get_db)) -> dict:
    client = db.get(Client, client_id)
    if client is None:
        _fail(404, "not_found", "Client not found.")
    if not auth.is_super_admin:
        m = db.scalar(select(ClientMembership).where(
            ClientMembership.user_id == auth.id, ClientMembership.client_id == client_id
        ))
        if m is None or m.role != ROLE_CLIENT_ADMIN:
            _fail(404, "not_found", "Client not found.")
    rows = db.scalars(select(ClientMembership).where(ClientMembership.client_id == client_id)
                      .order_by(ClientMembership.id)).all()
    out = []
    for m in rows:
        u = db.get(User, m.user_id)
        out.append({"id": m.id, "user_id": m.user_id, "username": u.username if u else None,
                    "display_name": u.display_name if u else None, "role": m.role,
                    "role_label": ROLE_LABELS.get(m.role, m.role),
                    "created_at": iso(m.created_at)})
    return {"items": out}


@router.post("/clients/{client_id}/memberships", status_code=201)
def add_client_membership(client_id: int, payload: ClientMembershipCreate, request: Request,
                          auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    client = db.get(Client, client_id)
    if client is None:
        _fail(404, "not_found", "Client not found.")
    user = db.get(User, payload.user_id)
    if user is None or user.is_system:
        _fail(404, "not_found", "User not found.")
    if db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == user.id, ClientMembership.client_id == client.id
    )) is not None:
        _fail(409, "membership_exists", "User is already a member of this client.")
    m = ClientMembership(user_id=user.id, client_id=client.id, role=payload.role,
                         created_by_user_id=auth.id)
    db.add(m)
    db.flush()
    record_audit(db, "membership.client_add", actor=auth.username, user_id=auth.id,
                 object_type="client_membership", object_id=m.id,
                 detail={"user_id": user.id, "username": user.username, "role": payload.role},
                 peer=peer_of(request), client_id=client.id, project_id=None)
    db.commit()
    return {"id": m.id, "user_id": user.id, "client_id": client.id, "role": m.role,
            "role_label": ROLE_LABELS.get(m.role, m.role)}


@router.delete("/clients/{client_id}/memberships/{user_id}")
def remove_client_membership(client_id: int, user_id: int, request: Request,
                             auth=Depends(get_superadmin), db: Session = Depends(get_db)) -> dict:
    m = db.scalar(select(ClientMembership).where(
        ClientMembership.client_id == client_id, ClientMembership.user_id == user_id
    ))
    if m is None:
        _fail(404, "not_found", "Membership not found.")
    db.delete(m)
    # Remove project grants in this client too; membership is the authority boundary.
    for pm in db.scalars(select(ProjectMembership).where(
        ProjectMembership.client_id == client_id, ProjectMembership.user_id == user_id
    )).all():
        db.delete(pm)
    record_audit(db, "membership.client_remove", actor=auth.username, user_id=auth.id,
                 object_type="client_membership", object_id=user_id,
                 detail={"user_id": user_id}, peer=peer_of(request),
                 client_id=client_id, project_id=None)
    db.commit()
    return {"ok": True}


# --------------------------------------------------------------------------- project memberships
@router.get("/projects/{project_id}/memberships")
def list_project_memberships(project_id: int, request: Request, auth=Depends(get_auth),
                             db: Session = Depends(get_db)) -> dict:
    project = db.get(Project, project_id)
    if project is None:
        _fail(404, "not_found", "Project not found.")
    if not auth.is_super_admin:
        m = db.scalar(select(ClientMembership).where(
            ClientMembership.user_id == auth.id, ClientMembership.client_id == project.client_id
        ))
        if m is None or m.role != ROLE_CLIENT_ADMIN:
            _fail(404, "not_found", "Project not found.")
    rows = db.scalars(select(ProjectMembership).where(ProjectMembership.project_id == project_id)
                      .order_by(ProjectMembership.id)).all()
    out = []
    for pm in rows:
        u = db.get(User, pm.user_id)
        cm = db.scalar(select(ClientMembership).where(
            ClientMembership.user_id == pm.user_id, ClientMembership.client_id == project.client_id
        ))
        out.append({"id": pm.id, "user_id": pm.user_id, "username": u.username if u else None,
                    "display_name": u.display_name if u else None, "client_role": cm.role if cm else None,
                    "created_at": iso(pm.created_at)})
    return {"items": out}


@router.post("/projects/{project_id}/memberships", status_code=201)
def add_project_membership(project_id: int, payload: ProjectMembershipCreate, request: Request,
                           auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    project = _require_project_admin(db, auth, project_id, request, "manage project memberships")
    user = db.get(User, payload.user_id)
    if user is None or user.is_system or not user.is_active:
        _fail(404, "not_found", "User not found.")
    client_membership = db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == user.id, ClientMembership.client_id == project.client_id
    ))
    if client_membership is None:
        _fail(422, "not_client_member", "User must be a member of the client before project access is granted.")
    if db.scalar(select(ProjectMembership).where(
        ProjectMembership.user_id == user.id, ProjectMembership.project_id == project.id
    )) is not None:
        _fail(409, "membership_exists", "User already has project access.")
    pm = ProjectMembership(user_id=user.id, project_id=project.id, client_id=project.client_id,
                           created_by_user_id=auth.id)
    db.add(pm)
    db.flush()
    record_audit(db, "membership.project_add", actor=auth.username, user_id=auth.id,
                 object_type="project_membership", object_id=pm.id,
                 detail={"user_id": user.id, "username": user.username},
                 peer=peer_of(request), client_id=project.client_id, project_id=project.id)
    db.commit()
    return {"id": pm.id, "user_id": user.id, "project_id": project.id,
            "client_id": project.client_id}


@router.delete("/projects/{project_id}/memberships/{user_id}")
def remove_project_membership(project_id: int, user_id: int, request: Request,
                              auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    project = _require_project_admin(db, auth, project_id, request, "manage project memberships")
    pm = db.scalar(select(ProjectMembership).where(
        ProjectMembership.project_id == project.id, ProjectMembership.user_id == user_id
    ))
    if pm is None:
        _fail(404, "not_found", "Membership not found.")
    db.delete(pm)
    record_audit(db, "membership.project_remove", actor=auth.username, user_id=auth.id,
                 object_type="project_membership", object_id=user_id,
                 detail={"user_id": user_id}, peer=peer_of(request),
                 client_id=project.client_id, project_id=project.id)
    db.commit()
    return {"ok": True}
