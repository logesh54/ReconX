"""Authentication API: status/login/logout/me/password-change.

Login is intentionally CLI-bootstrapped (`reconx auth init`); there is no public
account creation or web setup endpoint. All tokens stay server-side except the
HttpOnly session cookie and in-memory CSRF token returned to the client.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...core.auth import (
    CSRF_HEADER,
    PREAUTH_COOKIE,
    SESSION_COOKIE,
    AuthError,
    LoginRateLimiter,
    PasswordPolicyError,
    ROLE_LABELS,
    accessible_workspaces,
    audit_session_revocation,
    authenticate_password,
    best_effort_audit,
    create_session,
    create_user,
    hash_password,
    lookup_session,
    record_audit,
    revoke_all_user_sessions,
    revoke_session,
    session_ttls,
    validate_password,
    verify_password,
)
from ...db.models import Session as SessionRow, User
from ..deps import get_auth, get_db, peer_of
from ..schemas import LoginRequest, PasswordChangeRequest

router = APIRouter(tags=["auth"])

PREAUTH_TTL = 1800


def _secure_cookie(request: Request) -> bool:
    return request.url.scheme == "https"


def _auth_payload(db: Session, user: User, csrf_token: str) -> dict:
    return {
        "user": {
            "id": user.id,
            "username": user.username,
            "display_name": user.display_name or user.username,
            "is_super_admin": bool(user.is_super_admin),
        },
        "csrf_token": csrf_token,
        "workspaces": accessible_workspaces(db, user),
    }


def _limiter(request: Request) -> LoginRateLimiter:
    lim = getattr(request.app.state, "login_limiter", None)
    if lim is None:
        lim = LoginRateLimiter()
        request.app.state.login_limiter = lim
    return lim


@router.get("/auth/status")
def auth_status(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    # Pre-auth double-submit CSRF token for the login form.
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        PREAUTH_COOKIE, token, max_age=PREAUTH_TTL, httponly=True,
        samesite="strict", secure=_secure_cookie(request), path="/",
    )
    needs_setup = int(db.scalar(select(func.count(User.id)).where(User.is_system.is_(False))) or 0) == 0
    return {"needs_setup": needs_setup, "csrf_token": token}


_LOCAL_PEERS = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}


def _is_local_peer(request: Request) -> bool:
    return bool(request.client and request.client.host in _LOCAL_PEERS)


@router.get("/auth/local-session")
def auth_local_session(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Auto-enter as local Super Admin for loopback-only dashboard access.

    The login page/form is removed for local use; this endpoint only works for
    direct loopback peers and keeps the existing session/CSRF/RBAC APIs intact.
    """
    if not _is_local_peer(request):
        raise AuthError(403, "local_only", "Local auto-session is only available on the ReconX host.")
    user = db.scalar(select(User).where(
        User.is_super_admin.is_(True), User.is_active.is_(True), User.is_system.is_(False)
    ).order_by(User.id))
    created_local = False
    if user is None:
        base = "local-admin"
        candidate = base
        n = 1
        while db.scalar(select(User.id).where(User.username == candidate)) is not None:
            n += 1
            candidate = f"{base}-{n}"
        # Unusable random password: local auto-session is the intended access path.
        local_secret = secrets.token_urlsafe(32) + "aA1!"
        user = create_user(db, username=candidate, password=local_secret,
                           display_name="Local Administrator", is_super_admin=True)
        created_local = True
        db.flush()
    row, raw_token = create_session(db, user)
    if created_local:
        record_audit(db, "auth.local_admin_created", actor=user.username, user_id=user.id,
                     object_type="user", object_id=user.id,
                     detail={"mode": "local_auto"}, peer=peer_of(request), outcome="success")
    record_audit(db, "auth.local_login", actor=user.username, user_id=user.id,
                 object_type="session", object_id=row.id,
                 detail={"mode": "local_auto"}, peer=peer_of(request), outcome="success")
    db.commit()
    abs_ttl, _idle = session_ttls()
    resp = JSONResponse(content=_auth_payload(db, user, row.csrf_token))
    resp.delete_cookie(PREAUTH_COOKIE, path="/")
    resp.set_cookie(
        SESSION_COOKIE, raw_token, max_age=int(abs_ttl.total_seconds()), httponly=True,
        samesite="strict", secure=_secure_cookie(request), path="/",
    )
    return resp


@router.post("/auth/login")
def auth_login(payload: LoginRequest, request: Request, response: Response,
               db: Session = Depends(get_db)) -> JSONResponse:
    peer = peer_of(request)
    limiter = _limiter(request)
    blocked = limiter.blocked_for(payload.username, peer)
    if blocked > 0:
        record_audit(db, "auth.login_rate_limited", actor=payload.username[:64],
                     detail={"reason": "rate_limited"}, peer=peer, outcome="denied")
        db.commit()
        return JSONResponse(
            status_code=429, headers={"Retry-After": str(blocked)},
            content={"detail": {"code": "rate_limited",
                                "message": "Too many failed login attempts. Try again later."}},
        )

    user = authenticate_password(db, payload.username, payload.password)
    if user is None:
        limiter.record_failure(payload.username, peer)
        record_audit(db, "auth.login_failed", actor=payload.username[:64],
                     object_type="user", detail={"reason": "invalid_credentials"},
                     peer=peer, outcome="failure")
        db.commit()
        return JSONResponse(
            status_code=401,
            content={"detail": {"code": "invalid_credentials",
                                "message": "Invalid username or password."}},
        )

    limiter.reset(payload.username, peer)
    row, raw_token = create_session(db, user)
    record_audit(db, "auth.login_success", actor=user.username, user_id=user.id,
                 object_type="session", object_id=row.id, detail={}, peer=peer)
    db.commit()
    abs_ttl, _idle = session_ttls()
    resp = JSONResponse(content=_auth_payload(db, user, row.csrf_token))
    resp.delete_cookie(PREAUTH_COOKIE, path="/")
    resp.set_cookie(
        SESSION_COOKIE, raw_token, max_age=int(abs_ttl.total_seconds()), httponly=True,
        samesite="strict", secure=_secure_cookie(request), path="/",
    )
    return resp


@router.post("/auth/logout")
def auth_logout(request: Request, response: Response,
                auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    row = db.get(SessionRow, auth.session_id)
    revoked = False
    if row is not None:
        revoke_session(db, row, "logout")
        db.commit()  # persist revocation before best-effort audit writes
        revoked = True
    best_effort_audit(db, "auth.logout", actor=auth.username, user_id=auth.id,
                      object_type="session", object_id=auth.session_id, peer=peer_of(request))
    if revoked:
        audit_session_revocation(
            db, reason="logout", affected_user_id=auth.id, actor=auth.username,
            actor_user_id=auth.id, session_id=auth.session_id, count=1,
            affected_username=auth.username,
        )
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(PREAUTH_COOKIE, path="/")
    return {"ok": True}


@router.get("/auth/me")
def auth_me(auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, auth.id)
    if user is None:  # pragma: no cover - auth dependency already checks
        raise AuthError(401, "authentication_required", "Authentication is required.")
    return _auth_payload(db, user, auth.csrf_token)


@router.post("/auth/password")
def auth_password(payload: PasswordChangeRequest, request: Request, response: Response,
                  auth=Depends(get_auth), db: Session = Depends(get_db)) -> dict:
    user = db.get(User, auth.id)
    if user is None:
        raise AuthError(401, "authentication_required", "Authentication is required.")
    if not verify_password(payload.current_password, user.password_hash):
        record_audit(db, "auth.password_change_failed", actor=user.username, user_id=user.id,
                     object_type="user", object_id=user.id, peer=peer_of(request),
                     outcome="failure")
        db.commit()
        raise AuthError(400, "invalid_current_password", "Current password is incorrect.")
    try:
        validate_password(payload.new_password, username=user.username)
    except PasswordPolicyError as exc:
        raise AuthError(422, "weak_password", str(exc)) from None
    if payload.new_password == payload.current_password:
        raise AuthError(422, "weak_password", "New password must differ from the current password.")
    user.password_hash = hash_password(payload.new_password)
    revoked = revoke_all_user_sessions(db, user.id, "password_change")
    db.commit()  # persist password + revocation even if audit writing fails
    best_effort_audit(db, "auth.password_changed", actor=user.username, user_id=user.id,
                      object_type="user", object_id=user.id,
                      detail={"sessions_revoked": revoked}, peer=peer_of(request))
    audit_session_revocation(
        db, reason="password_change", affected_user_id=user.id,
        actor=user.username, actor_user_id=user.id, count=revoked,
        affected_username=user.username,
    )
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"changed": True, "relogin_required": True, "sessions_revoked": revoked}
