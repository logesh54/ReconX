"""Authentication, session, password and RBAC primitives for ReconX.

Local-first multi-tenant security core:
  * passwords: stdlib scrypt with per-user random salts
  * sessions: random 256-bit tokens; only SHA-256 hashes stored in the database
  * CSRF: per-session random token validated against the database
  * RBAC: global Super Admin or client memberships (Client Admin, Security Admin,
    Client Viewer) plus explicit project memberships for non-client-admins
  * workspace context always comes from the authenticated user's database
    memberships; request headers only *select* a candidate workspace and never
    grant access
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..db.models import (
    AuditLog,
    Client,
    ClientMembership,
    Project,
    ProjectMembership,
    Scan,
    Session as SessionRow,
    User,
    utcnow,
)

log = logging.getLogger("reconx.auth")

ROLE_SUPER_ADMIN = "super_admin"
ROLE_CLIENT_ADMIN = "client_admin"
ROLE_SECURITY_ADMIN = "security_admin"
ROLE_CLIENT_VIEWER = "client_viewer"
MEMBERSHIP_ROLES = (ROLE_CLIENT_ADMIN, ROLE_SECURITY_ADMIN, ROLE_CLIENT_VIEWER)
ROLE_LABELS = {
    ROLE_SUPER_ADMIN: "Super Admin",
    ROLE_CLIENT_ADMIN: "Client Administrator",
    ROLE_SECURITY_ADMIN: "Security Administrator",
    ROLE_CLIENT_VIEWER: "Client Viewer",
}

# Roles allowed to perform write/active operations inside a workspace.
WRITE_ROLES = {ROLE_SUPER_ADMIN, ROLE_CLIENT_ADMIN, ROLE_SECURITY_ADMIN}
ADMIN_ROLES = {ROLE_SUPER_ADMIN, ROLE_CLIENT_ADMIN}
ALL_WORKSPACE_ROLES = {ROLE_SUPER_ADMIN, ROLE_CLIENT_ADMIN, ROLE_SECURITY_ADMIN, ROLE_CLIENT_VIEWER}

SESSION_COOKIE = "reconx_session"
PREAUTH_COOKIE = "reconx_preauth"
CSRF_HEADER = "X-CSRF-Token"
WORKSPACE_CLIENT_HEADER = "X-Client-Id"
WORKSPACE_PROJECT_HEADER = "X-Project-Id"

# scrypt parameters (stdlib). Defaults: N=2^14, r=8, p=1, dklen=64 (16 MiB,
# interactive-strength). Operators may raise costs via RECONX_SCRYPT_N / _R / _P /
# _DKLEN; every encoded hash stores the parameters used so verification never
# depends on the current environment and upgrades keep old hashes valid.
@dataclass(frozen=True)
class ScryptParams:
    n: int
    r: int
    p: int
    dklen: int

    @property
    def memory_bytes(self) -> int:
        # RFC 7914 scrypt memory use ~= 128 * N * r bytes.
        return 128 * self.n * self.r


DEFAULT_SCRYPT = ScryptParams(n=16384, r=8, p=1, dklen=64)
MIN_SCRYPT_N = 16384
MAX_SCRYPT_N = 262144
MIN_SCRYPT_R = 1
MAX_SCRYPT_R = 32
MIN_SCRYPT_P = 1
MAX_SCRYPT_P = 16
MIN_SCRYPT_DKLEN = 32
MAX_SCRYPT_DKLEN = 128
MIN_SCRYPT_MEMORY = 16 * 1024 * 1024
MAX_SCRYPT_MEMORY = 128 * 1024 * 1024
# OpenSSL counts internal overhead against maxmem in addition to 128*N*r.
_SCRYPT_MAXMEM = MAX_SCRYPT_MEMORY + 32 * 1024 * 1024
_SCRYPT_ENV = {
    "n": ("RECONX_SCRYPT_N", DEFAULT_SCRYPT.n),
    "r": ("RECONX_SCRYPT_R", DEFAULT_SCRYPT.r),
    "p": ("RECONX_SCRYPT_P", DEFAULT_SCRYPT.p),
    "dklen": ("RECONX_SCRYPT_DKLEN", DEFAULT_SCRYPT.dklen),
}
_DUMMY_HASH: str | None = None


def validate_scrypt_params(n: int, r: int, p: int, dklen: int) -> ScryptParams:
    """Validate scrypt cost parameters and reject unsafe/memory-exhausting values."""
    vals = {"n": n, "r": r, "p": p, "dklen": dklen}
    for name, val in vals.items():
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"scrypt {name} must be an integer")
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or (n & (n - 1)) != 0:
        raise ValueError(
            f"scrypt N must be a power of two between {MIN_SCRYPT_N} and {MAX_SCRYPT_N}"
        )
    if not (MIN_SCRYPT_R <= r <= MAX_SCRYPT_R):
        raise ValueError(f"scrypt r must be between {MIN_SCRYPT_R} and {MAX_SCRYPT_R}")
    if not (MIN_SCRYPT_P <= p <= MAX_SCRYPT_P):
        raise ValueError(f"scrypt p must be between {MIN_SCRYPT_P} and {MAX_SCRYPT_P}")
    if not (MIN_SCRYPT_DKLEN <= dklen <= MAX_SCRYPT_DKLEN):
        raise ValueError(f"scrypt dklen must be between {MIN_SCRYPT_DKLEN} and {MAX_SCRYPT_DKLEN}")
    params = ScryptParams(n=n, r=r, p=p, dklen=dklen)
    if params.memory_bytes < MIN_SCRYPT_MEMORY:
        raise ValueError("scrypt parameters are too weak (memory cost below 16 MiB)")
    if params.memory_bytes > MAX_SCRYPT_MEMORY:
        raise ValueError("scrypt parameters exceed the 128 MiB memory-exhaustion limit")
    # Standard scrypt structural constraint (prevents index overflow).
    if r * p >= 2**30:
        raise ValueError("scrypt r * p is too large")
    return params


def scrypt_params() -> ScryptParams:
    """Return validated scrypt parameters from environment, or secure defaults."""
    raw: dict[str, int] = {}
    for key, (env_name, default) in _SCRYPT_ENV.items():
        text = os.environ.get(env_name)
        if text is None or text.strip() == "":
            raw[key] = default
            continue
        try:
            raw[key] = int(text.strip(), 10)
        except ValueError:
            raise ValueError(f"{env_name} must be an integer") from None
    return validate_scrypt_params(raw["n"], raw["r"], raw["p"], raw["dklen"])


class AuthError(Exception):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message


class PasswordPolicyError(ValueError):
    pass


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


# --------------------------------------------------------------------------- passwords
def normalize_username(username: str) -> str:
    return (username or "").strip().lower()


def validate_username(username: str) -> str:
    u = normalize_username(username)
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", u):
        raise ValueError("Username must be 3-64 characters: lowercase letters, digits, '.', '_' or '-', starting with a letter or digit.")
    return u


def validate_password(password: str, *, username: str | None = None) -> None:
    if not isinstance(password, str):
        raise PasswordPolicyError("Password must be a string.")
    if len(password) < 12:
        raise PasswordPolicyError("Password must be at least 12 characters.")
    if len(password) > 256:
        raise PasswordPolicyError("Password must be at most 256 characters.")
    classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    if classes < 3:
        raise PasswordPolicyError("Password must include at least three of: lowercase, uppercase, digits, symbols.")
    if username and normalize_username(username) in password.lower():
        raise PasswordPolicyError("Password must not contain the username.")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def hash_password(password: str) -> str:
    params = scrypt_params()
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=params.n, r=params.r,
                        p=params.p, dklen=params.dklen, maxmem=_SCRYPT_MAXMEM)
    return f"scrypt${params.n}${params.r}${params.p}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify using only parameters embedded in the stored hash.

    Changing RECONX_SCRYPT_* affects new hashes only; old hashes keep verifying
    with their own encoded cost parameters. Malformed/unsafe hashes return False.
    """
    try:
        parts = str(encoded or "").split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = _unb64(parts[4])
        expected = _unb64(parts[5])
        if not salt or not expected:
            return False
        params = validate_scrypt_params(n, r, p, len(expected))
        got = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=params.n, r=params.r,
                             p=params.p, dklen=params.dklen, maxmem=_SCRYPT_MAXMEM)
        return hmac.compare_digest(got, expected)
    except Exception:
        return False


def _dummy_hash() -> str:
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password("ReconX-dummy-password-not-valid-9!")
    return _DUMMY_HASH


def create_user(
    db: Session,
    *,
    username: str,
    password: str,
    display_name: str = "",
    is_super_admin: bool = False,
    is_active: bool = True,
    is_system: bool = False,
) -> User:
    uname = validate_username(username)
    if not is_system:
        validate_password(password, username=uname)
    else:
        password = "!" + secrets.token_urlsafe(32)
    if db.scalar(select(User).where(User.username == uname)) is not None:
        raise AuthError(409, "username_exists", "A user with that username already exists.")
    user = User(
        username=uname,
        display_name=(display_name or uname).strip()[:120] or uname,
        password_hash=hash_password(password) if not is_system else "!system-locked",
        is_super_admin=bool(is_super_admin),
        is_active=bool(is_active) and not is_system,
        is_system=bool(is_system),
    )
    db.add(user)
    db.flush()
    return user


def authenticate_password(db: Session, username: str, password: str) -> User | None:
    uname = normalize_username(username)
    user = db.scalar(select(User).where(User.username == uname))
    if user is None:
        # constant-work dummy verification to reduce username enumeration timing
        verify_password(password or "", _dummy_hash())
        return None
    if user.is_system or not user.password_hash.startswith("scrypt$"):
        verify_password(password or "", _dummy_hash())
        return None
    ok = verify_password(password or "", user.password_hash)
    if not ok or not user.is_active:
        return None
    return user


# --------------------------------------------------------------------------- session tokens
def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def new_session_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(32)  # 256-bit entropy
    return raw, hash_session_token(raw)


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def _ttl_minutes(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, str(default))))
    except ValueError:
        return default


def session_ttls() -> tuple[timedelta, timedelta]:
    absolute = timedelta(minutes=_ttl_minutes("RECONX_SESSION_ABSOLUTE_MINUTES", 720))
    idle = timedelta(minutes=_ttl_minutes("RECONX_SESSION_IDLE_MINUTES", 30))
    return absolute, idle


def create_session(db: Session, user: User, *, absolute: timedelta | None = None,
                   idle: timedelta | None = None) -> tuple[SessionRow, str]:
    abs_ttl, idle_ttl = session_ttls()
    absolute = absolute or abs_ttl
    idle = idle or idle_ttl
    raw, token_hash = new_session_token()
    now = utcnow()
    csrf = new_csrf_token()
    row = SessionRow(
        user_id=user.id,
        token_hash=token_hash,
        csrf_token=csrf,
        created_at=now,
        last_seen_at=now,
        expires_at=now + absolute,
        idle_expires_at=now + idle,
    )
    db.add(row)
    user.last_login_at = now
    db.flush()
    return row, raw


def revoke_session(db: Session, row: SessionRow, reason: str = "logout") -> None:
    if row.revoked_at is None:
        row.revoked_at = utcnow()
        row.revoked_reason = reason[:64]


def revoke_all_user_sessions(db: Session, user_id: int, reason: str,
                             *, except_session_id: int | None = None) -> int:
    now = utcnow()
    rows = db.scalars(
        select(SessionRow).where(SessionRow.user_id == user_id, SessionRow.revoked_at.is_(None))
    ).all()
    count = 0
    for row in rows:
        if except_session_id is not None and row.id == except_session_id:
            continue
        row.revoked_at = now
        row.revoked_reason = reason[:64]
        count += 1
    return count


def lookup_session(db: Session, raw_token: str | None, *, touch: bool = True) -> tuple[User, SessionRow] | None:
    if not raw_token:
        return None
    row = db.scalar(select(SessionRow).where(SessionRow.token_hash == hash_session_token(raw_token)))
    if row is None:
        return None
    now = utcnow()
    if row.revoked_at is not None:
        return None
    if as_utc(row.expires_at) <= now or as_utc(row.idle_expires_at) <= now:
        if row.revoked_at is None:
            reason = "absolute_expiry" if as_utc(row.expires_at) <= now else "idle_expiry"
            row.revoked_at = now
            row.revoked_reason = reason
            db.commit()
            # Revocation is already durable; audit failure must not block expiry handling.
            audit_session_revocation(
                db, reason=reason, affected_user_id=row.user_id,
                actor="system", session_id=row.id, count=1,
            )
        return None
    user = db.get(User, row.user_id)
    if user is None or not user.is_active or user.is_system:
        return None
    if touch:
        last_seen = as_utc(row.last_seen_at)
        if last_seen is None or (now - last_seen) > timedelta(seconds=30):
            abs_ttl, idle_ttl = session_ttls()
            row.last_seen_at = now
            row.idle_expires_at = min(now + idle_ttl, as_utc(row.expires_at) or (now + abs_ttl))
            db.commit()
    return user, row


def csrf_matches(session_row: SessionRow, header_value: str | None) -> bool:
    return bool(header_value) and bool(session_row.csrf_token) and hmac.compare_digest(
        str(header_value), str(session_row.csrf_token)
    )


# --------------------------------------------------------------------------- login throttling
class LoginRateLimiter:
    """Bounded in-process failed-login limiter, keyed by hashed identity + peer."""

    def __init__(self, max_attempts: int = 5, window_s: int = 300, lockout_s: int = 300,
                 max_entries: int = 4096) -> None:
        self.max_attempts = max(1, int(max_attempts))
        self.window_s = max(1, int(window_s))
        self.lockout_s = max(1, int(lockout_s))
        self.max_entries = max(64, int(max_entries))
        self._entries: dict[str, dict[str, float]] = {}

    @staticmethod
    def key(username: str, peer: str | None) -> str:
        return hashlib.sha256(f"{normalize_username(username)}|{peer or 'local'}".encode()).hexdigest()

    def _prune(self, now: float) -> None:
        stale = [k for k, v in self._entries.items() if v.get("blocked_until", 0.0) <= now and now - v.get("first", 0.0) > self.window_s]
        for k in stale:
            self._entries.pop(k, None)
        if len(self._entries) > self.max_entries:
            for k in list(self._entries)[: len(self._entries) - self.max_entries]:
                self._entries.pop(k, None)

    def blocked_for(self, username: str, peer: str | None) -> int:
        now = time.monotonic()
        self._prune(now)
        e = self._entries.get(self.key(username, peer))
        if not e:
            return 0
        blocked_until = e.get("blocked_until", 0.0)
        return int(blocked_until - now) + 1 if blocked_until > now else 0

    def record_failure(self, username: str, peer: str | None) -> None:
        now = time.monotonic()
        k = self.key(username, peer)
        e = self._entries.get(k)
        if not e or now - e.get("first", 0.0) > self.window_s:
            e = {"count": 0.0, "first": now, "blocked_until": 0.0}
            self._entries[k] = e
        e["count"] += 1.0
        if e["count"] >= self.max_attempts:
            e["blocked_until"] = now + self.lockout_s

    def reset(self, username: str, peer: str | None) -> None:
        self._entries.pop(self.key(username, peer), None)


# --------------------------------------------------------------------------- workspace / RBAC
@dataclass(frozen=True)
class AuthUser:
    id: int
    username: str
    display_name: str
    is_super_admin: bool
    session_id: int
    csrf_token: str


@dataclass(frozen=True)
class WorkspaceAccess:
    user: AuthUser
    client_id: int
    project_id: int
    client_name: str
    project_name: str
    role: str
    membership_id: int | None = None

    @property
    def is_super_admin(self) -> bool:
        return self.role == ROLE_SUPER_ADMIN

    def has_any(self, roles: set[str]) -> bool:
        return self.role == ROLE_SUPER_ADMIN or self.role in roles


def auth_user_from(row_user: User, row_session: SessionRow) -> AuthUser:
    return AuthUser(
        id=row_user.id,
        username=row_user.username,
        display_name=row_user.display_name or row_user.username,
        is_super_admin=bool(row_user.is_super_admin),
        session_id=row_session.id,
        csrf_token=row_session.csrf_token,
    )


def _project_accessible(db: Session, user_auth: AuthUser | User, workspace_client: int, role: str | None) -> list[Project]:
    if role == ROLE_CLIENT_ADMIN or (getattr(user_auth, "is_super_admin", False) and role == ROLE_SUPER_ADMIN):
        return list(db.scalars(select(Project).where(Project.client_id == workspace_client).order_by(Project.id)).all())
    projects = list(db.scalars(
        select(Project)
        .join(ProjectMembership, ProjectMembership.project_id == Project.id)
        .where(Project.client_id == workspace_client, ProjectMembership.user_id == user_auth.id,
               ProjectMembership.client_id == workspace_client)
        .order_by(Project.id)
    ).all())
    return projects


def accessible_workspaces(db: Session, user: User) -> dict[str, Any]:
    """Return clients/projects the user may actually access, by database membership."""
    clients_out: list[dict[str, Any]] = []
    if user.is_super_admin:
        clients = list(db.scalars(select(Client).order_by(Client.id)).all())
        for client in clients:
            projects = list(db.scalars(select(Project).where(Project.client_id == client.id).order_by(Project.id)).all())
            clients_out.append({
                "client_id": client.id, "client_name": client.name, "role": ROLE_SUPER_ADMIN,
                "role_label": ROLE_LABELS[ROLE_SUPER_ADMIN],
                "projects": [{"project_id": p.id, "project_name": p.name} for p in projects],
            })
        return {"clients": clients_out}

    memberships = list(db.scalars(
        select(ClientMembership).where(ClientMembership.user_id == user.id).order_by(ClientMembership.client_id)
    ).all())
    for m in memberships:
        client = db.get(Client, m.client_id)
        if client is None:
            continue
        if m.role == ROLE_CLIENT_ADMIN:
            projects = list(db.scalars(select(Project).where(Project.client_id == client.id).order_by(Project.id)).all())
        else:
            projects = list(db.scalars(
                select(Project)
                .join(ProjectMembership, ProjectMembership.project_id == Project.id)
                .where(Project.client_id == client.id, ProjectMembership.user_id == user.id,
                       ProjectMembership.client_id == client.id)
                .order_by(Project.id)
            ).all())
        clients_out.append({
            "client_id": client.id, "client_name": client.name, "role": m.role,
            "role_label": ROLE_LABELS.get(m.role, m.role),
            "projects": [{"project_id": p.id, "project_name": p.name} for p in projects],
        })
    return {"clients": clients_out}


def resolve_workspace(db: Session, auth: AuthUser, client_id: int, project_id: int) -> WorkspaceAccess:
    """Validate that the authenticated user may access this client/project pair.

    Raises AuthError(404) for missing/mismatched resources or absent membership so
    callers cannot tell whether a foreign tenant exists.
    """
    try:
        cid, pid = int(client_id), int(project_id)
    except (TypeError, ValueError):
        raise AuthError(400, "workspace_required", "Valid client and project workspace headers are required.") from None
    project = db.get(Project, pid)
    client = db.get(Client, cid)
    if project is None or client is None or project.client_id != client.id:
        raise AuthError(404, "not_found", "Workspace not found.")
    if auth.is_super_admin:
        return WorkspaceAccess(auth, cid, pid, client.name, project.name, ROLE_SUPER_ADMIN)
    membership = db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == auth.id, ClientMembership.client_id == cid
    ))
    if membership is None:
        raise AuthError(404, "not_found", "Workspace not found.")
    if membership.role == ROLE_CLIENT_ADMIN:
        return WorkspaceAccess(auth, cid, pid, client.name, project.name, ROLE_CLIENT_ADMIN, membership.id)
    pm = db.scalar(select(ProjectMembership).where(
        ProjectMembership.user_id == auth.id,
        ProjectMembership.project_id == pid,
        ProjectMembership.client_id == cid,
    ))
    if pm is None:
        raise AuthError(404, "not_found", "Workspace not found.")
    return WorkspaceAccess(auth, cid, pid, client.name, project.name, membership.role, membership.id)


def effective_role_for_scan(db: Session, auth: AuthUser, scan: Scan) -> str | None:
    """Return the effective membership role for a scan, or None if no access."""
    if auth.is_super_admin:
        return ROLE_SUPER_ADMIN
    membership = db.scalar(select(ClientMembership).where(
        ClientMembership.user_id == auth.id, ClientMembership.client_id == scan.client_id
    ))
    if membership is None:
        return None
    if membership.role == ROLE_CLIENT_ADMIN:
        return ROLE_CLIENT_ADMIN
    pm = db.scalar(select(ProjectMembership).where(
        ProjectMembership.user_id == auth.id,
        ProjectMembership.project_id == scan.project_id,
        ProjectMembership.client_id == scan.client_id,
    ))
    return membership.role if pm is not None else None


def role_for_project(db: Session, auth: AuthUser, client_id: int, project_id: int) -> str | None:
    try:
        return resolve_workspace(db, auth, client_id, project_id).role
    except AuthError:
        return None


def require_role(access: WorkspaceAccess, allowed: set[str], action: str = "perform this action") -> None:
    if not access.has_any(allowed):
        raise AuthError(403, "forbidden", f"Your role is not permitted to {action}.")


# --------------------------------------------------------------------------- audit helpers
def record_audit(db: Session, action: str, *, actor: str | None = None, user_id: int | None = None,
                 object_type: str | None = None, object_id: str | int | None = None,
                 detail: dict | None = None, peer: str | None = None,
                 client_id: int | None = None, project_id: int | None = None,
                 outcome: str = "success") -> None:
    """Append a safe audit row. Never pass passwords/tokens/evidence payloads here."""
    # A project-scoped event must also carry its client; client-scoped events
    # (e.g. client creation/membership changes) legitimately have project_id=NULL.
    if project_id is not None and client_id is None:
        client_id = project_id = None
    db.add(AuditLog(
        actor=(actor or "system")[:64],
        action=action[:64],
        object_type=(object_type or None),
        object_id=None if object_id is None else str(object_id)[:64],
        detail_json=detail,
        client=peer[:64] if peer else None,
        user_id=user_id,
        client_id=client_id,
        project_id=project_id,
        outcome=outcome[:16],
    ))


def best_effort_audit(db: Session, action: str, **kwargs) -> bool:
    """Write an audit event in its own transaction; never block security actions.

    Callers must commit the security-sensitive state change (e.g. session
    revocation) BEFORE calling this helper. If the audit insert/commit fails,
    the transaction is rolled back and a generic error is logged without any
    credentials/tokens; the security action remains persisted.
    """
    try:
        record_audit(db, action, **kwargs)
        db.commit()
        return True
    except Exception:
        try:
            db.rollback()
        except Exception:
            pass
        log.exception("Audit write failed for action=%s", action)
        return False


def audit_session_revocation(db: Session, *, reason: str, affected_user_id: int,
                             actor: str = "system", actor_user_id: int | None = None,
                             client_id: int | None = None, project_id: int | None = None,
                             count: int = 1, session_id: int | None = None,
                             affected_username: str | None = None) -> bool:
    """Record an explicit session revocation event without any secret material."""
    try:
        n = max(0, int(count))
    except (TypeError, ValueError):
        n = 0
    action = "auth.session_revoked" if n == 1 else "auth.sessions_revoked"
    detail: dict[str, Any] = {
        "reason": str(reason)[:64],
        "sessions_revoked": n,
        "affected_user_id": affected_user_id,
    }
    if affected_username:
        detail["affected_username"] = str(affected_username)[:64]
    if session_id is not None:
        detail["session_id"] = int(session_id)
    return best_effort_audit(
        db, action, actor=actor, user_id=actor_user_id,
        object_type="user", object_id=affected_user_id, detail=detail,
        client_id=client_id, project_id=project_id, outcome="success",
    )


def record_access_denied(db: Session, user: AuthUser | User | None, action: str,
                         object_type: str, object_id: int | str | None,
                         attempted_client_id: int | None = None,
                         attempted_project_id: int | None = None,
                         peer: str | None = None) -> None:
    """Log cross-tenant/permission failures as global security events (Super Admin only).

    Target tenant identifiers are stored only in detail for super-admin audit visibility,
    never under a tenant-visible audit scope that would leak another client's ID.
    """
    uid = user.id if user is not None else None
    uname = user.username if user is not None else "anonymous"
    record_audit(
        db, action, actor=uname, user_id=uid, object_type=object_type, object_id=object_id,
        detail={"attempted_client_id": attempted_client_id,
                "attempted_project_id": attempted_project_id},
        peer=peer, outcome="denied",
    )


def initialize_legacy_workspace(db: Session) -> tuple[User, Client, Project]:
    """Create the locked legacy system user and legacy workspace (idempotent)."""
    legacy_user = db.scalar(select(User).where(User.username == "legacy-import"))
    if legacy_user is None:
        legacy_user = User(
            username="legacy-import", display_name="Legacy import (system)",
            password_hash="!system-locked", is_super_admin=False, is_active=False, is_system=True,
        )
        db.add(legacy_user)
        db.flush()
    legacy_client = db.scalar(select(Client).where(Client.slug == "legacy-unassigned"))
    if legacy_client is None:
        legacy_client = Client(
            name="Legacy Workspace — Unassigned", slug="legacy-unassigned",
            description="Existing pre-isolation records pending manual assignment.",
            is_legacy=True, created_by_user_id=legacy_user.id,
        )
        db.add(legacy_client)
        db.flush()
    legacy_project = db.scalar(select(Project).where(
        Project.client_id == legacy_client.id, Project.slug == "legacy-unassigned"
    ))
    if legacy_project is None:
        legacy_project = Project(
            client_id=legacy_client.id, name="Unassigned Legacy Scans",
            slug="legacy-unassigned", description="Unassigned legacy scans pending manual review.",
            is_legacy=True, created_by_user_id=legacy_user.id,
        )
        db.add(legacy_project)
        db.flush()
    return legacy_user, legacy_client, legacy_project
