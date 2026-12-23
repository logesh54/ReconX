# Changelog

## Default port change — 2026-12-22

- Default local dashboard port changed from `8000` to **`7070`** in application config,
  default config template, server help/docs, and installer example config. If 7070 is
  busy, launcher fallback is `7071–7080`. Existing installations keep their current
  `~/.config/reconx/config.toml` until updated (set `port = 7070`).

## Local auto-session update — 2026-12-22

- Removed the browser login page/form and sign-out UI. The dashboard now automatically
  enters the local Super Admin via loopback-only `GET /api/auth/local-session`
  (first active Super Admin; creates reserved `local-admin` on a fresh database).
- CLI commands (`reconx scan/scans/reports`) transparently obtain a local session and
  store the cookie/CSRF pair mode 600 in `~/.config/reconx/cli-session.json` when no
  existing session file is present; no login prompt.
- Multi-client/project isolation, RBAC roles, admin APIs, password/CLI auth endpoints,
  CSRF, session expiry/revocation and audit events remain enforced behind the scenes.
- Non-loopback peers are refused `403 local_only`; `GET /api/auth/local-session` added
  to the exhaustive route inventory/tests. Frontend production bundle rebuilt.
- Removed the **Administration** sidebar tab, `/admin` route and `AdminPage.tsx` (plus
  built bundle reference); backend `/api/admin/*` APIs and RBAC remain enforced behind the
  scenes for API/CLI/tests. `Reports` export/import permissions remain role-gated.
- Removed the **Account & Password** sidebar tab, `/account` route and `AccountPage.tsx`;
  backend password/auth APIs remain behind the scenes. System nav now shows Settings and
  About ReconX.
- Documented/enforced per-installation privacy contract: no central server or shared
  GitHub data; each OS user/install has its own `~/.local/share/reconx/` database and
  client files (700/600), fresh installs start empty, and one installer's scans are never
  visible in another installation's dashboard.

## v0.9.0 — Phase 9: Multi-Client Isolation, Authentication and RBAC (working tree, not released)

### Added
- Multi-tenant models: `clients`, `projects`, `users`, `client_memberships`,
  `project_memberships`, `sessions`, `exports`, `scan_comparisons`; non-null
  `client_id`/`project_id` ownership and composite tenant foreign keys on all existing
  tenant-owned tables via Alembic `0003_multi_client_isolation`.
- Legacy data migration assigning existing records to `Legacy Workspace — Unassigned` /
  `Unassigned Legacy Scans`; original IDs/timestamps preserved; legacy report files copied
  with SHA-256 verification; pre-existing report DB/file drift preserved.
- scrypt password hashing, server-side sessions (hashed tokens, idle/absolute expiry,
  revocation), login rate limiting, CSRF protection, generic login errors, secure
  password-change workflow, disabled-user handling, last-Super-Admin protection.
- CLI bootstrap `reconx auth init --username <admin>` (interactive password), `reconx auth
  login`, `reconx auth logout`; CLI session stored mode 600; `--client-id`/`--project-id`
  selection on CLI login.
- RBAC roles: Super Admin, Client Administrator, Security Administrator, Client Viewer;
  server-side enforcement in dependencies/services, non-disclosing cross-tenant 404s,
  tenant-scoped lists/search/dashboard/intel/audit, scoped settings/admin APIs.
- Client-specific storage `~/.local/share/reconx/clients/<id>/` (dirs 700, files 600),
  canonical path containment, symlink/traversal rejection, DB-ID-based report/export
  downloads.
- Secure project export/import ZIP bundles (fixed entries, SHA-256 manifest verification,
  size/ratio/entry limits, traversal/symlink/duplicate/encrypted rejection, ownership
  validation, new ID allocation and original-ID provenance, audit logging).
- Immutable background scan job context (`ScanJobContext`) propagated through modules;
  worker/module tenant enforcement and cancellation guards.
- Frontend: Login page, AuthContext, WorkspaceContext, client/project selectors,
  role-aware navigation, Admin UI (clients/projects/users/memberships), Account &
  Password page, session-expiry handling, project export/import UI, authenticated
  DB-ID report downloads, workspace-switch request abort + stale-response rejection +
  remount/refetch.
- Documentation: `docs/PHASE-9-ACCEPTANCE.md`, README updates, this changelog.
- Dedicated `backend/tests/test_phase9_security.py` suite (exhaustive 57-operation route
  inventory/classification + parameterized unauthenticated/wrong-method tests, scrypt
  configuration defaults/custom/invalid/encoded-hash tests, explicit session-revocation
  audit event tests including audit-write failure safety, rejected-import audit tests,
  API-docs default-off test).
- Gap-closure hardening: configurable validated scrypt parameters
  (`RECONX_SCRYPT_N/_R/_P/_DKLEN`, memory-capped, stored in hashes); explicit
  `auth.session_revoked`/`auth.sessions_revoked` audit events for logout, password change,
  account disablement, expiry and administrative/bulk revocation with best-effort audit;
  `POST /api/admin/users/{user_id}/revoke-sessions`; rejected-import audit
  (`import.failed` with safe category/status, no payload/secrets); Swagger/OpenAPI disabled
  by default (`RECONX_ENABLE_API_DOCS=1` opt-in); automated headless-Chromium stale-response
  workspace-switch test (`test_phase9_frontend_browser.py` + frontend driver).

### Changed
- Version `0.9.0`, phase `9`; default UI version/phase fallbacks updated.
- All sensitive API routes now require an authenticated session; `/api/health` and
  auth status/login remain public. Browser and CLI require `reconx auth init` then login.
- Report generation writes under per-client `reports/` storage; report listing/downloads
  use database report IDs (legacy `/api/reports/file?path=` removed).
- Existing tests updated for authenticated fixtures, revision `0003`, 30 tables, new
  report paths and version/phase.

### Security / migration notes
- Live database was **not** migrated during the gap-closure phase; it remained revision
  `0002` until the **controlled live migration executed 2026-12-22 under explicit approval**
  (`0002 → 0003_multi_client_isolation`), preceded by verified backup and followed by
  validation. No release tag, commit or push was created in the Phase 9 working tree.
- Report DB rows vs files drift (87 vs 85) is preserved; legacy workspace requires manual
  ownership assignment. Live migration evidence is recorded in
  `docs/PHASE-9-ACCEPTANCE.md` §9.
- Login rate limiting is in-process; CLI session file is a bearer credential (mode 600).
- Backup/restore remains a host-administrator CLI operation governed by host OS permissions,
  not a web API or web RBAC capability (documented in README and Phase 9 acceptance §2.4).
