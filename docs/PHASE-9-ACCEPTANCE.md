# ReconX — Phase 9: Multi-Client Isolation, Authentication and RBAC

Status: implementation present on `feature/multi-client-isolation` (uncommitted working
tree, no commit/push/tag); **controlled live database migration `0002` → `0003` completed
under explicit approval on 2026-12-22 (see §9)**. Live DB is revision `0003`; ReconX
`0.9.0` is running loopback-only at `http://127.0.0.1:8001`.
Version: `0.9.0` · Phase `9` · migration head `0003_multi_client_isolation`.
**Pre-migration read-only acceptance audit verdict: READY FOR LIVE MIGRATION APPROVAL (§8).**
The five mandatory gap-closure items and optional hardening items were closed; full
regression 719 passed, slow tests 3 passed, Phase 9 security+browser suite 90 passed,
frontend production build passed. Phase 9 is not declared "complete" solely because tests
pass; live migration was executed only after the controlled preconditions in §9.

This document is the operator/security guide and acceptance record for Phase 9. It covers
authentication, RBAC, tenant isolation, CLI/bootstrap, client storage, migration,
backup/restore, import/export, API inventory, frontend behavior and remaining risks.

---

## 1. Starting point and working tree

* Repository: `/home/xiotz/ReconX`.
* Starting branch/commit: `feature/security-headers` @ `076c1e9`.
* Phase 9 branch: `feature/multi-client-isolation` created from `076c1e9`; HEAD remains
  `076c1e9` — all Phase 9 work is uncommitted/preserved in the working tree. No commit,
  push, tag or live DB change was made.
* Preserved branches (untouched): `feature/security-headers`,
  `release/v0.7.0-final-audit`, `main`.
* Live instance untouched: `127.0.0.1:8001` (ReconX 0.8.0, pid 2695185), live DB revision
  `0002`, live DB SHA-256 `a39020432870ff54c66174bf4b58ac0c84bedc47278505ff458250a659ebc138`.
  Ports `8000` (pid 1730741) and `8080` (pid 1730740) were not touched.

## 2. Architecture completed

### 2.1 Database (`0003_multi_client_isolation`)

New tables (30 total now): `clients`, `projects`, `users`, `client_memberships`,
`project_memberships`, `sessions`, `exports`, `scan_comparisons` alongside all 22 existing
tables. Every tenant-owned table (`targets`, `scans`, `scan_modules`, `scan_logs`,
`domains`, `dns_records`, `subdomains`, `ip_addresses`, `asn_information`,
`waf_detections`, `cdn_detections`, `security_headers`, `technologies`,
`tls_certificates`, `email_security`, `related_assets`, `open_ports`, `findings`,
`evidence`, `reports`, `exports`, `scan_comparisons`) carries non-null `(client_id,
project_id)` and composite foreign keys to `(projects.id, projects.client_id)` plus:
* `(id, client_id, project_id)` unique keys and composite child→scan FKs
  `(scan_id, client_id, project_id) → scans(id, client_id, project_id)` so a child cannot
  reference a scan belonging to a different tenant;
* `evidence`/`findings` composite evidence links, indexes on tenant/project/time;
* immutable ownership enforced in ORM (`TenantIntegrityError` on change / mismatch);
* `audit_logs` check: `project_id IS NULL OR (client_id IS NOT NULL AND project_id IS NOT NULL)`
  so client-scoped and global events coexist; `sessions` stores only SHA-256 token hashes.
* Migration backfills ALL existing rows to the single legacy workspace:
  * Client: **`Legacy Workspace — Unassigned`** (`legacy-unassigned`, `is_legacy=1`)
  * Project: **`Unassigned Legacy Scans`** (`legacy-unassigned`, `is_legacy=1`)
  * Legacy copy preserves existing PKs, scan/finding/evidence/report IDs and timestamps.
  * Existing report files are copied under the legacy client with SHA-256 verification;
    original files are kept. The documented pre-existing mismatch (87 report DB rows vs
    85 files) is preserved and not repaired.
* SQLite migration rebuilds tables in dependency order using batch operations to add
  constraints/columns safely; pre-migration backup is automatic.

### 2.2 Authentication & sessions

* No public registration or web setup endpoint. First Super Admin is created only with
  interactive CLI:
  `reconx auth init --username <admin>` (getpass; password never from argv/history).
* Password hashing: Python stdlib **scrypt** with secure defaults (`N=16384, r=8, p=1,
  dklen=64`, random 16-byte salt per password). Parameters are configurable and validated
  through `RECONX_SCRYPT_N` (16384–262144, power of two), `RECONX_SCRYPT_R` (1–32),
  `RECONX_SCRYPT_P` (1–16) and `RECONX_SCRYPT_DKLEN` (32–128), with a hard scrypt memory
  cap of 128 MiB (16 MiB minimum) so memory-exhaustion configurations are rejected before
  hashing. The encoded hash stores `scrypt$N$r$p$salt$key`, so verification always uses the
  parameters embedded in that hash even after configuration changes; malformed, weak or
  unknown encoded hashes fail closed with `False`. Passwords/derived keys are never logged.
  New/changed passwords use the current validated configuration; existing hashes remain
  verifiable. Unknown usernames perform dummy scrypt work and return the same generic
  `401 Invalid username or password.` as bad passwords.
* Password policy: 12–256 chars, ≥3 of lower/upper/digit/symbol, must not contain username.
* Server-side sessions: 256-bit random token (`secrets.token_urlsafe(32)`), DB stores only
  SHA-256 hash; cookie `reconx_session` is `HttpOnly`, `SameSite=Strict`, `Path=/`, and
  `Secure` when HTTPS. TTLs: absolute 720 min / idle 30 min, configurable via
  `RECONX_SESSION_ABSOLUTE_MINUTES` / `RECONX_SESSION_IDLE_MINUTES`; expired sessions are
  revoked on lookup. `last_seen` updates idle expiry with 30 s write throttling.
* Logout revokes the session; password change revokes every active session for the user
  and clears the cookie; account disable revokes all sessions and blocks login; last active
  Super Admin cannot be disabled or demoted; Super Admin can also revoke all sessions for a
  user via `POST /api/admin/users/{user_id}/revoke-sessions`.
* Every revocation writes an explicit audit action: `auth.session_revoked` (single session:
  logout, idle/absolute expiry) or `auth.sessions_revoked` (password change, account
  disablement, administrative revocation/bulk), carrying actor where available, affected
  user id, reason (`logout`, `password_change`, `account_disabled`, `admin_revoke`,
  `absolute_expiry`, `idle_expiry`), timestamp, sessions revoked count and tenant context
  where relevant; never session tokens, CSRF tokens or passwords. Revocation is committed
  first and audit writes are best-effort (`best_effort_audit` / `audit_session_revocation`),
  so an audit storage failure cannot prevent safe session revocation (logged at warning).
* Login rate limiting: 5 failed attempts / 300 s window → 300 s lockout per hashed
  (username, peer); `429` with `Retry-After`; successful login clears the counter.
* API documentation: `/api/docs`, `/api/redoc` and `/api/openapi.json` are disabled by
  default (404) in the normal runtime. Developers may opt in with
  `RECONX_ENABLE_API_DOCS=1` (or `create_app(enable_api_docs=True)`), which is explicitly a
  development configuration and not recommended alongside live client data.
* Pre-auth CSRF: `GET /api/auth/status` sets HttpOnly `reconx_preauth` cookie and returns
  a CSRF token; login requires matching cookie + `X-CSRF-Token` header.
* Secrets/passwords/raw session tokens/CSRF tokens are never logged or stored in audit
  details (tested).

### 2.3 CSRF / request protection

* Central middleware rejects mutating API requests without a valid `X-CSRF-Token` matching
  the server-side session row (`403 invalid_csrf`); login validates the pre-auth
  double-submit pair. Non-mutating reads keep working without a CSRF token.
* Existing Host/DNS-rebinding guard, origin allowlist, rate limiting, CSP/security headers,
  SSRF/redirect/DNS-pinning protections remain in force and were not weakened.
* Cookie/session operations never use browser storage (`localStorage`/`sessionStorage`).

### 2.4 RBAC (enforced server-side)

| Capability | Super Admin | Client Admin | Security Admin | Client Viewer |
|---|---|---|---|---|
| Global administration (clients, users, roles, memberships) | ✅ | own-client project/memberships only | ❌ | ❌ |
| Access projects | all | all projects of own client | explicitly granted projects | explicitly granted projects |
| View scans/assets/findings/evidence/reports/comparisons | ✅ | ✅ | ✅ | ✅ |
| Create/cancel scans, generate reports | ✅ | ✅ | ✅ | ❌ |
| Export project bundle | ✅ | ✅ | ✅ (permitted project data) | ❌ |
| Import project bundle | ✅ | ✅ (own client workspace) | ❌ | ❌ |
| Global settings / global audit | ✅ | ❌ | ❌ | ❌ |
| Tenant audit | ✅ scoped/global | own workspace | own workspace | own workspace |
| Database backup/restore (host CLI only) | host admin only — not governed by web RBAC | same | same | same |

**Backup/restore permission boundary:** `reconx db backup` / `reconx db restore` (and
migration/restore CLI) are host-administrator operations, not web API endpoints. Access is
controlled by the host OS account/permissions (reconx data/backup files are mode 600 in
mode 700 directories); only trusted host administrators may run them. Web RBAC does not
grant or restrict host-level database maintenance, and no remote backup/restore API is
exposed. Do not add a remote restore endpoint without a separate security design.

`resolve_workspace()` validates membership from DB, never frontend workspace claims;
unknown/unassigned/foreign workspaces and cross-client resource IDs return non-disclosing
`404 not_found`; role failures return `403 forbidden`. Audit events include actor/user,
action, outcome, tenant context where applicable; permission changes, client/project
creation, memberships, scans, cancellation, reports, import/export, login failures and
cross-client denial attempts are logged. Non-Super Admin audit queries are tenant-scoped;
Super Admin sees global events (and may narrow to a workspace).

### 2.5 API protection inventory

Public: `GET /api/health`, `GET /api/auth/status`, `POST /api/auth/login`.

Authenticated session required:
* Auth: `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/password`.
* Tenant-scoped (membership + `X-Client-Id`/`X-Project-Id` headers; server validates):
  `GET /api/meta`, `GET /api/dashboard`, `/api/scans` (list/create/read/results/graph/log/
  cancel), `/api/scans/{id}/reports`, `/api/scans/{base}/compare/{other}`, `/api/reports`,
  `/api/reports/{id}/download`, `/api/search`, all `/api/intel/*` routes, `/api/exports`,
  `/api/exports/{id}/download`, `/api/imports`.
* Global Super Admin only: `GET /api/settings`, `PUT /api/settings`, `/api/admin/clients`
  (create/list), `/api/admin/users*`, client/project membership management; client admins
  may create projects and manage project memberships within their own client.
* `GET /api/audit`: authenticated; tenant-scoped for non-Super-Admin.
* All lists/aggregations/search/dashboard/intel queries filter by both `client_id` and
  `project_id`; no global fallback. Report/export downloads resolve DB ownership first.

### 2.6 Background worker isolation

`ScanJobContext(scan_id, client_id, project_id, initiated_by_user_id)` is a frozen
dataclass created by the API from the authenticated workspace and persisted scan row.
`Orchestrator.submit(job)` verifies context at execution start and before every module;
`_execute` refuses mismatched jobs (leaves scan queued), checks job tenant before marking
failed/completed; cancellation accepts optional expected client/project and refuses
mismatches; worker threads get immutable `ModuleContext` fields; the ORM flush hook
inherits scan ownership for modules/logs/evidence/findings and raises on any attempted
substitution. Global `_jobs` map is keyed by scan ID and cleared on shutdown. Cross-tenant
job cancellation/status is impossible via API (404) and direct context checks (None/false).

### 2.7 Client filesystem storage

`~/.local/share/reconx/clients/{client_id}/` with `client.json`, `scans/`, `reports/`,
`evidence/`, `exports/`. Directory modes `700`, sensitive files `600`. All path
components are generated server-side; `safe_client_path()` uses integer client IDs,
canonical resolve and containment checks, rejects absolute paths, `..`, symlink components
and escapes. Reports/exports resolved by authenticated DB ID only; raw client directory
paths are not returned in APIs. Original report tree and legacy report files remain intact.

### 2.8 Import/export security

ZIP bundle with exactly `manifest.json` + `bundle.json`; manifest includes schema version,
size and SHA-256 of manifest entry and bundle. Import checks file magic, fixed entry names,
duplicates, absolute/traversal paths, symlink entries, encrypted entries, compressed size
≤20 MiB, uncompressed total ≤100 MiB, per-entry ≤50 MiB, compression ratio ≤200 (for
entries >4 KiB), entries ≤4; verifies manifest hashes/size before parsing JSON; validates
schema/version, ownership metadata consistency, row limits, integer/date types; rejects raw
SQLite/non-ZIP; allocates new IDs and stores original IDs in `scan.options_json.import`
provenance; never overwrites existing scans; repeated imports create fresh IDs; audits
export/import; exports stored with SHA-256 in DB and mode 600. Import requires
Super Admin/Client Admin; export requires a write role (not Viewer).

---

## 3. Authentication, CLI and administration guide

```bash
# after install or upgrade, with the server stopped for CLI bootstrap if possible
reconx auth init --username admin          # prompts twice; creates first Super Admin
reconx start --no-browser                 # serves 127.0.0.1:<port>
# browser: sign in at http://127.0.0.1:<port>/ ; select client/project in header
reconx auth login --username admin        # prompts; stores mode-600 CLI session
reconx scan example.com --wait            # uses stored session + default workspace
reconx reports --json
reconx auth logout                        # removes CLI session file
```

Admin UI (`/admin`): Super Admin sees clients/projects/users/memberships/role toggles;
Client Admin sees own client's projects and project membership grants; Security Admin and
Client Viewer do not see the admin entry and receive server-side 403/404 if called
directly. Settings (`/settings`) is Super Admin only; Account & Password (`/account`) is
available to every signed-in user. Clients are created with Super Admin; projects by
Super Admin or the client's Client Admin; users by Super Admin; client memberships
(Client Admin/Security Admin/Client Viewer) by Super Admin; project grants by Super Admin
or Client Admin for users already in the client.

Frontend: login page, AuthContext, WorkspaceContext, client/project selectors, role-aware
navigation, access-denied page, session-expiry handling, workspace switch aborting
in-flight requests + incrementing generation + remounting route content (`key=workspaceKey`)
and refetching, admin UI, account/password page, Reports page using DB-ID downloads plus
project export/import UI. Auth tokens are memory/cookie only; no `localStorage`/
`sessionStorage` persistence.

## 4. Migration, backup/restore and live gate

* **No live migration has been performed.** The live DB remains revision `0002`; the running
  v0.8.0 service and ports 8000/8001/8080 are untouched.
* Scratch validation uses temporary `RECONX_DATA_DIR`/`RECONX_CONFIG_DIR`: fresh 0001→0003
  and 0002→0003 upgrades, legacy backfill, composite-FK checks, report-file copy hash
  verification, backup/restore round-trip and migration test are automated.
* **Exact live-copy scratch test (latest run):** copied the live DB via SQLite online backup
  API to a disposable scratch directory (live DB SHA-256 confirmed unchanged:
  `a39020432870ff54c66174bf4b58ac0c84bedc47278505ff458250a659ebc138`) and copied the live
  report tree; upgraded `0002 → 0003` with `PRAGMA integrity_check=ok`.
  Before/after counts identical: 21 scans, 6 targets, 509 evidence, 97 findings, 87 report
  DB rows, 42 audit rows, 18 security_headers, 85 scan_modules, 276 scan_logs, 310
  dns_records, 2000 subdomains. Legacy client id 1 (`Legacy Workspace — Unassigned`,
  `is_legacy=1`) / project id 1 (`Unassigned Legacy Scans`); zero null/foreign ownership
  across scans/targets/evidence/findings/reports/security_headers. All 85 original report
  files copied with 85/85 SHA-256 matches, 0 missing, originals preserved; documented
  87-row/85-file drift preserved; 31 SQLite tables including `alembic_version` (30 app
  tables).
* Pre-migration backup: `reconx-20261222-060052-attack-surface-phase0.db` (mode 600, revision
  0002, 21 scans, 509 evidence, 41 audit rows at capture; verified). Live DB changed only by
  a later audit row? Live baseline was rechecked at Gate A (42 audit rows live vs 41 backup).
* Live migration procedure (only after explicit approval):
  1. Stop ReconX (`reconx stop`) and verify ports 8001/8000/8080 ownership.
  2. Take a fresh verified online backup (`reconx db backup --label phase9-pre-migration`)
     and record SHA-256/counts.
  3. Run `reconx db migrate` (applies `0003_multi_client_isolation` with automatic backup).
  4. Verify `PRAGMA integrity_check=ok`, revision `0003`, all legacy rows non-null ownership,
     legacy report copies SHA-256 match, 87 report DB rows/85 files drift preserved, and
     `reconx db status` shows 30/30 tables.
  5. Start ReconX, run the dedicated security/acceptance suite and manual login/workspace
     checks; only then declare the live upgrade complete.
* Restore remains: `reconx db restore <backup>` (server stopped; validates integrity and
  keeps `pre-restore` safety copy); migration/restore preserve original IDs, timestamps,
  evidence, report metadata and original files.

## 5. Validation evidence

**Confirmed background test results (final):**

| Run | Result | Exit |
|---|---|---|
| Initial full regression | `629 passed, 6 warnings in 425.47 s` | 0 |
| Full suite including Phase 9 | `643 passed, 7 warnings in 469.82 s` | 0 |
| Dedicated Phase 9 suite after final asset assertion | `15 passed, 2 warnings in 33.13 s` | 0 |
| Slow tests separately (`-m slow`) | `3 passed, 641 deselected, 1 warning in 45.65 s` | 0 |
| Gap-closure full suite | `719 passed, 7 warnings in 469.49 s` | 0 |
| Gap-closure slow tests separately | `3 passed, 716 deselected, 1 warning in 46.34 s` | 0 |
| Gap-closure Phase 9 security + browser | `90 passed, 2 warnings in 42.86 s` | 0 |
| Frontend `tsc --noEmit` / `npm run build` final | pass / `✓ built in 595 ms` | 0 |

No failures or new actionable issues in those runs. The remaining audit findings in §8 are
requirement/coverage gaps, not test failures.

* **Full backend regression (first rerun after implementation):** 629 passed, 6 warnings,
  425.47 s (prior baseline 629 tests). Files fixed during Step 2: authenticated fixture,
  migration/report path updates, admin routes (mounted under `/api/admin`) and
  `needs_setup` (counts non-system users); see git diff.
* **Phase 9 security suite (`backend/tests/test_phase9_security.py`):** 15 tests covering
  authentication, sessions/logout/password/disable/last-super-admin, login rate limit and
  CSRF, full cross-client API matrix, RBAC/project membership/role escalation, DB composite
  FK/non-null/immutability, worker immutable context + substitution + cancellation guard +
  module context, filesystem permissions/traversal/symlink/report downloads, export/import
  valid path + tampering/path/symlink/duplicate/bomb/schema/ownership attacks, audit scoping
  and secret-free logs, built frontend asset and source checks.
* **Final full suite (including new security suite):** `643 passed, 7 warnings in 469.82 s`
  for the full run (base regression + 14 Phase 9 tests, including the 3 slow tests). One
  additional built-frontend asset assertion was added to the Phase 9 suite afterward; the
  final dedicated suite rerun passed **15/15 in 33.13 s** (`15 passed, 2 warnings`). All
  644 unique tests are green across those runs.
* **Slow tests (`-m slow` separately):** `3 passed, 641 deselected, 1 warning in 45.65 s`
  (fixed `test_install.py` clean_env to clear inherited `RECONX_DATA_DIR`/`RECONX_CONFIG_DIR`
  and bumped installer version string to `0.9.0`).
* **Frontend production build (`npm run build` = `tsc --noEmit && vite build`):**
  passed, `✓ built in 834 ms`; `dist/assets/index-sSHh9-UK.css` 60.51 kB,
  `dist/assets/index-DakjMwcK.js` 1,173.45 kB (chunk-size advisory only); login/auth/
  workspace/admin/report-export/import assets included and asserted by tests.
* **Browser acceptance (isolated temporary server on 127.0.0.1:8123, temp DB):**
  verified login page/CSRF login, dashboard, Admin UI client creation + project creation,
  workspace selector switch (client/project change + refetched admin data with new
  X-Client-Id/X-Project-Id), Reports page (DB-ID download UI, project export/import UI),
  server-side session revocation → session-expired login message, re-login, sign-out, no
  localStorage/sessionStorage entries. Temporary server stopped; live ports untouched.
* **Database/livestate checks:** live DB SHA-256 unchanged and revision `0002`; scratch
  fresh migration, legacy backfill, backup/restore tests green; report-copy SHA-256
  verified; composite FK and ownership tests green.
* **Known pre-existing issue preserved:** 87 report DB rows vs 85 report files in the live
  data; not repaired or deleted.

## 6. Known limitations / remaining risks / readiness

* Live DB has **not** been migrated; running live v0.8.0 remains single-tenant until the
  separate approval/migration gate above is executed. Do not point users at the new code
  with the old DB without migrating.
* Legacy scans are all in `Legacy Workspace — Unassigned` / `Unassigned Legacy Scans` (plus
  the locked system user `legacy-import`). Ownership was intentionally not inferred; manual
  reassignment is required after live migration. The legacy workspace is visible to Super
  Admins and must be handled carefully.
* `clients/<id>/client.json` and the CLI session file `~/.config/reconx/cli-session.json`
  are sensitive local files (mode 600); protect OS accounts/backups. CLI sessions are
  bearer sessions until `reconx auth logout` or expiry.
* Login rate limiting is in-process memory only (resets on restart; loopback single-process
  deployment). Session TTLs and password work factors are environment-configurable
  (`RECONX_SESSION_*`, `RECONX_SCRYPT_*` with validated bounds and a 128 MiB memory cap);
  existing hashes store their own parameters and keep verifying after config changes. New
  and changed passwords use the current configuration; proactively rehashing existing
  hashes after a cost increase is not automated (optional future maintenance).
* Report regeneration replaces report files but does not delete prior `reports` DB rows;
  existing drift remains documented and should be reconciled deliberately, not silently.
* No external JS unit-test runner exists; frontend is validated by TypeScript, production
  build, source/asset assertions, manual browser acceptance and the automated headless
  Chromium stale-response test (`test_phase9_frontend_browser.py` +
  `frontend/tests/workspace_switch_browser.mjs`). Backend tests are direct API/DB tests and
  include the dedicated Phase 9 security suite.
* No commit/push/tag was made. All work remains in the preserved dirty working tree for
  review; **recommended next action:** review `git diff`, run final validation, obtain
  explicit approval for a live-migration window, then commit/tag per release policy.

## 7. Final report checklist

1. Starting branch/commit: `feature/security-headers` @ `076c1e9`.
2. Working tree preserved: dirty Phase 9 files intact; nothing reset/cleaned/stashed.
3. Backend completed: models/migration/backfill, auth/sessions/CSRF, RBAC/admin APIs,
   scoped APIs, storage, import/export, worker context, CLI, tests.
4. Frontend completed: login/AuthContext/WorkspaceContext, selectors, role nav, admin UI,
   account/password, session expiry, Reports download/export/import, build.
5. Migration validation: scratch migration backfill/legacy copy/FK/restore verified; live
   migration not run.
6. Authentication results: see §5; dedicated security tests.
7. RBAC results: see §5 and role matrix §2.4.
8. Client isolation results: see §5; cross-client 404/tenant-scoped queries.
9. Worker isolation results: immutable context/substitution/cancel/child ownership tests.
10. Filesystem security results: 700/600, containment, traversal/symlink/DB-ID tests.
11. Import/export security results: manifest/hash/path/symlink/duplicate/size/schema/
    ownership/role/provenance tests.
12. Full backend regression after gap closure: **719 passed, 7 warnings in 469.49 s**;
    dedicated Phase 9 security + automated browser suite: **90 passed, 2 warnings in
    52.97 s** (Phase 9 security tests include the exhaustive registered-route inventory,
    scrypt config matrix, session-revocation audit events/best-effort write failure,
    safe rejected-import auditing and API-docs default-off).
13. Slow tests: **3 passed, 716 deselected, 1 warning in 46.34 s**.
14. Frontend build: `npm run build` = `tsc --noEmit -p tsconfig.json` + `vite build`
    passed (`✓ built in 999 ms`, bundle `index-BWUg193p.js` / `index-sSHh9-UK.css`);
    no standalone frontend unit-test runner configured; automated browser test green.
15. Browser acceptance: manual temp-instance UAT plus automated headless Chromium
    workspace-switch stale-response test completed (see §5).
16. Known issues: live migration pending explicit approval; legacy assignment manual;
    report drift preserved; in-process rate limiter; stale report DB rows on regeneration;
    rate-limit counter resets on restart.
17. Remaining risks: operating old DB with new code before migration is unsupported;
    protect legacy workspace and CLI bearer session; backups of client data are
    confidential; loopback binding remains required; scrypt params must stay within
    reviewed bounds (memory cap enforced).
18. Ready for separate live-migration approval: **YES — final read-only audit verdict is
    READY FOR LIVE MIGRATION APPROVAL (§8)**; live migration itself is still NOT RUN and
    requires explicit operator approval, fresh verified backup, stopped server and release
    process. No commit/push/tag yet.

## 8. Final read-only acceptance audit (implementation inspection)

Verdict: **READY FOR LIVE MIGRATION APPROVAL**.

All five mandatory gap-closure items and both optional hardening items in the prior audit
are closed. Latest validation: full backend suite **719 passed, 7 warnings in 469.49 s**;
dedicated Phase 9 security + automated browser suite **90 passed**; slow tests **3 passed**;
frontend `npm run build` (`tsc --noEmit` + `vite build`) passed. The live database was not
modified (still revision `0002`, same SHA-256) and no live migration was run. This verdict
means the implementation and test evidence are ready for the operator to consider a separate
live-migration approval; it is not an automatic approval or a claim that tests alone prove
security. Non-blocking operational risks remain listed in §6.

### Requirement matrix (audited against source, tests and scratch evidence)

| Requirement | Verdict | Evidence |
|---|---|---|
| Frontend login / AuthContext / auth state | PASS | `frontend/src/pages/LoginPage.tsx`, `AuthContext.tsx`; browser acceptance recorded in §5; `test_frontend_assets_and_source_cover_phase9_controls` verifies built/dist + source markers and no token storage. |
| Frontend logout / session-expiry / logout removal | PASS | `AuthContext.logout` calls `api.logout` + clears API/session memory; browser revocation test showed expired message/login page. |
| WorkspaceContext / workspace selector / client-project switching | **PASS** | `frontend/src/WorkspaceContext.tsx`, `Layout.tsx` keyed Outlet, `api.ts` abort + generation; manual browser acceptance in §5; automated headless-Chromium stale-response test `tests/test_phase9_frontend_browser.py::test_workspace_switch_aborts_and_rejects_stale_response_in_browser` (driver `frontend/tests/workspace_switch_browser.mjs`): logs in, loads A, holds delayed A `/api/dashboard`, switches to B, confirms B dashboard + `/api/intel/domain` requests carry B headers, resolves stale A (98765/marker payload), asserts marker never appears in B UI and B selector/DOM remain correct. |
| Role-aware navigation & access-denied page | PASS | `Layout.tsx` filters by `canWrite`/`canAdmin`/`isSuperAdmin`; `App.tsx` route guards; `AccessDenied.tsx`; backend role tests in `test_phase9_security.py::test_project_membership_and_role_enforcement`. Runtime browser check was Super Admin only; role visibility covered by static/source checks + backend enforcement. |
| Admin UI clients/projects/users/memberships/roles | PASS | `frontend/src/pages/AdminPage.tsx`, `api.ts` `/api/admin/*`; browser acceptance created client/project; backend permission tests. |
| Account/password workflow | PASS | `frontend/src/pages/AccountPage.tsx`, `api.authPassword`; backend `test_password_change_revokes_sessions_and_policy`. |
| Authentication: login, generic errors, rate limit, logout, session expiry, disabled users, password change, last-super-admin | PASS | `core/auth.py`, `routes/auth.py`; `test_login_generic_errors_session_storage_and_logout`, `test_login_rate_limit_and_login_csrf`, `test_session_expiry_and_disabled_user`, `test_password_change_revokes_sessions_and_policy`, `test_no_default_accounts_and_tokens_not_logged`. |
| Session lifecycle (create / idle+absolute expiry / logout / password-change / disable / admin revoke) | **PASS** | `core/auth.py` `create_session`, `lookup_session`, `revoke_session`, `revoke_all_user_sessions`, TTL env `RECONX_SESSION_ABSOLUTE_MINUTES`/`RECONX_SESSION_IDLE_MINUTES`; `routes/auth.py` + `routes/admin.py`; tests `test_session_expiry_and_disabled_user`, `test_password_change_revokes_sessions_and_policy`, `test_login_generic_errors_session_storage_and_logout`, `test_session_revocation_audit_password_disable_and_admin_bulk`. |
| Scrypt per-user salts + scrypt storage | PASS | `core/auth.py:131-148`; `test_login_generic_errors_session_storage_and_logout` checks hashed session storage; password hashes scrypt encoded. |
| Scrypt work factors **configurable** | **PASS** | `backend/reconx/core/auth.py`: `ScryptParams`/`DEFAULT_SCRYPT`, `scrypt_params()`/`validate_scrypt_params()`, env `RECONX_SCRYPT_N/_R/_P/_DKLEN` with power-of-two/range checks and 16–128 MiB memory boundary, `maxmem` passed to OpenSSL; encoded `scrypt$N$r$p$salt$key` stores parameters and `verify_password()` uses them, not current env (invalid config still verifies existing hash). Tests: `test_scrypt_defaults_custom_params_and_hash_compatibility`, `test_scrypt_validate_bounds_and_invalid_encoded_hashes`, `test_scrypt_rejects_invalid_or_memory_exhausting_config` (11 invalid cases); docs README Configuration + §2.2. |
| Session cookie/CSRF/origin protections | PASS | `routes/auth.py` cookie flags; `api/app.py:140-226` Host/Origin/CSRF; `test_csrf_and_origin_protection`, `test_login_rate_limit_and_login_csrf`; read path without CSRF remains 200. |
| Session revocation audit event | **PASS** | `core/auth.py` `audit_session_revocation()`/`best_effort_audit()`; routes `auth.py` logout/password-change, `admin.py` disable/`POST /api/admin/users/{id}/revoke-sessions`, `lookup_session` expiry all emit `auth.session_revoked` (single: logout/absolute/idle expiry) or `auth.sessions_revoked` (password_change/account_disabled/admin_revoke) with actor, affected user, reason, sessions count, tenant context, no tokens; commit-before-best-effort-audit. Tests: `test_session_revocation_audit_logout_and_expiry`, `test_session_revocation_audit_password_disable_and_admin_bulk`, `test_session_revocation_survives_audit_failure`; documented §2.2. |
| Written audit of all protected API routes / unauthorized access matrix | **PASS** | `tests/test_phase9_security.py` now defines explicit `ROUTE_CLASSIFICATION` for all **57** OpenAPI operations (Public / Authenticated / Authenticated and project-scoped / Super Admin only / Role-restricted); `test_route_inventory_is_complete_and_classified` asserts exact equality with `app.openapi()` so any new route fails collection/inventory coverage; parameterized `test_every_protected_route_rejects_unauthenticated` covers every protected method/path (54) with anonymous 401 + generic body + wrong-method (PATCH) 401; `test_public_exceptions_are_explicit_and_invalid_methods_rejected` tests health/status/login pre-auth CSRF/bad-cred generic/dynamic invalid scan id; `/api/auth/logout` and `/api/auth/password` included. Docs `/api/docs`, `/api/redoc`, `/api/openapi.json` are disabled by default (404); `test_openapi_docs_disabled_by_default_and_dev_enabled` verifies opt-in dev config. |
| All protected API endpoints / no global fallback | **PASS** | Route inventory in `api/routes/*.py` and `app.py`; tenant filters in `dashboard.py`, `search.py`, `intel.py`, `scans.py`, `reports.py`, `transfers.py`; `test_tenant_isolation_api_matrix`, exhaustive route inventory test, existing full suite. `/api/docs`, `/api/redoc`, `/api/openapi.json` disabled by default unless `RECONX_ENABLE_API_DOCS=1` (dev only). |
| RBAC four roles and project membership | PASS | `core/auth.py:45-60,450-512`, `api/deps.py`; `test_project_membership_and_role_enforcement`, `test_tenant_isolation_api_matrix`; cross-tenant 404/403 assertions. |
| Client isolation / non-disclosing ID substitution | PASS | `test_tenant_isolation_api_matrix`: scans/details/results/graph/log/cancel/reports/download/compare/search/dashboard/intel/audit/exports/workspace headers. |
| Worker immutable tenant context & substitution rejection | PASS | `core/orchestrator.py` frozen `ScanJobContext`, `_execute`/`_finalize`/`request_cancel` guards; `test_worker_immutable_context_preserved_and_substitution_rejected` checks job/module/log/evidence ownership and mismatch. |
| Client filesystem isolation / 700/600 / traversal / symlink | PASS | `core/storage.py`; `test_filesystem_permissions_containment_and_report_download`; scratch legacy copy 85/85 SHA matches; report/export routes use DB IDs + `safe_client_path`. |
| Import/export security | **PASS** | `core/transfer.py`, `api/routes/transfers.py`; `test_import_export_security` (valid, tamper, traversal, absolute, symlink, duplicate, zip bomb, size, malformed JSON, unknown schema, ownership mismatch, roles, repeated import, ID provenance, no overwrite). Rejected imports (role denial, malformed archive, manifest mismatch/tamper) emit safe `import.failed` audit rows with actor, client/project, outcome=failure, failure_category, status_code, never payload bytes/secrets: `_audit_import_failure`, `test_rejected_imports_audited_with_safe_categories`, and role-denial assertion in `test_project_membership_and_role_enforcement`. |
| Composite FKs / non-null ownership / immutability | PASS | `0003_multi_client_isolation.py`, `db/models.py`, `db/tenant.py`; `test_database_composite_fk_non_null_and_immutability`, scratch live-copy ownership/null checks, full suite `test_db.py`. |
| Migration preservation & report-copy hashes | PASS (scratch); live NOT RUN | Scratch live-copy migration: 21 scans/6 targets/509 evidence/97 findings/87 report rows/42 audit rows preserved; 85/85 copied report files SHA match; 0 missing; 87-row/85-file drift preserved; live DB hash unchanged and revision 0002. Live migration prohibited until approval. |
| Report download authorization | PASS | `api/routes/reports.py:42-101`; DB-ID-only `/api/reports/{id}/download`, ownership/membership check, safe canonical reports path, symlink/containment checks; `test_reports_listing_and_download`, `test_tenant_isolation_api_matrix`, `test_filesystem_permissions_containment_and_report_download`; no `/api/reports/file` path API in dist. |
| Automated stale-response test | **PASS** | `backend/tests/test_phase9_frontend_browser.py::test_workspace_switch_aborts_and_rejects_stale_response_in_browser` + `frontend/tests/workspace_switch_browser.mjs` (headless Chromium, deterministic controlled fetch promise, ignores abort on purpose; workspace A delayed response cannot overwrite B; B requests verified; standalone 1 passed in 6.30 s and included in full run). |
| Full regression | **PASS** | Full backend suite after gap closure: **719 passed, 7 warnings in 469.49 s, exit 0**; slow separately: **3 passed, 716 deselected in 46.34 s, exit 0**; Phase 9 security + browser suite: **90 passed, 2 warnings in 42.86 s, exit 0**. |
| Frontend production build/typecheck | **PASS** | `npm run build` (`tsc --noEmit -p tsconfig.json && vite build`) passed, `✓ built in 595 ms` on final run, assets `index-BWUg193p.js` / `index-sSHh9-UK.css`; full suite includes `test_frontend_assets_and_source_cover_phase9_controls`. No standalone JS unit/lint runner configured; automated browser test covers workspace switching. |
| Backup/restore permission boundary | **PASS (documented host boundary)** | No backup/restore web API exists (`grep` of `api/` finds only startup auto-migration backup message). README §Backups + §2.4 role matrix explicitly document `reconx db backup/restore` as host-administrator CLI operations governed by host OS account/filesystem permissions (700 dirs/600 files), not web RBAC; no remote restore endpoint added. `test_db.py` backup/list/retention/restore roundtrip/safety copy pass; live migration gate requires fresh backup. |

### Gap-closure evidence (all mandatory + optional items closed)

1. **Configurable scrypt work factors — CLOSED.** `RECONX_SCRYPT_N/_R/_P/_DKLEN` validated
   with bounded ranges and a 128 MiB memory cap; defaults `N=16384, r=8, p=1, dklen=64`;
   parameters stored in each `scrypt$N$r$p$salt$key` hash and verification uses the stored
   parameters even after config changes. Tests cover defaults, custom valid params, 11
   invalid/memory-exhaustion cases, existing-hash compatibility after config changes,
   malformed encoded hashes; docs updated (README Configuration + §2.2). No password/derived
   key logging; OpenSSL `maxmem` accounts for internal overhead.
2. **Exhaustive unauthenticated API route inventory/tests — CLOSED.**
   `ROUTE_CLASSIFICATION` enumerates all 57 registered operations with explicit categories
   and a guard test fails if `app.openapi()` differs; all 54 protected operations are
   parameterized unauthenticated-401 tests, including wrong-method PATCH rejection, plus
   explicit public exception tests for `/api/health`, `/api/auth/status`, `/api/auth/login`
   (pre-auth CSRF and generic bad credentials), dynamic invalid scan id, logout/password.
3. **Session-revocation audit events — CLOSED.** Explicit `auth.session_revoked` /
   `auth.sessions_revoked` actions cover logout, password change, account disablement,
   idle/absolute expiry, administrative revocation and bulk revocation, with actor, affected
   user, reason, count, tenant context, timestamp and no token/CSRF/password material.
   Revocation commits first; audit is best-effort and tested with simulated audit failure
   (`test_session_revocation_survives_audit_failure`) so revocation remains effective.
4. **Automated workspace-switch behavioral test — CLOSED.** New
   `tests/test_phase9_frontend_browser.py` starts a temp loopback server + headless Chromium
   driver `frontend/tests/workspace_switch_browser.mjs` with deterministic `window.fetch`
   interception: logs in as user with clients A/B, loads A, holds A `/api/dashboard`, switches
   to B, asserts B dashboard + `/api/intel/domain` requests carry B's headers, resolves the
   delayed A response (with marker target `stale-a-marker.example` + inflated count), asserts
   no stale marker/data appears in B UI and B selectors/DOM stay correct. Runs inside the
   full suite and standalone (1 passed in 6.30 s); fails on stale data leakage.
5. **Backup/restore permission boundary — CLOSED.** Documented as host-admin CLI only, OS
   permission-controlled and outside web RBAC; inspected API (no backup/restore web endpoints)
   and did not add any remote restore API. Role matrix + README updated; CLI backup/restore
   tests remain green.
6. **Optional hardening — CLOSED.** `/api/docs`, `/api/redoc`, `/api/openapi.json` are
   disabled by default (404) with opt-in `RECONX_ENABLE_API_DOCS=1` /
   `create_app(enable_api_docs=True)` for development only; test verifies default-404 and
   dev-200. Rejected imports are audited with safe `failure_category` + `status_code`, actor,
   client/project, outcome failure, and no archive contents/raw payload/secrets; role-denied,
   malformed and manifest-tampered imports covered by tests.

### Residual (non-blocking) notes

* Controlled live migration was completed later under explicit approval (§9); live DB is
  revision `0003` with pre-migration backup `reconx-20261222-153406-phase9-pre-live-migration.db`
  (SHA-256 `7593240c…a18ff`) and verified historical preservation.
* Frontend has no standalone JS unit-test framework; TypeScript/build, source/asset
  assertions, manual browser UAT and the automated headless stale-response browser test are
  the evidence. Browser test requires `node` + Chromium/Chrome and skips only if absent.
* Rate limiter is in-process; legacy workspace requires manual post-migration custody; report
  drift (87 rows vs 85 files) is intentionally preserved; proactive rehash after future scrypt
  cost increases is not automated.

**Final verdict: READY FOR LIVE MIGRATION APPROVAL — no mandatory gap remains open; the
subsequent controlled live migration was completed per §9 (no commit, push or tag).**

## 9. Controlled live migration execution (2026-12-22 UTC)

* **Authorization / state:** repository `/home/xiotz/ReconX`, branch
  `feature/multi-client-isolation` @ `076c1e9`, 67 preserved dirty paths; no reset, clean,
  stash, commit, push or tag. Source backup:
  `/home/xiotz/reconx-backups/ReconX-phase9-working-tree-20261222T153136Z.tar.gz`
  (SHA-256 `1cfb0da881db0e7b6c419917353765be4e2936a70a8d3f786d50cfa8e60fb7e8`, verified
  archive listing including all uncommitted changes).
* **Preconditions:** live DB pre-stop SHA-256
  `a39020432870ff54c66174bf4b58ac0c84bedc47278505ff458250a659ebc138` matched the approved
  baseline, revision `0002`, `integrity_check=ok`, 23 tables / 85 report files. ReconX PID
  `2695185` (`python -m reconx.server --host 127.0.0.1 --port 8001`) was the only live DB
  process; stopped with `reconx stop`, no DB handles remained; ports `8000` (pid `1730741`)
  and `8080` (pid `1730740`) were not touched. Clean SQLite WAL checkpoint updated the
  on-disk file hash to `421e9e…d907` before backup (same logical data; verified by backup
  digest and baseline counts).
* **Fresh backup before migration:** SQLite online-backup API to
  `/home/xiotz/.local/share/reconx/backups/reconx-20261222-153406-phase9-pre-live-migration.db`
  (mode 600, revision `0002`, `integrity_check=ok`, SHA-256
  `7593240c49d774bfb53aeae61ad71f873b490d7090dde26460fd77cf74da18ff`); all rows and
  existing-column digests matched the live DB; all pre-migration counts matched.
* **Migration:** `backend/.venv/bin/alembic -c alembic.ini upgrade 0003` (only pending
  revision `0002 → 0003_multi_client_isolation`) exited `0`; output captured at
  `/home/xiotz/reconx-backups/phase9-live-migration-output-20261222T153441Z.log`. Two earlier
  invocations using revision slug/range syntax (`upgrade 0003_multi_client_isolation` and
  `upgrade 0002:0003`) were rejected by Alembic before changing the DB (exit 255; revision
  and hash rechecked `0002`/unchanged); no unrelated migration ran.
* **Post-migration validation (immediately after upgrade):** revision `0003`,
  `integrity_check=ok`, `PRAGMA foreign_key_check=[]`, 31 SQLite tables (30 app tables plus
  `alembic_version`), all 22 pre-existing data/setting tables plus `audit_logs` counts
  unchanged, existing-column digests identical for every pre-existing row (IDs, timestamps,
  payloads preserved), audit rows 42 → 42 (before bootstrap), 85/85 original report files
  unchanged and 85/85 copied to `clients/1/reports` with matching SHA-256, documented
  87-row/85-file drift preserved. All tenant rows non-null and owned by legacy client 1 /
  project 1; no cross-client project refs; composite-FK probe on a throwaway copy rejected
  mixed-client/null ownership; legacy labels `Legacy Workspace — Unassigned` /
  `Unassigned Legacy Scans` and locked `legacy-import` user intact.
* **Server and smoke validation:** launcher `reconx start --no-browser` chose free
  `127.0.0.1:8001` (8000 occupied by untouched user server), PID `3811503`, version
  `0.9.0`, revision `0003`. First Super Admin bootstrapped via approved interactive CLI
  (`admin`, generated credential mode 600 at
  `/home/xiotz/reconx-backups/phase9-live-superadmin-20261222T153552Z.json`; password not
  recorded in logs/docs). Read-only smoke passed: health, login, Super Admin `/auth/me`,
  legacy workspace visibility, admin clients/projects list, dashboard (21 scans), scan
  listing (21 total; 20 returned by default limit), scan detail/results, 18 security-header
  rows, 87 report rows / 85 files (nonzero report download HTTP 200, 12,623 bytes),
  exports list, settings, frontend current bundle `index-BWUg193p.js`, `/api/docs` and
  `/api/openapi.json` 404 by default.
* **Cross-client live validation:** created clearly labelled disposable workspaces via
  authenticated admin API: Client A `Phase 9 Validation Client A` (id `2`) / Project A
  `Phase 9 Validation Project A` (id `2`) and Client B `Phase 9 Validation Client B`
  (id `3`) / Project B `Phase 9 Validation Project B` (id `3`), plus disabled test users
  `phase9_val_a` (3), `phase9_val_b` (4), `phase9_val_both` (5), `phase9_val_viewer` (6).
  User A/B workspace lists only their client; own dashboards/scans/reports/search/security
  headers are empty; each user gets 404 on all other-client workspace endpoints
  (dashboard/scans/reports/security-headers/exports/search) and 404 on legacy scan/results
  and legacy report download. Viewer is `client_viewer` on A with a project A
  grant; list exports 200 empty, export write 403, import write 403, settings/admin users
  403, legacy report download 404. Automated live headless-Chromium workspace switch
  (user `phase9_val_both`): A loaded, delayed A dashboard response held, switched to B,
  B dashboard + `/api/intel/domain` requests carried B headers, stale synthetic A marker
  never appeared in B UI; `staleARejected=true`. All test users were disabled (sessions
  revoked); test workspaces retained clearly labelled (empty; no historical data touched).
  No delete API exists, so no destructive cleanup was improvised.
* **Post-validation final state:** live DB SHA-256
  `c7f2f61136f4ec673e072335aa869bd117ec77fb0f2846ddc2b02ba6f87064d4` (operations after
  migration add auth/audit/session/test identity rows; historical data digests unchanged).
  Counts: clients 3, projects 3, users 6 (admin active; 4 validation users disabled;
  legacy-import system disabled), client_memberships 5, project_memberships 1, sessions 10
  (all revoked; 0 active), exports 0, scan_comparisons 0; historical data: scans 21,
  targets 6, evidence 509, findings 97, reports 87, audit_logs 100 (42 historical rows
  untouched + 58 operational auth/smoke/validation audit rows), security_headers 18,
  scan_modules 85, scan_logs 276, dns_records 310, subdomains 2000, etc. Original reports
  85/85 unchanged; copies 85/85 matching; drift 87/85 preserved. All Super Admin sessions
  revoked (old session 401). Server running loopback-only `127.0.0.1:8001` pid `3811503`;
  `error.log` empty and no server errors after restart; `active_scans=0` (no new scans).
* **Rollback status:** not needed. Verified backup remains; restore procedure documented in
  §4/§6 and CLI `reconx db restore <file>` (server stopped) if ever required. No commit,
  push or tag made.


## 10. Post-acceptance local auto-session update (2026-12-22)

Per operator request, the browser login UI was removed while keeping the Phase 9
authentication, CSRF, session, RBAC and multi-client APIs working behind the scenes:

* `frontend/src/pages/LoginPage.tsx` and sign-out UI removed; `AuthContext` auto-enters
  via `GET /api/auth/local-session` on startup/session expiry; failure shows a local
  connection message (no form). `App.tsx` no longer routes a login page.
* `GET /api/auth/local-session` is loopback-only (`127.0.0.1`, `::1`, mapped IPv4);
  other peers return `403 local_only`. It signs in as the first active non-system Super
  Admin, or creates a reserved active `local-admin` Super Admin on a fresh database
  (unusable random password; no secret logged). Existing session cookie/CSRF/RBAC APIs
  and audit events remain unchanged; new audit actions `auth.local_login` /
  `auth.local_admin_created`.
* CLI launcher auto-obtains and stores a mode-600 local session in
  `~/.config/reconx/cli-session.json` when none exists; `reconx auth init/login/logout`
  remain available for explicit named accounts/CLI sessions.
* Tests: added `test_local_auto_session_only_loopback_and_creates_local_superadmin`;
  route inventory now covers 58 OpenAPI operations (54 protected + 4 public including
  local-session); browser stale-response test updated for auto-session (no login form).
  Full backend suite **720 passed, 7 warnings in 434.76 s**; Phase 9 security + browser
  suite **91 passed, 2 warnings in 46.61 s**; `test_launcher.py` **13 passed**;
  `tsc --noEmit` + `npm run build` passed (`index-hMn-nglH.js`).
* Live ReconX restarted from the updated working tree on loopback
  `http://127.0.0.1:8001` (new PID `3852715`; DB remains revision `0003`); live
  headless-Chromium auto-session workspace-switch check passed; CLI auto-session scan
  listing verified using an isolated temporary config dir. Changes are uncommitted at
  the time of this record; push remains blocked by missing GitHub credentials.


## 11. Post-acceptance UI simplification: Administration tab removed (2026-12-22)

The operator also asked to remove the Administration functionality tab. Removed the
sidebar `Administration` entry, the `/admin` route and `frontend/src/pages/AdminPage.tsx`
(and unused `RequireAdmin`/icon wiring). The backend `/api/admin/*` client/project/user/
membership APIs and server-side RBAC remain intact behind the scenes; Reports export/import
role gating remains. Frontend static marker test updated to assert the page/route/tab are
absent. `tsc --noEmit` + `npm run build` passed (`index-CKNI810_.js`); live browser
auto-session workspace-switch check passed and live index serves the new bundle with no
`Administration` text; backend/pytest route/security checks remain unchanged.
Live server stays `127.0.0.1:8001` (PID `3852715`), DB revision `0003`.


## 12. Post-acceptance UI simplification: Account & Password tab removed (2026-12-22)

Operator also asked to remove the Account & Password tab. Removed the sidebar
`Account & Password` entry, `/account` route, `frontend/src/pages/AccountPage.tsx`, and
unused frontend change-password API/AuthContext wiring. System nav now shows **Settings**
and **About ReconX**. Backend `/api/auth/password` and account/session APIs remain
enforced behind the scenes; backend tests unchanged. Frontend static marker tests updated
to assert page/route/tab absent; production build and live browser auto-session workspace
check run after rebuild.


## 13. Per-installation privacy model (2026-12-22)

Each person installing ReconX from GitHub runs a private local instance: data lives only
in that OS user's data directory (`~/.local/share/reconx/reconx.db`, reports and
`clients/` files; 700/600 permissions), while the Git repository carries source only
(`.gitignore` excludes `*.db`, `*.db-wal`, `*.db-shm`, `*.sqlite3`, `logs/`, `reports/`,
`backups/`). Fresh installs start with an empty database/workspace; local auto-session
creates `local-admin` if needed and dashboard queries filter by workspace ownership, so
a user on a separate machine/OS account never sees another person's searches. Sharing
one OS account/data directory shares that local DB by design; use separate OS accounts or
`RECONX_DATA_DIR` for separate people on one host.


## 14. Default dashboard port changed to 7070 (2026-12-22)

Repository default port is now **7070** (`backend/reconx/config.py` `AppConfig.port` and
`DEFAULT_CONFIG_TOML`, `config/config.example.toml`, server CLI help, README). Busy-port
fallback is `7071–7080`. Fresh installs write `port = 7070` into
`~/.config/reconx/config.toml`; existing installs keep their existing config until
changed (`port = 7070`), preserving custom port choices. Test
`test_default_port_is_7070` added. Live test machine was not moved automatically; local
update command updates config and restarts on 7070.


## 15. Infrastructure graph usability upgrade (2026-12-22)

Frontend-only improvement to `frontend/src/pages/GraphPage.tsx` (no graph API or
authorization changes):

- Deterministic layered layout (`computeLayout`) instead of a single radial cloud:
  target → subdomains/related assets → IP addresses → ports/CDN/WAF/technology/
  certificates, with columns wrapped at 12 rows to keep large scans navigable.
- Unresolved subdomains are hidden by default when a scan has more than 25 (scan #18:
  shows 10 of 259 nodes; badge explains the 249 hidden); search overrides the hidden
  state, and the "Show N unresolved subdomains" toggle expands all 259 nodes without
  errors.
- Search box filters nodes across label, type, subtitle, and stored data; type chips
  show counts and toggle visibility; "Fit view" uses `getViewportForBounds` against the
  live canvas width for deterministic framing after the explorer panel opens or closes.
- Clicking any graph node opens the “Graph explorer” Details panel with full node
  content (not truncated), external/internal links, evidence-backed connections limited
  to visible nodes (hidden connections counted), clickable connection rows, and a
  Directory tab with clickable searchable node list.
- Edge labels appear for tiny graphs or on hover/selection; selected node dims unrelated
  nodes/edges while highlighting direct neighbors; minimap is sized to avoid covering
  graph nodes; panel is collapsible side-by-side on desktop and stacked on narrow views.
- Browser-verified on live scan #18 (259 nodes / 261 edges): initial fit, search
  (`cloudflare.com` → 1 node), directory tab (10 entries), node click selection, Details
  content, unresolved toggle (259 rendered), and panel-open refit (max node right edge
  within canvas). Frontend `tsc --noEmit` and `npm run build` pass; targeted UI source
  marker assertions added to `test_phase9_security.py`.


## 16. Infrastructure graph: deduplicated port nodes (2026-12-23)

Reported during Telegram use: the graph showed repeated `443/tcp https`, `80/tcp http`,
and `8080/tcp http` cards when multiple IPs exposed the same port. Root cause was
`scan_graph()` keying each `OpenPort` row as `port:<ip>:<protocol>:<port>` and labelling
only the port/protocol, producing visually identical per-IP cards.

Fix in `backend/reconx/api/routes/scans.py`:

- Port nodes are aggregated into **one shared endpoint per `protocol:port`**:
  `port:tcp:80`, `port:tcp:443`, etc.
- Each exposing IP node links to the shared endpoint with an `exposes` edge (edges are
  deduplicated); every IP is preserved in `data.ips`, with `host_count`.
- `data.services`, `products`, `versions`, `states` retain distinct values across hosts;
  scalar fields remain for single-value compatibility.
- Frontend `GraphPage` subtitles show `N hosts · service · product version` and the
  Details panel lists the exposing IPs / aggregated values without duplicate cards.
- Updated `test_intel_p6_api.py`: 6 OpenPort rows across 3 IPs now yield 4 unique port
  nodes (`22`, `80`, `443`, `8443`), 6 `exposes` edges, `80/tcp http` with 2 hosts
  (`192.0.2.55`, `192.0.2.56`), `8443/tcp https-alt` with 2 hosts, and no duplicate node
  IDs or edge triples. Frontend `tsc --noEmit` + production build pass.


## 17. Target scan selector across all intelligence pages (2026-12-23)

Requested from Telegram: DNS Intelligence already had a Target dropdown to pick a
particular scan's results; the same selector was missing on the other intelligence
pages.

- Added shared `frontend/src/components/TargetScanSelect.tsx`:
  - `useIntelScanResults(fetchAll, fetchScan)` loads the unfiltered latest-per-target
    rows to derive selectable `scan_id` options (target, scan #, result count, scan
    created date), defaults to the newest scan, then fetches all rows for the selected
    scan via the API's `scan_id` query parameter.
  - Selector stays visible while the chosen scan reloads; Refresh reloads both options
    and selected scan; errors preserve the selector.
- Wired into all ten pages: Domain Intelligence, IP Intelligence, Subdomain Discovery,
  WAF Detection, Security Headers, CDN Detection, Technology Fingerprinting, TLS/SSL
  Analysis, Email Security, Related Assets. Stats, search/filter results, evidence
  tables, and CSV/JSON exports now reflect the selected target scan; helper wording
  updated from "latest snapshot/per target" to "selected scan".
- Backend `/api/intel/domain` now accepts `scan_id` (validated via `_ws_scan`) and
  returns that scan's RDAP snapshots plus `scan_id`/`target`; other intel endpoints
  already supported `scan_id`.
- `frontend/src/api.ts` intel methods accept optional `scanId`; frontend static test
  asserts all ten pages use `TargetScanSelect` + `useIntelScanResults`.
- Verified: `test_intel_api.py` (including new domain `scan_id` test including older
  scan and 404), `test_intel_p6_api.py`, phase9 frontend marker test all pass; frontend
  `tsc --noEmit` + production build pass; browser checked target selector present and
  populated on all ten live pages, and switching targets updates rows on Domain
  (example.com scan #18) and IP (1.1.1.1 scan #6).


## 18. Related Assets detail view and richer filters (2026-12-23)

- Added clickable details panel above the table (row click or Details button; auto-scrolls
  into view on open; closable) with:
  - Asset + copy-to-clipboard action, relationship/confidence/type badges, host/IP/prefix counts
  - Relationship meaning, target link + open scan link, discovery source, collected time,
    confidence explanation
  - Full untruncated evidence key/value breakdown (array values as chips, nested objects)
  - Scope/ownership warning callout
- Upgraded table/filtering:
  - Added SRV target stat card and `srv_target_domain` relationship filter
  - Confidence filter (all/high/medium) with counts
  - Search now covers relationship label, confidence, evidence JSON, source, target
  - Details column, selected row highlighting, no-match state with Clear filters
  - Active relationship description shown under filters
  - CSV export includes full evidence JSON
- Browser-verified scan #18 (2 related assets): detail panel shows AS13335 evidence (ASN,
  AS name, prefixes, country, registry, IPs), relationship meaning and warning; filters
  and search operate on selected scan; tsc + build + source marker tests pass.


## 19. Security Headers reliability and false-error hardening (2026-12-23)

Reported from Telegram with an orgintel360.com scan: Security Headers showed assessment
`error`, severity `info`, present `no` while manual Burp inspection showed headers
present. Reproduced live against `orgintel360.com`:

- HTTPS returned duplicate identical headers (Cloudflare/proxy e.g. `X-Frame-Options:
  SAMEORIGIN` twice, `X-Content-Type-Options: nosniff` twice). httpx joined duplicates as
  `"SAMEORIGIN, SAMEORIGIN"`, causing false `weak`/format failures (fixes stored
  assessments too).
- Plain HTTP port 80 timed out (ReadTimeout), producing 9 `error` rows per host that the
  table displayed with present `no`, looking like missing headers even though HTTPS was
  reachable and had them. `http_analysis` stored the failed probe result; the
  security-headers module reused it instead of retrying live.
- Probe connected only to `ips[0]` from DNS; one unreachable vetted address could fail an
  otherwise reachable host.

Fixes:
- `web_utils`: added `dedupe_header_value()` for exact duplicate comma-joined response
  headers; `probe_url` now groups unique multi-header values before storage, sorts IPv4
  before IPv6, tries up to 3 vetted addresses within one shared timeout budget, and
  preserves Host/SNI pinning and redirect-scope checks. `safe_resolve_ips` prefers IPv4.
- `security_headers`: deduplicates observed header values before evaluation and display;
  only reuses same-scan stored `http_probe` evidence when status is present and error-free,
  otherwise performs live fallback probing.
- Frontend `SecurityHeadersIntelPage`:
  - Stats now separate `Headers assessed` and `Probe issues`; severity stats exclude error
    placeholder rows; old “Not assessed / errors” card split.
  - Added **Probe issues — headers unknown, not missing** panel listing host + scheme +
    failure reason and header-row count, with `Show error rows` toggle; error rows hidden
    by default unless assessment filter is `error`.
  - Error rows show presence as `unknown` (not `no`); detail panel explains unknown vs
    not-assessed vs not-present; footer documents probe issues and duplicate-header
    normalization.
- Tests: added duplicate-header evaluation tests, vetted-IP fallback + header dedupe test,
  stored-failed-probe live-retry integration test; updated frontend marker assertions.
  `test_security_headers.py` + `test_http_analysis.py`: 85 passed. Live probe against
  orgintel360.com: HTTPS 200 with X-Content-Type-Options `nosniff` correct and
  X-Frame-Options `SAMEORIGIN` correct; HTTP timeout remains an explicit probe issue
  (unknown, not missing).


### Security Headers detail clarification — present but misconfigured

- Weak assessments are now labelled **“present, misconfigured”** in table/filter/detail
  badges, the stats card is **“Present but misconfigured”**, and the detail panel shows
  an explicit verdict callout:
  - weak → **“Header is present — but misconfigured”** (sent by server, NOT missing;
    value/directives are permissive/invalid; see explanation/remediation);
  - correct → present and correctly configured;
  - missing → not present on this response (hardening observation);
  - error → presence unknown (probe failed, not missing);
  - not assessed → context-dependent (e.g. HSTS on plain HTTP).
- Detail meta line shows `present: yes — misconfigured` for weak rows; footer clarifies
  weak means present-but-misconfigured. Build + source marker tests pass.


## 20. Technology fingerprinting upgraded to modern SPA stack level (2026-12-23)

Reported from Telegram: Wappalyzer on `orgintel360.com` showed ~17 technologies while
ReconX showed 8. Root cause: built-in rules only inspected response headers/cookies and
the first 4 KB HTML snippet; no JS/CSS asset inspection, no modern SPA signatures, and
WhatWeb/httpx-cli alone miss lazy-loaded library chunks.

Implementation in `backend/reconx/modules/builtin/tech_fingerprint.py`:
- `web_utils.probe_url` gained bounded `max_body_bytes` / `capture_body` options (default
  64 KB unchanged; tech uses 600 KB HTML, 1.2 MB assets, capped at 2 MB). Pinned-IP,
  scope, redirect and timeout protections still apply.
- `select_asset_urls` parses the full HTML for same-origin JS/CSS references and picks
  up to 16 high-signal assets (entry script + main CSS + lazy-route/TanStack/query/
  smooth-scroll/motion/measure/UI/auth chunks, excluding icon modules); scoring prioritises
  exact `measure-`, `useQuery-`, `lazyRouteComponent-`, `tooltip-`, `public-smooth-scroll-`
  etc. `discover_followup_assets` follows up to 4 high-signal lazy imports discovered in
  fetched JS (e.g. `public-smooth-scroll` → `locomotive-scroll` for versions), resolving
  Vite manifest `assets/...` refs from site root and `./...` relative to the chunk.
- `collect_asset_texts` fetches selected assets concurrently (max 6 workers, 5 s each,
  failures ignored), only for the first 5 hosts, only when full `body_text` exists
  (unit-test fakes stay offline).
- Extended built-in rules across headers (alt-svc h3 → HTTP/3, x-nextjs-*), cookies
  (`__client_uat`, PostHog, GA, Facebook, Hotjar, Segment, Mixpanel, Intercom), HTML
  (Open Graph, Twitter Cards, Priority Hints, manifest, Base UI data attrs, Radix,
  Lucide, Vite, Clerk preconnect, Cloudflare Browser Insights, GA4 measurement ID,
  Hotjar, Clarity, Mixpanel, Segment, Plausible, Facebook Pixel, Stripe, Sentry, HubSpot,
  Intercom, Auth0, Supabase, Firebase, NextAuth, GSAP, Three.js, Chart.js, Swiper,
  Font Awesome) and JS/CSS assets (PostHog SDK, Clerk SDK, GA4 gtag + G-* ID, GTM,
  Tailwind `--tw-`, Radix `--radix-`, Base UI runtime, Lucide, TanStack Query/Router,
  Framer Motion `__MOTION_INSPECT__`, Lenis and Locomotive Scroll with minified version
  variable extraction → 1.3.27 / 5.1.2, Vite, etc.).
- Existing merged per-URL dedupe/evidence and exact fixture runner counts remain
  unchanged.

Verification on real `orgintel360.com` (live fetch_page + selected assets + rules):
20 technologies detected in ~1.2 s including **PostHog, Google Analytics GA4, Cloudflare
Browser Insights, Clerk, Cloudflare, React, Tailwind CSS, Vite, Base UI, Radix UI, Lucide,
TanStack Query, TanStack Router, Framer Motion, Lenis 1.3.27, Locomotive Scroll 5.1.2,
Open Graph, Priority Hints, HTTP/3** — covering the full Wappalyzer screenshot list
(plus Tailwind/Vite/Twitter Cards). Tests: `test_tech_fingerprint.py` +
`test_http_analysis.py` 61 passed (incl. new asset pipeline, followup resolution, body
capture tests). Existing scan rows are historical; rerun the scan to apply the new engine.


## 21. Full-tab QA scan and corrections (2026-12-23)

A full authorized active scan (`#22`) was run against `orgintel360.com` with every
registered module (scope validation → domain/RDAP → DNS → subdomains → IP → HTTP →
security headers → technology → CDN → WAF → TLS → email → ports → related assets).
All 14 modules completed in 6m34s: 3 subdomains, 8 IPs, 12 open ports (3 Cloudflare
IPs × 4 ports), 4 certificates, 72 security-header rows (54 assessed + 18 plain-HTTP
timeout error rows), 32 raw technology detections, 5 related assets, 35 findings.
A report bundle (22 files: CSV/JSON/XLSX/PDF/HTML) and a signed project export ZIP
(manifest + bundle) were generated and downloaded successfully.

### Corrections made during QA
- **Technology tab repeated rows across hosts** — raw rows are one per (URL,
  technology), so the tab showed Cloudflare ×3, HSTS ×3, HttpOnly ×3, etc. and
  looked noisier than Wappalyzer. Added `/api/intel/technology?group=1`:
  groups by name, chooses the strongest confidence/version, and unions hosts, URLs,
  sources and up to 8 evidence items; non-technology WhatWeb plugins (`HSTS`,
  `HttpOnly`, `X-UA-Compatible`, `X-XSS-Protection`, header plugins) are filtered
  from the grouped view and from new WhatWeb parses (raw `whatweb_raw` evidence is
  unchanged). The Technology page now shows one row per technology with all hosts,
  host-hit stats, asset/marker evidence and CSV/JSON exports; raw `/api/scans/{id}/
  results` rows remain per-URL for evidence and report exports.
- **Technology evidence hidden asset markers** — `evidenceSummary` now renders
  `html_pattern`, `measurement_id`, asset file + marker (PostHog SDK @ index-…js,
  Lenis/Locomotive versions, Framer Motion runtime, Tailwind/Radix CSS) instead of
  falling back to `sources: httpx`.
- **Scan-selector counts could disagree with loaded rows** — options were built
  from the latest-per-host view, so old scan #5 claimed 137 hostnames while 250
  subdomains loaded, and scan #12 claimed 1 certificate while 2 loaded. Added
  `GET /api/intel/scan-options/{kind}` returning complete row counts for every
  scan in the workspace (domain/ip/subdomains/dns/waf/security-headers/cdn/
  technology/tls/email/related/ports), and the shared selector now uses it. Counts
  now match loaded rows (e.g. scan #5 = 250 hostnames, scan #12 = 2 certificates)
  and historical scans with overridden rows remain selectable.
- **Security headers revalidated** — scan #22's HTTPS orgintel360.com rows show
  5 correct, 3 missing (COOP/CORP/COEP), 1 weak (CSP `unsafe-inline`) and zero
  errors; duplicate proxy header lines are already normalized. The only errors are
  the two unreachable plain-HTTP URLs (`orgintel360.com`, `www`), shown in the
  Probe issues panel as "unknown, not missing", hidden by default with an explicit
  Show error rows toggle and scheme/assessment filters. Confirmed working as
  designed rather than a false "header missing".

### Tabs verified in browser after fixes (no console exceptions or failed fetches)
Dashboard (real aggregates), New Scan (invalid-target format error; active
authorization checkbox; submitted passive quick scan → Scan #23 completed),
Scan History (search + status filters), Scan Detail (running → completed, 14/14
modules, per-module counts), all 11 intelligence pages (shared selector switching
targets; DNS native selector; filter chips; search; Details panels for security
headers + related assets; CSV/JSON downloads), Infrastructure Graph (37 nodes/54
edges for scan #22, 4 deduplicated port nodes, node click content + connections,
search, Directory list, fit, JSON export), Scan Comparison (base/newer results
with explicit "not compared" reasons), Reports (generated report bundle for scan
#22, downloaded JSON/HTML, project export ZIP downloaded), Settings, About (12/12
tools available). Frontend rebuilt; full backend suite **731 passed** (including the p4/p6 group/scan-options
tests, route-classification audit and the workspace-switch browser test; the browser test
now accepts the selector's `/api/intel/scan-options/domain` request for an empty
workspace). TypeScript `--noEmit` clean; production build updated.


## 22. Subdomain discovery reliability on a fresh machine (2026-12-23)

Reported from a fresh install: subdomain discovery failed with
`All subdomain sources failed (crt.sh: ConnectError: [Errno 104] Connection reset by peer;
subfinder: not installed; amass: timed out after 50s; assetfinder: not installed)`.
Root causes: (a) crt.sh is the only built-in source and can reset/return 502 for some
networks; (b) local tools are optional, so a fresh machine had no alternative source;
(c) amass could consume the whole 50 s module window before failing.

Fixes in `backend/reconx/modules/builtin/subdomain_discovery.py`:
- Added two **built-in, no-install** passive fallbacks that run concurrently with crt.sh:
  - `certspotter` — `https://api.certspotter.com/v1/issuances?domain=...&include_subdomains=true&expand=dns_names`
    (JSON parser, wildcards, retry on 5xx, 25 s timeout)
  - `hackertarget` — `https://api.hackertarget.com/hostsearch/?q=...` (passive DNS host,ip
    parser, 20 s timeout, detects rate-limit/error text)
- crt.sh keeps its retry, timeout reduced to 25 s, and uses `trust_env=False` so desktop
  proxy environment variables cannot break direct public API calls (same posture as web probes).
- `amass` timeout reduced 50 s → 30 s so a hung local binary no longer stalls the whole module.
- Source order/evidence now includes all six sources: crt.sh, certspotter, hackertarget,
  subfinder, amass, assetfinder. Missing tools remain non-fatal; the module completes when any
  source succeeds, and only fails when every source fails.

Verified live on `orgintel360.com` with crt.sh returning HTTP 502 on this network:
certspotter returned 2 hosts, hackertarget 3 hosts, subfinder 3, assetfinder 3; amass
timed out at 30 s; overall 3 subdomains discovered, module completed. Tests: added
Cert Spotter/HackerTarget parser + error tests and a runner test where crt.sh fails but
the built-in fallbacks succeed without local tools; updated deterministic fakes/counts.
