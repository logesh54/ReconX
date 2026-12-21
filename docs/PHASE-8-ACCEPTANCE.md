# ReconX — Phase 8 acceptance (Security Headers module + dashboard tab)

Date: 2026-12-21 (PST) · Version 0.8.0 (Phase 8) · Python 3.14.10 · Branch
`feature/security-headers` (base `c0e423b`, v0.7.0 release history preserved) ·
live authorized scan + full report bundle + browser DOM/screenshot checks.

## 1. Deliverables

* Dedicated `security_headers` module (`backend/reconx/modules/builtin/security_headers.py`):
  contact/active-only with explicit authorization; assessed headers:
  `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`,
  `Cross-Origin-Embedder-Policy`.
* Per-row fields: hostname, URL, scheme, header name/label, present, observed value
  (bounded to 500 chars), assessment (`correct`/`weak`/`missing`/`not_assessed`/`error`),
  severity, technical explanation, security impact, recommended remediation,
  limitation, evidence id, source, collected timestamp.
* HTTPS and HTTP are assessed separately. Same-scan `http_probe` evidence is reused
  when available (HTTPS response and direct non-redirect HTTP response); otherwise
  live probes go through `web_utils.probe_url`. Plain HTTP is always requested with
  `follow_redirects=False`; HTTPS may follow only pinned, IP-validated, in-scope
  redirects. Existing SSRF/private/metadata/DNS-rebinding/scope/redirect/size/timeout
  protections are unchanged and reused, not duplicated.
* Missing/weak headers are context-sensitive observations, never automatic
  vulnerability claims. HSTS on plain HTTP is `not_assessed`; missing X-Frame-Options
  is lowered when CSP `frame-ancestors` is present; missing COEP is `info` and
  explained as context-dependent. Probe failures produce explicit `error` rows and an
  assessment-error finding instead of missing headers. One finding per `(scheme, URL)`
  and one DB row per `(scan, host, scheme, header)` (unique constraint).
* DB migration `0002_security_headers` creates the `security_headers` table
  (22 tables total). Version bumped to `0.8.0` in `pyproject.toml`, `reconx/__init__.py`,
  `install.sh`, and the dashboard footer fallback.
* API/results: `security_headers` in `/api/scans/{id}/results`;
  `/api/intel/security-headers` latest-per-key with `target` and `scan_id` filters.
* Dashboard: **Security Headers** navigation tab (`/intel/security-headers`) with overview
  cards (total evaluated, correctly configured, missing, weakly configured, not
  assessed/errors), severity breakdown, host/URL + text + assessment/header/severity/
  scheme filters, assessment table, detail panel (observed value, explanation, impact,
  remediation, limitations, scan ID/timestamp, target) and lazy raw evidence viewer;
  CSV/JSON export; Scan Detail renders the assessment table. Existing design system reused.
  Responsive layout: desktop table + side detail panel at ≥1400 px; stacked panel below
  1400 px; mobile navigation drawer at <1024 px; table scrolls horizontally on small
  screens with the Actions (Details) column kept visible.
* Reports: HTML/PDF section 13 “Security headers assessment” (22 sections total),
  `results.json` (`security_headers` + evidence), `security_headers.csv`, XLSX
  “Security Headers” sheet (18 sheets total), evidence JSONL/index and manifest entries
  (manifest now records `file_count` alongside per-file sizes and SHA-256).
  Outcomes are labelled with correct, weak, missing, not assessed and error states.
* Comparison: `security_headers` category (added/removed/changed with before→after
  present/observed value/assessment/severity), coverage-gated by the owning module in
  both scans; missing collection is `not_comparable`, never a removal.

## 2. Security review

* New code introduces no low-level network client: all HTTP(S) probing is delegated to
  the existing `web_utils.probe_url` / `http_probe` evidence path (pinned public IP,
  validated redirects, metadata/private blocks, Host/SNI preserved, size/timeout caps).
  Tests exercise the real `web_utils.probe_url` under `httpx.MockTransport` to verify
  pinned IP + Host + SNI, private/loopback/metadata blocks, in-scope only redirects,
  no HTTP redirect following, timeout and oversized-response bounds.
* Evidence stores only the nine assessed header values plus status/redirect metadata;
  cookies and unrelated response headers are not included. Stored header values are
  clipped to 500 characters. All raw HTML report content is escaped by the existing
  template helpers.
* Module is unavailable without `mode=active` + `authorized=true`; route remains
  loopback-only and unauthenticated by design (unchanged). No new secrets, no external
  services, no new tool execution; no weakening of existing middleware or target policy.
* Assessment findings are `classification=observation`, category `security_headers`;
  severity comes from the per-header rules; assessment errors are informational.

## 3. Data, runtime and Git preservation

* Live database backed up before upgrade:
  `backups/reconx-20261221-082249-before-v080-migration.db` plus automatic
  `reconx-20261221-082252-pre-migrate.db` (mode 600).
* Before migration: 4 targets, 19 scans, 65 reports, 470 evidence, 93 findings, rev `0001`.
  After restart with v0.8.0: same counts plus `security_headers` table (0 rows before new
  scan), `PRAGMA integrity_check = ok`, revision `0002`; config
  `~/.config/reconx/config.toml` unchanged.
* Live service restarted bound to `127.0.0.1:8001` (pid `2695185` at acceptance);
  user process `python3 -m http.server 8000` (pid `1730741`) left running/untouched.
  Health reports `version=0.8.0`, `phase=8`, `db.revision=0002`, 14 modules, 6 profiles.
* Git: branch `feature/security-headers` created from v0.7.0 release history
  (`release/v0.7.0-final-audit` @ `c0e423b`); no v0.8.0 tag created.

## 4. Tests and build

* Full backend suite: **629 passed, 1 warning in 106.41s** (includes 60 new tests in
  `backend/tests/test_security_headers.py` covering all nine headers, missing/weak/valid
  configs, multi-host + subdomains, HTTP/HTTPS separation, invalid/out-of-scope redirects,
  private/loopback/metadata protection, DNS rebinding pinned-IP path, timeouts, oversized
  responses/header values, duplicate row/finding prevention, evidence payloads, API/intel
  filters, report generation/escaping, manifest/file_count, comparison changed +
  not-comparable, 0001→0002 history-preserving migration, built frontend asset markers).
* Explicit slow tests: **3 passed, 626 deselected in 26.91s**.
* Frontend production build (`npm run build`): **passed** (TypeScript + Vite).
* Security regression checks: all existing v0.7.0 tests pass unchanged in behavior
  (only expected version/phase/revision/module-list/count assertions updated).

## 5. Live authorized sample scan and reports

* Sample authorized scan **#20**, target `xiotz.com` (user-provided domain from the
  session), profile `custom`, modules `http_analysis` + `security_headers`, active +
  authorized=true, status **completed**.
  Counts: hosts 1, URLs 2, rows 18, correct 3, weak 0, missing 14, not_assessed 1,
  errors 0, evidence 3 (IDs 474 HTTPS reuse, 475 direct HTTP live, 476 summary),
  findings 2. Observed: HSTS `max-age=15552000; includeSubDomains; preload` and
  `X-Content-Type-Options: nosniff` correct on HTTPS; plain HTTP HSTS `not_assessed`.
* Reports generated for scan #20 (`reports/xiotz.com/scan-020/`) with formats
  html/json/csv/xlsx/pdf, warnings none, `pdf_generated=true`.
  Validated: manifest SHA-256/size for all 21 files (all match, plus manifest itself),
  `file_count=21`; HTML contains section 13 `Security headers assessment`, section 14
  TLS, section 22 Limitations and observed values; PDF `%PDF` valid, 14 A4 pages via
  `pdfinfo`; XLSX has 18 sheets including `Security Headers` (19 rows × 18 cols);
  `security_headers.csv` 18 rows with assessments `{correct:3, weak:0, missing:14,
  not_assessed:1, error:0}`; JSON results contain 18 rows; evidence JSONL 6 records
  including the 3 security-headers evidence kinds.
* Live comparison: `/api/scans/20/compare/20` reports `security_headers` `compared`
  with zero changes, while categories not collected are `not_comparable` (not removed);
  cross-target compare with scan #19 returns 422 `different_target`.

## 6. Dashboard verification

* Browser DOM check at 1430 px: 18 rows/18 visible Details buttons, table wrapper
  `clientWidth == scrollWidth` (738 px, no clipped columns), side panel 360 px with
  selected HTTPS HSTS row showing observed value, technical explanation, impact,
  remediation, limitations, scan ID `#20`, scan/collected timestamps, evidence ID `#474`;
  evidence viewer loaded `security_headers_assessment` JSON.
* Mobile/tablet/small desktop checks at 390/768/1024 px: no page-level horizontal
  overflow; mobile navigation drawer opens/closes and reaches Security Headers; Details
  action remains visible via sticky right column.
* Full dashboard screenshot: `docs/screenshots/phase8-security-headers.png`
  (1420 × 1920) showing overview totals, severity breakdown, filters, table and populated
  header details/evidence panel.

## 7. Known limitations (v0.8.0)

* Header assessment is context-sensitive and based only on response headers observed
  during the scan (500-char value cap); CSP quality and application/browser policy need
  human review. HSTS on plain HTTP is not assessed; probe failures are errors, not
  missing headers.
* Security headers module runs only in authorized active scans and shares the existing
  web probe host cap (12 hosts); it does not scan ports, crawl pages, or follow
  unvalidated redirects. Plain HTTP is direct-only (no redirect following) by design.
* CDN/WAF detection remain target-host-only as requested in the preceding change.
* Reports cover completed scans only; default bundle includes empty 0-byte CSVs for
  categories without rows; PDF requires WeasyPrint.
* No v0.8.0 release tag has been created — implementation and acceptance are complete,
  tag creation remains a separate release action.
