# ReconX v0.7.0 — Final Security Audit

**Date:** 2026-12-20 (PST)  
**Branch:** `release/v0.7.0-final-audit`  
**Base commit:** `b21625b922447579d89d25f220fb2638cfcb8e63` (`main`, clean tree at branch creation)  
**Audited version:** ReconX `0.7.0` (Phase 7 complete)  
**Host/runtime reviewed:** Kali Linux, Python 3.14.10, FastAPI/Starlette TestClient, SQLite (Alembic revision `0001`), React/Vite production build

## 1. Verdict

**Release ready with documented limitations.**

All seven phases are complete and the release was audited without adding features or redesigning
the application. Six concrete security weaknesses were found and fixed (including three high/medium
SSRF-class issues and one loopback-only exposure issue), plus a comparison-reporting accuracy defect
and a report-bundle metadata duplicate. There are **no known open critical or high-severity issues**.
Remediations were retested with local fixtures, the full test suite, the production frontend build,
a disposable install/upgrade/uninstall run, and a live restart against the preserved data directory.

Documented limitations are listed in §5. The most important is that the Hermes command gateway
refuses to execute `tools/testssl.sh-3.2.5/testssl.sh` because it exceeds the gateway's 1 MiB script
scan cap; testssl.sh argv/scope-gating code is covered by unit tests but the real binary was not
executed in this audit. Root/system install was not attempted because `sudo` requires a password;
the portable prefix install, user-mode launcher, upgrade, lifecycle, backup/restore and uninstall
paths were executed and passed.

## 2. Scope and method

Reviewed source under `backend/reconx/` (API, orchestrator, DB, validation, reporting, comparison,
launcher, builtin modules), `install.sh`, `uninstall.sh`, `scripts/fetch_testssl.sh`,
`tools/checksums.txt`, `config/config.example.toml`, and the frontend comparison/report views.
Tests were executed with all network integrations replaced by deterministic fakes. Dynamic security
probes used an in-process HTTP fixture, a loopback Catch-All HTTP server, and isolated temporary
data directories. No destructive tests were run against external systems. Existing live scan
history, report bundles, configuration and database records were preserved (see
`docs/RELEASE-VERIFICATION.md`).

## 3. Findings register

Classification uses the requested categories: **Confirmed vulnerability**, **Security weakness**,
**Informational**, **Not reproducible**, **Not tested**. Severity is impact if left unfixed.

| ID | Classification | Severity | Finding | Status |
|----|----------------|----------|---------|--------|
| F1 | Confirmed vulnerability | High | Direct web probes performed DNS validation and then handed the hostname to `httpx` again (DNS-rebinding/TOCTOU SSRF). | **Fixed and retested** |
| F2 | Confirmed vulnerability | High | External CLI tools (`whatweb`, `wafw00f`, ProjectDiscovery `httpx`) contacted targets directly with their own resolution/redirect handling and no scope enforcement. | **Fixed and retested** |
| F3 | Confirmed vulnerability | Medium | RDAP domain/IP clients followed redirects without restricting destinations to public unicast addresses (malicious registry/RDAP redirect SSRF). | **Fixed and retested** |
| F4 | Confirmed vulnerability | Low | Mutating API requests with `Origin: null` bypassed the CSRF origin check; verified against the still-running pre-fix live process, which accepted the request and queued a scan. | **Fixed and retested** |
| F5 | Security weakness | Medium | Non-loopback `server.host` was accepted with only a warning even though the dashboard has no authentication. | **Fixed and retested** |
| F6 | Security weakness | Medium (local) | Data/config/report directories were group/world-readable (`755–775`) and SQLite DB/WAL files were `644`; a local user could read scan history and the settings DB (which stores optional API tokens). | **Fixed and retested** |
| F7 | Security weakness | Medium (report accuracy) | Comparing scans from different profiles treated uncollected categories as confirmed removals (live #12→#15 reported 280 removals, including 250 subdomains). | **Fixed and retested** |
| F8 | Security weakness | Low | `testssl.sh` was launched with the target hostname and without a pre-launch scope/public-address gate or `--ip` pinning. | **Fixed; unit-tested; real-binary execution not tested (gateway limitation)** |
| F9 | Informational | Low | Report generation API listed `manifest.json` twice (duplicate `files` entry and duplicate `Report` DB row); manifest itself does not cover itself (20 entries for 21 files). | **Fixed; retested** |

### F1 — DNS-rebinding/TOCTOU SSRF in direct HTTP probes

**Location:** `backend/reconx/modules/web_utils.py` (`probe_url`, `probe_host`, `check_hsts`).

**Evidence:** The pre-fix code called `safe_resolve_ips(host)` to validate addresses, then called
`cl.get(current)` with the original URL. `httpx` resolved the hostname a second time when connecting,
so a malicious authoritative DNS answer could change between validation and connection and reach
loopback, RFC1918, link-local, ULA or cloud metadata addresses. Old `HSTS`/testssl paths also relied
on separate hostname resolution. The audit confirmed the safe pattern in httpx 0.29.0
(`URL.copy_with(host=ip)` + `Host` header + `extensions={"sni_hostname": host}`).

**Remediation:** `probe_url` now connects to the first validated IP literal:
`parsed.copy_with(host=ips[0])`, preserves the logical hostname in the `Host` header, sets SNI for
HTTPS, uses `trust_env=False`, and only follows redirects manually after checking each hop's host
scope and resolved addresses. `check_hsts` uses the same pinned probe. `probe_host` builds URLs
with IPv6 brackets. IPv6 and IPv4 pinning are covered by tests.

**Retest evidence:**
- `tests/test_http_analysis.py` (all tests passed, part of 566 normal tests).
- `tests/test_security_audit.py::test_probe_url_connects_to_pinned_ip_without_resolving_hostname`
  (local HTTP fixture with guarded `socket.getaddrinfo`: no lookup for the logical hostname; request
  arrived with original Host header and marker body; passed).
- `tests/test_security_audit.py::test_probe_url_pins_ipv6_with_host_header_and_sni` (MockTransport:
  connection URL `https://[2001:db8::10]/a?b=1`, Host `example.com`, SNI `example.com`; passed).

### F2 — External CLI tools bypassed scope/redirect enforcement

**Location:** `backend/reconx/modules/builtin/tech_fingerprint.py`,
`backend/reconx/modules/builtin/waf_detection.py`, shared `modules/web_utils.py`.

**Evidence:** Pre-fix `whatweb_scan`, `wafw00f_scan` and `httpx_cli_scan` invoked tools directly
against the target URL. `whatweb` default redirect behavior was enabled, `wafw00f` was run without
its no-redirect flag, and tool subprocess environments could inherit proxy variables. These tools
could resolve the target independently, follow redirects, or be routed by environment proxies.

**Remediation:**
- Added a short-lived loopback scope-pinning proxy in `web_utils.pinned_proxy` /
  `_ScopeProxyHandler`. Every HTTP absolute request and CONNECT tunnel is scope-checked, resolved
  with `safe_resolve_ips` (public/analyzable only, metadata blocked), and connected to the validated
  IP literal (no second DNS lookup). Out-of-scope, private, metadata and invalid targets return 403.
- `whatweb_scan`: adds `--follow-redirect=never` and `--proxy 127.0.0.1:<port>`.
- `wafw00f_scan`: adds `-r --proxy http://127.0.0.1:<port>`.
- `httpx_cli_scan`: adds `-http-proxy http://127.0.0.1:<port>` (redirect following remains opt-in
  and is not enabled).
- Tool environments drop `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` to prevent accidental
  routing around the scope proxy.

**Retest evidence:**
- `tests/test_security_audit.py::test_scope_proxy_forwards_in_scope_http_and_connect_but_blocks_others`
  (in-scope HTTP + CONNECT forwarded to local fixture; out-of-scope absolute request and metadata
  CONNECT return 403; passed).
- Local fixture probe of the real installed tools through `pinned_proxy`: `whatweb` returned
  candidates with `ok=true`; `wafw00f` returned `ok=true` with zero detected WAF entries;
  `httpx` CLI returned candidates with `ok=true`; fixture received 9 local requests and no external
  network was used (`whatweb_cmd` path `/usr/bin/whatweb`). Full probe output saved in scratch
  `phase1probe/proxy_tool_probe.py`.
- Unit tests in `test_tech_fingerprint.py` and `test_waf_detection.py` updated for new argv and
  passed.

### F3 — RDAP redirects could target internal services

**Location:** `backend/reconx/modules/builtin/domain_intel.py` (`fetch_rdap_domain`),
`backend/reconx/modules/builtin/ip_intel.py` (`fetch_rdap_ip`).

**Evidence:** Pre-fix clients used `httpx.Client(follow_redirects=True)` against IANA-bootstrap or
`rdap.org` RDAP URLs. A malicious/compromised RDAP server redirect could direct the client to
private/link-local/metadata addresses (including cloud metadata `169.254.169.254`).

**Remediation:** Added `web_utils.public_get()`: manual redirect loop (max 3), requires every hop
host to resolve to globally routable public unicast addresses via `core.validation.is_public_ip`,
pins each connection to the validated IP value with logical Host/SNI, rejects metadata IPv4-mapped
and IPv6 ULA/link-local literals, and keeps the logical final URL in `ExternalResponse`.
`fetch_rdap_domain` and `fetch_rdap_ip` use `public_get` whenever no injected test client is passed;
injected clients remain supported for deterministic tests.

**Retest evidence:**
- `tests/test_security_audit.py::test_public_get_pins_external_host_and_keeps_logical_url`
  (public host pinned, relative redirect followed to `/next`, logical URL preserved; passed).
- `tests/test_security_audit.py::test_public_get_refuses_redirect_to_private_or_metadata`
  (redirect to `169.254.169.254` blocked before contact; private/metadata literal URLs
  `::ffff:169.254.169.254`, `127.0.0.1`, `fd00:ec2::254` blocked; passed).
- A non-destructive live check `web.public_get("https://data.iana.org/rdap/dns.json")` returned
  HTTP 200, final URL unchanged, 594 services; exit code 0.
- `tests/test_domain_intel.py` and `tests/test_ip_intel.py` passed (including existing injected
  client coverage).

### F4 — `Origin: null` bypassed mutation origin check

**Location:** `backend/reconx/api/app.py` (`security_guard`).

**Evidence:** Pre-fix code only checked origins that were non-empty and not equal to literal
`"null"`; an opaque origin (`Origin: null`, e.g. sandboxed iframe/data page) was allowed through.
On the still-running pre-audit live process on port 8001, `POST /api/scans` with
`Origin: null` and a valid JSON body returned `201 Created` and queued scan #17 (completed passive
`quick_recon` on `example.com`; preserved per preservation rule). The old process was then replaced
with the patched build.

**Remediation:** Reject any mutating request having an `Origin` that is not a valid `http`/`https`
origin matching the Host allowlist, including empty/invalid origins, literal `null`, and foreign
origins. Requests with no Origin header remain accepted for non-browser local CLI calls (browser
cross-origin writes carry Origin).

**Retest evidence:**
- `tests/test_api.py::test_cross_origin_writes_blocked` and
  `tests/test_security_audit.py::test_origin_null_foreign_origin_and_foreign_host_rejected` passed.
- Post-fix live `curl -X POST -H 'Origin: null' ... /api/scans` returned **403**
  `{"detail":{"code":"invalid_origin","message":"Cross-origin write requests are not allowed."}}`;
  no new scan created (live total remained 17).
- Foreign `Host: evil.example` returned 421 `invalid_host`; allowed-origin bad target returned 422
  `invalid_domain`; no-Origin CLI-style bad target returned 422 `invalid_domain`.

### F5 — Non-loopback bind accepted with only a warning

**Location:** `backend/reconx/server.py`, `backend/reconx/cli/launcher.py`,
`backend/reconx/api/app.py`.

**Evidence:** Pre-fix server printed a warning and proceeded to bind any configured host; launcher
did not reject non-loopback config; app added configured host to allowed Host values. ReconX has no
authentication and is explicitly loopback-only.

**Remediation:** `server.main` returns exit code 2 with an error for non-loopback host; launcher
`start_backend` raises `LauncherError`; app Host allowlist is fixed to loopback hostnames only
when `allowed_hosts` is not overridden by tests.

**Retest evidence:** `tests/test_security_audit.py::test_server_refuses_non_loopback_hosts`
(`--host 0.0.0.0` and `192.168.1.10` return 2 with "loopback-only"; passed). Live/final launcher
uses `--host 127.0.0.1`; existing unrelated user server on port 8000 remained untouched across
restarts.

### F6 — Over-permissive data/config/database permissions

**Location:** `backend/reconx/paths.py`, `backend/reconx/db/base.py`, `install.sh`.

**Evidence (pre-fix live `stat -c '%a %n'`):**
`~/.local/share/reconx` 755, `logs` 775, `reports` 775, `backups` 700, `run` 700,
`~/.config/reconx` 775, `config.toml` 600, `reconx.db` 644, `reconx.db-wal` 644, `reconx.db-shm` 644.
Scan history/reports and the SQLite DB (which can store optional IPinfo/Shodan tokens) were
readable by other local users; DB backup files were already 600.

**Remediation:** `paths.ensure_data_dirs()` now creates/chmods data, logs, reports, backups and run
directories to 700 and tightens an existing config directory to 700 without creating it.
`db/base.py` chmods SQLite DB/WAL/SHM files to 600 after WAL initialization. `install.sh` applies
700 to data/logs/reports/backups/run/config directories and 600 to config.toml whether new or
existing (upgrade-safe).

**Retest evidence:**
- `tests/test_security_audit.py::test_data_dirs_are_created_private` passed (dirs 700, DB 600,
  config directory tightened 700).
- Live post-restart permissions: `~/.local/share/reconx`, `logs`, `reports`, `backups`, `run`,
  `~/.config/reconx` all **700**; `config.toml`, `reconx.db`, `reconx.db-wal`, `reconx.db-shm` all
  **600**.
- Slow install test checks config 600 and all dirs 700; passed.

### F7 — Comparison misrepresented missing data as confirmed removals

**Location:** `backend/reconx/core/compare.py`; frontend `types.ts`, `ComparePage.tsx`.

**Evidence:** Live old compare `GET /api/scans/12/compare/15` returned
`added=35, removed=280, changed=0`, with 250 subdomains shown as removed although scan #15 simply
did not run subdomain discovery. Missing category collection was diffed as if it were an observed
empty collection.

**Remediation:** Each of the 13 categories has an owning module set (`CATEGORY_MODULES`); a category
is diffed only when all owning modules completed in **both** scans, otherwise `status =
not_comparable`, empty diff, and a `coverage` object explaining base/other states per category
(`completed`, `not_collected`, `failed`, `skipped`, `cancelled`, `pending`, etc.). Findings compare
only modules completed in both scans and are marked `partial` when the completed-module sets differ.
Summary now exposes `not_comparable` and `partial` lists. Frontend shows "not compared"/"partial"
states and coverage reason. Comparison notes explicitly state missing data is not a removal, DNS
TTL/rotation changes are data changes not security vulnerabilities, and newly expired certificates
require baseline observation of the same hostname as not expired.

**Retest evidence:**
- Live post-fix `GET /api/scans/12/compare/15`: totals `{"added":0,"removed":0,"changed":0}`;
  12 categories `not_comparable` with coverage states, `findings` `partial`; no false removals.
- `tests/test_compare_coverage.py` (6 tests; included in normal suite):
  - different profiles → missing categories zero/`not_comparable`, findings `partial`;
  - failed module status → `not_comparable`, counts zero;
  - unobserved baseline cert → expired certificate listed with `newly_expired=false`;
  - DNS rotation/TTL → `dns_records` changed records only, findings zero, no severity/invention;
  - empty subdomain collection compared honestly with zeros;
  - email-security category compared with before/after SPF policy preserved (`hardfail` → `pass_all`).
- Existing `test_compare.py` full-chain 13-category test passed (added/removed/changed values,
  before/after preserved, observed newly expired true, already expired false).

### F8 — testssl.sh hostname resolution/scope gate

**Location:** `backend/reconx/modules/builtin/tls_analysis.py`.

**Evidence:** Pre-fix `run()` called `run_testssl(apex, 443)` which passed `host:port` to
testssl.sh; testssl resolved the hostname itself and ran even if apex resolution would have failed
scope validation. The script was already checksum-pinned by `scripts/fetch_testssl.sh` and
`tools/checksums.txt` (testssl.sh@v3.2.5 SHA-256
`23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779`).

**Remediation:** `run()` resolves the apex through `resolve_apex_target` (`safe_resolve_ips`), skips
testssl.sh with an explicit note if resolution is blocked, and passes `--ip <vetted-ip>` to
testssl.sh. `run_testssl` also requires/validates `resolved_ip` when called directly, uses a
private 700 temporary directory, and cleans it; TLS `collect_certificate` / `probe_protocols`
already connected to validated IP literals with timeout, and HSTS uses pinned `probe_url`.

**Retest evidence:** `tests/test_tls_analysis.py` passed (argv includes `--ip 192.0.2.10`, private
temp output; missing tool, timeout, no-output paths); new
`test_tls_runner_skips_testssl_when_apex_scope_resolution_blocked` passed (called list empty,
details note `testssl.sh skipped: no public address resolved`). Real testssl.sh execution could not
be performed by the Hermes gateway (script >1 MiB scan cap); see §5.

### F9 — Duplicate manifest entry in report API output

**Location:** `backend/reconx/core/reporting.py` (`generate_report`).

**Evidence:** Pre-fix loop iterated `sorted(written) + [out_dir / "manifest.json"]` after
`write_file("manifest.json", ...)` had already appended it to `written`; API returned 22 file
entries and inserted a duplicate `Report` row for manifest while the manifest file itself listed
20 files (all files except itself; 21 files exist in the bundle directory). Isolated regeneration
before fix reported `files 22`; after fix reports `files 21`, with manifest listing 20 other files.

**Remediation:** Iterate only `sorted(written)`; manifest excludes itself (standard self-hash
avoidance) and lists every other generated file. No live report bundles were overwritten.

**Retest evidence:** `tests/test_security_audit.py::test_report_escapes_html_neutralises_formulas_and_blocks_traversal`
asserts unique generated paths, exactly one `manifest.json` entry, and manifest paths equal all
generated non-manifest paths; isolated regeneration rerun after fix: `files 21`, `MANIFEST_FILES 20`,
`VERIFY1_RC 0`, `VERIFY2_RC 0`, `HISTORY_UNCHANGED True`.

## 4. Verified security controls (no confirmed issue found)

| Area | Evidence / result |
|------|-------------------|
| Active-scan authorization | Create API rejects `mode=active` without `authorized=true` (422 `authorization_required`); active modules filtered from passive plans; `scope_check` re-validates at runtime; `port_service`/`tls_analysis` check `ctx.authorized`; tests in `test_api.py`, `test_orchestrator.py`, `test_port_service.py`, `test_tls_analysis.py` passed. |
| Target allowlist & scope | `validate_target` classifies private, loopback, link-local, CGNAT/shared, multicast, unspecified, IPv4-mapped, IPv6 ULA and reserved; metadata set `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `fe80::a9fe:a9fe` rejected before allowlist; RFC5737/3849 documentation ranges remain usable per spec; tests `test_validation.py` passed. |
| Scope at module runtime | `web_utils.host_in_scope`, `safe_resolve_ips` require every resolved address to be public/analyzable; `port_service.resolve_host_ips` uses `validate_target` + `target_allowed` (metadata blocked even if allowlisted); unit tests passed. |
| Redirect enforcement | Direct probes check every hop host + resolve; proxy checks every absolute/CONNECT request; RDAP `public_get` checks every hop and pins public IP. Tests block out-of-scope, private, metadata, IPv4-mapped and ULA destinations. |
| Subprocess safety | All external tools invoked with list argv (`shell=False`), explicit timeouts, text capture and output parsing caps; `testssl.sh` temp output private/cleaned; version probing timeout 6s; no `shell=True`/`os.system`/eval in source search. |
| API/local access | Loopback-only enforcement (server exit 2/launcher error); Host allowlist returns 421; Origin guard returns 403 for null/foreign/invalid origins; mutation rate limit 429; CSP/no-sniff/deny-framing headers present (`test_api.py`, `test_security_audit.py`, live curl checks). Local no-auth API is an accepted design assumption; only bound to 127.0.0.1. |
| Path traversal / filenames | `sanitize_target` strips unsafe chars; `report_file` resolves candidate and requires `reports_dir` in parents; API traversal and newly created symlink outside reports both returned 404; tests `test_reporting.py`, `test_security_audit.py`, `test_api.py`. |
| HTML/report injection | Jinja2 `Environment(autoescape=True)` escapes all report fields; hostile `<script>`/`<img onerror>` in domain/finding test fields absent raw from HTML, escaped present; PDF/HTML headings agree; CSV/XLSX cells neutralise `= + - @ tab CR LF` even after leading whitespace (CWE-1236); evidence JSONL/CSV/JSON are data exports and schema-consistent. |
| Sensitive data | API settings mask secrets as `••••••••`; audit contains keys only; configured test token absent from API results, evidence, report HTML/JSON/CSV/JSONL, all XLSX cells and logs; DB/dirs now 600/700. No hardcoded credentials in source; `.env` ignored. |
| Concurrency/cancellation | Semaphore limits concurrent scans; queued/running cancel transitions tested; stale queued/running scans reconciled to failed on startup; cancellation leaves completed modules intact; tests `test_orchestrator.py` passed (566 normal includes). |
| Database transactions/backup/recovery | Per-module session commit/rollback, WAL + busy_timeout, Alembic revision 0001; SQLite online backup integrity check, pre-restore safety backup, WAL/SHM sidecar removal, chmod 600; `test_db.py` and `test_launcher.py` backup/restore tests passed; live `reconx db backup --label audit-pre-restart` exit 0. |

## 5. Limitations and tests not performed

1. **testssl.sh execution not tested (Not tested).** The Hermes terminal gateway refuses to execute
   `tools/testssl.sh-3.2.5/testssl.sh`: "larger than the scan cap (1048576 bytes)". Its checksum
   pin and fetcher are tested (`test_install.py`), and all ReconX call-site logic is unit-tested
   with mocks, but the real binary did not run during this audit. This is a tool-gateway
   limitation; testssl.sh remains optional and the TLS module falls back to Python `ssl`/OpenSSL.
2. **System install/root path not executed.** `/opt/reconx` and `/usr/local/bin` require `sudo`
   (`sudo -n` returns "a password is required"). Portable prefix install, user-mode launcher and
   the existing `~/.local/bin/reconx` were tested; `uninstall --purge` was exercised in an isolated
   slow test, not against live data.
3. **External active targets not probed.** Per audit instructions, active/SSRF tests used local
   fixtures/mocks; only one non-destructive HTTPS GET (`data.iana.org/rdap/dns.json`) validated the
   production `public_get` path, and the pre-existing live passive scans/reports were read-only.
4. **Live side effect from pre-fix probe:** A pre-fix probe of the still-running old process created
   one passive scan (#17, target `example.com`, profile `quick_recon`, status `completed`). It was
   not deleted or modified; existing scans/reports/config were preserved. The post-fix process
   rejects that request before creating a scan.
5. **Browser visual regression not repeated.** Frontend production build and API/TestClient report
   and comparison views were verified; prior Phase 7 screenshots exist in `docs/screenshots/`. No
   new browser UI run was required for the backend fixes.
6. **Warnings:** Starlette TestClient deprecation (`install httpx2`), SQLite `ResourceWarning`
   under tests, and Vite chunk-size/rolldown notices are non-functional warnings; no test failures.
7. **Not reproducible:** No confirmed secret leakage in logs/reports/evidence, no HTML/CSV/XLSX
   injection observed after test fixtures, no path traversal or symlink escape, and no foreign
   process was signalled. No further confirmed vulnerabilities were found in these areas.

## 6. Remediation changes

See `docs/RELEASE-VERIFICATION.md` §6 for the full file/commit summary. Principal code changes:
`api/app.py` (Origin/Host hardening), `server.py`/`cli/launcher.py` (loopback-only), `paths.py`/
`db/base.py`/`install.sh` (private permissions), `modules/web_utils.py` (IP-pinned probes,
scope-pinning proxy, public redirect-safe `public_get`), `modules/builtin/domain_intel.py` +
`ip_intel.py` (RDAP public redirects), `tech_fingerprint.py`/`waf_detection.py` (proxy flags/tool
env), `tls_analysis.py` (testssl scope/IP gating), `core/reporting.py` (formula neutralisation
hardening + manifest duplicate fix), `core/compare.py` + frontend `types.ts`/`ComparePage.tsx`
(coverage-aware comparison). Tests added: `backend/tests/test_security_audit.py` (11 tests) and
`backend/tests/test_compare_coverage.py` (6 tests).
