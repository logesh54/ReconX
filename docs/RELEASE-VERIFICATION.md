# ReconX v0.7.0 — Release Verification

**Date:** 2026-12-20 (PST)  
**Repository:** `/home/xiotz/ReconX`  
**Branch:** `release/v0.7.0-final-audit` (created from `main` at `b21625b922447579d89d25f220fb2638cfcb8e63`)  
**Release version:** `0.7.0` (Phase 7 complete)  
**Final verdict:** **Release ready with documented limitations** (details in `docs/FINAL-SECURITY-AUDIT.md`)

## 1. Release identity and state preservation

Baseline recorded at audit start:

```
$ git rev-parse HEAD
b21625b922447579d89d25f220fb2638cfcb8e63
$ git status --short   # clean before audit edits
$ git switch -c release/v0.7.0-final-audit
```

Existing data was preserved; no existing scan history, report bundle, configuration or DB record was
deleted or overwritten. Live reports on disk before and after the audit/restart:

```
$ sha256sum ~/.local/share/reconx/reports/example.com/scan-012/manifest.json \
            ~/.local/share/reconx/reports/example.com/scan-016/manifest.json
a033dab29125ef5e51cb0171886ea286c75ed7bf9b71076f29347dfdeff5e250  .../scan-012/manifest.json
01271df06ed6ff6d7c14e849e1af56e4251b86699f2fb3845857193d31a3949c  .../scan-016/manifest.json
```

Both hashes are unchanged after the final live restart.

A live pre-restart SQLite online backup was created before restarting the running process:

```
$ ~/.local/bin/reconx db backup --label audit-pre-restart
Backup written: /home/xiotz/.local/share/reconx/backups/reconx-20261220-162500-audit-pre-restart.db
BACKUP_RC=0
$ stat -c '%a %s %n' .../reconx-20261220-162500-audit-pre-restart.db
600 2101248 .../reconx-20261220-162500-audit-pre-restart.db
```

**Preserved audit side effect:** while the pre-fix process was still running on port 8001, a probe
with `Origin: null` was accepted by the old code and created passive scan #17 (`example.com`,
profile `quick_recon`, 3 modules, completed). Per the preservation rule it was left in place; no
existing records were modified or deleted. Post-fix probes reject `Origin: null` with 403 and do not
create scans. Final live history total is 17 scans (16 pre-existing + scan #17).

The unrelated user process holding port 8000 stayed untouched throughout:

```
PID 1730741  python3 -m http.server 8000 --bind 127.0.0.1
```

Live launcher/process after final restart:

```
$ ~/.local/bin/reconx restart --no-browser
Port 8000 is in use; using port 8001 instead.
ReconX 0.7.0 started (pid 2099117) at http://127.0.0.1:8001
RESTART_RC=0
$ ~/.local/bin/reconx status --json   # STATUS_RC=0
running True pid 2099117 port 8001 version 0.7.0 health ok
$ curl -sS 'http://127.0.0.1:8001/api/scans?limit=100'
scans_total 17
```

Final live permissions after restart:

```
700 ~/.local/share/reconx
700 ~/.local/share/reconx/logs
700 ~/.local/share/reconx/reports
700 ~/.local/share/reconx/backups
700 ~/.local/share/reconx/run
700 ~/.config/reconx
600 ~/.config/reconx/config.toml
600 ~/.local/share/reconx/reconx.db
600 ~/.local/share/reconx/reconx.db-shm
600 ~/.local/share/reconx/reconx.db-wal
```

## 2. Dynamic security probes (live/isolated)

| Probe | Command / method | Exit / result |
|-------|------------------|---------------|
| Foreign Host header | `GET /api/health -H 'Host: evil.example'` (TestClient + live curl) | 421 `{"code":"invalid_host"}` |
| Origin `null` post-fix | `POST /api/scans -H 'Origin: null'` with valid JSON (TestClient + live curl) | 403 `{"code":"invalid_origin"}`, no scan created |
| Foreign Origin | `POST /api/scans -H 'Origin: https://evil.example'` | 403 `invalid_origin` |
| Allowed Origin + invalid target | `POST /api/scans -H 'Origin: http://testserver'` target `not a domain` | 422 (origin guard passed, target validation rejected) |
| CLI-style no-Origin mutation | `POST /api/scans` with bad target, no Origin | 422 `invalid_domain` |
| Non-loopback server bind | `server.main(["--host","0.0.0.0"])`, `192.168.1.10` | exit 2, "loopback-only" error |
| Report symlink escape | symlink inside report dir to outside secret; `GET /api/reports/file` | 404, outside content not returned |
| Report path traversal | `GET /api/reports/file?path=../../etc/passwd` | 404 |
| API token leakage | configured fixture token, ran ip_intel scan, generated report; searched API results, all report files and logs; opened all XLSX cells | token absent; settings show `••••••••` |
| CLI scope proxy fixture | local HTTP server + `pinned_proxy(example.com)` + real `whatweb`, `wafw00f`, `httpx` CLI | all three returned `ok=true`; local fixture received 9 requests; out-of-scope/metadata tests returned 403 |
| Pinned direct probe | local fixture with guarded `socket.getaddrinfo` | HTTP 200, correct path/Host; zero `example.com` DNS lookups |
| `public_get` production check | `web.public_get("https://data.iana.org/rdap/dns.json")` | HTTP 200, final URL unchanged, 594 services, RC=0 |

## 3. Report integrity

### 3.1 Existing live bundles (read-only verification)

Verification script: `verify_report_bundle.py` (scratch
`~/.hermes/profiles/tool-planner/cache/scratch/phase1probe/`). It recomputes every SHA-256 and byte
size and compares against `manifest.json`, cross-checks evidence JSONL/index/results, CSV row
counts, XLSX sheets/rows, and HTML/PDF headings/content.

```
$ .venv/bin/python verify_report_bundle.py ~/.local/share/reconx/reports/example.com/scan-016
PDF_INFO Producer: WeasyPrint 70.0 | Pages: 18 | Page size: 595.276 x 841.89 pts (A4)
MANIFEST_FILES 20 TOTAL_BYTES 890011
EVIDENCE 49 SHEETS 17 CSV_EXPORTS 14
ERRORS 0
rc=0

$ .venv/bin/python verify_report_bundle.py ~/.local/share/reconx/reports/example.com/scan-012
PDF_INFO Producer: WeasyPrint 70.0 | Pages: 18 | Page size: 595.276 x 841.89 pts (A4)
MANIFEST_FILES 20 TOTAL_BYTES 687909
EVIDENCE 22 SHEETS 17 CSV_EXPORTS 14
ERRORS 0
rc=0
```

Bundle structure verified: 14 CSV exports + `report.html` + `report.pdf` + `report.xlsx` +
`results.json` + `evidence/evidence.jsonl` + `evidence/index.csv` = 20 files listed in
`manifest.json`; `manifest.json` itself is the 21st file in the directory (self-hash is excluded by
design). All hashes/sizes matched; JSON/JSONL/CSV/XLSX counts and HTML/PDF sections agreed.

### 3.2 Isolated full-format generation, hostile input, and regeneration

`isolated_report_regen.py` copied the live DB read-only via SQLite backup to a temporary data
directory, then ran `generate_report` for existing completed scans #16 and #12. The live database
and live report bundles were never modified.

Results after the manifest duplicate fix:

```
SCANS [(12, 'example.com', 'completed', 'infrastructure_discovery'),
       (16, 'example.com', 'completed', 'full_passive')]
GEN1 1.87 example.com/scan-016 ['html','json','csv','xlsx','pdf'] pdf True warnings [] files 21
MANIFEST_FILES 20  MANIFEST_FORMATS ['html','json','csv','xlsx','pdf']  WARNINGS []
HTML_RAW_SCRIPT_PRESENT False
HTML_RAW_IMG_PRESENT False
HTML_ESCAPED_DOM True
HTML_ESCAPED_FINDING True
CSV_FORMULA_NEUTRALISED True
VERIFY1_RC 0  ... EVIDENCE 49 SHEETS 17 CSV_EXPORTS 14 ... ERRORS 0
GEN2 1.48 files 21 pdf True warnings []
HISTORY_UNCHANGED True
VERIFY2_RC 0  ... ERRORS 0
GEN12 1.35 files 21 pdf True warnings []
REPORT_ROOTS ['example.com']
LIVE_MANIFEST_UNCHANGED_STILL 01271df06ed6ff6d7c14e849e1af56e4251b86699f2fb3845857193d31a3949c
```

History-table counts before/after regeneration matched for every table (`scans`, `scan_modules`,
`evidence`, `findings`, `domains`, `dns_records`, `subdomains`, `ip_addresses`, `asn_information`,
`waf_detections`, `cdn_detections`, `technologies`, `tls_certificates`, `email_security`,
`related_assets`, `open_ports`, `scan_logs`, `targets`, `audit_logs`). Hostile values injected only
into the isolated copy (`=HYPERLINK(...)`, `<script>`, `<img onerror>`, `<svg onload>`, quotes,
newlines) were escaped in HTML and neutralised in CSV/XLSX. Path traversal and symlink escape tests
passed (404).

## 4. Comparison accuracy

Live before/after on the preserved scans:

```
# Before fix: GET /api/scans/12/compare/15
totals: added 35, removed 280, changed 0
(subdomains showed 250 removed although #15 did not collect subdomains)

# After fix (live post-restart):
GET /api/scans/12/compare/15 -> HTTP 200
totals {'added': 0, 'removed': 0, 'changed': 0}
not_comparable ['asns','cdn','dns_records','email_security','http_headers','ip_addresses',
                'open_ports','related_assets','subdomains','technologies','tls_certificates','waf']
partial ['findings']
```

All 13 categories are represented: subdomains, DNS records, IP addresses, ASNs, technologies, CDN,
WAF, TLS certificates, HTTP security headers, open ports, related assets, email security and
findings. Coverage-gated comparison tests (see `test_compare_coverage.py`, 6 tests) verify:

- Added/removed/changed records and before/after fields (`test_compare.py` full chain plus email
  SPF policy change `hardfail`→`pass_all`);
- Rotating DNS answers and TTL-only changes appear only as `dns_records.changed`; no findings,
  severities or vulnerability labels are invented;
- Newly expired certificates: observed baseline not-expired → `newly_expired=true` (existing test);
  baseline never observed the hostname → `newly_expired=false` but still listed as expired (new test);
  already expired in both → false;
- Missing data across different profiles is `not_comparable` with zero counts and coverage reasons,
  never removal;
- Incomplete module status (`failed`) is `not_comparable`, zero counts;
- Empty completed collection is compared honestly with zero counts;
- Findings compare only modules completed in both scans and are marked `partial` when module sets
  differ.

## 5. Installation, lifecycle and recovery

### 5.1 Automated slow tests (real install/launcher/uninstall/purge)

```
$ cd ~/ReconX/backend && ../.venv/bin/python -m pytest -o addopts="" -q -m slow
..                                                                       [100%]
2 passed, 566 deselected in 16.73s
SLOW_RC=0
```

These tests perform a real portable prefix install (venv, backend copy, built frontend,
DB migration, launcher), start server, health check, frontend index check, end-to-end scan,
backup, stop, uninstall without purge (verifies data/config preserved), a second uninstall with
`--purge --yes` in the isolated test environment (verifies data/config deleted), plus refusal to
touch a foreign `reconx` launcher. The installer test also asserts config `600` and data/log/report/
backup/run/config directories `700`.

### 5.2 Manual disposable upgrade from v0.6.0 → v0.7.0

In a disposable scratch workdir (configured with `RECONX_DATA_DIR`/`RECONX_CONFIG_DIR`
overrides; never the live data):

```
prev source: git archive 08bf3b3 (v0.6.0 snapshot)
prev frontend build: npm run build -> PREV_FRONTEND_BUILD_RC=0
prev install: bash prev/install.sh --source prev --prefix $WORK/prefix --bin-dir $WORK/bin \
              --skip-frontend-build --skip-testssl --quiet   -> PREV_INSTALL_RC=0
prev version: reconx --version -> reconx 0.6.0                 PREV_VERSION_RC=0
prev backup: reconx db backup --label prev-upgrade             PREV_BACKUP_RC=0
prev backup sha256: cf283323ee6d090ea01aa0b647bb0ea15cebbd34b303e980f1421d16d6a69ee9
upgrade: bash ~/ReconX/install.sh --source ~/ReconX --prefix $WORK/prefix --bin-dir $WORK/bin \
         --update --skip-frontend-build --skip-testssl --quiet  UPGRADE_RC=0
new version: reconx --version -> reconx 0.7.0                  NEW_VERSION_RC=0
db status: Revision 0001 (head 0001) up to date; 22 tables     DB_STATUS_RC=0
preservation: BACKUP_PRESERVED=yes, REPORT_MARKER_PRESERVED=yes, CONFIG_PRESERVED=yes
post-upgrade backup sha256 unchanged: cf283323...6a69ee9
post-upgrade modes: data/logs/reports/backups/run/config dirs 700; config.toml 600
start: reconx start --no-browser --port <free>                  START_RC=0
status: running True version 0.7.0 port <free>                  STATUS_RC=0
restart: reconx restart --no-browser --port <free>              RESTART_RC=0
stop: reconx stop                                               STOP_RC=0
uninstall (no purge): reconx uninstall --prefix ... --bin-dir ... --yes
  -> Removed launcher/application; Preserved data + config       UNINSTALL_RC=0
  PREFIX_REMOVED=yes, BACKUP_AFTER_UNINSTALL=yes, CONFIG_AFTER_UNINSTALL=yes
```

### 5.3 Launcher lifecycle, port fallback, duplicate/foreign process safety

`tests/test_launcher.py` (13 tests) passed in 25.74s, RC=0. Covered: version/help/unknown command,
status when stopped exits 3, start/status/stop lifecycle, duplicate start does not spawn a second
process, restart gets a new PID, stale PID cleanup, foreign PID never signalled, port conflict
fallback and strict `--port` error, browser opens only after health OK, no-browser without display,
scan CLI end-to-end/headless auto-start, and DB CLI migrate/backup/restore. Live restarts preserved
the user's port-8000 HTTP server PID 1730741 and fell back to 8001.

## 6. Regression tests and build

| Command (from `~/ReconX` unless shown) | Exit | Result |
|----------------------------------------|------|--------|
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q -m 'not slow'` | 0 | **566 passed, 2 deselected, 1 warning in 75.69s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q -m slow` | 0 | **2 passed, 566 deselected in 16.73s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q tests/test_launcher.py` | 0 | **13 passed in 25.74s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q tests/test_api.py tests/test_db.py` | 0 | **44 passed in 7.99s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q tests/test_reporting.py tests/test_compare.py tests/test_compare_coverage.py` | 0 | **18 passed in 8.12s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q tests/test_validation.py tests/test_port_service.py tests/test_http_analysis.py tests/test_security_audit.py` | 0 | **112 passed in 3.27s** |
| `cd backend && ../.venv/bin/python -m pytest -o addopts="" -q tests/test_security_audit.py` | 0 | **11 passed in 1.75s** |
| `cd backend && ../.venv/bin/python -m pytest --collect-only` | 0 | **568 tests collected** (566 normal + 2 slow) |
| `cd frontend && npm run build` | 0 | **built in 337ms** (Vite/rolldown; chunk-size/directive warnings only) |
| `git diff --check` | 0 | no whitespace errors |

Raw logs: `~/.hermes/profiles/tool-planner/cache/scratch/phase1probe/final_normal_summary.log`,
`final_slow_summary.log`, `group_*.log`, `final_frontend_build.log`, `report_regen_final.log`,
`proxy_tool_probe.py`, `verify_report_bundle.py`, `isolated_report_regen.py`.

## 7. Git diff and commit summary

- **Branch:** `release/v0.7.0-final-audit`, based on `b21625b922447579d89d25f220fb2638cfcb8e63`
  (`main` at Phase 7 / v0.7.0). Existing release tags/history were not modified (no tags existed
  and no history was rewritten).
- **Audit commit:** one commit on this branch (message planned:
  `Security audit fixes and release verification (v0.7.0 final audit)`).
- **Files changed:** 23 modified tracked files + 4 new files
  (`backend/tests/test_security_audit.py`, `backend/tests/test_compare_coverage.py`,
  `docs/FINAL-SECURITY-AUDIT.md`, `docs/RELEASE-VERIFICATION.md`).
- **Modified code/docs:**
  - `backend/reconx/api/app.py` — reject opaque/foreign/invalid origins; fixed loopback Host allowlist.
  - `backend/reconx/cli/launcher.py`, `backend/reconx/server.py` — refuse non-loopback bind.
  - `backend/reconx/paths.py`, `backend/reconx/db/base.py` — 700 dirs / 600 SQLite files (incl. config dir tightening).
  - `backend/reconx/modules/web_utils.py` — IP-pinned probes, scope-pinning loopback proxy, public-only redirect-safe `public_get`.
  - `backend/reconx/modules/builtin/domain_intel.py`, `ip_intel.py` — use `public_get` for RDAP production path (injected test clients preserved).
  - `backend/reconx/modules/builtin/tech_fingerprint.py`, `waf_detection.py` — proxy flags, redirect disabling, env proxy stripping.
  - `backend/reconx/modules/builtin/tls_analysis.py` — apex scope gate, `--ip` pinning, private testssl output dir; HSTS via pinned probe.
  - `backend/reconx/core/compare.py` — per-category module coverage, `not_comparable`/`partial`, findings module gating, expiry/newly-expired accuracy.
  - `backend/reconx/core/reporting.py` — formula neutralisation hardening (leading whitespace/newline), manifest duplicate entry fix.
  - `install.sh` — 0.7.0 version string, 700 data/log/report/backup/run/config dirs, 600 config.toml on new/existing.
  - `frontend/src/types.ts`, `frontend/src/pages/ComparePage.tsx` — comparison coverage/status UI.
  - Tests updated: `conftest.py`, `test_http_analysis.py`, `test_tech_fingerprint.py`, `test_waf_detection.py`, `test_tls_analysis.py`, `test_compare.py`, `test_install.py`; new security/compare coverage suites.
- **Unchanged:** all live scan/report/evidence/configuration records, unrelated user process on port 8000, release version number (no new phase/features).

## 8. Final verdict

**Release ready with documented limitations.** All confirmed high/medium findings and the low-severity
origin-null issue were fixed and retested; the full normal and slow test suites, focused suites,
frontend production build, report integrity checks, comparison coverage checks, live guard checks,
disposable v0.6.0→v0.7.0 upgrade, lifecycle and uninstall preservation checks passed. The remaining
limitations are external to the release behavior: real testssl.sh execution was blocked by the Hermes
gateway's >1 MiB script scan cap, root/system install was not attempted because sudo requires a
password, and active external targets were intentionally not tested destructively.
