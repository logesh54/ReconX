# ReconX — Domain & IP Intelligence Platform

Local-first cybersecurity reconnaissance platform for **authorized** domain and IP
intelligence work. FastAPI backend, React dashboard, a single `reconx` CLI launcher,
SQLite storage with versioned migrations and backups — bound to `127.0.0.1` only.

> **Build status: Phase 2 of 7 complete (v0.2.0).** Passive **domain intelligence**
> (RDAP: registrar, key dates, statuses, nameservers, DNSSEC) and **DNS intelligence**
> (A/AAAA/MX/NS/TXT/SOA/CAA/SRV/DS, DMARC + DKIM TXT, PTR, provider inference, raw
> responses as evidence) are live and wired into the dashboard, the scan detail page and
> dedicated Domain Intelligence / DNS Intelligence pages. The orchestrator, database,
> launcher, installer, reporting skeleton and the Phase 1 platform are unchanged in
> contract. Subdomain discovery + IP intelligence land in Phase 3; WAF/CDN/HTTP/tech in
> Phase 4; TLS + email security in Phase 5; ports/related assets/graph enrichment in
> Phase 6; reports + comparison in Phase 7. The dashboard reports only what is actually
> registered and stored — never fabricated data.

---

## Quick start

```bash
# System install (needs sudo): /opt/reconx + /usr/local/bin/reconx
sudo ./install.sh

# or per-user install (no sudo): ~/ReconX/.venv + ~/.local/bin/reconx
./install.sh --user

reconx                 # start backend, wait for health, open the dashboard
reconx status
reconx scan example.com --wait                 # quick_recon: scope_check + RDAP + DNS
reconx scan example.com -p domain_intelligence --wait
reconx stop
```

Installation is idempotent. The installer verifies the OS, Python (3.12–3.14 with an
automatic fallback interpreter search), Node ≥ 20, builds the frontend, creates the
venv, installs `testssl.sh` with a **pinned SHA-256** check, creates data/config
directories, runs database migrations and self-verifies the launcher.

### Requirements

| Component | Requirement | Notes |
|---|---|---|
| OS | Linux (Kali Rolling tested) | |
| Python | 3.12 – 3.14 | **3.14.10 verified** with all pinned dependencies |
| Node.js / npm | ≥ 20 (Node 24 tested) | needed for the frontend build |
| Optional recon tools | subfinder, amass, assetfinder, dnsx, httpx (ProjectDiscovery), naabu, nmap, wafw00f, whatweb, testssl.sh, openssl, whois | discovered at runtime; missing tools never crash the app (`reconx tools`) |

Python fallback: if the default `python3` fails to install/import the dependency set, the
installer tries `python3.13`, `python3.12`, `python3.14`, `python3`, and finally a
uv-managed CPython 3.12. The resolved interpreter is printed and used for the venv.

---

## CLI reference

```text
reconx                          start backend + open dashboard (health-checked)
reconx start [--port N] [--no-browser]
reconx stop
reconx restart [--port N] [--no-browser]
reconx status [--json]          exit 0 running, 3 stopped, 1 unhealthy
reconx scan <target> [--profile P] [--active --authorize] [--note TEXT] [--wait] [--json]
reconx scans [--limit N] [--json]
reconx reports [--json]
reconx db migrate [--no-backup] [--force]
reconx db backup [--label L]
reconx db backups [--json]
reconx db restore <file> [--force]
reconx db status [--json]
reconx tools [--refresh] [--json]
reconx update
reconx version | --version | help | --help
```

Targets: bare domain (`example.com`), IPv4 (`192.0.2.10`), IPv6 (`2001:db8::1`).
Scan profiles: `quick_recon` (default), `full_passive`, `domain_intelligence`,
`ip_intelligence`, `infrastructure_discovery`, `custom`.

### Launcher safety guarantees

* **Never kills unrelated processes.** The PID file stores a random `instance_id` that is
  injected into the server's environment (`RECONX_INSTANCE_ID`) and echoed by
  `/api/health`. A process is only signalled when its `/proc/<pid>/environ` (or its health
  response) carries that instance id. Anything else is treated as foreign: the stale PID
  file is removed and the process is left alone (`reconx stop` exits 1 with a message).
* **Single instance.** `flock` serialises mutations; a healthy running instance makes
  `reconx start` print "already running" and exit 0 without spawning a second process
  or opening another browser tab.
* **Browser only after health.** `xdg-open` (or `$RECONX_BROWSER`, used by tests) runs
  only after `GET /api/health` returns `status: "ok"` **and** the reported `instance_id`
  matches the process that was just started.
* **Port handling.** Default `8000`; if busy, the next free port in `8001–8010` is used
  (announced on stdout). `--port N` is strict: busy port → error, nothing started.
* **Stale PID files** (dead PID, corrupt JSON, foreign PID) are cleaned up safely.
* Server runs as a detached session leader (`start_new_session`); `stop` sends SIGTERM to
  that process group, waits 10 s, then SIGKILL. Logs in `~/.local/share/reconx/logs/`
  (`application.log`, `backend.log`, `scan.log`, `error.log`).

---

## Installation layout

System mode (`sudo ./install.sh`):

```text
/opt/reconx/
├── backend/            Python package + Alembic migrations (migrations/versions/0001_initial_schema.py)
├── frontend/dist/      built React dashboard
├── scripts/            fetch_testssl.sh
├── tools/              testssl.sh-3.2.5/ + manifest.json + checksums.txt
├── venv/               Python virtualenv (editable install of backend/)
├── config/config.example.toml
├── install.sh, uninstall.sh
└── VERSION (in package)

/usr/local/bin/reconx   generated launcher (marker: "reconx-launcher")
~/.local/share/reconx/  data dir: reconx.db, reports/, backups/, logs/, run/
~/.config/reconx/       config.toml (mode 600)
```

User mode (`./install.sh --user`): runtime lives in `~/ReconX` (`.venv/`, `frontend/dist/`,
`tools/`), launcher in `~/.local/bin/reconx`, data/config dirs are the same.

Uninstall:

```bash
sudo ./uninstall.sh            # removes /opt/reconx + launcher, keeps data
./uninstall.sh --user          # removes venv/dist/node_modules/fetched tools, keeps source + data
./uninstall.sh --user --purge --yes   # also removes scan history, reports, backups, config
```

---

## Dashboard

`http://127.0.0.1:8000` (or the fallback port). Dark navy/blue professional UI with the
full sidebar structure from the specification:

Dashboard · New Reconnaissance · Scan History · Domain Intelligence · IP Intelligence ·
Subdomain Discovery · DNS Intelligence · WAF Detection · CDN Detection · Technology
Fingerprinting · TLS/SSL Analysis · Email Security · Related Assets · Infrastructure
Graph · Reports · Settings · About ReconX.

Phase 1 is live for: Dashboard (real aggregates from the DB), New Reconnaissance
(form, target auto-detection, profile picker, passive/active mode with authorization
confirmation modal, custom modules), Scan History (filters, live progress), Scan Detail
(per-module timeline, counts, findings, evidence payloads, execution log, cancel),
Infrastructure Graph (evidence-derived React Flow canvas with export), Reports (listing),
Settings (allowlist, concurrency, optional API keys — write-only secrets, audit trail),
About (tool availability matrix, modules, limitations). **Domain Intelligence** and
**DNS Intelligence** are live Phase 2 pages backed by `/api/intel/domain` and
`/api/intel/dns` (latest snapshot per domain, record-type filters, search, CSV/JSON
export, DNSSEC + provider + SPF/DMARC/DKIM signals); the remaining intelligence pages
are wired in the navigation with honest empty states until their modules land in
Phases 3–6. The dashboard adds a DNS-records counter and a latest-domains list, and the
scan detail page renders the RDAP registration block + DNS record table for completed
scans.

API: `/api/health`, `/api/meta`, `/api/dashboard`, `/api/scans` (+ `/results`, `/graph`,
`/log`, `/cancel`), `/api/intel/domain`, `/api/intel/dns` (+ `/{scan_id}`), `/api/settings`,
`/api/audit`, `/api/reports`, tool availability via `/api/meta`. OpenAPI docs at `/api/docs`.

### Phase 2 intelligence modules

| Module | Activity | Data | Persistence |
|---|---|---|---|
| `domain_intel` (phase 2, order 10, timeout 60 s) | passive (RDAP HTTP) | RDAP domain object via IANA bootstrap (7-day disk cache) with `rdap.org` fallback: registrar name + IANA ID + URL, registration / last-changed / expiration dates, EPP statuses, nameservers, DNSSEC (`secureDNS.delegationSigned`) | `domains` row (normalized) + raw RDAP JSON in `evidence` (`rdap_domain`) and `domains.raw_json`; 404 → `rdap_lookup` evidence, module completed with “no registration data”, no row invented; missing/redacted data → NULLs + `redacted=true`; transport/5xx errors fail only this module |
| `dns_intel` (phase 2, order 20, timeout 100 s) | passive (DNS resolver) | A, AAAA, MX, NS, TXT, SOA, CAA, DS; common SRV services (`_sip._tcp`, `_xmpp-server._tcp`, …); `_dmarc` TXT; 10 common DKIM selectors; NS address lookups; PTR for resolved addresses | one `dns_records` row per non-empty record set (normalized `values_json` + raw response) plus `dns_response` evidence per record-bearing query and one `dns_analysis` evidence (provider, DNSSEC, SPF/DMARC/DKIM signals, resolution status); findings are `informational`/`observation` only |

`quick_recon` = `scope_check` → `domain_intel` → `dns_intel`. Domain modules skip
themselves cleanly (`status=skipped`) for IPv4/IPv6 targets. DNS provider inference
(Cloudflare, Route 53, GoDaddy, Namecheap, Google Cloud DNS, Azure DNS, NS1, UltraDNS,
DigitalOcean, …) is explicitly labelled heuristic. A redacted/partial RDAP answer is
flagged rather than filled with guesses.

---

## Architecture

```text
reconx (CLI launcher, stdlib only)
  └─ spawns: venv/bin/python -m reconx.server  (detached session)
        └─ FastAPI + Uvicorn on 127.0.0.1:<port>
              ├─ security middleware (Host/Origin/rate limit/CSP)
              ├─ API routers  ── SQLAlchemy 2 ── SQLite (WAL, FK on)
              ├─ static React SPA (frontend/dist)
              └─ Orchestrator (asyncio, in-process)
                    ├─ one task per scan, semaphore = max concurrent scans
                    ├─ modules run sequentially per scan in worker threads
                    ├─ per-module timeout (asyncio.wait_for) + exception isolation
                    ├─ evidence / findings / logs persisted per module (committed immediately)
                    └─ registry-based modules (reconx.modules.builtin.*)
```

Adding a reconnaissance module = create `reconx/modules/builtin/<name>.py`, define a
`ModuleSpec`, call `register(spec, runner)`; the core, API, UI and database are untouched
(the database schema already contains the 21 tables for all planned result types).

### Database (21 tables)

`targets`, `scans`, `scan_modules`, `scan_logs`, `domains`, `dns_records`, `subdomains`,
`ip_addresses`, `asn_information`, `waf_detections`, `cdn_detections`, `technologies`,
`tls_certificates`, `email_security`, `related_assets`, `open_ports`, `findings`,
`evidence`, `reports`, `application_settings`, `audit_logs`.

* **Migrations:** Alembic (`backend/migrations`, rev `0001`). Migrations run automatically
  on server start (with a pre-migration backup when the schema is behind) and manually
  via `reconx db migrate`.
* **Backups:** consistent SQLite online backup API → `~/.local/share/reconx/backups/`
  (`reconx-<UTC timestamp>-<label>.db`, mode 600). Automatic before migrations and
  restores; retention = `backup.retention` setting (default 10). `reconx db restore <file>`
  validates the backup with `PRAGMA integrity_check`, saves the current DB as
  `pre-restore` first, then swaps it in. Restore/migrate are refused while the server runs
  (override with `--force` at your own risk; backup works while running).
* **Evidence model:** every module output is stored with `source`, `collected_at`, and a
  raw payload (`evidence.payload_json`); findings carry `classification`
  (`confirmed` | `observation` | `informational`) separate from `severity`.

### Security posture

* Binds `127.0.0.1` by default; non-loopback binding prints a warning (no auth exists).
* **DNS-rebinding protection:** requests whose `Host` header is not loopback (or the
  configured host) get `421`.
* **Cross-origin writes blocked** (`403`) on POST/PUT/PATCH/DELETE when `Origin` is foreign.
* **Rate limiting** on mutating requests (`limits.mutations_per_minute`, default 120/min).
* CSP (`default-src 'self'`), `X-Content-Type-Options`, `X-Frame-Options: DENY`,
  `Referrer-Policy`, `Permissions-Policy`; `Cache-Control: no-store` on `/api`.
* **Target validation:** domains (IDNA), IPv4/IPv6 only; no schemes/paths/ports.
* **Scope allowlist:** public unicast + RFC 5737/3849 documentation ranges allowed by
  default; RFC1918 / loopback / link-local / CGNAT / ULA / multicast / unspecified targets
  require an explicit `security.allowed_targets` entry (CIDR / IP / domain / `*.domain`).
* **Cloud metadata endpoints** (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`,
  `fd00:ec2::254`, `fe80::a9fe:a9fe`, IPv4-mapped variants) are **never** valid targets,
  allowlist or not.
* **Active mode** requires `authorized=true` (UI confirmation modal + checkbox, CLI
  `--active --authorize`, API 422 otherwise); active/contact modules are filtered out of
  passive scans, and the authorization is stored on the scan + audit log.
* **Subprocess policy** (for Phases 2–6): argument lists only (never `shell=True`),
  explicit timeouts, output caps, capability-probed tool paths. `/usr/bin/httpx` on Kali
  is the Python httpx CLI — the resolver requires `projectdiscovery` in the probe output
  to accept the Go `httpx`.
* **Secrets** (optional API keys) are stored locally and are write-only through the API
  (`••••••••`), never written to audit logs or returned.
* Reports path traversal is blocked; report files are served only from the reports dir.

---

## testssl.sh integrity

`scripts/fetch_testssl.sh` downloads `testssl.sh v3.2.5` from GitHub, computes SHA-256,
and refuses to extract on mismatch (exit 4; the installer aborts the install).
The pinned digest lives in `tools/checksums.txt` (and as the fetcher default):

```text
23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779  testssl.sh@v3.2.5
```

Upstream publishes no checksum files for the tag archive, so the pin is reviewed and
committed here. The fetcher records `source_url`, `sha256`, `path`, `installed_at` in
`tools/manifest.json` and a `.reconx-verified` marker. Network failure is non-fatal
(warning; TLS module will fall back to openssl in Phase 5); a **checksum mismatch is
fatal**.

---

## Configuration

`~/.config/reconx/config.toml`:

```toml
[server]
host = "127.0.0.1"   # keep loopback
port = 8000          # preferred; fallback 8001..8010 if busy

[ui]
open_browser = true

[logging]
level = "INFO"
```

Runtime settings (stored in `application_settings`, editable in the dashboard or
`PUT /api/settings`): `security.allowed_targets`, `scan.max_concurrent_scans` (2),
`scan.default_profile` (`quick_recon`), `scan.module_timeout_s` (120),
`limits.mutations_per_minute` (120), `backup.retention` (10), optional
`api.ipinfo_token`, `api.shodan_api_key` (not required by Phase 1–5 modules).

Environment overrides: `RECONX_HOME`, `RECONX_DATA_DIR`, `RECONX_CONFIG_DIR`,
`RECONX_PORT`, `RECONX_HOST`, `RECONX_OPEN_BROWSER=0`, `RECONX_BROWSER` (browser command),
`RECONX_TESTSSL`, `RECONX_TOOL_DIRS`, `RECONX_DATABASE_URL`.

---

## Testing

```bash
cd backend
../.venv/bin/python -m pytest                   # all tests
../.venv/bin/python -m pytest -m "not slow"     # skip installer tests
../.venv/bin/python -m pytest tests/test_api.py -q
```

Test layout:

| File | Covers |
|---|---|
| `tests/test_validation.py` | domain / IPv4 / IPv6 / IDNA validation, restricted ranges, metadata block, allowlist semantics |
| `tests/test_db.py` | migration to head, 21 tables, idempotent upgrade, pre-migration backup, backup/list/retention, restore roundtrip + safety copy, invalid restore rejection, FK enforcement |
| `tests/test_api.py` | health, meta, dashboard aggregates, scan lifecycle, invalid requests (422 codes), allowlist flow, active authorization, audit, secret masking, settings validation, reports download + traversal block, Host/Origin protections, security headers, rate limit, SPA fallback |
| `tests/test_orchestrator.py` | module failure isolation, timeout, all-failed scan, evidence/findings, cancel running/queued, restart reconciliation, concurrency semaphore, profile resolution |
| `tests/test_launcher.py` | real backend subprocess: start/status/stop/restart, duplicate-instance protection, stale PID cleanup, foreign PID safety, port fallback/strict port, browser opens only after health (+ no duplicate tab, `--no-browser`), scan/scans/reports/tools/update CLI, db migrate/backup/restore CLI |
| `tests/test_install.py` | `fetch_testssl.sh` checksum verify/mismatch/skip + pinned hash consistency, full prefix install (copy, venv, DB init, launcher, start, scan, backup) and uninstall (preserve vs `--purge`), non-ReconX launcher protection |
| `tests/test_domain_intel.py` | RDAP parser on real/redacted/partial/malformed fixtures, IANA bootstrap suffix matching + cache/fetch/stale fallback, fetch fallback chain (bootstrap → rdap.org, 404 authoritative), runner: persistence + evidence, 404 no-row path, 5xx module-failure isolation, redacted flag, IP-target skip |
| `tests/test_dns_intel.py` | TXT unquoting, provider inference (label boundaries), query plan/dedupe/deadline/exception isolation, analysis of full/NXDOMAIN/missing-signal collections, DKIM empty-key detection, runner: 13 stored record sets + raw-response evidence, NXDOMAIN observation, provider/DNSSEC/SPF/DMARC findings, DKIM observation |
| `tests/test_intel_api.py` | `/api/intel/domain` + `/api/intel/dns` latest-snapshot/dedupe/filters, DNS detail + 404, scans without DNS rows excluded, dashboard DNS-records + latest-domains widgets |

All tests run fully offline: an autouse fixture in `conftest.py` replaces the RDAP fetch
and DNS collection with deterministic fake data (`make_fake_rdap`, `make_fake_dns`); parser
and fetch/collector unit tests use the captured real functions with fake HTTP/resolver
transports. Live network verification is done manually (see `docs/PHASE-2-ACCEPTANCE.md`).

Live checks used during development: `example.com` passive scan, `192.0.2.10`,
sparse/dense `reconx status`, installer runs.

---

## Known limitations (Phase 2)

* Registered modules: `scope_check`, `domain_intel`, `dns_intel`. Profiles still list
  later-phase modules under `unavailable` (shown honestly in the API/UI).
* DNS SRV and DKIM are bounded probes (common service prefixes / 10 common selectors) —
  records outside those labels are not guessed.
* DNS provider identification is a heuristic from NS hostnames (informational finding,
  confidence medium); it does not prove ownership.
* RDAP registries that redact data yield `redacted=true` rows with NULL fields; no
  fallback to scraping registrar websites is attempted.
* DNS answers come from the system resolver (answers may be cached); the raw DNS
  message is stored per record-bearing query.
* Email-security analysis in Phase 2 is limited to presence observations
  (SPF/DMARC/DKIM records in DNS); full analysis lands in Phase 5.
* No report files yet (`reconx reports` shows an empty state; Phase 7).
* Scan diff/comparison UI is not present yet (Phase 7).
* Python threads cannot be force-killed: after a module timeout the scan continues but
  the abandoned worker thread finishes in the background. Module runners must enforce
  their own subprocess timeouts (documented in `core/orchestrator.py`).
* `reconx update` needs a git checkout with a remote; local builds print instructions.
* `reconx db *` CLI operations target SQLite (`RECONX_DATABASE_URL` Postgres is accepted
  by SQLAlchemy but backup/restore CLI is SQLite-only by design).
* `sudo ./install.sh` must be run by a user with sudo rights (the sandbox used to build
  this had no passwordless sudo, so the `--user` install and a custom-prefix copy of the
  system path were verified end-to-end).
* The dashboard is unauthenticated by design and must stay bound to loopback.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Platform: API, DB/migrations/backups, dashboard, launcher CLI, installer, orchestrator, `scope_check` | ✅ done (v0.1.0) |
| 2 | RDAP domain intelligence, DNS intelligence (A/AAAA/MX/NS/TXT/SOA/CAA/SRV/DS, DMARC/DKIM, PTR), Domain + DNS pages, dashboard widgets | ✅ done (v0.2.0) |
| 3 | Passive subdomain discovery (subfinder/amass/assetfinder/crt.sh), DNS resolution, wildcard detection, IP intelligence (RDAP/Team Cymru/ipinfo/ip-api) | next |
| 4 | WAF (wafw00f), CDN detection, HTTP analysis (httpx), technology fingerprinting (WhatWeb) |
| 5 | TLS/SSL analysis (openssl + testssl.sh), email security (SPF/DMARC/DKIM), HTTP observations |
| 6 | Authorized port/service discovery (naabu/nmap), related assets, evidence-only asset graph |
| 7 | Reports (PDF/HTML/JSON/CSV/XLSX + evidence folder), scan comparison, final acceptance tests |
