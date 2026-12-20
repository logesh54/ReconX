# ReconX — Phase 1 acceptance evidence

Date: 2026-12-20 · Host: Kali GNU/Linux Rolling (6 cores, 15 GB RAM) · Install mode verified live: `--user`
(Python 3.14.10). The system-mode path (`--prefix` + `--bin-dir`) is verified by
`tests/test_install.py`; `sudo ./install.sh` must be run by the operator (no passwordless sudo in this shell).

## 1. Python 3.14 compatibility

Probe venv (CPython 3.14.10) installed and imported the full runtime dependency set:

```text
PY 3.14.10
fastapi 0.168.3 | pydantic 2.14.4 | sqlalchemy 2.1.10 | alembic 1.20.1 |
httpx 0.29.0 | weasyprint 70.0 | openpyxl 3.1.5 | dns 2.9.2
```

Note: only `python3` → `python3.14` exists on the host. During a failed installer dry-run the
fallback chain also pulled a uv-managed CPython 3.12 (`~/.local/bin/python3.12`), which installed
and imported the same deps — the fallback path works. Installer candidate order is now
`python3` (3.14 primary) → 3.13 → 3.12 → 3.14 → 3.15 → uv-managed 3.12.

## 2. Installation (`./install.sh --user`)

```text
==> ReconX installer 0.1.0 (mode: user)
  OS: Kali GNU/Linux Rolling
  Install user: xiotz (data: /home/xiotz/.local/share/reconx)
  Source: /home/xiotz/ReconX
  Node: v24.22.2 · npm: 12.2.2

==> Python environment
  Trying python3 (Python 3.14.10)
  Python: Python 3.14.10 - dependencies verified

==> Frontend
  Built frontend: /home/xiotz/ReconX/frontend/dist   (vite 8.4.4 → index-*.js 985 kB / css 47 kB)

==> Optional tool: testssl.sh
  testssl.sh downloaded, SHA-256 verified, installed under /home/xiotz/ReconX/tools

==> Configuration and data directories
  Wrote config: /home/xiotz/.config/reconx/config.toml      (mode 600)

==> Installing reconx launcher
  Launcher: /home/xiotz/.local/bin/reconx -> /home/xiotz/ReconX

==> Initializing database
Database migrated: (new) -> 0001 (head 0001)
  Database:  /home/xiotz/.local/share/reconx/reconx.db (exists)
  Revision:  0001  (head 0001)  - up to date
  Tables:    22 (21/21 expected)

==> Verification
reconx 0.1.0
  Launcher status check OK (exit 3: not running yet)
  External tools: 12/12 tools available.

==> Installation complete - ReconX 0.1.0
install_exit=0
```

Pinned checksum verified at install: `23bb53d50ae093b89631e9fff547c087f632bf35f7a3d7dc78dd4ffff56cd779`
(testssl.sh v3.2.5 tarball, `tools/checksums.txt`). `tests/test_install.py` proves a tampered
archive is rejected (exit 4, nothing extracted).

Installer bugs found and fixed during this phase:
* `readme = "../README.md"` in `backend/pyproject.toml` broke setuptools builds from an
  isolated build dir → removed.
* `. /etc/os-release` clobbered the installer's `VERSION` variable (Kali's `VERSION="2026.4"`)
  → now read in a subshell and the script uses `RECONX_VERSION`.
* User-mode install now includes the `[dev]` extra so `pytest` is available from the checkout.

## 3. Browser startup verification (real desktop, default browser)

Port 8000 is occupied on this host by an unrelated user process (`python3 -m http.server 8000`,
pid 1730741). The launcher auto-fell back to 8001 and opened Chrome on `DISPLAY=:10` only after
`/api/health` succeeded:

```text
$ DISPLAY=:10 reconx start
Port 8000 is in use; using port 8001 instead.
ReconX 0.1.0 started (pid 1822317) at http://127.0.0.1:8001
Logs: /home/xiotz/.local/share/reconx/logs
Dashboard opened in the default browser.
start_exit=0

$ DISPLAY=:10 xdotool search --name "ReconX"  |  xdotool getwindowname
window 79691779 title: ReconX — Domain & IP Intelligence - Google Chrome
```

Backend access log proving the browser fetched and executed the SPA (no 4xx/5xx):

```text
GET / HTTP/1.1 200
GET /assets/index-Ci1O9p9N.js HTTP/1.1 200
GET /assets/index-DwD1br8a.css HTTP/1.1 200
GET /favicon.ico HTTP/1.1 200
GET /api/health HTTP/1.1 200
GET /api/dashboard HTTP/1.1 200
```

## 4. CLI command verification

```text
$ reconx status            → "ReconX is not running."            (exit 3)
$ reconx start             → fallback 8001, pid 1822317, browser opened
$ reconx status            → running · URL http://127.0.0.1:8001 · DB ok (revision 0001)
$ reconx start             → "ReconX is already running (pid 1822317)" (no new browser tab)
$ reconx restart --no-browser → pid 1822317 → 1822670
$ reconx scan example.com --wait
  Scan #1 queued: example.com (profile=quick_recon, mode=passive)
  [1/1] scope_check: completed (4 ms) - domain target validated (public); mode=passive
  Scan #1 completed in 10 ms
$ reconx scan 192.0.2.10 --wait
  [1/1] scope_check: completed (2 ms) - ipv4 target validated (public); mode=passive
$ reconx scan 10.0.0.5
  Error: 10.0.0.5 is a non-public address outside the authorized scope... (exit 1)
$ reconx scan example.com --active
  Error: active reconnaissance requires explicit authorization confirmation... (exit 2)
$ reconx scans
   2  192.0.2.10  quick_recon  passive  completed  100%
   1  example.com quick_recon  passive  completed  100%
$ reconx db backup --label phase1-acceptance
  Backup written: ~/.local/share/reconx/backups/reconx-20261220-132043-phase1-acceptance.db
$ reconx db backups        → lists the backup (258048 bytes)
$ reconx db status         → Revision 0001 (head 0001) - up to date · Tables 22 (21/21 expected)
$ reconx db migrate        → refused while running: "stop ReconX before running this database operation" (exit 1)
$ reconx reports           → "No reports generated yet. Report directory: ~/.local/share/reconx/reports"
$ reconx tools             → 12/12 tools available (subfinder, amass, assetfinder, dnsx, httpx, wafw00f,
                             whatweb, naabu, nmap, testssl, openssl, whois)
$ reconx stop              → "ReconX stopped (pid 1822670)."
$ reconx status            → "ReconX is not running." (exit 3)
```

`reconx --version` → `reconx 0.1.0`; `reconx help` → full usage.

## 5. Test results

Command: `cd backend && ../.venv/bin/python -m pytest tests -q` (pytest 9.2.0, Python 3.14.10)

```text
........................................................................ [ 55%]
..........................................................               [100%]
exit=0     → 130 tests passed (pytest 9 `-q` omits the final "N passed" line)
```

| File | Tests | Covers |
|---|---|---|
| `tests/test_validation.py` | 60 | domain / IPv4 / IPv6 / IDNA, restricted ranges, metadata endpoints, allowlist |
| `tests/test_api.py` | 33 | API, authz/scope rules, audit, secrets, headers, rate limit, reports, SPA |
| `tests/test_launcher.py` | 13 | real subprocess start/stop/restart/status, duplicate guard, stale/foreign PID, port fallback, browser-after-health, scan/db CLI |
| `tests/test_db.py` | 11 | migration to head, 21 tables, backups, retention, restore roundtrip, safety copy |
| `tests/test_orchestrator.py` | 9 | failure isolation, timeout, cancel (running + queued), restart reconciliation, concurrency semaphore |
| `tests/test_install.py` | 4 | testssl checksum verify/mismatch/skip, prefix install → start → scan → backup → uninstall/purge, foreign-launcher protection |

Coverage (`--cov=reconx`, launcher/db-CLI/server omitted — exercised through subprocess tests):
**89 %** (1918 statements, 203 missed).

## 6. Known issues

* `sudo ./install.sh` not executed from this session (sudo requires a password; `/opt` and
  `/usr/local/bin` are root-owned). The same code path is exercised in `test_install.py` with
  `--prefix`/`--bin-dir` under a temp root; run `sudo ./install.sh` once to install system-wide.
* `~/ReconX/.venv` was created by the installer with Python 3.14.10; a uv fallback interpreter
  (`python3.12`) remains in `~/.local/bin` from the dry-run — harmless, removable.
* pytest reports `StarletteDeprecationWarning` (httpx TestClient shim) and a few
  `ResourceWarning: unclosed database` from SQLAlchemy test teardown — cosmetic only.
* `reconx db status | head` initially raised `BrokenPipeError`; fixed in `launcher.py` and
  `db/cli.py` entry points.
* Phase 1 ships one real module (`scope_check`); the intelligence pages show honest empty states
  until their modules land in Phases 2–6.

## 7. Pending for next phases

* Phase 2: `domain_intel` (RDAP), `dns_intel` (A/AAAA/MX/NS/TXT/SOA/CAA/SRV), dashboard widgets.
* Phase 3: `subdomain_discovery`, `ip_intel`. Phase 4: `waf_detection`, `cdn_detection`,
  `tech_fingerprint`, `http_analysis`. Phase 5: `tls_analysis`, `email_security`.
  Phase 6: `port_service`, `related_assets`, graph enrichment. Phase 7: reports + comparison.
