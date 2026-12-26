# ReconX — Domain & IP Intelligence Platform

ReconX is a **local-first security reconnaissance platform** for authorized domain and IP intelligence work. Enter a domain or IP address, run a scan, and review the results in a local web dashboard covering DNS, subdomains, IP/ASN data, HTTP responses, security headers, WAF/CDN detection, technology fingerprints, TLS certificates, email security, open ports, related assets and an evidence-based infrastructure graph.

![ReconX dashboard](docs/screenshots/dashboard.png)

*ReconX v0.9.0 dashboard — the local web interface at `http://127.0.0.1:7070`*

## Start the web interface

```bash
# First time only: install ReconX
git clone https://github.com/logesh54/ReconX.git
cd ReconX
./install.sh

# Start the backend and open the dashboard
reconx
```

Then open **[http://127.0.0.1:7070](http://127.0.0.1:7070)** in your browser — `reconx` normally opens it for you.

| I want to… | Command |
|---|---|
| Start the dashboard and open the browser | `reconx` |
| Start without opening a browser | `reconx start --no-browser` |
| Check that it is running | `reconx status` |
| Stop it | `reconx stop` |
| Start on a specific port (strict) | `reconx start --port 7070 --no-browser` |

- **Default URL:** `http://127.0.0.1:7070` (loopback only — not reachable from other machines).
- If port `7070` is busy, ReconX automatically uses the next free port in `7071–7080` and prints the URL it chose.
- The first browser session on a fresh install automatically becomes the local **Super Admin** (no login page).
- If `~/.local/bin` is not in your `PATH`: `export PATH="$HOME/.local/bin:$PATH"`.

### Requirements

| Component | Requirement | Notes |
|---|---|---|
| OS | Linux (Kali Rolling tested) | |
| Python | 3.12 – 3.14 | installer creates a private virtual environment automatically |
| Node.js / npm | ≥ 20 | **optional** — only needed to rebuild frontend source (`./install.sh --build-frontend`); normal installs use the bundled `frontend/dist` |
| Optional recon tools | subfinder, amass, assetfinder, dnsx, httpx, naabu, nmap, wafw00f, whatweb, testssl.sh, openssl, whois | detected automatically at runtime; missing tools never crash ReconX (`reconx tools`) |

`./install.sh` performs a per-user install (use `sudo ./install.sh` for a system-wide `/opt/reconx` install). It creates the environment, runs database migrations and verifies the launcher and bundled dashboard.

## Run your first scan

Use **New Reconnaissance** in the dashboard, or run a scan from the terminal:

```bash
reconx scan example.com --wait                 # default: passive reconnaissance, no packets to target
reconx scan example.com -p full_passive --wait # passive full profile: DNS, subdomains, IP, CDN, email, related assets

# Active checks contact the target and require explicit authorization:
reconx scan example.com -p infrastructure_discovery --active --authorize --note "authorized scope" --wait
```

Passive is the default. Active scans reject the request unless `--active --authorize` is supplied and you are authorized to test the target. Core profiles: `quick_recon`, `full_passive`, `domain_intelligence`, `ip_intelligence`, `infrastructure_discovery`, `custom`.

## Dashboard guide

| Tab | What it is for |
|---|---|
| **Dashboard** | Live totals from stored scans: scans, domains, DNS records, IPs, subdomains, live hosts, technologies, TLS, email, open ports, related assets and findings |
| **New Reconnaissance** | Pick a domain/IP, choose a profile and passive/active mode, and start a scan |
| **Scan History / Scan Detail** | Browse scans, watch live module progress and inspect per-module counts, evidence and logs |
| **Domain & DNS Intelligence** | Registration/RDAP facts plus A/AAAA/MX/NS/TXT/CAA/DMARC/DNSSEC records |
| **Subdomain Discovery** | In-scope hostnames from built-in passive sources (**crt.sh, Cert Spotter, HackerTarget**) plus optional subfinder/amass/assetfinder, with discovery sources, resolution and wildcard checks |
| **IP Intelligence** | IP ownership, ASN, BGP prefix, PTR and hosting/cloud indicators |
| **HTTP / Security Headers** | HTTP responses and a context-aware review of nine security headers: correct, weak (**present but misconfigured**), missing, not assessed, or unknown (probe error) |
| **WAF / CDN Detection** | Provider fingerprints with confidence and evidence |
| **Technology Fingerprinting** | Web servers, frameworks, CMSs, libraries and modern JS/CSS stack markers — grouped once per technology across hosts, with version and evidence |
| **TLS/SSL Analysis** | Certificate subject/issuer/SAN, validity, protocols, HSTS and testssl.sh observations |
| **Email Security** | SPF, DMARC, DKIM selector checks, MX and DNSSEC signals |
| **Related Assets** | External nameservers, mail domains, CNAME targets, certificate names and ASNs derived from stored evidence |
| **Infrastructure Graph** | Clickable evidence-based graph of target → subdomains/IPs/ports/CDN/WAF/technologies/certificates/related assets |
| **Scan Comparison** | Compare two completed scans of the same target: added, removed and changed assets |
| **Reports** | Generate and download per-scan bundles (HTML, PDF, JSON, CSV, XLSX, manifest) and project export/import bundles |
| **Settings / About** | Scope allowlist, scan limits and write-only secrets; version, database revision and external tool status |

Every Intelligence page has a **Target scan selector** at the top so you can switch between scans of the same target. Each page also supports search/filters and CSV/JSON export.

## How results stay trustworthy

- **Evidence first:** rows keep their source and evidence (headers, DNS answers, certificate fields, asset/script markers, or raw tool output). Missing data is never treated as confirmed absence.
- **Confidence labels:** `confirmed` means an explicit marker (for example a header, generator tag or SDK); `probable` means a signature or heuristic match.
- **Security headers:** `weak` means the header is present but misconfigured; `missing` means absent on that response; `unknown` means the probe failed; `not assessed` is context-dependent (for example HSTS on plain HTTP).
- **Active scanning is opt-in:** passive modules are the default; active modules require authorization confirmation.

## Privacy and local data

ReconX has **no central server or shared cloud database**. The GitHub repository contains source code only — no scan database, reports, credentials or other users' data. Each installation writes everything under that OS user's local data directory:

```text
~/.local/share/reconx/reconx.db     scan history and intelligence rows
~/.local/share/reconx/clients/      per-client/project reports and exports (mode 700/600)
~/.config/reconx/config.toml        local configuration (mode 600)
~/.local/share/reconx/logs/         application and scan logs
```

The dashboard and API bind to loopback only, and multi-client workspaces are isolated server-side. Use separate OS users or separate `RECONX_DATA_DIR` paths if different people need separate local databases.

## Update ReconX

```bash
cd ~/ReconX
git fetch origin
git pull --ff-only
./install.sh --user
reconx stop
reconx db migrate
reconx start --no-browser
```

## More documentation

- `docs/PHASE-9-ACCEPTANCE.md` — latest acceptance notes, security posture, module details and QA checks
- `docs/screenshots/` — screenshots of the main dashboard tabs
- `/api/docs` — OpenAPI/Swagger UI when started with `RECONX_ENABLE_API_DOCS=1` (disabled by default)
- Build status: **v0.9.0 (Phase 9)** — multi-client isolation, scrypt authentication, server-side sessions, CSRF protection and role-based access control, all bound to loopback by default.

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
* **Port handling.** Default `7070`; if busy, the next free port in `7071–7080` is used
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
├── backend/            Python package + Alembic migrations (versions/0001_initial_schema.py, 0002_security_headers.py)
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

## Module reference and data model

ReconX modules are evidence collectors. Each scan combines `scope_check` with the selected profile modules, and every collected row is stored in SQLite with its source evidence, timestamps and confidence or severity labels where applicable. The current module set is `scope_check`, `domain_intel`, `dns_intel`, `subdomain_discovery`, `ip_intel`, `http_analysis`, `security_headers`, `tech_fingerprint`, `cdn_detection`, `waf_detection`, `tls_analysis`, `email_security`, `port_service` and `related_assets`.

Key API areas: `/api/health`, `/api/meta`, `/api/dashboard`, `/api/scans` (+ `/results`, `/graph`, `/log`, `/cancel`), the `/api/intel/*` endpoints, `/api/settings`, `/api/audit`, `/api/reports`, and `/api/scans/{base_id}/compare/{other_id}`. OpenAPI/Swagger docs (`/api/docs`, `/api/redoc`) are disabled by default and can be enabled for development with `RECONX_ENABLE_API_DOCS=1`.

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

### Phase 3 intelligence modules

| Module | Activity | Data | Persistence |
|---|---|---|---|
| `subdomain_discovery` (phase 3, order 30, timeout 200 s) | passive | **built-in HTTPS sources requiring no local binaries:** crt.sh JSON API (one retry), Cert Spotter CT JSON fallback (`api.certspotter.com`, one retry) and HackerTarget hostsearch passive-DNS fallback (`api.hackertarget.com`) — if crt.sh resets/502s the other two still return hostnames + wildcards; **optional local tools:** `subfinder` (`-json -silent`, parsed sub-sources), `amass enum -passive` (30 s bound) and `assetfinder --subs-only` when installed (missing tools reported, never fatal); strict in-scope hostname validation (no emails / wildcards / look-alike suffixes); per-hostname A / AAAA / CNAME via system resolver with 8 workers + global deadline; wildcard-DNS baseline from 2 random labels | one `subdomains` row per hostname (`discovery_sources`, `dns_status`, `ip_addresses`, `cname`, `is_wildcard`; `first_seen_at` carried across scans, `last_seen_at`/`resolved_at` = run time) + `subdomain_source` evidence per source (raw, errors, counts) + `wildcard_check` + `subdomain_resolution` evidence; wildcard DNS is an informational observation only. Large CT sets capped at 250 resolved hosts (recognisable service labels + trusted sources first, random hex/numeric noise last; truncation reported) |
| `ip_intel` (phase 3, order 40, timeout 120 s) | passive | target IP, or IPs resolved from the domain (apex A/AAAA + addresses stored by `subdomain_discovery` for the same scan; non-public resolved addresses skipped, cap 24): RDAP IP network object via IANA `ipv4`/`ipv6` bootstrap (`<root>/ip/<ip>`, 7-day disk cache; `rdap.org` fallback), Team Cymru whois (` -v <ip>` → ASN, BGP prefix, CC, registry, allocation date, AS name), PTR via system resolver, optional IPinfo city/region/org only when `api.ipinfo_token` is set | one `ip_addresses` row per IP (asn, asn_org, isp, prefix, country, region/city, ptr, is_hosting, cloud_provider, merged source summary) + one `asn_information` row per unique (ASN, prefix) + `rdap_ip` and `cymru_lookup` evidence per IP (errors recorded verbatim), `ipinfo_lookup` when used; cloud provider identifications are informational findings labelled heuristic (`confidence=medium`) |

`quick_recon` stays `scope_check → domain_intel → dns_intel`; `full_passive` =
`scope_check → domain_intel → dns_intel → subdomain_discovery → ip_intel` (remaining
declared modules still reported `unavailable`); `ip_intelligence` = `scope_check →
ip_intel`. IPv4/IPv6 targets skip `subdomain_discovery` cleanly; domains without
resolvable addresses complete `ip_intel` with an honest zero-count summary. Graph edges
now include `target → ip` for apex-resolved addresses and IP targets (plus existing
subdomain → IP edges) with ASN/prefix/cloud data on IP nodes.

### Phase 4 web intelligence modules

| Module | Activity | Data | Persistence |
|---|---|---|---|
| `http_analysis` (phase 4, order 50, timeout 150 s) | **contact** (active + `authorized=true`) | HTTPS + HTTP GET per host (target apex + resolved subdomains, max 12): status, HTTPS availability, HTTP→HTTPS redirect chain, final URL, title, server, content type, security headers (HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy) and cookie attributes (`Secure`/`HttpOnly`/`SameSite`) | one `http_probe` evidence per host (headers, cookies, redirect chain) + `http_analysis` summary evidence + informational observations only: missing security headers, HTTPS unavailable, HTTP not redirecting to HTTPS |
| `tech_fingerprint` (order 60, timeout 180 s) | **contact** | built-in httpx rules (Server, X-Powered-By, provider CDN headers, cookies, meta generator, body patterns) + **full HTML + bounded JS/CSS asset scanning** (up to 16 same-origin entry/signature chunks + 4 lazy followups, pinned/scope-checked, 600 KB HTML / 1.2 MB asset caps, 6-way concurrent) + Wappalyzer-style rules for modern stacks (PostHog, GA4, Clerk, Base UI, Radix UI, TanStack Query/Router, Framer Motion, Lenis, Locomotive Scroll, Lucide, Tailwind, Open Graph, Priority Hints, HTTP/3, etc. with minified version extraction) + WhatWeb `--log-json=-` + ProjectDiscovery httpx `-tech-detect -json` when installed; merged per URL (confirmed > probable) | `technologies` rows (name, category, version, confidence, source, evidence) + `whatweb_raw` / `httpx_tech_raw` evidence + `tech_summary`; informational finding for header-disclosed versions |
| `cdn_detection` (order 65, timeout 120 s) | **passive** | target host only (discovered subdomains are not evaluated): system-resolver CNAME chain vs provider suffixes, provider-specific response headers read from this scan's `http_probe` evidence, IP ownership/ASN naming from `ip_intel` rows: `confirmed` (dedicated CNAME/header) vs `probable` (ownership only) vs `not_detected`; never claims an origin IP | `cdn_detections` row for the target host + `cdn_analysis` evidence; informational (confirmed) / observation (probable) finding |
| `waf_detection` (order 70, timeout 180 s) | **contact** | target host only (discovered subdomains are not tested): `wafw00f --no-colors -o - -f json` on the target URL + provider-specific header heuristics; `confirmed` (wafw00f or dedicated header) vs `probable` (weaker heuristic) vs `not_detected`; separate from CDN detection | `waf_detections` row per target URL/provider + `waf_scan` evidence; informational / observation finding |

Shared safety layer `reconx/modules/web_utils.py`: every contacted host must resolve to
public/analyzable addresses only (private/CGNAT/link-local/metadata refused before any
socket), redirects are followed hop-by-hop only while the destination stays inside the
target scope (out-of-scope/metadata redirects recorded as `redirect_blocked`, never
fetched), bodies capped (64 KB read, 4 KB snippet), 8 s per-request timeouts, cookie
names only (no values). Contact modules are filtered out in passive mode and refuse to
run unless the scan is `mode=active` with `authorized=true`.

`infrastructure_discovery` (active) = `scope_check → subdomain_discovery → http_analysis →
tech_fingerprint → cdn_detection → waf_detection → tls_analysis → port_service`;
`full_passive` = `scope_check → domain_intel → dns_intel → subdomain_discovery → ip_intel →
cdn_detection → email_security → related_assets`; `domain_intelligence` = `scope_check →
domain_intel → dns_intel → email_security → related_assets`. No module is unavailable.

### Phase 5 TLS + email security modules

| Module | Activity | Data | Persistence |
|---|---|---|---|
| `tls_analysis` (phase 5, order 80, timeout 300 s) | **contact** (active + `authorized=true`) | target apex + resolved subdomains (max 6 hosts): direct TLS handshake on port 443 per host (public-address guard via `web_utils.safe_resolve_ips`) → leaf certificate decoded by Python `ssl` (subject, issuer, SAN, valid_from/until, serial, chain via `get_unverified_chain`) + `openssl x509 -text` for signature algorithm/public-key type/bits; handshake attempted per protocol (TLSv1, TLSv1.1, TLSv1.2, TLSv1.3) recording negotiated cipher; HSTS read from one GET of the https root; **testssl.sh** (`--quiet --color 0 --warnings batch --jsonfile <tmp> --protocols --headers --server-defaults <apex>:443`, pinned v3.2.5, 150 s timeout) once per scan against the apex | `tls_certificates` row per host (subject, issuer, SAN, validity, chain, protocol list, ciphers, HSTS, raw JSON) + `tls_certificate` evidence per host + `testssl_raw` evidence + `tls_analysis` summary evidence. Confirmed findings: expired / not-yet-valid / expiring-soon, hostname mismatch, self-signed, legacy protocol handshake (TLSv1/TLSv1.1). Observations: TLS unavailable on 443, HSTS header not set, testssl.sh issues (severity as assigned by the tool, deduped per id/finding across IPs and per-cert suffixes; LOW–CRITICAL only, `--` and WARN skipped) |
| `email_security` (phase 5, order 85, timeout 90 s) | **passive** (domain targets only) | dnspython lookups: MX, apex TXT (SPF), `_dmarc` TXT, 10 common DKIM selectors (`default, google, selector1, selector2, k1, s1, s2, mail, dkim, 20230601`), DS (DNSSEC). Parsers: MX preference/exchange, SPF mechanism/all-qualifier/lookup count/issues (multiple records, +all, softfail, neutral, no `all`, lookup>10), DMARC tags/policy/sp/pct/rua/issues (multiple, missing/invalid p, invalid pct), DKIM tags (key present/empty, k, h), DNSSEC = DS presence | `email_security` row per domain (mx, spf, dmarc, dkim list, dnssec, observations) + `email_dns` evidence (all 14 queries with rcode + records) + `email_analysis` evidence. Findings: missing SPF/DMARC, multiple SPF/DMARC records, `+all` allows all senders (medium), weak SPF policy, softfail policy, lookup limit (observation), DMARC p=none monitor-only, pct<100 (observation), missing/invalid policy/pct tags, DKIM empty-key records (single selector → one finding; several → one grouped finding, covering wildcard null DKIM records), no DKIM at common selectors (observation), DNSSEC not enabled (observation), no MX (observation), and `Potential email spoofing exposure` (medium **observation**, heuristic combining weak/missing SPF and missing/monitor-only DMARC; explicitly not proof of exploitability) |

### Phase 6 port scanning + related asset modules

| Module | Activity | Data | Persistence |
|---|---|---|---|
| `port_service` (phase 6, order 90, timeout 420 s) | **contact** (active + `authorized=true`) | apex + resolved subdomains (max 3 hosts, 2 IPs/host, 3 IPs/scan). `resolve_host_ips` applies the target-validation allowlist policy (public OK; private/loopback/link-local/CGNAT/documentation need explicit `security.allowed_targets` entries; cloud metadata endpoints **never** allowed even allowlisted) and tools connect only to the vetted IP. **naabu** `-host <ip> -top-ports 100 -scan-type c -json -silent` discovers open TCP ports; **nmap** `-sT -Pn -n -sV --version-light -oX - --host-timeout` runs against the discovered ports (or `--top-ports 100` when naabu is missing/failed); XML parsed for service/product/version/banner. naabu ports kept without service details when nmap fails/missing. | `open_ports` row per open port (ip, port, protocol, state, service, product, version, banner, source) + `port_scan` evidence per host + `port_analysis` summary; one informational finding per host with open ports; an observation finding when a host is skipped by scope (blocked IPs recorded) |
| `related_assets` (phase 6, order 95, timeout 60 s) | **passive** (no network) | Mines stored rows of the same scan: NS/MX/CNAME/SRV DNS records, RDAP nameservers, CDN CNAME targets, subdomain CNAMEs, certificate SANs outside scope, ASNs of analysed IPs. Nameserver/mail/SRV hosts reduce to base domains (`registrable_domain`, multi-label suffix aware); in-scope names excluded; duplicates merge hosts/sources; high = direct fact, medium = derived base domain | `related_assets` rows per (asset, relationship: nameserver_domain / mail_exchange_domain / cname_target / certificate_san / srv_target_domain / ip_network) + `related_assets_analysis` evidence; informational summary finding + observation for external certificate SANs; cap 150 (`truncated`) |

Graph enrichment (`/api/scans/{id}/graph`): CDN providers (`served_via_cdn`), WAF
providers (`protected_by_waf`), confirmed technologies (`uses_technology`, ≤30),
certificates (`presents_certificate`), one shared port endpoint node per protocol/port linked from every exposing IP (`exposes`, `ips` / `host_count` in
node data) and related assets linked to the target (edge label = relationship type).
### Phase 7 reporting + comparison

* **Report bundles** (`reconx/core/reporting.py`): `<data>/reports/<target>/scan-<NNN>/`
  with `report.html` (self-contained, 22 sections including Security headers assessment
  as section 13), `report.pdf` (WeasyPrint, A4 with page footers), `results.json`
  (meta + scan + summary + results incl. `security_headers` + full evidence), `report.xlsx`
  (18 sheets: Summary, Modules, Findings, each asset section incl. Security Headers,
  Evidence Index), 15 per-category `*.csv` (incl. `security_headers.csv`),
  `evidence/evidence.jsonl` + `evidence/index.csv`, and `manifest.json` (sizes + SHA-256
  for every file). Report DB
  rows are replaced per scan; audit action `report.generate`; `POST
  /api/scans/{id}/reports` accepts optional `{"formats": [...]}` (html/json/csv/xlsx/pdf).
  Regeneration replaces that scan's directory; PDF failure is reported as a warning and
  never blocks the rest of the bundle. Empty sections show explicit “no data”.
* **Scan comparison** (`reconx/core/compare.py`): `GET /api/scans/{base}/compare/{other}`
  for two completed scans of the same target (404 / 422 different_target / 409
  scan_not_completed). Categories: subdomains, DNS records (values/ttl), IP addresses,
  ASNs, technologies, CDN, WAF, security headers assessment, TLS certificates
  (+ `expired_certificates` with `newly_expired`), HTTP security headers (present/missing),
  open ports, related assets, email security and findings — each with added / removed /
  changed (field-level before→after) and counts/totals. A category is compared only when
  its owning module completed in both scans; missing collection is never a removal.
* **UI**: Reports page (completed-scan picker, format chips, Generate report, warnings,
  per-file download cards, storage path, bundle listing) and Scan Comparison page (base
  / newer selectors, summary cards, totals chips, expired-certificates block, category
  diff cards in a 2-column layout; deep-linkable via `?base=<id>&other=<id>`).

### Phase 8 security headers assessment

`security_headers` (phase 8, order 55, timeout 180 s, **contact** — active +
`authorized=true`) assesses nine browser security headers: `Content-Security-Policy`,
`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`,
`Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`,
`Cross-Origin-Resource-Policy`, `Cross-Origin-Embedder-Policy`.

* **Probing:** target host + resolved in-scope subdomains (shared 12-host cap). Same-scan
  stored `http_probe` HTTPS/direct-HTTP evidence is reused only when it contains a usable
  response; failed/redirected/missing stored probes fall back to live probing. Each URL
  tries up to 3 vetted addresses (IPv4 preferred) within one shared timeout budget and
  pins Host/SNI; HTTPS may follow only in-scope redirects, plain HTTP never follows
  redirects. Exact duplicate proxy/CDN response header values are collapsed before
  evaluation/display (e.g. `X-Frame-Options: SAMEORIGIN` sent twice is one valid value).
* **Rows:** `security_headers` table (one row per scan/hostname/scheme/header, unique
  constraint): present, observed value (bounded 500 chars), assessment
  (`correct` / `weak` / `missing` / `not_assessed` / `error`), severity, technical
  explanation, security impact, recommended remediation, limitation, URL, evidence id,
  source and collected timestamp. `assessment=error` is explicit when a scheme response
  is unavailable; it is never reported as a missing header. HSTS on plain HTTP is
  `not_assessed` (browsers ignore it there); COEP absence is context-dependent (`info`).
  Missing/weak headers are observations, not automatically vulnerabilities; findings are
  one per `(scheme, host, URL)` with full context, and duplicate findings/rows are
  prevented.
* **Evidence/reporting/API:** per-scheme `security_headers_assessment` evidence (only the
  nine header values + status/redirect metadata; no cookies or other headers), one
  `security_headers` summary evidence; results API includes `security_headers`;
  `/api/intel/security-headers` returns latest per key with `target` and `scan_id`
  filters; reports include HTML/PDF section 13, `results.json`, `security_headers.csv`,
  XLSX sheet, evidence JSONL/index and manifest entries. Comparison category
  `security_headers` is coverage-gated (not comparable when either scan did not complete
  the module), with added/removed/changed before→after values.
* **UI:** dedicated **Security Headers** navigation tab (`/intel/security-headers`):
  overview stat cards (headers assessed, correctly configured, missing, weakly
  configured, not assessed, probe issues), a **Probe issues — headers unknown, not
  missing** panel grouping unreachable host/scheme responses with failure reason, show/
  hide error-row toggle, severity breakdown of assessed rows, host/URL + text + assessment/
  header/severity/scheme filters, assessment table (probe-error rows show presence as
  `unknown`, hidden by default), detail panel (observed value, technical explanation,
  impact, remediation, limitations, scan timestamp + scan ID) and lazy raw-evidence
  viewer, plus CSV/JSON export. Scan detail also renders the assessment table.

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
`ModuleSpec`, call `register(spec, runner)`; tenant ownership is inherited from the
immutable worker scan context, so new modules do not need per-module tenant code.

### Database (30 tables)

Tenant/identity tables: `clients`, `projects`, `users`, `client_memberships`,
`project_memberships`, `sessions`, `exports`, `scan_comparisons`. Tenant-owned result
tables: `targets`, `scans`, `scan_modules`, `scan_logs`, `domains`, `dns_records`,
`subdomains`, `ip_addresses`, `asn_information`, `waf_detections`, `cdn_detections`,
`security_headers`, `technologies`, `tls_certificates`, `email_security`,
`related_assets`, `open_ports`, `findings`, `evidence`, `reports`. Global:
`application_settings`, `audit_logs`.

* **Migrations:** Alembic (`backend/migrations`, current head `0003_multi_client_isolation`;
  `0001` initial schema, `0002_security_headers`). Migration `0003` adds composite
  `(client_id, project_id)` foreign keys, non-null ownership, indexes and the legacy
  workspace/backfill. Migrations run automatically
  on server start (with a pre-migration backup when the schema is behind) and manually
  via `reconx db migrate`.
* **Backups:** consistent SQLite online backup API → `~/.local/share/reconx/backups/`
  (`reconx-<UTC timestamp>-<label>.db`, mode 600). Automatic before migrations and
  restores; retention = `backup.retention` setting (default 10). `reconx db restore <file>`
  validates the backup with `PRAGMA integrity_check`, saves the current DB as
  `pre-restore` first, then swaps it in. Restore/migrate are refused while the server runs
  (override with `--force` at your own risk; backup works while running). **Backup/restore
  is deliberately a host-administrator CLI operation, not a web API or RBAC capability:**
  access is controlled by the host OS account/permissions (data files and backup directory
  mode 600/dir 700); web roles do not govern host-level database maintenance.
* **Evidence model:** every module output is stored with `source`, `collected_at`, and a
  raw payload (`evidence.payload_json`); findings carry `classification`
  (`confirmed` | `observation` | `informational`) separate from `severity`.

### Security posture

* Binds `127.0.0.1` by default; non-loopback binding prints a warning (authentication/RBAC
  now exists but loopback binding remains the supported deployment).
* **Authentication / local auto-session:** direct loopback requests use
  `GET /api/auth/local-session` to auto-enter as the first active Super Admin (creating
  reserved `local-admin` on a fresh database); non-loopback peers receive `403 local_only`.
  The dashboard no longer has a login page/form and CLI commands auto-obtain the local
  session; password-login/session APIs remain available behind the scenes and still
  enforce HttpOnly SameSite=Strict session cookies, `X-CSRF-Token` CSRF on mutations,
  rate limits, expiry/revocation and audit events (`auth.session_revoked` /
  `auth.sessions_revoked`). Password hashing remains scrypt with per-user random salts
  (default `N=16384, r=8, p=1, dklen=64`; configurable/validated via
  `RECONX_SCRYPT_N/_R/_P/_DKLEN`, 16–128 MiB memory cap, parameters stored in each hash).
* **Tenant isolation:** every tenant-owned row carries non-null `client_id`/`project_id`
  with composite foreign keys; APIs resolve the authenticated user's membership and DB
  resource ownership; cross-tenant resource IDs return non-disclosing 404; no global
  fallback. Background scans carry an immutable `ScanJobContext`; files live under
  per-client `clients/<client_id>/` directories (700/600) with canonical containment;
  reports/exports download by authenticated DB IDs only.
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
* **API docs:** `/api/docs`, `/api/redoc`, `/api/openapi.json` are disabled (404) in the
  default runtime; developers can opt in with `RECONX_ENABLE_API_DOCS=1` (not recommended
  while handling real client data).
* Report/export downloads resolve DB IDs to client-scoped files under
  `clients/<client_id>/...`; traversal, symlink escape and arbitrary path APIs are blocked.
* **Legacy data:** pre-isolation records are all assigned to `Legacy Workspace — Unassigned`
  / `Unassigned Legacy Scans` without inferring ownership; existing report drift (87 DB
  rows vs 85 files) is preserved and must be reconciled manually.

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
(warning; the TLS module then falls back to Python ssl/openssl certificate + protocol checks); a **checksum mismatch is
fatal**.

---

## Configuration

`~/.config/reconx/config.toml`:

```toml
[server]
host = "127.0.0.1"   # keep loopback
port = 7070          # preferred; fallback 7071..7080 if busy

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
`RECONX_TESTSSL`, `RECONX_TOOL_DIRS`, `RECONX_DATABASE_URL`, session lifetimes
`RECONX_SESSION_ABSOLUTE_MINUTES` / `RECONX_SESSION_IDLE_MINUTES`, scrypt parameters
`RECONX_SCRYPT_N` (16384–262144 power of two), `RECONX_SCRYPT_R` (1–32),
`RECONX_SCRYPT_P` (1–16), `RECONX_SCRYPT_DKLEN` (32–128; total scrypt memory ≤ 128 MiB),
and `RECONX_ENABLE_API_DOCS=1` to expose Swagger/OpenAPI for development only.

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
| `tests/test_db.py` | migration to head `0003`, 30 tables, idempotent upgrade, pre-migration backup, backup/list/retention, restore roundtrip + safety copy, invalid restore rejection, FK enforcement |
| `tests/test_api.py` | authenticated health/meta, dashboard aggregates, scan lifecycle, invalid requests (422 codes), allowlist flow, active authorization, audit, secret masking, settings validation, report DB-ID download, Host/Origin/CSRF protections, security headers, rate limit, SPA fallback |
| `tests/test_orchestrator.py` | module failure isolation, timeout, all-failed scan, evidence/findings, cancel running/queued, restart reconciliation, concurrency semaphore, profile resolution |
| `tests/test_launcher.py` | real backend subprocess: start/status/stop/restart, duplicate-instance protection, stale PID cleanup, foreign PID safety, port fallback/strict port, browser opens only after health (+ no duplicate tab, `--no-browser`), scan/scans/reports/tools/update CLI, db migrate/backup/restore CLI |
| `tests/test_install.py` | `fetch_testssl.sh` checksum verify/mismatch/skip + pinned hash consistency, full prefix install (copy, venv, DB init, launcher, start, scan, backup) and uninstall (preserve vs `--purge`), non-ReconX launcher protection |
| `tests/test_domain_intel.py` | RDAP parser on real/redacted/partial/malformed fixtures, IANA bootstrap suffix matching + cache/fetch/stale fallback, fetch fallback chain (bootstrap → rdap.org, 404 authoritative), runner: persistence + evidence, 404 no-row path, 5xx module-failure isolation, redacted flag, IP-target skip |
| `tests/test_dns_intel.py` | TXT unquoting, provider inference (label boundaries), query plan/dedupe/deadline/exception isolation, analysis of full/NXDOMAIN/missing-signal collections, DKIM empty-key detection, runner: 13 stored record sets + raw-response evidence, NXDOMAIN observation, provider/DNSSEC/SPF/DMARC findings, DKIM observation |
| `tests/test_intel_api.py` | `/api/intel/domain` + `/api/intel/dns` latest-snapshot/dedupe/filters, DNS detail + 404, scans without DNS rows excluded, dashboard DNS-records + latest-domains widgets |
| `tests/test_subdomain_discovery.py` | hostname normalization / in-scope boundaries, crt.sh JSON parsing (wildcards, emails, look-alike suffixes), tool-line parsing, sources over mocked HTTP / subprocess / missing binaries / timeouts / exit codes, crash isolation, A/AAAA/CNAME resolver statuses, wildcard detection, resolver deadline, hostname prioritisation, runner pipeline (6 fakes → stored/resolved/wildcard flags, per-source + wildcard + resolution evidence, findings), all-sources-failed isolation, empty set, cap + truncation, cross-scan first-seen, IP-target skip |
| `tests/test_ip_intel.py` | RDAP IP parsing on a real ARIN-shaped fixture, IANA IP bootstrap `<root>/ip/<ip>` URL construction + fallback chain (bootstrap, 500→rdap.org, authoritative 404, invalid JSON, no route), Team Cymru parsing + real TCP roundtrip against a local fake whois server, IPinfo token gating / error handling, cloud/hosting heuristics, analyzable-IP filtering, runner: IP target (IPv4 + IPv6), combined subdomain+IP domain scan (7 IPs, ASN dedupe, evidence, findings, graph edges), 404 honest nulls, RDAP failure keeps ASN, IPinfo enrichment, unresolved domain |
| `tests/test_intel_p3_api.py` | `/api/intel/subdomains` + `/api/intel/ip` latest-per-asset / scan_id / target filters / pagination / 404, scan detail endpoint, dashboard subdomain + live-host + IP counters and latest lists, normalized results rows |
| `tests/test_http_analysis.py` | cookie/header parsers, scope check, `safe_resolve_ips` (public/private/metadata/empty/error/invalid), `probe_url` redirects (in-scope relative, out-of-scope blocked, metadata blocked, max redirects, no-follow), errors, `probe_host` HTTPS/redirect/HTTPS-down + headers projection, runner pipeline (5 hosts, counts, 7 observations, evidence), passive filtering of contact modules, authorization guard |
| `tests/test_tech_fingerprint.py` | header/cookie/body fingerprint rules, modern HTML/JS/CSS asset rules (PostHog, GA4, Clerk, Base UI, Radix, TanStack, Framer Motion, Lenis/Locomotive versions, Lucide, Tailwind, Open Graph, Priority Hints, HTTP/3), asset URL selection + followup resolution, categorization, WhatWeb parser (real sample + malformed), httpx JSON parser, tool wrappers (argv/timeouts/exit codes/missing), merge logic, runner (12 rows / 7 confirmed / 5 probable, asset-backed runner, URLs from http evidence, disclosure findings), tools-missing built-in run, page-fetch failure |
| `tests/test_waf_detection.py` | provider normalisation (20 cases), wafw00f parser (real JSON sample), header heuristics (15 cases, x-cdn edge), tool wrapper (argv/exit/timeout/empty), runner (target URL only, discovered subdomains ignored, confirmed detection, evidence, findings), wafw00f-missing header-only run, zero-detection summary |
| `tests/test_cdn_detection.py` | CNAME suffix boundaries, header signals (14 cases), ownership signals (11 orgs + dedupe), `analyze_host` confidence ranking, runner (target host only with subdomains stored and ignored, Cloudflare confirmed), ownership-only probable observation, passive single-host run, CNAME exception containment |
| `tests/test_intel_p4_api.py` | full active chain counts/results/evidence/findings, `/api/intel/waf`, `/api/intel/cdn`, `/api/intel/security-headers`, `/api/intel/technology` latest-per-key + filters + 404 + limits, dashboard waf/cdn/tech/findings counters, active-profile authorization gate |
| `tests/test_email_security.py` | MX parsing/sorting, SPF qualifiers (+/-/~/?) and lookup counting incl. multiple records and limit, DMARC tags/policy/pct/issues, DKIM tags/empty key/non-DKIM records, `analyze_email` on clean (example.com, strong.test), weak (8 findings incl. exposure), missing (5 findings), NXDOMAIN (6 findings), revoked-key and policy-edge cases, multi empty-key collapse, runner counts/summary/rows/evidence/findings, wildcard-empty DKIM summary, IP-target skip |
| `tests/test_tls_analysis.py` | hostname matching (SAN/CN/wildcard/IP), certificate status (valid/expired/expiring/not-yet/self-signed), x509 text parsing, testssl JSON dedupe/filter/variants, `run_testssl` argv/timeout/no-output/missing tool, full chain runner (5 hosts, 4 certs, expired/mismatch/self-signed/legacy/HSTS/testssl counts, rows, evidence, 10 findings), testssl-missing and testssl-error runs, passive filtering + authorization gate, probe-exception tolerance |
| `tests/test_intel_p5_api.py` | `/api/intel/tls` + `/api/intel/email` latest-per-key / scan_id / target / limit / 404 semantics, `/api/scans/{id}/results` TLS + email serializers, dashboard `tls_hosts` / `email_domains` / `email_dmarc_missing`, phase/version 5 |
| `tests/test_port_service.py` | naabu JSON / nmap XML parsers, scope-aware `resolve_host_ips` (public/private/loopback/CIDR allowlist, metadata never allowed, mixed, DNS errors), `run_naabu` + `run_nmap` argv/timeouts/missing/no-XML, runner pipeline (3 hosts, reused IP, 6 open ports, evidence, 3 findings), naabu-missing nmap fallback, nmap-failure naabu-only, blocked-scope observation, authorization gate + passive filtering |
| `tests/test_related_assets.py` | `registrable_domain` matrix, `in_scope_name`, passive chain (10 rows: nameserver/mail domains, 3 CNAMEs, 5 ASNs; merged sources; counts/summary/evidence/finding), TLS chain with external certificate SAN, empty-evidence run, cap/dedupe |
| `tests/test_intel_p6_api.py` | `/api/intel/ports` + `/api/intel/related` latest-per-target semantics and filters, results serializers, dashboard `open_ports` / `related_assets`, graph port/related + CDN/WAF/technology/certificate enrichment |
| `tests/test_reporting.py` | full bundle generation (all formats, manifest SHA-256 verification, evidence jsonl/index, 22 HTML sections incl. Security headers, results.json structure, CSV row counts, XLSX sheets incl. Security Headers, format subset, PDF failure warning, regeneration cleanup, validation errors, real WeasyPrint PDF render, sanitize/CSV helpers) |
| `tests/test_security_headers.py` | nine-header rules (missing/weak/correct/not_assessed/error), context-sensitive HSTS/XFO/COEP, oversized/malformed values, runner (HTTPS/HTTP separate, reuse of http_probe evidence, multiple hosts + subdomains, error rows, all-weak/all-valid configs, duplicate DB/finding prevention), results/intel APIs, reports (HTML/PDF/JSON/CSV/XLSX/evidence/manifest), HTML escaping, comparison (changed + not_comparable), safety (pinned-IP + SNI, private/loopback/metadata blocking, out-of-scope redirects, no HTTP redirect following, timeout + oversized response bounds), 0001→0002 history-preserving migration, built frontend asset check |
| `tests/test_phase9_security.py` | Phase 9 security suite: exhaustive registered-route inventory (every path/method classified and tested unauthenticated + wrong-method, public exceptions), scrypt config validation/defaults/custom/invalid/hash compatibility/invalid hashes, login/rate-limit/CSRF/session expiry/logout/password-change/disabled user/last-super-admin, explicit session-revocation audit events + audit-failure persistence, cross-client API isolation (scans, reports/downloads, search, intel, dashboard, audit, exports, comparisons), project membership + four-role enforcement, rejected-import audit safety, API-docs default-off, CSRF/Origin, composite-FK/non-null/immutability, worker immutable context + substitution, filesystem permissions/traversal/symlink containment, export/import archive attacks and ID provenance, audit scoping and secret-free logs |
| `tests/test_phase9_frontend_browser.py` | Automated headless-Chromium browser test: local auto-session (no login form), workspace A load, deterministic delayed A dashboard response, switch to B, B dashboard + module requests with B headers, delayed A completion rejected (no stale data/marker in B UI) |
| `tests/test_compare.py` | 14-category diff via mutated fakes (subdomains, DNS, IP ASN org, technologies added/removed/version, WAF toggle, TLS expired + newly_expired, HTTP header add, findings), ports + related-asset diffs, self-compare zeros, different-target 422 + missing 404 + unfinished 409 |

All tests run fully offline: autouse fixtures in `conftest.py` replace RDAP, DNS, subdomain
sources/resolution and IP intelligence network calls with deterministic fake data
(`make_fake_rdap`, `make_fake_dns`, `_fake_sub_sources`, `make_fake_cymru`,
`_fake_lookup_cymru`, `_fake_fetch_rdap_ip`); parser, source and fetch/collector unit
tests use the captured real functions with fake HTTP/resolver transports or local
sockets. Phase 4 adds deterministic per-host web fixtures (`fake_http_site`) plus fakes
for `probe_host` / page fetch / WhatWeb / httpx CLI / wafw00f / CNAME lookups. Phase 5
fakes replace `collect_certificate` / `probe_protocols` / `check_hsts` / `run_testssl` and
the email DNS lookups (`make_fake_cert`, `make_fake_email_table`). Phase 6 fakes replace
`resolve_host_ips` / `run_naabu` / `run_nmap` (related assets uses stored rows only).
Phase 7 fakes PDF rendering except one real WeasyPrint unit test; report API tests use
temporary data dirs (`RECONX_DATA_DIR`) and verify generated files on disk. Phase 8 adds
`_fake_security_probe_url` (with a real `web_utils.probe_url` path exercised under
`httpx.MockTransport` for pinning/redirect/timeout/oversize safety). Live network
verification is done manually (see `docs/PHASE-2-ACCEPTANCE.md` … `docs/PHASE-8-ACCEPTANCE.md`)
— Phase 6 live port scan ran against allowlisted `127.0.0.1` with real naabu + nmap then
the allowlist was restored; Phase 7 generated real reports and compared live scans; Phase 8
ran an authorized live security headers scan, validated all report formats and captured the
Security Headers dashboard screenshot (`docs/screenshots/phase8-security-headers.png`).

Live checks used during development: `example.com` passive scan, `192.0.2.10`,
sparse/dense `reconx status`, installer runs.

---

## Known limitations (Phase 9)

* Registered modules (14): `scope_check`, `domain_intel`, `dns_intel`,
  `subdomain_discovery`, `ip_intel`, `http_analysis`, `security_headers`,
  `tech_fingerprint`, `cdn_detection`, `waf_detection`, `tls_analysis`, `email_security`,
  `port_service`, `related_assets`. None are reported `unavailable`.
* Contact modules (`http_analysis`, `security_headers`, `tech_fingerprint`,
  `waf_detection`, `tls_analysis`, `port_service`) require `mode=active` +
  `authorized=true`; passive mode filters them out and reports `filtered_modules`.
  Everything else is passive.
* Port scanning: TCP top-100 ports only (e.g. 8001 is not in nmap's top-100 set);
  max 3 hosts, 2 IPs per host, 3 IPs per scan; every IP must pass the allowlist policy
  (non-public needs explicit `security.allowed_targets`, metadata endpoints are never
  allowed); tools connect only to the vetted IP; banners are self-reported; findings are
  inventory observations. naabu/nmap are optional (nmap fallback; naabu-only ports kept
  when version detection fails).
* Related assets are derived only from the same scan's stored evidence (run
  DNS/RDAP/CDN/TLS/ASN modules first, as profiles do); no new lookups; base-domain
  reduction is heuristic for uncommon suffixes; relationship ≠ ownership; cap 150.
* TLS: raw handshakes to port 443 (max 6 hosts) with verification disabled by design;
  legacy-protocol support depends on local OpenSSL policy; HSTS read from one GET without
  redirects; testssl.sh runs against the apex only (150 s timeout), issues shown as
  observations (LOW–CRITICAL, deduped).
* Email: domain targets; 10 common DKIM selectors; wildcard null DKIM records grouped into
  one finding; DNSSEC = DS presence; spoofing exposure is a heuristic observation.
* HTTP probing disables TLS verification on purpose; bodies capped at 64 KB read / 4 KB
  snippet. Host caps: HTTP/tech 12, TLS 6, ports 3. WAF detection and CDN detection
  evaluate only the scan target host (the apex or IP), never discovered subdomains.
* Security headers: assessments are context-sensitive observations, not automatic
  vulnerabilities; header values are bounded to 500 characters; HTTP is assessed from the
  direct response without following redirects while HTTPS may follow pinned/in-scope
  redirects; HSTS on HTTP is `not_assessed`; unavailable scheme responses produce explicit
  `error` rows/findings rather than missing headers; browser/application policy still needs
  human review. The module runs only in authorized active scans and reuses same-scan
  `http_probe` evidence when available.
* Reports: only for completed scans; regeneration replaces the scan directory; empty CSV
  sections are 0-byte files; PDF requires WeasyPrint (failure → warning + other formats
  still generated); binary evidence payloads are not stored. HTML report is self-contained
  but wide tables scroll horizontally in a narrow browser window (PDF layout is A4).
* Comparison: requires both scans completed and the same target; diffs are computed from
  stored rows — live DNS TTL rotation legitimately appears as changed DNS records.
* Git history is local; no cloud/API keys required; optional `api.ipinfo_token` only
  enriches IP rows. `reconx db *` CLI operations target SQLite.
* **Phase 9 live migration (completed 2026-12-22):** the live
  `~/.local/share/reconx/reconx.db` is now revision `0003` (v0.9.0), backed up before
  migration at
  `~/.local/share/reconx/backups/reconx-20261222-153406-phase9-pre-live-migration.db`
  (SHA-256 `7593240c49d774bfb53aeae61ad71f873b490d7090dde26460fd77cf74da18ff`,
  verified). Historical records were preserved and assigned to the legacy workspace; the
  pre-existing report DB/file drift (87 rows vs 85 files) is intentionally preserved.
  Legacy pre-isolation scans need manual reassignment; no ownership was inferred from
  domains/targets. Validation test workspaces `Phase 9 Validation Client A/B` (ids 2/3)
  are retained clearly labelled with disabled test users; first Super Admin credential is
  stored mode 600 at `~/reconx-backups/phase9-live-superadmin-20261222T153552Z.json`
  (change after handover). See `docs/PHASE-9-ACCEPTANCE.md` §9 for full migration evidence.
* Login rate limiting is in-process (single loopback server) and resets on restart; session
  TTLs default to 720 min absolute / 30 min idle and are configurable with
  `RECONX_SESSION_ABSOLUTE_MINUTES` / `RECONX_SESSION_IDLE_MINUTES`. CLI sessions are
  stored in a mode-600 config file (`cli-session.json`) and are bearer credentials.
* Frontend verification is TypeScript (`tsc --noEmit`), production build, browser
  acceptance and the automated headless-Chromium workspace-switch stale-response test
  (`backend/tests/test_phase9_frontend_browser.py` + `frontend/tests/workspace_switch_browser.mjs`;
  no standalone JS unit-test framework in this repo); backend isolation/RBAC/import-export
  enforcement is covered by direct API/database tests.
* Report regeneration replaces files for a scan but retains existing report DB rows for
  that scan; use the latest listing entries or clean stale rows during maintenance.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Platform: API, DB/migrations/backups, dashboard, launcher CLI, installer, orchestrator, `scope_check` | ✅ done (v0.1.0) |
| 2 | RDAP domain intelligence, DNS intelligence (A/AAAA/MX/NS/TXT/SOA/CAA/SRV/DS, DMARC/DKIM, PTR), Domain + DNS pages, dashboard widgets | ✅ done (v0.2.0) |
| 3 | Passive subdomain discovery (subfinder/amass/assetfinder/crt.sh), DNS resolution, wildcard detection, IP intelligence (RDAP IP/Team Cymru/ipinfo), Subdomain + IP pages, graph enrichment | ✅ done (v0.3.0) |
| 4 | HTTP/HTTPS analysis, technology fingerprinting (WhatWeb + httpx), WAF detection (wafw00f + headers), CDN detection (CNAME/headers/ownership), WAF/CDN/Tech pages | ✅ done (v0.4.0) |
| 5 | TLS/SSL analysis (Python ssl + openssl + testssl.sh), email security (SPF/DMARC/DKIM/MX/DNSSEC analysis), TLS + Email pages | ✅ done (v0.5.0) |
| 6 | Authorized port/service discovery (naabu + nmap), related assets (DNS/RDAP/CDN/TLS/ASN derived), Related Assets page, evidence-only graph enrichment | ✅ done (v0.6.0) | next |
| 7 | Report bundles (HTML/PDF/JSON/CSV/XLSX + evidence folder + manifest), scan comparison, Reports + Scan Comparison pages, final acceptance | ✅ done (v0.7.0) |
| 8 | Security Headers assessment module (9 headers, HTTPS+HTTP, evidence/findings), Security Headers dashboard tab, reports + comparison integration, tests and acceptance | ✅ implemented (v0.8.0) |
| 9 | Multi-client isolation, authentication, sessions/CSRF, RBAC, scoped APIs, immutable worker context, secure export/import (browser login and Administration UI removed; local auto-session active) | ✅ implemented and live DB migrated 0002→0003 (v0.9.0, 2026-12-22) |
