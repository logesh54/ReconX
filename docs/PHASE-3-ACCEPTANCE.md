# ReconX — Phase 3 acceptance evidence

Date: 2026-12-20 · Version 0.3.0 · Python 3.14.10 · live network verification
(crt.sh, subfinder, amass timeout, assetfinder, system DNS, RDAP IP via IANA bootstrap,
Team Cymru whois) · real Chrome browser (`DISPLAY=:10`).

Phase 3 deliverable: **passive subdomain discovery** + **IP intelligence**, wired into the
orchestrator, database, API, dashboard, scan detail and dedicated pages.

## 1. Modules delivered

| Module | Spec | Kind | Registered |
|---|---|---|---|
| `subdomain_discovery` | crt.sh JSON + subfinder (`-json`), amass (`-passive`), assetfinder when installed; in-scope dedupe; A/AAAA/CNAME resolution; wildcard baseline | passive, phase 3, order 30, timeout 200 s | ✅ |
| `ip_intel` | RDAP IP network (IANA IPv4/IPv6 bootstrap → `<root>/ip/<ip>`, rdap.org fallback), Team Cymru whois (ASN/prefix/CC/registry/allocation/AS name), PTR, optional IPinfo | passive, phase 3, order 40, timeout 120 s | ✅ |

Profiles after Phase 3:

```text
quick_recon          → [scope_check, domain_intel, dns_intel]                            unavailable=[]
full_passive         → [scope_check, domain_intel, dns_intel, subdomain_discovery, ip_intel]
                       unavailable=[cdn_detection, email_security, related_assets]
domain_intelligence  → [scope_check, domain_intel, dns_intel]                            unavailable=[email_security, related_assets]
ip_intelligence      → [scope_check, ip_intel]                                           unavailable=[]
```

## 2. Live scans (installed `reconx`, real network)

### 2.1 IP target

```text
$ reconx scan 1.1.1.1 --profile ip_intelligence --wait
Scan #6 queued: 1.1.1.1 (profile=ip_intelligence, mode=passive)
  [1/2] scope_check: completed (3 ms) - ipv4 target validated (public); mode=passive
  [2/2] ip_intel: completed (731 ms) - 1 IP(s) analyzed; 1 with ASN data; 1 RDAP network record(s); cloud/hosting indicators: Cloudflare
Scan #6 completed in 742 ms
```

Stored (`/api/intel/ip`): `1.1.1.1` → AS13335 · `CLOUDFLARENET - Cloudflare, Inc., US` ·
prefix `1.1.1.0/24` · country `AU` · PTR `one.one.one.one` · `cloud_provider=Cloudflare` ·
`sources=[rdap, cymru]` · ASN row (registry `apnic`, allocated `2011-08-11`) · finding
“Cloud provider indicator: Cloudflare” (informational, confidence medium).

### 2.2 Domain target — full passive

```text
$ reconx scan example.com --profile full_passive --wait
Scan #8 queued: example.com (profile=full_passive, mode=passive)
  [1/5] scope_check:        completed (2 ms)      - domain target validated (public); mode=passive
  [2/5] domain_intel:       completed (631 ms)    - RDAP registration data collected: registrar RESERVED-Internet Assigned Numbers Authority
  [3/5] dns_intel:          completed (203 ms)    - DNS resolved; 40 records in 28 sets; provider Cloudflare; DNSSEC enabled
  [4/5] subdomain_discovery: completed (52705 ms) - 250 subdomain(s) discovered from 3 source(s) (1 unavailable/failed); 1 resolved; wildcard DNS not detected; 21999 truncated
  [5/5] ip_intel:           completed (7638 ms)   - 4 IP(s) analyzed; 4 with ASN data; 4 RDAP network record(s); cloud/hosting indicators: Cloudflare
Scan #8 completed in 61196 ms
```

Subdomain discovery source detail (`details.sources`):
crt.sh found 5 · subfinder found 22,249 · amass `timed out after 50s` (recorded, non-fatal) ·
assetfinder found 1 → 22,249 unique in-scope names, 250 stored (cap), 21,999 reported
truncated. `www.example.com` resolved via A/AAAA (`104.20.23.154`, `172.66.147.243`,
`2606:4700:10::6814:179a`, `2606:4700:10::ac42:93f3`); `dev/m/products/support` returned
NODATA (example.com answers NOERROR/NODATA for arbitrary names) and are stored honestly as
`nodata`. No wildcard DNS. Evidence: 4 `subdomain_source` + 1 `wildcard_check` +
1 `subdomain_resolution` = 6.

IP intelligence: 4 IPs (apex A/AAAA; subdomain IPs collapse onto the same Cloudflare
addresses), 4 with ASN (`AS13335`), 4 RDAP network records
(`104.16.0.0/12`, `172.64.0.0/13`, `2606:4700::/32`), 1 informational finding
(“Cloud provider indicator: Cloudflare”); RDAP raw payloads + Cymru raw text stored as
evidence.

### 2.3 Bug found by live scanning and fixed

Initial live run showed `0 RDAP network record(s)`: the IANA IP bootstrap entries are
**service roots** (`https://rdap.apnic.net/`, `https://rdap.arin.net/registry/`), not
`…/ip/` prefixes; requests hit `https://rdap.apnic.net/1.1.1.1` (404). Fixed to build
`<root>/ip/<ip>` (`https://rdap.apnic.net/ip/1.1.1.1` → 200). Re-run confirmed
1/1 and 4/4 RDAP records; unit tests were updated to the real bootstrap shape and a
root-shaped APNIC case was added.

Second live-run improvement: CT noise. subfinder returned 22,249 in-scope names
(dominated by random hex/numeric labels); alphabetical capping stored only noise. Added
`host_priority()` (trusted sources crt.sh/amass/assetfinder and recognisable service
labels first, hex/numeric labels last, shorter hostnames first) → after re-run,
`www.example.com` was stored and resolved 1 (previously 0).

## 3. Browser verification (real Chrome, `DISPLAY=:10`)

* `docs/screenshots/phase3-subdomains.png` — Subdomain Discovery page: stat cards
  (500 unique hostnames across scans / 1 resolved / 499 unresolved / 0 wildcard matches),
  search + filter pills (all/resolved/unresolved/wildcard), CSV/JSON export, table with
  Subdomain · DNS status pill · IP Address · CNAME · Discovery Source · First Seen ·
  Last Seen, “scan #8 · example.com” sub-lines.
* `docs/screenshots/phase3-ip-intelligence.png` — IP Intelligence page: stat cards
  (5 IPs / 5 with ASN / 5 cloud-hosting / 1 cloud provider · 2 countries), filter bar,
  table with IP (IPv4/IPv6 chip) · ASN/Organization · Country · Prefix · Reverse DNS ·
  Hosting/Cloud chip · Sources (RDAP/CYMRU) · Collected; footnote that cloud/hosting
  labels are heuristic.

Access log proof the SPA fetched the new endpoints:

```text
2026-12-20 06:18:02,689 INFO uvicorn.access … "GET /api/intel/subdomains HTTP/1.1" 200
2026-12-20 06:18:07,900 INFO uvicorn.access … "GET /api/intel/ip HTTP/1.1" 200
```

Visual review: both pages readable, dark theme consistent, no overlaps/clipping; the
IPv4/IPv6 chips and long IPv6 addresses fit.

## 4. Test results

`cd backend && ../.venv/bin/python -m pytest tests -q` → non-slow: **287 passed**, plus 2
slow installer tests (full suite = 289 collected; see final run in Phase 7 doc).

| File | Tests | Phase 3 additions |
|---|---|---|
| `tests/test_subdomain_discovery.py` | 52 | **new** — normalization/scope tables, crt.sh parsing (18 names, wildcard/email/look-alike rules), tool-line parsing, all four sources (mocked HTTP / subprocess argv / missing tool / exit codes / timeouts / crash isolation), `_run_binary` real subprocess, resolver statuses incl. errors, wildcard detection + deadline + exceptions, `host_priority`, runner: pipeline counts 6/4/1, evidence kinds, wildcard finding, no-wildcard variant, all-sources-failed isolation, empty sources, cap/truncation, cross-scan `first_seen_at`, IP-target skip |
| `tests/test_ip_intel.py` | 45 | **new** — heuristics, analyzable IPs, ARIN-shaped RDAP parse + missing fields, Cymru variants + real TCP round-trip against a local fake whois server, IANA bootstrap URL building incl. APNIC root shape, fetch success/fallback/404/invalid JSON/no-route, IPinfo token gating + errors, runner: IPv4 target, IPv6 target, combined subdomain+IP domain scan (7 IPs, 5 ASN rows, 2 providers, 6 hosting, findings, graph edges), 404 honest nulls, RDAP failure keeps ASN, IPinfo enrichment, unresolved domain |
| `tests/test_intel_p3_api.py` | 5 | **new** — `/api/intel/subdomains`, `/api/intel/ip`, `/api/intel/ip/{scan_id}`: latest-per-asset, `scan_id` / `target` filters, limits, 404s, dedupe across rescans, dashboard counters + latest lists, IP-target results shape |
| `tests/test_api.py` | 33 | meta: 5 registered modules, updated profiles/phases; unknown-module test now uses `email_security` (still unregistered) |
| `tests/test_orchestrator.py` | 9 | passive `infrastructure_discovery` plan now `[scope_check, subdomain_discovery]` + 5 unavailable |

Everything runs offline: autouse fixtures replace Phase 3 network/tool calls with
deterministic fakes; source/resolver/parse/fetch unit tests use the captured real
functions over `httpx.MockTransport`, local sockets or injected functions.

## 5. API additions

* `GET /api/intel/subdomains?limit&target&scan_id` — latest snapshot per hostname (or all
  rows of one scan): `hostname`, `dns_status`, `ip_addresses`, `cname`,
  `discovery_sources`, `is_wildcard`, `first_seen_at`, `last_seen_at`, `scan_id`,
  `target`, `scan_created_at`.
* `GET /api/intel/ip?limit&target&scan_id` — latest snapshot per IP:
  `ip`, `version`, `is_global`, `ptr`, `asn`, `asn_org`, `isp`, `prefix`, `country`,
  `region`, `city`, `is_hosting`, `cloud_provider`, `sources`, `collected_at`.
* `GET /api/intel/ip/{scan_id}` — all IP rows of one scan.
* `GET /api/scans/{id}/results` — `subdomains`, `ip_addresses`, `asn_information` now
  normalized (no raw `*_json` columns).
* `GET /api/scans/{id}/graph` — `target → ip` edges (`scanned_address` for IP targets,
  `resolves_to` for apex DNS IPs), IP node data extended with `prefix` and
  `cloud_provider`.

## 6. Known limitations / deferred

* Subdomain resolution cap 250/scan (22k+ CT noise for large domains); truncation is
  reported and prioritisation keeps service labels first.
* amass is slow (50 s timeout recorded, not fatal); resolver deadline 70 s.
* Wildcard detection is two random labels; flagged hostnames resolve **only** to the
  wildcard IP set.
* RDAP/Cymru IP lookups rely on network; failures are evidenced per IP, fields stay NULL.
* Cloud/hosting labels are heuristics (informational, medium confidence).
* Phase 4 next: HTTP/HTTPS analysis, technology fingerprinting (WhatWeb/httpx), WAF
  detection (wafw00f), CDN detection with CNAME/header/ownership evidence.
