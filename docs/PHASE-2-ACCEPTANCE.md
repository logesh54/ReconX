# ReconX — Phase 2 acceptance evidence

Date: 2026-12-20 · Version 0.2.0 · Python 3.14.10 · live network verification against `example.com`
(RDAP + system DNS resolver), real Chrome browser (DISPLAY `:10`), installed `reconx` CLI.

Phase 2 deliverable: **passive domain intelligence (RDAP)** + **DNS intelligence**, wired into
the orchestrator, database, API, dashboard pages and tests.

## 1. Modules delivered

| Module | Spec | Kind | Registered |
|---|---|---|---|
| `domain_intel` | RDAP over IANA bootstrap (cached 7 days) with `rdap.org` fallback | passive, phase 2, order 10, timeout 60 s | ✅ |
| `dns_intel` | A, AAAA, MX, NS, TXT, SOA, CAA, DS, 10 SRV prefixes, `_dmarc` TXT, 10 DKIM selectors, NS A/AAAA, PTR | passive, phase 2, order 20, timeout 100 s | ✅ |

Profile resolution after Phase 2:

```text
quick_recon            → [scope_check, domain_intel, dns_intel]   unavailable=[]
domain_intelligence     → [scope_check, domain_intel, dns_intel]   unavailable=[email_security, related_assets]
full_passive            → [scope_check, domain_intel, dns_intel]   unavailable=[subdomain_discovery, cdn_detection, email_security, related_assets]
ip_intelligence         → [scope_check]                            unavailable=[ip_intel]
infrastructure_discovery→ [scope_check]                            unavailable=[subdomain_discovery, http_analysis, tech_fingerprint, waf_detection, tls_analysis, port_service]
```

## 2. Live scan (installed `reconx`, real network)

```text
$ reconx scan example.com --profile domain_intelligence --wait
Scan #3 queued: example.com (profile=domain_intelligence, mode=passive)
Track: http://127.0.0.1:8001/scans/3
  [1/3] scope_check: completed (3 ms) - domain target validated (public); mode=passive
  [2/3] domain_intel: running
  [3/3] dns_intel: pending
  [2/3] domain_intel: completed (810 ms) - RDAP registration data collected: registrar RESERVED-Internet Assigned Numbers Authority
  [3/3] dns_intel: completed (208 ms) - DNS resolved; 40 records in 28 sets; provider Cloudflare; DNSSEC enabled
Scan #3 completed in 1033 ms
```

Stored data (`GET /api/scans/3/results`):

```text
domain: example.com | RESERVED-Internet Assigned Numbers Authority | IANA 376
        created 1995-08-14T04:00:00Z | updated 2026-08-14T08:01:43Z | expires 2027-08-13T04:00:00Z
        dnssec True | redacted False
nameservers: ['elliott.ns.cloudflare.com', 'hera.ns.cloudflare.com']
statuses: ['client delete prohibited', 'client transfer prohibited', 'client update prohibited']
dns rows: 28 record sets | 40 resource values
by type: {'A': 3, 'AAAA': 3, 'DS': 1, 'MX': 1, 'NS': 1, 'PTR': 6, 'SOA': 1, 'TXT': 12}
findings: [('DNS provider identified: Cloudflare', 'informational', 'medium'),
           ('DKIM record(s) present without a public key (default, google, selector1, selector2, k1, k2, mail, s1, s2, dkim)', 'observation', 'high')]
evidence kinds: {'target_validation': 1, 'rdap_domain': 1, 'dns_response': 28, 'dns_analysis': 1}
```

Notes: the `example.com` zone publishes placeholder `v=DKIM1; p=` records for all 10 probed
selectors; the module reports this as a single `observation` finding (empty public key) rather
than claiming a vulnerability. `CAA`/`SRV` were absent on the live domain and therefore produce
no rows. All 10 DKIM TXT sets, the apex TXT (SPF `v=spf1 -all`), `_dmarc` TXT
(`v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s`), DS, SOA, NS, MX, A/AAAA, NS-host addresses and
6 PTR records were persisted.

Intelligence APIs:

```text
GET /api/intel/domain → {name: example.com, registrar: RESERVED-…, registrar_iana_id: 376,
                         created/updated/expiration dates, dnssec: True, redacted: False, scan_id: 3}
GET /api/intel/dns    → {scan_id: 3, target: example.com, record_sets: 28, records: 40,
                         types: {A:3, AAAA:3, DS:1, MX:1, NS:1, PTR:6, SOA:1, TXT:12},
                         provider: Cloudflare, dnssec: True, dns_status: resolved, nameservers: [2]}
GET /api/dashboard    → stats: {total_scans: 3, domains_analyzed: 1, dns_records: 28, findings: 2, ip_addresses: 0}
                         latest_domains: [{name: example.com, registrar: RESERVED-…, expiration_date: 2027-08-13…, scan_id: 3}]
```

(RDAP for `example.com` resolves through the IANA bootstrap: `com → https://rdap.verisign.com/com/v1/`,
final URL `https://rdap.verisign.com/com/v1/domain/example.com`.)

## 3. Browser verification (real Chrome, DISPLAY=:10)

`DISPLAY=:10 reconx start` fell back from busy port 8000 to 8001 and opened the dashboard. Both
new pages were opened in the same Chrome window and captured with ImageMagick `import`:

* `docs/screenshots/phase2-dns-intelligence.png` — DNS Intelligence page: target selector
  (`example.com — scan #3 (40 records …)`), summary cards (resolved · 28 sets · 40 record values;
  DNS provider Cloudflare (heuristic) + DNSSEC enabled from DS; SPF present / DMARC present /
  DKIM selectors listed), authoritative nameservers with resolved A/AAAA addresses, filterable
  records table (type pills A(3), AAAA(3), DS(1), MX(1), NS(1), PTR(6), SOA(1), TXT(12)), CSV/JSON
  export buttons.
* `docs/screenshots/phase2-domain-intelligence.png` — Domain Intelligence page: row for
  `example.com` (scan #3), registrar `RESERVED-Internet Assigned Numbers Authority` + IANA ID 376,
  Registered 1995, Updated 2026, Expires 2027 (`in 236 d`), DNSSEC `enabled` badge, three
  status pills, nameservers, RDAP source link + fetch timestamp, footnote on redacted/partial data.

Backend access log proving the React pages loaded and called the new APIs:

```text
2026-12-20 05:42:53,873 INFO uvicorn.access … "GET /api/intel/dns HTTP/1.1" 200
2026-12-20 05:42:53,894 INFO uvicorn.access … "GET /api/intel/dns/3 HTTP/1.1" 200
2026-12-20 05:43:06,585 INFO uvicorn.access … "GET /api/intel/domain HTTP/1.1" 200
```

Visual review of both screenshots: dark theme readable, cards aligned, no overlaps/clipping;
one cosmetic issue found and fixed afterwards (IPv6 addresses in the nameserver card now render
one-per-line instead of mid-hextet wrapping).

## 4. Test results

`cd backend && ../.venv/bin/python -m pytest tests -q` (pytest 9.2.0, Python 3.14.10):
**187 passed**, exit 0 (185 in `-m "not slow"` + 2 slow installer tests; 187 collected).

| File | Tests | Phase 2 additions |
|---|---|---|
| `tests/test_validation.py` | 60 | — |
| `tests/test_api.py` | 33 | updated for 3-module quick_recon + RDAP/DNS evidence & dashboard stats |
| `tests/test_dns_intel.py` | 31 | **new** — TXT unquoting, provider inference/boundaries, 38-query plan + dedupe + deadline + error isolation, analysis (full/NXDOMAIN/missing signals/empty DKIM key/SRV/status), runner pipeline (13 sets/15 values, 0 findings on clean fixture), NXDOMAIN observation, 4 DNS observations, DKIM observation |
| `tests/test_domain_intel.py` | 21 | **new** — parser on real example.com / redacted / partial / malformed fixtures, bootstrap longest-suffix + cache/fetch/stale fallback, fetch chain (bootstrap→rdap.org, authoritative 404, bad JSON, network errors), runner persistence + evidence, 404 no-row path, 5xx failure isolation, redacted flag, IP-target skip |
| `tests/test_orchestrator.py` | 9 | updated profile resolution (3 modules) |
| `tests/test_intel_api.py` | 5 | **new** — `/api/intel/domain`, `/api/intel/dns`, `/{scan_id}` detail + 404, dedupe/latest semantics, target filter, scans without DNS rows excluded, dashboard widgets |
| `tests/test_launcher.py` | 13 | version assertions made dynamic; real subprocess tests now run RDAP+DNS live for `example.com` |
| `tests/test_db.py` | 11 | — |
| `tests/test_install.py` | 4 | full prefix install test now scans live (`domain_intel` + `dns_intel` complete) |

Coverage (`--cov=reconx`, subprocess-only modules omitted): **90 %** (2429 statements, 247 missed).
New modules: `domain_intel.py` 93 %, `dns_intel.py` 85 %, `api/routes/intel.py` 93 %.

All automated tests are offline: an autouse fixture in `conftest.py` replaces `fetch_rdap_domain`,
`collect_dns` and `get_bootstrap` with deterministic fixtures (`make_fake_rdap`, `make_fake_dns`);
the fetch/collector tests exercise the real functions through fake HTTP clients / query functions.

## 5. Bugs found and fixed during Phase 2

* `results.domain` returned raw column names (`statuses_json`, `nameservers_json`) — normalized
  through `domain_to_dict()` for the API (`statuses`, `nameservers`, `source_url`, `fetched_at`).
* `results.dns_records` exposed raw ORM rows (`values_json`) — normalized through
  `dns_record_to_dict()` (`values`).
* Test-only: autouse fake initially left `get_bootstrap()` hitting IANA over the network during
  tests → now stubbed too (verified no network use in the test logs).
* Phase 1 installer re-run recreates `.venv` without dev extras → user-mode installs now include
  `backend[dev]` so `pytest` stays available from the checkout.

## 6. Known limitations / deferred

* SRV probing covers 10 common service prefixes; DKIM covers 10 common selectors (no brute force).
* DNS provider identification is heuristic (informational finding, confidence medium).
* RDAP redaction is represented as `redacted=true` with NULLs; no registrar-website scraping.
* DNS answers come from the system resolver (cached answers possible); raw messages stored per
  record-bearing query.
* Email-security interpretation is limited to presence observations in Phase 2 (Phase 5 expands it).
* Next: Phase 3 — passive subdomain discovery (subfinder/amass/assetfinder/crt.sh), resolution,
  wildcard detection, IP intelligence.
