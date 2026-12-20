# ReconX — Phase 7 acceptance evidence (final)

Date: 2026-12-20 · Version 0.7.0 · Python 3.14.10 · live full-passive scan + live real
report generation (WeasyPrint PDF + HTML + JSON + CSV + XLSX + evidence folder) +
live scan comparison · Chromium DOM/screenshot checks.

Phase 7 deliverable: **report generation** (HTML/PDF/JSON/XLSX + category CSVs +
evidence folder + SHA-256 manifest), **historical scan comparison** and the final UI
(Reports generation/download + Scan Comparison page). All 7 phases complete.

## 1. Reporting (`reconx/core/reporting.py`)

* Layout: `<data>/reports/<target>/scan-<NNN>/` — `report.html`, `report.pdf`,
  `results.json`, `report.xlsx`, per-category CSVs (`domain.csv`, `dns.csv`,
  `subdomains.csv`, `ips.csv`, `asn.csv`, `http.csv`, `waf.csv`, `cdn.csv`,
  `technologies.csv`, `tls.csv`, `email.csv`, `related_assets.csv`, `open_ports.csv`,
  `findings.csv`), `evidence/evidence.jsonl` + `evidence/index.csv`, `manifest.json`
  (SHA-256 + sizes for every file).
* HTML/PDF report sections (all 21): cover page (unnumbered title page with scan
  metadata), 2 Executive summary (asset count cards, findings by severity/classification,
  module table), 3 Target information, 4 Domain registration, 5 DNS records,
  6 Subdomain inventory, 7 IP intelligence, 8 ASN information, 9 WAF detection,
  10 CDN detection, 11 Technology fingerprinting, 12 HTTP/HTTPS analysis, 13 TLS/SSL
  analysis, 14 Email security, 15 Related assets, 16 Port & service inventory
  (authorized), 17 Potential security observations, 18 Evidence index, 19 Data sources,
  20 Scan methodology, 21 Limitations. Empty sections state “no data” — nothing is
  fabricated. Self-contained CSS with A4 print rules and page footers (`page n of N`).
* PDF via WeasyPrint (optional dependency): if rendering fails the other files are still
  generated and the response/manifest include a warning.
* JSON: `meta` (version/phase/generated_at/disclaimer), `scan`, `target`, `module_rows`,
  `counts`, `findings_by_severity`, `findings_by_classification`, `results` (all asset
  sections), `evidence` (full payloads), `sources`.
* XLSX: multi-sheet workbook — Summary, Modules, Findings, Domain, DNS Records,
  Subdomains, IP Addresses, ASN, HTTP, WAF, CDN, Technologies, TLS, Email Security,
  Related Assets, Open Ports, Evidence Index (header styling, freeze row 1, nested
  values JSON-encoded, cells capped).
* CSV: one file per category (flattened via JSON for nested fields, empty file when no
  rows). Evidence index CSV has id/module/kind/source/source_url/note/collected_at/
  payload_bytes; evidence.jsonl holds full payloads.
* DB: `Report` rows per generated file (`format`, relative `path`, `size_bytes`,
  `status=generated`, `generated_at`) replace the previous rows for that scan; audit
  action `report.generate` (directory, pdf flag, warnings, file count).
* API: `POST /api/scans/{id}/reports` (optional `{"formats": [...]}`; defaults to all
  five formats; 404 unknown scan, 409 not completed, 422 unknown format) returns
  directory, files with SHA-256, `pdf_generated`, warnings. Existing
  `GET /api/reports` (grouped FS listing) and `GET /api/reports/file?path=` (path-checked
  download) serve the bundles. Regeneration replaces the scan directory cleanly.
* CLI `reconx reports` lists the generated bundles from disk (verified live).

## 2. Scan comparison (`reconx/core/compare.py`)

`GET /api/scans/{base}/compare/{other}` compares two **completed scans of the same
target** (404 missing, 422 different target, 409 not completed). Categories (added /
removed / changed with field-level before→after): `subdomains`, `dns_records`
(values/ttl), `ip_addresses` (asn/org/prefix/country/ptr/cloud), `asns`,
`technologies` (version/category/confidence), `cdn`, `waf`, `tls_certificates`
(subject/issuer/valid_until/san/protocols/hsts/expired) plus `expired_certificates`
(hostname, valid_until, `newly_expired`), `http_headers` (HTTPS availability, server,
present/missing security headers), `open_ports` (state/service/product/version),
`related_assets`, `email_security` (spf/dmarc/dkim/dnssec/mx counts) and `findings`
(severity/classification/confidence). Response includes per-category counts, totals
and notes.

## 3. Live acceptance

Installed `reconx 0.7.0` (`reconx --version`), backend restarted (health version 0.7.0,
phase 7).

```text
$ reconx scan example.com -p full_passive --wait
  ... [6/8] cdn_detection: completed - 2 host(s) evaluated; CDN indicators: Cloudflare (2 hosts)
  [7/8] email_security: completed (73 ms) - 0 MX; SPF hardfail (-all); DMARC reject; DKIM 10 selector record(s) without public key; DNSSEC enabled; 2 finding(s)
  [8/8] related_assets: completed (9 ms) - example.com: 2 related asset(s) — 1 nameserver domain(s); 1 ASN(s); 1 finding(s)
Scan #16 completed in 62768 ms
```

Report generated live for scan #16 (full_passive) and scan #12 (active infrastructure
scan with HTTP/TLS/WAF/CDN):

```text
POST /api/scans/16/reports {}  ->  1.9 s  -> example.com/scan-016  22 files  pdf: True  warnings: []
  report.html   64,732 B   report.pdf  129,181 B   report.xlsx 38,131 B   results.json 447,189 B
  manifest.json  3,270 B   evidence/evidence.jsonl + index.csv + 14 category CSV files
POST /api/scans/12/reports {}  ->  1.3 s  -> example.com/scan-012  22 files  pdf: True  warnings: []
  report.html   56,597 B   report.pdf  121,699 B   report.xlsx 35,865 B   results.json 320,720 B
```

* PDF verified: `%PDF-1.7`, 129,181 bytes, `pdfinfo` → 18 pages, A4 595.276 × 841.89 pts;
  first page rendered to PNG with `pdftoppm` (dark ReconX cover page).
* HTML verified live in Chromium: title `Reconnaissance Report — example.com`,
  dark cover with `Scan #16 · full_passive · passive mode`, `ReconX 0.7.0 · Phase 7`;
  executive summary cards (DNS 28, subdomains 250, IPs 4, ASN 3, CDN 2, email 1,
  related 2, findings 8 _7 info + 1 low_), module table, target info, domain registration,
  and sections 6/7/8/10/14/15/17/21 present; contains `example.com`, `cloudflare.com`
  and `AS13335` (live ASN of Cloudflare). A horizontal scrollbar appears in a narrow
  browser window for wide tables (print/PDF layout is A4 with page breaks).
* `reconx reports` lists scan-012/016 files with sizes (report.html, report.pdf,
  results.json, report.xlsx, evidence.jsonl, manifest.json, csv files).
* Comparison live — scans #13 (domain_intelligence, before related-assets module existed)
  vs #15 (same profile after Phase 6):

```text
GET /api/scans/13/compare/15 -> totals {'added': 2, 'removed': 0, 'changed': 28}
  related_assets added: ['cloudflare.com|nameserver_domain']
  findings added: ['related_assets|Related infrastructure assets identified for example.com (1)']
  dns_records changed: 28  (TTL changes on live Cloudflare DNS answers, e.g. AAAA example.com ttl 21 -> 153)
```

  The comparison page shows base/newer scan cards, totals chips `+2 added`, `−0 removed`,
  `~28 changed`, and diff cards (DNS records with before→after TTLs; added related asset
  and finding further down); categories without collected rows show “no changes”.
* Dashboard/report honesty: findings split 7 info + 1 low; sections without data show
  “no data”/`0` cards.

## 4. Bugs / fixes and polish during Phase 7

1. Test-side `Scan.target_id` NOT NULL failure when fabricating running scans → tests
   now reuse the target id of a completed scan (`test_report_only_for_completed_scans`,
   `test_compare_requires_completed_scans`).
2. XLSX subdomain sheet header starts with `id` (serializer order) — test assertion fixed
   to check header membership (`hostname`, `dns_status`).
3. `sanitize_target("../../etc/passwd")` strips leading `._` → `etc_passwd`; test
   expectation corrected.
4. CSV embedded-quote escaping expectation corrected (`""x""`).
5. Compare test header mutation initially used `content-security-policy`, which the
   example.com fixture already sends → switched to adding `permissions-policy`
   (genuinely missing in the fixture) to produce a real `http_headers` diff.
6. `diff_maps` added/removed items now include `key` (used by the UI and tests) instead
   of only field maps.
7. Compare UI: category grid aligned with `items-start` so a short “no changes” card is
   not stretched beside a tall diff card.

## 5. Browser verification (Chromium, 1500×1900 viewport)

* `docs/screenshots/phase7-reports.png` — Reports page (0.7.0 · Phase 7): generation
  card with completed-scan dropdown (`#16 · example.com · full_passive`), five format
  chips (HTML/PDF/JSON/CSV/XLSX), blue **Generate report** button, destination path
  hint, storage path banner and bundle listings with per-file rows (rel_path, size,
  modified, Download).
* `docs/screenshots/phase7-compare.png` — Scan Comparison page: selectors base #13 /
  newer #15, base/newer scan cards, totals chips `+2 added`, `−0 removed`,
  `~28 changed`, “Subdomains — no changes” and “DNS records ~28 CHANGED” with
  before→after TTL rows (raw TTL values included; all honestly derived from stored DNS).
* `docs/screenshots/phase7-report-cover.png` — report HTML served via
  `/api/reports/file?path=example.com%2Fscan-016%2Freport.html`: dark ReconX cover
  banner (`Reconnaissance Report — example.com`, `Scan #16 · full_passive · passive mode`,
  `ReconX 0.7.0 · Phase 7`), Executive summary with count cards, findings overview
  (7 info / 1 low), module table and following sections.
* `docs/screenshots/phase7-pdf-cover.png` — first page of the real 18-page PDF rendered
  with `pdftoppm`.
* Sidebar now includes INTERFACE: Overview / Intelligence (10 pages) / Explore
  (Infrastructure Graph, **Scan Comparison**, Reports) / System (Settings, About) and
  footer `ReconX 0.7.0 · Phase 7`.

## 6. Test results

`pytest -m "not slow"` → **549 passed**; full collection **551** (incl. 2 slow installer
tests). Phase 7 added **12 tests** (all offline, PDF seam faked except one real render):

| File | Tests | Focus |
|---|---|---|
| `tests/test_reporting.py` | 8 | full bundle generation (all formats, 22 files, manifest SHA-256 verification, evidence folder jsonl/index, HTML 21 section headings + target/related content, results.json structure, CSV row counts, XLSX sheets/rows/summary), format subset, PDF failure warning while bundle continues, regeneration replaces directory, validation errors (unknown format 422, missing scan 404, unfinished scan 409, path traversal 404), real WeasyPrint PDF render (`%PDF`), sanitize/CSV helpers |
| `tests/test_compare.py` | 4 | 13-category diff from mutated fakes (subdomains added/removed, DNS values changed, IP ASN org changed, technologies added/removed/version change, WAF detected→not, TLS valid_until/expired + newly_expired, HTTP security header added, findings diff, totals consistency, untouched categories zero), ports added/removed + related-asset added, self-compare zeros + different-target 422 + missing 404, unfinished scan 409 |

Existing test expectations bumped to phase 7 / version 0.7.0 (`test_api`,
`test_intel_p5_api`, `test_intel_p6_api`).

## 7. Final state / limitations

* All 13 modules registered (0 unavailable); 7 phases complete; version 0.7.0.
* Reports exist only for completed scans; regeneration replaces the scan directory;
  CSV files for empty sections are 0-byte files; PDF depends on WeasyPrint (a failure
  produces a warning and skips report.pdf while other formats are still generated);
  report HTML is also downloadable as a file and can be printed to PDF by a browser.
* Comparison requires both scans completed and the same target; it compares stored rows
  per category — live DNS TTL rotation legitimately appears as “changed” DNS records.
* Reports/comparison never fabricate findings, evidence or screenshots; empty sections
  are explicit; observations vs confirmed/informational classifications are preserved
  from the scan.
* `reconx db *` CLI operations target SQLite; dashboard is unauthenticated and loopback
  only by design. `reconx reports` lists bundles on disk (generation is via the Reports
  page or `POST /api/scans/{id}/reports`).
