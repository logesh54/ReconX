# ReconX — Phase 5 acceptance evidence

Date: 2026-12-20 · Version 0.5.0 · Python 3.14.10 · live scans against `example.com`:
authorized active Infrastructure Discovery (TLS + testssl.sh) and passive Domain
Intelligence (email security) · real Chrome (`DISPLAY=:10`) + API checks.

Phase 5 deliverable: **TLS/SSL analysis** (`tls_analysis`) and **email security**
(`email_security`) with the **TLS/SSL Analysis** and **Email Security** pages, scan-detail
TLS + email tables, `/api/intel/tls` + `/api/intel/email` APIs and dashboard counters.

## 1. Modules delivered

| Module | Activity | What it does | Persistence |
|---|---|---|---|
| `tls_analysis` (phase 5, order 80, timeout 300 s) | **contact** (active + `authorized=true`) | Per host (apex + resolved subdomains, max 6; public-address guard before any socket): direct TLS handshake on 443 with Python `ssl`, leaf certificate decoded (subject, issuer, SAN, valid_from/valid_until, serial), chain via `get_unverified_chain()`, `openssl x509 -noout -text` for signature algorithm / public-key type / bits, one handshake per protocol (TLSv1, TLSv1.1, TLSv1.2, TLSv1.3) recording negotiated cipher, HSTS header from one GET of `https://host/`; testssl.sh (`--quiet --color 0 --warnings batch --jsonfile <tmp> --protocols --headers --server-defaults <apex>:443`, pinned v3.2.5, 150 s timeout) runs once per scan against the apex | `tls_certificates` row per host + `tls_certificate` evidence per host + `testssl_raw` evidence + `tls_analysis` summary; **confirmed** findings: expired / not-yet-valid / expiring-soon, hostname mismatch (SAN wildcard/CN rules), self-signed, legacy protocol handshake; **observations**: TLS unavailable on 443, HSTS not set, testssl.sh issues (LOW–CRITICAL, deduped across IPs/cert suffixes, severity as assigned by the tool) |
| `email_security` (phase 5, order 85, timeout 90 s) | **passive** (domain targets) | dnspython lookups: MX, apex TXT (SPF), `_dmarc` TXT, 10 common DKIM selectors (`default, google, selector1, selector2, k1, s1, s2, mail, dkim, 20230601`), DS (DNSSEC) — 14 queries recorded | `email_security` row per domain (mx, spf, dmarc, dkim list, dnssec, observations) + `email_dns` evidence (all queries with rcode/records) + `email_analysis` evidence; findings: missing SPF/DMARC, multiple SPF/DMARC records, `+all` allows all senders (medium), weak SPF policy, softfail, lookup limit (>10, observation), DMARC `p=none` monitor-only, `pct<100`, missing/invalid policy/pct tags, DKIM empty-key records (single → selector-specific finding; several → one grouped finding), no DKIM at common selectors (observation), DNSSEC not enabled (observation), no MX (observation), `Potential email spoofing exposure` (medium **observation**, heuristic, explicitly not proof of exploitability) |

Profile wiring: `infrastructure_discovery` (active) = `scope_check → subdomain_discovery →
http_analysis → tech_fingerprint → cdn_detection → waf_detection → tls_analysis` (+
`port_service` reported unavailable); `full_passive` adds `email_security`; `domain_intelligence`
= `scope_check → domain_intel → dns_intel → email_security` (+ `related_assets` unavailable).

## 2. Live TLS scan (installed `reconx` 0.5.0)

```text
$ reconx scan example.com -p infrastructure_discovery --active --authorize \
      --note "Public test domain verification scan" --wait
  [1/7] scope_check:         completed (1 ms)      - domain target validated (public); mode=active
  [2/7] subdomain_discovery: completed (57203 ms)  - 250 discovered from 3 sources (1 unavailable/failed); 1 resolved; 21999 truncated
  [3/7] http_analysis:       completed (69 ms)     - 2 host(s) probed; 2 serve HTTPS; 0 redirect HTTP→HTTPS; 2 with missing security headers
  [4/7] tech_fingerprint:    completed (12908 ms)  - 4 technology(ies) identified across 2 host(s) (2 confirmed, 2 probable)
  [5/7] cdn_detection:       completed (15 ms)     - 2 host(s) evaluated; CDN indicators: Cloudflare (2 hosts)
  [6/7] waf_detection:       completed (2512 ms)   - 2 URL(s) tested; WAF detected: Cloudflare (2 URLs)
  [7/7] tls_analysis:        completed (~27800 ms) - 2 host(s) checked; 2 with TLS; 2 host(s) with legacy TLS protocols; 2 without HSTS; testssl.sh: 4 issue(s)
Scan #12 completed in 101343 ms   (port_service not registered → unavailable)
```

Stored data (scan #12):
* **Certificates (2 rows)** — `example.com` and `www.example.com` are served by the same
  Cloudflare certificate: subject `commonName=example.com`; issuer `countryName=US,
  organizationName=SSL Corporation, commonName=Cloudflare TLS Issuing ECC CA 3`; SAN
  `example.com`, `*.example.com`; valid `2026-11-24T23:48:34Z` → `2027-02-22T23:53:08Z`
  (64 days left, not expiring ≤30 d, not expired, hostname match for both hosts);
  serial `77288510DF7E2B1D5B1EBC349A11DB61`; ECDSA P-256 (`id-ecPublicKey` 256,
  `ecdsa-with-SHA256`); chain 4 certificates.
* **Protocols (handshake-confirmed)** — TLSv1 `ECDHE-RSA-AES128-SHA`, TLSv1.1
  `ECDHE-RSA-AES128-SHA`, TLSv1.2 `ECDHE-ECDSA-CHACHA20-POLY1305`, TLSv1.3
  `TLS_AES_256_GCM_SHA384` → legacy protocols enabled on both hosts (2 confirmed
  medium findings each: TLSv1, TLSv1.1). Local OpenSSL policy still permits TLS 1.0/1.1
  here; result reported as handshake-confirmed with that caveat in the finding text.
* **HSTS** — `strict-transport-security` absent on both hosts → 2 info observation findings
  (consistent with Phase 4 HTTP header observations); no HSTS duplicates filed as vulns.
* **testssl.sh** (`--protocols --headers --server-defaults`, finished inside the 150 s
  timeout, 259 JSON entries; severity histogram INFO 165, OK 76, LOW 10, WARN 4, HIGH 2,
  MEDIUM 2) → deduped to **4 issues**: `cert_keyUsage <hostCert#1>` HIGH ("Certificate
  incorrectly used for key encipherment: 'Digital Signature'"), `HSTS` LOW ("not offered"),
  `TLS1` LOW ("offered (deprecated)"), `TLS1_1` LOW ("offered (deprecated)"). Recorded as
  **observations** quoting the tool (HIGH→high, LOW→low); the WARN `cert_ocspRevoked`
  ("unable to verify response") and `--`/INFO rows are kept in `testssl_raw` evidence only.
* **tls_analysis counts**: hosts 2, tls_hosts 2, certificates 2, expired 0, expiring_soon 0,
  hostname_mismatch 0, self_signed 0, legacy_protocol_hosts 2, hsts_missing 2,
  testssl_ran true, testssl_issues 4, evidence 4 (2 `tls_certificate` + 1 `testssl_raw` +
  1 `tls_analysis`), findings 10.

## 3. Live email scan

```text
$ reconx scan example.com -p domain_intelligence --wait
  [1/4] scope_check:   completed (1 ms)   - domain target validated (public); mode=passive
  [2/4] domain_intel:  completed (926 ms) - registrar RESERVED-Internet Assigned Numbers Authority
  [3/4] dns_intel:     completed (294 ms) - 40 records in 28 sets; provider Cloudflare; DNSSEC enabled
  [4/4] email_security completed (76 ms)  - example.com: 0 MX; SPF hardfail (-all); DMARC reject; DKIM 10 selector record(s) without public key; DNSSEC enabled; 2 finding(s)
Scan #13 completed in 1182 ms
```

Stored data (scan #13):
* **MX**: none published for example.com → observation `No MX records published for example.com`.
* **SPF**: `v=spf1 -all` → hardfail, 0 DNS lookups, no issues.
* **DMARC**: `v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s` → p=reject, sp=reject, strict
  alignment, no `rua`/`pct` default 100; no findings.
* **DKIM**: all 10 probed selectors returned a `NOERROR` TXT record `v=DKIM1; p=` (empty
  public key). This is example.com's wildcard null DKIM record (anti-probing), discovered
  live on the first run: the initial build emitted 10 separate "DKIM selector X has an
  empty public key" findings. Changed to group multiple empty-key selectors into one
  finding: `DKIM records for 10 selectors have an empty public key (example.com)` (low,
  confirmed) and the summary now says “10 selector record(s) without public key”; the
  first live run had reported “DKIM 10 selector(s)” / 11 findings, now 2 findings and
  accurate summary.
* **DNSSEC**: DS present → enabled; no finding.
* **email_security counts**: mx_records 0, spf true (hardfail), dmarc true (reject),
  dkim_selectors 10, dkim_with_keys 0, dnssec true, issues 0, evidence 2, findings 2.

## 4. Bugs found and fixed during Phase 5

1. **DKIM wildcard-null noise** (found live): example.com returns `v=DKIM1; p=` on every
   `*._domainkey` name. Per-selector findings flooded the scan (10 low) and the summary
   said “DKIM 10 selector(s)”. Fixed by grouping >1 empty-key selectors into one finding and
   reporting `dkim_with_keys` in counts / summary. Verified by new tests and live scan #13.
2. **testssl.sh JSON shape**: flat JSON is a 259-entry list with one row per IP/certificate
   suffix and severities beyond HIGH (WARN, `--`, INFO/OK). Parser dedupes by
   (id without `<suffix>`, severity, finding), skips WARN/`--`/empty, emits LOW–CRITICAL
   only, sorts by severity; verified against the live JSON captured in the acceptance run.
3. **TLS summary dropped error note**: when testssl.sh ran but failed (`ok=false`), the
   module summary printed “testssl.sh: 0 issue(s)” instead of the error note; fixed to
   prefer the note (`testssl.sh error: …`) — covered by `test_tls_runner_testssl_error`.
4. **Dashboard `email_dmarc_missing` returned 0** because JSON columns store JSON `null`,
   not SQL NULL (`IS NULL` never matched). Now counted in Python over stored rows
   (verified in `test_phase5_results_serializers_and_dashboard`: 1 missing-DMARC row).
5. **Profile-module expectations** updated across tests as email_security/tls_analysis became
   registered (domain_intelligence, full_passive, infrastructure_discovery, meta activity
   lists, unknown-module test now uses still-unregistered `related_assets`).
6. Frontend review polish: TLS table header corrected to “Subject / Issuer”, hostname/port
   no longer wraps mid-port, email “DKIM found” stat now counts domains with an actual
   public key (“DKIM active keys”), DKIM selector lists collapse to chips + “+N more”.
7. Offline test-seam expectations fixed (SPF lookup count excludes `ip4:`; testssl severity
   histogram counts every LOW entry including placeholders; authorization gate needs
   explicit `mode=active`).

## 5. Browser verification (real Chrome, `DISPLAY=:10`)

* `docs/screenshots/phase5-tls-analysis.png` — TLS/SSL Analysis page: stat cards
  (Certificates 2, Expired 0, Expiring ≤30d 0, Name mismatch 0, Legacy protocols 2,
  HSTS missing 2), filters (`all / expired / expiring / mismatch / legacy / hsts missing`),
  table rows `example.com:443` and `www.example.com:443` with validity chip
  `valid (64d left) 2027-02-22T23:53:08Z`, protocol chips `TLSv1` `TLSv1.1` (red) and
  `TLSv1.2` `TLSv1.3` (green), SAN `2 names · example.com, *.example.com`, key
  `id-ecPublicKey 256 / ecdsa-with-SHA256`, HSTS `missing`, evidence lines (serial,
  handshake `TLSv1.3 · TLS_AES_256_GCM_SHA384`, chain 4, HSTS header absent, ciphers),
  scan link, collected time; footer explains confirmed vs scanner observations.
* `docs/screenshots/phase5-email-security.png` — Email Security page: stat cards
  (Domains 1, DMARC enforced 1, DMARC missing/none 0, SPF strict (-all) 1, DKIM active
  keys 0, Spoofing exposure 0), filters, row `example.com` with MX `none`, SPF green
  `-all hardfail · 0 DNS lookups`, DMARC green `p=reject · no rua · sp=reject`, DKIM
  `10 selectors` chips (`20230601 (no key)`, `default (no key)`, `dkim (no key)`, `+7 more`),
  DNSSEC `enabled`, observations (`[LOW] DKIM records for 10 selectors have an empty public
  key (example.com)`, `[INFO] No MX records published for example.com`), scan #13.
* Footer shows `ReconX 0.5.0 · Phase 5`; sidebar TLS/SSL Analysis and Email Security now
  route to live pages. Backend access log: `GET /api/intel/tls 200`, `GET /api/intel/email
  200`. Scan detail page renders “TLS/SSL analysis” and “Email security” tables (covered by
  results API tests; React build includes both sections).

## 6. Test results

`pytest -m "not slow"` → **492 passed** (494 collected incl. 2 installer tests).
Phase 5 added **56 tests** (64 with parametrisations), all offline:

| File | Tests | Focus |
|---|---|---|
| `tests/test_email_security.py` | 29 | MX parsing; SPF qualifiers `+ - ~ ?`/missing all/multiple records/lookup limit/`ip4` exclusion; DMARC tags/policy/pct/multi/invalid/case; DKIM tags, empty key, non-DKIM skip; `analyze_email` for example.com, strong.test, weak.test (8 findings incl. exposure), missing.test (5), nxdomain.test (6), edge cases, revoked-key collapse; runner example.com/weak/missing counts+summary+rows+evidence+findings, wildcard-empty DKIM summary, IP-target skip |
| `tests/test_tls_analysis.py` | 24 | hostname matching matrix (wildcard single-label, IP SAN, CN fallback), certificate status (valid/expired/expiring 9 days/not-yet/self-signed), x509 text parsing, testssl JSON dedupe/filter/sort + list/dict variants, `run_testssl` argv/flags/timeout/no-JSON/missing tool, full chain runner (5 hosts → 4 certs, expired/mismatch/self-signed/legacy/HSTS/testssl counts, rows, evidence kinds, 10 findings), testssl-missing & testssl-error runs, passive filtering + authorization gate, probe-exception tolerance |
| `tests/test_intel_p5_api.py` | 3 | `/api/intel/tls` latest-per-hostname / target / scan_id / limit / 404 + second-scan latest wins; `/api/intel/email` latest-per-domain / filters / limits / 404 / clean vs weak; results serializers (`san`, `protocols`, `evidence`; no raw_json columns) and dashboard `tls_hosts=4`, `email_domains=3`, `email_dmarc_missing=1`, phase 5 / version 0.5.0 |

Existing tests updated for the two newly registered modules (`test_api.py` profile/module
lists + phase 5, `test_orchestrator.py` planning, `test_domain_intel.py` domain_intelligence
module list, `test_intel_p4_api.py` infra profile module list, `test_api.py` unknown_module
uses `related_assets`).

## 7. Known limitations / deferred

* TLS handshakes disable certificate-chain verification by design; expiry, hostname match
  and chain contents are reported from the parsed certificate. Legacy protocol support
  depends on local OpenSSL policy.
* HSTS check is one GET of `https://host/` without following redirects (header on the
  first response only). testssl.sh only runs against the apex, `--protocols --headers
  --server-defaults`, 150 s timeout; its severity findings are observations and deduped.
* Email: 10 common DKIM selectors only; wildcard null DKIM records are represented by a
  grouped empty-key finding; DNSSEC = DS presence; `/api/intel/email` latest per domain.
* Phase 6 next: authorized port/service discovery (`port_service` — naabu + nmap banner/
  service detection), related assets (`related_assets` — certificate transparency + RDAP
  links), graph enrichment (ports, TLS, email nodes), plus the Related Assets page and
  `port_service` module.
