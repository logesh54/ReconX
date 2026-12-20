# ReconX — Phase 4 acceptance evidence

Date: 2026-12-20 · Version 0.4.0 · Python 3.14.10 · live authorized scan against
`example.com` (httpx probing, WhatWeb 0.6.4, ProjectDiscovery httpx, wafw00f) · real Chrome
(`DISPLAY=:10`) + automated browser check.

Phase 4 deliverable: **HTTP/HTTPS analysis**, **technology fingerprinting**, **WAF
detection**, **CDN detection** — with an explicit contact-module safety model.

## 1. Modules delivered

| Module | Activity | What it does | Persistence |
|---|---|---|---|
| `http_analysis` (phase 4, order 50) | **contact** (active only + `authorized=true`) | GET over HTTPS and HTTP per host (target apex + resolved subdomains, cap 12): status, HTTPS availability, HTTP→HTTPS redirect detection, final URL, title, server, content type, security headers (HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy), cookies (`Secure/HttpOnly/SameSite`), redirect chain | `http_probe` evidence per host (headers + cookies + redirect chain), one `http_analysis` summary evidence; informational **observations** only (missing security headers, HTTPS unavailable, HTTP not redirecting to HTTPS) |
| `tech_fingerprint` (order 60) | **contact** | Built-in httpx rules (Server / X-Powered-By / provider CDN headers / cookies / meta generator / body patterns) + WhatWeb (`--log-json=-`) + ProjectDiscovery httpx (`-tech-detect -json`) when installed; merged & deduped per URL, best confidence wins; versions only when the source supplied one | `technologies` rows (name, category, version, confidence, source, evidence JSON) + `whatweb_raw` / `httpx_tech_raw` evidence per URL + `tech_summary`; informational finding when header-disclosed versions are found |
| `cdn_detection` (order 65) | **passive** | Per hostname: system-resolver CNAME chains vs provider suffixes, provider-specific response headers from the same scan's `http_probe` evidence, and IP ownership/ASN naming from the scan's `ip_intel` rows. `confirmed` (dedicated CNAME/header) vs `probable` (ownership only); `not_detected` rows stored; never claims an origin IP | `cdn_detections` rows per hostname + `cdn_analysis` evidence; informational (confirmed) or observation (probable) findings |
| `waf_detection` (order 70) | **contact** | `wafw00f --no-colors -o - -f json` per URL (apex + up to 2 live subdomains) + provider-specific header heuristics (`cf-ray`, `x-amzn-waf-action`, `x-sucuri-id`, `x-iinfo`, `akamai-grn`, `x-wa-info`, `x-fw-*`, …). `confirmed` (wafw00f or dedicated header) vs `probable` (weaker heuristic); `not_detected` rows stored; distinct from CDN detection | `waf_detections` rows per URL/provider + `waf_scan` evidence per URL; informational/observation findings |

Shared safety layer (`reconx/modules/web_utils.py`): every contacted host must resolve
**only** to public/analyzable addresses (private/CGNAT/loopback/link-local/metadata are
refused before any socket), redirects are inspected hop-by-hop and only followed while the
destination host stays inside the target scope (out-of-scope/metadata redirects recorded
as `redirect_blocked`, never fetched), response bodies are read capped (64 KB), snippets
capped at 4k chars, per-request timeouts (8 s) and TLS verification disabled only for
analysis probing (TLS validity is Phase 5). Contact modules refuse to run without
`authorized=true` and are filtered out completely in passive mode.

`infrastructure_discovery` (active) = `scope_check → subdomain_discovery → http_analysis →
tech_fingerprint → cdn_detection → waf_detection` (+ `tls_analysis`, `port_service`
reported `unavailable`); `full_passive` now includes registered `cdn_detection`.

## 2. Live scan (installed `reconx` 0.4.0)

```text
$ reconx scan example.com -p infrastructure_discovery --active --authorize \
      --note "Public test domain verification scan" --wait
  [1/6] scope_check:        completed (2 ms)      - domain target validated (public); mode=active
  [2/6] subdomain_discovery: completed (57361 ms) - 250 subdomain(s) discovered from 3 source(s) (1 unavailable/failed); 1 resolved; wildcard DNS not detected; 21999 truncated
  [3/6] http_analysis:      completed (90 ms)     - 2 host(s) probed; 2 serve HTTPS; 0 redirect HTTP→HTTPS; 2 with missing security headers
  [4/6] tech_fingerprint:   completed (12577 ms)  - 4 technology(ies) identified across 2 host(s) (2 confirmed, 2 probable)
  [5/6] cdn_detection:      completed (19 ms)     - 2 host(s) evaluated; CDN indicators: Cloudflare (2 hosts)
  [6/6] waf_detection:      completed (2569 ms)   - 2 URL(s) tested; WAF detected: Cloudflare (2 URLs)
Scan #10 completed in 72641 ms
```

Stored data (scan #10):
* hosts probed: `example.com`, `www.example.com` (the only resolved subdomain).
  `server: cloudflare`, `cf-cache-status`, `cf-ray` observed; **all six security headers
  missing** on both responses → 2 “Security header observations” + 2 “HTTP does not
  redirect to HTTPS” observations (example.com serves HTTP 200 directly — verified by the
  probe, not assumed).
* technologies (4): `Cloudflare` (CDN/Reverse proxy, **confirmed**, sources
  `httpx+whatweb+httpx-cli`) ×2 URLs; `HTTP/3` (Other, probable, httpx CLI protocol token)
  ×2 URLs. WhatWeb contributed the `HTTPServer` plugin; built-in rules matched `server:
  cloudflare` and `cf-ray`.
* CDN (2 rows): `Cloudflare` **confirmed** for both hostnames via header
  `cf-ray: …-BLR` (`header_checked=true`; apex has no CNAME because Cloudflare flattens).
* WAF (2 rows): `Cloudflare` **confirmed** for both URLs, methods
  `header_heuristic+wafw00f` (wafw00f detected Cloudflare; cf-ray header agrees).
* findings: 4 `http_analysis` + 2 `cdn_detection` + 2 `waf_detection` — all
  `observation`/`informational`, none fabricated as vulnerabilities.

## 3. Bugs found by live scanning / browser and fixed

1. **`http_probe` evidence lost headers** — `web_utils.probe_host` projected only a subset
   of probe fields, dropping `headers` and `set_cookies`. Live scan #9 showed empty
   `headers: {}` in http_probe evidence and CDN `header_checked=false` → CDN reported
   “no CDN indicators” on a Cloudflare-fronted site. Fixed the projection; unit test now
   asserts headers/cookies survive. Re-scan (#10) confirmed headers stored and CDN
   detection working via `cf-ray`.
2. **WAF page crashed (blank viewport)** — row `evidence.wafw00f` is a *list* while scan
   evidence wraps it as `{entries: [...]}`; `e.wafw00f?.entries` therefore resolved to
   `Array.prototype.entries` (a function) and `for…of` threw `TypeError`, unmounting the
   React root (rootChildren 0). Caught by inspecting the blank screenshot + automated
   browser check; the parser now accepts both shapes and the page renders 2 rows (verified
   in the real browser again).
3. **CDN module crash risk** — loop variable shadowing inside `analyze_host` (`c` reused
   for a candidate dict) caused `dict.lower()` on a CNAME match; fixed before live run.
4. **httpx CLI webserver entry category** — `Cloudflare` from httpx `webserver` was
   hard-coded as “Web server”; now runs through `categorize()` → CDN/Reverse proxy.
5. Cosmetic: evidence labels duplicated the `header:` prefix on CDN/WAF pages; cookie
   parser skipped empty-name cookies; `categorize()` order fixed (CDN before server; IIS).

## 4. Browser verification (real Chrome, `DISPLAY=:10` + automated check)

* `docs/screenshots/phase4-waf-detection.png` — WAF Detection page: stat cards
  (2 URLs / 2 with WAF / 1 provider / 0 no-detection), filters, table with URL, provider
  chip, confidence pill, detection method, evidence lines (`wafw00f: Cloudflare (Cloudflare
  Inc.)`, `header cf-ray: …`), scan link, collected time.
* `docs/screenshots/phase4-cdn-detection.png` — CDN Detection page: stats (2 hostnames /
  2 detected / 1 provider / 0 no evidence), table with provider chip + confidence
  `confirmed`, evidence `header cf-ray: …`, CNAME/IP columns (— for header-only results).
* `docs/screenshots/phase4-technology.png` — Technology Fingerprinting page: stats
  (4 detections / 2 confirmed / 2 probable / 2 unique names), filter pills, rows
  Cloudflare (CDN / Reverse proxy, confirmed, source `httpx+whatweb+httpx-cli`)
  and HTTP/3 (Other, probable, httpx-cli), evidence lines (`server: cloudflare`,
  `cf-ray: …`, `whatweb plugin HTTPServer`).
* Automated browser check before/after the WAF fix: `rootChildren 0 → 1`, table rows
  `2`, body text includes the WAF table; API access log shows `GET /api/intel/waf 200`,
  `/api/intel/cdn 200`, `/api/intel/technology 200`, `/api/scans/10/results 200`.
* Scan detail page now renders HTTP/HTTPS analysis, WAF detection, CDN detection and
  Technologies tables below the Phase 2–3 sections (asserted via API tests; page verified
  loading in Chrome).

## 5. Test results

`pytest -m "not slow"` → **435 passed**; full suite **437** collected with the 2 installer
tests. Phase 4 added **148 tests** (all offline):

| File | Tests | Focus |
|---|---|---|
| `tests/test_http_analysis.py` | 22 | cookie/header parsers, scope check, `safe_resolve_ips` (public/private/metadata/empty/error/invalid), `probe_url` (ok, relative redirect, out-of-scope redirect blocked, metadata redirect blocked, max redirects, no-follow, blocked resolution, HTTP errors, out-of-scope host), `probe_host` (HTTPS + redirect, HTTPS down fallback, headers/cookies projection), runner pipeline (5 hosts → counts, evidence, 7 observations), passive filtering of contact module, authorization guard |
| `tests/test_tech_fingerprint.py` | 36 | header/cookie/body fingerprint rules (11 servers, x-powered-by, 12 CDN/header rules, 8 cookie rules, meta generator, body patterns + versions), category table, WhatWeb parser (real sample + prefixed/malformed), httpx JSON parser, tool wrappers (argv, timeouts, exit codes, missing tools), merge logic, runner (12 rows / 7 confirmed / 5 probable, URLs from http evidence, evidence kinds, disclosure findings), tools-missing built-in-only run, fetch failure honesty |
| `tests/test_waf_detection.py` | 41 | provider normalisation (20 cases), wafw00f parser, header heuristics (15 cases + x-cdn edge), tool wrapper (argv/exit/timeout/empty), runner (2 detections, confirmed vs probable, not-detected rows, evidence, findings), wafw00f-missing header-only run, zero-detection summary |
| `tests/test_cdn_detection.py` | 43 | CNAME suffix boundaries, header signals (14 cases), ownership signals (11 orgs + dedupe), `analyze_host` (confirmed beats probable, ownership-only probable, no evidence), runner with http/ip evidence (3 detected / Akamai+Cloudflare, cnames, org candidates, findings), ownership-only run (probable observation), passive single-host run, CNAME exception containment |
| `tests/test_intel_p4_api.py` | 6 | full active chain counts/results/evidence/findings (17 findings), `/api/intel/waf`, `/api/intel/cdn`, `/api/intel/technology` latest-per-key + filters + 404 + limits, dashboard waf/cdn/tech/findings counters, active-profile authorization gate |

Existing tests updated: `test_api` meta (9 modules, infrastructure profile), `test_orchestrator`
plan resolution (passive filter vs unavailable), `test_ip_intel` (4 IPs → RDAP root fix),
`test_http_analysis` (probe_host header projection).

## 6. Known limitations / deferred

* Contact modules require `mode=active` + `authorized=true` (API + module guard) and are
  filtered from passive mode (surfaced as `filtered_modules`).
* HTTP probing uses TLS verification disabled intentionally (certificate validity is
  analysed in Phase 5); headers/cookies/redirects from the final in-scope response are
  stored; bodies capped at 64 KB with a 4 KB snippet.
* Host caps: HTTP/tech 12 hosts, WAF 3 URLs, CDN 20 hostnames; example.com only resolved
  `www` (its DNS returns NODATA for arbitrary names).
* WhatWeb / PD httpx / wafw00f are optional: missing tools are recorded, built-in rules
  and header heuristics still run; PD httpx emits protocol tokens such as `HTTP/3` which
  are stored as “Other”.
* Missing security headers are hardening **observations**, never vulnerability claims;
  CDN/WAF identifiers are signature/heuristic and labelled `confirmed` vs `probable`.
* Phase 5 next: TLS/SSL analysis (openssl + testssl.sh), email security (SPF/DMARC/DKIM
  analysis), plus the TLS/Email pages.
