# ReconX — Phase 6 acceptance evidence

Date: 2026-12-20 · Version 0.6.0 · Python 3.14.10 · live authorized port scan against
allowlisted `127.0.0.1` (real naabu 2.6.1 + nmap 7.991) and live passive related-assets
scan against `example.com` · real Chrome + browser DOM check.

Phase 6 deliverable: **port & service discovery** (`port_service`), **related assets**
(`related_assets`), **evidence-only graph enrichment**, the **Related Assets** page,
scan-detail open-ports / related-assets tables, `/api/intel/ports` + `/api/intel/related`
and dashboard counters. All 13 planned modules are now registered (0 unavailable).

## 1. Modules delivered

| Module | Activity | What it does | Persistence |
|---|---|---|---|
| `port_service` (phase 6, order 90, timeout 420 s) | **contact** (active + `authorized=true`) | Target apex + resolved subdomains (max 3 hosts, max 2 IPs/host, max 3 IPs/scan). Each host is resolved with `resolve_host_ips`, which applies the target-validation allowlist policy: public addresses allowed; private/loopback/link-local/CGNAT/documentation addresses require an explicit `security.allowed_targets` entry; cloud metadata endpoints are **never** allowed even when allowlisted. Tools always connect to the vetted IP. **naabu** `-top-ports 100 -scan-type c -json` discovers open TCP ports; **nmap** `-sT -Pn -n -sV --version-light -oX -` runs against the discovered ports (or `--top-ports 100` when naabu is missing/failed) and XML is parsed for service/product/version/banner. If naabu found ports but nmap is missing/fails, the discovered ports are stored without service details. | `open_ports` row per open port (ip, port, protocol, state, service, product, version, banner, source `naabu+nmap`/`naabu`/`nmap`) + `port_scan` evidence per host + `port_analysis` summary; one **informational** finding per host with open ports listing services; an **observation** finding when a host is skipped by scope (blocked IPs recorded). No vulnerability claims. |
| `related_assets` (phase 6, order 95, timeout 60 s) | **passive** (domain & IP targets; no network requests) | Mines the scan's own stored evidence: NS/MX/CNAME/SRV records (`dns_intel`), RDAP nameservers (`rdap_domain`), CDN CNAME (`cdn_detection`), subdomain CNAMEs (`subdomain_discovery`), certificate SANs outside scope (`tls_analysis`), ASNs (`ip_intel`). Nameserver/mail/SRV values are reduced to base domains (`registrable_domain` with common multi-label suffixes); in-scope names are excluded; duplicates merge hosts/sources. Confidence `high` for direct record facts, `medium` for derived base domains. | `related_assets` rows (asset, asset_type domain/ip/asn, relationship_type `nameserver_domain` / `mail_exchange_domain` / `cname_target` / `certificate_san` / `srv_target_domain` / `ip_network`, discovery_source, evidence JSON, confidence) + `related_assets_analysis` evidence; one informational summary finding; one observation when a certificate SAN references external names. Cap 150 rows (`truncated` reported). |

Graph enrichment (`/api/scans/{id}/graph`) now also emits evidence-backed nodes/edges:
`host → CDN provider` (`served_via_cdn`, confirmed detections), `host → WAF provider`
(`protected_by_waf`), `host → technology` (`uses_technology`, confirmed only, max 30),
`host → certificate` (`presents_certificate`), `ip → port` (`exposes`, service details in
node data) and `target → related asset` (edge label = relationship type, e.g.
`nameserver_domain`, `ip_network`). All earlier subdomain/IP edges are unchanged.

Profiles: `infrastructure_discovery` (active) = `scope_check → subdomain_discovery →
http_analysis → tech_fingerprint → cdn_detection → waf_detection → tls_analysis →
port_service`; `full_passive` = `scope_check → domain_intel → dns_intel →
subdomain_discovery → ip_intel → cdn_detection → email_security → related_assets`;
`domain_intelligence` = `scope_check → domain_intel → dns_intel → email_security →
related_assets`. No module is reported unavailable anymore.

## 2. Live port scan (real naabu + nmap, allowlisted loopback)

Loopback is non-public, so it was temporarily added to `security.allowed_targets` via
`PUT /api/settings` (`["127.0.0.1"]`), scanned, then the allowlist was restored to `[]`
(verified). Target flags on the scan show `["loopback"]`; `scope_check` summary:
“ipv4 target validated (allowlisted non-public); mode=active”.

```text
POST /api/scans {"target": "127.0.0.1", "profile": "custom",
                 "modules": ["port_service"], "mode": "active", "authorized": true}
→ scan #14
  MOD scope_check   completed (2 ms)   | ipv4 target validated (allowlisted non-public); mode=active
  MOD port_service  completed (14.7 s)  | 1 host(s)/1 IP(s) scanned; 4 open port(s) on 1 host(s); discovery: naabu; service detection: nmap -sV
Scan #14 completed in 14739 ms
```

Stored open ports (4 rows, source `naabu+nmap`):

| IP | Port | Proto | State | Service | Product | Version | Banner |
|---|---|---|---|---|---|---|---|
| 127.0.0.1 | 22 | tcp | open | ssh | OpenSSH | 10.4p1 Debian 4 | ssh OpenSSH 10.4p1 Debian 4 (protocol 2.0) |
| 127.0.0.1 | 3389 | tcp | open | ms-wbt-server | Microsoft Terminal Service | — | ms-wbt-server Microsoft Terminal Service |
| 127.0.0.1 | 8000 | tcp | open | http | SimpleHTTPServer | 0.6 | http SimpleHTTPServer 0.6 (Python 3.14.10) |
| 127.0.0.1 | 8080 | tcp | open | http | SimpleHTTPServer | 0.6 | http SimpleHTTPServer 0.6 (Python 3.14.10) |

* Ports 8000/8080 are local HTTP servers (the user's pre-existing server on 8000 and
  another on 8080); 8001 (ReconX backend) is not in nmap's top-100 port set, so it is not
  reported — the top-100 scope is stated on the page. 22/3389 are local sshd/xrdp listeners.
* port_service counts: hosts 1, ips_scanned 1, ips_blocked 0, open_ports 4,
  hosts_with_open_ports 1, evidence 2 (`port_scan` + `port_analysis`), findings 1.
* Finding: `Open ports observed on 127.0.0.1 (4)` — info / **informational** / high,
  category `ports`, evidence-linked; lists each port with service/product/version and
  states this is an inventory observation, not a vulnerability finding.
* `/api/intel/ports` → 4 items with `target=127.0.0.1`, `scan_id=14`, source `naabu+nmap`.

## 3. Live related-assets scan (passive)

```text
$ reconx scan example.com -p domain_intelligence --wait
  [1/5] scope_check:   completed (1 ms)   - domain target validated (public); mode=passive
  [2/5] domain_intel:  completed (794 ms) - registrar RESERVED-Internet Assigned Numbers Authority
  [3/5] dns_intel:     completed (215 ms) - 40 records in 28 sets; provider Cloudflare; DNSSEC enabled
  [4/5] email_security completed (65 ms)  - 0 MX; SPF hardfail (-all); DMARC reject; DKIM 10 selector record(s) without public key; DNSSEC enabled; 2 finding(s)
  [5/5] related_assets completed (7 ms)   - example.com: 1 related asset(s) — 1 nameserver domain(s); 1 finding(s)
Scan #15 completed in 1097 ms
```

Stored related asset (1 row): `cloudflare.com` · asset_type `domain` ·
relationship `nameserver_domain` · confidence `medium` · discovery_source
`dns_intel,rdap_domain` · evidence `{hosts: [hera.ns.cloudflare.com,
elliott.ns.cloudflare.com], record_type: NS, query_name: example.com, rdap_source:
https://rdap.verisign.com/com/v1/domain/example.com}`. (Live example.com currently
delegates to Cloudflare nameservers; it publishes no MX record, so no mail domain.)
Finding: `Related infrastructure assets identified for example.com (1)` — info /
informational / high, category `related`, with the “does not imply ownership” caveat.

* `/api/intel/related` → 1 item with `target=example.com`, `scan_id=15`.
* Dashboard stats after both scans: `open_ports=4`, `related_assets=1` (distinct asset
  values), alongside `tls_hosts=2`, `email_domains=1`.

## 4. Bugs found and fixed during Phase 6

1. **`AttributeError: 'Domain' object has no attribute 'handle'`** — the related-assets
   RDAP nameserver evidence referenced a non-existent `Domain.handle`; changed to the
   actual `rdap_source` column (found live via module failure output, fixed + covered).
2. **`/api/intel/related` latest-per-key hid per-target rows** — the asset
   `example-dns.net` is related to two different scanned targets; keying “latest” only by
   (asset, relationship) let a later scan of another target hide the earlier target's
   rows. Keys now include the scan target for both `/api/intel/related` and
   `/api/intel/ports` (`(target, asset, relationship)` / `(target, ip, port, protocol)`).
3. **Service-detection summary overstated** — the summary printed “service detection:
   nmap -sV” whenever ports existed, even when naabu-only ports were kept after an nmap
   failure. Now the phrase appears only when service details were actually produced.
4. **naabu-missing fallback summary** — service-data flag derived from `source` did not
   trigger for the nmap-only path; now based on parsed service fields.
5. **Related-assets derivation details** — empty-key DKIM-style duplicates handled by
   merging hosts/sources; in-scope SAN/CNAME/base domains excluded; ASN evidence groups
   IPs/prefixes per ASN; `registrable_domain` uses a multi-label suffix table
   (`co.uk`, `com.au`, `co.jp`, …) and rejects IPs/single labels.
6. Test-fixture truth fixes: AS64502 only lists the IP for which an `AsnInformation` row
   exists; registrable-domain expects string equality; wrapper tests call the captured
   `REAL_*` functions (autouse fakes patch module-level wrappers).

## 5. Browser verification (real Chrome + browser DOM check)

* `docs/screenshots/phase6-related-assets.png` — Related Assets page (0.6.0 · Phase 6):
  stat cards (Assets 1, Nameserver domains 1, Mail domains 0, CNAME targets 0,
  Certificate SANs 0, ASNs 0), relationship filter chips, table row `cloudflare.com` /
  domain / `nameserver domain` (green) / `medium` (amber) / `dns_intel,rdap_domain` /
  `hosts: hera.ns.cloudflare.com, elliott.ns.cloudflare.com` / target example.com /
  scan #15 / collected time, footnote explaining confidence + non-ownership caveat.
* `docs/screenshots/phase6-open-ports.png` — Scan #14 formatted in Chromium; the Open
  ports & services card renders a 4-row table: `127.0.0.1 | 22 | tcp | open | ssh |
  OpenSSH | 10.4p1 Debian 4 | … | naabu+nmap`, `3389 | ms-wbt-server | Microsoft
  Terminal Service`, `8000 | http | SimpleHTTPServer | 0.6`, `8080 | http |
  SimpleHTTPServer | 0.6`. DOM check returned the same 4 rows; page footer shows
  `ReconX 0.6.0 · Phase 6`.
* Scan #14 header verified in Chrome: status completed, `2/2 modules · 100%`,
  target 127.0.0.1 / ipv4 / custom / active, duration 14.7 s; module cards show
  `scope_check passive` and `port_service contact` with counts and finding badge.

## 6. Test results

`pytest -m "not slow"` → **537 passed** (539 collected incl. 2 installer tests).
Phase 6 added **46 tests** (55 with parametrisations), all offline:

| File | Tests | Focus |
|---|---|---|
| `tests/test_port_service.py` | 19 | naabu JSON parser, nmap XML parser (open-only, extra info, malformed, round-trip), scope-aware `resolve_host_ips` (public/private/loopback/CIDR allowlist, metadata never allowed even allowlisted, mixed public+private, DNS failures, invalid host), `run_naabu`/`run_nmap` argv/flags/timeouts/missing tool/no XML, full runner pipeline (3 hosts, 3 IPs, reused IP dedupe, 6 open ports, evidence 4, findings 3), naabu-missing nmap fallback, nmap-failure naabu-only, blocked-scope observation, authorization gate + passive filtering |
| `tests/test_related_assets.py` | 23 | `registrable_domain` matrix (multi-label suffixes, IPs, case, single label), `in_scope_name`, passive chain (10 rows: nameserver/mail domains, 3 CNAME targets, 5 ASNs; merged dns_intel+rdap evidence; counts/summary/evidence/finding), TLS chain with external certificate SAN (4 rows, observation finding, in-scope SANs excluded), empty-evidence run, cap/dedupe, in-scope helpers |
| `tests/test_intel_p6_api.py` | 4 | `/api/intel/ports` latest-per-target/filters/scan_id/limit/404 + second-scan latest wins; `/api/intel/related` latest-per-target/filters/limits + second narrower scan + separate targets; results serializers + dashboard counters + graph port/related nodes & edges; graph CDN/WAF/technology/certificate enrichment |

Existing expectations updated for the two newly registered modules (`test_api.py`
profiles/module lists/phase 6, `test_orchestrator.py` planning, `test_domain_intel.py`
domain_intelligence list, `test_intel_p4_api.py` infra profile list,
`test_intel_p5_api.py` phase 6/0.6.0).

## 7. Known limitations / deferred

* Ports: only TCP top-100 ports; max 3 hosts, 2 IPs per host, 3 IPs per scan; connects
  only to allowlisted vetted IPs (no second DNS lookup); service banners are
  self-reported by services; naabu connect scan may be slower/fail on restricted hosts —
  nmap fallback covers discovery, missing nmap keeps naabu ports without service data.
* Non-public targets still require explicit `security.allowed_targets` entries; metadata
  endpoints never allowed. Port findings are inventory observations, not vulnerabilities.
* Related assets are derived only from evidence already collected in the same scan (run
  DNS/RDAP/CDN/TLS/ASN modules first, as the profiles do); no new lookups; base-domain
  reduction is heuristic for uncommon suffixes; relationship ≠ ownership; cap 150 rows.
* Graph: confirmed technologies only (max 30 edges); certificates keyed by row id;
  related asset node ids are `related:<asset_type>:<asset>`.
* Phase 7 next: report generation (HTML/PDF/JSON/CSV/XLSX + evidence folder), scan
  comparison/diff UI, final acceptance tests.
