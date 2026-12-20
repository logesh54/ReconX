"""Domain intelligence - RDAP registration data (Phase 2).

Passive: queries RDAP only (authoritative registration data via the IANA
bootstrap registry; falls back to the rdap.org redirector).

Every result is stored twice:
  * `domains`             normalized row (registrar, dates, statuses, nameservers, DNSSEC)
  * `evidence`            raw RDAP JSON payload with the final source URL + timestamp
  * `domains.raw_json`    raw RDAP object (per spec "store the original response")

Missing / redacted registration data is represented honestly (NULL columns,
`redacted=True`), never filled with guesses.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any

import httpx

from ... import __version__
from ...db.models import Domain, utcnow
from ...paths import cache_dir
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.domain_intel")

RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
RDAP_FALLBACK_TEMPLATE = "https://rdap.org/domain/{domain}"
BOOTSTRAP_TTL_S = 7 * 24 * 3600
USER_AGENT = f"ReconX/{__version__} (local reconnaissance; RDAP client)"
HTTP_TIMEOUT = 20.0

SPEC = ModuleSpec(
    name="domain_intel",
    title="Domain & RDAP intelligence",
    description="Registration data from RDAP: registrar, key dates, statuses, nameservers and DNSSEC indicators.",
    activity="passive",
    phase=2,
    order=10,
    timeout_s=60,
)


@dataclass
class RdapResult:
    status: int
    url: str
    data: dict | None = None
    error: str | None = None


# --------------------------------------------------------------------------- bootstrap
def bootstrap_cache_file():
    return cache_dir() / "rdap-bootstrap.json"


def rdap_base_from_bootstrap(domain: str, bootstrap: dict | None) -> str | None:
    """Longest-suffix match of `domain` against IANA RDAP bootstrap services."""
    if not isinstance(bootstrap, dict):
        return None
    services = bootstrap.get("services")
    if not isinstance(services, list):
        return None
    labels = domain.lower().rstrip(".").split(".")
    candidates = [".".join(labels[i:]) for i in range(len(labels))]  # longest first
    best: str | None = None
    for suffix in candidates:
        for entry in services:
            if not isinstance(entry, list) or len(entry) != 2:
                continue
            tlds, urls = entry
            if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                continue
            if suffix in [str(t).lower() for t in tlds]:
                https = [str(u) for u in urls if str(u).startswith("https://")]
                chosen = (https or [str(u) for u in urls])[0]
                best = chosen.rstrip("/") + "/"
                break
        if best:
            break
    return best


def get_bootstrap(*, refresh: bool = False) -> dict | None:
    """Fetch (and cache for 7 days) the IANA RDAP DNS bootstrap file.

    Returns None when neither the network nor a cached copy is available -
    callers then fall back to the rdap.org redirector.
    """
    cache = bootstrap_cache_file()
    if not refresh and cache.is_file():
        try:
            age = time.time() - cache.stat().st_mtime
            if age < BOOTSTRAP_TTL_S:
                data = json.loads(cache.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except (OSError, ValueError):
            pass
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True,
                          headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            resp = client.get(RDAP_BOOTSTRAP_URL)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and isinstance(data.get("services"), list):
                    try:
                        cache.parent.mkdir(parents=True, exist_ok=True)
                        cache.write_text(json.dumps(data), encoding="utf-8")
                    except OSError:  # pragma: no cover - cache is best effort
                        pass
                    return data
            log.warning("RDAP bootstrap fetch returned HTTP %s", resp.status_code)
    except Exception as exc:  # network problems must not kill the module
        log.warning("RDAP bootstrap fetch failed: %s", exc)
    if cache.is_file():
        try:
            data = json.loads(cache.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
    return None


# --------------------------------------------------------------------------- fetch / parse
def fetch_rdap_domain(domain: str, *, client: httpx.Client | None = None,
                      bootstrap: dict | None = None) -> RdapResult:
    """Query the authoritative RDAP server for `domain` (fallback: rdap.org)."""
    urls: list[str] = []
    base = rdap_base_from_bootstrap(domain, bootstrap)
    if base:
        urls.append(f"{base}domain/{domain}")
    urls.append(RDAP_FALLBACK_TEMPLATE.format(domain=domain))

    own_client = client is None
    http = client or httpx.Client(
        timeout=HTTP_TIMEOUT, follow_redirects=True,
        headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"},
    )
    try:
        last: RdapResult | None = None
        for url in urls:
            try:
                resp = http.get(url)
            except httpx.HTTPError as exc:
                last = RdapResult(status=0, url=url, error=f"{type(exc).__name__}: {exc}")
                continue
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    last = RdapResult(status=200, url=str(resp.url), error="RDAP response was not JSON")
                    continue
                if isinstance(data, dict):
                    return RdapResult(status=200, url=str(resp.url), data=data)
                last = RdapResult(status=200, url=str(resp.url), error="unexpected RDAP payload shape")
                continue
            last = RdapResult(status=resp.status_code, url=str(resp.url), error=f"HTTP {resp.status_code}")
            if resp.status_code == 404:
                return last  # authoritative "not found" - no point trying another endpoint
        return last or RdapResult(status=0, url=urls[-1], error="no RDAP endpoint available")
    finally:
        if own_client:
            http.close()


def _vcard_fn(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                value = item[3]
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return None


def _vcard_url(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "url":
                value = item[3]
                if isinstance(value, str) and value.strip():
                    return value.strip()
    return None


def _events(data: dict) -> dict[str, str]:
    events: dict[str, str] = {}
    raw = data.get("events")
    if isinstance(raw, list):
        for ev in raw:
            if not isinstance(ev, dict):
                continue
            action = str(ev.get("eventAction") or "").strip().lower()
            date = ev.get("eventDate")
            if action and isinstance(date, str) and date.strip():
                events.setdefault(action, date.strip())
    return events


def parse_rdap_domain(data: dict, domain: str) -> dict[str, Any]:
    """Normalize an RDAP domain object. Missing/redacted values stay None/empty."""
    events = _events(data)
    entities = [e for e in (data.get("entities") or []) if isinstance(e, dict)] if isinstance(data.get("entities"), list) else []
    registrar_entity = None
    for ent in entities:
        roles = [str(r).lower() for r in (ent.get("roles") or [])] if isinstance(ent.get("roles"), list) else []
        if "registrar" in roles:
            registrar_entity = ent
            break

    registrar = registrar_iana_id = registrar_url = None
    if registrar_entity is not None:
        registrar = _vcard_fn(registrar_entity)
        registrar_url = _vcard_url(registrar_entity)
        public_ids = registrar_entity.get("publicIds")
        if isinstance(public_ids, list):
            for pid in public_ids:
                if isinstance(pid, dict) and "iana registrar id" in str(pid.get("type", "")).lower():
                    identifier = pid.get("identifier")
                    if identifier is not None:
                        registrar_iana_id = str(identifier)
                        break
        if registrar_url is None:
            links = registrar_entity.get("links")
            if isinstance(links, list):
                for link in links:
                    if isinstance(link, dict) and isinstance(link.get("href"), str):
                        registrar_url = link["href"]
                        break

    nameservers: list[str] = []
    raw_ns = data.get("nameservers")
    if isinstance(raw_ns, list):
        for ns in raw_ns:
            if isinstance(ns, dict):
                name = ns.get("ldhName") or ns.get("unicodeName")
                if isinstance(name, str) and name.strip():
                    nameservers.append(name.strip().lower().rstrip("."))
    nameservers = sorted(set(n for n in nameservers if n))

    secure = data.get("secureDNS") if isinstance(data.get("secureDNS"), dict) else None
    dnssec: bool | None = None
    if secure is not None and "delegationSigned" in secure:
        dnssec = bool(secure.get("delegationSigned"))

    statuses = [str(s) for s in (data.get("status") or []) if isinstance(s, str) and s.strip()] if isinstance(data.get("status"), list) else []
    raw_name = data.get("ldhName") or data.get("unicodeName") or domain
    name = str(raw_name).strip().lower().rstrip(".")

    # "redacted" = the registry did not return the core registration facts
    redacted = not (registrar or events.get("registration") or events.get("expiration"))
    if registrar and "redacted" in registrar.lower():
        redacted = True

    return {
        "name": name,
        "registrar": registrar,
        "registrar_iana_id": registrar_iana_id,
        "registrar_url": registrar_url,
        "created_date": events.get("registration"),
        "updated_date": events.get("last changed"),
        "expiration_date": events.get("expiration"),
        "statuses": statuses,
        "nameservers": nameservers,
        "dnssec": dnssec,
        "redacted": redacted,
        "events": events,
    }


# --------------------------------------------------------------------------- runner
def run(ctx: ModuleContext) -> ModuleResult:
    target = ctx.target
    if target.kind != "domain":
        ctx.log(f"Skipping domain intelligence: {target.value} is a {target.kind} target, not a domain.")
        return ModuleResult(status="skipped", summary="Domain intelligence applies to domain targets only")

    domain = target.value
    bootstrap = get_bootstrap()
    result = fetch_rdap_domain(domain, bootstrap=bootstrap)

    if result.status == 200 and result.data:
        parsed = parse_rdap_domain(result.data, domain)
        now = utcnow()
        ctx.db.add(Domain(
            scan_id=ctx.scan_id,
            name=parsed["name"],
            rdap_source=result.url,
            registrar=parsed["registrar"],
            registrar_iana_id=parsed["registrar_iana_id"],
            registrar_url=parsed["registrar_url"],
            created_date=parsed["created_date"],
            updated_date=parsed["updated_date"],
            expiration_date=parsed["expiration_date"],
            statuses_json=parsed["statuses"],
            nameservers_json=parsed["nameservers"],
            dnssec=parsed["dnssec"],
            redacted=parsed["redacted"],
            raw_json=result.data,
            fetched_at=now,
        ))
        evidence_id = ctx.record_evidence(
            "rdap_domain",
            result.data,
            source="RDAP (IANA bootstrap)",
            source_url=result.url,
            note=f"Raw RDAP domain object for {domain}",
            collected_at=now,
        )
        ctx.log(
            f"RDAP: registrar={parsed['registrar'] or 'n/a'} iana_id={parsed['registrar_iana_id'] or 'n/a'} "
            f"created={parsed['created_date'] or 'n/a'} expires={parsed['expiration_date'] or 'n/a'} "
            f"nameservers={len(parsed['nameservers'])} dnssec={parsed['dnssec']} redacted={parsed['redacted']}"
        )
        summary = (
            f"RDAP registration data collected: registrar {parsed['registrar'] or 'unknown'}"
            + (" (redacted or partial data)" if parsed["redacted"] else "")
        )
        return ModuleResult(
            status="completed",
            summary=summary,
            counts={
                "domains": 1,
                "evidence": 1,
                "nameservers": len(parsed["nameservers"]),
                "registrar": 1 if parsed["registrar"] else 0,
            },
            details={
                "domain": parsed["name"],
                "registrar": parsed["registrar"],
                "registrar_iana_id": parsed["registrar_iana_id"],
                "created_date": parsed["created_date"],
                "updated_date": parsed["updated_date"],
                "expiration_date": parsed["expiration_date"],
                "nameservers": parsed["nameservers"],
                "dnssec": parsed["dnssec"],
                "redacted": parsed["redacted"],
                "source_url": result.url,
                "evidence_id": evidence_id,
            },
        )

    if result.status == 404:
        ctx.record_evidence(
            "rdap_lookup",
            {"domain": domain, "http_status": 404, "url": result.url, "note": "RDAP server has no registration object for this domain"},
            source="RDAP",
            source_url=result.url,
            note=f"No RDAP registration object for {domain} (HTTP 404)",
        )
        ctx.log(f"RDAP: no registration data for {domain} (HTTP 404 from {result.url})")
        return ModuleResult(
            status="completed",
            summary="No RDAP registration data found (HTTP 404)",
            counts={"evidence": 1, "domains": 0},
            details={"domain": domain, "http_status": 404, "source_url": result.url},
        )

    # Transport / server failure: raise so the orchestrator marks only this module failed.
    raise RuntimeError(
        f"RDAP lookup failed for {domain}: {result.error or f'HTTP {result.status}'} ({result.url})"
    )


register(SPEC, run)
