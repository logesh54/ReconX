"""IP intelligence - RDAP, ASN/ownership, reverse DNS, cloud/hosting indicators (Phase 3).

Passive: registry RDAP lookups (IANA bootstrap, rdap.org fallback), Team Cymru
whois for ASN / BGP prefix / allocation data, reverse DNS via the system
resolver and - only when an IPinfo token is configured - optional IPinfo
enrichment (city/region only).

Works for IP targets and for IPs resolved from domain targets (apex A/AAAA
plus any addresses already stored by subdomain discovery for the same scan).
Non-public addresses discovered via DNS are skipped as out-of-scope; an
explicitly allowlisted private target IP is reported with null registry data.

Every result is attributable: per-IP `rdap_ip` / `cymru_lookup` evidence,
one `ip_addresses` row and one `asn_information` row per unique AS/prefix.
Cloud provider identification is heuristic and labelled as such.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import socket
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import dns.exception
import dns.resolver
import dns.reversename
import httpx
from sqlalchemy import select

from ... import __version__
from ...core.validation import TargetValidationError, validate_target
from ...db.models import AsnInformation, IpAddress, Subdomain, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register

log = logging.getLogger("reconx.modules.ip_intel")

SPEC = ModuleSpec(
    name="ip_intel",
    title="IP intelligence",
    description="RDAP network registration, ASN/org via Team Cymru, reverse DNS, BGP prefix and cloud/hosting indicators for target IPs.",
    activity="passive",
    phase=3,
    order=40,
    timeout_s=120,
)

USER_AGENT = f"ReconX/{__version__} (local reconnaissance; IP intelligence client)"
HTTP_TIMEOUT = 15.0
RDAP_CACHE_TTL_S = 7 * 24 * 3600
CYMRU_HOST = "whois.cymru.com"
CYMRU_PORT = 43
CYMRU_TIMEOUT_S = 8.0
IPINFO_URL = "https://ipinfo.io/{ip}/json"
MAX_IPS = 24
DNS_LIFETIME_S = 3.0

RDAP_IP_BOOTSTRAP_URLS = {
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
}

# Ordered keyword -> provider heuristics (matched case-insensitively against
# AS name, RDAP org and network name). Explicitly heuristic, never asserted.
CLOUD_PROVIDER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "Cloudflare"),
    ("amazon", "Amazon AWS"),
    ("amazonaws", "Amazon AWS"),
    ("aws", "Amazon AWS"),
    ("google", "Google Cloud"),
    ("microsoft", "Microsoft Azure"),
    ("azure", "Microsoft Azure"),
    ("linode", "Akamai (Linode)"),
    ("akamai", "Akamai"),
    ("digitalocean", "DigitalOcean"),
    ("ovh", "OVHcloud"),
    ("hetzner", "Hetzner"),
    ("alibaba", "Alibaba Cloud"),
    ("aliyun", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("oracle", "Oracle Cloud"),
    ("fastly", "Fastly"),
    ("vercel", "Vercel"),
    ("netlify", "Netlify"),
    ("github", "GitHub"),
)

HOSTING_KEYWORDS: tuple[str, ...] = (
    "hosting", "cloud", "server", "servers", "vps", "datacenter", "data center",
    "colocation", "dedicated", "compute", "cdn", "network", "telecom",
)

# Providers that are CDN / shared-infrastructure indicators. Used by later
# phases to avoid port scanning shared infrastructure.
CDN_PROVIDERS = frozenset({
    "Cloudflare", "Amazon AWS", "Amazon CloudFront", "Akamai", "Akamai (Linode)",
    "Fastly", "Microsoft Azure", "Google Cloud", "Alibaba Cloud", "Tencent Cloud",
})


# --------------------------------------------------------------------------- small helpers
def _safe_trunc(v: Any, limit: int = 300) -> str | None:
    if v is None:
        return None
    s = str(v).strip()
    return s[:limit] if s else None


def _dns_lookup(name: str, rdtype: str, *, lifetime: float = DNS_LIFETIME_S) -> tuple[str, list[str]]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = lifetime
    resolver.timeout = min(2.0, lifetime)
    try:
        answer = resolver.resolve(name, rdtype, lifetime=lifetime, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return "NXDOMAIN", []
    except dns.resolver.NoAnswer:
        return "NODATA", []
    except dns.resolver.LifetimeTimeout:
        return "TIMEOUT", []
    except dns.resolver.NoNameservers:
        return "SERVFAIL", []
    except dns.exception.DNSException as exc:
        return f"ERROR:{type(exc).__name__}", []
    rrset = getattr(answer, "rrset", None)
    if rrset is None:
        return "NODATA", []
    return "NOERROR", [r.to_text() for r in rrset]


def resolve_domain_ips(domain: str) -> list[str]:
    """A + AAAA addresses for a domain via the system resolver."""
    ips: list[str] = []
    for rdtype in ("A", "AAAA"):
        _, vals = _dns_lookup(domain, rdtype)
        for v in vals:
            v = v.strip()
            if v and v not in ips:
                ips.append(v)
    return ips


def reverse_ptr(ip: str) -> str | None:
    """Best-effort PTR lookup for an IP address."""
    try:
        rev = dns.reversename.from_address(ip)
        resolver = dns.resolver.Resolver(configure=True)
        resolver.lifetime = DNS_LIFETIME_S
        resolver.timeout = 2.0
        answer = resolver.resolve(rev, "PTR", lifetime=DNS_LIFETIME_S)
        rrset = getattr(answer, "rrset", None)
        if rrset:
            return str(next(iter(rrset)).to_text()).rstrip(".").lower()
    except Exception:
        return None
    return None


def is_analyzable_ip(ip: str) -> bool:
    """Only globally routable addresses (incl. RFC 5737/3849 docs) qualify for passive lookup."""
    try:
        return validate_target(ip).is_global
    except TargetValidationError:
        return False


# --------------------------------------------------------------------------- RDAP bootstrap
def bootstrap_cache_file(kind: str):
    from ...paths import cache_dir

    return cache_dir() / f"rdap-bootstrap-{kind}.json"


def rdap_ip_base_from_bootstrap(ip: str, bootstrap: dict | None) -> str | None:
    """Find the RDAP base URL whose CIDR covers `ip` in an IANA IP bootstrap document."""
    if not isinstance(bootstrap, dict):
        return None
    services = bootstrap.get("services")
    if not isinstance(services, list):
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for entry in services:
        if not isinstance(entry, list) or len(entry) != 2:
            continue
        cidrs, urls = entry
        if not isinstance(cidrs, list) or not isinstance(urls, list) or not urls:
            continue
        covered = False
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(str(cidr), strict=False)
            except ValueError:
                continue
            if addr.version == net.version and addr in net:
                covered = True
                break
        if not covered:
            continue
        https = [str(u) for u in urls if str(u).startswith("https://")]
        chosen = (https or [str(u) for u in urls])[0]
        return chosen.rstrip("/") + "/"
    return None


def get_rdap_ip_bootstrap(kind: str, *, refresh: bool = False) -> dict | None:
    url = RDAP_IP_BOOTSTRAP_URLS.get(kind)
    if url is None:
        return None
    cache = bootstrap_cache_file(kind)
    if not refresh and cache.is_file():
        try:
            if time.time() - cache.stat().st_mtime < RDAP_CACHE_TTL_S:
                data = json.loads(cache.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        except (OSError, ValueError):
            pass
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True,
                          headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as client:
            resp = client.get(url)
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict) and isinstance(data.get("services"), list):
                    try:
                        cache.parent.mkdir(parents=True, exist_ok=True)
                        cache.write_text(json.dumps(data), encoding="utf-8")
                    except OSError:  # pragma: no cover
                        pass
                    return data
    except Exception as exc:
        log.warning("RDAP IP bootstrap fetch failed (%s): %s", kind, exc)
    return None


@dataclass
class RdapIpResult:
    status: int
    url: str
    data: dict | None = None
    error: str | None = None


def fetch_rdap_ip(ip: str, *, client: httpx.Client | None = None,
                  bootstrap: dict | None = None) -> RdapIpResult:
    """RDAP network lookup for an IP: bootstrap base first, rdap.org fallback."""
    try:
        version = "ipv6" if ipaddress.ip_address(ip).version == 6 else "ipv4"
    except ValueError:
        return RdapIpResult(status=0, url="", error="invalid IP address")

    base = rdap_ip_base_from_bootstrap(ip, bootstrap) if bootstrap else None
    if base is None and bootstrap is None:
        try:
            boot = get_rdap_ip_bootstrap(version)
            base = rdap_ip_base_from_bootstrap(ip, boot) if boot else None
        except Exception:  # pragma: no cover - bootstrap fetch is best effort
            base = None

    headers = {"User-Agent": USER_AGENT, "Accept": "application/rdap+json"}
    attempts: list[str] = []
    if base:
        # IANA IP bootstrap entries are service roots, e.g. https://rdap.apnic.net/
        # or https://rdap.arin.net/registry/ ; the RDAP IP query path is <root>/ip/<ip>.
        attempts.append(f"{base.rstrip('/')}/ip/{ip}")
    attempts.append(f"https://rdap.org/ip/{ip}")

    first_error: str | None = None
    for idx, url in enumerate(attempts):
        try:
            if client is not None:
                resp = client.get(url, headers=headers, timeout=HTTP_TIMEOUT)
            else:
                with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True, headers=headers) as c:
                    resp = c.get(url)
        except Exception as exc:
            msg = f"{type(exc).__name__}: {exc}"[:240]
            first_error = first_error or msg
            if idx + 1 < len(attempts):
                continue
            return RdapIpResult(status=0, url=url, error=msg)
        final_url = str(resp.url)
        if resp.status_code == 404:
            return RdapIpResult(status=404, url=final_url, data=None, error="not found")
        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                first_error = first_error or "invalid JSON from RDAP"
                if idx + 1 < len(attempts):
                    continue
                return RdapIpResult(status=200, url=final_url, error="invalid JSON")
            if isinstance(data, dict):
                return RdapIpResult(status=200, url=final_url, data=data)
            first_error = first_error or "unexpected RDAP payload"
            if idx + 1 < len(attempts):
                continue
            return RdapIpResult(status=200, url=final_url, error="unexpected payload")
        first_error = first_error or f"HTTP {resp.status_code}"
    return RdapIpResult(status=0, url=attempts[-1], error=first_error or "request failed")


def _entity_fn(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
            return _safe_trunc(item[3], 200)
    return None


def _entity_country(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == "adr" and isinstance(item[3], list):
            parts = [p for p in item[3] if isinstance(p, str) and p.strip()]
            if parts:
                return _safe_trunc(parts[-1], 64)
    return None


def parse_rdap_ip(data: dict, ip: str) -> dict[str, Any]:
    """Normalize an RDAP IP network object (best effort; missing fields stay None)."""
    if not isinstance(data, dict):
        return {}
    entities = data.get("entities") if isinstance(data.get("entities"), list) else []
    org = None
    country = _safe_trunc(data.get("country"), 64)
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles") if isinstance(ent.get("roles"), list) else []
        fn = _entity_fn(ent)
        if fn and (org is None or "registrant" in roles):
            org = fn
            if country is None:
                country = _entity_country(ent)
            if "registrant" in roles:
                break
    cidrs: list[str] = []
    for item in data.get("cidr0_cidrs") or []:
        if not isinstance(item, dict):
            continue
        length = item.get("length")
        prefix = item.get("v4prefix") or item.get("v6prefix")
        if prefix and length is not None:
            cidrs.append(f"{prefix}/{length}")
    events: dict[str, str] = {}
    for ev in data.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") and ev.get("eventDate"):
            events[str(ev["eventAction"]).lower()] = str(ev["eventDate"])
    origin_asns: list[str] = []
    for key in ("arin_originas0_originautnums",):
        raw_list = data.get(key)
        if isinstance(raw_list, list):
            origin_asns.extend(str(x) for x in raw_list if str(x).isdigit())
    return {
        "ip": ip,
        "handle": _safe_trunc(data.get("handle"), 120),
        "network_name": _safe_trunc(data.get("name"), 200),
        "type": _safe_trunc(data.get("type"), 64),
        "start_address": _safe_trunc(data.get("startAddress"), 64),
        "end_address": _safe_trunc(data.get("endAddress"), 64),
        "country": country,
        "org": org,
        "cidrs": cidrs,
        "parent_handle": _safe_trunc(data.get("parentHandle"), 120),
        "events": events,
        "origin_asns": origin_asns,
    }


# --------------------------------------------------------------------------- Team Cymru
def cymru_whois(ip: str, *, host: str = CYMRU_HOST, port: int = CYMRU_PORT,
                timeout: float = CYMRU_TIMEOUT_S) -> str:
    """Raw bulk-mode Team Cymru whois answer for one IP."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(f" -v {ip}\r\n".encode("ascii"))
        chunks: list[bytes] = []
        total = 0
        while total < 65536:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
    return b"".join(chunks).decode("utf-8", "replace")


def parse_cymru(text: str, ip: str) -> dict[str, Any]:
    """Parse Team Cymru bulk/verbose output -> ASN / prefix / CC / registry / allocated / AS name."""
    out: dict[str, Any] = {"asn": None, "prefix": None, "country": None,
                           "registry": None, "allocated": None, "as_name": None}
    for line in (text or "").splitlines():
        if "|" not in line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        if not parts[0].replace(".", "").isdigit():  # header row ("AS | IP | ...")
            continue
        if parts[1] != ip:
            continue
        asn = parts[0] if parts[0].isdigit() else None
        if len(parts) >= 7:
            prefix, cc, registry, allocated = parts[2], parts[3], parts[4], parts[5]
            as_name = "|".join(parts[6:]).strip()
        else:
            prefix, cc, registry, allocated = None, None, None, None
            as_name = "|".join(parts[2:]).strip()

        def _na(v: str | None) -> str | None:
            if v is None:
                return None
            v = v.strip()
            return None if (not v or v.upper() == "NA") else v

        out.update(
            asn=asn,
            prefix=_safe_trunc(_na(prefix), 64),
            country=_safe_trunc(_na(cc), 64),
            registry=_safe_trunc(_na(registry), 32),
            allocated=_safe_trunc(_na(allocated), 40),
            as_name=_safe_trunc(_na(as_name), 200),
        )
        break
    return out


def lookup_cymru(ip: str) -> dict[str, Any]:
    """Team Cymru lookup with failure captured (never raises)."""
    base = {"asn": None, "prefix": None, "country": None, "registry": None,
            "allocated": None, "as_name": None}
    try:
        raw = cymru_whois(ip)
    except Exception as exc:
        return {**base, "ok": False, "raw": None, "error": f"{type(exc).__name__}: {exc}"[:200]}
    parsed = parse_cymru(raw, ip)
    ok = bool(parsed["asn"] or parsed["prefix"])
    return {**parsed, "ok": ok, "raw": raw[:4000],
            "error": None if ok else "no ASN mapping returned"}


# --------------------------------------------------------------------------- optional IPinfo
def ipinfo_lookup(ip: str, token: str, *, client: httpx.Client | None = None) -> dict[str, Any] | None:
    """Optional enrichment (only called when an IPinfo token is configured)."""
    token = (token or "").strip()
    if not token:
        return None
    try:
        url = IPINFO_URL.format(ip=ip)
        if client is not None:
            resp = client.get(url, params={"token": token}, timeout=HTTP_TIMEOUT,
                              headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        else:
            with httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True,
                              headers={"User-Agent": USER_AGENT, "Accept": "application/json"}) as c:
                resp = c.get(url, params={"token": token})
        if resp.status_code != 200:
            return None
        data = resp.json()
        if not isinstance(data, dict) or "error" in data:
            return None
        return {
            "city": _safe_trunc(data.get("city"), 96),
            "region": _safe_trunc(data.get("region"), 96),
            "country": _safe_trunc(data.get("country"), 64),
            "org": _safe_trunc(data.get("org"), 200),
            "hostname": _safe_trunc(data.get("hostname"), 253),
        }
    except Exception:
        return None


# --------------------------------------------------------------------------- heuristics
def cloud_provider_from(*texts: Any) -> str | None:
    """Heuristic cloud-provider indicator from AS/org/network names."""
    joined = " | ".join(str(t) for t in texts if t).lower()
    if not joined:
        return None
    for pattern, provider in CLOUD_PROVIDER_PATTERNS:
        if pattern in joined:
            return provider
    return None


def is_hosting_name(*texts: Any) -> bool:
    joined = " | ".join(str(t) for t in texts if t).lower()
    return any(k in joined for k in HOSTING_KEYWORDS)


# --------------------------------------------------------------------------- target IP selection
def collect_target_ips(ctx: ModuleContext) -> list[tuple[str, str]]:
    """Return ordered (ip, origin) pairs to analyze for this scan."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(ip: str, origin: str, *, require_global: bool = True) -> None:
        ip = ip.strip()
        if not ip or ip in seen:
            return
        if require_global and not is_analyzable_ip(ip):
            return
        seen.add(ip)
        pairs.append((ip, origin))

    target = ctx.target
    if target.kind in ("ipv4", "ipv6"):
        add(target.value, "target", require_global=False)
        return pairs

    for ip in resolve_domain_ips(target.value):
        add(ip, "dns")
    sub_rows = ctx.db.scalars(select(Subdomain).where(Subdomain.scan_id == ctx.scan_id)).all()
    for sd in sub_rows:
        for ip in sd.ip_addresses_json or []:
            add(str(ip), f"subdomain:{sd.hostname}")
            if len(pairs) >= MAX_IPS:
                break
        if len(pairs) >= MAX_IPS:
            break
    return pairs[:MAX_IPS]


# --------------------------------------------------------------------------- runner
def run(ctx: ModuleContext) -> ModuleResult:
    started = time.monotonic()
    pairs = collect_target_ips(ctx)
    if not pairs:
        ctx.log("No IP addresses available for intelligence (target did not resolve).")
        return ModuleResult(
            status="completed",
            summary="No IP addresses resolved for target; IP intelligence skipped",
            counts={"ips": 0, "asn": 0, "rdap": 0, "cloud_providers": 0, "hosting": 0,
                    "evidence": 0, "findings": 0},
            details={"ips": [], "providers": []},
        )

    token = str(ctx.settings.get("api.ipinfo_token") or "").strip()
    now = utcnow()
    seen_asn: set[tuple[str, str | None]] = set()
    providers: dict[str, int] = {}  # provider -> evidence id (first seen)
    summaries: list[dict[str, Any]] = []
    evidence_count = 0
    rdap_ok = 0
    asn_count = 0
    hosting_count = 0
    ip_errors: list[str] = []

    for ip, origin in pairs:
        try:
            ptr = reverse_ptr(ip)
        except Exception:  # pragma: no cover - reverse_ptr already swallows errors
            ptr = None
        cymru = lookup_cymru(ip)
        rdap = fetch_rdap_ip(ip)
        parsed = parse_rdap_ip(rdap.data or {}, ip) if rdap.data else {}
        ipinfo = ipinfo_lookup(ip, token) if token else None

        # ---- merge sources (Cymru for AS/prefix/CC, RDAP for registry/org)
        cymru_asn = cymru.get("asn")
        rdap_asn = (parsed.get("origin_asns") or [None])[0]
        asn = cymru_asn or rdap_asn
        asn_org = _safe_trunc(cymru.get("as_name") or parsed.get("org") or (ipinfo or {}).get("org"), 200)
        isp = _safe_trunc((ipinfo or {}).get("org") or cymru.get("as_name") or parsed.get("org"), 200)
        prefix = _safe_trunc((parsed.get("cidrs") or [None])[0] or cymru.get("prefix"), 64)
        country = _safe_trunc(cymru.get("country") or parsed.get("country") or (ipinfo or {}).get("country"), 64)
        region = (ipinfo or {}).get("region")
        city = (ipinfo or {}).get("city")
        provider = cloud_provider_from(asn_org, parsed.get("org"), parsed.get("network_name"), (ipinfo or {}).get("org"))
        hosting_named = is_hosting_name(asn_org, parsed.get("org"), parsed.get("network_name"))
        if provider:
            is_hosting: bool | None = True
        elif asn_org or parsed.get("org"):
            is_hosting = hosting_named
        else:
            is_hosting = None
        version = 6 if ":" in ip else 4

        raw_json = {
            "origin": origin,
            "rdap": {"status": rdap.status, "url": rdap.url, "parsed": parsed or None, "error": rdap.error},
            "cymru": {k: cymru.get(k) for k in ("asn", "prefix", "country", "registry", "allocated",
                                                 "as_name", "ok", "error")},
            "ipinfo": ipinfo,
        }
        ctx.db.add(IpAddress(
            scan_id=ctx.scan_id,
            ip=ip,
            version=version,
            is_global=is_analyzable_ip(ip),
            ptr=ptr,
            asn=asn,
            asn_org=asn_org,
            isp=isp,
            prefix=prefix,
            country=country,
            region=region,
            city=city,
            is_hosting=is_hosting,
            cloud_provider=provider,
            raw_json=raw_json,
            collected_at=now,
        ))

        # ---- evidence: RDAP raw payload (or error) per IP
        rdap_ev = ctx.record_evidence(
            "rdap_ip",
            {"ip": ip, "status": rdap.status, "url": rdap.url,
             "data": rdap.data if rdap.data is not None else None, "error": rdap.error},
            source=("RDAP (" + urlparse(rdap.url).netloc + ")") if rdap.url and urlparse(rdap.url).netloc else "RDAP",
            source_url=rdap.url or None,
            note=f"RDAP network lookup for {ip}: status={rdap.status}",
            collected_at=now,
        )
        evidence_count += 1
        cymru_ev = ctx.record_evidence(
            "cymru_lookup",
            {"ip": ip, "parsed": {k: cymru.get(k) for k in ("asn", "prefix", "country", "registry",
                                                              "allocated", "as_name")},
             "raw": cymru.get("raw"), "error": cymru.get("error")},
            source=f"Team Cymru whois ({CYMRU_HOST})",
            note=f"ASN/prefix lookup for {ip}: " + (f"AS{asn} {cymru.get('prefix')}" if asn else "no mapping"),
            collected_at=now,
        )
        evidence_count += 1
        if ipinfo is not None:
            ctx.record_evidence(
                "ipinfo_lookup", {"ip": ip, "data": ipinfo},
                source="IPinfo API (token configured)",
                note=f"Optional IPinfo enrichment for {ip}",
                collected_at=now,
            )
            evidence_count += 1

        if rdap.status == 200:
            rdap_ok += 1
        if rdap.error and rdap.status not in (200, 404):
            ip_errors.append(f"{ip}: RDAP {rdap.error}")
        if not cymru.get("ok") and cymru.get("error"):
            ip_errors.append(f"{ip}: Cymru {cymru.get('error')}")

        if asn:
            asn_count += 1
            key = (str(asn), prefix)
            if key not in seen_asn:
                seen_asn.add(key)
                ctx.db.add(AsnInformation(
                    scan_id=ctx.scan_id,
                    ip=ip,
                    asn=str(asn),
                    name=asn_org,
                    description=_safe_trunc(f"AS{asn} {asn_org or ''}".strip(), 300),
                    country=country,
                    registry_name=cymru.get("registry"),
                    prefix=prefix,
                    source="team-cymru" if cymru.get("ok") else "rdap",
                    raw_json={"cymru": {k: cymru.get(k) for k in ("prefix", "country", "registry",
                                                                   "allocated", "as_name")},
                              "rdap_url": rdap.url},
                    collected_at=now,
                ))
        if is_hosting:
            hosting_count += 1
        if provider:
            providers.setdefault(provider, rdap_ev if rdap_ev else cymru_ev)

        summaries.append({"ip": ip, "origin": origin, "ptr": ptr, "asn": asn, "asn_org": asn_org,
                          "prefix": prefix, "country": country, "cloud_provider": provider,
                          "is_hosting": is_hosting})

    findings = 0
    for provider, ev_id in providers.items():
        sample = next((s for s in summaries if s["cloud_provider"] == provider), None)
        ctx.add_finding(
            f"Cloud provider indicator: {provider}",
            description=(
                f"ASN/organization naming for {sample['ip'] if sample else 'a target address'} "
                f"({(sample or {}).get('asn_org') or 'unknown org'}) matches the {provider} indicator list. "
                "Heuristic inference from registry/ASN names - not proof of tenancy or ownership."
            ),
            severity="info", classification="informational", confidence="medium",
            category="hosting", evidence_id=ev_id,
        )
        findings += 1

    ctx.log(
        f"IP intelligence: ips={len(summaries)} asn={asn_count} rdap_ok={rdap_ok} "
        f"hosting={hosting_count} providers={sorted(providers)} evidence={evidence_count} "
        f"findings={findings} elapsed={time.monotonic() - started:.1f}s"
        + (f" errors={len(ip_errors)}" if ip_errors else "")
    )
    summary = (
        f"{len(summaries)} IP(s) analyzed; {asn_count} with ASN data; {rdap_ok} RDAP network record(s); "
        f"cloud/hosting indicators: {', '.join(sorted(providers)) if providers else 'none'}"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "ips": len(summaries),
            "asn": asn_count,
            "rdap": rdap_ok,
            "cloud_providers": len(providers),
            "hosting": hosting_count,
            "evidence": evidence_count,
            "findings": findings,
        },
        details={"ips": summaries, "providers": sorted(providers), "errors": ip_errors[:10]},
    )


register(SPEC, run)
