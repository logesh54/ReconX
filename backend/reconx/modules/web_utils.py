"""Shared helpers for web-facing modules (Phase 4+).

Safety model (SSRF / scope / rebinding):
  * only hosts derived from the scan target (domain / its discovered subdomains,
    or the IP target itself) are ever contacted
  * before any request the hostname is resolved with the system resolver and
    **every** returned address must be a public/analyzable address
    (private, loopback, link-local, CGNAT, multicast, metadata endpoints are
    refused)
  * redirects are inspected hop-by-hop and only followed when the destination
    host stays inside the target scope; out-of-scope or non-public redirects
    are recorded as `redirect_blocked` and never fetched
  * every request has an explicit timeout; response bodies are read capped and
    only a short snippet is kept for fingerprinting
"""

from __future__ import annotations

import logging
import re
import socket
import time
from typing import Any

import httpx
from sqlalchemy import select

from .. import __version__
from ..db.models import Subdomain

log = logging.getLogger("reconx.modules.web_utils")

DEFAULT_UA = f"ReconX/{__version__} (authorized reconnaissance; HTTP analysis)"
HTTP_TIMEOUT_S = 8.0
MAX_REDIRECTS = 3
MAX_PROBE_HOSTS = 12
BODY_SNIPPET_CHARS = 4000
MAX_BODY_BYTES = 65536

SECURITY_HEADER_KEYS: tuple[str, ...] = (
    "strict_transport_security",
    "content_security_policy",
    "x_frame_options",
    "x_content_type_options",
    "referrer_policy",
    "permissions_policy",
)
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


# --------------------------------------------------------------------------- scope / hosts
def host_in_scope(host: str, target) -> bool:
    """True when `host` belongs to the scan target (domain apex/subdomain or exact IP)."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    if target.kind in ("ipv4", "ipv6"):
        return host == target.value.lower()
    return host == target.value or host.endswith("." + target.value)


def collect_web_hosts(ctx, *, max_hosts: int = MAX_PROBE_HOSTS) -> list[str]:
    """Target host first, then resolved subdomains stored for this scan (non-wildcard first)."""
    target = ctx.target
    if target.kind in ("ipv4", "ipv6"):
        return [target.value]
    hosts: list[str] = [target.value]
    rows = ctx.db.scalars(select(Subdomain).where(Subdomain.scan_id == ctx.scan_id)).all()
    resolved = [r for r in rows if r.dns_status == "resolved"]
    resolved.sort(key=lambda r: (bool(r.is_wildcard), r.hostname))
    for row in resolved:
        if row.hostname not in hosts:
            hosts.append(row.hostname)
        if len(hosts) >= max_hosts:
            break
    return hosts[:max_hosts]


def safe_resolve_ips(host: str) -> tuple[list[str], str | None]:
    """Resolve a host and require every address to be public/analyzable.

    Returns (ips, error). An error means the host must NOT be contacted.
    """
    from .builtin.ip_intel import is_analyzable_ip

    host = (host or "").strip().lower()
    if not host or len(host) > 253 or any(ch in host for ch in "/ @?#'\""):
        return [], "invalid host"
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return [], f"DNS resolution failed: {exc}"[:160]
    except OSError as exc:
        return [], f"resolve error: {type(exc).__name__}: {exc}"[:160]
    ips = sorted({info[4][0] for info in infos if info and len(info) >= 5})
    if not ips:
        return [], "no addresses resolved"
    for ip in ips:
        if not is_analyzable_ip(ip):
            return [ip], f"blocked: {ip} is not a public routable address"
    return ips, None


# --------------------------------------------------------------------------- header / cookie parsing
def parse_cookies(set_cookie_values: list[str]) -> list[dict[str, Any]]:
    """Parse Set-Cookie strings into security-relevant attributes."""
    out: list[dict[str, Any]] = []
    for raw in set_cookie_values or []:
        parts = [p.strip() for p in str(raw).split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        attrs: dict[str, Any] = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                attrs[k.strip().lower()] = v.strip()
            elif p:
                attrs[p.strip().lower()] = True
        same_site = attrs.get("samesite")
        out.append({
            "name": name[:80],
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": same_site if isinstance(same_site, str) else None,
            "domain": attrs.get("domain") if isinstance(attrs.get("domain"), str) else None,
            "path": attrs.get("path") if isinstance(attrs.get("path"), str) else None,
        })
    return out


def extract_security(headers: dict[str, str], cookies: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Normalize the security-relevant response headers (presence + values)."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    values = {
        "strict_transport_security": h.get("strict-transport-security"),
        "content_security_policy": h.get("content-security-policy"),
        "x_frame_options": h.get("x-frame-options"),
        "x_content_type_options": h.get("x-content-type-options"),
        "referrer_policy": h.get("referrer-policy"),
        "permissions_policy": h.get("permissions-policy"),
    }
    return {
        "headers": values,
        "present": [k for k in SECURITY_HEADER_KEYS if values[k]],
        "missing": [k for k in SECURITY_HEADER_KEYS if not values[k]],
        "cookies": cookies or [],
    }


def summarize_headers(headers: dict[str, str], *, limit: int = 4000) -> dict[str, str]:
    """Keep response headers bounded (drop bulky/irrelevant ones)."""
    skip = {"set-cookie"}
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if k in skip:
            continue
        out[str(k)[:80]] = str(v)[:500]
    return out if len(str(out)) <= limit else dict(list(out.items())[:40])


# --------------------------------------------------------------------------- HTTP probing
def _new_client(timeout: float) -> httpx.Client:
    return httpx.Client(
        verify=False,  # certificate validity is analysed by tls_analysis, not here
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": DEFAULT_UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    )


def probe_url(url: str, *, target, client: httpx.Client | None = None,
              follow: bool = True, max_redirects: int = MAX_REDIRECTS,
              timeout: float = HTTP_TIMEOUT_S) -> dict[str, Any]:
    """GET one URL, following only in-scope redirects. Never raises."""
    result: dict[str, Any] = {
        "url": url, "final_url": url, "status": None, "error": None,
        "redirect_chain": [], "redirect_blocked": None, "headers": {},
        "set_cookies": [], "server": None, "content_type": None, "body_bytes": 0,
        "body_snippet": None, "title": None, "elapsed_ms": None,
    }
    started = time.monotonic()
    own = client is None
    cl = client or _new_client(timeout)
    req_headers = {"User-Agent": DEFAULT_UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
    current = url
    try:
        for hop in range(max(0, max_redirects) + 1):
            try:
                parsed = httpx.URL(current)
            except httpx.InvalidURL:
                result["error"] = "invalid URL"
                break
            host = parsed.host
            if not host or not host_in_scope(host, target):
                if hop == 0:
                    result["error"] = f"out-of-scope host: {host}"
                else:
                    result["redirect_blocked"] = f"redirect to out-of-scope host {host} not followed"
                    result["final_url"] = current
                break
            _ips, err = safe_resolve_ips(host)
            if err:
                if hop == 0:
                    result["error"] = err
                else:
                    result["redirect_blocked"] = f"redirect blocked: {err}"
                    result["final_url"] = current
                break
            try:
                resp = cl.get(current, headers=req_headers)
            except httpx.HTTPError as exc:
                result["error"] = f"{type(exc).__name__}: {exc}"[:200]
                break
            body = resp.content[:MAX_BODY_BYTES] if resp.content else b""
            headers = {str(k).lower(): str(v) for k, v in resp.headers.items()}
            try:
                raw_cookies = resp.headers.get_list("set-cookie")[:20]
            except Exception:  # pragma: no cover - defensive
                raw_cookies = []
            location = headers.get("location")
            result["redirect_chain"].append({"url": current, "status": resp.status_code, "location": location})
            if follow and resp.status_code in _REDIRECT_CODES and location:
                try:
                    nxt = str(resp.url.join(location))
                except httpx.InvalidURL:
                    nxt = ""
                if not nxt:
                    result.update(status=resp.status_code, headers=summarize_headers(headers),
                                  set_cookies=list(raw_cookies),
                                  server=headers.get("server"), content_type=headers.get("content-type"),
                                  body_bytes=len(body), final_url=current)
                    break
                nxt_host = httpx.URL(nxt).host
                if not host_in_scope(nxt_host, target):
                    result.update(status=resp.status_code, headers=summarize_headers(headers),
                                  set_cookies=list(raw_cookies),
                                  server=headers.get("server"), content_type=headers.get("content-type"),
                                  body_bytes=len(body), final_url=nxt,
                                  redirect_blocked=f"redirect to out-of-scope host {nxt_host} not followed")
                    break
                if hop >= max_redirects:
                    result.update(status=resp.status_code, headers=summarize_headers(headers),
                                  set_cookies=list(raw_cookies),
                                  server=headers.get("server"), content_type=headers.get("content-type"),
                                  body_bytes=len(body), final_url=nxt,
                                  redirect_blocked=f"max redirects ({max_redirects}) exceeded")
                    break
                current = nxt
                continue
            text = body.decode("utf-8", "replace")
            m = _TITLE_RE.search(text)
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else None
            result.update(
                status=resp.status_code,
                headers=summarize_headers(headers),
                set_cookies=list(raw_cookies),
                server=headers.get("server"),
                content_type=headers.get("content-type"),
                body_bytes=len(body),
                body_snippet=text[:BODY_SNIPPET_CHARS],
                title=title or None,
                final_url=current,
            )
            break
    finally:
        if own:
            cl.close()
        result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return result


def probe_host(host: str, *, target, client: httpx.Client | None = None) -> dict[str, Any]:
    """Probe https://host and http://host; derive HTTPS availability / redirect facts."""
    own = client is None
    cl = client or _new_client(HTTP_TIMEOUT_S)
    try:
        https = probe_url(f"https://{host}/", target=target, client=cl)
        http = probe_url(f"http://{host}/", target=target, client=cl)
    finally:
        if own:
            cl.close()

    first_http = http["redirect_chain"][0] if http["redirect_chain"] else None
    http_to_https = bool(
        first_http and first_http["status"] in _REDIRECT_CODES
        and isinstance(first_http.get("location"), str)
        and first_http["location"].strip().lower().startswith("https://")
    )
    final_status = None
    used_tls = False
    if https["status"] is not None and not https["error"]:
        final_status = https["status"]
        used_tls = True
    elif http["status"] is not None and not http["error"]:
        final_status = http["status"]

    primary = https if (https["status"] is not None and not https["error"]) else http
    security = None
    if primary is not None and primary.get("status") is not None:
        security = extract_security(primary.get("headers") or {},
                                    parse_cookies(primary.get("set_cookies") or []))
    return {
        "host": host,
        "https": {k: https[k] for k in ("url", "final_url", "status", "error", "redirect_chain",
                                         "redirect_blocked", "headers", "set_cookies", "server",
                                         "content_type", "body_bytes", "title", "elapsed_ms")},
        "http": {k: http[k] for k in ("url", "final_url", "status", "error", "redirect_chain",
                                       "redirect_blocked", "headers", "set_cookies", "server",
                                       "content_type", "body_bytes", "title", "elapsed_ms")},
        "https_available": https["status"] is not None and not https["error"],
        "http_available": http["status"] is not None and not http["error"],
        "http_redirects_to_https": http_to_https,
        "final_status": final_status,
        "uses_https": used_tls,
        "server": primary.get("server"),
        "title": primary.get("title") or (http.get("title") if not used_tls else None),
        "security": security,
    }


def set_cookie_list(resp: httpx.Response) -> list[str]:
    """Extract all Set-Cookie header values from an httpx response."""
    try:
        return list(resp.headers.get_list("set-cookie"))
    except Exception:  # pragma: no cover - defensive
        return []
