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

import contextlib
import ipaddress
import logging
import re
import select as select_mod
import socket
import socketserver
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from .. import __version__
from ..core.validation import is_public_ip
from ..db.models import Subdomain

log = logging.getLogger("reconx.modules.web_utils")

DEFAULT_UA = f"ReconX/{__version__} (authorized reconnaissance; HTTP analysis)"
HTTP_TIMEOUT_S = 8.0
MAX_REDIRECTS = 3
MAX_PROBE_HOSTS = 12
MAX_PROBE_ADDRESSES = 3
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
    # Prefer IPv4 first; hosts with unreachable IPv6 still get a working v4
    # attempt, while IPv6 remains as a fallback when v4 is unavailable.
    ips = sorted({str(info[4][0]) for info in infos if info and len(info) >= 5},
                 key=lambda ip: (":" in ip, ip))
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


def dedupe_header_value(value: Any) -> str:
    """Collapse exact duplicated comma-joined response header values.

    Cloudflare and some reverse proxies emit identical copies of a header
    (for example two ``X-Frame-Options: SAMEORIGIN`` lines). httpx joins
    duplicates with a comma, which would make scalar policy checks fail even
    though the effective value is unchanged. Only exact repeated segments are
    removed; legitimately multi-valued headers are preserved.
    """
    text = str(value).strip()
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if len(parts) > 1 and len({p.lower() for p in parts}) == 1:
        return parts[0]
    return text


def summarize_headers(headers: dict[str, str], *, limit: int = 4000) -> dict[str, str]:
    """Keep response headers bounded (drop bulky/irrelevant ones)."""
    skip = {"set-cookie"}
    out: dict[str, str] = {}
    for k, v in (headers or {}).items():
        if k in skip:
            continue
        out[str(k)[:80]] = dedupe_header_value(str(v))[:500]
    return out if len(str(out)) <= limit else dict(list(out.items())[:40])


# --------------------------------------------------------------------------- HTTP probing
def host_for_url(host: str) -> str:
    """Bracket IPv6 literals when placing them into a URL authority."""
    h = (host or "").strip()
    if ":" in h and not h.startswith("["):
        return f"[{h}]"
    return h


def _host_header_for(parsed: httpx.URL) -> str:
    """Host header for a pinned request (original hostname + non-default port)."""
    host = parsed.host or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if parsed.scheme == "https" else 80
    if parsed.port is not None and parsed.port != default_port:
        host = f"{host}:{parsed.port}"
    return host


class ExternalFetchError(RuntimeError):
    """Raised when an external (non-target) API request would leave public unicast space."""


class ExternalResponse:
    """Bounded view of an httpx response with the logical (unpinned) final URL."""

    def __init__(self, response: httpx.Response, url: str):
        self._response = response
        self.url = url

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def headers(self):
        return self._response.headers

    @property
    def content(self) -> bytes:
        return self._response.content

    @property
    def text(self) -> str:
        return self._response.text

    def json(self):
        return self._response.json()


def _resolve_public_host(host: str) -> tuple[list[str], str | None]:
    """Resolve an external API host and require every address to be global unicast."""
    host = (host or "").strip().lower().rstrip(".")
    if not host or len(host) > 253 or any(ch in host for ch in " /@?#[]'\"\\"):
        return [], "invalid host"
    ips: list[str]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            return [], f"DNS resolution failed: {exc}"[:160]
        except OSError as exc:
            return [], f"resolve error: {type(exc).__name__}: {exc}"[:160]
        ips = sorted({str(info[4][0]) for info in infos if info and len(info) >= 5})
    else:
        ips = [host]
    if not ips:
        return [], "no addresses resolved"
    for ip in ips:
        if not is_public_ip(str(ip)):
            return [], f"blocked non-public address {ip}"
    return list(ips), None


def _new_client(timeout: float) -> httpx.Client:
    return httpx.Client(
        verify=False,  # certificate validity is analysed by tls_analysis, not here
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,  # never route pinned probes through env-configured proxies
        headers={"User-Agent": DEFAULT_UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"},
    )


def public_get(url: str, *, headers: dict[str, str] | None = None, timeout: float = 10.0,
               max_redirects: int = 3, transport: httpx.BaseTransport | None = None) -> ExternalResponse:
    """GET an external API URL, pinning every hop to a vetted public IP.

    Redirects are followed manually and only to resolved public unicast addresses
    (private, loopback, link-local, ULA, CGNAT and cloud metadata endpoints are
    refused, so a malicious registry/RDAP redirect cannot reach internal services).
    """
    own_client = httpx.Client(
        timeout=timeout, follow_redirects=False, trust_env=False,
        verify=True, transport=transport,
        headers={"User-Agent": DEFAULT_UA, "Accept": "application/json"},
    )
    try:
        current = str(httpx.URL(url))
        for hop in range(max_redirects + 1):
            parsed = httpx.URL(current)
            if parsed.scheme not in ("http", "https") or not parsed.host:
                raise ExternalFetchError(f"unsupported external URL: {current[:160]}")
            ips, err = _resolve_public_host(parsed.host)
            if err or not ips:
                raise ExternalFetchError(f"blocked external request to {parsed.host}: {err}")
            request_url = parsed.copy_with(host=ips[0])
            hop_headers = {**(headers or {}), "Host": _host_header_for(parsed)}
            extensions = {"sni_hostname": parsed.host} if parsed.scheme == "https" else None
            resp = own_client.get(request_url, headers=hop_headers, extensions=extensions)
            location = resp.headers.get("location")
            if resp.status_code in _REDIRECT_CODES and location:
                if hop >= max_redirects:
                    raise ExternalFetchError(f"too many redirects (max {max_redirects})")
                try:
                    nxt = parsed.join(location)
                except (httpx.InvalidURL, ValueError) as exc:
                    raise ExternalFetchError("invalid redirect location") from exc
                current = str(nxt)
                continue
            return ExternalResponse(resp, current)
        raise ExternalFetchError(f"too many redirects (max {max_redirects})")
    finally:
        own_client.close()


def probe_url(url: str, *, target, client: httpx.Client | None = None,
              follow: bool = True, max_redirects: int = MAX_REDIRECTS,
              timeout: float = HTTP_TIMEOUT_S, max_body_bytes: int = MAX_BODY_BYTES,
              capture_body: int = 0) -> dict[str, Any]:
    """GET one URL, following only in-scope redirects. Never raises."""
    result: dict[str, Any] = {
        "url": url, "final_url": url, "status": None, "error": None,
        "redirect_chain": [], "redirect_blocked": None, "headers": {},
        "set_cookies": [], "server": None, "content_type": None, "body_bytes": 0,
        "body_snippet": None, "title": None, "elapsed_ms": None,
    }
    started = time.monotonic()
    deadline = started + timeout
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
            host = parsed.host or ""
            if parsed.scheme not in ("http", "https"):
                msg = f"unsupported URL scheme: {parsed.scheme or 'none'}"
                if hop == 0:
                    result["error"] = msg
                else:
                    result["redirect_blocked"] = msg
                    result["final_url"] = current
                break
            if not host or not host_in_scope(host, target):
                if hop == 0:
                    result["error"] = f"out-of-scope host: {host}"
                else:
                    result["redirect_blocked"] = f"redirect to out-of-scope host {host} not followed"
                    result["final_url"] = current
                break
            ips, err = safe_resolve_ips(host)
            if err or not ips:
                err = err or "no addresses resolved"
                if hop == 0:
                    result["error"] = err
                else:
                    result["redirect_blocked"] = f"redirect blocked: {err}"
                    result["final_url"] = current
                break
            # Connect to each vetted IP literal with Host header + SNI preserved.
            # httpx must not resolve the hostname again (prevents DNS-rebinding
            # TOCTOU / SSRF). Trying multiple vetted addresses (IPv4 preferred)
            # prevents a single unreachable CDN/edge address from turning a
            # reachable site into a false probe error. The overall timeout is
            # shared across addresses and redirect hops.
            hop_headers = {**req_headers, "Host": _host_header_for(parsed)}
            extensions = {"sni_hostname": host} if parsed.scheme == "https" else None
            resp = None
            last_error: str | None = None
            for ip in ips[:MAX_PROBE_ADDRESSES]:
                remaining = deadline - time.monotonic()
                if remaining <= 0.05:
                    last_error = last_error or "request timed out"
                    break
                request_url = parsed.copy_with(host=ip)
                try:
                    resp = cl.get(request_url, headers=hop_headers,
                                  extensions=extensions, timeout=remaining)
                    break
                except httpx.HTTPError as exc:
                    last_error = f"{type(exc).__name__}: {exc}"[:200]
                    continue
            if resp is None:
                result["error"] = last_error or "no address responded"
                break
            body_limit = max(0, min(int(max_body_bytes), 2_000_000))
            body = resp.content[:body_limit] if resp.content else b""
            # Preserve distinct response header values while collapsing exact
            # duplicate lines (common behind CDNs/reverse proxies).
            grouped: dict[str, list[str]] = {}
            for k, v in resp.headers.multi_items():
                key, val = str(k).lower(), str(v)
                bucket = grouped.setdefault(key, [])
                if val not in bucket:
                    bucket.append(val)
            headers = {k: ", ".join(v) for k, v in grouped.items()}
            try:
                raw_cookies = resp.headers.get_list("set-cookie")[:20]
            except Exception:  # pragma: no cover - defensive
                raw_cookies = []
            location = headers.get("location")
            result["redirect_chain"].append({"url": current, "status": resp.status_code, "location": location})
            if follow and resp.status_code in _REDIRECT_CODES and location:
                try:
                    nxt_url = parsed.join(location)
                    nxt = str(nxt_url)
                    nxt_host = nxt_url.host or ""
                except (httpx.InvalidURL, ValueError):
                    nxt, nxt_host = "", ""
                if not nxt:
                    result.update(status=resp.status_code, headers=summarize_headers(headers),
                                  set_cookies=list(raw_cookies),
                                  server=headers.get("server"), content_type=headers.get("content-type"),
                                  body_bytes=len(body), final_url=current)
                    break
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
            if capture_body > 0:
                result["body_text"] = text[:max(0, min(int(capture_body), 2_000_000))]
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
        https = probe_url(f"https://{host_for_url(host)}/", target=target, client=cl)
        http = probe_url(f"http://{host_for_url(host)}/", target=target, client=cl)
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


# --------------------------------------------------------------------------- local scope-pinning proxy
# External CLI tools (whatweb, wafw00f, ProjectDiscovery httpx) resolve hostnames themselves and can
# follow redirects. They are pointed at this short-lived loopback proxy instead of at the target:
# every CONNECT / absolute-HTTP request is scope-checked and resolved here, and the upstream socket
# is opened to the vetted IP literal only (no second DNS lookup, so DNS rebinding fails).
_PROXY_HEADER_LIMIT = 65536
_PROXY_IDLE_S = 20.0


class _ProxyDenied(Exception):
    pass


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    authority = (authority or "").strip()
    if not authority:
        raise ValueError("empty authority")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 authority")
        host = authority[1:end]
        rest = authority[end + 1:]
        if rest.startswith(":"):
            port = int(rest[1:])
        elif rest:
            raise ValueError("invalid IPv6 authority")
        else:
            port = default_port
    elif authority.count(":") == 1:
        host, port_text = authority.rsplit(":", 1)
        port = int(port_text)
    else:
        host, port = authority, default_port
    host = host.strip().lower().rstrip(".")
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid host or port")
    return host, port


def _recv_until(sock: socket.socket, marker: bytes, limit: int = _PROXY_HEADER_LIMIT) -> tuple[bytes, bytes]:
    buf = b""
    while marker not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            return buf, b""
        buf += chunk
        if len(buf) > limit:
            raise ValueError("header too large")
    head, rest = buf.split(marker, 1)
    return head, rest


def _proxy_authorize(authority_host: str, port: int, target: Any) -> tuple[str, str, int]:
    host = (authority_host or "").strip().lower().rstrip(".")
    if not host or not host_in_scope(host, target):
        raise _ProxyDenied(f"out-of-scope host: {host}")
    ips, err = safe_resolve_ips(host)
    if err or not ips:
        raise _ProxyDenied(err or "no addresses resolved")
    return ips[0], host, port


class _ScopeProxyHandler(socketserver.BaseRequestHandler):
    def _send_error(self, code: int, message: str) -> None:
        reason = {400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 502: "Bad Gateway"}.get(code, "Error")
        body = (message or reason).encode("utf-8", "replace")[:300]
        self.request.sendall(
            f"HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n".encode("ascii") + body
        )

    def _relay(self, client: socket.socket, upstream: socket.socket, initial: bytes = b"") -> None:
        if initial:
            upstream.sendall(initial)
        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select_mod.select(sockets, [], [], _PROXY_IDLE_S)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(65536)
                    if not data:
                        return
                    (upstream if sock is client else client).sendall(data)
        finally:
            upstream.close()

    def _pipe_response(self, upstream: socket.socket, client: socket.socket) -> None:
        while True:
            readable, _, _ = select_mod.select([upstream], [], [], _PROXY_IDLE_S)
            if not readable:
                break
            data = upstream.recv(65536)
            if not data:
                break
            client.sendall(data)

    def handle(self) -> None:
        sock: socket.socket = self.request
        target = getattr(self.server, "target", None)
        if target is None:
            return
        sock.settimeout(_PROXY_IDLE_S)
        try:
            head, leftover = _recv_until(sock, b"\r\n\r\n")
        except Exception:
            return
        if not head:
            return
        lines = head.split(b"\r\n")
        try:
            method, request_target, version = lines[0].decode("latin-1").split(" ", 2)
        except ValueError:
            try:
                self._send_error(400, "Malformed proxy request")
            except Exception:
                pass
            return
        headers = lines[1:]
        try:
            if method.upper() == "CONNECT":
                host, port = _split_host_port(request_target, 443)
                ip, _host, port = _proxy_authorize(host, port, target)
                upstream = socket.create_connection((ip, port), timeout=_PROXY_IDLE_S)
                sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self._relay(sock, upstream, leftover)
                return
            if method.upper() in ("GET", "HEAD", "POST", "OPTIONS"):
                if not request_target.lower().startswith("http://"):
                    self._send_error(400, "Proxy accepts absolute http:// requests only")
                    return
                parsed = urlsplit(request_target)
                host = (parsed.hostname or "").strip().lower()
                try:
                    port = parsed.port or 80
                except ValueError:
                    raise _ProxyDenied("invalid port") from None
                ip, _host, port = _proxy_authorize(host, port, target)
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                out_headers: list[bytes] = []
                has_host = False
                content_length = 0
                for line in headers:
                    low = line.lower()
                    if low.startswith(b"proxy-") or low.startswith(b"connection:"):
                        continue
                    if low.startswith(b"host:"):
                        has_host = True
                    if low.startswith(b"content-length:"):
                        try:
                            content_length = max(0, int(line.split(b":", 1)[1].strip()))
                        except ValueError:
                            content_length = 0
                    out_headers.append(line)
                if not has_host:
                    host_text = f"[{host}]" if ":" in host else host
                    if port != 80:
                        host_text += f":{port}"
                    out_headers.insert(0, f"Host: {host_text}".encode("latin-1"))
                out_headers.append(b"Connection: close")
                raw_request = (f"{method} {path} {version}\r\n".encode("latin-1")
                               + b"\r\n".join(out_headers) + b"\r\n\r\n")
                body = b""
                if content_length > 0:
                    while len(leftover) < content_length:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        leftover += chunk
                    body = leftover[: min(content_length, 1_048_576)]
                upstream = socket.create_connection((ip, port), timeout=_PROXY_IDLE_S)
                try:
                    upstream.sendall(raw_request + body)
                    self._pipe_response(upstream, sock)
                finally:
                    upstream.close()
                return
            self._send_error(405, "Method not allowed")
        except _ProxyDenied as exc:
            try:
                self._send_error(403, str(exc))
            except Exception:
                pass
        except Exception:
            try:
                self._send_error(502, "Upstream connection failed")
            except Exception:
                pass


class _ScopeProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, target: Any):
        super().__init__(("127.0.0.1", 0), _ScopeProxyHandler)
        self.target = target


@contextlib.contextmanager
def pinned_proxy(target: Any):
    """Yield a loopback proxy URL that only reaches in-scope, public-resolved target hosts."""
    server = _ScopeProxyServer(target)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05},
                              name="reconx-scope-proxy", daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
