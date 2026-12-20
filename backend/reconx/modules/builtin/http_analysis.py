"""HTTP/HTTPS analysis - headers, redirects, security header observations (Phase 4).

Contact module (authorized active mode only): sends plain GET requests to the
target host and its in-scope resolved subdomains (max 12 hosts). All requests
go through `web_utils.probe_url`, which enforces public-address resolution,
in-scope redirects, raw-response caps and per-request timeouts.

Stored per host:
  * `evidence` kind `http_probe`  - full normalized probe (https + http responses,
    redirect chain, server, content type, title, security headers, cookies)
  * `evidence` kind `http_analysis` - summary list of every probed host
  * findings are `observation`/`informational` only: missing security headers are
    hardening observations, never classified as vulnerabilities.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from ...db.models import utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.http_analysis")

SPEC = ModuleSpec(
    name="http_analysis",
    title="HTTP/HTTPS analysis",
    description="HTTP status, HTTPS availability, HTTP→HTTPS redirects, response headers, security headers and cookie attributes.",
    activity="contact",
    phase=4,
    order=50,
    timeout_s=150,
)

# module-level seam so tests can replace the probe without touching web_utils
probe_host = web.probe_host

_PROBE_FIELDS = ("url", "final_url", "status", "error", "redirect_chain", "redirect_blocked",
                 "server", "content_type", "body_bytes", "title", "elapsed_ms")


def _compact_probe(p: dict[str, Any] | None) -> dict[str, Any]:
    p = p or {}
    out = {k: p.get(k) for k in _PROBE_FIELDS}
    out["headers"] = p.get("headers") or {}
    return out


def analyze_host(probe: dict[str, Any]) -> dict[str, Any]:
    """Normalize one `probe_host` result into the stored http_probe record."""
    https = _compact_probe(probe.get("https"))
    http = _compact_probe(probe.get("http"))
    security = probe.get("security")
    missing = list(security.get("missing") or []) if isinstance(security, dict) else []
    cookies = list(security.get("cookies") or []) if isinstance(security, dict) else []
    insecure_cookies = [c["name"] for c in cookies if not c.get("secure")]
    return {
        "host": probe.get("host"),
        "https": https,
        "http": http,
        "https_available": bool(probe.get("https_available")),
        "http_available": bool(probe.get("http_available")),
        "http_redirects_to_https": bool(probe.get("http_redirects_to_https")),
        "final_status": probe.get("final_status"),
        "uses_https": bool(probe.get("uses_https")),
        "server": probe.get("server"),
        "title": probe.get("title"),
        "security": security,
        "missing_security_headers": missing,
        "insecure_cookies": insecure_cookies,
    }


def host_summary(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "host": rec["host"],
        "https_available": rec["https_available"],
        "http_available": rec["http_available"],
        "http_redirects_to_https": rec["http_redirects_to_https"],
        "final_status": rec["final_status"],
        "server": rec["server"],
        "title": rec["title"],
        "missing_security_headers": rec["missing_security_headers"],
        "cookie_count": len(((rec.get("security") or {}).get("cookies") or [])),
        "insecure_cookie_names": rec["insecure_cookies"],
    }


def _missing_header_description(rec: dict[str, Any]) -> str:
    sec = rec.get("security") or {}
    present = sec.get("present") or []
    missing = rec.get("missing_security_headers") or []
    parts = [
        f"Observed on {'HTTPS' if rec['uses_https'] else 'HTTP'} response "
        f"(status {rec['final_status'] if rec['final_status'] is not None else 'n/a'}).",
        f"Present: {', '.join(present) if present else 'none'}.",
        f"Not present: {', '.join(missing) if missing else 'none'}.",
        "Missing headers are informational hardening observations, not confirmed vulnerabilities.",
    ]
    cookies = (sec.get("cookies") or [])
    if cookies:
        no_secure = [c["name"] for c in cookies if not c.get("secure")]
        no_httponly = [c["name"] for c in cookies if not c.get("httponly")]
        no_samesite = [c["name"] for c in cookies if not c.get("samesite")]
        parts.append(
            f"Cookies seen: {len(cookies)}"
            + (f"; without Secure: {', '.join(no_secure)}" if no_secure else "")
            + (f"; without HttpOnly: {', '.join(no_httponly)}" if no_httponly else "")
            + (f"; without SameSite: {', '.join(no_samesite)}" if no_samesite else "")
            + "."
        )
    return " ".join(parts)


def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("HTTP analysis requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for HTTP analysis")

    started = time.monotonic()
    hosts = web.collect_web_hosts(ctx)
    now = utcnow()
    records: list[dict[str, Any]] = []
    evidence_count = 0
    findings = 0
    https_hosts = 0
    redirect_hosts = 0
    missing_hosts = 0

    for host in hosts:
        try:
            raw = probe_host(host, target=ctx.target)
        except Exception as exc:  # probe must never crash the module
            log.warning("HTTP probe crashed for %s: %s", host, exc)
            raw = {"host": host, "https": {"error": f"{type(exc).__name__}: {exc}"},
                   "http": {"error": f"{type(exc).__name__}: {exc}"},
                   "https_available": False, "http_available": False,
                   "http_redirects_to_https": False, "final_status": None, "uses_https": False}
        rec = analyze_host(raw)
        records.append(rec)
        note = (f"{host}: https={'up' if rec['https_available'] else 'down'} "
                f"http={'up' if rec['http_available'] else 'down'} "
                f"status={rec['final_status']}")
        ev_id = ctx.record_evidence(
            "http_probe", rec,
            source="HTTP probe (httpx; TLS verify disabled for analysis)",
            source_url=rec["https"]["final_url"] if rec["https_available"] else rec["http"]["final_url"],
            note=note, collected_at=now,
        )
        evidence_count += 1

        if rec["https_available"]:
            https_hosts += 1
        if rec["http_redirects_to_https"]:
            redirect_hosts += 1
        if not rec["https_available"] and rec["http_available"]:
            ctx.add_finding(
                f"HTTPS not available on {host}",
                description=(
                    "The HTTPS probe failed while plain HTTP responded"
                    + (f" (HTTP status {rec['http']['status']})" if rec["http"].get("status") else "")
                    + ". Observed from a direct connection attempt; TLS configuration details are assessed by the TLS module."
                ),
                severity="info", classification="observation", confidence="high",
                category="http_tls", evidence_id=ev_id,
            )
            findings += 1
        if rec["https_available"] and rec["http_available"] and not rec["http_redirects_to_https"]:
            ctx.add_finding(
                f"HTTP does not redirect to HTTPS on {host}",
                description=(
                    "Both HTTP and HTTPS respond and the HTTP response is not a redirect to an https:// URL. "
                    "Observation only."
                ),
                severity="info", classification="observation", confidence="high",
                category="http_tls", evidence_id=ev_id,
            )
            findings += 1
        if rec["missing_security_headers"]:
            missing_hosts += 1
            ctx.add_finding(
                f"Security header observations for {host}",
                description=_missing_header_description(rec),
                severity="info", classification="observation", confidence="high",
                category="http_headers", evidence_id=ev_id,
            )
            findings += 1

    summary_rows = [host_summary(r) for r in records]
    summary_ev = ctx.record_evidence(
        "http_analysis",
        {"hosts": summary_rows, "https_available": https_hosts,
         "http_redirects_to_https": redirect_hosts,
         "hosts_with_missing_security_headers": missing_hosts},
        source="reconx.http_analysis",
        note=f"HTTP/HTTPS analysis summary for {len(records)} host(s)",
        collected_at=now,
    )
    evidence_count += 1

    ctx.log(
        f"HTTP analysis: hosts={len(records)} https={https_hosts} http_to_https={redirect_hosts} "
        f"missing_headers_hosts={missing_hosts} evidence={evidence_count} findings={findings} "
        f"elapsed={time.monotonic() - started:.1f}s"
    )
    summary = (
        f"{len(records)} host(s) probed; {https_hosts} serve HTTPS; "
        f"{redirect_hosts} redirect HTTP→HTTPS; {missing_hosts} with missing security headers"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "hosts": len(records),
            "https_hosts": https_hosts,
            "http_redirect_hosts": redirect_hosts,
            "missing_header_hosts": missing_hosts,
            "evidence": evidence_count,
            "findings": findings,
        },
        details={"hosts": summary_rows, "summary_evidence_id": summary_ev},
    )


register(SPEC, run)
