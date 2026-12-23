"""Security headers assessment module (Phase 8).

Contact module (authorized active mode only). Reuses `http_probe` evidence
collected by `http_analysis` in the same scan when present; otherwise it
performs live probes through `web_utils.probe_url` (HTTPS follows only
scope-checked, public-IP-pinned redirects; HTTP is requested without redirects
so plain-HTTP response headers are assessed separately from HTTPS). Safety
controls (DNS resolution, private/metadata address refusal, redirect scope,
timeouts, response-size caps) stay in `web_utils`.

Assesses nine browser security headers for every host and scheme:
  Content-Security-Policy, Strict-Transport-Security, X-Content-Type-Options,
  X-Frame-Options, Referrer-Policy, Permissions-Policy,
  Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy,
  Cross-Origin-Embedder-Policy.

Every row records presence, observed value, context-sensitive assessment,
severity, technical explanation, impact, remediation, limitations, hostname,
URL, evidence id and timestamps. Missing headers are hardening observations,
never automatic vulnerability claims. Probe failures produce explicit
`error` assessments instead of silently treating headers as absent.
"""

from __future__ import annotations

import logging
import re
import time
from typing import Any

from sqlalchemy import select

from ...db.models import Evidence, SecurityHeader, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.security_headers")

SPEC = ModuleSpec(
    name="security_headers",
    title="Security headers",
    description="Context-sensitive assessment of nine HTTP security headers on HTTPS and HTTP responses with evidence, observed values and remediation.",
    activity="contact",
    phase=8,
    order=55,
    timeout_s=180,
)

# Module-level seam: tests replace this without touching web_utils.
probe_url = web.probe_url

MAX_VALUE_CHARS = 500  # matches web_utils.summarize_headers
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
_REDIRECT_CODES = (301, 302, 303, 307, 308)
_ASSESSMENTS = ("correct", "weak", "missing", "not_assessed", "error")

HEADER_DEFS: tuple[dict[str, Any], ...] = (
    {
        "name": "content-security-policy",
        "label": "Content-Security-Policy",
        "missing_severity": "medium",
        "impact": "A missing or permissive Content-Security-Policy gives injected or untrusted content fewer browser-enforced restrictions, which can increase the impact of cross-site scripting or content-injection flaws.",
        "remediation": "Define a restrictive Content-Security-Policy appropriate to the application (for example default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self') and roll it out in report-only mode before enforcement.",
        "limitation": "CSP is highly application-specific; presence or a small set of keywords does not prove that script execution is fully constrained, and policy compatibility must be tested.",
    },
    {
        "name": "strict-transport-security",
        "label": "Strict-Transport-Security",
        "missing_severity": "medium",
        "impact": "Without HSTS, browsers may continue to use plain HTTP after the first visit, leaving users exposed to downgrade or SSL-stripping attacks.",
        "remediation": "Serve Strict-Transport-Security on HTTPS responses with max-age of at least 15552000 (commonly 31536000) and includeSubDomains once all subdomains support HTTPS.",
        "limitation": "HSTS is ignored by browsers over plain HTTP and cannot protect a first visit; includeSubDomains should only be enabled when every subdomain is HTTPS-ready.",
    },
    {
        "name": "x-content-type-options",
        "label": "X-Content-Type-Options",
        "missing_severity": "low",
        "impact": "Without nosniff, browsers may MIME-sniff some responses and interpret them as a different content type, which can enable content-type confusion attacks.",
        "remediation": "Send X-Content-Type-Options: nosniff on all responses and set accurate Content-Type headers.",
        "limitation": "This header only guides MIME-sniffing behavior; it does not validate the safety of response content.",
    },
    {
        "name": "x-frame-options",
        "label": "X-Frame-Options",
        "missing_severity": "low",
        "impact": "Without frame-embedding restrictions, the page may be embedded in third-party frames, increasing clickjacking exposure.",
        "remediation": "Send X-Frame-Options: DENY (or SAMEORIGIN if framing by the same origin is required); modern deployments should also use CSP frame-ancestors.",
        "limitation": "X-Frame-Options is superseded by CSP frame-ancestors in modern browsers; ALLOW-FROM is obsolete and inconsistently supported.",
    },
    {
        "name": "referrer-policy",
        "label": "Referrer-Policy",
        "missing_severity": "low",
        "impact": "Without a Referrer-Policy, URLs and query parameters may be sent to other origins in the Referer header, potentially exposing information.",
        "remediation": "Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer where feasible) according to the application's needs.",
        "limitation": "Referrer-Policy affects only the Referer header in supporting browsers; other browser or application behavior is out of scope.",
    },
    {
        "name": "permissions-policy",
        "label": "Permissions-Policy",
        "missing_severity": "low",
        "impact": "Without a Permissions-Policy, the page may allow sensitive browser features to be used by content where they are not required.",
        "remediation": "Send a Permissions-Policy that disables features the application does not need (for example camera=(), microphone=(), geolocation=()) and allow only required origins.",
        "limitation": "Permissions-Policy syntax and feature support vary by browser; absence is not by itself a vulnerability.",
    },
    {
        "name": "cross-origin-opener-policy",
        "label": "Cross-Origin-Opener-Policy",
        "missing_severity": "low",
        "impact": "Without Cross-Origin-Opener-Policy, a page opened from another origin may retain a window relationship that can enable cross-window attacks such as XS-Leaks.",
        "remediation": "Set Cross-Origin-Opener-Policy: same-origin when the application does not rely on cross-origin window interactions; otherwise choose a relaxing value deliberately.",
        "limitation": "COOP is meaningful for top-level documents and can affect OAuth or popup flows; assess it alongside application functionality.",
    },
    {
        "name": "cross-origin-resource-policy",
        "label": "Cross-Origin-Resource-Policy",
        "missing_severity": "low",
        "impact": "Without Cross-Origin-Resource-Policy, the resource can be loaded by other origins (subject to other browser rules), which may contribute to cross-origin data exposure.",
        "remediation": "Set Cross-Origin-Resource-Policy: same-origin or same-site where cross-origin loading is not required; use cross-origin only intentionally for public resources.",
        "limitation": "CORP applies to no-cors resource loads; CORS configuration and browser behavior determine actual exposure.",
    },
    {
        "name": "cross-origin-embedder-policy",
        "label": "Cross-Origin-Embedder-Policy",
        "missing_severity": "info",
        "impact": "Without Cross-Origin-Embedder-Policy, a page is not cross-origin isolated, so powerful features that require isolation (for example SharedArrayBuffer) may be unavailable; this does not itself expose data.",
        "remediation": "Set Cross-Origin-Embedder-Policy: require-corp (or credentialless where supported) only when cross-origin isolation is required and compatible resources are labelled.",
        "limitation": "COEP is context-dependent and can break third-party embeds; absence is not automatically a security weakness.",
    },
)
HEADER_BY_NAME = {d["name"]: d for d in HEADER_DEFS}

_SAFE_REFERRER_POLICIES = {
    "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
    "same-origin", "strict-origin", "strict-origin-when-cross-origin",
}
_COOP_VALUES = {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"}
_CORP_SAFE = {"same-origin", "same-site"}
_COEP_SAFE = {"require-corp", "credentialless"}
_CSP_DIRECTIVE_RE = re.compile(r"^[a-zA-Z0-9-]+$")


def _clip(value: str | None) -> str | None:
    if value is None:
        return None
    return str(value)[:MAX_VALUE_CHARS]


def _headers_lower(headers: Any) -> dict[str, str]:
    if not isinstance(headers, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in headers.items():
        if not isinstance(k, str) or v is None:
            continue
        key = k.strip().lower()
        if key and key not in out:
            out[key] = web.dedupe_header_value(str(v))
    return out


def _parse_csp(value: str | None) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in str(value or "").split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        name = tokens[0].strip().lower()
        if _CSP_DIRECTIVE_RE.match(name):
            directives[name] = [t.strip() for t in tokens[1:]]
    return directives


def _csp_frame_ancestors(headers: dict[str, str]) -> bool:
    directives = _parse_csp(headers.get("content-security-policy"))
    return "frame-ancestors" in directives


def _missing_result(defn: dict[str, Any], *, explanation: str | None = None,
                    severity: str | None = None, limitation: str | None = None) -> dict[str, Any]:
    lim = defn["limitation"]
    if limitation:
        lim = f"{lim} {limitation}"
    return {
        "assessment": "missing",
        "severity": severity or defn["missing_severity"],
        "explanation": explanation or (
            f"{defn['label']} is not present on this response. "
            "Missing headers are reported as hardening observations and are not automatically vulnerabilities."
        ),
        "limitation": lim,
    }


def _assess_csp(value: str, defn: dict[str, Any]) -> dict[str, Any]:
    directives = _parse_csp(value)
    script_sources = directives.get("script-src")
    if script_sources is None:
        script_sources = directives.get("default-src")
    script_sources = script_sources or []
    normalized = [str(s).strip().strip("'\"").lower() for s in script_sources]
    weak_reasons: list[str] = []
    if "unsafe-inline" in normalized:
        weak_reasons.append("allows 'unsafe-inline' in script/default sources")
    if "unsafe-eval" in normalized:
        weak_reasons.append("allows 'unsafe-eval' in script/default sources")
    if "*" in normalized:
        weak_reasons.append("uses a wildcard '*' source for scripts")
    if any(s in ("http:", "https:", "data:", "blob:") for s in normalized):
        weak_reasons.append("allows a broad scheme source for scripts")
    if not directives:
        weak_reasons.append("has no parsable directives")
    elif "default-src" not in directives and "script-src" not in directives:
        weak_reasons.append("does not define default-src or script-src")
    if weak_reasons:
        return {
            "assessment": "weak",
            "severity": "low",
            "explanation": f"Content-Security-Policy is present but {'; '.join(weak_reasons)}. This is a configuration observation, not proof of exploitability.",
            "limitation": defn["limitation"],
        }
    return {
        "assessment": "correct",
        "severity": "info",
        "explanation": "Content-Security-Policy is present and no obviously permissive script/default source keywords (unsafe-inline, unsafe-eval, wildcard or broad scheme) were detected.",
        "limitation": defn["limitation"],
    }


def _assess_hsts(value: str, defn: dict[str, Any]) -> dict[str, Any]:
    max_age: int | None = None
    for part in value.split(";"):
        token = part.strip()
        if "=" not in token:
            continue
        key, raw = token.split("=", 1)
        if key.strip().lower() == "max-age":
            raw = raw.strip().strip('"')
            if raw.isdigit():
                max_age = int(raw)
            break
    if max_age is None:
        return {
            "assessment": "weak",
            "severity": "low",
            "explanation": "Strict-Transport-Security is present but has no valid max-age directive, so browsers will not apply a defined HSTS lifetime.",
            "limitation": defn["limitation"],
        }
    if max_age <= 0:
        return {
            "assessment": "weak",
            "severity": "low",
            "explanation": "Strict-Transport-Security has max-age=0, which disables HSTS.",
            "limitation": defn["limitation"],
        }
    if max_age < 15552000:
        return {
            "assessment": "weak",
            "severity": "low",
            "explanation": f"Strict-Transport-Security has max-age={max_age}, below the recommended minimum of 15552000 seconds (180 days).",
            "limitation": defn["limitation"],
        }
    note = ""
    if "includesubdomains" not in value.lower():
        note = " includeSubDomains is not set; consider it only if all subdomains are HTTPS-ready."
    return {
        "assessment": "correct",
        "severity": "info",
        "explanation": f"Strict-Transport-Security is present with max-age={max_age} (at least 180 days).{note}",
        "limitation": defn["limitation"],
    }


def evaluate_header(name: str, value: str | None, scheme: str,
                    headers: dict[str, str] | None = None) -> dict[str, Any]:
    """Assess one security header for a scheme using the observed response headers.

    Returns assessment, severity, explanation, limitation and normalized
    presence/value fields. Never raises for malformed header values.
    """
    defn = HEADER_BY_NAME[name]
    raw = None if value is None else web.dedupe_header_value(str(value))
    if raw is not None:
        if name == "strict-transport-security":
            # Multiple HSTS lines are combined by httpx; browsers act on the
            # first policy, so keep/display that single effective policy.
            parts = [p.strip() for p in raw.split(",") if p.strip()]
            if parts:
                raw = parts[0]
        elif name == "permissions-policy":
            # Duplicate/reordered feature directives across proxy headers are
            # semantically one policy; keep the first occurrence of each feature.
            seen_features: set[str] = set()
            directives: list[str] = []
            for part in raw.split(","):
                token = part.strip()
                if not token:
                    continue
                feature = token.split("=", 1)[0].strip().lower()
                if feature and feature not in seen_features:
                    seen_features.add(feature)
                    directives.append(token)
            if directives:
                raw = ", ".join(directives)
    present = raw is not None and raw.strip() != ""
    observed = _clip(raw)
    if not present:
        if name == "strict-transport-security" and scheme == "http":
            return {
                "present": present,
                "observed_value": observed,
                "assessment": "not_assessed",
                "severity": "info",
                "explanation": "Strict-Transport-Security is ignored by browsers on plain HTTP responses; HSTS is assessed on the HTTPS response instead.",
                "limitation": defn["limitation"],
            }
        if name == "cross-origin-embedder-policy":
            res = _missing_result(
                defn,
                explanation="Cross-Origin-Embedder-Policy is not present. This header is only needed for cross-origin isolation features and is not required for every site.",
            )
        elif name == "x-frame-options" and _csp_frame_ancestors(headers or {}):
            res = _missing_result(
                defn,
                severity="info",
                explanation="X-Frame-Options is not present, but Content-Security-Policy includes frame-ancestors, which modern browsers honour for frame embedding. X-Frame-Options remains useful for older clients.",
                limitation="CSP frame-ancestors provides the modern control; confirm its source list matches the intended framing policy.",
            )
        else:
            res = _missing_result(defn)
        return {"present": present, "observed_value": observed, **res}

    if name == "strict-transport-security" and scheme == "http":
        return {
            "present": present,
            "observed_value": observed,
            "assessment": "not_assessed",
            "severity": "info",
            "explanation": "Strict-Transport-Security is ignored by browsers on plain HTTP responses, so the observed value is not assessed here; HSTS is assessed on the HTTPS response.",
            "limitation": defn["limitation"],
        }

    # Reverse proxies/CDNs can emit identical duplicate header lines; httpx
    # joins them with commas. Collapse exact duplicates before policy checks.
    text = web.dedupe_header_value(str(observed or ""))
    if name == "content-security-policy":
        res = _assess_csp(text, defn)
    elif name == "strict-transport-security":
        res = _assess_hsts(text, defn)
    elif name == "x-content-type-options":
        if text.strip().lower() == "nosniff":
            res = {"assessment": "correct", "severity": "info",
                   "explanation": "X-Content-Type-Options is set to nosniff, preventing MIME-type sniffing for this response.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "X-Content-Type-Options is present but is not the valid value 'nosniff', so the protection is not reliably applied.",
                   "limitation": defn["limitation"]}
    elif name == "x-frame-options":
        if text.strip().upper() in ("DENY", "SAMEORIGIN"):
            res = {"assessment": "correct", "severity": "info",
                   "explanation": f"X-Frame-Options is set to {text.strip().upper()}, restricting frame embedding for supporting browsers.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": f"X-Frame-Options is present with value {text.strip()!r}, which is not DENY or SAMEORIGIN; ALLOW-FROM is obsolete and unsupported in many browsers.",
                   "limitation": defn["limitation"]}
    elif name == "referrer-policy":
        tokens = [t.strip().lower() for t in text.split(",") if t.strip()]
        if tokens and all(t in _SAFE_REFERRER_POLICIES for t in tokens):
            res = {"assessment": "correct", "severity": "info",
                   "explanation": f"Referrer-Policy is present with a recognised restrictive policy ({', '.join(tokens)}).",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Referrer-Policy is present but its value is not a recognised restrictive policy (or includes an unsafe policy such as unsafe-url).",
                   "limitation": defn["limitation"]}
    elif name == "permissions-policy":
        weak = bool(re.search(r"(?:^|,)\s*[a-z][a-z0-9-]*\s*=\s*\*", text.strip().lower()))
        if text.strip() == "*" or weak:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Permissions-Policy is present but allows one or more features to all origins via the wildcard '*'.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "correct", "severity": "info",
                   "explanation": "Permissions-Policy is present and does not use a wildcard allowlist for a listed feature. Its specific features require manual review against the application.",
                   "limitation": defn["limitation"]}
    elif name == "cross-origin-opener-policy":
        val = text.strip().lower()
        if val in _COOP_VALUES:
            res = {"assessment": "correct", "severity": "info",
                   "explanation": f"Cross-Origin-Opener-Policy is set to {val}, defining an explicit browsing-context isolation policy.",
                   "limitation": defn["limitation"]}
        elif val == "unsafe-none":
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Opener-Policy is explicitly set to unsafe-none, which disables the isolation protection.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Opener-Policy is present with an unrecognised value, so browser behavior may be inconsistent.",
                   "limitation": defn["limitation"]}
    elif name == "cross-origin-resource-policy":
        val = text.strip().lower()
        if val in _CORP_SAFE:
            res = {"assessment": "correct", "severity": "info",
                   "explanation": f"Cross-Origin-Resource-Policy is set to {val}, limiting which origins may load this resource.",
                   "limitation": defn["limitation"]}
        elif val == "cross-origin":
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Resource-Policy is set to cross-origin, which explicitly permits any origin to load the resource without CORP isolation. Confirm this resource is intended to be public.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Resource-Policy is present with an unrecognised value, so browser enforcement may be inconsistent.",
                   "limitation": defn["limitation"]}
    else:  # cross-origin-embedder-policy
        val = text.strip().lower()
        if val in _COEP_SAFE:
            res = {"assessment": "correct", "severity": "info",
                   "explanation": f"Cross-Origin-Embedder-Policy is set to {val}, enabling cross-origin isolation requirements where supported.",
                   "limitation": defn["limitation"]}
        elif val == "unsafe-none":
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Embedder-Policy is explicitly set to unsafe-none, which does not enable cross-origin isolation. This may be intentional for pages that do not need isolation.",
                   "limitation": defn["limitation"]}
        else:
            res = {"assessment": "weak", "severity": "low",
                   "explanation": "Cross-Origin-Embedder-Policy is present with an unrecognised value, so cross-origin isolation may not be enabled as intended.",
                   "limitation": defn["limitation"]}
    return {"present": present, "observed_value": observed, **res}


def _normalize_side(raw: Any, scheme: str, host: str) -> dict[str, Any]:
    raw = raw if isinstance(raw, dict) else {}
    headers = _headers_lower(raw.get("headers"))
    return {
        "url": str(raw.get("url") or f"{scheme}://{web.host_for_url(host)}/")[:500],
        "final_url": str(raw.get("final_url"))[:500] if raw.get("final_url") else None,
        "status": raw.get("status") if isinstance(raw.get("status"), int) else raw.get("status"),
        "error": str(raw.get("error"))[:300] if raw.get("error") else None,
        "redirect_blocked": str(raw.get("redirect_blocked"))[:300] if raw.get("redirect_blocked") else None,
        "redirect_chain": raw.get("redirect_chain") if isinstance(raw.get("redirect_chain"), list) else [],
        "headers": headers,
    }


def _is_direct_http(side: dict[str, Any]) -> bool:
    """True when stored http headers belong to the initial plain-HTTP response."""
    chain = side.get("redirect_chain") or []
    if not chain:
        return not side.get("final_url") or side.get("final_url") == side.get("url")
    first = chain[0] if isinstance(chain[0], dict) else {}
    status = first.get("status")
    if status is None:
        status = side.get("status")
    return status not in _REDIRECT_CODES


def _stored_probes(ctx: ModuleContext) -> dict[str, tuple[Evidence, dict[str, Any]]]:
    out: dict[str, tuple[Evidence, dict[str, Any]]] = {}
    rows = ctx.db.scalars(
        select(Evidence)
        .where(Evidence.scan_id == ctx.scan_id, Evidence.kind == "http_probe")
        .order_by(Evidence.id)
    ).all()
    for ev in rows:
        payload = ev.payload_json if isinstance(ev.payload_json, dict) else None
        host = str((payload or {}).get("host") or "").strip().lower()
        if payload and host:
            out[host] = (ev, payload)
    return out


def _scheme_url(host: str, scheme: str) -> str:
    return f"{scheme}://{web.host_for_url(host)}/"


def _live_side(host: str, scheme: str, target) -> dict[str, Any]:
    try:
        raw = probe_url(_scheme_url(host, scheme), target=target, follow=(scheme == "https"))
    except Exception as exc:  # probes must never crash the module
        raw = {"url": _scheme_url(host, scheme), "error": f"{type(exc).__name__}: {exc}",
               "status": None, "headers": {}}
    return _normalize_side(raw, scheme, host)


def _error_rows(host: str, request_url: str, scheme: str, side: dict[str, Any]) -> list[dict[str, Any]]:
    err = side.get("error") or "no HTTP response received"
    out: list[dict[str, Any]] = []
    for defn in HEADER_DEFS:
        out.append({
            "hostname": host,

            "url": request_url,
            "scheme": scheme,
            "header_name": defn["name"],
            "header_label": defn["label"],
            "present": False,
            "observed_value": None,
            "assessment": "error",
            "severity": "info",
            "explanation": f"{defn['label']} could not be evaluated because the {scheme.upper()} response was unavailable: {err}",
            "impact": "The security header configuration of this response is unknown; no conclusion should be drawn from the error.",
            "remediation": f"Confirm the host is reachable over {scheme.upper()} and rerun an authorized scan; do not treat this error as a missing header.",
            "limitation": "Assessment error: absence of data is not evidence that the header is missing.",
        })
    return out


def _assess_side(host: str, scheme: str, side: dict[str, Any]) -> list[dict[str, Any]]:
    request_url = _scheme_url(host, scheme)
    if side.get("status") is None or side.get("error"):
        return _error_rows(host, request_url, scheme, side)
    headers = _headers_lower(side.get("headers"))
    rows: list[dict[str, Any]] = []
    for defn in HEADER_DEFS:
        raw = headers.get(defn["name"])
        evaluated = evaluate_header(defn["name"], raw, scheme, headers)
        row = {
            "hostname": host,
            "url": request_url,
            "scheme": scheme,
            "header_name": defn["name"],
            "header_label": defn["label"],
            "present": bool(evaluated["present"]),
            "observed_value": evaluated.get("observed_value"),
            "assessment": evaluated["assessment"],
            "severity": evaluated["severity"],
            "explanation": evaluated["explanation"],
            "impact": defn["impact"],
            "remediation": defn["remediation"],
            "limitation": evaluated.get("limitation") or defn["limitation"],
        }
        rows.append(row)
    return rows


def _severity_max(values: list[str]) -> str:
    return max(values, key=lambda s: _SEVERITY_RANK.get(s, 0)) if values else "info"


def _finding_description(host: str, scheme: str, rows: list[dict[str, Any]]) -> str:
    def names(assessment: str) -> list[str]:
        return [r["header_label"] for r in rows if r["assessment"] == assessment]

    missing = names("missing")
    weak = names("weak")
    correct = names("correct")
    not_assessed = names("not_assessed")
    errors = names("error")
    parts = [
        f"{scheme.upper()} response for {host} was assessed for {len(rows)} security headers.",
        f"Correctly configured ({len(correct)}): {', '.join(correct) if correct else 'none'}.",
        f"Weak configuration ({len(weak)}): {', '.join(weak) if weak else 'none'}.",
        f"Missing ({len(missing)}): {', '.join(missing) if missing else 'none'}.",
    ]
    if not_assessed:
        parts.append(f"Not assessed ({len(not_assessed)}): {', '.join(not_assessed)}.")
    if errors:
        parts.append(f"Assessment errors ({len(errors)}): {', '.join(errors)}.")
    parts.append("Missing or weak headers are context-sensitive hardening observations, not automatically vulnerabilities; review explanations, limitations and remediation before prioritising.")
    return " ".join(parts)


def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("Security headers assessment requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for security headers assessment")

    started = time.monotonic()
    hosts = web.collect_web_hosts(ctx)
    stored = _stored_probes(ctx)
    now = utcnow()
    all_rows: list[dict[str, Any]] = []
    url_summaries: list[dict[str, Any]] = []
    evidence_count = 0
    findings = 0
    seen_rows: set[tuple[str, str, str]] = set()
    seen_findings: set[str] = set()

    for host in hosts:
        stored_ev, stored_payload = stored.get(host.lower(), (None, {}))
        sides: dict[str, dict[str, Any]] = {}
        sources: dict[str, str] = {}
        target_ev_id = stored_ev.id if stored_ev is not None else "unknown"
        if stored_payload:
            raw_https = stored_payload.get("https")
            if isinstance(raw_https, dict):
                https_side = _normalize_side(raw_https, "https", host)
                # Reuse same-scan HTTP probe evidence only when it is a usable
                # response. A transient error stored by http_analysis must not
                # become a permanent security-headers error if a live retry
                # can reach the host.
                if https_side.get("status") is not None and not https_side.get("error"):
                    sides["https"] = https_side
                    sources["https"] = f"http_probe evidence #{target_ev_id}"
            raw_http = stored_payload.get("http")
            if isinstance(raw_http, dict):
                http_side = _normalize_side(raw_http, "http", host)
                if (http_side.get("status") is not None and not http_side.get("error")
                        and _is_direct_http(http_side)):
                    sides["http"] = http_side
                    sources["http"] = f"http_probe evidence #{target_ev_id}"
        if "https" not in sides:
            sides["https"] = _live_side(host, "https", ctx.target)
            sources["https"] = "live probe via web_utils.probe_url (pinned & scope-checked)"
        if "http" not in sides:
            # Plain HTTP is requested without following redirects so its own
            # response headers are assessed separately from HTTPS.
            sides["http"] = _live_side(host, "http", ctx.target)
            sources["http"] = "live probe via web_utils.probe_url (follow_redirects=False)"

        for scheme in ("https", "http"):
            side = sides[scheme]
            rows = _assess_side(host, scheme, side)
            # Deduplicate defensively within this run (DB unique constraint also guards).
            deduped: list[dict[str, Any]] = []
            for row in rows:
                key = (row["hostname"], row["scheme"], row["header_name"])
                if key in seen_rows:
                    continue
                seen_rows.add(key)
                deduped.append(row)
            if not deduped:
                continue
            counts_by_assessment = {a: sum(1 for r in deduped if r["assessment"] == a) for a in _ASSESSMENTS}
            request_url = _scheme_url(host, scheme)
            observed_headers = {
                r["header_name"]: r["observed_value"] for r in deduped
                if r["present"] and r["observed_value"] is not None
            }
            evidence_payload = {
                "host": host,
                "url": request_url,
                "scheme": scheme,
                "status": side.get("status"),
                "final_url": side.get("final_url"),
                "error": side.get("error"),
                "redirect_blocked": side.get("redirect_blocked"),
                "redirect_chain": side.get("redirect_chain") or [],
                "probe_source": sources[scheme],
                "observed_headers": observed_headers,
                "counts": counts_by_assessment,
                "items": [
                    {k: r[k] for k in ("header_name", "header_label", "present", "observed_value",
                                       "assessment", "severity")}
                    for r in deduped
                ],
                "note": "Only the nine assessed security header values are stored here; other response headers and cookies are excluded.",
            }
            ev_source = ("HTTP probe evidence (httpx; same scan)" if sources[scheme].startswith("http_probe")
                         else "HTTP probe (httpx; pinned & scope-checked)")
            ev_id = ctx.record_evidence(
                "security_headers_assessment", evidence_payload,
                source=ev_source, source_url=request_url,
                note=f"Security headers assessment for {request_url}: "
                     f"{counts_by_assessment['correct']} correct, {counts_by_assessment['weak']} weak, "
                     f"{counts_by_assessment['missing']} missing, {counts_by_assessment['not_assessed']} not assessed, "
                     f"{counts_by_assessment['error']} error(s)",
                collected_at=now,
            )
            evidence_count += 1
            for row in deduped:
                row["scan_id"] = ctx.scan_id
                row["evidence_id"] = ev_id
                row["source"] = "reconx.security_headers"
                row["collected_at"] = now
                all_rows.append(row)
                ctx.db.add(SecurityHeader(**row))

            url_summaries.append({
                "hostname": host, "url": request_url, "scheme": scheme,
                "status": side.get("status"), "final_url": side.get("final_url"),
                "counts": counts_by_assessment, "evidence_id": ev_id,
            })

            title_key = request_url
            if title_key in seen_findings:
                continue
            if counts_by_assessment["error"] == len(deduped):
                ctx.add_finding(
                    f"Security headers assessment error for {request_url}",
                    description=(
                        f"The {scheme.upper()} response for {host} could not be evaluated: "
                        f"{side.get('error') or 'no HTTP response'}. No header absence is inferred from this error."
                    ),
                    severity="info", classification="observation", confidence="high",
                    category="security_headers", evidence_id=ev_id,
                )
                findings += 1
                seen_findings.add(title_key)
            elif counts_by_assessment["missing"] or counts_by_assessment["weak"]:
                issue_rows = [r for r in deduped if r["assessment"] in ("missing", "weak")]
                ctx.add_finding(
                    f"Security headers assessment for {request_url}",
                    description=_finding_description(host, scheme, deduped),
                    severity=_severity_max([r["severity"] for r in issue_rows]),
                    classification="observation", confidence="high",
                    category="security_headers", evidence_id=ev_id,
                )
                findings += 1
                seen_findings.add(title_key)

    ctx.db.commit()
    counts = {a: sum(1 for r in all_rows if r["assessment"] == a) for a in _ASSESSMENTS}
    total_rows = len(all_rows)
    summary_payload = {
        "hosts": hosts,
        "urls": url_summaries,
        "headers": [d["name"] for d in HEADER_DEFS],
        "rows": total_rows,
        "counts": counts,
        "limitations": [
            "Assessment reflects response headers observed during this scan only; application behavior and browser support vary.",
            "Plain HTTP is requested without following redirects; HTTPS may follow in-scope, public-IP-pinned redirects.",
            "Missing headers are hardening observations, not automatically vulnerabilities.",
            "Header values are bounded to 500 characters by the shared HTTP probe.",
            "Probe failures are stored as assessment errors, never as missing headers.",
        ],
    }
    summary_ev = ctx.record_evidence(
        "security_headers", summary_payload, source="reconx.security_headers",
        note=f"Security headers assessment summary for {len(hosts)} host(s)",
        collected_at=now,
    )
    evidence_count += 1
    summary = (
        f"{len(hosts)} host(s) evaluated; {counts['correct']} correct, {counts['weak']} weak, "
        f"{counts['missing']} missing, {counts['not_assessed']} not assessed, "
        f"{counts['error']} error(s)"
    )
    ctx.log(
        f"Security headers: hosts={len(hosts)} rows={total_rows} correct={counts['correct']} "
        f"weak={counts['weak']} missing={counts['missing']} not_assessed={counts['not_assessed']} "
        f"errors={counts['error']} evidence={evidence_count} findings={findings} "
        f"elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={
            "hosts": len(hosts),
            "urls": len(url_summaries),
            "rows": total_rows,
            "correct": counts["correct"],
            "weak": counts["weak"],
            "missing": counts["missing"],
            "not_assessed": counts["not_assessed"],
            "errors": counts["error"],
            "evidence": evidence_count,
            "findings": findings,
        },
        details={
            "headers": [d["name"] for d in HEADER_DEFS],
            "urls": url_summaries,
            "counts_by_assessment": counts,
            "counts_by_severity": {s: sum(1 for r in all_rows if r["severity"] == s)
                                   for s in SEVERITY_ORDER},
            "summary_evidence_id": summary_ev,
        },
    )


register(SPEC, run)
