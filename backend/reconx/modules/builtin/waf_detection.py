"""WAF detection - wafw00f CLI + response-header heuristics (Phase 4).

Contact module (authorized active mode). Only the scan target host is tested;
discovered subdomains are not included. The module runs `wafw00f` when
installed (`--no-colors -o - -f json <url>`) and cross-checks provider-specific
response headers from the same scan's HTTP evidence.

Confidence model:
  * `confirmed` - wafw00f reported the firewall, or a provider-specific response
    header (cf-ray, x-amzn-waf-action, x-sucuri-id, ...) was observed
  * `probable`  - only a weaker header heuristic matched
  * `not_detected` row stored for every URL with no signal

WAF identification is signature-based and is kept separate from CDN detection.
"""

from __future__ import annotations

import json
import logging
import subprocess
import time
from typing import Any

from sqlalchemy import select

from ...core import tools as tools_mod
from ...db.models import Evidence, WafDetection, utcnow
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.waf_detection")

SPEC = ModuleSpec(
    name="waf_detection",
    title="WAF detection",
    description="Web application firewall fingerprinting of the scan target host via wafw00f and provider-specific response headers, with evidence and confidence.",
    activity="contact",
    phase=4,
    order=70,
    timeout_s=180,
)

WAFW00F_TIMEOUT_S = 75.0

# canonical provider -> lowercase keyword aliases (from wafw00f and headers)
PROVIDER_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Cloudflare", ("cloudflare",)),
    ("AWS WAF", ("aws waf", "amazon waf", "aws-waf", "awswaf")),
    ("Azure WAF", ("azure", "frontdoor waf")),
    ("Akamai", ("akamai", "kona")),
    ("Imperva", ("imperva", "incapsula")),
    ("Fastly", ("fastly",)),
    ("Sucuri", ("sucuri",)),
    ("F5 BIG-IP ASM", ("f5", "big-ip", "bigip", "nginx plus waf")),
    ("Fortinet FortiWeb", ("fortinet", "fortiweb")),
    ("Barracuda", ("barracuda",)),
    ("Wallarm", ("wallarm",)),
    ("ModSecurity", ("modsecurity", "comodo", "coraza")),
    ("StackPath", ("stackpath",)),
    ("DDoS-Guard", ("ddos-guard", "ddos guard")),
    ("Wordfence", ("wordfence",)),
    ("DenyAll", ("denyall",)),
    ("Radware", ("radware",)),
)

# provider-specific response headers (key presence) / server substrings
HEADER_SIGNALS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("Cloudflare", ("cf-ray", "cf-mitigated", "cf-waf-error"), ("cloudflare",)),
    ("AWS WAF", ("x-amzn-waf-action", "x-amzn-errortype"), ()),
    ("Sucuri", ("x-sucuri-id", "x-sucuri-cache", "x-sucuri-block"), ("sucuri",)),
    ("Imperva", ("x-iinfo", "x-cdn"), ("incapsula",)),
    ("Akamai", ("akamai-grn", "x-akamai-transformed", "x-akamai-request-id"), ("akamai",)),
    ("Azure WAF", ("x-azure-waf", "x-azure-ref-waf"), ()),
    ("F5 BIG-IP ASM", ("x-wa-info",), ()),
    ("Barracuda", ("x-barracuda",), ("barracuda",)),
    ("Fortinet FortiWeb", ("x-fw-",), ("fortiweb",)),
)


def normalize_provider(raw: str | None) -> str | None:
    if not raw:
        return None
    low = str(raw).strip().lower()
    if not low or low in ("none", "unknown", "generic"):
        return None
    for canonical, aliases in PROVIDER_ALIASES:
        if any(a in low for a in aliases):
            return canonical
    return str(raw).strip()[:120]


def parse_wafw00f_output(text: str) -> list[dict[str, Any]]:
    """Parse `wafw00f -o - -f json` stdout into [{'detected','firewall','manufacturer'}]."""
    raw = (text or "").strip()
    if not raw:
        return []
    data: Any = None
    try:
        data = json.loads(raw)
    except ValueError:
        start = raw.find("[")
        if start >= 0:
            try:
                data = json.loads(raw[start:])
            except ValueError:
                data = None
    entries: list[dict[str, Any]] = []
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            entries.append({
                "detected": bool(item.get("detected")),
                "firewall": (str(item["firewall"])[:120] if item.get("firewall") else None),
                "manufacturer": (str(item["manufacturer"])[:120] if item.get("manufacturer") else None),
                "url": item.get("url"),
            })
    return entries


def _run_binary(argv: list[str], timeout_s: float) -> tuple[str, str, int | None, bool]:
    import os
    from pathlib import Path

    # Drop env proxy variables: target access must go through web_utils.pinned_proxy only.
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    extra = str(Path.home() / "go" / "bin")
    if extra not in env.get("PATH", "").split(":"):
        env["PATH"] = env.get("PATH", "") + ":" + extra
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=max(1.0, timeout_s), env=env)
    except subprocess.TimeoutExpired as exc:
        def _t(v: Any) -> str:
            if v is None:
                return ""
            return v if isinstance(v, str) else v.decode("utf-8", "replace")
        return _t(exc.stdout), _t(exc.stderr), None, True
    except OSError as exc:
        return "", f"{type(exc).__name__}: {exc}", None, False
    return proc.stdout or "", proc.stderr or "", proc.returncode, False


def wafw00f_scan(url: str, *, timeout_s: float = WAFW00F_TIMEOUT_S,
                 proxy_url: str | None = None) -> dict[str, Any]:
    """Run wafw00f against one URL. Never raises; failures are reported in the result.

    `proxy_url` should come from web_utils.pinned_proxy (scope + public-address pinning,
    redirects disabled).
    """
    tool = tools_mod.find_tool("wafw00f")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "wafw00f", "url": url, "installed": False, "ok": False,
                "entries": [], "error": "not installed"}
    argv = [str(tool["path"]), "--no-colors", "-r", "-o", "-", "-f", "json"]
    if proxy_url:
        argv += ["-p", proxy_url]
    argv.append(url)
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    entries = parse_wafw00f_output(out)
    error = None
    if timed_out and not entries:
        error = f"timed out after {timeout_s:g}s"
    elif rc not in (0, None) and not entries:
        error = f"exit code {rc}: {err.strip()[:180]}" if err.strip() else f"exit code {rc}"
    elif not entries and rc == 0:
        error = None  # empty output = no WAF detected
    return {"tool": "wafw00f", "url": url, "installed": True, "ok": error is None,
            "entries": entries, "error": error}


def header_waf_signals(headers: dict[str, str] | None) -> list[dict[str, str]]:
    """Provider-specific header heuristics. Returns [{'provider','signal'}]."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    out: list[dict[str, str]] = []
    for provider, keys, server_tokens in HEADER_SIGNALS:
        for k in keys:
            hit = next((hk for hk in h if hk == k or (k.endswith("-") and hk.startswith(k))), None)
            if hit:
                if hit == "x-cdn":
                    # generic x-cdn header only counts for Imperva when its value says so
                    val = h[hit].lower()
                    if "imperva" not in val and "incapsula" not in val:
                        continue
                out.append({"provider": provider, "signal": f"header {hit}: {h[hit][:80]}"})
                break
        server = h.get("server", "").lower()
        if server and any(tok in server for tok in server_tokens):
            if not any(s["provider"] == provider for s in out):
                out.append({"provider": provider, "signal": f"server header: {h['server'][:80]}"})
    return out


def _http_probe_map(db, scan_id: int) -> dict[str, dict[str, Any]]:
    rows = db.scalars(
        select(Evidence).where(Evidence.scan_id == scan_id, Evidence.kind == "http_probe").order_by(Evidence.id)
    ).all()
    out: dict[str, dict[str, Any]] = {}
    for ev in rows:
        p = ev.payload_json if isinstance(ev.payload_json, dict) else {}
        host = p.get("host")
        if host and host not in out:
            out[str(host)] = p
    return out


def _url_for(host: str, probe_map: dict[str, dict[str, Any]]) -> str:
    rec = probe_map.get(host)
    if rec:
        https = rec.get("https") or {}
        http = rec.get("http") or {}
        if rec.get("https_available") and https.get("final_url"):
            return str(https["final_url"])
        if rec.get("http_available") and http.get("final_url"):
            return str(http["final_url"])
    return f"https://{web.host_for_url(host)}/"


def _headers_for(host: str, probe_map: dict[str, dict[str, Any]]) -> dict[str, str]:
    rec = probe_map.get(host) or {}
    if rec.get("https_available"):
        return dict((rec.get("https") or {}).get("headers") or {})
    if rec.get("http_available"):
        return dict((rec.get("http") or {}).get("headers") or {})
    return {}


def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("WAF detection requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for WAF detection")

    started = time.monotonic()
    probe_map = _http_probe_map(ctx.db, ctx.scan_id)
    # WAF results cover the scan target host only - never discovered subdomains.
    hosts = [ctx.target.value]
    now = utcnow()
    evidence_count = 0
    findings = 0
    rows_detected = 0
    urls_without = 0
    providers_seen: dict[str, int] = {}
    url_summaries: list[dict[str, Any]] = []
    wafw00f_installed = False

    for host in hosts:
        url = _url_for(host, probe_map)
        try:
            with web.pinned_proxy(ctx.target) as _proxy:
                ww = wafw00f_scan(url, proxy_url=_proxy)
        except Exception as exc:  # tool wrapper must never crash the module
            ww = {"tool": "wafw00f", "url": url, "installed": True, "ok": False,
                  "entries": [], "error": f"{type(exc).__name__}: {exc}"}
        if ww.get("installed"):
            wafw00f_installed = True
        headers = _headers_for(host, probe_map)
        signals = header_waf_signals(headers)

        candidates: dict[str, dict[str, Any]] = {}
        for entry in ww.get("entries") or []:
            if not entry.get("detected"):
                continue
            prov = normalize_provider(entry.get("firewall"))
            if not prov:
                continue
            c = candidates.setdefault(prov, {"provider": prov, "confidence": "confirmed",
                                             "methods": [], "wafw00f": [], "headers": []})
            c["methods"].append("wafw00f")
            c["wafw00f"].append({"firewall": entry.get("firewall"), "manufacturer": entry.get("manufacturer")})
        for sig in signals:
            prov = sig["provider"]
            c = candidates.setdefault(prov, {"provider": prov, "confidence": "probable",
                                             "methods": [], "wafw00f": [], "headers": []})
            if "header_heuristic" not in c["methods"]:
                c["methods"].append("header_heuristic")
            c["headers"].append(sig["signal"])
            if "wafw00f" in c["methods"]:
                c["confidence"] = "confirmed"

        ev_payload = {
            "url": url, "host": host,
            "wafw00f": {"installed": bool(ww.get("installed")), "ok": ww.get("ok"),
                        "entries": ww.get("entries") or [], "error": ww.get("error")},
            "header_signals": signals,
            "detections": [
                {"provider": c["provider"], "confidence": c["confidence"], "methods": c["methods"]}
                for c in candidates.values()
            ],
            "not_detected": not candidates,
        }
        ev_id = ctx.record_evidence(
            "waf_scan", ev_payload,
            source="WAF detection (wafw00f + header heuristics)",
            source_url=url,
            note=(f"WAF detection for {url}: "
                  + (", ".join(f"{c['provider']} ({c['confidence']})" for c in candidates.values())
                     if candidates else "no WAF detected")),
            collected_at=now,
        )
        evidence_count += 1

        if not candidates:
            urls_without += 1
            detection_method = None
            source = None
            if ww.get("installed"):
                detection_method, source = "wafw00f", "wafw00f"
            elif signals:
                detection_method, source = "header_heuristic", "header_heuristic"
            ctx.db.add(WafDetection(
                scan_id=ctx.scan_id, url=url, provider=None, detected=False,
                confidence="not_detected", detection_method=detection_method, source=source,
                evidence_json={"wafw00f": ev_payload["wafw00f"], "header_signals": signals},
                collected_at=now,
            ))
            url_summaries.append({"url": url, "host": host, "detections": [], "not_detected": True,
                                  "wafw00f": ev_payload["wafw00f"]})
            continue

        for c in candidates.values():
            methods = sorted(set(c["methods"]))
            ctx.db.add(WafDetection(
                scan_id=ctx.scan_id, url=url, provider=c["provider"], detected=True,
                confidence=c["confidence"],
                detection_method="+".join(methods),
                source="+".join(methods),
                evidence_json={"wafw00f": c["wafw00f"], "header_signals": c["headers"],
                               "url": url, "host": host},
                collected_at=now,
            ))
            rows_detected += 1
            providers_seen[c["provider"]] = providers_seen.get(c["provider"], 0) + 1
            ctx.add_finding(
                f"WAF detected: {c['provider']} ({host})",
                description=(
                    f"Signature-based WAF identification for {url}: {c['provider']} "
                    f"(methods: {', '.join(methods)}; confidence: {c['confidence']}). "
                    + ("wafw00f reported this firewall by signature. " if c["wafw00f"] else "")
                    + ("Response header indicator(s): " + "; ".join(c["headers"]) + ". " if c["headers"] else "")
                    + "Detection of a WAF does not prove effective protection or exclude bypasses; "
                      "WAF identification is distinct from CDN detection."
                ),
                severity="info",
                classification="informational" if c["confidence"] == "confirmed" else "observation",
                confidence="high" if c["confidence"] == "confirmed" else "medium",
                category="waf", evidence_id=ev_id,
            )
            findings += 1
        url_summaries.append({"url": url, "host": host,
                              "detections": [{"provider": c["provider"], "confidence": c["confidence"],
                                              "methods": sorted(set(c["methods"]))} for c in candidates.values()],
                              "not_detected": False, "wafw00f": ev_payload["wafw00f"]})

    if rows_detected:
        det_part = "; ".join(f"{p} ({n} URL{'s' if n != 1 else ''})" for p, n in sorted(providers_seen.items()))
        summary = f"{len(hosts)} URL(s) tested; WAF detected: {det_part}" + (
            f"; {urls_without} without detection" if urls_without else "")
    else:
        summary = f"{len(hosts)} URL(s) tested; no WAF detected"
        if not wafw00f_installed:
            summary += " (wafw00f unavailable; header heuristics only)"

    ctx.log(
        f"WAF detection: urls={len(hosts)} detected_rows={rows_detected} providers={sorted(providers_seen)} "
        f"without={urls_without} wafw00f={wafw00f_installed} evidence={evidence_count} findings={findings} "
        f"elapsed={time.monotonic() - started:.1f}s"
    )
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={"urls": len(hosts), "detections": rows_detected, "providers": len(providers_seen),
                "not_detected_urls": urls_without, "evidence": evidence_count, "findings": findings},
        details={"urls": url_summaries, "providers": sorted(providers_seen), "wafw00f_installed": wafw00f_installed},
    )


register(SPEC, run)
