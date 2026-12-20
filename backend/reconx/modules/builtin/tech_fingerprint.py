"""Technology fingerprinting - WhatWeb + ProjectDiscovery httpx + built-in httpx rules (Phase 4).

Contact module (authorized active mode): fetches each in-scope host over HTTP(S)
through `web_utils.probe_url` (public-address + in-scope redirect enforcement).

Sources (each optional, merged & deduplicated per URL):
  * WhatWeb CLI (`--log-json=-`) when installed -> plugin string/version evidence,
    confidence `probable` (signature match)
  * ProjectDiscovery httpx (`-tech-detect -json`) when installed -> technology list,
    confidence `probable`
  * Built-in httpx rules on response headers / cookies / HTML: explicit headers
    (Server, X-Powered-By) and generator meta are `confirmed`; body/cookie
    patterns are `probable`

Every identified technology stores its source + raw evidence; versions are only
recorded when the source actually supplied one.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import time
from typing import Any

from ...db.models import Technology, utcnow
from ...core import tools as tools_mod
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.tech_fingerprint")

SPEC = ModuleSpec(
    name="tech_fingerprint",
    title="Technology fingerprinting",
    description="Web server, framework, CMS, language and library identification from WhatWeb, httpx and response evidence.",
    activity="contact",
    phase=4,
    order=60,
    timeout_s=180,
)

MAX_TOOL_URLS = 5
WHATWEB_TIMEOUT_S = 35.0
HTTPX_CLI_TIMEOUT_S = 25.0

CONFIDENCE_RANK = {"confirmed": 2, "probable": 1, "not_detected": 0}

# --------------------------------------------------------------------------- taxonomy
_SERVER_TOKENS = {
    "apache": "Apache HTTP Server", "nginx": "Nginx", "iis": "Microsoft IIS",
    "microsoft-iis": "Microsoft IIS", "litespeed": "LiteSpeed", "openresty": "OpenResty",
    "caddy": "Caddy", "lighttpd": "Lighttpd", "tomcat": "Apache Tomcat",
    "jetty": "Eclipse Jetty", "gunicorn": "Gunicorn", "werkzeug": "Werkzeug",
    "envoy": "Envoy", "cloudflare": "Cloudflare", "gws": "Google Web Server",
}
_CMS_TOKENS = {"wordpress", "drupal", "joomla", "magento", "shopify", "ghost", "typo3",
               "concrete5", "modx", "wix", "hugo", "prestashop", "opencart"}
_LANG_TOKENS = {"php", "asp.net", "java", "python", "node.js", "ruby", "perl", "go"}
_FRAMEWORK_TOKENS = {"laravel", "django", "flask", "rails", "ruby on rails", "spring",
                     "express", "next.js", "nuxt.js", "react", "angular", "angularjs",
                     "vue.js", "jquery", "bootstrap", "symfony", "codeigniter", "asp.net mvc"}
_ANALYTICS_TOKENS = {"google analytics", "google adsense", "matomo", "hotjar", "plausible",
                     "mixpanel", "segment", "facebook pixel"}
_CDN_TOKENS = {"cloudflare", "amazon cloudfront", "cloudfront", "akamai", "fastly",
               "azure front door", "sucuri", "cloud cdn", "github pages", "vercel", "netlify"}

_WHATWEB_SKIP = {"title", "ip", "country", "allow", "script", "html5", "uncommonheaders",
                 "meta-refresh-redirect", "redirectlocation", "email", "cookies",
                 "open-graph-protocol", "strict-transport-security", "content-security-policy",
                 "x-frame-options", "x-content-type-options", "referrer-policy"}


def categorize(name: str) -> str:
    n = (name or "").strip().lower()
    if n in _CDN_TOKENS or any(t in n for t in ("cloudflare", "cloudfront", "akamai", "fastly", "cdn",
                                                 "sucuri", "vercel", "netlify", "imperva", "keycdn")):
        return "CDN / Reverse proxy"
    if n in _SERVER_TOKENS or n in ("nginx", "apache", "iis") or "server" in n or "iis" in n.split():
        return "Web server"
    if n in _CMS_TOKENS:
        return "CMS"
    if n in _ANALYTICS_TOKENS or "analytics" in n:
        return "Analytics"
    if n in _LANG_TOKENS:
        return "Programming language"
    if n in _FRAMEWORK_TOKENS:
        return "Framework / Library"
    return "Other"


def _clean_server(server: str | None) -> str | None:
    if not server:
        return None
    s = server.strip()
    return s[:120] if s else None


# --------------------------------------------------------------------------- built-in httpx rules
def fingerprint_from_http(headers: dict[str, str], body: str | None = None,
                          set_cookies: list[str] | None = None,
                          url: str | None = None) -> list[dict[str, Any]]:
    """Rule-based fingerprinting from response headers, cookies and HTML body."""
    out: list[dict[str, Any]] = []
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body_l = (body or "")[:60000].lower()
    cookies_raw = " ".join(set_cookies or []).lower()

    def add(name: str, category: str, *, version: str | None = None,
            confidence: str = "probable", evidence: dict | None = None,
            source: str = "httpx") -> None:
        out.append({"name": name, "category": category, "version": version,
                    "confidence": confidence, "source": source,
                    "evidence": evidence or {}})

    # ---- Server header
    server = h.get("server")
    if server:
        sl = server.lower()
        m = re.search(r"nginx/?\s*([\d.]+)?", sl)
        if m:
            add("Nginx", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "apache" in sl:
            m = re.search(r"apache/?\s*([\d.]+)?", sl)
            add("Apache HTTP Server", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "microsoft-iis" in sl or re.search(r"\biis\b", sl):
            m = re.search(r"iis/([\d.]+)", sl)
            add("Microsoft IIS", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "litespeed" in sl:
            m = re.search(r"litespeed/?\s*([\d.]+)?", sl)
            add("LiteSpeed", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "openresty" in sl:
            m = re.search(r"openresty/?\s*([\d.]+)?", sl)
            add("OpenResty", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "caddy" in sl:
            add("Caddy", "Web server", confidence="confirmed", evidence={"header": "server", "value": server})
        elif "cloudflare" in sl:
            add("Cloudflare", "CDN / Reverse proxy", confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "gws" in sl or "google" in sl:
            add("Google Web Server", "Web server", confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "envoy" in sl:
            add("Envoy", "CDN / Reverse proxy", confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "lighttpd" in sl:
            m = re.search(r"lighttpd/([\d.]+)", sl)
            add("Lighttpd", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})
        elif "tomcat" in sl:
            m = re.search(r"tomcat/([\d.]+)", sl)
            add("Apache Tomcat", "Web server", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "server", "value": server})

    # ---- X-Powered-By
    xpb = h.get("x-powered-by")
    if xpb:
        xl = xpb.lower()
        m = re.search(r"php/?\s*([\d.]+)?", xl)
        if m:
            add("PHP", "Programming language", version=m.group(1) or None, confidence="confirmed",
                evidence={"header": "x-powered-by", "value": xpb})
        if "asp.net" in xl:
            add("ASP.NET", "Framework / Library", confidence="confirmed",
                evidence={"header": "x-powered-by", "value": xpb})
        if "express" in xl:
            add("Express", "Framework / Library", confidence="confirmed",
                evidence={"header": "x-powered-by", "value": xpb})
        if "next.js" in xl:
            add("Next.js", "Framework / Library", confidence="confirmed",
                evidence={"header": "x-powered-by", "value": xpb})

    # ---- dedicated CDN / proxy response headers
    header_rules: tuple[tuple[tuple[str, ...], str, str], ...] = (
        (("cf-ray", "cf-cache-status"), "Cloudflare", "CDN / Reverse proxy"),
        (("x-amz-cf-id", "x-amz-cf-pop"), "Amazon CloudFront", "CDN / Reverse proxy"),
        (("x-akamai-transformed", "akamai-grn", "x-akamai-request-id"), "Akamai", "CDN / Reverse proxy"),
        (("x-fastly-request-id", "fastly-debug-digest"), "Fastly", "CDN / Reverse proxy"),
        (("x-azure-ref", "x-fd-healthprobe"), "Azure Front Door", "CDN / Reverse proxy"),
        (("x-vercel-id", "x-vercel-cache"), "Vercel", "CDN / Reverse proxy"),
        (("x-nf-request-id",), "Netlify", "CDN / Reverse proxy"),
        (("x-github-request-id",), "GitHub Pages", "CDN / Reverse proxy"),
        (("x-sucuri-id",), "Sucuri", "CDN / Reverse proxy"),
        (("x-iinfo",), "Imperva", "CDN / Reverse proxy"),
        (("x-drupal-cache", "x-drupal-dynamic-cache"), "Drupal", "CMS"),
        (("x-shopify-stage", "x-shopid"), "Shopify", "CMS"),
        (("x-generator",), "Generator header", "Other"),
    )
    for keys, name, cat in header_rules:
        hit = next((k for k in keys if k in h), None)
        if hit:
            if name == "Generator header":
                continue
            add(name, cat, confidence="confirmed" if cat != "Other" else "probable",
                evidence={"header": hit, "value": h[hit][:120]})

    # ---- cookies
    cookie_rules: tuple[tuple[str, str, str, str], ...] = (
        ("phpsessid", "PHP", "Programming language", "probable"),
        ("jsessionid", "Java", "Programming language", "probable"),
        ("asp.net_sessionid", "ASP.NET", "Framework / Library", "probable"),
        ("csrftoken", "Django", "Framework / Library", "probable"),
        ("laravel_session", "Laravel", "Framework / Library", "probable"),
        ("xsrf-token", "Laravel", "Framework / Library", "probable"),
        ("wp-settings", "WordPress", "CMS", "probable"),
        ("wordpress_", "WordPress", "CMS", "probable"),
        ("_rails", "Ruby on Rails", "Framework / Library", "probable"),
        ("connect.sid", "Express", "Framework / Library", "probable"),
    )
    for needle, name, cat, conf in cookie_rules:
        if needle in cookies_raw:
            add(name, cat, confidence=conf, evidence={"cookie_pattern": needle})

    # ---- body patterns
    if body_l:
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body_l)
        if m:
            gen = m.group(1).strip()
            parts = gen.split()
            gname = parts[0]
            gver = parts[1] if len(parts) > 1 and re.match(r"^v?[\d.]+", parts[1]) else None
            mapped = {"wordpress": "WordPress", "drupal": "Drupal", "joomla": "Joomla",
                      "wix.com": "Wix", "ghost": "Ghost", "hugo": "Hugo", "shopify": "Shopify"}.get(gname.lower(), gname)
            add(mapped, categorize(mapped), version=gver, confidence="confirmed",
                evidence={"meta_generator": gen[:120]})

        body_rules: tuple[tuple[str, str, str], ...] = (
            ("wp-content/", "WordPress", "CMS"),
            ("wp-includes/", "WordPress", "CMS"),
            ("__next_data__", "Next.js", "Framework / Library"),
            ("ng-version=", "Angular", "Framework / Library"),
            ("data-reactroot", "React", "Framework / Library"),
            ("react-dom", "React", "Framework / Library"),
            ("data-v-", "Vue.js", "Framework / Library"),
            ("__vue__", "Vue.js", "Framework / Library"),
            ("vue.js", "Vue.js", "Framework / Library"),
            ("jquery", "jQuery", "Framework / Library"),
            ("bootstrap", "Bootstrap", "Framework / Library"),
            ("drupal.settings", "Drupal", "CMS"),
            ("sites/default/files", "Drupal", "CMS"),
            ("media/jui/", "Joomla", "CMS"),
            ("google-analytics.com", "Google Analytics", "Analytics"),
            ("googletagmanager.com", "Google Tag Manager", "Analytics"),
            ("matomo.js", "Matomo", "Analytics"),
            ("cdn.shopify.com", "Shopify", "CMS"),
        )
        for needle, name, cat in body_rules:
            if needle in body_l:
                version = None
                ev: dict[str, Any] = {"body_pattern": needle}
                if name == "jQuery":
                    vm = re.search(r"jquery[.-]?(\d+\.\d+(?:\.\d+)?)", body_l)
                    if vm:
                        version = vm.group(1)
                elif name == "Bootstrap":
                    vm = re.search(r"bootstrap[.-]?(\d+\.\d+(?:\.\d+)?)", body_l)
                    if vm:
                        version = vm.group(1)
                elif name == "Angular":
                    vm = re.search(r'ng-version="([\d.]+)"', body_l)
                    if vm:
                        version = vm.group(1)
                add(name, cat, version=version, confidence="probable", evidence=ev)
    return out


# --------------------------------------------------------------------------- external tools
def _tool_env() -> dict[str, str]:
    import os
    from pathlib import Path

    # Drop proxy variables so pinned tools cannot be routed through an env proxy; target access
    # goes through web_utils.pinned_proxy (scope + public-address enforcement).
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")}
    extra = str(Path.home() / "go" / "bin")
    if extra not in env.get("PATH", "").split(os.sep if os.sep == ":" else ":"):
        env["PATH"] = env.get("PATH", "") + ":" + extra
    return env


def _run_binary(argv: list[str], timeout_s: float) -> tuple[str, str, int | None, bool]:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=max(1.0, timeout_s),
                              env=_tool_env())
    except subprocess.TimeoutExpired as exc:
        def _t(v: Any) -> str:
            if v is None:
                return ""
            return v if isinstance(v, str) else v.decode("utf-8", "replace")
        return _t(exc.stdout), _t(exc.stderr), None, True
    except OSError as exc:
        return "", f"{type(exc).__name__}: {exc}", None, False
    return proc.stdout or "", proc.stderr or "", proc.returncode, False


def parse_whatweb_json(text: str) -> list[dict[str, Any]]:
    """Parse WhatWeb `--log-json=-` output into technology candidates."""
    out: list[dict[str, Any]] = []
    raw = (text or "").strip()
    if not raw:
        return out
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
    if not isinstance(data, list):
        return out
    for entry in data:
        if not isinstance(entry, dict):
            continue
        plugins = entry.get("plugins")
        if not isinstance(plugins, dict):
            continue
        for plugin, details in plugins.items():
            pname = str(plugin).strip()
            if pname.lower() in _WHATWEB_SKIP:
                continue
            details = details if isinstance(details, dict) else {}
            strings = [str(s) for s in details.get("string", []) if isinstance(s, (str, int, float))][:5]
            versions = [str(v) for v in details.get("version", []) if isinstance(v, (str, int, float))][:5]
            modules = [str(m) for m in details.get("module", []) if isinstance(m, (str, int, float))][:5]
            name = pname
            low = pname.lower()
            if low in ("httpserver", "server"):
                hint = " ".join(strings + modules).lower()
                matched = next((disp for tok, disp in _SERVER_TOKENS.items() if tok in hint), None)
                name = matched or "HTTP server"
                category = "CDN / Reverse proxy" if name == "Cloudflare" else "Web server"
            elif low in ("country",):
                continue
            else:
                category = categorize(name)
            out.append({
                "name": name[:120],
                "category": category,
                "version": versions[0][:64] if versions else None,
                "confidence": "probable",
                "source": "whatweb",
                "evidence": {"plugin": pname, "strings": strings, "versions": versions, "module": modules},
            })
    return out


def whatweb_scan(url: str, *, timeout_s: float = WHATWEB_TIMEOUT_S,
                  proxy_url: str | None = None) -> dict[str, Any]:
    """Run WhatWeb if installed. Returns dict(url, ok, candidates, error, raw_plugins).

    `proxy_url` should be the loopback scope-pinning proxy from web_utils.pinned_proxy:
    WhatWeb then resolves/connects through it and redirects stay in scope.
    """
    tool = tools_mod.find_tool("whatweb")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "whatweb", "url": url, "ok": False, "candidates": [], "error": "not installed",
                "raw": None}
    argv = [str(tool["path"]), "--color=never", "--log-json=-", "--quiet",
            "--follow-redirect=never"]
    if proxy_url:
        argv += ["--proxy", proxy_url.removeprefix("http://").rstrip("/")]
    argv.append(url)
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    cands = parse_whatweb_json(out)
    error = None
    if timed_out and not cands:
        error = f"timed out after {timeout_s:g}s"
    elif rc not in (0, None) and not cands:
        error = f"exit code {rc}: {err.strip()[:160]}" if err.strip() else f"exit code {rc}"
    raw: Any = None
    try:
        raw = json.loads(out[out.find("["):]) if "[" in out else None
    except ValueError:
        raw = None
    return {"tool": "whatweb", "url": url, "ok": bool(cands) or error is None,
            "candidates": cands, "error": error,
            "raw": raw[:2] if isinstance(raw, list) else None}


def parse_httpx_cli_json(text: str) -> dict[str, Any]:
    """Parse ProjectDiscovery httpx `-json` lines -> {tech:[...], webserver, status_code}."""
    tech: list[str] = []
    webserver = None
    status_code = None
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if isinstance(obj.get("tech"), list):
            for t in obj["tech"]:
                if isinstance(t, str) and t and t not in tech:
                    tech.append(t[:120])
        if isinstance(obj.get("webserver"), str) and obj["webserver"]:
            webserver = obj["webserver"][:120]
        if isinstance(obj.get("status_code"), int):
            status_code = obj["status_code"]
    return {"tech": tech, "webserver": webserver, "status_code": status_code}


def httpx_cli_scan(url: str, *, timeout_s: float = HTTPX_CLI_TIMEOUT_S,
                   proxy_url: str | None = None) -> dict[str, Any]:
    """Run ProjectDiscovery httpx (`-tech-detect`) if installed."""
    tool = tools_mod.find_tool("httpx")
    if not tool or not tool.get("available") or not tool.get("path"):
        return {"tool": "httpx", "url": url, "ok": False, "candidates": [], "error": "not installed", "raw": None}
    argv = [str(tool["path"]), "-u", url, "-json", "-tech-detect", "-silent", "-no-color",
            "-timeout", "10", "-retries", "0"]
    if proxy_url:
        argv += ["-http-proxy", proxy_url]
    out, err, rc, timed_out = _run_binary(argv, timeout_s)
    parsed = parse_httpx_cli_json(out)
    cands: list[dict[str, Any]] = []
    for t in parsed["tech"]:
        cands.append({"name": t, "category": categorize(t), "version": None, "confidence": "probable",
                      "source": "httpx-cli", "evidence": {"tech": t, "webserver": parsed["webserver"]}})
    if parsed["webserver"]:
        mapped = next((disp for tok, disp in _SERVER_TOKENS.items() if tok in parsed["webserver"].lower()),
                      parsed["webserver"])
        if not any(c["name"].lower() == mapped.lower() for c in cands):
            cands.append({"name": mapped[:120], "category": categorize(mapped), "version": None,
                          "confidence": "probable", "source": "httpx-cli",
                          "evidence": {"webserver": parsed["webserver"]}})
    error = None
    if timed_out and not cands:
        error = f"timed out after {timeout_s:g}s"
    elif rc not in (0, None) and not cands:
        error = f"exit code {rc}: {err.strip()[:160]}" if err.strip() else f"exit code {rc}"
    return {"tool": "httpx", "url": url, "ok": bool(cands) or error is None,
            "candidates": cands, "error": error, "raw": parsed if cands else None}


# --------------------------------------------------------------------------- merge & run
def merge_candidates(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate technology candidates by name (case-insensitive), best confidence wins."""
    merged: dict[str, dict[str, Any]] = {}
    for c in candidates:
        name = str(c.get("name") or "").strip()
        if not name:
            continue
        key = name.lower()
        cur = merged.get(key)
        if cur is None:
            merged[key] = {
                "name": name, "category": c.get("category") or categorize(name),
                "version": c.get("version"), "confidence": c.get("confidence", "probable"),
                "sources": [c.get("source", "unknown")],
                "evidence": [c.get("evidence") or {}],
            }
            continue
        if CONFIDENCE_RANK.get(c.get("confidence", ""), 0) > CONFIDENCE_RANK.get(cur["confidence"], 0):
            cur["confidence"] = c["confidence"]
            cur["name"] = name  # prefer the casing of the higher-confidence source
            if c.get("category"):
                cur["category"] = c["category"]
        if c.get("version") and not cur.get("version"):
            cur["version"] = c["version"]
        if c.get("category") == "CDN / Reverse proxy" or cur["category"] == "Other":
            if c.get("category") and c["category"] != "Other":
                cur["category"] = c["category"]
        src = c.get("source", "unknown")
        if src not in cur["sources"]:
            cur["sources"].append(src)
        ev = c.get("evidence") or {}
        if ev and len(cur["evidence"]) < 6:
            cur["evidence"].append(ev)
    order = {"confirmed": 0, "probable": 1}
    return sorted(merged.values(), key=lambda m: (order.get(m["confidence"], 2), m["name"].lower()))


def _primary_url(host: str, probe_map: dict[str, dict[str, Any]]) -> str:
    rec = probe_map.get(host)
    if rec:
        https = rec.get("https") or {}
        http = rec.get("http") or {}
        if rec.get("https_available") and https.get("final_url"):
            return str(https["final_url"])
        if rec.get("http_available") and http.get("final_url"):
            return str(http["final_url"])
    return f"https://{web.host_for_url(host)}/"


def _http_probe_map(db, scan_id: int) -> dict[str, dict[str, Any]]:
    from sqlalchemy import select
    from ...db.models import Evidence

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


# module-level seams for tests
def fetch_page(url: str, target) -> dict[str, Any]:
    return web.probe_url(url, target=target)


def run(ctx: ModuleContext) -> ModuleResult:
    if not ctx.authorized:
        ctx.log("Technology fingerprinting requires explicit authorization (active mode).", level="WARNING")
        return ModuleResult(status="skipped", summary="Authorization required for technology fingerprinting")

    started = time.monotonic()
    hosts = web.collect_web_hosts(ctx)
    probe_map = _http_probe_map(ctx.db, ctx.scan_id)
    now = utcnow()
    evidence_count = 0
    findings = 0
    total_rows = 0
    confirmed_total = 0
    probable_total = 0
    all_summary: list[dict[str, Any]] = []
    tool_errors: list[str] = []
    disclosed: list[tuple[str, str, str, str]] = []  # host, name, version, where

    for idx, host in enumerate(hosts):
        url = _primary_url(host, probe_map)
        page = fetch_page(url, ctx.target)
        page_ok = page.get("status") is not None and not page.get("error")
        candidates: list[dict[str, Any]] = []
        fetch_error = page.get("error") if not page_ok else None

        if page_ok:
            candidates.extend(fingerprint_from_http(
                page.get("headers") or {}, page.get("body_snippet"),
                page.get("set_cookies") or [], url,
            ))

        if idx < MAX_TOOL_URLS:
            with web.pinned_proxy(ctx.target) as _proxy:
                ww = whatweb_scan(url, proxy_url=_proxy)
            if ww.get("error") and ww["error"] != "not installed":
                tool_errors.append(f"whatweb {url}: {ww['error']}")
            if ww.get("error") != "not installed":
                ctx.record_evidence(
                    "whatweb_raw",
                    {"url": url, "tool": "whatweb", "ok": ww.get("ok"), "error": ww.get("error"),
                     "candidates": ww.get("candidates"), "raw_plugins": ww.get("raw")},
                    source="WhatWeb CLI",
                    note=f"WhatWeb scan for {url}" + (f" ({ww['error']})" if ww.get("error") else ""),
                    collected_at=now,
                )
                evidence_count += 1
                candidates.extend(ww.get("candidates") or [])

            with web.pinned_proxy(ctx.target) as _proxy:
                hx = httpx_cli_scan(url, proxy_url=_proxy)
            if hx.get("error") and hx["error"] != "not installed":
                tool_errors.append(f"httpx {url}: {hx['error']}")
            if hx.get("error") != "not installed":
                ctx.record_evidence(
                    "httpx_tech_raw",
                    {"url": url, "tool": "httpx", "ok": hx.get("ok"), "error": hx.get("error"),
                     "raw": hx.get("raw"), "candidates": hx.get("candidates")},
                    source="httpx CLI (-tech-detect)",
                    note=f"httpx tech-detect for {url}" + (f" ({hx['error']})" if hx.get("error") else ""),
                    collected_at=now,
                )
                evidence_count += 1
                candidates.extend(hx.get("candidates") or [])

        merged = merge_candidates(candidates)
        for tech in merged:
            ctx.db.add(Technology(
                scan_id=ctx.scan_id,
                url=url,
                name=str(tech["name"])[:120],
                category=str(tech.get("category") or categorize(tech["name"]))[:96],
                version=str(tech["version"])[:64] if tech.get("version") else None,
                confidence=tech["confidence"] if tech["confidence"] in ("confirmed", "probable") else "probable",
                evidence_json={"sources": tech["sources"], "evidence": tech["evidence"], "host": host,
                               "fetch_error": fetch_error},
                source="+".join(tech["sources"])[:64],
                collected_at=now,
            ))
            total_rows += 1
            if tech["confidence"] == "confirmed":
                confirmed_total += 1
            else:
                probable_total += 1
            if tech.get("version") and tech["confidence"] == "confirmed":
                if any("header" in (e or {}) for e in tech["evidence"]):
                    disclosed.append((host, tech["name"], str(tech["version"]), "response headers"))
        all_summary.append({
            "host": host, "url": url, "page_ok": page_ok, "fetch_error": fetch_error,
            "technologies": [{"name": t["name"], "category": t["category"], "version": t["version"],
                              "confidence": t["confidence"], "sources": t["sources"]} for t in merged],
        })
        if not page_ok and idx < MAX_TOOL_URLS and not candidates:
            continue

    summary_ev = ctx.record_evidence(
        "tech_summary",
        {"hosts": all_summary, "tool_errors": tool_errors,
         "technologies": total_rows, "confirmed": confirmed_total, "probable": probable_total},
        source="reconx.tech_fingerprint",
        note=f"Technology fingerprint summary: {total_rows} technology rows across {len(hosts)} host(s)",
        collected_at=now,
    )
    evidence_count += 1

    # informational finding: explicit version disclosure via headers
    by_host: dict[str, list[str]] = {}
    for host, name, version, _ in disclosed:
        by_host.setdefault(host, [])
        entry = f"{name} {version}"
        if entry not in by_host[host]:
            by_host[host].append(entry)
    for host, items in by_host.items():
        ctx.add_finding(
            f"Technology versions disclosed via response headers on {host}",
            description=(
                "Response headers reveal specific product versions: " + ", ".join(items) +
                ". Informational observation; vendors often consider banner versions low-risk hygiene items."
            ),
            severity="info", classification="informational", confidence="high",
            category="tech_disclosure", evidence_id=summary_ev,
        )
        findings += 1

    ctx.log(
        f"Technology fingerprinting: hosts={len(hosts)} rows={total_rows} confirmed={confirmed_total} "
        f"probable={probable_total} evidence={evidence_count} findings={findings} "
        + (f"tool_errors={len(tool_errors)} " if tool_errors else "")
        + f"elapsed={time.monotonic() - started:.1f}s"
    )
    summary = (f"{total_rows} technology(ies) identified across {len(hosts)} host(s) "
               f"({confirmed_total} confirmed, {probable_total} probable)")
    return ModuleResult(
        status="completed",
        summary=summary,
        counts={"hosts": len(hosts), "technologies": total_rows, "confirmed": confirmed_total,
                "probable": probable_total, "evidence": evidence_count, "findings": findings},
        details={"hosts": all_summary, "tool_errors": tool_errors[:10], "summary_evidence_id": summary_ev},
    )


register(SPEC, run)
