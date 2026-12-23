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

import html as html_lib
import json
import logging
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urljoin, urlparse

from ...db.models import Technology, utcnow
from ...core import tools as tools_mod
from ..base import ModuleContext, ModuleResult, ModuleSpec
from ..registry import register
from .. import web_utils as web

log = logging.getLogger("reconx.modules.tech_fingerprint")

SPEC = ModuleSpec(
    name="tech_fingerprint",
    title="Technology fingerprinting",
    description="Web server, framework, CMS, language and library identification from WhatWeb, httpx, HTML and JS/CSS asset evidence (modern SPA stack rules).",
    activity="contact",
    phase=4,
    order=60,
    timeout_s=180,
)

MAX_TOOL_URLS = 5
MAX_ASSET_HOSTS = 5
MAX_FETCH_ASSETS = 16
MAX_HTML_BYTES = 600_000
MAX_ASSET_BYTES = 1_200_000
ASSET_FETCH_TIMEOUT_S = 5.0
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

# Wappalyzer-style categories for detections added by the built-in rule engine.
_CATEGORY_OVERRIDES = {
    "posthog": "Analytics", "google analytics ga4": "Analytics",
    "cloudflare browser insights": "Analytics", "hotjar": "Analytics",
    "microsoft clarity": "Analytics", "mixpanel": "Analytics", "segment": "Analytics",
    "plausible": "Analytics", "matomo": "Analytics", "facebook pixel": "Analytics",
    "hubspot": "Analytics", "sentry": "Analytics", "intercom": "Analytics",
    "tanstack query": "JavaScript library", "tanstack router": "JavaScript library",
    "lenis": "JavaScript library", "locomotive scroll": "JavaScript library",
    "framer motion": "JavaScript library", "gsap": "JavaScript library",
    "three.js": "JavaScript library", "d3": "JavaScript library",
    "chart.js": "JavaScript library", "swiper": "JavaScript library",
    "lodash": "JavaScript library", "axios": "JavaScript library",
    "redux": "JavaScript library", "zustand": "JavaScript library",
    "radix ui": "UI framework", "base ui": "UI framework",
    "material ui": "UI framework", "chakra ui": "UI framework",
    "tailwind css": "CSS framework", "lucide": "Font script",
    "font awesome": "Font script", "heroicons": "Font script",
    "clerk": "Authentication", "auth0": "Authentication",
    "supabase": "Authentication", "firebase": "Authentication",
    "nextauth.js": "Authentication", "stripe": "Payment processor",
    "open graph": "Miscellaneous", "twitter cards": "Miscellaneous",
    "http/3": "Miscellaneous", "priority hints": "Performance",
    "web app manifest": "Miscellaneous", "vite": "Build tool",
    "webpack": "Build tool",
}

_WHATWEB_SKIP = {"title", "ip", "country", "allow", "script", "html5", "uncommonheaders",
                 "meta-refresh-redirect", "redirectlocation", "email", "cookies",
                 "open-graph-protocol", "strict-transport-security", "content-security-policy",
                 "x-frame-options", "x-content-type-options", "referrer-policy",
                 # Header/security transports reported by WhatWeb are not technologies;
                 # they are assessed in the Security Headers module.
                 "httponly", "hsts", "x-ua-compatible", "x-xss-protection",
                 "permissions-policy", "cross-origin-opener-policy",
                 "cross-origin-resource-policy", "cross-origin-embedder-policy"}


def categorize(name: str) -> str:
    n = (name or "").strip().lower()
    if n in _CATEGORY_OVERRIDES:
        return _CATEGORY_OVERRIDES[n]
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
def _extract_assigned_version(text: str, marker: str) -> str | None:
    """Extract a minified semver constant assigned to the marker variable.

    Example: `window.lenisVersion=e` plus `var e=`1.3.27`` -> "1.3.27".
    """
    m = re.search(rf"{re.escape(marker)}\s*=\s*([A-Za-z_$][\w$]*)", text)
    if not m:
        return None
    sym = re.escape(m.group(1))
    v = re.search(rf"(?:\b(?:var|let|const)\s+)?{sym}\s*=\s*[\"'`](\d+\.\d+(?:\.\d+)?)[\"'`]", text)
    return v.group(1) if v else None


def fingerprint_from_http(headers: dict[str, str], body: str | None = None,
                          set_cookies: list[str] | None = None,
                          url: str | None = None,
                          assets: list[tuple[str, str]] | None = None) -> list[dict[str, Any]]:
    """Rule-based fingerprinting from response headers, cookies, HTML and assets.

    `assets` is an optional list of same-origin (asset_url, text) pairs (JS/CSS)
    fetched by the live runner.  Built-in rules cover modern SPA bundles that
    do not expose technology names in the page HTML alone (React/Vite chunk
    manifests, analytics SDKs, UI primitives, smooth-scroll libs, etc.).
    """
    out: list[dict[str, Any]] = []
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    body_raw = (body or "")[:MAX_HTML_BYTES]
    body_l = body_raw.lower()
    cookies_raw = " ".join(set_cookies or []).lower()
    asset_list = [(str(u), str(t)) for u, t in (assets or [])]

    def add(name: str, category: str, *, version: str | None = None,
            confidence: str = "probable", evidence: dict | None = None,
            source: str = "httpx") -> None:
        key = name.lower()
        for existing in out:
            if existing["name"].lower() == key:
                if version and not existing.get("version"):
                    existing["version"] = version
                if confidence == "confirmed" and existing.get("confidence") != "confirmed":
                    existing["confidence"] = "confirmed"
                    existing["category"] = category
                return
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

    # ---- extended modern-stack rules (headers, cookies, HTML, JS/CSS assets)
    alt_svc = h.get("alt-svc", "")
    if alt_svc and re.search(r"\bh3(?:-\d+)?\s*=", alt_svc.lower()):
        add("HTTP/3", categorize("HTTP/3"), confidence="confirmed",
            evidence={"header": "alt-svc", "value": alt_svc[:120]})
    for next_hdr in ("x-nextjs-cache", "x-nextjs-prerender", "x-nextjs-stale-time"):
        if next_hdr in h:
            add("Next.js", categorize("Next.js"), confidence="confirmed",
                evidence={"header": next_hdr, "value": h[next_hdr][:120]})
            break

    new_cookie_rules = (
        ("__client_uat", "Clerk", "confirmed"),
        ("__clerk", "Clerk", "probable"),
        ("ph_", "PostHog", "probable"),
        ("_ga=", "Google Analytics", "probable"),
        ("_ga_", "Google Analytics", "probable"),
        ("_fbp=", "Facebook Pixel", "probable"),
        ("_hjsession", "Hotjar", "probable"),
        ("ajs_anonymous_id", "Segment", "probable"),
        ("_mixpanel", "Mixpanel", "probable"),
        ("intercom-", "Intercom", "probable"),
    )
    for needle, name, conf in new_cookie_rules:
        if needle in cookies_raw:
            add(name, categorize(name), confidence=conf,
                evidence={"cookie_pattern": needle})

    if body_l:
        if re.search(r'<meta[^>]+(?:property|name)\s*=\s*["\']og:', body_l):
            add("Open Graph", categorize("Open Graph"), confidence="confirmed",
                evidence={"html_pattern": "meta property og:*"})
        if re.search(r'<meta[^>]+name\s*=\s*["\']twitter:card', body_l):
            add("Twitter Cards", categorize("Twitter Cards"), confidence="confirmed",
                evidence={"html_pattern": "meta name twitter:card"})
        if re.search(r"\bfetchpriority\s*=", body_l):
            add("Priority Hints", categorize("Priority Hints"), confidence="confirmed",
                evidence={"html_pattern": "fetchpriority attribute"})
        if re.search(r'<link[^>]+rel\s*=\s*["\']manifest', body_l):
            add("Web App Manifest", categorize("Web App Manifest"), confidence="confirmed",
                evidence={"html_pattern": "rel=manifest"})
        if "data-base-ui-" in body_l or "useBaseUiId" in body_raw:
            add("Base UI", categorize("Base UI"), confidence="confirmed",
                evidence={"html_pattern": "data-base-ui-*"})
        if "data-radix-" in body_l:
            add("Radix UI", categorize("Radix UI"), confidence="confirmed",
                evidence={"html_pattern": "data-radix-*"})
        if "createLucideIcon" in body_raw or "lucide-react" in body_l:
            add("Lucide", categorize("Lucide"), confidence="probable",
                evidence={"html_pattern": "createLucideIcon / lucide-react"})
        if "vite:preloaderror" in body_l or "/@vite/client" in body_l:
            add("Vite", categorize("Vite"), confidence="probable",
                evidence={"html_pattern": "vite:preloadError"})
        if "posthog.init" in body_l or "us.i.posthog.com" in body_l or "posthog-js" in body_l:
            add("PostHog", categorize("PostHog"), confidence="confirmed",
                evidence={"html_pattern": "PostHog SDK"})
        elif "posthog.com" in body_l:
            add("PostHog", categorize("PostHog"), confidence="probable",
                evidence={"html_pattern": "posthog.com script"})
        if re.search(r"clerk\.(?:browser\.js|[a-z0-9-]+\.[a-z]{2,})", body_l) or "window.clerk" in body_l or "@clerk/" in body_l:
            add("Clerk", categorize("Clerk"), confidence="probable",
                evidence={"html_pattern": "clerk. host / Clerk SDK"})
        if "cloudflareinsights.com" in body_l or "data-cf-beacon" in body_l or "/cdn-cgi/rum" in body_l:
            add("Cloudflare Browser Insights", categorize("Cloudflare Browser Insights"),
                confidence="confirmed", evidence={"html_pattern": "Cloudflare beacon"})
        if "googletagmanager.com/gtm.js" in body_l or re.search(r"\bGTM-[A-Z0-9]{4,}", body_raw):
            add("Google Tag Manager", "Analytics", confidence="confirmed",
                evidence={"html_pattern": "gtm.js / GTM-*"})
        ga4_id = re.search(r"\bG-[A-Z0-9]{6,16}\b", body_raw)
        if ga4_id and ("googletagmanager.com/gtag/js" in body_l or "gtag(" in body_l):
            add("Google Analytics GA4", "Analytics", confidence="confirmed",
                evidence={"measurement_id": ga4_id.group(0)})
        if "static.hotjar.com" in body_l or "hotjar.com/c/hotjar" in body_l:
            add("Hotjar", "Analytics", confidence="confirmed", evidence={"html_pattern": "hotjar script"})
        if "clarity.ms/tag" in body_l or "clarity.ms/s/" in body_l:
            add("Microsoft Clarity", "Analytics", confidence="confirmed",
                evidence={"html_pattern": "clarity.ms script"})
        if "mixpanel.init" in body_l or "cdn.mxpnl.com" in body_l:
            add("Mixpanel", "Analytics", confidence="confirmed", evidence={"html_pattern": "Mixpanel SDK"})
        if "cdn.segment.com" in body_l or "segment.io/analytics" in body_l:
            add("Segment", "Analytics", confidence="confirmed", evidence={"html_pattern": "Segment analytics"})
        if "plausible.io/js" in body_l:
            add("Plausible", "Analytics", confidence="confirmed", evidence={"html_pattern": "plausible.io script"})
        if "connect.facebook.net" in body_l or "fbq(" in body_l:
            add("Facebook Pixel", "Analytics", confidence="probable",
                evidence={"html_pattern": "connect.facebook.net / fbq("})
        if "js.stripe.com/v3" in body_l or "window.stripe" in body_l:
            add("Stripe", "Payment processor", confidence="confirmed",
                evidence={"html_pattern": "js.stripe.com/v3"})
        if ("sentry.init" in body_l or "browser.sentry-cdn.com" in body_l
                or "@sentry/" in body_l or "sentry.io/api" in body_l):
            add("Sentry", "Analytics", confidence="confirmed", evidence={"html_pattern": "Sentry SDK"})
        if "hs-scripts.com" in body_l or "js.hsforms.net" in body_l or "hbspt.forms.create" in body_l:
            add("HubSpot", "Analytics", confidence="confirmed", evidence={"html_pattern": "HubSpot script"})
        if "widget.intercom.io" in body_l or "intercomcdn.com" in body_l or "intercomsettings" in body_l:
            add("Intercom", "Analytics", confidence="confirmed", evidence={"html_pattern": "Intercom widget"})
        if "cdn.auth0.com" in body_l or "auth0-spa-js" in body_l:
            add("Auth0", "Authentication", confidence="confirmed", evidence={"html_pattern": "Auth0 SDK"})
        if "@supabase/" in body_l or "supabase.co" in body_l and "createclient" in body_l:
            add("Supabase", "Authentication", confidence="probable", evidence={"html_pattern": "Supabase SDK"})
        if "firebase-config" in body_l or "firebasejs/" in body_l or "/firebase-" in body_l:
            add("Firebase", "Authentication", confidence="probable", evidence={"html_pattern": "Firebase chunk/script"})
        if "next-auth" in body_l or "__nextauth" in body_l:
            add("NextAuth.js", "Authentication", confidence="probable", evidence={"html_pattern": "next-auth"})
        if "gsap.min.js" in body_l or "gsap.registerplugin" in body_l:
            add("GSAP", "JavaScript library", confidence="probable", evidence={"html_pattern": "GSAP"})
        if "three.module.js" in body_l or "three.min.js" in body_l:
            add("Three.js", "JavaScript library", confidence="probable", evidence={"html_pattern": "Three.js"})
        if "chart.min.js" in body_l or "new chart(" in body_l:
            add("Chart.js", "JavaScript library", confidence="probable", evidence={"html_pattern": "Chart.js"})
        if "swiper-bundle" in body_l or "new swiper(" in body_l:
            add("Swiper", "JavaScript library", confidence="probable", evidence={"html_pattern": "Swiper"})
        if "fontawesome" in body_l or "font-awesome" in body_l:
            add("Font Awesome", "Font script", confidence="probable", evidence={"html_pattern": "Font Awesome"})

    # ---- JS/CSS asset rules (modern apps keep most libraries inside bundles)
    for asset_url, asset_text in asset_list:
        low = asset_text[:MAX_ASSET_BYTES].lower()
        path_l = urlparse(asset_url).path.lower()
        ev_url = asset_url[:200]
        if ("createLucideIcon".lower() in low or "lucide" in path_l
                or "lucide-react" in low or "createLucideIcon" in asset_text):
            add("Lucide", categorize("Lucide"), confidence="probable",
                evidence={"asset": ev_url, "marker": "lucide"})
        if ("window.clerk" in low or "@clerk/" in low or "clerk.browser.js" in low
                or "clerk-js" in low or "pk_live_" in low and "clerk" in low):
            add("Clerk", categorize("Clerk"), confidence="confirmed",
                evidence={"asset": ev_url, "marker": "Clerk SDK"})
        if "posthog.init" in low or "us.i.posthog.com" in low or "posthog-js" in low or "_posthogchunkids" in low:
            add("PostHog", categorize("PostHog"), confidence="confirmed",
                evidence={"asset": ev_url, "marker": "PostHog SDK"})
        if "googletagmanager.com/gtag/js" in low:
            gid = re.search(r"\bG-[A-Z0-9]{6,16}\b", asset_text)
            add("Google Analytics GA4", "Analytics", confidence="confirmed",
                evidence=({"measurement_id": gid.group(0)} if gid else {"asset": ev_url, "marker": "gtag.js"}))
        if "googletagmanager.com/gtm.js" in low or re.search(r"\bGTM-[A-Z0-9]{4,}", asset_text):
            add("Google Tag Manager", "Analytics", confidence="confirmed",
                evidence={"asset": ev_url, "marker": "gtm.js"})
        if "static.hotjar.com" in low or "hotjar.com/c/hotjar" in low:
            add("Hotjar", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "hotjar"})
        if "mixpanel.init" in low or "cdn.mxpnl.com" in low:
            add("Mixpanel", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "mixpanel.init"})
        if "cdn.segment.com" in low or "segment.io/analytics" in low:
            add("Segment", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "segment"})
        if "plausible.io/js" in low:
            add("Plausible", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "plausible"})
        if "connect.facebook.net" in low or "fbq(" in low:
            add("Facebook Pixel", "Analytics", confidence="probable", evidence={"asset": ev_url, "marker": "fbq"})
        if "js.stripe.com/v3" in low or "window.stripe" in low:
            add("Stripe", "Payment processor", confidence="confirmed", evidence={"asset": ev_url, "marker": "Stripe SDK"})
        if ("sentry.init" in low or "browser.sentry-cdn.com" in low
                or "@sentry/" in low or "sentry.io/api" in low):
            add("Sentry", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "Sentry SDK"})
        if "widget.intercom.io" in low or "intercomcdn.com" in low or "intercomsettings" in low:
            add("Intercom", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "Intercom"})
        if "hs-scripts.com" in low or "js.hsforms.net" in low:
            add("HubSpot", "Analytics", confidence="confirmed", evidence={"asset": ev_url, "marker": "HubSpot"})
        if "cdn.auth0.com" in low or "auth0-spa-js" in low:
            add("Auth0", "Authentication", confidence="confirmed", evidence={"asset": ev_url, "marker": "Auth0"})
        if "@supabase/" in low or ("supabase.co" in low and "createclient" in low):
            add("Supabase", "Authentication", confidence="probable", evidence={"asset": ev_url, "marker": "Supabase"})
        if "firebase-config" in path_l or "firebase-provider" in path_l or "firebasejs/" in low:
            add("Firebase", "Authentication", confidence="probable", evidence={"asset": ev_url, "marker": "Firebase chunk"})
        if "next-auth" in low or "__nextauth" in low:
            add("NextAuth.js", "Authentication", confidence="probable", evidence={"asset": ev_url, "marker": "next-auth"})
        if "data-base-ui-" in low or "usebaseuiid" in low or "base-ui" in path_l:
            add("Base UI", categorize("Base UI"), confidence="probable",
                evidence={"asset": ev_url, "marker": "Base UI runtime"})
        if "--radix-" in low or "data-radix-" in low or "@radix-ui" in low:
            add("Radix UI", categorize("Radix UI"), confidence="probable",
                evidence={"asset": ev_url, "marker": "Radix UI styles/runtime"})
        if "--tw-" in low or "tailwindcss" in low:
            add("Tailwind CSS", categorize("Tailwind CSS"), confidence="probable",
                evidence={"asset": ev_url, "marker": "--tw-* stylesheet variables"})
        if "vite:preloaderror" in low or "@vite/client" in low:
            add("Vite", categorize("Vite"), confidence="probable", evidence={"asset": ev_url, "marker": "Vite runtime"})
        if "__motion_inspect__" in low or "framer-motion" in low or "motion-dom" in low:
            add("Framer Motion", categorize("Framer Motion"), confidence="probable",
                evidence={"asset": ev_url, "marker": "motion runtime"})
        if "lenisversion" in low or "lenis-smooth" in low or "data-lenis-prevent" in low or "lenis" in path_l:
            lv = _extract_assigned_version(asset_text, "lenisVersion")
            add("Lenis", categorize("Lenis"), version=lv, confidence="probable",
                evidence={"asset": ev_url, "marker": "lenis runtime"})
        if ("locomotivescrollversion" in low or "locomotive-scroll" in low
                or "locomotive:scroll" in low or "locomotive" in path_l):
            lv = _extract_assigned_version(asset_text, "locomotiveScrollVersion")
            add("Locomotive Scroll", categorize("Locomotive Scroll"), version=lv, confidence="probable",
                evidence={"asset": ev_url, "marker": "locomotive-scroll runtime"})
        if "tanstack_router_reload" in low or "@tanstack/react-router" in low:
            add("TanStack Router", categorize("TanStack Router"), confidence="probable",
                evidence={"asset": ev_url, "marker": "tanstack_router_reload"})
        if ("no queryclient set, use queryclientprovider" in low
                or "@tanstack/react-query" in low or "tanstack/query" in low
                or ("queryclient" in low and "queryclientprovider" in low)):
            add("TanStack Query", categorize("TanStack Query"), confidence="probable",
                evidence={"asset": ev_url, "marker": "QueryClientProvider"})
        if "gsap.min.js" in low or "gsap.registerplugin" in low:
            add("GSAP", "JavaScript library", confidence="probable", evidence={"asset": ev_url, "marker": "GSAP"})
        if "three.module.js" in low or "three.min.js" in low:
            add("Three.js", "JavaScript library", confidence="probable", evidence={"asset": ev_url, "marker": "Three.js"})
        if "chart.min.js" in low or "new chart(" in low:
            add("Chart.js", "JavaScript library", confidence="probable", evidence={"asset": ev_url, "marker": "Chart.js"})
        if "swiper-bundle" in low or "new swiper(" in low:
            add("Swiper", "JavaScript library", confidence="probable", evidence={"asset": ev_url, "marker": "Swiper"})
        if "fontawesome" in low or "font-awesome" in low:
            add("Font Awesome", "Font script", confidence="probable", evidence={"asset": ev_url, "marker": "Font Awesome"})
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


# --------------------------------------------------------------------------- asset discovery
_ASSET_RE = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', re.I)
_SCRIPT_SRC_RE = re.compile(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', re.I)
_STYLESHEET_RE = re.compile(
    r'<link[^>]+href\s*=\s*["\']([^"\']+\.css(?:\?[^"\']*)?)["\']', re.I
)
_LINK_TAG_RE = re.compile(r'<link[^>]+href\s*=\s*["\']([^"\']+)["\']', re.I)


def select_asset_urls(html_text: str, base_url: str, max_assets: int = MAX_FETCH_ASSETS) -> list[str]:
    """Pick a bounded set of same-origin JS/CSS assets worth scanning.

    Modern SPAs spread library code across hundreds of chunks; the entry bundle
    and a handful of signature-bearing chunks (router/query/motion/smooth-scroll/
    UI/auth) carry enough evidence without fetching every icon module.
    """
    text = html_lib.unescape(html_text or "")
    page = urlparse(base_url)
    page_host = (page.hostname or "").lower()
    if not page_host:
        return []

    ordered: list[dict[str, Any]] = []
    seen: set[str] = set()

    def norm(raw: str) -> tuple[str, str] | None:
        raw = (raw or "").strip()
        if not raw or raw.startswith(("data:", "blob:", "#")):
            return None
        full = urljoin(base_url, raw)
        p = urlparse(full)
        path = p.path.lower()
        if p.scheme not in ("http", "https") or (p.hostname or "").lower() != page_host:
            return None
        if not path.endswith((".js", ".mjs", ".cjs", ".css")):
            return None
        clean = full.split("#", 1)[0]
        return clean, ("css" if path.endswith(".css") else "js")

    script_urls = []
    for raw in _SCRIPT_SRC_RE.findall(text):
        item = norm(raw)
        if item:
            script_urls.append(item[0])
    css_urls = []
    for raw in _STYLESHEET_RE.findall(text):
        item = norm(raw)
        if item:
            css_urls.append(item[0])
    main_script = script_urls[0] if script_urls else None
    first_css = css_urls[0] if css_urls else None

    def push(url: str, kind: str) -> None:
        if url in seen:
            return
        seen.add(url)
        ordered.append({"url": url, "kind": kind, "path": urlparse(url).path.lower()})

    for u in script_urls:
        push(u, "js")
    for u in css_urls:
        push(u, "css")
    for raw in _LINK_TAG_RE.findall(text):
        item = norm(raw)
        if item:
            push(item[0], item[1])
    for raw in _ASSET_RE.findall(text):
        item = norm(raw)
        if item:
            push(item[0], item[1])

    if len(ordered) <= max_assets:
        return [c["url"] for c in ordered]

    def score(cand: dict[str, Any]) -> int:
        u = cand["url"]
        path = cand["path"]
        base = path.rsplit("/", 1)[-1]
        if u == main_script:
            return 1000
        if u == first_css:
            return 950
        if "icon" in base or "lucide" in base:
            return 5
        exact = (
            "measure-", "public-smooth-scroll-", "locomotive-scroll-",
            "usequery-", "lazyroutecomponent-", "tooltip-", "dialog-",
            "usebaseuiid-", "queryobserver-", "queryclient-",
        )
        for prefix in exact:
            if base.startswith(prefix):
                return 900
        if "locomotive" in base or "smooth-scroll" in base or "lenis" in base:
            return 860
        if "tanstack" in base or "query" in base or "route" in base:
            return 830
        if "framer" in base or "motion" in base or "measure" in base or "animate" in base:
            return 810
        if any(k in base for k in ("tooltip", "dialog", "base-ui", "baseui", "radix", "popover", "dropdown")):
            return 790
        if any(k in base for k in ("clerk", "posthog", "analytics", "sentry", "auth")):
            return 760
        if cand["kind"] == "css":
            return 600
        if any(k in base for k in ("config", "provider", "store", "dist", "vendor")):
            return 400
        return 100

    ranked = sorted(enumerate(ordered), key=lambda iv: (-score(iv[1]), iv[0]))
    out_urls = [c["url"] for _, c in ranked[:max_assets]]
    return out_urls


def fetch_asset_page(url: str, target) -> dict[str, Any]:
    """Fetch one same-origin JS/CSS asset via the pinned, scope-checked prober."""
    return web.probe_url(
        url, target=target, max_body_bytes=MAX_ASSET_BYTES,
        capture_body=MAX_ASSET_BYTES, timeout=ASSET_FETCH_TIMEOUT_S,
    )


def collect_asset_texts(urls: list[str], target) -> list[tuple[str, str]]:
    """Fetch selected assets concurrently (bounded) for fingerprint scanning."""
    if not urls:
        return []

    def one(asset_url: str) -> tuple[str, str] | None:
        try:
            res = fetch_asset_page(asset_url, target)
        except Exception:  # noqa: BLE001 - asset failures must not fail the scan
            return None
        if res.get("status") is None or res.get("error"):
            return None
        text = res.get("body_text") or res.get("body_snippet") or ""
        return (asset_url, str(text)) if text else None

    with ThreadPoolExecutor(max_workers=min(6, len(urls))) as pool:
        return [item for item in pool.map(one, urls) if item]


_JS_REF_RE = re.compile(r'["\'`]([^"\'`\s<>]*?\.js)["\'`]')


def discover_followup_assets(
    assets: list[tuple[str, str]], base_url: str, already: list[str], limit: int = 4,
) -> list[str]:
    """Find lazily imported same-origin chunks referenced inside fetched JS.

    Example: `public-smooth-scroll-*.js` dynamically imports
    `./locomotive-scroll-*.js`, which carries the actual library + version.
    Only high-signal names are followed so large route manifests stay bounded.
    """
    base_host = (urlparse(base_url).hostname or "").lower()
    seen = set(already)
    ranked: list[tuple[int, int, str]] = []
    priority = (
        ("locomotive", 0), ("lenis", 0), ("framer", 0), ("motion", 0),
        ("measure", 1), ("tanstack", 1), ("baseui", 1), ("base-ui", 1),
        ("radix", 1), ("query", 2), ("clerk", 2), ("posthog", 2), ("auth", 3),
    )
    order = 0
    for asset_url, text in assets:
        for ref in _JS_REF_RE.findall(text or ""):
            low = ref.lower()
            rank = next((r for k, r in priority if k in low), None)
            if rank is None:
                continue
            # Refs in a Vite/Rolldown manifest look like "assets/foo.js" and resolve
            # from the site root; dynamic imports look like "./foo.js" and resolve
            # relative to the importing chunk.
            if ref.startswith("/"):
                resolved = urljoin(base_url, ref)
            elif ref.startswith("assets/"):
                resolved = urljoin(base_url, "/" + ref)
            else:
                resolved = urljoin(asset_url, ref)
            p = urlparse(resolved)
            if p.scheme not in ("http", "https") or (p.hostname or "").lower() != base_host:
                continue
            clean = resolved.split("#", 1)[0]
            if clean in seen or not p.path.lower().endswith((".js", ".mjs")):
                continue
            seen.add(clean)
            ranked.append((rank, order, clean))
            order += 1
    ranked.sort()
    return [url for _, _, url in ranked[:limit]]


# module-level seams for tests
def fetch_page(url: str, target) -> dict[str, Any]:
    return web.probe_url(
        url, target=target, max_body_bytes=MAX_HTML_BYTES, capture_body=MAX_HTML_BYTES,
    )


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
            page_html = page.get("body_text") or page.get("body_snippet")
            assets: list[tuple[str, str]] = []
            if page.get("body_text") and idx < MAX_ASSET_HOSTS:
                asset_base = str(page.get("final_url") or url)
                asset_urls = select_asset_urls(page["body_text"], asset_base)
                assets = collect_asset_texts(asset_urls, ctx.target)
                followups = discover_followup_assets(assets, asset_base, asset_urls)
                if followups:
                    assets.extend(collect_asset_texts(followups, ctx.target))
            candidates.extend(fingerprint_from_http(
                page.get("headers") or {}, page_html,
                page.get("set_cookies") or [], url, assets=assets,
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
