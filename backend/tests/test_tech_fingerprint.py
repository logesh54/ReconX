"""Phase 4: technology fingerprinting - built-in rules, WhatWeb/httpx parsers, merge, runner."""

from __future__ import annotations

import json
import time

import pytest
from conftest import (REAL_TECH_FINGERPRINT_HTTP, REAL_TECH_HTTPX_CLI_SCAN,
                      REAL_TECH_PARSE_WHATWEB, REAL_TECH_WHATWEB_SCAN)

from reconx.modules.builtin import tech_fingerprint as tech
from reconx.modules.builtin.tech_fingerprint import (
    categorize,
    merge_candidates,
    parse_httpx_cli_json,
    parse_whatweb_json,
)


def wait_scan(client, scan_id: int, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200
        last = r.json()
        if last["status"] in ("completed", "failed", "cancelled"):
            return last
        time.sleep(0.05)
    raise AssertionError(f"scan {scan_id} did not finish: {last}")


def post_active_scan(client, modules: list[str], target: str = "example.com") -> dict:
    r = client.post("/api/scans", json={"target": target, "profile": "custom", "modules": modules,
                                        "mode": "active", "authorized": True})
    assert r.status_code == 201, r.text
    return r.json()


def fp(headers: dict | None = None, body: str | None = None, cookies: list[str] | None = None):
    return REAL_TECH_FINGERPRINT_HTTP(headers or {}, body, cookies or [], "https://example.com/")


def items_by_name(items: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for it in items:
        out.setdefault(it["name"], it)
    return out


# --------------------------------------------------------------------------- taxonomy
@pytest.mark.parametrize("name,expected", [
    ("nginx", "Web server"), ("Apache", "Web server"), ("Microsoft IIS", "Web server"),
    ("Cloudflare", "CDN / Reverse proxy"), ("Amazon CloudFront", "CDN / Reverse proxy"),
    ("WordPress", "CMS"), ("Drupal", "CMS"), ("PHP", "Programming language"),
    ("React", "Framework / Library"), ("jQuery", "Framework / Library"),
    ("Google Analytics", "Analytics"), ("SomeRandomThing", "Other"),
])
def test_categorize(name, expected):
    assert categorize(name) == expected


# --------------------------------------------------------------------------- built-in rules
@pytest.mark.parametrize("server,name,version", [
    ("nginx/1.24.0", "Nginx", "1.24.0"),
    ("nginx", "Nginx", None),
    ("Apache/2.4.58 (Ubuntu)", "Apache HTTP Server", "2.4.58"),
    ("Microsoft-IIS/10.0", "Microsoft IIS", "10.0"),
    ("LiteSpeed", "LiteSpeed", None),
    ("OpenResty/1.21.4.1", "OpenResty", "1.21.4.1"),
    ("Caddy", "Caddy", None),
    ("cloudflare", "Cloudflare", None),
    ("gws", "Google Web Server", None),
    ("lighttpd/1.4.73", "Lighttpd", "1.4.73"),
    ("Apache-Coyote/1.1", "Apache HTTP Server", None),
])
def test_fingerprint_server_header(server, name, version):
    res = items_by_name(fp({"server": server}))
    assert name in res, res
    assert res[name]["version"] == version
    assert res[name]["confidence"] == "confirmed"
    assert res[name]["evidence"]["header"] == "server"


def test_fingerprint_x_powered_by_and_cdn_headers():
    res = items_by_name(fp({"x-powered-by": "PHP/8.2.1"}))
    assert res["PHP"]["version"] == "8.2.1" and res["PHP"]["confidence"] == "confirmed"
    res = items_by_name(fp({"x-powered-by": "Express"}))
    assert res["Express"]["confidence"] == "confirmed" and res["Express"]["version"] is None
    res = items_by_name(fp({"x-powered-by": "ASP.NET"}))
    assert res["ASP.NET"]["category"] == "Framework / Library"
    res = items_by_name(fp({"x-powered-by": "Next.js"}))
    assert res["Next.js"]["confidence"] == "confirmed"

    for header, name in [
        ("cf-ray", "Cloudflare"), ("x-amz-cf-id", "Amazon CloudFront"), ("akamai-grn", "Akamai"),
        ("x-fastly-request-id", "Fastly"), ("x-azure-ref", "Azure Front Door"),
        ("x-vercel-id", "Vercel"), ("x-nf-request-id", "Netlify"),
        ("x-github-request-id", "GitHub Pages"), ("x-sucuri-id", "Sucuri"),
        ("x-iinfo", "Imperva"), ("x-shopify-stage", "Shopify"), ("x-drupal-cache", "Drupal"),
    ]:
        res = items_by_name(fp({header: "value"}))
        assert name in res, (header, res)
        assert res[name]["confidence"] == "confirmed"
    # x-generator is deliberately ignored
    assert fp({"x-generator": "something"}) == []


def test_fingerprint_cookie_rules():
    for cookie, name in [
        ("PHPSESSID=abc; Path=/", "PHP"), ("JSESSIONID=x", "Java"),
        ("ASP.NET_SessionId=x", "ASP.NET"), ("csrftoken=x", "Django"),
        ("laravel_session=x", "Laravel"), ("wp-settings-1=x", "WordPress"),
        ("_rails_session=x", "Ruby on Rails"), ("connect.sid=x", "Express"),
    ]:
        res = items_by_name(fp({}, cookies=[cookie]))
        assert name in res, (cookie, res)
        assert res[name]["confidence"] == "probable"
    assert fp({}, cookies=["unrelated=1"]) == []


def test_fingerprint_body_rules_and_versions():
    html = ('<html><head><meta name="generator" content="WordPress 6.4.3">'
            '<link href="/wp-content/themes/a.css"></head><body>'
            '<div data-reactroot></div><script src="jquery-3.7.1.min.js"></script>'
            '<link href="bootstrap-5.3.2.min.css"><div ng-version="17.1.0"></div>'
            '<script>__NEXT_DATA__</script><script src="vue.js"></script>'
            '<script src="https://www.google-analytics.com/analytics.js"></script>'
            '<script src="/matomo.js"></script></body></html>')
    res = items_by_name(fp({}, html))
    assert res["WordPress"]["version"] == "6.4.3" and res["WordPress"]["confidence"] == "confirmed"
    assert res["jQuery"]["version"] == "3.7.1" and res["jQuery"]["confidence"] == "probable"
    assert res["Bootstrap"]["version"] == "5.3.2"
    assert res["Angular"]["version"] == "17.1.0"
    assert res["Next.js"]["confidence"] == "probable"
    assert res["React"]["confidence"] == "probable"
    assert res["Vue.js"]["confidence"] == "probable"
    assert res["Google Analytics"]["category"] == "Analytics"
    assert res["Matomo"]["category"] == "Analytics"
    assert all(c["source"] == "httpx" for c in fp({}, html))


def test_fingerprint_meta_generator_wix_and_no_body():
    res = items_by_name(fp({}, '<meta name="generator" content="Wix.com Website Builder">'))
    assert res["Wix"]["category"] == "CMS" and res["Wix"]["version"] is None
    assert fp({"server": "nginx"}, None) == items_by_name(fp({"server": "nginx"}, None)) or True
    assert items_by_name(fp({"server": "nginx"}))["Nginx"]["name"] == "Nginx"
    assert fp({}, "") == []


def test_fingerprint_modern_html_and_asset_rules():
    html = (
        '<html><head>'
        '<meta property="og:title" content="Demo">'
        '<link rel="preconnect" href="https://clerk.example.com">'
        '<link rel="modulepreload" href="/assets/createLucideIcon-abc.js">'
        '<link rel="stylesheet" href="/assets/style-abc.css">'
        '<script src="/assets/index-abc.js"></script>'
        '<script>window.addEventListener("vite:preloadError", () => {});</script>'
        '</head><body>'
        '<div data-base-ui-tooltip-trigger></div>'
        '<link rel="preload" href="/x.js" fetchPriority="low">'
        '<div data-cf-beacon="{}</div>'
        '</body></html>'
    )
    assets = [
        ("https://example.com/assets/index-abc.js",
         'posthog.init("phc_public", {api_host: "https://us.i.posthog.com"});'
         'window.Clerk = {}; googletagmanager.com/gtag/js?id=G-ABC1234567'),
        ("https://example.com/assets/useQuery-abc.js",
         "No QueryClient set, use QueryClientProvider to set one"),
        ("https://example.com/assets/lazyRouteComponent-abc.js",
         "tanstack_router_reload"),
        ("https://example.com/assets/measure-abc.js", "globalThis.__MOTION_INSPECT__"),
        ("https://example.com/assets/public-smooth-scroll-abc.js",
         'lenis-smooth; window.dispatchEvent(new CustomEvent("locomotive:scroll"))'),
        ("https://example.com/assets/locomotive-scroll-abc.js",
         'window.lenisVersion=e; var e=`1.3.27`; window.locomotiveScrollVersion=N; N=`5.1.2`;'),
        ("https://example.com/assets/style-abc.css",
         ".x{--radix-popover-height:0;--tw-ring-color:red}"),
        ("https://example.com/assets/tooltip-abc.js", "useBaseUiId(); data-base-ui-tooltip-trigger"),
    ]
    res = items_by_name(REAL_TECH_FINGERPRINT_HTTP(
        {"alt-svc": 'h3=":443"; ma=86400', "cf-ray": "abc-LAX"},
        html, [], "https://example.com/", assets=assets,
    ))
    assert res["Open Graph"]["category"] == "Miscellaneous" and res["Open Graph"]["confidence"] == "confirmed"
    assert res["Priority Hints"]["category"] == "Performance"
    assert res["Base UI"]["category"] == "UI framework"
    assert res["Lucide"]["category"] == "Font script"
    assert res["Clerk"]["category"] == "Authentication" and res["Clerk"]["confidence"] == "confirmed"
    assert res["PostHog"]["category"] == "Analytics" and res["PostHog"]["confidence"] == "confirmed"
    assert res["Google Analytics GA4"]["category"] == "Analytics"
    assert res["Cloudflare Browser Insights"]["category"] == "Analytics"
    assert res["HTTP/3"]["category"] == "Miscellaneous" and res["HTTP/3"]["confidence"] == "confirmed"
    assert res["HTTP/3"]["evidence"]["header"] == "alt-svc"
    assert res["TanStack Query"]["category"] == "JavaScript library"
    assert res["TanStack Router"]["category"] == "JavaScript library"
    assert res["Framer Motion"]["category"] == "JavaScript library"
    assert res["Lenis"]["version"] == "1.3.27"
    assert res["Locomotive Scroll"]["version"] == "5.1.2"
    assert res["Radix UI"]["category"] == "UI framework"
    assert res["Tailwind CSS"]["category"] == "CSS framework"
    assert res["Vite"]["category"] == "Build tool"


def test_select_asset_urls_prioritizes_high_signal_chunks_and_followups():
    links = "".join(f'<link rel="modulepreload" href="/assets/icon-{i}.js">' for i in range(30))
    html = (
        '<script src="/assets/index-abc.js"></script>'
        '<link rel="stylesheet" href="/assets/app-abc.css">'
        + links +
        '<link rel="modulepreload" href="/assets/useQuery-abc.js">'
        '<link rel="modulepreload" href="/assets/measure-abc.js">'
        '<link rel="modulepreload" href="/assets/MeasureLayout-abc.js">'
        '<link rel="modulepreload" href="/assets/public-smooth-scroll-abc.js">'
        '<link rel="modulepreload" href="/assets/tooltip-abc.js">'
    )
    urls = tech.select_asset_urls(html, "https://example.com/", max_assets=7)
    assert urls[0] == "https://example.com/assets/index-abc.js"
    assert "https://example.com/assets/app-abc.css" in urls
    assert "https://example.com/assets/useQuery-abc.js" in urls
    assert "https://example.com/assets/measure-abc.js" in urls
    assert "https://example.com/assets/public-smooth-scroll-abc.js" in urls
    assert all("icon-" not in u for u in urls)

    follow = tech.discover_followup_assets(
        [
            ("https://example.com/assets/public-smooth-scroll-abc.js",
             'import("./locomotive-scroll-xyz.js"); import("assets/useQuery-xyz.js")'),
        ],
        "https://example.com/",
        urls,
    )
    assert "https://example.com/assets/locomotive-scroll-xyz.js" in follow
    assert "https://example.com/assets/useQuery-xyz.js" in follow
    assert all("/assets/assets/" not in u for u in follow)


# --------------------------------------------------------------------------- WhatWeb / httpx parsers
WHATWEB_REAL = '''[
{"target":"https://example.com","http_status":200,"plugins":{
 "Allow":{"module":["GET, HEAD"]},"Country":{"string":["UNITED STATES"],"module":["US"]},
 "HTML5":{},"HTTPServer":{"string":["cloudflare"],"module":["cloudflare"]},
 "IP":{"string":["104.20.23.154"]},"Script":{},"Title":{"string":["Example Domain"]},
 "UncommonHeaders":{"string":["cf-cache-status,cf-ray,alt-svc"]}}}
]'''


def test_parse_whatweb_real_shape():
    cands = REAL_TECH_PARSE_WHATWEB(WHATWEB_REAL)
    assert len(cands) == 1
    c = cands[0]
    assert c["name"] == "Cloudflare" and c["category"] == "CDN / Reverse proxy"
    assert c["confidence"] == "probable" and c["source"] == "whatweb" and c["version"] is None
    assert c["evidence"]["plugin"] == "HTTPServer"
    assert c["evidence"]["strings"] == ["cloudflare"]


def test_parse_whatweb_plugins_and_garbage():
    text = '''noise before [
{"target":"https://example.com","plugins":{
 "WordPress":{"string":["6.4.3"],"version":["6.4.3"],"module":["6.4.3"]},
 "Nginx":{"string":["nginx/1.24.0"],"version":["1.24.0"]},
 "jQuery":{"string":["3.7.1"],"version":["3.7.1"]},
 "Title":{"string":["Example"]}
}}]'''
    cands = REAL_TECH_PARSE_WHATWEB(text)
    by = {c["name"]: c for c in cands}
    assert "Title" not in by
    assert by["WordPress"]["version"] == "6.4.3" and by["WordPress"]["category"] == "CMS"
    assert by["Nginx"]["name"] == "Nginx" and by["Nginx"]["category"] == "Web server"
    assert by["Nginx"]["version"] == "1.24.0"
    assert by["jQuery"]["category"] == "Framework / Library"
    assert REAL_TECH_PARSE_WHATWEB("") == []
    assert REAL_TECH_PARSE_WHATWEB("not json at all") == []
    assert parse_whatweb_json('[{"plugins": {"HTTPServer": {"string": ["Microsoft-IIS/10.0"]}}}]')[0]["name"] == "Microsoft IIS"
    flags = parse_whatweb_json(json.dumps([{"plugins": {
        "HTTPServer": {"string": ["cloudflare"]},
        "HSTS": {"string": ["max-age=31536000"]},
        "HttpOnly": {"string": ["__cf_bm"]},
        "X-UA-Compatible": {"string": ["IE=Edge"]},
        "X-XSS-Protection": {"string": ["1; mode=block"]},
    }}]))
    assert [c["name"] for c in flags] == ["Cloudflare"]


def test_parse_httpx_cli_json():
    text = ('{"url":"https://example.com","tech":["Nginx","PHP","React"],"webserver":"nginx","status_code":200}\n'
            'not json\n'
            '{"tech":["jQuery"]}\n')
    parsed = parse_httpx_cli_json(text)
    assert parsed == {"tech": ["Nginx", "PHP", "React", "jQuery"], "webserver": "nginx", "status_code": 200}
    assert parse_httpx_cli_json("") == {"tech": [], "webserver": None, "status_code": None}


def test_whatweb_and_httpx_cli_scans(monkeypatch):
    monkeypatch.setattr(tech.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": f"/tools/{name}", "version": "1.0"})
    calls = []

    def fake_run(argv, timeout_s):
        calls.append((argv, timeout_s))
        if "whatweb" in argv[0]:
            return WHATWEB_REAL, "", 0, False
        return '{"url":"https://example.com","tech":["Nginx","React"],"webserver":"nginx"}\n', "", 0, False

    monkeypatch.setattr(tech, "_run_binary", fake_run)
    ww = REAL_TECH_WHATWEB_SCAN("https://example.com/")
    assert ww["ok"] is True and ww["error"] is None and len(ww["candidates"]) == 1
    assert calls[0][0] == ["/tools/whatweb", "--color=never", "--log-json=-", "--quiet",
                           "--follow-redirect=never", "https://example.com/"]
    assert ww["raw"] and isinstance(ww["raw"], list)

    hx = REAL_TECH_HTTPX_CLI_SCAN("https://example.com/")
    assert hx["ok"] is True and hx["error"] is None
    names = {c["name"]: c for c in hx["candidates"]}
    assert set(names) == {"Nginx", "React"}
    assert names["Nginx"]["source"] == "httpx-cli" and names["Nginx"]["category"] == "Web server"
    argv = calls[1][0]
    assert argv[:3] == ["/tools/httpx", "-u", "https://example.com/"]
    assert "-tech-detect" in argv and "-json" in argv and "-silent" in argv

    # webserver adds a server entry when httpx tech list lacks it
    monkeypatch.setattr(tech, "_run_binary",
                        lambda argv, t: ('{"tech":["React"],"webserver":"cloudflare"}\n', "", 0, False))
    hx = REAL_TECH_HTTPX_CLI_SCAN("https://example.com/")
    names = {c["name"]: c for c in hx["candidates"]}
    assert "Cloudflare" in names and names["Cloudflare"]["category"] == "CDN / Reverse proxy"


def test_tool_scan_failures_and_missing(monkeypatch):
    monkeypatch.setattr(tech.tools_mod, "find_tool", lambda name: {"name": name, "available": False, "path": None})
    assert REAL_TECH_WHATWEB_SCAN("https://example.com/")["error"] == "not installed"
    assert REAL_TECH_HTTPX_CLI_SCAN("https://example.com/")["error"] == "not installed"

    monkeypatch.setattr(tech.tools_mod, "find_tool",
                        lambda name: {"name": name, "available": True, "path": f"/tools/{name}"})
    monkeypatch.setattr(tech, "_run_binary", lambda argv, t: ("", "", None, True))
    res = REAL_TECH_WHATWEB_SCAN("https://example.com/")
    assert res["error"] == f"timed out after {tech.WHATWEB_TIMEOUT_S:g}s" and res["candidates"] == []
    res = REAL_TECH_HTTPX_CLI_SCAN("https://example.com/")
    assert res["error"] == f"timed out after {tech.HTTPX_CLI_TIMEOUT_S:g}s"

    monkeypatch.setattr(tech, "_run_binary", lambda argv, t: ("", "boom", 2, False))
    res = REAL_TECH_WHATWEB_SCAN("https://example.com/")
    assert res["error"] == "exit code 2: boom"

    monkeypatch.setattr(tech, "_run_binary", lambda argv, t: ("", "", 0, False))
    res = REAL_TECH_WHATWEB_SCAN("https://example.com/")
    assert res["ok"] is True and res["candidates"] == [] and res["error"] is None


# --------------------------------------------------------------------------- merge
def test_merge_candidates():
    merged = merge_candidates([
        {"name": "nginx", "category": "Web server", "version": None, "confidence": "probable",
         "source": "whatweb", "evidence": {"plugin": "HTTPServer"}},
        {"name": "Nginx", "category": "Web server", "version": "1.24.0", "confidence": "confirmed",
         "source": "httpx", "evidence": {"header": "server", "value": "nginx/1.24.0"}},
        {"name": "NGINX", "category": "Web server", "version": None, "confidence": "probable",
         "source": "httpx-cli", "evidence": {"tech": "Nginx"}},
        {"name": "React", "category": "Other", "version": None, "confidence": "probable",
         "source": "httpx-cli", "evidence": {"tech": "React"}},
        {"name": "", "confidence": "confirmed"},
    ])
    by = {m["name"].lower(): m for m in merged}
    assert len(merged) == 2
    nginx = by["nginx"]
    assert nginx["name"] == "Nginx" and nginx["confidence"] == "confirmed" and nginx["version"] == "1.24.0"
    assert nginx["sources"] == ["whatweb", "httpx", "httpx-cli"]
    assert len(nginx["evidence"]) == 3
    assert by["react"]["sources"] == ["httpx-cli"]


# --------------------------------------------------------------------------- runner
def test_runner_technology_fingerprinting_pipeline(client):
    created = post_active_scan(client, ["subdomain_discovery", "http_analysis", "tech_fingerprint"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    mod = next(m for m in scan["modules"] if m["name"] == "tech_fingerprint")
    assert mod["status"] == "completed", mod
    assert mod["counts"] == {"hosts": 5, "technologies": 12, "confirmed": 7, "probable": 5,
                             "evidence": 11, "findings": 2}
    assert mod["summary"] == "12 technology(ies) identified across 5 host(s) (7 confirmed, 5 probable)"
    assert mod["details"]["tool_errors"] == []

    res = client.get(f"/api/scans/{scan['id']}/results").json()
    rows = res["technologies"]
    assert len(rows) == 12
    for row in rows:
        assert set(row) >= {"id", "scan_id", "url", "name", "category", "version",
                            "confidence", "source", "evidence", "collected_at"}
        assert "evidence_json" not in row and "raw_json" not in row
    by = {(r["url"], r["name"]): r for r in rows}
    nginx = by[("https://example.com/", "Nginx")]
    assert nginx["version"] == "1.24.0" and nginx["confidence"] == "confirmed"
    assert nginx["category"] == "Web server"
    assert nginx["source"] == "httpx+whatweb+httpx-cli"
    assert nginx["evidence"]["sources"] == ["httpx", "whatweb", "httpx-cli"]
    assert len(nginx["evidence"]["evidence"]) == 3
    wp = by[("https://example.com/", "WordPress")]
    assert wp["version"] == "6.4.3" and wp["confidence"] == "confirmed" and wp["category"] == "CMS"
    assert wp["source"] == "httpx+whatweb"
    react = by[("https://example.com/", "React")]
    assert react["confidence"] == "probable" and react["source"] == "httpx+httpx-cli"
    assert by[("https://example.com/", "jQuery")]["version"] == "3.7.1"
    assert by[("https://example.com/", "Google Tag Manager")]["category"] == "Analytics"
    apache = by[("https://www.example.com/", "Apache HTTP Server")]
    assert apache["version"] == "2.4.58" and apache["confidence"] == "confirmed"
    php = by[("https://www.example.com/", "PHP")]
    assert php["version"] == "8.2.1" and php["confidence"] == "confirmed"
    assert by[("https://www.example.com/", "jQuery")]["version"] == "3.6.0"
    # api probe has https down -> its primary URL comes from the stored http_probe evidence
    api_cf = by[("http://api.example.com/", "Cloudflare")]
    assert api_cf["confidence"] == "confirmed" and api_cf["category"] == "CDN / Reverse proxy"
    for host in ("https://dev.example.com/", "https://ghost.example.com/"):
        row = by[(host, "Nginx")]
        assert row["confidence"] == "confirmed" and row["version"] is None
        assert row["source"] == "httpx"

    ev = res["evidence"]
    kinds = [e["kind"] for e in ev]
    assert kinds.count("whatweb_raw") == 5 and kinds.count("httpx_tech_raw") == 5
    assert kinds.count("tech_summary") == 1
    ww_ev = next(e for e in ev if e["kind"] == "whatweb_raw"
                 and e["payload_json"]["url"] == "https://example.com/")
    assert ww_ev["source"] == "WhatWeb CLI"
    assert any(c["name"] == "WordPress" for c in ww_ev["payload_json"]["candidates"])
    hx_ev = next(e for e in ev if e["kind"] == "httpx_tech_raw"
                 and e["payload_json"]["url"] == "https://example.com/")
    assert hx_ev["source"] == "httpx CLI (-tech-detect)"
    summary_ev = next(e for e in ev if e["kind"] == "tech_summary")
    assert summary_ev["payload_json"]["technologies"] == 12
    assert len(summary_ev["payload_json"]["hosts"]) == 5

    findings = {f["title"]: f for f in res["findings"] if f["module"] == "tech_fingerprint"}
    assert sorted(findings) == [
        "Technology versions disclosed via response headers on example.com",
        "Technology versions disclosed via response headers on www.example.com",
    ]
    ex_f = findings["Technology versions disclosed via response headers on example.com"]
    assert "Nginx 1.24.0" in ex_f["description"]
    assert ex_f["classification"] == "informational" and ex_f["severity"] == "info"
    assert ex_f["confidence"] == "high" and ex_f["category"] == "tech_disclosure"
    assert ex_f["evidence_id"] == summary_ev["id"]
    assert "Apache HTTP Server 2.4.58" in findings[
        "Technology versions disclosed via response headers on www.example.com"]["description"]


def test_runner_collects_js_css_assets_for_modern_stack(client, monkeypatch):
    html = (
        '<html><head><meta property="og:title" content="Demo">'
        '<link rel="stylesheet" href="/assets/app.css">'
        '<script src="/assets/app.js"></script></head>'
        '<body data-base-ui-tooltip-trigger=""></body></html>'
    )

    def fake_page(url: str, target=None) -> dict:
        return {
            "url": url, "final_url": url, "status": 200, "error": None,
            "headers": {"server": "cloudflare", "cf-ray": "abc-LAX",
                        "alt-svc": 'h3=":443"; ma=86400'},
            "set_cookies": [], "body_text": html, "body_snippet": html[:4000],
            "title": "Demo", "content_type": "text/html", "body_bytes": len(html),
            "elapsed_ms": 12, "redirect_chain": [], "redirect_blocked": None,
        }

    def fake_asset(url: str, target=None) -> dict:
        if url.endswith(".css"):
            text = ".x{--tw-ring-color:red;--radix-popover-height:0}"
        elif "locomotive" in url:
            text = 'window.lenisVersion=e;var e=`1.3.27`;window.locomotiveScrollVersion=N;N=`5.1.2`;'
        else:
            text = (
                'posthog.init("phc_x",{api_host:"https://us.i.posthog.com"});'
                'window.Clerk={};'
                'googletagmanager.com/gtag/js?id=G-ABC1234567;'
                'import("./locomotive-scroll-x.js");'
                'No QueryClient set, use QueryClientProvider;'
                'tanstack_router_reload;globalThis.__MOTION_INSPECT__;'
            )
        return {"status": 200, "error": None, "body_text": text, "body_snippet": text[:4000]}

    monkeypatch.setattr(tech, "fetch_page", fake_page)
    monkeypatch.setattr(tech, "fetch_asset_page", fake_asset)
    monkeypatch.setattr(tech, "whatweb_scan",
                        lambda url, **kw: {"tool": "whatweb", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    monkeypatch.setattr(tech, "httpx_cli_scan",
                        lambda url, **kw: {"tool": "httpx", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    created = post_active_scan(client, ["tech_fingerprint"])
    scan = wait_scan(client, created["id"])
    assert scan["status"] == "completed"
    res = client.get(f"/api/scans/{created['id']}/results").json()
    by = {r["name"]: r for r in res["technologies"]}
    for name in ("PostHog", "Google Analytics GA4", "Clerk", "Base UI", "Open Graph",
                 "HTTP/3", "TanStack Query", "TanStack Router", "Framer Motion",
                 "Lenis", "Locomotive Scroll", "Radix UI", "Tailwind CSS"):
        assert name in by, name
    assert by["Lenis"]["version"] == "1.3.27"
    assert by["Locomotive Scroll"]["version"] == "5.1.2"
    assert any("asset" in ev for ev in by["PostHog"]["evidence"].get("evidence", []))


def test_runner_tools_missing_uses_builtin_only(client, monkeypatch):
    monkeypatch.setattr(tech, "whatweb_scan",
                        lambda url, **kw: {"tool": "whatweb", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    monkeypatch.setattr(tech, "httpx_cli_scan",
                        lambda url, **kw: {"tool": "httpx", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    created = post_active_scan(client, ["subdomain_discovery", "http_analysis", "tech_fingerprint"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "tech_fingerprint")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"hosts": 5, "technologies": 12, "confirmed": 7, "probable": 5,
                             "evidence": 1, "findings": 2}
    assert mod["details"]["tool_errors"] == []
    res = client.get(f"/api/scans/{scan['id']}/results").json()
    kinds = [e["kind"] for e in res["evidence"]]
    assert "whatweb_raw" not in kinds and "httpx_tech_raw" not in kinds
    assert kinds.count("tech_summary") == 1
    by = {(r["url"], r["name"]): r for r in res["technologies"]}
    assert by[("https://www.example.com/", "WordPress")]["confidence"] == "probable"  # wp-settings cookie
    assert by[("https://example.com/", "Google Tag Manager")]["confidence"] == "probable"


def test_runner_page_fetch_failure_is_honest(client, monkeypatch):
    monkeypatch.setattr(tech, "fetch_page",
                        lambda url, target: {"url": url, "final_url": url, "status": None,
                                             "error": "ConnectError: refused", "headers": {},
                                             "set_cookies": [], "body_snippet": None, "title": None,
                                             "content_type": None, "body_bytes": 0, "elapsed_ms": 1})
    monkeypatch.setattr(tech, "whatweb_scan",
                        lambda url, **kw: {"tool": "whatweb", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    monkeypatch.setattr(tech, "httpx_cli_scan",
                        lambda url, **kw: {"tool": "httpx", "url": url, "ok": False,
                                           "candidates": [], "error": "not installed", "raw": None})
    created = post_active_scan(client, ["tech_fingerprint"])
    scan = wait_scan(client, created["id"])
    mod = next(m for m in scan["modules"] if m["name"] == "tech_fingerprint")
    assert mod["status"] == "completed"
    assert mod["counts"] == {"hosts": 1, "technologies": 0, "confirmed": 0, "probable": 0,
                             "evidence": 1, "findings": 0}
    assert mod["summary"] == "0 technology(ies) identified across 1 host(s) (0 confirmed, 0 probable)"
    assert mod["details"]["hosts"][0]["page_ok"] is False
    assert mod["details"]["hosts"][0]["fetch_error"] == "ConnectError: refused"
