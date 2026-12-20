"""FastAPI application factory.

Security defaults:
  * intended to bind 127.0.0.1 only (server.py)
  * Host header allowlist -> DNS-rebinding protection (421 on foreign Host)
  * Origin check on mutating requests -> blocks cross-origin writes (403)
  * per-client rate limit on mutating requests (429)
  * strict CSP + no-sniff / deny-framing headers on every response
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from collections import deque
from collections.abc import Iterable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from urllib.parse import urlsplit

from .. import APP_NAME, __version__
from ..config import AppConfig, load_config
from ..core import settings as settings_mod
from ..core.orchestrator import Orchestrator
from ..db.base import make_engine, make_session_factory
from ..db.migrate import upgrade
from ..logging_setup import setup_logging
from ..paths import ensure_data_dirs, frontend_dist
from .routes import audit as audit_routes
from .routes import dashboard, health, intel, meta, reports, scans
from .routes import settings as settings_routes

log = logging.getLogger("reconx.api")

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
LOCAL_HOSTNAMES = {"127.0.0.1", "localhost", "::1", "[::1]"}
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
)


def _hostname_of(host_header: str) -> str:
    h = (host_header or "").strip().lower()
    if h.startswith("["):
        end = h.find("]")
        return h[: end + 1] if end != -1 else h
    return h.rsplit(":", 1)[0] if ":" in h else h


def create_app(
    *,
    config: AppConfig | None = None,
    allowed_hosts: Iterable[str] | None = None,
    auto_migrate: bool = True,
    mutation_rate_limit: int | None = None,
    instance_id: str | None = None,
) -> FastAPI:
    cfg = config or load_config()
    # The launcher passes RECONX_INSTANCE_ID so /api/health proves "this process is
    # the server I started" - a foreign service on the same port cannot spoof it.
    inst = instance_id or os.environ.get("RECONX_INSTANCE_ID") or uuid.uuid4().hex

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ensure_data_dirs()
        setup_logging(cfg.log_level)
        if auto_migrate:
            res = upgrade()
            log.info(
                "Database ready: revision %s -> %s%s", res["from"], res["to"],
                f" (pre-migration backup: {res['backup']})" if res["backup"] else "",
            )
        engine = make_engine()
        sf = make_session_factory(engine)
        app.state.engine = engine
        app.state.session_factory = sf
        with sf() as db:
            s = settings_mod.get_settings(db)
        override = getattr(app.state, "_rate_limit_override", None)
        app.state.rate_limit = int(
            override or s.get("limits.mutations_per_minute", 120)
        )
        orch = Orchestrator(sf, max_concurrency=int(s.get("scan.max_concurrent_scans", 2)))
        recovered = await orch.startup()
        app.state.orchestrator = orch
        app.state.started_at = time.time()
        log.info(
            "ReconX %s started pid=%s instance=%s mutation_rate_limit=%s recovered_scans=%s",
            __version__, os.getpid(), inst, app.state.rate_limit, recovered,
        )
        try:
            yield
        finally:
            await orch.shutdown()
            engine.dispose()
            log.info("ReconX stopped pid=%s", os.getpid())

    app = FastAPI(
        title="ReconX",
        version=__version__,
        description="Local domain & IP intelligence reconnaissance platform",
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.instance_id = inst
    app.state._rate_limit_override = mutation_rate_limit

    if allowed_hosts is not None:
        allow_hosts = {h.lower() for h in allowed_hosts}
    else:
        # Loopback-only by design: the dashboard is unauthenticated.
        allow_hosts = set(LOCAL_HOSTNAMES)
    origin_hosts = {h.strip("[]") for h in allow_hosts}
    buckets: dict[str, deque[float]] = {}

    @app.middleware("http")
    async def security_guard(request: Request, call_next):
        hostname = _hostname_of(request.headers.get("host", ""))
        if hostname not in allow_hosts:
            return JSONResponse(
                status_code=421,
                content={"detail": {"code": "invalid_host",
                                    "message": "Request Host header is not allowed (DNS rebinding protection)."}},
            )
        if request.method in MUTATING:
            origin = (request.headers.get("origin") or "").strip()
            if origin:
                # An opaque ("null") origin comes from sandboxed iframes/data: pages; reject it
                # just like any other foreign origin so browser CSRF cannot reach localhost.
                try:
                    parsed_origin = urlsplit(origin)
                    origin_host = (parsed_origin.hostname or "").lower()
                    origin_scheme = parsed_origin.scheme.lower()
                except ValueError:
                    origin_host, origin_scheme = "", ""
                if origin.lower() == "null" or origin_scheme not in ("http", "https") or origin_host not in origin_hosts:
                    return JSONResponse(
                        status_code=403,
                        content={"detail": {"code": "invalid_origin",
                                            "message": "Cross-origin write requests are not allowed."}},
                    )
            client = request.client.host if request.client else "local"
            now = time.monotonic()
            dq = buckets.setdefault(client, deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            limit = int(getattr(request.app.state, "rate_limit", 120) or 120)
            if len(dq) >= limit:
                return JSONResponse(
                    status_code=429, headers={"Retry-After": "60"},
                    content={"detail": {"code": "rate_limited",
                                        "message": f"Too many write requests (limit {limit}/minute)."}},
                )
            dq.append(now)

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", CSP)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError):
        errs = exc.errors()
        first = errs[0] if errs else {}
        loc = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        msg = first.get("msg", "Invalid request")
        return JSONResponse(
            status_code=422,
            content={"detail": {"code": "validation_error",
                                "message": f"{loc}: {msg}" if loc else msg}},
        )

    for r in (health.router, meta.router, dashboard.router, intel.router, scans.router,
              settings_routes.router, audit_routes.router, reports.router):
        app.include_router(r, prefix="/api")

    # ---- static frontend (SPA) ----
    dist = frontend_dist()
    dist_ok = (dist / "index.html").is_file()
    if dist_ok and (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=str(dist / "assets")), name="assets")
    dist_root = dist.resolve() if dist_ok else None

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_or_info(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail={"code": "not_found", "message": "Unknown API endpoint."})
        if dist_ok and dist_root is not None:
            if full_path:
                cand = (dist / full_path).resolve()
                if dist_root in cand.parents and cand.is_file():
                    return FileResponse(cand)
            return FileResponse(dist / "index.html")
        if full_path in ("", "index.html"):
            return JSONResponse({
                "app": APP_NAME, "version": __version__,
                "message": "ReconX backend is running. Frontend not built yet "
                           "(cd frontend && npm ci && npm run build).",
                "health": "/api/health",
            })
        raise HTTPException(status_code=404, detail={"code": "not_found", "message": "Not found."})

    return app
