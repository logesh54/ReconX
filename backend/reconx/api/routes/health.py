"""Health + runtime status."""

from __future__ import annotations

import os
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Request
from sqlalchemy import text

from ... import PHASE, __version__
from ...db.migrate import head_revision
from ...paths import database_url
from ..serialize import iso

router = APIRouter(tags=["system"])


@router.get("/health")
def health(request: Request) -> dict:
    app = request.app
    revision = None
    db_ok = True
    try:
        with app.state.session_factory() as db:
            revision = db.execute(text("SELECT version_num FROM alembic_version")).scalar()
    except Exception as exc:  # pragma: no cover - degraded state
        db_ok = False
        revision = f"error: {type(exc).__name__}"
    started = getattr(app.state, "started_at", None)
    orch = getattr(app.state, "orchestrator", None)
    return {
        "status": "ok" if db_ok else "degraded",
        "app": "reconx",
        "version": __version__,
        "phase": PHASE,
        "instance_id": app.state.instance_id,
        "pid": os.getpid(),
        "started_at": iso(datetime.fromtimestamp(started, tz=timezone.utc)) if started else None,
        "uptime_s": round(time.time() - started, 2) if started else 0,
        "db": {
            "ok": db_ok,
            "revision": revision,
            "head": head_revision(),
            "target": database_url().split("://")[0] if "sqlite" not in database_url() else "sqlite",
        },
        "orchestrator": {"active_scans": orch.active_scans if orch is not None else 0},
    }
