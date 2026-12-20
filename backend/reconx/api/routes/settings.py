"""Settings API (secrets are always masked on read)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...core.audit import audit
from ...core.settings import SettingsError, set_settings, settings_view
from ..deps import get_db
from ..schemas import SettingsUpdate

router = APIRouter(tags=["settings"])


@router.get("/settings")
def get_settings_route(db: Session = Depends(get_db)) -> dict:
    return {"items": settings_view(db)}


@router.put("/settings")
def put_settings(payload: SettingsUpdate, request: Request, db: Session = Depends(get_db)) -> dict:
    try:
        coerced = set_settings(db, payload.updates)
    except SettingsError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_setting", "message": exc.message, "key": exc.key},
        ) from None
    # Never audit secret values - only which keys changed.
    audit(
        db, "settings.update", actor="web", object_type="setting",
        object_id=",".join(sorted(coerced)),
        detail={"keys": sorted(coerced)},
        client=request.client.host if request.client else None,
    )
    db.commit()
    return {"items": settings_view(db), "updated": sorted(coerced)}
