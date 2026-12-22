"""Capabilities metadata: profiles, modules, external tools."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from ..deps import get_auth

from ... import PHASE, __version__
from ...core.profiles import PROFILES
from ...core.tools import discover_tools
from ...modules import registry

router = APIRouter(tags=["system"])


@router.get("/meta")
def meta(refresh_tools: bool = False, auth=Depends(get_auth)) -> dict:
    modules = [
        {
            "name": s.name,
            "title": s.title,
            "description": s.description,
            "activity": s.activity,
            "phase": s.phase,
            "needs_authorization": s.needs_authorization,
        }
        for s in registry.all_specs()
    ]
    profiles = []
    for p in PROFILES:
        planned, unavailable, filtered = registry.plan_modules(p.id, p.default_mode)
        profiles.append({
            "id": p.id,
            "title": p.title,
            "description": p.description,
            "default_mode": p.default_mode,
            "icon": p.icon,
            "modules": [s.name for s in planned],
            "unavailable": unavailable,
            "filtered_in_passive": filtered,
        })
    return {
        "app": "reconx",
        "version": __version__,
        "phase": PHASE,
        "profiles": profiles,
        "modules": modules,
        "tools": discover_tools(refresh=refresh_tools),
    }
