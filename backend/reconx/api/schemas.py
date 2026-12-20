"""Pydantic request/response schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class ScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=320)
    profile: str = Field(default="quick_recon", max_length=48)
    mode: Literal["passive", "active"] = "passive"
    authorized: bool = False
    modules: list[str] | None = None
    scope_note: str | None = Field(default=None, max_length=500)
    label: str | None = Field(default=None, max_length=120)
    requested_by: Literal["web", "cli"] = "web"


class SettingsUpdate(BaseModel):
    updates: dict[str, Any]


class ReportGenerate(BaseModel):
    """Optional report generation options (defaults to all formats)."""
    formats: list[str] | None = None
