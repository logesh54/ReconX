"""Pydantic request/response schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ScanCreate(_Strict):
    target: str = Field(min_length=1, max_length=320)
    profile: str = Field(default="quick_recon", max_length=48)
    mode: Literal["passive", "active"] = "passive"
    authorized: bool = False
    modules: list[str] | None = None
    scope_note: str | None = Field(default=None, max_length=500)
    note: str | None = Field(default=None, max_length=500)
    label: str | None = Field(default=None, max_length=120)
    requested_by: Literal["web", "cli"] = "web"


class SettingsUpdate(BaseModel):
    updates: dict[str, Any]


class ReportGenerate(BaseModel):
    """Optional report generation options (defaults to all formats)."""

    formats: list[str] | None = None


class LoginRequest(_Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class PasswordChangeRequest(_Strict):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=1, max_length=256)


class UserCreate(_Strict):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)
    display_name: str = Field(default="", max_length=120)
    is_super_admin: bool = False


class UserSuperAdminUpdate(_Strict):
    is_super_admin: bool


class ClientCreate(_Strict):
    name: str = Field(min_length=1, max_length=160)
    slug: str = Field(min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=2000)


class ProjectCreate(_Strict):
    name: str = Field(min_length=1, max_length=160)
    slug: str = Field(min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=2000)


class ClientMembershipCreate(_Strict):
    user_id: int = Field(ge=1)
    role: Literal["security_admin", "client_admin", "client_viewer"]


class ProjectMembershipCreate(_Strict):
    user_id: int = Field(ge=1)


class ExportCreate(_Strict):
    scan_ids: list[int] | None = Field(default=None, max_length=200)
