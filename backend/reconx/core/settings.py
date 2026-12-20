"""Application settings service (DB-backed, secret-aware)."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..db.base import make_engine, make_session_factory
from ..db.models import ApplicationSetting, utcnow
from .validation import normalize_allowlist

MASK = "••••••••"

PROFILE_CHOICES = (
    "quick_recon", "full_passive", "domain_intelligence",
    "ip_intelligence", "infrastructure_discovery", "custom",
)

# key -> metadata. type: int | str | list_str
SETTING_DEFS: dict[str, dict[str, Any]] = {
    "security.allowed_targets": {
        "type": "list_str", "default": [], "label": "Allowed non-public targets",
        "help": "CIDRs, IPs, domains or *.domain wildcards allowed in addition to public targets.",
        "group": "security",
    },
    "scan.max_concurrent_scans": {
        "type": "int", "default": 2, "min": 1, "max": 10, "label": "Max concurrent scans",
        "help": "How many scans may run at the same time.", "group": "scanning",
    },
    "scan.default_profile": {
        "type": "str", "default": "quick_recon", "choices": PROFILE_CHOICES,
        "label": "Default scan profile", "help": "Profile used when none is specified.",
        "group": "scanning",
    },
    "scan.module_timeout_s": {
        "type": "int", "default": 120, "min": 5, "max": 1800, "label": "Default module timeout (s)",
        "help": "Upper bound for a single reconnaissance module.", "group": "scanning",
    },
    "api.ipinfo_token": {
        "type": "str", "default": "", "secret": True, "label": "IPinfo API token (optional)",
        "help": "Optional token for ipinfo.io; basic IP intelligence works without it.",
        "group": "integrations",
    },
    "api.shodan_api_key": {
        "type": "str", "default": "", "secret": True, "label": "Shodan API key (optional)",
        "help": "Optional; not required by any Phase 1-5 module.", "group": "integrations",
    },
    "backup.retention": {
        "type": "int", "default": 10, "min": 1, "max": 50, "label": "Backups to keep",
        "help": "Older database backups are pruned automatically.", "group": "database",
    },
    "limits.mutations_per_minute": {
        "type": "int", "default": 120, "min": 10, "max": 1000, "label": "Write requests / minute",
        "help": "Rate limit for POST/PUT/PATCH/DELETE requests (per client).", "group": "security",
    },
}


class SettingsError(ValueError):
    def __init__(self, message: str, key: str | None = None):
        super().__init__(message)
        self.message = message
        self.key = key


def _default(key: str) -> Any:
    return SETTING_DEFS[key]["default"]


def _coerce(key: str, value: Any) -> Any:
    meta = SETTING_DEFS[key]
    typ = meta["type"]
    if typ == "int":
        if isinstance(value, bool):
            raise SettingsError(f"{key} must be an integer.", key)
        try:
            iv = int(value)
        except (TypeError, ValueError):
            raise SettingsError(f"{key} must be an integer.", key) from None
        if "min" in meta and iv < meta["min"]:
            raise SettingsError(f"{key} must be >= {meta['min']}.", key)
        if "max" in meta and iv > meta["max"]:
            raise SettingsError(f"{key} must be <= {meta['max']}.", key)
        return iv
    if typ == "list_str":
        if isinstance(value, str):
            value = [v for v in (x.strip() for x in value.replace(",", "\n").splitlines()) if v]
        if not isinstance(value, (list, tuple)) or any(not isinstance(v, str) for v in value):
            raise SettingsError(f"{key} must be a list of strings.", key)
        if key == "security.allowed_targets":
            return normalize_allowlist(value)
        return [v.strip() for v in value if v.strip()]
    # str
    sv = "" if value is None else str(value).strip()
    if "choices" in meta and sv not in meta["choices"]:
        raise SettingsError(f"{key} must be one of: {', '.join(meta['choices'])}.", key)
    return sv


def _open_session(db: Session | None):
    if db is not None:
        return db, False
    engine = make_engine()
    session = make_session_factory(engine)()
    return session, True


def get_setting(db: Session | None, key: str) -> Any:
    if key not in SETTING_DEFS:
        raise KeyError(key)
    session, owned = _open_session(db)
    try:
        row = session.get(ApplicationSetting, key)
        if row is None or row.value_json is None:
            return _default(key)
        return row.value_json
    except Exception:
        return _default(key)
    finally:
        if owned:
            session.close()


def get_settings(db: Session | None) -> dict[str, Any]:
    session, owned = _open_session(db)
    try:
        merged = {k: _default(k) for k in SETTING_DEFS}
        try:
            rows = session.query(ApplicationSetting).all()
        except Exception:
            rows = []
        for row in rows:
            if row.key in merged and row.value_json is not None:
                merged[row.key] = row.value_json
        return merged
    finally:
        if owned:
            session.close()


def set_settings(db: Session, updates: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(updates, dict) or not updates:
        raise SettingsError("No settings provided.")
    coerced: dict[str, Any] = {}
    for key, value in updates.items():
        if key not in SETTING_DEFS:
            raise SettingsError(f"Unknown setting: {key}", key)
        coerced[key] = _coerce(key, value)

    for key, value in coerced.items():
        meta = SETTING_DEFS[key]
        row = db.get(ApplicationSetting, key)
        if row is None:
            row = ApplicationSetting(key=key, value_json=value,
                                     is_secret=bool(meta.get("secret", False)), updated_at=utcnow())
            db.add(row)
        else:
            row.value_json = value
            row.updated_at = utcnow()
    return coerced


def settings_view(db: Session) -> list[dict[str, Any]]:
    """Masked, UI-friendly view of every known setting."""
    current = get_settings(db)
    out = []
    for key, meta in SETTING_DEFS.items():
        raw = current[key]
        secret = bool(meta.get("secret", False))
        if secret:
            shown = MASK if raw else ""
        else:
            shown = raw
        out.append({
            "key": key,
            "value": shown,
            "is_secret": secret,
            "is_set": bool(raw) if secret else True,
            "label": meta["label"],
            "help": meta["help"],
            "group": meta["group"],
            "type": meta["type"],
            "choices": list(meta.get("choices", [])),
            "min": meta.get("min"),
            "max": meta.get("max"),
        })
    return out
