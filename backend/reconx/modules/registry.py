"""Module registry - adding a module must not require touching the core."""

from __future__ import annotations

from typing import Callable

from ..core import profiles as profiles_mod
from .base import ModuleContext, ModuleResult, ModuleSpec

_SPECS: dict[str, ModuleSpec] = {}
_RUNNERS: dict[str, Callable[[ModuleContext], ModuleResult]] = {}


def register(spec: ModuleSpec, runner: Callable[[ModuleContext], ModuleResult]) -> None:
    _SPECS[spec.name] = spec
    _RUNNERS[spec.name] = runner


def unregister(name: str) -> None:
    _SPECS.pop(name, None)
    _RUNNERS.pop(name, None)


def get_spec(name: str) -> ModuleSpec | None:
    return _SPECS.get(name)


def get_runner(name: str) -> Callable[[ModuleContext], ModuleResult] | None:
    return _RUNNERS.get(name)


def registered_names() -> list[str]:
    return [s.name for s in all_specs()]


def all_specs() -> list[ModuleSpec]:
    return sorted(_SPECS.values(), key=lambda s: (s.order, s.name))


def plan_modules(profile_id: str, mode: str, custom_modules: list[str] | None = None
                 ) -> tuple[list[ModuleSpec], list[str], list[str]]:
    """Resolve a profile into the modules that will actually run.

    Returns (planned, unavailable, filtered_out):
      planned       registered specs that run for this mode, execution order
      unavailable   profile-declared modules not registered in this build
      filtered_out  registered modules excluded because mode=passive
    """
    prof = profiles_mod.get_profile(profile_id)
    if prof is None:
        raise ValueError(f"Unknown profile: {profile_id}")
    if mode not in ("passive", "active"):
        raise ValueError(f"Invalid mode: {mode}")

    if profile_id == "custom":
        declared = ["scope_check", *[m for m in (custom_modules or []) if m != "scope_check"]]
    else:
        declared = list(prof.modules)

    seen: set[str] = set()
    planned: list[ModuleSpec] = []
    unavailable: list[str] = []
    filtered: list[str] = []
    for name in declared:
        if name in seen:
            continue
        seen.add(name)
        spec = _SPECS.get(name)
        if spec is None:
            unavailable.append(name)
            continue
        if mode == "passive" and spec.activity != "passive":
            filtered.append(name)
            continue
        planned.append(spec)
    planned.sort(key=lambda s: (0 if s.name == "scope_check" else 1, s.order, s.name))
    return planned, unavailable, filtered
