"""Reconnaissance module registry.

Phase 1 ships one real builtin module (`scope_check`). Later phases register
their modules in `reconx.modules.builtin.*` without touching the core.
"""

from .registry import (  # noqa: F401
    all_specs,
    get_runner,
    get_spec,
    plan_modules,
    register,
    registered_names,
    unregister,
)
from .base import ModuleContext, ModuleResult, ModuleSpec, ScopeError  # noqa: F401


def load_builtin() -> None:
    from . import builtin  # noqa: F401  (import registers builtin modules)


load_builtin()
