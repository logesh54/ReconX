"""Target & scope validation module (Phase 1 builtin module).

Real, functional module: re-validates target syntax, allowlist scope and
authorization at run time and stores the validation as evidence.
"""

from __future__ import annotations

from ..base import ModuleContext, ModuleResult, ModuleSpec, ScopeError
from ..registry import register
from ...core.validation import target_allowed

SPEC = ModuleSpec(
    name="scope_check",
    title="Target & scope validation",
    description="Validates target syntax, allowlist scope and authorization before reconnaissance runs.",
    activity="passive",
    phase=1,
    order=0,
    timeout_s=30,
)


def run(ctx: ModuleContext) -> ModuleResult:
    t = ctx.target
    allow = ctx.settings.get("security.allowed_targets", []) or []
    if not target_allowed(t, allow):
        raise ScopeError(
            f"Target {t.value} is outside the authorized scope. Add it to "
            "security.allowed_targets in Settings if you are authorized to test it."
        )
    if ctx.mode == "active" and not ctx.authorized:
        raise ScopeError("Active reconnaissance requires explicit authorization confirmation.")

    evidence_id = ctx.record_evidence(
        "target_validation",
        {
            "target": t.as_dict(),
            "mode": ctx.mode,
            "profile": ctx.profile,
            "authorized": ctx.authorized,
            "allowlisted_non_public": (not t.is_global) and target_allowed(t, allow),
            "validator": "reconx.validation.v1",
        },
        source="reconx.validation",
        note="Syntactic + scope validation of the scan target",
    )
    ctx.log(
        f"Target {t.value} validated: kind={t.kind} public={t.is_global} "
        f"flags={','.join(t.flags) or 'none'} mode={ctx.mode} authorized={ctx.authorized}"
    )
    scope_desc = "public" if t.is_global else "allowlisted non-public"
    return ModuleResult(
        status="completed",
        summary=f"{t.kind} target validated ({scope_desc}); mode={ctx.mode}",
        counts={"evidence": 1},
        details={"target": t.as_dict(), "evidence_id": evidence_id},
    )


register(SPEC, run)
