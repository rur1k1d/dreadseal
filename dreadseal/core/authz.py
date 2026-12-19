from __future__ import annotations

from dataclasses import dataclass

from dreadseal.core.models import AuthzContext, CheckResult, SafetyTier
from dreadseal.core.scope import evaluate_target


class AuthzError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class AuthzDecision:
    ok: bool
    reason: str
    tier: SafetyTier


def evaluate_authorization(
    context: AuthzContext,
    requested_tier: SafetyTier,
    target: str | None = None,
    profile_allows_credentialed_read: bool = False,
    profile_allows_active: bool = False,
) -> CheckResult:
    if not context.i_have_authorization:
        return CheckResult.failed("authorization confirmation required (--i-have-authorization)")

    engagement_id = context.engagement_id.strip()
    if not engagement_id:
        return CheckResult.failed("engagement id is required")
    if engagement_id != context.scope.engagement_id:
        return CheckResult.failed("engagement id does not match scope")

    if target is not None:
        scope_result = evaluate_target(context.scope, target)
        if not scope_result.ok:
            return CheckResult.failed(
                f"scope check failed: {scope_result.reason}",
                {"scope": scope_result.details},
            )

    if requested_tier == SafetyTier.READ_ONLY:
        return CheckResult.passed("authorized for read_only")

    if requested_tier == SafetyTier.CREDENTIALED_READ:
        if not profile_allows_credentialed_read:
            return CheckResult.failed("profile does not allow credentialed_read")
        if not context.allow_credentialed_read:
            return CheckResult.failed("credentialed_read requires explicit opt-in")
        return CheckResult.passed("authorized for credentialed_read")

    if requested_tier == SafetyTier.ACTIVE:
        if not profile_allows_active:
            return CheckResult.failed("profile does not allow active tier")
        if not context.enable_active:
            return CheckResult.failed("active tier requires explicit --enable-active")
        return CheckResult.passed("authorized for active")

    return CheckResult.failed("unknown safety tier")
