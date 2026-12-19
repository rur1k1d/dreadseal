from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from typing import Any

from dreadseal.core.authz import evaluate_authorization
from dreadseal.core.config import ProfileConfig
from dreadseal.core.models import (
    AuthzContext,
    ModuleResult,
    RunPlan,
    RunStatus,
    SafetyTier,
    Scope,
    Target,
)
from dreadseal.core.redact import redact_value
from dreadseal.core.scope import evaluate_target
from dreadseal.modules.base import ModuleContext, ModuleRegistry


class RunnerError(ValueError):
    pass


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _target_from_value(value: str, source: str = "cli") -> Target:
    return Target(target_id=value, kind="auto", value=value, source=source)


def select_modules(registry: ModuleRegistry, profile: ProfileConfig) -> list[str]:
    available = registry.list_ids()
    include = list(profile.include_modules) if profile.include_modules else available
    excluded = set(profile.exclude_modules)
    selected = [m for m in include if m in available and m not in excluded]
    return selected


def _module_selection_notes(registry: ModuleRegistry, profile: ProfileConfig) -> tuple[str, ...]:
    available = set(registry.list_ids())
    notes: list[str] = []
    for module_id in profile.include_modules:
        if module_id not in available:
            notes.append(f"module not registered: {module_id}")
    return tuple(notes)


def build_plan(
    *,
    scope: Scope,
    profile: ProfileConfig,
    registry: ModuleRegistry,
    targets: Iterable[str] | None = None,
    dry_run: bool = True,
) -> RunPlan:
    selected = tuple(select_modules(registry, profile))
    target_values = list(targets) if targets is not None else list(scope.target_values())
    if not target_values:
        raise RunnerError("no targets selected")
    if len(target_values) > scope.max_targets:
        raise RunnerError("target count exceeds scope max_targets")
    plan_targets = tuple(_target_from_value(v) for v in target_values)
    notes = list(_module_selection_notes(registry, profile))
    if dry_run:
        notes.append("dry-run: no target contact")
    return RunPlan(
        profile=profile.name,
        dry_run=dry_run,
        targets=plan_targets,
        modules=selected,
        checks=(),
        notes=tuple(notes),
    )


def _module_tier(module: Any) -> SafetyTier:
    tier = getattr(module, "safety_tier", SafetyTier.READ_ONLY)
    if not isinstance(tier, SafetyTier):
        raise RunnerError(f"module {getattr(module, 'id', '<unknown>')} has invalid safety tier")
    return tier


def run_modules(
    *,
    scope: Scope,
    authz: AuthzContext,
    profile: ProfileConfig,
    registry: ModuleRegistry,
    targets: Iterable[str] | None = None,
    dry_run: bool = True,
) -> list[ModuleResult]:
    if authz.dry_run != dry_run:
        raise RunnerError("dry-run mismatch: authz.dry_run must match run_modules dry_run")
    plan = build_plan(
        scope=scope, profile=profile, registry=registry, targets=targets, dry_run=dry_run
    )
    results: list[ModuleResult] = []

    for target in plan.targets:
        scope_result = evaluate_target(scope, target)
        if not scope_result.ok:
            now = _utc_now()
            results.append(
                ModuleResult(
                    module_id="core.scope",
                    target=target.value,
                    status=RunStatus.ERROR,
                    started_at=now,
                    finished_at=now,
                    errors=(f"scope denied: {scope_result.reason}",),
                )
            )
            continue

        for module_id in plan.modules:
            module = registry.create(module_id)
            tier = _module_tier(module)
            started = _utc_now()

            authz_result = evaluate_authorization(
                authz,
                requested_tier=tier,
                target=target.value,
                profile_allows_credentialed_read=profile.allows_tier(SafetyTier.CREDENTIALED_READ),
                profile_allows_active=profile.allows_tier(SafetyTier.ACTIVE),
            )
            if not authz_result.ok:
                results.append(
                    ModuleResult(
                        module_id=module_id,
                        target=target.value,
                        status=RunStatus.ERROR,
                        started_at=started,
                        finished_at=_utc_now(),
                        errors=(f"authorization denied: {authz_result.reason}",),
                    )
                )
                continue

            ctx = ModuleContext(
                target=target.value,
                scope=scope,
                authz=authz,
                config=profile.raw,
                dry_run=dry_run,
            )
            preflight = module.preflight(ctx)
            if not preflight.ok:
                results.append(
                    ModuleResult(
                        module_id=module_id,
                        target=target.value,
                        status=RunStatus.SKIPPED,
                        started_at=started,
                        finished_at=_utc_now(),
                        errors=(f"preflight failed: {preflight.reason}",),
                    )
                )
                continue

            if dry_run:
                results.append(
                    ModuleResult(
                        module_id=module_id,
                        target=target.value,
                        status=RunStatus.PLANNED,
                        started_at=started,
                        finished_at=_utc_now(),
                        findings=(),
                        evidence=(),
                        errors=(),
                    )
                )
                continue

            try:
                result = module.run(ctx)
            except Exception as exc:  # pragma: no cover - defensive
                result = ModuleResult(
                    module_id=module_id,
                    target=target.value,
                    status=RunStatus.ERROR,
                    started_at=started,
                    finished_at=_utc_now(),
                    errors=(f"module error: {type(exc).__name__}",),
                )
            finally:
                try:
                    module.cleanup()
                except Exception:
                    pass
            results.append(result)

    return results


def result_to_dict(result: ModuleResult) -> dict[str, object]:
    if is_dataclass(result):
        raw = asdict(result)
    else:  # pragma: no cover
        raw = dict(result.__dict__)
    redacted = redact_value(raw)
    if not isinstance(redacted, dict):
        raise RunnerError("redacted module result must be a mapping")
    return {str(key): value for key, value in redacted.items()}
