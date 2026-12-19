from __future__ import annotations

from datetime import UTC, datetime
from typing import ClassVar

from dreadseal.core.models import (
    CheckResult,
    ModuleCategory,
    ModuleResult,
    RunStatus,
    SafetyTier,
)
from dreadseal.modules.base import Module, ModuleContext, register_module


@register_module
class ADEnumModule(Module):
    id = "recon.ad_enum"
    name = "AD Enumeration (read-only skeleton)"
    version = "0.1.0"
    category = ModuleCategory.RECON
    safety_tier = SafetyTier.READ_ONLY
    status: ClassVar[str] = "stub"
    requires = {
        "auth": "optional_read_only",
        "network_protocols": ["ldap", "ldaps", "gc"],
        "external_tools": [],
        "privileges": "user_read",
    }
    inputs_schema = {"target": "string (domain/host/ip in scope)"}
    outputs_schema = {"findings": "list[Finding]", "evidence": "list[Evidence]"}

    def preflight(self, context: ModuleContext) -> CheckResult:
        # No target contact. Runner enforces scope/authz before this call.
        target = (context.target or "").strip()
        if not target:
            return CheckResult.failed("target is required")
        if context.dry_run:
            return CheckResult.passed("dry-run preflight ok (no target contact)")
        return CheckResult.passed("preflight ok (no collector configured; execution is safe no-op)")

    def run(self, context: ModuleContext) -> ModuleResult:
        # Read-only skeleton: intentionally performs no network/LDAP contact.
        now = datetime.now(UTC)
        return ModuleResult(
            module_id=self.id,
            target=context.target,
            status=RunStatus.SKIPPED,
            started_at=now,
            finished_at=now,
            findings=(),
            evidence=(),
            errors=(
                "not implemented: read-only ad_enum collector not configured; "
                "no target contact made",
            ),
        )
