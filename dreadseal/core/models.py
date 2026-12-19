from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any


class SafetyTier(StrEnum):
    READ_ONLY = "read_only"
    CREDENTIALED_READ = "credentialed_read"
    ACTIVE = "active"


class ModuleCategory(StrEnum):
    RECON = "recon"
    AUDIT = "audit"
    REPORT = "report"
    ACTIVE = "active"


class CheckStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"


class RunStatus(StrEnum):
    PLANNED = "planned"
    SKIPPED = "skipped"
    OK = "ok"
    ERROR = "error"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def utc_now() -> datetime:
    return datetime.now(UTC)


def _redacted_mapping(values: Mapping[str, Any] | None) -> dict[str, Any]:
    if not values:
        return {}
    redacted: dict[str, Any] = {}
    for key, value in values.items():
        lowered = key.lower()
        if any(
            token in lowered
            for token in ("password", "secret", "token", "hash", "key", "ccache", "kirbi")
        ):
            redacted[key] = "<redacted>"
        else:
            redacted[key] = value
    return redacted


@dataclass(frozen=True, slots=True)
class Target:
    target_id: str
    kind: str
    value: str
    source: str = "scope"


@dataclass(frozen=True, slots=True)
class Scope:
    engagement_id: str
    domains: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    ips: tuple[str, ...] = ()
    cidrs: tuple[str, ...] = ()
    denied_hosts: tuple[str, ...] = ()
    denied_ips: tuple[str, ...] = ()
    denied_cidrs: tuple[str, ...] = ()
    max_targets: int = 64

    def target_values(self) -> tuple[str, ...]:
        return self.domains + self.hosts + self.ips + self.cidrs


@dataclass(frozen=True, slots=True)
class AuthzContext:
    scope: Scope
    i_have_authorization: bool
    engagement_id: str
    profile: str
    allow_credentialed_read: bool = False
    enable_active: bool = False
    dry_run: bool = True


@dataclass(frozen=True, slots=True)
class CheckResult:
    ok: bool
    status: CheckStatus
    reason: str
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def passed(cls, reason: str = "ok", details: Mapping[str, Any] | None = None) -> CheckResult:
        return cls(ok=True, status=CheckStatus.PASS, reason=reason, details=dict(details or {}))

    @classmethod
    def failed(cls, reason: str, details: Mapping[str, Any] | None = None) -> CheckResult:
        return cls(ok=False, status=CheckStatus.FAIL, reason=reason, details=dict(details or {}))


@dataclass(frozen=True, slots=True)
class Finding:
    id: str
    module_id: str
    severity: Severity
    confidence: str
    title: str
    description: str
    affected: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    remediation: str = ""
    tags: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Evidence:
    id: str
    kind: str
    ref: str
    created_at: datetime = field(default_factory=utc_now)
    redacted: bool = True
    hash: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        safe_meta = _redacted_mapping(self.metadata)
        return (
            f"Evidence(id={self.id!r}, kind={self.kind!r}, ref={self.ref!r}, "
            f"created_at={self.created_at!r}, redacted={self.redacted!r}, "
            f"hash={self.hash!r}, metadata={safe_meta!r})"
        )


@dataclass(frozen=True, slots=True)
class ModuleResult:
    module_id: str
    target: str
    status: RunStatus
    started_at: datetime = field(default_factory=utc_now)
    finished_at: datetime = field(default_factory=utc_now)
    findings: tuple[Finding, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    errors: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RunPlan:
    profile: str
    dry_run: bool
    targets: tuple[Target, ...]
    modules: tuple[str, ...]
    checks: tuple[CheckResult, ...] = ()
    notes: tuple[str, ...] = ()
