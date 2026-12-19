from __future__ import annotations

from datetime import UTC, datetime
from importlib import import_module
from typing import Any, ClassVar

from dreadseal.core.authz import evaluate_authorization
from dreadseal.core.models import (
    CheckResult,
    Evidence,
    Finding,
    ModuleCategory,
    ModuleResult,
    RunStatus,
    SafetyTier,
    Severity,
)
from dreadseal.core.scope import _classify_target, evaluate_target
from dreadseal.modules.base import Module, ModuleContext, register_module


def _dependency_available() -> bool:
    try:
        import_module("dns.resolver")
        return True
    except Exception:
        return False


def _build_resolver(nameservers: list[str] | None = None, timeout: float = 2.0) -> Any:
    # Lazy import to avoid hard dependency at module import time.
    dns_resolver = import_module("dns.resolver")
    resolver = dns_resolver.Resolver(configure=True)
    if nameservers:
        resolver.nameservers = list(nameservers)
    # Use the same timeout for per-try and overall lifetime for predictability.
    resolver.timeout = float(timeout)
    resolver.lifetime = float(timeout)
    return resolver


def _resolve_srv(resolver: Any, name: str) -> list[tuple[int, int, int, str]]:
    # Returns (priority, weight, port, target) tuples. Passive lookup only.
    answers = resolver.resolve(name, "SRV")
    records: list[tuple[int, int, int, str]] = []
    for rdata in answers:
        target = str(getattr(rdata, "target", "")).rstrip(".")
        records.append(
            (
                int(getattr(rdata, "priority", 0)),
                int(getattr(rdata, "weight", 0)),
                int(getattr(rdata, "port", 0)),
                target,
            )
        )
    return records


def _is_missing_record_error(exc: Exception) -> bool:
    # Avoid importing dnspython at module import time; classify by known names.
    # Only "record does not exist / no answer" are treated as non-fatal.
    # Timeouts/no-nameservers are operational errors and must fail closed.
    name = type(exc).__name__
    module = type(exc).__module__
    if module.startswith("dns."):
        return name in {"NXDOMAIN", "NoAnswer", "NODATA"}
    return False


def _resolve_addresses(resolver: Any, name: str) -> list[str]:
    addresses: list[str] = []
    for rdtype in ("A", "AAAA"):
        try:
            answers = resolver.resolve(name, rdtype)
        except Exception as exc:
            # Missing record type is normal; keep lookup passive and continue.
            if _is_missing_record_error(exc) or type(exc).__name__ in {
                "NXDOMAIN",
                "NoAnswer",
                "NODATA",
            }:
                continue
            # Other resolver errors should bubble up as generic run failure.
            raise
        for rdata in answers:
            value = getattr(rdata, "address", None)
            if value:
                addresses.append(str(value))
    # Preserve order but remove duplicates.
    seen: set[str] = set()
    unique: list[str] = []
    for addr in addresses:
        if addr not in seen:
            seen.add(addr)
            unique.append(addr)
    return unique


@register_module
class DNSLDAPModule(Module):
    id = "recon.dns_ldap"
    name = "DNS/LDAP SRV discovery (passive)"
    version = "0.1.0"
    category = ModuleCategory.RECON
    safety_tier = SafetyTier.READ_ONLY
    status: ClassVar[str] = "active"
    requires = {
        "auth": "none",
        "network_protocols": ["dns/udp:53"],
        "external_tools": [],
        "python_packages": ["dnspython>=2.6,<3"],
        "privileges": "user",
    }
    inputs_schema = {"target": "string (domain in scope)"}
    outputs_schema = {"findings": "list[Finding]", "evidence": "list[Evidence]"}

    def _dependency_available(self) -> bool:
        return _dependency_available()

    def _build_resolver(self, nameservers: list[str] | None = None, timeout: float = 2.0) -> Any:
        # `timeout` is accepted for API/test seam compatibility.
        _ = timeout
        return _build_resolver(nameservers=nameservers, timeout=timeout)

    def _resolve_srv(self, resolver: Any, name: str) -> list[tuple[int, int, int, str]]:
        return _resolve_srv(resolver, name)

    def _resolve_addresses(self, resolver: Any, name: str) -> list[str]:
        return _resolve_addresses(resolver, name)

    def _config(self, context: ModuleContext) -> dict[str, Any]:
        raw = context.config if isinstance(context.config, dict) else {}
        modules = raw.get("modules", {})
        if not isinstance(modules, dict):
            return {}
        config = modules.get("config", {})
        if not isinstance(config, dict):
            return {}
        mod_cfg = config.get(self.id, {})
        return mod_cfg if isinstance(mod_cfg, dict) else {}

    def _nameservers(self, context: ModuleContext) -> list[str] | None:
        mod_cfg = self._config(context)
        nameservers = mod_cfg.get("nameservers")
        if nameservers is None:
            return None
        if not isinstance(nameservers, list):
            return None
        cleaned = [str(ns).strip() for ns in nameservers if str(ns).strip()]
        return cleaned or None

    def _timeout(self, context: ModuleContext) -> float:
        mod_cfg = self._config(context)
        value = mod_cfg.get("timeout_seconds", 2.0)
        try:
            timeout = float(value)
        except Exception:
            return 2.0
        if timeout <= 0:
            return 2.0
        return timeout

    def preflight(self, context: ModuleContext) -> CheckResult:
        # No target contact. Fail closed on invalid scope/auth/dependency state.
        target = (context.target or "").strip()
        if not target:
            return CheckResult.failed("target is required")

        try:
            kind, normalized = _classify_target(target)
        except Exception:
            return CheckResult.failed("invalid target domain/hostname")

        if kind != "host":
            return CheckResult.failed("target must be a domain/hostname (IP/CIDR not supported)")

        scope_result = evaluate_target(context.scope, normalized)
        if not scope_result.ok:
            reason = scope_result.reason.lower()
            if "denied" in reason:
                return CheckResult.failed("target is denied by scope")
            return CheckResult.failed("target is not in scope allowlist")

        if not context.dry_run and not self._dependency_available():
            return CheckResult.failed("missing dependency: dnspython is required for execution")

        if context.dry_run:
            return CheckResult.passed("dry-run preflight ok (no target contact)")
        return CheckResult.passed("preflight ok")

    def run(self, context: ModuleContext) -> ModuleResult:
        started = datetime.now(UTC)
        target = (context.target or "").strip().lower().rstrip(".")
        try:
            kind, normalized = _classify_target(target)
        except Exception:
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                errors=("invalid target",),
            )

        if kind != "host":
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                errors=("invalid target: domain/hostname required",),
            )

        if context.dry_run or context.authz.dry_run:
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.SKIPPED,
                started_at=started,
                finished_at=finished,
                findings=(),
                evidence=(),
                errors=("dry-run: no target contact",),
            )

        scope_result = evaluate_target(context.scope, normalized)
        if not scope_result.ok:
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                errors=("scope denied",),
            )

        authz_result = evaluate_authorization(
            context.authz,
            requested_tier=self.safety_tier,
            target=normalized,
        )
        if not authz_result.ok:
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                errors=("authorization denied",),
            )

        if not self._dependency_available():
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                errors=("missing dependency: dnspython is required",),
            )

        srv_names = [
            f"_ldap._tcp.{normalized}",
            f"_kerberos._tcp.{normalized}",
            f"_gc._tcp.{normalized}",
        ]

        try:
            try:
                resolver = self._build_resolver(
                    nameservers=self._nameservers(context),
                    timeout=self._timeout(context),
                )
            except TypeError:
                # Test doubles may accept only nameservers.
                resolver = self._build_resolver(nameservers=self._nameservers(context))

            findings: list[Finding] = []
            evidence: list[Evidence] = []
            discovered_hosts: list[str] = []

            for srv_name in srv_names:
                try:
                    records = self._resolve_srv(resolver, srv_name)
                except Exception as exc:
                    # Absence of a SRV record is normal; resolver/transport failures are not.
                    if _is_missing_record_error(exc):
                        records = []
                    else:
                        raise

                if not records:
                    continue

                for priority, weight, port, host in records:
                    host_norm = str(host).strip().lower().rstrip(".")
                    if not host_norm:
                        continue
                    try:
                        host_kind, host_normalized = _classify_target(host_norm)
                    except Exception:
                        continue
                    if host_kind != "host":
                        continue
                    host_scope = evaluate_target(context.scope, host_normalized)
                    if not host_scope.ok:
                        continue
                    if host_normalized not in discovered_hosts:
                        discovered_hosts.append(host_normalized)

                    evidence_id = f"ev-{self.id}-{len(evidence) + 1}"
                    evidence.append(
                        Evidence(
                            id=evidence_id,
                            kind="dns_srv",
                            ref=f"SRV {srv_name} -> {host_normalized}:{port}",
                            created_at=datetime.now(UTC),
                            redacted=True,
                            metadata={
                                "query": srv_name,
                                "target_host": host_normalized,
                                "port": port,
                                "priority": priority,
                                "weight": weight,
                            },
                        )
                    )
                    findings.append(
                        Finding(
                            id=f"{self.id}-srv-{len(findings) + 1}",
                            module_id=self.id,
                            severity=Severity.INFO,
                            confidence="high",
                            title=f"AD SRV record discovered: {srv_name}",
                            description=(
                                f"Passive DNS SRV lookup returned {host_normalized}:{port} "
                                f"(priority={priority}, weight={weight})."
                            ),
                            affected=(normalized, host_normalized),
                            evidence_refs=(evidence_id,),
                            remediation="Validate DNS SRV records are intended and monitored.",
                            tags=("dns", "srv", "ad", "passive"),
                        )
                    )

            # Resolve addresses for discovered hosts only (passive A/AAAA lookups).
            for host in discovered_hosts:
                try:
                    addresses = self._resolve_addresses(resolver, host)
                except Exception as exc:
                    if _is_missing_record_error(exc):
                        addresses = []
                    else:
                        raise
                if not addresses:
                    continue

                evidence_id = f"ev-{self.id}-{len(evidence) + 1}"
                evidence.append(
                    Evidence(
                        id=evidence_id,
                        kind="dns_address",
                        ref=f"A/AAAA {host} -> {', '.join(addresses)}",
                        created_at=datetime.now(UTC),
                        redacted=True,
                        metadata={"host": host, "addresses": addresses},
                    )
                )
                findings.append(
                    Finding(
                        id=f"{self.id}-addr-{len(findings) + 1}",
                        module_id=self.id,
                        severity=Severity.INFO,
                        confidence="medium",
                        title=f"Resolved AD-related host: {host}",
                        description=(
                            f"Passive DNS address lookup returned: {', '.join(addresses)}."
                        ),
                        affected=(host, *addresses),
                        evidence_refs=(evidence_id,),
                        remediation="Confirm exposed AD service hosts are expected for this scope.",
                        tags=("dns", "address", "ad", "passive"),
                    )
                )

            if not findings:
                # No SRV records found is a normal passive outcome.
                findings.append(
                    Finding(
                        id=f"{self.id}-no-srv",
                        module_id=self.id,
                        severity=Severity.INFO,
                        confidence="low",
                        title="No AD SRV records discovered",
                        description=(
                            "Passive DNS SRV lookups completed but no AD-related SRV records "
                            f"were returned for {normalized}."
                        ),
                        affected=(normalized,),
                        evidence_refs=(),
                        remediation=(
                            "Verify domain name and DNS visibility from the authorized "
                            "vantage point."
                        ),
                        tags=("dns", "srv", "ad", "passive"),
                    )
                )

            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.OK,
                started_at=started,
                finished_at=finished,
                findings=tuple(findings),
                evidence=tuple(evidence),
                errors=(),
            )
        except Exception:
            finished = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.ERROR,
                started_at=started,
                finished_at=finished,
                findings=(),
                evidence=(),
                errors=("dns lookup error",),
            )
