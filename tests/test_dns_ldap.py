from __future__ import annotations

import pytest

from dreadseal.core.config import load_profile
from dreadseal.core.models import (
    AuthzContext,
    ModuleCategory,
    RunStatus,
    SafetyTier,
    Scope,
)
from dreadseal.core.runner import run_modules
from dreadseal.modules.base import REGISTRY, ModuleContext, ModuleRegistry


def _module_class():
    # Lazy import so existing suite can collect even before implementation exists.
    try:
        from dreadseal.modules.recon.dns_ldap import DNSLDAPModule
    except Exception as exc:  # pragma: no cover - red phase
        pytest.fail(f"recon.dns_ldap not implemented yet: {exc}")
    return DNSLDAPModule


def _scope() -> Scope:
    return Scope(
        engagement_id="ENG-1",
        domains=("lab.example.internal",),
        hosts=("dc01.lab.example.internal",),
        ips=("198.51.100.10",),
        denied_hosts=("blocked.lab.example.internal",),
    )


def _profile(**overrides):
    base = {
        "profile": "test-recon-readonly",
        "safety": {
            "default_mode": "dry_run",
            "require_scope_file": True,
            "require_authorization": True,
            "require_engagement_id": True,
            "allow_credentialed_read": False,
            "allow_active": False,
            "fail_closed": True,
        },
        "modules": {"include": ["recon.dns_ldap"], "exclude": []},
        "output": {"format": "json", "redact_sensitive": True},
    }
    base.update(overrides)
    return load_profile(None, base)


def _authz(scope: Scope, profile, *, dry_run: bool = True) -> AuthzContext:
    return AuthzContext(
        scope=scope,
        i_have_authorization=True,
        engagement_id="ENG-1",
        profile=profile.name,
        dry_run=dry_run,
    )


def _context(*, target: str = "lab.example.internal", dry_run: bool = True, config=None):
    scope = _scope()
    profile = _profile()
    raw = config if config is not None else profile.raw
    return ModuleContext(
        target=target,
        scope=scope,
        authz=_authz(scope, profile, dry_run=dry_run),
        config=raw,
        dry_run=dry_run,
    )


class FakeResolver:
    def __init__(self):
        self.srv_queries: list[str] = []
        self.address_queries: list[str] = []
        self.nameservers = None


def _fake_srv_records(name: str):
    # Return (priority, weight, port, target) tuples.
    if name == "_ldap._tcp.lab.example.internal":
        return [(0, 100, 389, "dc01.lab.example.internal.")]
    if name == "_kerberos._tcp.lab.example.internal":
        return [(0, 100, 88, "dc01.lab.example.internal.")]
    if name == "_gc._tcp.lab.example.internal":
        return [(0, 100, 3268, "dc01.lab.example.internal.")]
    return []


def _fake_addresses(name: str):
    if name in {"dc01.lab.example.internal", "dc01.lab.example.internal."}:
        return ["198.51.100.10"]
    return []


def _install_fake_resolution(
    monkeypatch,
    module,
    *,
    nameserver_sink=None,
    srv_map=None,
    addr_map=None,
):
    fake = FakeResolver()

    def fake_build_resolver(nameservers=None):
        fake.nameservers = list(nameservers) if nameservers is not None else None
        if nameserver_sink is not None:
            nameserver_sink["nameservers"] = fake.nameservers
        return fake

    def fake_resolve_srv(resolver, name: str):
        resolver.srv_queries.append(name)
        if srv_map is not None:
            return srv_map.get(name, [])
        return _fake_srv_records(name)

    def fake_resolve_addresses(resolver, name: str):
        resolver.address_queries.append(name)
        if addr_map is not None:
            return addr_map.get(name, [])
        return _fake_addresses(name)

    monkeypatch.setattr(module, "_build_resolver", fake_build_resolver)
    monkeypatch.setattr(module, "_resolve_srv", fake_resolve_srv)
    monkeypatch.setattr(module, "_resolve_addresses", fake_resolve_addresses)
    return fake


def test_dns_ldap_module_contract_metadata():
    mod = _module_class()()
    assert mod.id == "recon.dns_ldap"
    assert mod.name
    assert mod.version == "0.1.0"
    assert mod.category == ModuleCategory.RECON
    assert mod.safety_tier == SafetyTier.READ_ONLY
    assert getattr(mod, "status", None) == "active"
    requires = mod.requires
    assert "dns" in str(requires).lower()
    assert "udp" in str(requires).lower() or "53" in str(requires)
    assert "dnspython" in str(requires).lower()


def test_dns_ldap_registered_in_global_registry():
    # Import side effect / registration should make module discoverable.
    import dreadseal.modules.recon  # noqa: F401

    assert "recon.dns_ldap" in REGISTRY.list_ids()
    mod = REGISTRY.create("recon.dns_ldap")
    assert isinstance(mod, _module_class())


def test_dns_ldap_profile_include_selects_module():
    reg = ModuleRegistry()
    reg.register(_module_class())
    profile = _profile()
    # recon-readonly profile in repo includes recon.dns_ldap; local profile does too.
    from dreadseal.core.runner import select_modules

    selected = select_modules(reg, profile)
    assert selected == ["recon.dns_ldap"]


def test_dns_ldap_preflight_requires_target():
    mod = _module_class()()
    result = mod.preflight(_context(target=""))
    assert not result.ok
    assert "target" in result.reason.lower()


def test_dns_ldap_preflight_rejects_out_of_scope_domain():
    mod = _module_class()()
    result = mod.preflight(_context(target="evil.example.external"))
    assert not result.ok
    assert "scope" in result.reason.lower() or "allow" in result.reason.lower()


def test_dns_ldap_preflight_rejects_in_scope_ip_target():
    # Module is domain-oriented (DNS/LDAP SRV discovery). IP target is not acceptable.
    mod = _module_class()()
    result = mod.preflight(_context(target="198.51.100.10"))
    assert not result.ok
    reason = result.reason.lower()
    assert "domain" in reason or "hostname" in reason or "invalid" in reason


def test_dns_ldap_preflight_denies_denied_host():
    mod = _module_class()()
    result = mod.preflight(_context(target="blocked.lab.example.internal"))
    assert not result.ok


def test_dns_ldap_preflight_fails_closed_when_dependency_missing_for_execute(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: False)
    result = mod.preflight(_context(target="lab.example.internal", dry_run=False))
    assert not result.ok
    reason = result.reason.lower()
    assert "dnspython" in reason or "dependency" in reason or "missing" in reason


def test_dns_ldap_preflight_dry_run_does_not_require_contact_when_dependency_missing(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: False)

    # Must not attempt resolver creation/contact in dry-run preflight.
    def boom(*args, **kwargs):
        raise AssertionError("resolver/contact must not occur during dry-run preflight")

    monkeypatch.setattr(mod, "_build_resolver", boom)
    result = mod.preflight(_context(target="lab.example.internal", dry_run=True))
    assert result.ok
    assert "dry-run" in result.reason.lower() or "no target contact" in result.reason.lower()


def test_dns_ldap_dry_run_makes_no_dns_queries(monkeypatch):
    DNSLDAPModule = _module_class()

    class GuardedDNSLDAPModule(DNSLDAPModule):
        called = False

        def run(self, context):  # pragma: no cover - should not be called in dry-run
            type(self).called = True
            return super().run(context)

        def _build_resolver(self, nameservers=None):  # pragma: no cover
            raise AssertionError("DNS resolver must not be created in dry-run")

        def _resolve_srv(self, resolver, name):  # pragma: no cover
            raise AssertionError("DNS SRV query must not run in dry-run")

        def _resolve_addresses(self, resolver, name):  # pragma: no cover
            raise AssertionError("DNS address query must not run in dry-run")

    reg = ModuleRegistry()
    reg.register(GuardedDNSLDAPModule)
    scope = _scope()
    profile = _profile()
    authz = _authz(scope, profile, dry_run=True)
    results = run_modules(
        scope=scope,
        authz=authz,
        profile=profile,
        registry=reg,
        targets=["lab.example.internal"],
        dry_run=True,
    )
    assert len(results) == 1
    assert results[0].status == RunStatus.PLANNED
    assert GuardedDNSLDAPModule.called is False


def test_dns_ldap_execute_uses_resolver_config_and_returns_findings(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)

    sink: dict[str, object] = {}
    fake = _install_fake_resolution(monkeypatch, mod, nameserver_sink=sink)

    config = {
        "modules": {
            "config": {
                "recon.dns_ldap": {
                    "nameservers": ["198.51.100.53"],
                    "timeout_seconds": 2,
                }
            }
        }
    }
    result = mod.run(_context(target="lab.example.internal", dry_run=False, config=config))

    assert result.status == RunStatus.OK
    assert result.module_id == "recon.dns_ldap"
    assert result.target == "lab.example.internal"
    assert result.errors == ()

    # Resolver config comes from profile config, not hardcoded.
    assert sink["nameservers"] == ["198.51.100.53"]
    assert fake.nameservers == ["198.51.100.53"]

    # Only expected passive SRV/A/AAAA lookups were issued.
    assert fake.srv_queries == [
        "_ldap._tcp.lab.example.internal",
        "_kerberos._tcp.lab.example.internal",
        "_gc._tcp.lab.example.internal",
    ]
    # Addresses resolved only for discovered SRV target.
    assert fake.address_queries == ["dc01.lab.example.internal"]

    finding_ids = {f.id for f in result.findings}
    finding_titles = " ".join(f.title.lower() for f in result.findings)
    finding_desc = " ".join(f.description.lower() for f in result.findings)
    assert result.findings
    assert "srv" in " ".join(finding_ids).lower() or "srv" in finding_titles
    assert (
        "dc01.lab.example.internal" in finding_titles
        or "dc01.lab.example.internal" in finding_desc
    )
    assert "198.51.100.10" in finding_desc or any(
        "198.51.100.10" in str(a) for f in result.findings for a in f.affected
    )

    assert result.evidence
    assert all(e.redacted is True for e in result.evidence)
    evidence_text = " ".join(e.ref.lower() + " " + e.kind.lower() for e in result.evidence)
    assert "dns" in evidence_text or "srv" in evidence_text


def test_dns_ldap_execute_does_not_issue_axfr_or_bruteforce(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    fake = _install_fake_resolution(monkeypatch, mod)

    # Guard against unexpected query types/names. Only known passive SRV names and
    # discovered host address lookups are allowed.
    allowed_srv = {
        "_ldap._tcp.lab.example.internal",
        "_kerberos._tcp.lab.example.internal",
        "_gc._tcp.lab.example.internal",
    }
    allowed_addr = {"dc01.lab.example.internal", "dc01.lab.example.internal."}

    mod.run(_context(target="lab.example.internal", dry_run=False))

    assert set(fake.srv_queries).issubset(allowed_srv)
    assert set(fake.address_queries).issubset(allowed_addr)
    assert not any("axfr" in q.lower() for q in fake.srv_queries + fake.address_queries)
    # No brute-force style labels.
    allowed_prefixes = {"_ldap", "_kerberos", "_gc", "dc01", "lab", "example", "internal", ""}
    assert not any(
        q.split(".")[0] not in allowed_prefixes and len(q.split(".")) > 4 for q in fake.srv_queries
    )


def test_dns_ldap_runner_denies_out_of_scope_target():
    reg = ModuleRegistry()
    reg.register(_module_class())
    scope = _scope()
    profile = _profile()
    authz = _authz(scope, profile, dry_run=True)
    results = run_modules(
        scope=scope,
        authz=authz,
        profile=profile,
        registry=reg,
        targets=["evil.example.external"],
        dry_run=True,
    )
    assert len(results) == 1
    assert results[0].module_id == "core.scope"
    assert results[0].status == RunStatus.ERROR
    assert "denied" in (results[0].errors[0].lower())


def test_dns_ldap_execute_generic_error_on_resolver_failure(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)

    def fake_build_resolver(nameservers=None):
        return object()

    def boom(*args, **kwargs):
        raise RuntimeError("secret resolver detail: token=abc123")

    monkeypatch.setattr(mod, "_build_resolver", fake_build_resolver)
    monkeypatch.setattr(mod, "_resolve_srv", boom)

    result = mod.run(_context(target="lab.example.internal", dry_run=False))

    assert result.status == RunStatus.ERROR
    assert result.findings == ()
    assert result.errors
    joined = " ".join(result.errors).lower()
    assert "token=abc123" not in joined
    assert "secret resolver detail" not in joined
    assert "error" in joined


def test_dns_ldap_preflight_real_execute_path_with_available_dependency(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    # Preflight must not contact target / build resolver.
    monkeypatch.setattr(
        mod,
        "_build_resolver",
        lambda nameservers=None: (_ for _ in ()).throw(AssertionError("no contact in preflight")),
    )
    result = mod.preflight(_context(target="lab.example.internal", dry_run=False))
    assert result.ok


def _result_text(result) -> str:
    # Serialize via runner helper to exercise the same redaction/shape path as reports.
    from dreadseal.core.runner import result_to_dict

    return str(result_to_dict(result)).lower()


def test_dns_ldap_run_direct_dry_run_makes_no_dns_contact(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)

    calls = {"build": 0}

    def fake_build_resolver(nameservers=None, timeout=2.0):
        calls["build"] += 1
        return FakeResolver()

    def fake_resolve_srv(resolver, name: str):
        resolver.srv_queries.append(name)
        return _fake_srv_records(name)

    def fake_resolve_addresses(resolver, name: str):
        resolver.address_queries.append(name)
        return _fake_addresses(name)

    monkeypatch.setattr(mod, "_build_resolver", fake_build_resolver)
    monkeypatch.setattr(mod, "_resolve_srv", fake_resolve_srv)
    monkeypatch.setattr(mod, "_resolve_addresses", fake_resolve_addresses)

    result = mod.run(_context(target="lab.example.internal", dry_run=True))

    assert result.status in {RunStatus.SKIPPED, RunStatus.ERROR}
    assert result.status != RunStatus.OK
    assert calls["build"] == 0
    # No resolver instance was created, but also guard the fake methods were never used.
    # (If implementation creates its own resolver, build count catches it.)
    assert "lab.example.internal" not in _result_text(result) or result.findings == ()


def test_dns_ldap_run_direct_fails_closed_out_of_scope_before_dns_contact(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    fake = _install_fake_resolution(monkeypatch, mod)

    result = mod.run(_context(target="evil.example.external", dry_run=False))

    assert result.status in {RunStatus.ERROR, RunStatus.SKIPPED}
    assert result.status != RunStatus.OK
    assert fake.nameservers is None
    assert fake.srv_queries == []
    assert fake.address_queries == []


def test_dns_ldap_run_direct_fails_closed_missing_authorization_before_dns_contact(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    fake = _install_fake_resolution(monkeypatch, mod)

    scope = _scope()
    profile = _profile()
    ctx = ModuleContext(
        target="lab.example.internal",
        scope=scope,
        authz=AuthzContext(
            scope=scope,
            i_have_authorization=False,
            engagement_id="ENG-1",
            profile=profile.name,
            dry_run=False,
        ),
        config=profile.raw,
        dry_run=False,
    )

    result = mod.run(ctx)

    assert result.status in {RunStatus.ERROR, RunStatus.SKIPPED}
    assert result.status != RunStatus.OK
    assert fake.nameservers is None
    assert fake.srv_queries == []
    assert fake.address_queries == []


def test_dns_ldap_run_skips_out_of_scope_srv_target_no_contact_no_leak(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    fake = _install_fake_resolution(
        monkeypatch,
        mod,
        srv_map={
            "_ldap._tcp.lab.example.internal": [
                (0, 100, 389, "dc01.other.example.external.")
            ],
            "_kerberos._tcp.lab.example.internal": [],
            "_gc._tcp.lab.example.internal": [],
        },
        addr_map={"dc01.other.example.external": ["203.0.113.66"]},
    )

    result = mod.run(_context(target="lab.example.internal", dry_run=False))

    assert "dc01.other.example.external" not in fake.address_queries
    assert "dc01.other.example.external." not in fake.address_queries
    assert "dc01.other.example.external" not in _result_text(result)
    assert "203.0.113.66" not in _result_text(result)
    # In-scope domain may appear as the queried target; out-of-scope host must not.
    assert not any(
        "other.example.external" in str(getattr(f, "title", "")).lower()
        or "other.example.external" in str(getattr(f, "description", "")).lower()
        or any("other.example.external" in str(a).lower() for a in getattr(f, "affected", ()))
        for f in result.findings
    )


def test_dns_ldap_run_skips_denied_srv_target_no_contact_no_leak(monkeypatch):
    mod = _module_class()()
    monkeypatch.setattr(mod, "_dependency_available", lambda: True)
    fake = _install_fake_resolution(
        monkeypatch,
        mod,
        srv_map={
            "_ldap._tcp.lab.example.internal": [
                (0, 100, 389, "blocked.lab.example.internal.")
            ],
            "_kerberos._tcp.lab.example.internal": [],
            "_gc._tcp.lab.example.internal": [],
        },
        addr_map={"blocked.lab.example.internal": ["198.51.100.99"]},
    )

    result = mod.run(_context(target="lab.example.internal", dry_run=False))

    assert "blocked.lab.example.internal" not in fake.address_queries
    assert "blocked.lab.example.internal." not in fake.address_queries
    assert "blocked.lab.example.internal" not in _result_text(result)
    assert "198.51.100.99" not in _result_text(result)
