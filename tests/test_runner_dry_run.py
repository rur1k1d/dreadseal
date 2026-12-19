import pytest

from dreadseal.core.authz import AuthzContext
from dreadseal.core.config import load_profile
from dreadseal.core.models import (
    CheckResult,
    ModuleCategory,
    ModuleResult,
    RunStatus,
    SafetyTier,
    Scope,
)
from dreadseal.core.runner import RunnerError, run_modules
from dreadseal.modules.base import Module, ModuleRegistry


class TouchyModule(Module):
    id = "test.touchy"
    name = "Touchy"
    version = "0.1.0"
    category = ModuleCategory.RECON
    safety_tier = SafetyTier.READ_ONLY

    def __init__(self):
        self.preflight_called = 0
        self.run_called = 0

    def preflight(self, context):
        self.preflight_called += 1
        return CheckResult.passed("ok")

    def run(self, context):
        self.run_called += 1
        return ModuleResult(module_id=self.id, target=context.target, status=RunStatus.OK)


def make_scope() -> Scope:
    return Scope(engagement_id="ENG-1", hosts=("dc01.lab.example.internal",), ips=("192.0.2.10",))


def test_dry_run_does_not_call_module_run():
    reg = ModuleRegistry()
    reg.register(TouchyModule)
    scope = make_scope()
    profile = load_profile(
        None, {"profile": "test", "modules": {"include": ["test.touchy"], "exclude": []}}
    )
    authz = AuthzContext(
        scope=scope,
        i_have_authorization=True,
        engagement_id="ENG-1",
        profile=profile.name,
        dry_run=True,
    )
    results = run_modules(
        scope=scope,
        authz=authz,
        profile=profile,
        registry=reg,
        targets=["192.0.2.10"],
        dry_run=True,
    )
    assert len(results) == 1
    assert results[0].status == RunStatus.PLANNED
    # module instance created inside runner; ensure class-level behavior by running
    # non-dry-run on fresh registry
    reg2 = ModuleRegistry()

    class CounterModule(TouchyModule):
        id = "test.counter"
        calls = {"run": 0}

        def run(self, context):
            type(self).calls["run"] += 1
            return super().run(context)

    reg2.register(CounterModule)
    _ = run_modules(
        scope=scope,
        authz=authz,
        profile=load_profile(
            None, {"profile": "t", "modules": {"include": ["test.counter"]}}
        ),
        registry=reg2,
        targets=["192.0.2.10"],
        dry_run=True,
    )
    assert CounterModule.calls["run"] == 0


def test_runner_denies_out_of_scope_target():
    reg = ModuleRegistry()
    reg.register(TouchyModule)
    scope = make_scope()
    profile = load_profile(None, {"profile": "test", "modules": {"include": ["test.touchy"]}})
    authz = AuthzContext(
        scope=scope,
        i_have_authorization=True,
        engagement_id="ENG-1",
        profile=profile.name,
        dry_run=True,
    )
    results = run_modules(
        scope=scope,
        authz=authz,
        profile=profile,
        registry=reg,
        targets=["198.51.100.5"],
        dry_run=True,
    )
    assert len(results) == 1
    assert results[0].status == RunStatus.ERROR
    assert "scope denied" in (results[0].errors[0])


def test_run_modules_rejects_dry_run_flag_mismatch():
    reg = ModuleRegistry()
    reg.register(TouchyModule)
    scope = make_scope()
    profile = load_profile(None, {"profile": "test", "modules": {"include": ["test.touchy"]}})
    authz = AuthzContext(
        scope=scope,
        i_have_authorization=True,
        engagement_id="ENG-1",
        profile=profile.name,
        dry_run=True,
    )

    with pytest.raises(RunnerError, match="dry-run"):
        run_modules(
            scope=scope,
            authz=authz,
            profile=profile,
            registry=reg,
            targets=["192.0.2.10"],
            dry_run=False,
        )
