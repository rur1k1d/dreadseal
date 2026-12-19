from dreadseal.core.authz import AuthzContext
from dreadseal.core.config import load_profile
from dreadseal.core.models import ModuleCategory, RunStatus, SafetyTier, Scope
from dreadseal.core.runner import run_modules
from dreadseal.modules.base import REGISTRY, ModuleContext
from dreadseal.modules.recon.ad_enum import ADEnumModule


def test_ad_enum_module_contract_metadata():
    mod = ADEnumModule()
    assert mod.id == "recon.ad_enum"
    assert mod.category == ModuleCategory.RECON
    assert mod.safety_tier == SafetyTier.READ_ONLY


def test_ad_enum_preflight_no_target_contact_and_requires_target():
    mod = ADEnumModule()
    bad = mod.preflight(ModuleContext(target="", scope=None, authz=None, dry_run=True))
    ok = mod.preflight(
        ModuleContext(target="dc01.lab.example.internal", scope=None, authz=None, dry_run=True)
    )
    assert not bad.ok
    assert ok.ok


def test_ad_enum_run_is_safe_noop():
    mod = ADEnumModule()
    result = mod.run(
        ModuleContext(target="dc01.lab.example.internal", scope=None, authz=None, dry_run=False)
    )
    assert result.status == RunStatus.SKIPPED
    assert result.findings == ()
    assert any("no target contact" in e.lower() for e in result.errors)


def test_ad_enum_registered_and_dry_run_does_not_call_run():
    ids = REGISTRY.list_ids()
    assert "recon.ad_enum" in ids

    class Counting(ADEnumModule):
        id = "recon.ad_enum_counting"
        called = 0

        def run(self, context):
            type(self).called += 1
            return super().run(context)

    # use isolated registry behavior by checking dry-run path through run_modules
    # with profile include
    from dreadseal.modules.base import ModuleRegistry

    reg = ModuleRegistry()
    reg.register(Counting)
    scope = Scope(engagement_id="ENG-1", hosts=("dc01.lab.example.internal",))
    profile = load_profile(
        None, {"profile": "t", "modules": {"include": ["recon.ad_enum_counting"]}}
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
        targets=["dc01.lab.example.internal"],
        dry_run=True,
    )
    assert results[0].status == RunStatus.PLANNED
    assert Counting.called == 0
