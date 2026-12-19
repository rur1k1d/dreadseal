import pytest

from dreadseal.core.models import CheckResult, ModuleCategory, SafetyTier
from dreadseal.modules.base import Module, ModuleRegistry


class GoodModule(Module):
    id = "test.good"
    name = "Good Module"
    version = "0.1.0"
    category = ModuleCategory.RECON
    safety_tier = SafetyTier.READ_ONLY
    requires = {}
    inputs_schema = {}
    outputs_schema = {}

    def preflight(self, context):
        return CheckResult.passed("ok")

    def run(self, context):
        raise NotImplementedError("not used")


def test_registry_registers_and_creates_module():
    reg = ModuleRegistry()
    reg.register(GoodModule)
    assert reg.list_ids() == ["test.good"]
    mod = reg.create("test.good")
    assert mod.id == "test.good"
    assert mod.preflight(None).ok is True


def test_registry_rejects_duplicate_ids():
    reg = ModuleRegistry()
    reg.register(GoodModule)
    with pytest.raises(ValueError):
        reg.register(GoodModule)


def test_registry_rejects_missing_metadata():
    class Bad(Module):
        id = "test.bad"
        name = ""
        version = "0.1.0"
        category = ModuleCategory.RECON
        safety_tier = SafetyTier.READ_ONLY

        def preflight(self, context):
            return CheckResult.passed()

        def run(self, context):
            raise NotImplementedError

    reg = ModuleRegistry()
    with pytest.raises(ValueError):
        reg.register(Bad)


def test_registry_rejects_invalid_tier():
    class BadTier(Module):
        id = "test.badtier"
        name = "Bad"
        version = "0.1.0"
        category = ModuleCategory.RECON
        safety_tier = "read_only"  # wrong type

        def preflight(self, context):
            return CheckResult.passed()

        def run(self, context):
            raise NotImplementedError

    reg = ModuleRegistry()
    with pytest.raises(ValueError):
        reg.register(BadTier)


def test_good_module_declares_no_target_contact_contract():
    # preflight exists and is callable; run/cleanup are explicit methods
    assert callable(GoodModule.preflight)
    assert callable(GoodModule.run)
    assert callable(GoodModule.cleanup)
