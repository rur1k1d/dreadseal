from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, ClassVar

from dreadseal.core.models import (
    AuthzContext,
    CheckResult,
    ModuleCategory,
    ModuleResult,
    SafetyTier,
    Scope,
)


@dataclass(frozen=True, slots=True)
class ModuleContext:
    target: str
    scope: Scope
    authz: AuthzContext
    config: dict[str, Any] = field(default_factory=dict)
    dry_run: bool = True


class Module(ABC):
    id: ClassVar[str]
    name: ClassVar[str]
    version: ClassVar[str] = "0.1.0"
    category: ClassVar[ModuleCategory]
    safety_tier: ClassVar[SafetyTier]
    requires: ClassVar[dict[str, Any]] = {}
    inputs_schema: ClassVar[dict[str, Any]] = {}
    outputs_schema: ClassVar[dict[str, Any]] = {}

    @abstractmethod
    def preflight(self, context: ModuleContext) -> CheckResult:
        """Validate scope/authz/deps/inputs. Must not contact targets."""
        raise NotImplementedError

    @abstractmethod
    def run(self, context: ModuleContext) -> ModuleResult:
        """Execute only after gates pass. Must not log secrets."""
        raise NotImplementedError

    def cleanup(self) -> None:
        return None


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, type[Module]] = {}

    def register(self, module_cls: type[Module]) -> type[Module]:
        module_id = getattr(module_cls, "id", None)
        if not module_id or not isinstance(module_id, str):
            raise ValueError("module class must define string id")
        if module_id in self._modules:
            raise ValueError(f"duplicate module id: {module_id}")
        required = ("name", "version", "category", "safety_tier")
        for attr in required:
            if not getattr(module_cls, attr, None):
                raise ValueError(f"module {module_id} missing {attr}")
        if not isinstance(module_cls.category, ModuleCategory):
            raise ValueError(f"module {module_id} has invalid category")
        if not isinstance(module_cls.safety_tier, SafetyTier):
            raise ValueError(f"module {module_id} has invalid safety_tier")
        if not hasattr(module_cls, "preflight") or not hasattr(module_cls, "run"):
            raise ValueError(f"module {module_id} missing required methods")
        self._modules[module_id] = module_cls
        return module_cls

    def get(self, module_id: str) -> type[Module]:
        try:
            return self._modules[module_id]
        except KeyError as exc:
            raise KeyError(f"unknown module id: {module_id}") from exc

    def list_ids(self) -> list[str]:
        return sorted(self._modules)

    def create(self, module_id: str) -> Module:
        return self.get(module_id)()

    def modules(self) -> Iterable[type[Module]]:
        return [self._modules[key] for key in self.list_ids()]


REGISTRY = ModuleRegistry()


def register_module(module_cls: type[Module]) -> type[Module]:
    return REGISTRY.register(module_cls)
