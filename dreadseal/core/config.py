from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dreadseal.core.models import SafetyTier


class ConfigError(ValueError):
    pass


DEFAULT_PROFILE: dict[str, Any] = {
    "profile": "recon-readonly",
    "description": "Read-only discovery and audit profile.",
    "safety": {
        "default_mode": "dry_run",
        "require_scope_file": True,
        "require_authorization": True,
        "require_engagement_id": True,
        "allow_credentialed_read": False,
        "allow_active": False,
        "fail_closed": True,
    },
    "modules": {"include": [], "exclude": []},
    "output": {"format": "json", "redact_sensitive": True},
}


def _deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(out.get(key), Mapping):
            out[key] = _deep_merge(dict(out[key]), value)
        else:
            out[key] = value
    return out


def _strict_bool(value: Any, field: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(f"{field} must be a boolean")


def _load_mapping(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        try:
            import yaml  # type: ignore
        except Exception as exc:  # pragma: no cover
            raise ConfigError("YAML profile requires PyYAML; use JSON or install pyyaml") from exc
        data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise ConfigError("profile/config must be a mapping")
    return data


@dataclass(frozen=True, slots=True)
class SafetyConfig:
    default_mode: str = "dry_run"
    require_scope_file: bool = True
    require_authorization: bool = True
    require_engagement_id: bool = True
    allow_credentialed_read: bool = False
    allow_active: bool = False
    fail_closed: bool = True


@dataclass(frozen=True, slots=True)
class OutputConfig:
    format: str = "json"
    redact_sensitive: bool = True


@dataclass(frozen=True, slots=True)
class ProfileConfig:
    name: str
    description: str = ""
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    include_modules: tuple[str, ...] = ()
    exclude_modules: tuple[str, ...] = ()
    output: OutputConfig = field(default_factory=OutputConfig)
    raw: dict[str, Any] = field(default_factory=dict)

    def allows_tier(self, tier: SafetyTier) -> bool:
        if tier == SafetyTier.READ_ONLY:
            return True
        if tier == SafetyTier.CREDENTIALED_READ:
            return self.safety.allow_credentialed_read
        if tier == SafetyTier.ACTIVE:
            return self.safety.allow_active
        return False


def load_profile(
    path: str | Path | None = None, overrides: Mapping[str, Any] | None = None
) -> ProfileConfig:
    data = dict(DEFAULT_PROFILE)
    if path:
        data = _deep_merge(data, _load_mapping(path))
    if overrides:
        data = _deep_merge(data, overrides)

    safety = data.get("safety", {})
    modules = data.get("modules", {})
    output = data.get("output", {})
    if (
        not isinstance(safety, dict)
        or not isinstance(modules, dict)
        or not isinstance(output, dict)
    ):
        raise ConfigError("profile safety/modules/output must be mappings")

    include = modules.get("include", [])
    exclude = modules.get("exclude", [])
    if not isinstance(include, list) or not all(isinstance(x, str) for x in include):
        raise ConfigError("modules.include must be a list of strings")
    if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
        raise ConfigError("modules.exclude must be a list of strings")

    default_mode = str(safety.get("default_mode", "dry_run"))
    if default_mode not in {"dry_run", "run"}:
        raise ConfigError("safety.default_mode must be dry_run or run")

    profile = ProfileConfig(
        name=str(data.get("profile", "recon-readonly")),
        description=str(data.get("description", "")),
        safety=SafetyConfig(
            default_mode=default_mode,
            require_scope_file=_strict_bool(
                safety.get("require_scope_file", True), "safety.require_scope_file"
            ),
            require_authorization=_strict_bool(
                safety.get("require_authorization", True), "safety.require_authorization"
            ),
            require_engagement_id=_strict_bool(
                safety.get("require_engagement_id", True), "safety.require_engagement_id"
            ),
            allow_credentialed_read=_strict_bool(
                safety.get("allow_credentialed_read", False), "safety.allow_credentialed_read"
            ),
            allow_active=_strict_bool(safety.get("allow_active", False), "safety.allow_active"),
            fail_closed=_strict_bool(safety.get("fail_closed", True), "safety.fail_closed"),
        ),
        include_modules=tuple(include),
        exclude_modules=tuple(exclude),
        output=OutputConfig(
            format=str(output.get("format", "json")),
            redact_sensitive=_strict_bool(
                output.get("redact_sensitive", True), "output.redact_sensitive"
            ),
        ),
        raw=data,
    )

    # Fail closed on unsafe profile defaults.
    if not profile.safety.fail_closed:
        raise ConfigError("profile must fail closed")
    if profile.safety.default_mode == "run":
        raise ConfigError("fail-closed profile cannot default to run mode")
    if not profile.output.redact_sensitive:
        raise ConfigError("fail-closed profile cannot disable sensitive output redaction")
    if not profile.safety.require_scope_file:
        raise ConfigError("fail-closed profile cannot disable scope-file requirement")
    if not profile.safety.require_authorization:
        raise ConfigError("fail-closed profile cannot disable authorization requirement")
    if not profile.safety.require_engagement_id:
        raise ConfigError("fail-closed profile cannot disable engagement-id requirement")
    return profile
