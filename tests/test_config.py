import json

import pytest

from dreadseal.core.config import ConfigError, load_profile


def test_load_profile_rejects_run_default_mode_when_fail_closed():
    with pytest.raises(ConfigError):
        load_profile(
            None,
            {
                "profile": "bad-run",
                "safety": {"default_mode": "run", "fail_closed": True},
            },
        )


def test_load_profile_rejects_unredacted_output_when_fail_closed():
    with pytest.raises(ConfigError):
        load_profile(
            None,
            {
                "profile": "bad-redact",
                "safety": {"fail_closed": True},
                "output": {"redact_sensitive": False},
            },
        )


def test_load_profile_accepts_json_and_applies_defaults(tmp_path):
    profile_path = tmp_path / "profile.json"
    profile_path.write_text(
        json.dumps(
            {
                "profile": "json-profile",
                "description": "JSON profile",
                "modules": {"include": ["recon.ad_enum"], "exclude": []},
            }
        ),
        encoding="utf-8",
    )

    profile = load_profile(profile_path)

    assert profile.name == "json-profile"
    assert profile.description == "JSON profile"
    assert profile.include_modules == ("recon.ad_enum",)
    assert profile.safety.default_mode == "dry_run"
    assert profile.safety.require_scope_file is True
    assert profile.safety.require_authorization is True
    assert profile.safety.require_engagement_id is True
    assert profile.safety.fail_closed is True
    assert profile.output.format == "json"
    assert profile.output.redact_sensitive is True


def test_load_profile_accepts_yaml_and_applies_defaults(tmp_path):
    yaml = pytest.importorskip("yaml")
    profile_path = tmp_path / "profile.yaml"
    profile_path.write_text(
        """
profile: yaml-profile
description: YAML profile
modules:
  include:
    - recon.ad_enum
  exclude: []
""".lstrip(),
        encoding="utf-8",
    )

    profile = load_profile(profile_path)

    assert profile.name == "yaml-profile"
    assert profile.description == "YAML profile"
    assert profile.include_modules == ("recon.ad_enum",)
    assert profile.safety.default_mode == "dry_run"
    assert profile.safety.require_scope_file is True
    assert profile.output.redact_sensitive is True
    assert yaml is not None


@pytest.mark.parametrize(
    "field",
    ["require_scope_file", "require_authorization", "require_engagement_id"],
)
def test_load_profile_rejects_disabled_required_gates_when_fail_closed(field):
    with pytest.raises(ConfigError):
        load_profile(
            None,
            {
                "profile": "bad-gates",
                "safety": {"fail_closed": True, field: False},
            },
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("allow_active", "false"),
        ("allow_credentialed_read", "false"),
        ("require_authorization", "false"),
        ("require_scope_file", "false"),
        ("require_engagement_id", "false"),
    ],
)
def test_load_profile_rejects_string_false_for_safety_bools(field, value):
    with pytest.raises(ConfigError):
        load_profile(
            None,
            {
                "profile": "bad-bool",
                "safety": {"fail_closed": True, field: value},
            },
        )


def test_load_profile_rejects_string_false_for_output_redact_sensitive():
    with pytest.raises(ConfigError):
        load_profile(
            None,
            {
                "profile": "bad-redact-string",
                "safety": {"fail_closed": True},
                "output": {"redact_sensitive": "false"},
            },
        )


def test_load_profile_accepts_explicit_bool_values():
    profile = load_profile(
        None,
        {
            "profile": "explicit-bools",
            "safety": {
                "default_mode": "dry_run",
                "require_scope_file": True,
                "require_authorization": True,
                "require_engagement_id": True,
                "allow_credentialed_read": False,
                "allow_active": False,
                "fail_closed": True,
            },
            "output": {"format": "json", "redact_sensitive": True},
        },
    )

    assert profile.safety.require_scope_file is True
    assert profile.safety.require_authorization is True
    assert profile.safety.require_engagement_id is True
    assert profile.safety.allow_credentialed_read is False
    assert profile.safety.allow_active is False
    assert profile.safety.fail_closed is True
    assert profile.output.redact_sensitive is True
