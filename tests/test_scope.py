import json

import pytest

from dreadseal.core.models import Scope
from dreadseal.core.scope import ScopeError, evaluate_target, load_scope_file


def make_scope() -> Scope:
    return Scope(
        engagement_id="ENG-1",
        domains=("lab.example.internal",),
        hosts=("dc01.lab.example.internal",),
        ips=("192.0.2.10",),
        cidrs=("192.0.2.0/24",),
        denied_hosts=("forbidden.lab.example.internal",),
        denied_ips=("192.0.2.200",),
        denied_cidrs=("192.0.2.128/25",),
    )


def test_scope_allows_listed_host_ip_domain_and_cidr():
    scope = make_scope()
    assert evaluate_target(scope, "dc01.lab.example.internal").ok
    assert evaluate_target(scope, "host1.lab.example.internal").ok
    assert evaluate_target(scope, "192.0.2.10").ok
    assert evaluate_target(scope, "192.0.2.55").ok
    assert evaluate_target(scope, "192.0.2.0/25").ok


def test_scope_denies_out_of_scope_and_denied_targets():
    scope = make_scope()
    denied = [
        "evil.example.com",
        "192.0.2.201",
        "198.51.100.10",
        "forbidden.lab.example.internal",
        "192.0.2.200",
        "192.0.2.130",
    ]
    for target in denied:
        result = evaluate_target(scope, target)
        assert not result.ok, target
        assert result.reason


def test_scope_rejects_invalid_target():
    scope = make_scope()
    result = evaluate_target(scope, "not a valid target%%%")
    assert not result.ok


def test_load_scope_file_json(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(
        json.dumps(
            {
                "engagement": {"id": "ENG-JSON"},
                "scope": {"domains": ["lab.example.internal"], "ips": ["192.0.2.10"]},
                "limits": {"max_targets": 10},
            }
        ),
        encoding="utf-8",
    )
    scope = load_scope_file(scope_path)
    assert scope.engagement_id == "ENG-JSON"
    assert evaluate_target(scope, "api.lab.example.internal").ok
    assert not evaluate_target(scope, "10.0.0.1").ok


def test_load_scope_file_missing_fails_closed(tmp_path):
    with pytest.raises(ScopeError):
        load_scope_file(tmp_path / "missing.json")


def test_load_scope_file_requires_allowlist(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(
        json.dumps({"engagement": {"id": "ENG-EMPTY"}, "scope": {}}),
        encoding="utf-8",
    )
    with pytest.raises(ScopeError):
        load_scope_file(scope_path)
