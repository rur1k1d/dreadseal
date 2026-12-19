import json
import subprocess
import sys
from datetime import UTC
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "dreadseal", *args],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def test_cli_help():
    r = run_cli("--help")
    assert r.returncode == 0
    assert "dreadseal" in (r.stdout + r.stderr).lower()
    assert "check" in r.stdout


def test_cli_list_modules():
    r = run_cli("list-modules")
    assert r.returncode == 0


def test_cli_check_dry_run_requires_auth_confirmation():
    r = run_cli("check", "--scope-file", "profiles/example-scope.yaml", "--dry-run")
    assert r.returncode == 3
    payload = json.loads(r.stdout)
    assert payload["dry_run"] is True
    assert payload["authorization"]["ok"] is False


def test_cli_check_dry_run_authorized_passes():
    r = run_cli(
        "check",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--dry-run",
        "--i-have-authorization",
        "--engagement-id",
        "ENG-EXAMPLE-001",
    )
    assert r.returncode == 0
    payload = json.loads(r.stdout)
    assert payload["ok"] is True
    assert payload["authorization"]["ok"] is True


def test_cli_report_redacts_sensitive_input(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(
        json.dumps(
            [
                {
                    "module_id": "test",
                    "target": "dc01.lab.example.internal",
                    "status": "ok",
                    "findings": [],
                    "errors": [],
                    "password": "hunter2",
                    "nested": {"token": "abc"},
                }
            ]
        ),
        encoding="utf-8",
    )
    r = run_cli("report", "--input", str(report), "--format", "json")
    assert r.returncode == 0
    assert "hunter2" not in r.stdout
    assert "abc" not in r.stdout
    assert "<redacted>" in r.stdout

def test_cli_execute_requires_explicit_target():
    r = run_cli(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--i-have-authorization",
        "--execute",
    )
    assert r.returncode == 3
    assert "explicit --target" in (r.stderr + r.stdout)
    assert "traceback" not in (r.stderr + r.stdout).lower()


def test_cli_does_not_leak_raw_exception_text(tmp_path):
    bad_scope = tmp_path / "scope.json"
    bad_scope.write_text("{not-json", encoding="utf-8")
    r = run_cli("check", "--scope-file", str(bad_scope), "--dry-run")
    assert r.returncode == 3
    out = (r.stdout + r.stderr).lower()
    assert "traceback" not in out
    assert "jsondecodeerror" not in out
    assert "scope error" in out


def _cli_main(*args: str) -> int:
    from dreadseal.cli import main

    return main(list(args))


def _fake_module_module():
    from datetime import datetime

    from dreadseal.core.models import (
        CheckResult,
        ModuleCategory,
        ModuleResult,
        RunStatus,
        SafetyTier,
    )
    from dreadseal.modules.base import Module

    class FakeCliModule(Module):
        id = "test.cli_fake"
        name = "CLI fake module"
        version = "0.1.0"
        category = ModuleCategory.RECON
        safety_tier = SafetyTier.READ_ONLY
        calls = []

        def preflight(self, context):
            return CheckResult.passed("fake preflight ok")

        def run(self, context):
            type(self).calls.append(context.target)
            now = datetime.now(UTC)
            return ModuleResult(
                module_id=self.id,
                target=context.target,
                status=RunStatus.OK,
                started_at=now,
                finished_at=now,
            )

    return FakeCliModule


def _install_fake_module(monkeypatch):
    from dreadseal.core import runner
    from dreadseal.modules import base as module_base

    fake = _fake_module_module()
    fake.calls = []
    registry = module_base.ModuleRegistry()
    registry.register(fake)
    monkeypatch.setattr("dreadseal.cli.REGISTRY", registry)
    monkeypatch.setattr(runner, "select_modules", lambda reg, profile: [fake.id])
    return fake


def test_cli_execute_calls_registered_module_and_produces_result(monkeypatch, capsys):
    fake = _install_fake_module(monkeypatch)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--profile",
        "profiles/recon-readonly.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--i-have-authorization",
        "--execute",
        "--target",
        "dc01.lab.example.internal",
    )
    payload = json.loads(capsys.readouterr().out)

    assert code == 0
    assert fake.calls == ["dc01.lab.example.internal"]
    assert payload[0]["module_id"] == "test.cli_fake"
    assert payload[0]["status"] == "ok"


def test_cli_execute_refuses_without_authorization(monkeypatch):
    fake = _install_fake_module(monkeypatch)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--execute",
        "--target",
        "dc01.lab.example.internal",
    )

    assert code == 3
    assert fake.calls == []


def test_cli_execute_refuses_with_wrong_engagement_id(monkeypatch):
    fake = _install_fake_module(monkeypatch)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-WRONG",
        "--i-have-authorization",
        "--execute",
        "--target",
        "dc01.lab.example.internal",
    )

    assert code == 3
    assert fake.calls == []


def test_cli_execute_refuses_out_of_scope_target(monkeypatch):
    fake = _install_fake_module(monkeypatch)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--i-have-authorization",
        "--execute",
        "--target",
        "198.51.100.99",
    )

    assert code in {3, 4}
    assert fake.calls == []


def test_cli_dry_run_alias_does_not_execute(monkeypatch, capsys):
    fake = _install_fake_module(monkeypatch)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--i-have-authorization",
        "--dry-run",
        "--target",
        "dc01.lab.example.internal",
    )
    payload = json.loads(capsys.readouterr().out)

    assert code == 0
    assert fake.calls == []
    assert payload[0]["status"] == "planned"


def test_cli_run_respects_target_cap(monkeypatch, capsys):
    from dreadseal.core import scope as scope_module
    from dreadseal.core.models import Scope

    fake = _install_fake_module(monkeypatch)

    original_load_scope_file = scope_module.load_scope_file

    def load_capped_scope(path):
        scope = original_load_scope_file(path)
        return Scope(
            engagement_id=scope.engagement_id,
            hosts=scope.hosts,
            ips=scope.ips,
            max_targets=1,
        )

    monkeypatch.setattr("dreadseal.cli.load_scope_file", load_capped_scope)

    code = _cli_main(
        "run",
        "--scope-file",
        "profiles/example-scope.yaml",
        "--engagement-id",
        "ENG-EXAMPLE-001",
        "--i-have-authorization",
        "--dry-run",
        "--target",
        "dc01.lab.example.internal",
        "--target",
        "192.0.2.10",
    )

    assert code in {3, 4}
    assert fake.calls == []


def test_cli_list_modules_shows_module_status(capsys):
    code = _cli_main("list-modules", "--format", "json")
    payload = json.loads(capsys.readouterr().out)

    assert code == 0
    assert any(item.get("status") == "stub" for item in payload)
