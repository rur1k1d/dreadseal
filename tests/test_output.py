import json
from dataclasses import dataclass
from datetime import UTC, datetime

from dreadseal.core.models import RunStatus
from dreadseal.core.output import render_json, render_markdown, write_report


@dataclass
class FakeModuleResult:
    module_id: str
    target: str
    status: RunStatus
    started_at: datetime
    finished_at: datetime
    findings: tuple = ()
    evidence: tuple = ()
    errors: tuple = ()
    password: str = ""
    api_token: str = ""


def _result_with_secret() -> FakeModuleResult:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return FakeModuleResult(
        module_id="recon.ad_enum",
        target="dc01.lab.example.internal",
        status=RunStatus.OK,
        started_at=now,
        finished_at=now,
        errors=("password=hunter2",),
        password="hunter2",
        api_token="abc123XYZ",
    )


def test_render_json_redacts_sensitive_keys_from_module_result_like_data():
    rendered = render_json([_result_with_secret()])
    payload = json.loads(rendered)

    assert "hunter2" not in rendered
    assert "abc123XYZ" not in rendered
    assert payload[0]["password"] == "<redacted>"
    assert payload[0]["api_token"] == "<redacted>"


def test_render_markdown_redacts_sensitive_keys_from_module_result_like_data():
    rendered = render_markdown([_result_with_secret()])

    assert "hunter2" not in rendered
    assert "abc123XYZ" not in rendered
    assert "dc01.lab.example.internal" in rendered


def test_write_report_writes_redacted_content_to_tmp_path(tmp_path):
    output = tmp_path / "reports" / "result.json"

    path = write_report([_result_with_secret()], output, fmt="json")

    assert path == output
    assert path.exists()
    content = path.read_text(encoding="utf-8")
    assert "hunter2" not in content
    assert "abc123XYZ" not in content
    assert json.loads(content)[0]["password"] == "<redacted>"
