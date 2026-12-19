from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from dreadseal.core.runner import result_to_dict


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            pass
    if hasattr(value, "value") and hasattr(value, "name"):
        return value.value
    return value


def render_json(results: Iterable[Any]) -> str:
    payload = [_json_safe(result_to_dict(r)) for r in results]
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render_markdown(results: Iterable[Any]) -> str:
    items = [_json_safe(result_to_dict(r)) for r in results]
    lines = ["# DreadSeal Report", ""]
    if not items:
        lines.append("No results.")
        return "\n".join(lines) + "\n"
    for item in items:
        lines.append(f"## {item.get('module_id')} - {item.get('target')}")
        lines.append("")
        lines.append(f"- Status: {item.get('status')}")
        lines.append(f"- Started: {item.get('started_at')}")
        lines.append(f"- Finished: {item.get('finished_at')}")
        errors = item.get("errors") or []
        findings = item.get("findings") or []
        lines.append(f"- Findings: {len(findings)}")
        if errors:
            lines.append("- Errors:")
            for err in errors:
                lines.append(f"  - {err}")
        else:
            lines.append("- Errors: none")
        lines.append("")
    return "\n".join(lines) + "\n"


def write_report(results: Iterable[Any], output_path: str | Path, fmt: str = "json") -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "markdown" or fmt == "md":
        content = render_markdown(results)
    elif fmt == "json":
        content = render_json(results)
    else:
        raise ValueError("unsupported format: use json or markdown")
    path.write_text(content, encoding="utf-8")
    return path
