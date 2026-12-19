from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dreadseal.core.authz import evaluate_authorization
from dreadseal.core.config import load_profile
from dreadseal.core.logging import get_logger
from dreadseal.core.models import AuthzContext, SafetyTier, Scope
from dreadseal.core.output import render_json, render_markdown, write_report
from dreadseal.core.redact import redact_value
from dreadseal.core.runner import build_plan, run_modules
from dreadseal.core.scope import ScopeError, load_scope_file
from dreadseal.modules.base import REGISTRY

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_VALIDATION = 3
EXIT_RUNTIME = 4

LOGGER = get_logger("dreadseal.cli")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dreadseal", description="DreadSeal - authorized AD recon/audit scaffold"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Validate scope/profile and emit dry-run plan")
    p_check.add_argument("--scope-file", required=True)
    p_check.add_argument("--profile", default="profiles/recon-readonly.yaml")
    p_check.add_argument("--engagement-id", default=None)
    p_check.add_argument("--i-have-authorization", action="store_true")
    p_check.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Compatibility alias; check is always dry-run",
    )
    p_check.add_argument("--format", choices=["json", "markdown"], default="json")

    p_list = sub.add_parser("list-modules", help="List registered modules")
    p_list.add_argument("--format", choices=["text", "json"], default="text")

    p_run = sub.add_parser("run", help="Run selected modules (dry-run by default)")
    p_run.add_argument("--scope-file", required=True)
    p_run.add_argument("--profile", default="profiles/recon-readonly.yaml")
    p_run.add_argument("--engagement-id", required=True)
    p_run.add_argument("--i-have-authorization", action="store_true")
    p_run.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Compatibility alias; execution stays disabled unless --execute is set",
    )
    p_run.add_argument(
        "--execute", action="store_true", help="Execute modules (disabled by default; still gated)"
    )
    p_run.add_argument("--allow-credentialed-read", action="store_true")
    p_run.add_argument("--enable-active", action="store_true")
    p_run.add_argument(
        "--target", action="append", default=[], help="In-scope target value (must be allowlisted)"
    )
    p_run.add_argument("--format", choices=["json", "markdown"], default="json")
    p_run.add_argument("--output", default=None)

    p_report = sub.add_parser("report", help="Render a JSON result file as markdown/json")
    p_report.add_argument("--input", required=True)
    p_report.add_argument("--format", choices=["json", "markdown"], default="markdown")

    return parser


def _load_scope_or_exit(path: str) -> Scope:
    try:
        return load_scope_file(path)
    except ScopeError:
        LOGGER.warning("scope validation failed")
        print("scope error: invalid or missing scope file", file=sys.stderr)
        raise SystemExit(EXIT_VALIDATION) from None


def _cmd_list_modules(args: argparse.Namespace) -> int:
    modules = []
    for cls in REGISTRY.modules():
        item = {
            "id": cls.id,
            "name": cls.name,
            "version": cls.version,
            "category": getattr(cls.category, "value", str(cls.category)),
            "safety_tier": getattr(cls.safety_tier, "value", str(cls.safety_tier)),
        }
        status = getattr(cls, "status", None)
        if status:
            item["status"] = str(status)
        modules.append(item)
    if args.format == "json":
        print(json.dumps(modules, indent=2))
    else:
        if not modules:
            print("No modules registered.")
        for m in modules:
            status = m.get("status")
            suffix = f"\t{status}" if status else ""
            print(f"{m['id']}\t{m['safety_tier']}\t{m['name']}{suffix}")
    return EXIT_OK


def _cmd_check(args: argparse.Namespace) -> int:
    scope = _load_scope_or_exit(args.scope_file)
    try:
        profile = load_profile(args.profile)
    except Exception:
        print("profile error: invalid profile", file=sys.stderr)
        return EXIT_VALIDATION

    engagement_id = args.engagement_id or scope.engagement_id
    authz = AuthzContext(
        scope=scope,
        i_have_authorization=bool(args.i_have_authorization),
        engagement_id=engagement_id,
        profile=profile.name,
        allow_credentialed_read=False,
        enable_active=False,
        dry_run=True,
    )
    authz_result = evaluate_authorization(authz, SafetyTier.READ_ONLY, target=None)
    try:
        plan = build_plan(
            scope=scope, profile=profile, registry=REGISTRY, targets=None, dry_run=True
        )
    except Exception:
        print("plan error: unable to build plan", file=sys.stderr)
        return EXIT_VALIDATION

    payload: dict[str, Any] = {
        "ok": authz_result.ok and bool(plan.targets),
        "scope_engagement_id": scope.engagement_id,
        "profile": profile.name,
        "dry_run": True,
        "authorization": {"ok": authz_result.ok, "reason": authz_result.reason},
        "targets": [t.value for t in plan.targets],
        "modules": list(plan.modules),
        "notes": list(plan.notes),
    }
    if args.format == "markdown":
        print("# DreadSeal Check")
        print()
        print(f"- OK: {payload['ok']}")
        print(f"- Engagement: {payload['scope_engagement_id']}")
        print(f"- Profile: {payload['profile']}")
        print(f"- Dry run: {payload['dry_run']}")
        print(f"- Authorization: {payload['authorization']['reason']}")
        print(f"- Targets: {len(payload['targets'])}")
        print(f"- Modules: {len(payload['modules'])}")
    else:
        print(json.dumps(payload, indent=2))
    return EXIT_OK if payload["ok"] else EXIT_VALIDATION


def _cmd_run(args: argparse.Namespace) -> int:
    scope = _load_scope_or_exit(args.scope_file)
    try:
        profile = load_profile(args.profile)
    except Exception:
        print("profile error: invalid profile", file=sys.stderr)
        return EXIT_VALIDATION

    dry_run = not bool(args.execute)
    if not dry_run and not args.target:
        print(
            "run error: --execute requires explicit --target (no implicit scope-wide execution)",
            file=sys.stderr,
        )
        return EXIT_VALIDATION
    authz = AuthzContext(
        scope=scope,
        i_have_authorization=bool(args.i_have_authorization),
        engagement_id=args.engagement_id,
        profile=profile.name,
        allow_credentialed_read=bool(args.allow_credentialed_read),
        enable_active=bool(args.enable_active),
        dry_run=dry_run,
    )

    # Fail closed early for base gate.
    base_gate = evaluate_authorization(authz, SafetyTier.READ_ONLY, target=None)
    if not base_gate.ok:
        print(f"authorization error: {base_gate.reason}", file=sys.stderr)
        return EXIT_VALIDATION

    targets = args.target or list(scope.target_values())
    LOGGER.info("run requested (dry_run=%s, target_count=%s)", dry_run, len(targets))
    try:
        results = run_modules(
            scope=scope,
            authz=authz,
            profile=profile,
            registry=REGISTRY,
            targets=targets,
            dry_run=dry_run,
        )
    except ScopeError:
        print("scope error: target validation failed", file=sys.stderr)
        return EXIT_VALIDATION
    except Exception:
        print("run error: execution failed", file=sys.stderr)
        return EXIT_RUNTIME

    if args.output:
        path = write_report(results, args.output, fmt=args.format)
        print(str(path))
    else:
        if args.format == "markdown":
            print(render_markdown(results), end="")
        else:
            print(render_json(results), end="")

    has_error = any(
        getattr(r, "status", None) and getattr(r.status, "value", str(r.status)) == "error"
        for r in results
    )
    return EXIT_RUNTIME if has_error else EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    p = Path(args.input)
    if not p.exists():
        print("report error: input not found", file=sys.stderr)
        return EXIT_VALIDATION
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        print("report error: invalid JSON input", file=sys.stderr)
        return EXIT_VALIDATION
    if not isinstance(data, list):
        print("report error: expected JSON list", file=sys.stderr)
        return EXIT_VALIDATION
    safe_data = redact_value(data)
    if args.format == "markdown":
        lines = ["# DreadSeal Report", ""]
        for item in safe_data:
            if not isinstance(item, dict):
                continue
            lines.append(f"## {item.get('module_id')} - {item.get('target')}")
            lines.append("")
            lines.append(f"- Status: {item.get('status')}")
            errors = item.get('errors') or []
            lines.append(f"- Findings: {len(item.get('findings') or [])}")
            if errors:
                lines.append("- Errors:")
                for e in errors:
                    lines.append(f"  - {e}")
            else:
                lines.append("- Errors: none")
            lines.append("")
        print("\n".join(lines))
    else:
        print(json.dumps(safe_data, indent=2, ensure_ascii=False))
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "list-modules":
            return _cmd_list_modules(args)
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "report":
            return _cmd_report(args)
        parser.print_help()
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_RUNTIME


if __name__ == "__main__":
    raise SystemExit(main())
