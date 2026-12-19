from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any, cast

from dreadseal.core.models import CheckResult, Scope, Target


class ScopeError(ValueError):
    pass


def _normalize_name(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _normalize_ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ScopeError("invalid IP address in scope") from exc


def _normalize_cidr(value: str) -> str:
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError as exc:
        raise ScopeError("invalid CIDR in scope") from exc


def _as_str_list(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ScopeError(f"{field} must be a list of strings")
    return tuple(item.strip() for item in value if item.strip())


def _load_data(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8")
    except Exception as exc:
        raise ScopeError("unable to read scope file") from exc
    try:
        if path.suffix.lower() == ".json":
            data = json.loads(text)
        else:
            try:
                import yaml  # type: ignore
            except Exception as exc:  # pragma: no cover - depends on env
                raise ScopeError("YAML scope requires PyYAML; use JSON or install pyyaml") from exc
            data = yaml.safe_load(text)
    except ScopeError:
        raise
    except Exception as exc:
        raise ScopeError("scope file is not valid JSON/YAML") from exc
    if not isinstance(data, dict):
        raise ScopeError("scope file must contain a mapping")
    return data


def load_scope_file(path: str | Path) -> Scope:
    p = Path(path)
    if not p.exists():
        raise ScopeError(f"scope file not found: {p}")
    data = _load_data(p)

    engagement = data.get("engagement")
    scope = data.get("scope")
    limits = data.get("limits", {})
    if not isinstance(engagement, dict):
        raise ScopeError("engagement mapping is required")
    if not isinstance(scope, dict):
        raise ScopeError("scope mapping is required")
    if not isinstance(limits, dict):
        raise ScopeError("limits must be a mapping")

    engagement_id = str(engagement.get("id", "")).strip()
    if not engagement_id:
        raise ScopeError("engagement.id is required")

    domains = tuple(_normalize_name(v) for v in _as_str_list(scope.get("domains"), "scope.domains"))
    hosts = tuple(_normalize_name(v) for v in _as_str_list(scope.get("hosts"), "scope.hosts"))
    ips = tuple(_normalize_ip(v) for v in _as_str_list(scope.get("ips"), "scope.ips"))
    cidrs = tuple(_normalize_cidr(v) for v in _as_str_list(scope.get("cidrs"), "scope.cidrs"))

    deny = scope.get("deny", {})
    if deny is None:
        deny = {}
    if not isinstance(deny, dict):
        raise ScopeError("scope.deny must be a mapping")
    denied_hosts = tuple(
        _normalize_name(v) for v in _as_str_list(deny.get("hosts"), "scope.deny.hosts")
    )
    denied_ips = tuple(_normalize_ip(v) for v in _as_str_list(deny.get("ips"), "scope.deny.ips"))
    denied_cidrs = tuple(
        _normalize_cidr(v) for v in _as_str_list(deny.get("cidrs"), "scope.deny.cidrs")
    )

    max_targets = limits.get("max_targets", 64)
    if not isinstance(max_targets, int) or max_targets < 1:
        raise ScopeError("limits.max_targets must be a positive integer")

    parsed = Scope(
        engagement_id=engagement_id,
        domains=domains,
        hosts=hosts,
        ips=ips,
        cidrs=cidrs,
        denied_hosts=denied_hosts,
        denied_ips=denied_ips,
        denied_cidrs=denied_cidrs,
        max_targets=max_targets,
    )
    if not parsed.target_values():
        raise ScopeError("scope must include at least one allowlisted target")
    return parsed


def _ip_in_cidrs(ip: str, cidrs: tuple[str, ...]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(cidr, strict=False) for cidr in cidrs)


def _host_matches(host: str, patterns: tuple[str, ...]) -> bool:
    return any(host == p or host.endswith("." + p) for p in patterns)


def _classify_target(value: str) -> tuple[str, str]:
    raw = value.strip()
    if not raw:
        raise ScopeError("target value is required")
    if "/" in raw:
        return "cidr", _normalize_cidr(raw)
    try:
        return "ip", _normalize_ip(raw)
    except ValueError:
        return "host", _normalize_name(raw)


def evaluate_target(scope: Scope, target: str | Target) -> CheckResult:
    raw = target.value if isinstance(target, Target) else str(target)
    try:
        kind, normalized = _classify_target(raw)
    except Exception:
        return CheckResult.failed("invalid target", {"target": "<invalid>"})

    if kind == "ip":
        if normalized in scope.denied_ips or _ip_in_cidrs(normalized, scope.denied_cidrs):
            return CheckResult.failed(
                "target explicitly denied", {"target": normalized, "kind": kind}
            )
        if normalized in scope.ips or _ip_in_cidrs(normalized, scope.cidrs):
            return CheckResult.passed("target in scope", {"target": normalized, "kind": kind})
        return CheckResult.failed("target not in allowlist", {"target": normalized, "kind": kind})

    if kind == "cidr":
        network = ipaddress.ip_network(normalized, strict=False)
        for denied in scope.denied_cidrs:
            denied_net = ipaddress.ip_network(denied, strict=False)
            if network.overlaps(denied_net):
                return CheckResult.failed(
                    "target explicitly denied", {"target": normalized, "kind": kind}
                )
        for allowed in scope.cidrs:
            allowed_net = ipaddress.ip_network(allowed, strict=False)
            if network.version == allowed_net.version and cast(Any, network).subnet_of(allowed_net):
                return CheckResult.passed("target in scope", {"target": normalized, "kind": kind})
        return CheckResult.failed("target not in allowlist", {"target": normalized, "kind": kind})

    # host/domain
    if normalized in scope.denied_hosts or _host_matches(normalized, scope.denied_hosts):
        return CheckResult.failed("target explicitly denied", {"target": normalized, "kind": kind})
    if (
        normalized in scope.hosts
        or normalized in scope.domains
        or _host_matches(normalized, scope.hosts)
        or _host_matches(normalized, scope.domains)
    ):
        return CheckResult.passed("target in scope", {"target": normalized, "kind": kind})
    return CheckResult.failed("target not in allowlist", {"target": normalized, "kind": kind})
