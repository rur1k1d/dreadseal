from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "hash",
    "key",
    "ccache",
    "kirbi",
    "credential",
    "auth",
    "authorization",
    "api_key",
    "client_secret",
    "access_token",
    "refresh_token",
)

REDACTED = "<redacted>"

_TOKEN_RE = re.compile(r"[^a-z0-9]+")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_ACRONYM_BOUNDARY_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]+=*)")
_INLINE_VALUE_RE = re.compile(
    r"(?i)\b(?P<key>[A-Za-z0-9_.-]*?(?:password|passwd|secret|token|hash|key|ccache|kirbi|credential|auth|authorization|api_key|client_secret|access_token|refresh_token)[A-Za-z0-9_.-]*)(?P<sep>\s*[:=]\s*)(?P<value>\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)


def _key_tokens(name: str) -> set[str]:
    # Split camelCase/acronym boundaries first so ntlmHash/NTLMHash -> ntlm hash tokens.
    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1 \2", name)
    normalized = _ACRONYM_BOUNDARY_RE.sub(r"\1 \2", normalized)
    return {token for token in _TOKEN_RE.split(normalized.lower()) if token}


def is_sensitive_key(name: str) -> bool:
    stripped = name.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    tokens = _key_tokens(stripped)
    for token in SENSITIVE_KEY_TOKENS:
        if lowered == token or token in tokens:
            return True
    return False


def _redact_inline_match(match: re.Match[str]) -> str:
    key = match.group("key")
    sep = match.group("sep")
    value = match.group("value")
    if not is_sensitive_key(key):
        return match.group(0)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
        return f"{key}{sep}{value[0]}{REDACTED}{value[-1]}"
    return f"{key}{sep}{REDACTED}"


def redact_string(value: str) -> str:
    redacted = _BEARER_RE.sub(f"Bearer {REDACTED}", value)
    return _INLINE_VALUE_RE.sub(_redact_inline_match, redacted)


def redact_value(value: Any, key_hint: str | None = None) -> Any:
    if key_hint and is_sensitive_key(key_hint):
        return REDACTED
    if isinstance(value, Mapping):
        return {str(k): redact_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, tuple):
        return tuple(redact_value(v) for v in value)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, set):
        return {redact_value(v) for v in value}
    if isinstance(value, str):
        return redact_string(value)
    return value


def redact_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    return {str(k): redact_value(v, str(k)) for k, v in data.items()}
