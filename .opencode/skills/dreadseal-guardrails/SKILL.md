---
name: dreadseal-guardrails
description: Use when designing or implementing DreadSeal features; enforces authorized-use, scope, read-only defaults, and secret-safe handling.
---

# DreadSeal Guardrails

## Non-negotiables
- Authorized lab/engagement only. No unauthorized scanning or misuse guidance.
- Read-only/recon-first by default.
- `credentialed_read` or `active` requires scope allowlist match + `--i-have-authorization` + engagement ID + explicit flag/profile.
- Fail closed when scope/authz/dependency checks fail.
- No hardcoded targets/secrets. Redact outputs/logs.
- No scan data in git; keep evidence local and ignored.
- No third-party code copied. Track dependency licenses.

## Review checklist
- Can this run against an out-of-scope target? If yes, block.
- Can this leak a secret or raw credential material? If yes, redact/remove.
- Is any offensive action possible by default? If yes, gate or remove.
