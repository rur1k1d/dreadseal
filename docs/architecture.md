# Architecture

## Purpose

DreadSeal is a Python 3 CLI that orchestrates authorized, read-only-first Active Directory security checks. The v0.1 design favors wrappers around existing installed tools and normalized reporting over reimplementing offensive tooling.

## Trust boundaries

- **Operator/CLI boundary:** user supplies intent, scope, profile, and authorization flags.
- **Local filesystem boundary:** config, scope files, reports, and evidence stay local; sensitive artifacts must not be committed.
- **External tool boundary:** optional third-party binaries may be invoked only after preflight checks; outputs are treated as untrusted input.
- **Target AD boundary:** domain services (LDAP/LDAPS, DNS, SMB, RPC, AD CS endpoints) are in-scope targets only.

## High-level flow

```text
CLI -> config/profile loader -> scope validator -> authz gate -> module preflight -> runner -> module -> normalize/redact -> report
```

1. CLI parses command and loads profile/scope. `run` requires an explicit `--target`.
2. Scope validator confirms the target is explicitly allowlisted and not denylisted.
3. Authorization gate enforces engagement context, authorization confirmation, and explicit tier opt-ins.
4. Runner selects modules via `profile.allows_tier(tier)` and performs dry-run planning or execution.
5. Module preflight checks dependencies, target match, and safety tier without target contact.
6. Module returns structured findings/evidence metadata during a real run.
7. Output layer redacts sensitive fields and writes JSON/Markdown locally.

## Core components

| Component | Responsibility |
|---|---|
| `cli.py` | Command parsing, user-facing errors, exit codes |
| `core/config.py` | Profile/config loading and validation |
| `core/scope.py` | Allowlist parsing and target matching (fail closed) |
| `core/authz.py` | Authorization gate and safety-tier enforcement |
| `core/runner.py` | Module selection, dry-run, execution lifecycle |
| `core/models.py` | Dataclasses for targets, findings, evidence, results |
| `core/redact.py` | Secret/sensitive-field redaction |
| `core/output.py` | JSON/Markdown report writing |
| `core/logging.py` | Safe logging without secrets |

## Module layout

- `modules/base.py`: module interface/protocol and registry with optional `status` metadata (`stub`, `planned`, `active`).
- `modules/recon/`: read-only discovery and audit modules. `recon.ad_enum` is the registered stub; `recon.dns_ldap` is the active first Phase C module.
- `modules/report/`: report rendering/summarization.

## Execution modes

- **check:** validate config/scope/authz/dependencies; no target contact required beyond local checks.
- **dry-run (default):** `run` without `--execute` produces an execution plan and preflight decisions; no target contact. `--dry-run` is a compatibility alias.
- **real run:** `run --execute` with an explicit `--target` executes selected modules only after all gates pass.
- **tier opt-ins:** `--allow-credentialed-read` and `--enable-active` are independent opt-ins and must also be allowed by the profile via `profile.allows_tier(tier)`.

## Current status

Phase A bootstrap is complete and Phase B guardrails/CLI are mostly complete (2026-12-17). Phase C has started with `recon.dns_ldap`, an active passive read-only module. `recon.ad_enum` remains a stub.

## Design constraints

- No offensive execution path by default.
- No implicit network target discovery outside declared scope.
- No vendored third-party exploit/attack code.
- Real execution requires `--execute`, an explicit `--target`, authorization context, scope allowlist, and profile tier approval.
- Deterministic, testable core with mocked external tools.
