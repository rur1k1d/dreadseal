# DreadSeal Status

Status date: 2026-12-19

This file is the factual snapshot of the project after the Phase 0 correction pass and the Phase 2 guardrail fixes. `DREADSEAL_NEXT_PHASE_PLAN.md` tracks the remaining approved work.

## Project identity

- Path: `/home/kali/OpenCode-Lab/projects/Dreadseal_project`
- Name: DreadSeal, package `dreadseal`, CLI command `dreadseal`
- Version: 0.1.0, Pre-Alpha
- License: Apache-2.0, copyright 2026 Ivan Kryvosheyev
- Runtime: Python >=3.11, standard library only for the scaffold
- Purpose: authorized Active Directory recon and audit toolkit, read-only by default

## Decisions locked

- Platform: Python 3 CLI using argparse.
- Delivery: wrapper or orchestrator around installed tools first, native code later only where safe and valuable.
- Priority modules: LDAP and AD enumeration, BloodHound-compatible collection metadata, ADCS and ACL audit, SMB share enumeration.
- Guardrails: recon and read-only by default. Credentialed read and active tiers require explicit opt-in and authorization gates.
- No third-party code is copied into the repository. External tools are detected at runtime and recorded in `docs/dependencies.md`.

## Phase A: bootstrap complete

- `LICENSE`: full Apache License 2.0 text with copyright 2026 Ivan Kryvosheyev.
- `DISCLAIMER.md`: authorized use only, no warranty, no offensive defaults.
- `README.md`: status, design goals, planned v0.1 modules, safety model, setup and verification commands.
- `.gitignore`: ignores Python artifacts, secrets and keys, reports, evidence, logs, dumps, ccache, kirbi, keytab and hash files.
- `pyproject.toml`: setuptools build, version 0.1.0, console script, dev, yaml and dns extras, pytest, ruff and mypy configuration.
- `docs/`: architecture.md, module-contract.md, safety-tiers.md, threat-model.md, dependencies.md.
- `profiles/`: example-scope.yaml and recon-readonly.yaml, placeholder values only.
- `.opencode/`: five agents (docs-writer, python-pro, security-reviewer, tdd-guide, threat-modeler), three skills (dreadseal-guardrails, python-cli-tdd, security-docs), local plugin manifests.

## Phase B: guardrails and CLI mostly complete

- 17 Python source files, about 1348 lines, in `dreadseal/` plus 8 files in `tests/`.
- CLI entry points: `python -m dreadseal` and console script `dreadseal`. Commands `check`, `list-modules`, `run`, `report` in `dreadseal/cli.py:27`.
- Exit codes: 0 OK, 2 usage, 3 validation, 4 runtime.
- Core modules: models.py with frozen dataclasses and enums, scope.py with allowlist, denylist and IP, CIDR, host and domain matching, authz.py with confirmation, engagement match and tier gates, config.py with profile loading and validation, runner.py with plan, preflight, dry-run, execution and cleanup, redact.py, output.py, logging.py.
- Module system: abstract Module contract and registry in `dreadseal/modules/base.py`. One registered module, `recon.ad_enum`, is an explicit safe stub.
- Fail-closed gates in code: scope allowlist and denylist, `--i-have-authorization`, engagement ID, `--execute` with explicit `--target` for real runs, tier opt-ins `--allow-credentialed-read` and `--enable-active`, no target contact during dry-run, redaction of serialized results and reports.
- A redacting log formatter lives in `dreadseal/core/logging.py`. CLI error paths print generic messages without raw exception text.

## Phase 0: corrections complete (2026-12-17)

Phase 0 corrections are implemented.

- Documentation truth pass completed for the root status/plan docs and core docs.
- Guardrail wiring fixes applied: profile tier allowlist enforcement, config fail-closed validation, dry-run/execute semantics clarified, missing include notes in check, module status surfaced in listing, stricter redaction token matching.
- Unused helper functions and dead scope model field were removed as part of the correction pass.
- Phase 0 test coverage expanded from 35 to 70 tests across 10 files: test_ad_enum.py, test_authz.py, test_cli.py, test_config.py, test_logging.py, test_module_contract.py, test_output.py, test_redact.py, test_runner_dry_run.py, test_scope.py. Phase 2 added test_dns_ldap.py with 20 tests; current total is 90 tests across 11 files.

## QA result (local, 2026-12-17)

- `python -m pytest -q`: 90 passed.
- `python -m ruff check .`: passed.
- `python -m mypy dreadseal`: passed.
- CLI smoke: `--help`, `list-modules`, `check`, and dry-run `run` passed.

A local `.venv` was created for QA. It is local verification environment only and is not part of the product.

## Current state

- First local commit on `main`: `8f4dc72 feat: bootstrap DreadSeal with passive DNS recon`. No remote or push exists.
- Phase 0 corrections are in place and local QA is green (90 tests, ruff, mypy, CLI smoke).
- A local `.venv` exists for QA only; it is not part of the product and should not be treated as a deliverable.
- GitHub publication remains gated: only after midnight on 2026-12-18 and only after a separate explicit instruction. Local `git init` and a first commit are allowed after green QA, but no remote/push is authorized by this status.
- Phase C has started: `recon.dns_ldap` is an active passive read-only DNS SRV/A/AAAA module. `recon.ad_enum` remains an explicit safe stub; other planned collectors are not implemented.
