# DreadSeal Master Plan (v0.1 design lock)

## 0. Status
- Project: `DreadSeal` (authorized Active Directory security testing toolkit)
- Path: `/home/kali/OpenCode-Lab/projects/Dreadseal_project`
- Status date: 2026-12-19. Phase A bootstrap is complete. Phase B guardrails and CLI are mostly complete. Phase 0 corrections are implemented (docs truth pass, guardrail wiring fixes, tests expanded). Phase C has started with `recon.dns_ldap` active; other collectors remain planned.
- Local QA (2026-12-19): 90 tests pass, `ruff check .` passes, `mypy dreadseal` passes, CLI smoke passes. A local `.venv` was created for QA and is not part of the product.
- GitHub publication is gated: after midnight on 2026-12-18 and only after a separate explicit instruction. No remote/push is implied by this status.
- This document is the design lock and restart handoff. `DREADSEAL_STATUS.md` records completed work and `DREADSEAL_NEXT_PHASE_PLAN.md` defines the active execution plan.

## 1. Confirmed decisions
- Name: `DreadSeal` (slug `dreadseal`, CLI `dreadseal`).
- License: Apache-2.0 (recommended: permissive + explicit patent grant/patent retaliation). Copyright holder: Ivan Kryvosheyev (confirmed).
- v0.1 platform: Python 3 CLI (cross-platform orchestration/wrappers).
- Delivery model: wrapper/orchestrator around existing installed tools first; native reimplementation later where safe and valuable.
- Priority modules: LDAP/AD object enum, BloodHound-compatible collection integration, ADCS/ACL audit, SMB/share enum.
- Guardrail: recon/read-only by default; any credentialed/active/abuse capability is explicit opt-in and authorization-gated.

## 2. Name/license check (step 1)
- Quick web scan: no obvious existing `DreadSeal`/`dreadseal` AD security toolkit repo found. `DreadGOAD` exists but is a different project (AD lab deployer), not a naming conflict.
- Not a legal trademark clearance.
- LICENSE action: only after explicit confirmation write full Apache License 2.0 text with:
  - `Copyright 2026 Ivan Kryvosheyev` (or commander-confirmed entity).

## 3. Vision and scope mapping

### Goal
Build one modular AD enumeration/recon/audit toolkit that can replace/consolidate many common AD recon workflows into a single authorized, auditable CLI.

### In-scope (DreadSeal-owned or orchestrated, read-only first)
- AD/LDAP enumeration: users, groups, computers, trusts, SPNs, delegation, password policy, domain/forest metadata.
- BloodHound-compatible collection integration (invoke/ingest/export metadata; do not reimplement SharpHound internals in v0.1).
- ADCS audit (certificate template / enrollment surface, read-only checks).
- ACL/GPO audit (dangerous ACLs, RBCD exposure, GPO/reporting surface, delegation drift).
- SMB/share/session/local-admin surface enumeration (read-only).
- DNS/LDAP/Kerberos recon metadata (safe discovery).
- Normalized findings, evidence metadata, JSON/Markdown reporting, redaction.

### Explicitly out of scope / not bundled (high abuse or offensive execution)
Do not copy, vendor, or wrap as default execution: Mimikatz/Invoke-Mimi/SafetyKatz, credential dumping loaders, Rubeus abuse actions, Sliver/C2, netcat/reverse shells, AMSI/ETW bypass scripts, coercion/exploit binaries (DFSCoerce/MS-RPRN/WSPCoerce), John cracking workflows, hfs, raw exploit payloads.
These may be referenced only in docs as external tools with license/authorization notes; no binaries/scripts copied into repo.

### Mapping from commander-provided list
- Replace/consolidate (v0.1-v1): ADModule/PowerView-style LDAP enum, BloodHound/SharpHound collection integration, ADACLScanner/GPOddity/Certify/PowerUpSQL-style read-only audits, Impacket read-only recon uses (where installed), PowerHuntShares-style share discovery (read-only).
- Reference only / never vendored: InviShell, Amsi-* , Invoke-* attack chains, Mimikatz/Rubeus/SafetyKatz, Sliver, netcat, John, coercion binaries, PEAS/priv-esc exploit tooling, loaders.
- Not DreadSeal: HeidiSQL/Neo4j/OpenSSL installers/portable apps (external dependencies, not project code).

## 4. Guardrails (non-negotiable)
- Authorized lab/engagement only. Every run requires explicit authorization context.
- Read-only/recon-first default profile. No exploitation, no credential dumping, no password spraying, no coercion, no persistence.
- Any `credentialed_read` or `active` module requires ALL: scope file allowlist match, `--i-have-authorization`, engagement ID, and explicit profile/flag (`--enable-active` for active tier). Default is deny.
- Fail closed on missing scope/authz/dependency checks.
- No hardcoded targets, domains, usernames, passwords, hashes, tokens, or keys.
- No secrets in CLI args logged/output; prefer env/secret store references. Redact sensitive fields.
- No scan data in git. `.gitignore` must cover `reports/`, `evidence/`, `*.jsonl` raw outputs, dumps, ccache/kirbi, ntds, env files, keys.
- No third-party code copied. Record dependency/tool name, version, license, and invocation mode in `docs/dependencies.md`.

## 5. Proposed repository structure

```text
Dreadseal_project/
  .opencode/
    agents/
    skills/
  DREADSEAL_MASTER_PLAN.md
  README.md
  LICENSE                      # after confirmation
  DISCLAIMER.md
  pyproject.toml
  .gitignore
  docs/
    architecture.md
    module-contract.md
    threat-model.md
    dependencies.md
    safety-tiers.md
  dreadseal/
    __init__.py
    cli.py
    core/
      config.py
      scope.py
      authz.py
      runner.py
      models.py
      redact.py
      output.py
      logging.py
    modules/
      base.py
      recon/
        dns_ldap.py
        ad_enum.py
        bloodhound_collect.py    # integration wrapper, optional
        gpo_enum.py
        acl_audit.py
        adcs_audit.py
        smb_enum.py
      report/
        summary.py
  profiles/
    recon-readonly.yaml
    example-scope.yaml
  tests/
    test_scope.py
    test_authz.py
    test_module_contract.py
    test_redact.py
    test_cli_dry_run.py
```

## 6. Module contract (v0.1)

Each module implements:
- `id: str` (stable, e.g. `recon.ad_enum`)
- `name: str`
- `version: str`
- `category: "recon" | "audit" | "report" | "active"`
- `safety_tier: "read_only" | "credentialed_read" | "active"`
- `requires`: auth type, ports/protocols, external tools, privileges
- `inputs_schema` / `outputs_schema`
- `preflight(context) -> CheckResult` (scope, authz, deps, profile)
- `run(context) -> ModuleResult`
- `cleanup()`

Core models:
- `Target`: domain/host/ip, type, source
- `Finding`: id, severity, confidence, title, description, affected, evidence_refs, remediation, tags
- `Evidence`: id, kind, path/ref, hash, timestamp, redacted
- `ModuleResult`: module, target, started_at, finished_at, status, findings, evidence, errors

Runner rules:
- refuses execution when scope/authz fails
- records dry-run plan
- normalizes tool exit codes/errors
- never echoes secrets
- writes machine-readable JSON and human-readable Markdown

## 7. First implementation plan

### Phase A - Project bootstrap (safe skeleton) (complete)
1. Write LICENSE (after confirmation), README, DISCLAIMER, .gitignore, pyproject.
2. Add docs: architecture, module-contract, threat-model, dependencies, safety-tiers.
3. Add core dataclasses and interfaces (`models.py`, `modules/base.py`).

### Phase B - Guardrails and CLI (mostly complete)
4. Implement scope loader/allowlist enforcement (`scope.py`).
5. Implement authorization gate (`authz.py`) and profiles.
6. Implement runner + dry-run + output redaction.
7. Implement CLI: `check`, `list-modules`, `run --dry-run`, `report`.

### Phase 0 - Corrections before first module (complete, 2026-12-17)
8. Docs truth pass and gate alignment.
9. Guardrail wiring fixes and dead-code cleanup.
10. Test expansion and local QA. Phase 0 result: 70 tests pass, ruff passes, mypy passes, CLI smoke passes. Current suite after Phase 2: 90 tests pass.

### Phase C - Read-only recon modules (in progress)
11. `dns_ldap.py`: DNS/LDAP/DC discovery (read-only). First module implemented and active.
12. `ad_enum.py`: real LDAP users/groups/computers/SPNs/delegation/password policy collection (current `recon.ad_enum` is a safe stub only).
13. `adcs_audit.py`: certificate template/enrollment surface (read-only).
14. `acl_audit.py`: dangerous ACL/RBCD/delegation exposure (read-only).
15. `smb_enum.py`: shares/sessions/signing exposure (read-only, optional creds).
16. `bloodhound_collect.py`: optional wrapper around installed collector; import metadata only.

### Phase D - Tests and verification (ongoing)
17. Unit tests: scope deny/allow, authz deny-by-default, redaction, dry-run.
18. Integration tests with mocked command outputs (no live AD).
19. Static checks and packaging smoke.

## 8. Verification commands

```bash
cd /home/kali/OpenCode-Lab/projects/Dreadseal_project
python -m compileall dreadseal tests
python -m pytest -q
python -m ruff check .
python -m mypy dreadseal
python -m dreadseal --help
python -m dreadseal check --scope-file profiles/example-scope.yaml --profile profiles/recon-readonly.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization
python -m dreadseal list-modules
python -m dreadseal run --profile profiles/recon-readonly.yaml --scope-file profiles/example-scope.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization --dry-run
```

Notes:
- `ruff`/`mypy` run only if configured/installed.
- Dry-run must not contact targets; live checks require authorized scope and explicit confirmation.

## 9. Dependencies policy (initial)
- Python stdlib first.
- Optional: `ldap3`, `dnspython`, `pyyaml`, `rich`/`typer` (only after review).
- External tools (optional, detected at runtime): BloodHound collectors, Impacket scripts, Certipy, PowerShell/RSAT. Never vendored.
- Every dependency/tool: record license and source in `docs/dependencies.md`.

## 10. Confirmations (closed 2026-12-17)
- Copyright holder for Apache-2.0: Ivan Kryvosheyev (confirmed).
- First Phase C module: `recon.dns_ldap` (confirmed).
- BloodHound integration in v0.1: metadata/import only. Collector execution wrapper remains excluded from the default profile.
