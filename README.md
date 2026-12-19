# DreadSeal

Authorized Active Directory security testing toolkit.

> **Authorized use only.** DreadSeal is for labs and engagements you own or have explicit written permission to test. Do not use it for unauthorized scanning, access, or misuse. See [DISCLAIMER.md](DISCLAIMER.md).

## Status

Phase A bootstrap is complete and Phase B guardrails/CLI are mostly complete (status date: 2026-12-19). Phase 0 corrections are implemented (docs truth pass, guardrail wiring fixes, tests expanded). Phase C has started: `recon.dns_ldap` is implemented as a passive, read-only DNS SRV/A/AAAA discovery module. `recon.ad_enum` remains a safe stub. Current test suite: 90 tests pass. Final QA on 2026-12-19: `pytest -q` (90 passed), `ruff check .` passed, `mypy dreadseal` passed, CLI smoke passed. A local `.venv` was created for QA and is not part of the product. The first local commit is created on `main`; no remote or push exists. GitHub publication is gated: after 2026-12-18 and only after a separate explicit instruction.

## Design goals

- Recon/read-only by default.
- Wrapper/orchestrator first for existing AD tooling; native reimplementation only where safe and valuable.
- Explicit authorization and scope checks before any target interaction.
- Normalized findings/evidence metadata with redaction.
- No third-party code copied into this repository.

## v0.1 modules

| Module | Tier | Status | Intent |
|---|---|---|---|
| `recon.ad_enum` | read_only | stub | LDAP/AD object enumeration contract stub (no target contact) |
| `recon.dns_ldap` | read_only | active | Passive DNS SRV discovery for `_ldap._tcp`, `_kerberos._tcp`, `_gc._tcp`, then A/AAAA for discovered hosts; no AXFR, no brute force, no LDAP bind, no Kerberos requests |
| `recon.bloodhound_collect` | credentialed_read | planned | BloodHound collection integration/metadata only; no vendored collector code; excluded from default profile |
| `audit.adcs_audit` | read_only | planned | AD CS template/enrollment surface audit (read-only) |
| `audit.acl_audit` | read_only | planned | Dangerous ACL/RBCD/delegation exposure audit (read-only) |
| `recon.smb_enum` | read_only | planned | SMB/share/session/signing surface enumeration (read-only) |

## Safety model

- **Default:** read-only recon profile.
- **Credentialed read / active:** blocked unless all gates pass: in-scope target + `--i-have-authorization` + engagement ID + explicit profile/flag (for active tier: `--enable-active`).
- **Fail closed:** missing scope, missing authorization, or missing dependency checks stop execution.
- **No secrets:** no hardcoded targets/credentials; sensitive values are redacted from outputs/logs.
- **No scan data in git:** reports/evidence/logs and credential artifacts are ignored by `.gitignore`.

## Project layout

```text
dreadseal/          Python package (CLI + core + modules)
docs/               Architecture, contracts, threat model, safety, dependencies
profiles/           Example scope/profile files (placeholders only)
tests/              Guardrail and contract tests (90 tests)
```

## Setup (development)

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e '.[dev,yaml,dns]'
```

`dns` installs the optional `dnspython` dependency used by `recon.dns_ldap` real execution. Dry-run does not require `dnspython`; a real execute run fails closed if it is missing.

## Commands

Implemented commands use placeholder targets and scope files only. `run` is dry-run by default. An explicit in-scope `--target` is required only with `--execute`; dry-run uses the scope allowlist when no target is supplied.

```bash
dreadseal --help
dreadseal check --scope-file profiles/example-scope.yaml --profile profiles/recon-readonly.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization
dreadseal list-modules
dreadseal run --profile profiles/recon-readonly.yaml --scope-file profiles/example-scope.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization --dry-run
dreadseal run --profile profiles/recon-readonly.yaml --scope-file profiles/example-scope.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization --execute --target dc01.lab.example.internal
dreadseal report --input ./local-report.json --format markdown
```

`--dry-run` remains available as a compatibility alias. With no `--execute`, no target contact occurs. Higher-tier opt-ins are separate flags (`--allow-credentialed-read` and `--enable-active`) and require profile allowlist approval.

`recon.dns_ldap` is read-only and passive. It queries only SRV records for `_ldap._tcp.<domain>`, `_kerberos._tcp.<domain>`, and `_gc._tcp.<domain>`, then A/AAAA records for discovered hostnames. It does not perform zone transfer, subdomain brute force, LDAP bind, or Kerberos requests. Resolver nameservers and timeout come from profile config `modules.config.recon.dns_ldap.nameservers` and `modules.config.recon.dns_ldap.timeout_seconds` (system resolver is used when nameservers are not set). Use `--execute` only for an in-scope, authorized target.

## Verification

```bash
python -m compileall dreadseal tests
python -m pytest -q
python -m ruff check .
python -m mypy dreadseal
python -m dreadseal --help
python -m dreadseal list-modules
python -m dreadseal check --scope-file profiles/example-scope.yaml --profile profiles/recon-readonly.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization
python -m dreadseal run --profile profiles/recon-readonly.yaml --scope-file profiles/example-scope.yaml --engagement-id ENG-EXAMPLE-001 --i-have-authorization --dry-run
```

## Documentation

- [Architecture](docs/architecture.md)
- [Module contract](docs/module-contract.md)
- [Threat model](docs/threat-model.md)
- [Safety tiers](docs/safety-tiers.md)
- [Dependencies](docs/dependencies.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
