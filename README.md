# DreadSeal

Authorized Active Directory security testing toolkit.

![DreadSeal cover](docs/img/cover.jpeg)

> **Authorized use only.** DreadSeal is for labs and engagements you own or have explicit written permission to test. Do not use it for unauthorized scanning, access, or misuse. See [DISCLAIMER.md](DISCLAIMER.md).

## Status

- Phase A bootstrap is complete and Phase B guardrails/CLI are mostly complete (status date: 2026-12-19).
- `recon.dns_ldap` is active (passive read-only DNS SRV/A/AAAA discovery). `recon.ad_enum` is a stub.
- QA reported green on 2026-12-19: 90 pytest tests, `ruff check .`, `mypy dreadseal`.
- Local commits exist on `main`; origin is configured and no push is recorded in this repository state. GitHub publication is gated after 2026-12-18 and only after a separate explicit instruction.

## Safety summary

- Read-only recon is the default profile.
- `run` is dry-run by default. Real execution requires `--execute` and explicit in-scope `--target` values.
- Authorization/scope gates are enforced: in-scope target, `--i-have-authorization`, engagement ID, and profile/safety checks.
- Higher tiers are blocked unless the profile allows them and explicit flags are passed (`--allow-credentialed-read`, `--enable-active`).
- The CLI fails closed on missing/invalid scope, missing authorization/engagement context, invalid targets, and missing execution dependencies.
- No secrets in code/logs/reports by design; outputs are redacted. No scan data belongs in git.

## Modules

| Module | Tier | Status | Notes |
|---|---|---|---|
| `recon.ad_enum` | read_only | stub | Contract stub only; no target contact. |
| `recon.dns_ldap` | read_only | active | Passive SRV lookup for `_ldap._tcp`, `_kerberos._tcp`, `_gc._tcp`, then A/AAAA for discovered SRV hosts. No AXFR, brute force, LDAP bind, or Kerberos requests. |
| `recon.bloodhound_collect` | credentialed_read | planned | Collection integration/metadata only; no vendored collector code. |
| `audit.adcs_audit` | read_only | planned | Read-only AD CS template/enrollment surface audit. |
| `audit.acl_audit` | read_only | planned | Read-only ACL/RBCD/delegation exposure audit. |
| `recon.smb_enum` | read_only | planned | Read-only SMB/share/session/signing surface enumeration. |

## Quickstart (safe dry-run)

Install:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e '.[dev,yaml,dns]'
```

Run a safe local validation flow with placeholder lab values:

```bash
python -m dreadseal list-modules
python -m dreadseal check \
  --scope-file profiles/example-scope.yaml \
  --profile profiles/recon-readonly.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization
python -m dreadseal run \
  --profile profiles/recon-readonly.yaml \
  --scope-file profiles/example-scope.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization \
  --dry-run
```

`dns` installs `dnspython` for real `recon.dns_ldap` execution. Dry-run does not require `dnspython`; real execute fails closed when it is missing.

For the full operator workflow, command reference, safety gates, and troubleshooting, see [docs/usage.md](docs/usage.md).

## Command overview

| Command | Purpose |
|---|---|
| `check` | Validate scope/profile and emit a dry-run plan. |
| `list-modules` | List registered modules. |
| `run` | Dry-run by default; real execution only with `--execute` and explicit `--target`. |
| `report` | Render a JSON result file as JSON or Markdown. |

Exit codes: `0` success, `2` usage error, `3` validation/authorization/scope/profile/input error, `4` runtime/module execution error.

## Documentation

- [Operator usage](docs/usage.md)
- [Architecture](docs/architecture.md)
- [Module contract](docs/module-contract.md)
- [Threat model](docs/threat-model.md)
- [Safety tiers](docs/safety-tiers.md)
- [Dependencies](docs/dependencies.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
