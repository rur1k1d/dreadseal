# DreadSeal Operator Usage

This document describes the current operator workflow for DreadSeal. It is intentionally factual and limited to implemented behavior.

## What DreadSeal is

DreadSeal is an authorized Active Directory security testing toolkit. The current repository provides a Python CLI with safety gates, scope/profile validation, dry-run planning, and a small set of module states.

### Current module status

| Module | Tier | Status | Current behavior |
|---|---|---|---|
| `recon.dns_ldap` | read_only | active | Passive DNS SRV discovery for `_ldap._tcp.<domain>`, `_kerberos._tcp.<domain>`, and `_gc._tcp.<domain>`, then A/AAAA lookups only for discovered SRV target hostnames. |
| `recon.ad_enum` | read_only | stub | Registered stub. No target contact. Returns skipped/not implemented behavior. |
| `recon.bloodhound_collect` | credentialed_read | planned | Not implemented. Excluded from the default recon-readonly profile. |
| `audit.adcs_audit` | read_only | planned | Not implemented. |
| `audit.acl_audit` | read_only | planned | Not implemented. |
| `recon.smb_enum` | read_only | planned | Not implemented. |

## Authorized use and safety rules

Use DreadSeal only in a lab or on systems you own or have explicit written permission to test.

Before any run:

- Confirm written authorization and the exact scope.
- Use a scope file with explicit allowlisted targets. Keep deny rules when needed.
- Use an engagement ID that matches the authorized engagement.
- Start with `list-modules`, `check`, and a dry-run `run`.
- Do not place secrets, credentials, or tokens in CLI arguments, scope/profile files, or committed files.
- Use `--execute` only after dry-run output, scope, and authorization context are verified.
- Pass explicit `--target` values for real execution. DreadSeal does not perform implicit scope-wide execution.
- Treat output files as local assessment artifacts. Reports/evidence/logs and credential artifacts are not intended for git.

Safety model (current):

- Read-only recon is the default profile.
- `run` is dry-run by default. No target contact occurs unless `--execute` is set.
- Real execution requires an in-scope target, `--i-have-authorization`, an engagement ID, a valid scope file, and profile/safety checks.
- Higher tiers are blocked unless the profile allows them and explicit flags are passed (`--allow-credentialed-read`, `--enable-active`).
- The CLI fails closed on missing/invalid scope, missing authorization/engagement context, invalid targets, and missing dependencies required for execution.
- Sensitive values are redacted in output/logging paths where redaction is implemented.

## Quickstart (safe path)

These examples use placeholder lab values included in the repository.

### 1. Install (development)

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -U pip
python -m pip install -e '.[dev,yaml,dns]'
```

Notes:

- `yaml` enables YAML scope/profile loading with PyYAML.
- `dns` installs `dnspython`, which is required for real `recon.dns_ldap` execution.
- Dry-run planning does not require `dnspython`; a real execute run fails closed if it is missing.

### 2. List modules

```bash
python -m dreadseal list-modules
```

### 3. Validate scope/profile (dry-run planning)

```bash
python -m dreadseal check \
  --scope-file profiles/example-scope.yaml \
  --profile profiles/recon-readonly.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization
```

`check` validates scope/profile and emits a dry-run plan. It uses the scope allowlist as targets and reports authorization result. It does not contact targets.

### 4. Run dry-run (no target contact)

```bash
python -m dreadseal run \
  --profile profiles/recon-readonly.yaml \
  --scope-file profiles/example-scope.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization \
  --dry-run
```

`--dry-run` is a compatibility alias. `run` is dry-run by default when `--execute` is not set.

## Which command when

| Command | Use it when | Target contact |
|---|---|---|
| `dreadseal list-modules` | You need to see registered modules, tiers, and status. | No. |
| `dreadseal check` | You want to validate scope/profile inputs and see a dry-run plan before execution. | No. |
| `dreadseal run` | You want a dry-run plan (default) or a gated real execution (`--execute`). | No by default; only with `--execute` after gates pass. |
| `dreadseal report` | You want to render a saved JSON result file as JSON or Markdown. | No. |

## Command reference

Global:

```bash
python -m dreadseal --help
```

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | Success. |
| 2 | Usage/argument parsing error. |
| 3 | Validation, authorization, scope, profile, or input error. |
| 4 | Runtime or module execution error. |

### `check`

Purpose: validate scope/profile and emit a dry-run plan.

```bash
python -m dreadseal check --scope-file SCOPE_FILE [--profile PROFILE] [--engagement-id ENGAGEMENT_ID] [--i-have-authorization] [--dry-run] [--format {json,markdown}]
```

Flags:

- `--scope-file SCOPE_FILE` (required): path to scope YAML/JSON file.
- `--profile PROFILE` (optional): profile path. Default: `profiles/recon-readonly.yaml`.
- `--engagement-id ENGAGEMENT_ID` (optional): engagement ID. If omitted, check uses the scope engagement ID.
- `--i-have-authorization` (optional flag): confirms authorization for the selected context.
- `--dry-run` (optional): compatibility alias; check is always dry-run.
- `--format {json,markdown}` (optional): output format. Default: `json`.

Behavior:

- Loads and validates the scope file.
- Loads and validates the profile.
- Evaluates authorization context and builds a dry-run plan.
- Uses scope allowlist values as plan targets.
- Returns exit code 3 when validation/authorization/plan preconditions fail.

### `list-modules`

Purpose: list registered modules.

```bash
python -m dreadseal list-modules [--format {text,json}]
```

Flags:

- `--format {text,json}` (optional): output format. Default: `text`.

Behavior:

- Prints module ID, safety tier, name, and status (when present).

### `run`

Purpose: run selected modules in dry-run mode by default, or execute gated modules when explicitly requested.

```bash
python -m dreadseal run --scope-file SCOPE_FILE --profile PROFILE --engagement-id ENGAGEMENT_ID [--i-have-authorization] [--dry-run] [--execute] [--allow-credentialed-read] [--enable-active] [--target TARGET] [--format {json,markdown}] [--output OUTPUT]
```

Flags:

- `--scope-file SCOPE_FILE` (required): scope file path.
- `--profile PROFILE` (required by operator workflow; CLI default is `profiles/recon-readonly.yaml`): profile path.
- `--engagement-id ENGAGEMENT_ID` (required): engagement ID.
- `--i-have-authorization` (required for authorized execution): explicit authorization confirmation.
- `--dry-run` (optional): compatibility alias; execution stays disabled unless `--execute` is set.
- `--execute` (optional): perform real execution. Disabled by default.
- `--allow-credentialed-read` (optional): opt-in for credentialed read tier. Also requires profile allow.
- `--enable-active` (optional): opt-in for active tier. Also requires profile allow.
- `--target TARGET` (optional, repeatable): in-scope target value. Required with `--execute`.
- `--format {json,markdown}` (optional): output format. Default: `json`.
- `--output OUTPUT` (optional): write report to a local file.

Behavior:

- Loads and validates scope and profile.
- Evaluates base authorization before running.
- If `--execute` is not set, runs as dry-run (no target contact).
- If `--execute` is set, requires at least one explicit `--target`.
- Uses provided targets, or scope allowlist targets for dry-run when no target is supplied.
- Runs module preflight and module-level gates. Results may contain planned/skipped/error statuses.
- Returns exit code 4 when any module result is an error.

### `report`

Purpose: render a JSON result file.

```bash
python -m dreadseal report --input INPUT [--format {json,markdown}]
```

Flags:

- `--input INPUT` (required): path to JSON input file.
- `--format {json,markdown}` (optional): output format. Default: `markdown`.

Behavior:

- Reads a JSON file and expects the top-level value to be a list.
- Applies redaction during rendering.
- Returns exit code 3 for missing or invalid input.

## Scope and profile files

Example files:

- `profiles/example-scope.yaml`
- `profiles/recon-readonly.yaml`

Scope file controls what may be evaluated:

- `engagement`: engagement metadata, including ID.
- `scope.domains`, `scope.hosts`, `scope.ips`, `scope.cidrs`: explicit allowlist.
- `scope.deny`: explicit denylist (deny wins).
- `limits.max_targets`: maximum selected targets.

Profile file controls safety defaults and module selection:

- `safety`: default mode and gate requirements (dry-run default, scope required, authorization required, engagement ID required, tier flags).
- `modules.include` / `modules.exclude`: module selection.
- `modules.config.<module_id>`: module-specific config.
- `output`: default output settings.

The runner selects modules from profile include/exclude and evaluates profile tier allow rules through `profile.allows_tier(...)` before execution.

## `recon.dns_ldap` (active module)

`recon.dns_ldap` is the only active module in the current repository state.

What it does:

- Accepts a domain/hostname target that is in scope.
- Performs passive DNS SRV lookups for:
  - `_ldap._tcp.<domain>`
  - `_kerberos._tcp.<domain>`
  - `_gc._tcp.<domain>`
- Performs A/AAAA lookups only for hostnames discovered from SRV records.
- Returns structured findings/evidence metadata.

What it does not do:

- No DNS zone transfer (AXFR).
- No subdomain brute force.
- No LDAP bind.
- No Kerberos requests.
- No target contact during dry-run.

Configuration (`profiles/recon-readonly.yaml` or another profile):

```yaml
modules:
  config:
    recon.dns_ldap:
      nameservers: ["192.0.2.53"]   # optional; system resolver used when omitted
      timeout_seconds: 2.0           # optional number
```

Dependency note:

- Real execution requires `dnspython` (`python -m pip install -e '.[dns]'`).
- If `dnspython` is missing, `--execute` fails closed for this module.
- Dry-run does not require `dnspython`.

Safe dry-run example:

```bash
python -m dreadseal run \
  --profile profiles/recon-readonly.yaml \
  --scope-file profiles/example-scope.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization \
  --target lab.example.internal \
  --dry-run
```

Gated execute example (authorized, in-scope lab target only):

```bash
python -m dreadseal run \
  --profile profiles/recon-readonly.yaml \
  --scope-file profiles/example-scope.yaml \
  --engagement-id ENG-EXAMPLE-001 \
  --i-have-authorization \
  --execute \
  --target lab.example.internal
```

Run this execute form only when `lab.example.internal` (or your own lab domain) is explicitly authorized and in scope. Do not use real targets that are not authorized.

## Output and reports

- `run` can print JSON (default) or Markdown (`--format markdown`).
- `run --output <path>` writes a report file.
- `report --input <path>` reads a JSON result file and renders JSON or Markdown.
- `report` expects a top-level JSON list.
- Redaction is applied during report rendering. Do not rely on redaction as a reason to pass secrets into the tool.

## Common errors and troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| `scope error: invalid or missing scope file` | Scope file path is wrong or file is invalid. | Fix path and validate YAML/JSON structure against `profiles/example-scope.yaml`. |
| `authorization error: ...` | Missing `--i-have-authorization`, missing engagement ID, or other gate failure. | Provide required flags and confirm engagement/scope values. |
| `scope error: target validation failed` or target denied/not in scope | Target is outside allowlist or denied by scope rules. | Use an explicitly allowlisted target from the scope file. |
| `run error: --execute requires explicit --target ...` | `--execute` was set without `--target`. | Re-run as dry-run, or pass explicit `--target` values for an authorized execute run. |
| `profile error: invalid profile` | Profile path or content is invalid. | Check profile path and YAML structure. |
| `report error: input not found` / `invalid JSON input` / `expected JSON list` | Report input file missing or wrong format. | Pass a JSON file containing a top-level list (for example, output produced by `run --output ... --format json`). |
| `recon.dns_ldap` execute fails with missing dependency | `dnspython` is not installed. | Install `.[dns]` or run in dry-run mode. |

## Boundaries and not implemented

- No real target contact in dry-run mode.
- No implicit scope-wide execution.
- `recon.ad_enum` is a stub.
- Modules listed as planned are not implemented.
- `recon.dns_ldap` does not perform AXFR, subdomain brute force, LDAP bind, or Kerberos requests.
- No automatic exploitation, credential dumping, password spraying/brute forcing, coercion, persistence, C2, or bypass/evasion behavior.
- GitHub publication state is not a runtime feature of the CLI; follow repository status/docs for release process.

## Related docs

- [README](../README.md)
- [Architecture](architecture.md)
- [Module contract](module-contract.md)
- [Threat model](threat-model.md)
- [Safety tiers](safety-tiers.md)
- [Dependencies](dependencies.md)
