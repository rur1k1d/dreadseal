# Module Contract

## Goal

Every DreadSeal module has a small, testable interface so the runner can enforce safety gates consistently.

## Required metadata

```python
id: str                  # stable id, e.g. "recon.ad_enum"
name: str
version: str
status: str = "active"   # optional: stub | planned | active
category: str            # recon | audit | report | active
safety_tier: str         # read_only | credentialed_read | active
requires: dict           # auth, network protocols, external tools, privileges
inputs_schema: dict
outputs_schema: dict
```

`status` is optional. Use `stub` for interface-only modules that make no target contact, `planned` for modules declared but not implemented, and `active` for modules available to the runner. When omitted, treat the module as `active` for compatibility. The `list-modules` command surfaces the value so operators can see whether a module is usable before selecting it.

## Required methods

```python
preflight(context) -> CheckResult
run(context) -> ModuleResult
cleanup() -> None
```

### `preflight(context)`

Must be side-effect free with respect to targets. It validates:

- scope is present and target is allowlisted;
- authorization gate requirements for the module tier;
- required tools/dependencies are available;
- required inputs are present and well-formed.

Returns a structured pass/fail with actionable, non-sensitive reasons.

### `run(context)`

Executes only after runner gates and module preflight pass. Must:

- accept only validated targets;
- avoid logging secrets;
- return normalized findings/evidence metadata;
- handle tool failures as structured errors.

### `cleanup()`

Releases local resources (temp files/handles). Cleanup must not delete operator-owned evidence unless explicitly requested.

## Core data models

### Target

- `target_id`
- `kind` (`domain`, `host`, `ip`, `cidr`, `url` as applicable)
- `value`
- `source` (scope file / CLI)

### Finding

- `id`
- `module_id`
- `severity` (`info`, `low`, `medium`, `high`, `critical`)
- `confidence`
- `title`
- `description`
- `affected`
- `evidence_refs`
- `remediation`
- `tags`

### Evidence

- `id`
- `kind` (`command`, `ldap_query`, `file`, `screenshot_ref`, `note`)
- `ref` (local path or logical reference)
- `hash`
- `created_at`
- `redacted` (bool)

### ModuleResult

- `module_id`
- `target`
- `started_at`
- `finished_at`
- `status` (`planned`, `skipped`, `ok`, `error`)
- `findings`
- `evidence`
- `errors`

## Runner rules

- Deny execution when scope/authz/preflight fails.
- Require an explicit `--target` and `--execute` for a real run; without `--execute`, `run` is dry-run by default.
- Enforce tier opt-ins through profile policy (`profile.allows_tier(tier)`), not raw booleans.
- Dry-run records planned actions but performs no target contact.
- Normalize exit codes and stderr into structured errors.
- Never echo secrets to console, logs, or reports.
- Emit JSON for machines and Markdown for humans.
