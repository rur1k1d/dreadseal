# Safety Tiers

DreadSeal uses safety tiers to make risk explicit. The runner enforces tiers before execution. Real execution requires `run --execute` with an explicit `--target`; `run` without `--execute` is a dry-run and contacts no targets. `--dry-run` remains as a compatibility alias. Higher tiers also require tier opt-in flags and profile approval through `profile.allows_tier(tier)`.

## Tiers

### `read_only` (default)

- Purpose: discovery and audit with non-destructive reads.
- Examples: LDAP object reads, DNS lookups, SMB signing/share metadata, AD CS template reads.
- Requirements: valid scope allowlist + authorization context with `--i-have-authorization` and engagement ID + explicit `--target` + `--execute` for a real run.
- Network contact: allowed only for in-scope targets.
- First Phase C module: `recon.dns_ldap`, passive DNS SRV/A/AAAA record reads with no LDAP bind or Kerberos request.

### `credentialed_read`

- Purpose: authenticated read-only collection where anonymous/guest access is insufficient.
- Examples: authenticated LDAP queries, BloodHound-compatible collection metadata/import workflows.
- Requirements: all read_only gates plus explicit credentialed profile selection and secret handling via approved mechanism (no secrets in args/logs).
- Default: off.

### `active`

- Purpose: actions that can change state, trigger sensitive workflows, or have higher operational impact.
- v0.1 policy: **not implemented by default**. Reserved for future explicitly approved modules.
- Requirements (if ever implemented): scope allowlist + `--i-have-authorization` + engagement ID + explicit `--enable-active` + profile allow + module-specific preflight.
- Default: off / denied.

## Gating matrix

| Condition | read_only | credentialed_read | active |
|---|---:|---:|---:|
| Scope allowlist match | required | required | required |
| `--i-have-authorization` | required | required | required |
| Engagement ID | required | required | required |
| Explicit profile/module selection | required | required | required |
| Secret-safe credential input | n/a | required | required |
| `--enable-active` | no | no | required |
| `--execute` required for real run | yes | yes | yes |
| `--target` required | yes | yes | yes |
| Tier opt-in flag | no | `--allow-credentialed-read` | `--enable-active` |
| Profile tier allow (`profile.allows_tier`) | required | required | required |
| Dry-run default without `--execute` | yes | yes | yes |

## Fail-closed rules

- Missing or invalid scope file: deny.
- Target not in allowlist: deny.
- Missing authorization confirmation or engagement ID: deny.
- Requested tier not allowed by profile: deny.
- Missing dependency/tool for selected module: deny with remediation.
- Ambiguous target identity: deny.

## Prohibited by project policy

The following are out of scope for DreadSeal defaults and must not be added as silent behavior:

- credential dumping or secret extraction
- password spraying/brute forcing
- exploitation/payload execution
- coercion attacks
- persistence/C2
- bypass/evasion tooling
