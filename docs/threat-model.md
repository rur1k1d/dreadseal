# Threat Model

## Scope

This model covers the DreadSeal CLI and orchestrator, local artifacts, optional external tool integrations, and interactions with in-scope Active Directory services. It is defensive and authorized-use only. DreadSeal must not be used against systems without explicit written authorization and a defined scope.

## Assets

| Asset | Why it matters |
|---|---|
| Credentials and secrets | Exposure enables unauthorized access or account compromise |
| Scope definition | Prevents out-of-scope impact and constrains every target check |
| Engagement authorization context | Proves permitted use and binds execution to a named engagement |
| Scan evidence and reports | May contain sensitive infrastructure details and operator metadata |
| Operator intent and config | Controls safety tier, module selection, and target selection |
| Audit logs | Supports accountability and incident review |

## Trust boundaries

1. **Operator to CLI:** arguments, profiles, and scope files may be malformed, ambiguous, or unsafe.
2. **CLI to local filesystem:** scope files, profiles, reports, evidence, and logs are read or written locally.
3. **CLI to external tools:** future subprocess execution and tool output are untrusted integration points.
4. **CLI to AD services:** network interaction with DNS, LDAP, SMB, RPC, and AD CS must stay inside approved scope.
5. **Reports to consumers:** exported data may leak sensitive details if not redacted before sharing.

## Current mitigations (implemented)

These controls reflect the current code state in the `dreadseal/` package.

- **Fail-closed scope enforcement:** `dreadseal/core/scope.py` normalizes and matches targets against an allowlist and denylist (IP, CIDR, host, and domain matching). Unknown or out-of-scope targets are denied.
- **Authorization gate:** `dreadseal/core/authz.py` requires explicit authorization confirmation and an engagement ID, and checks module safety tier against allowed tiers before execution.
- **Dry-run default:** `dreadseal/cli.py` and `dreadseal/core/runner.py` default to planning and preflight without target contact. Real execution requires `--execute` and an explicit `--target`.
- **Tier opt-ins and profile validation:** credentialed read and active tiers are blocked unless the corresponding explicit CLI opt-ins are provided (`--allow-credentialed-read`, `--enable-active`). `dreadseal/core/config.py` enforces fail-closed profile validation, including strict bool validation for safety and output flags.
- **Redaction of serialized results:** `dreadseal/core/redact.py` redacts sensitive fields when results are serialized for output and reports through the runner/output path, including full-token and camelCase sensitive-key matching and sensitive inline values.
- **Redacting logger:** `dreadseal/core/logging.py` provides a redacting formatter so log records are filtered before emission, including exception and stack trace text. CLI error paths print generic messages without raw exception text.
- **Module contract and registry:** `dreadseal/modules/base.py` defines the module contract; only registered modules can be selected. `recon.ad_enum` remains an explicit safe stub.
- **Passive DNS/LDAP SRV recon (`recon.dns_ldap`, active):** `dreadseal/modules/recon/dns_ldap.py` performs passive DNS lookups only for in-scope domain/hostname targets (IP/CIDR rejected). It queries only AD-related SRV names (`_ldap._tcp`, `_kerberos._tcp`, `_gc._tcp`) and resolves A/AAAA for discovered SRV hosts. Resolver nameservers and timeout come from module config (`nameservers`, `timeout_seconds`); no hardcoded resolver addresses. `dnspython` is imported lazily to avoid import-time hard dependency. Real execution fails closed when `dnspython` is missing; preflight and dry-run make no target contact. No AXFR, no subdomain brute force, no LDAP bind, no Kerberos requests, and no credentials. DNS failures return generic errors (no raw exception leakage), and evidence is marked redacted.
- **No secret handling by default:** profiles and examples use placeholder values; `.gitignore` excludes reports, evidence, logs, dumps, key material, and credential artifacts.

## Threats and mitigations

| Threat | Impact | Mitigation | Code location |
|---|---|---|---|
| Unauthorized scanning | Legal and ethical harm, unintended impact | Require scope file, `--i-have-authorization`, and engagement ID; fail closed on missing authorization context | `dreadseal/core/authz.py`, `dreadseal/cli.py` |
| Scope escape (wrong target) | Out-of-scope access or traffic | Canonical target parsing and allowlist/denylist match before action; deny unknown targets | `dreadseal/core/scope.py`, `dreadseal/core/runner.py` |
| Secret leakage in logs, reports, or git | Credential or infrastructure compromise | Redact serialized results; use redacting logger; keep secrets out of args and examples; ignore sensitive artifacts | `dreadseal/core/redact.py`, `dreadseal/core/logging.py`, `.gitignore` |
| Unsafe tool execution | Command injection or unintended behavior | No shell string execution; use argument arrays and fixed tool allowlists when external tools are added; validate inputs | Module contract and future runner/tool wrappers |
| Malicious or untrusted tool output / DNS response abuse | Report corruption, parser abuse, or misleading evidence | Treat DNS and tool output as untrusted; strict parsing, bounded record handling, generic runtime errors, and scope validation of SRV-derived hosts | `dreadseal/modules/recon/dns_ldap.py` and future collectors |
| Over-privileged actions by default | Unintended AD changes or exposure | Read-only default; tiered modules; active and credentialed-read require explicit opt-ins and authorization | `dreadseal/core/authz.py`, `dreadseal/core/models.py` |
| DNS recon scope escape | Out-of-scope DNS lookups | Domain/hostname-only target validation, scope evaluation before action, and lookups limited to configured AD SRV names plus discovered in-scope host address resolution | `dreadseal/modules/recon/dns_ldap.py`, `dreadseal/core/scope.py`, `dreadseal/core/runner.py` |
| Evidence tampering or ambiguity | Bad decisions and weak accountability | Timestamped metadata, deterministic output schema, and evidence hashes planned and partially represented in result model | `dreadseal/core/models.py`, `dreadseal/core/output.py` |
| Dependency and license drift | Legal or compliance risk | Record dependency name, version, license, and source in `docs/dependencies.md`; no vendored third-party code | `docs/dependencies.md` |
| Sensitive scan data committed | Data leak | `.gitignore` blocks reports, evidence, logs, dumps, and key material; docs warn operators | `.gitignore`, `README.md` |

## Implemented module note: recon.dns_ldap

`recon.dns_ldap` is the first implemented Phase C collector (current control). Its behavior is constrained to passive, read-only DNS discovery:

- Performs DNS SRV and A/AAAA queries for in-scope domain/hostname targets only (IP/CIDR targets are rejected).
- Queries only AD-related SRV names needed for discovery (`_ldap._tcp.<domain>`, `_kerberos._tcp.<domain>`, `_gc._tcp.<domain>`).
- Resolves A/AAAA only for SRV-discovered hosts (no user-supplied host expansion beyond target and SRV results).
- Uses resolver settings from module config (`nameservers`, `timeout_seconds`); no hardcoded resolver addresses.
- Uses lazy `dnspython` import. Missing `dnspython` fails closed on real execution; preflight reports the missing dependency when not in dry-run.
- Dry-run and preflight make no target contact and produce no DNS queries.
- Explicitly excludes zone transfers (AXFR), subdomain brute force, LDAP binds, Kerberos requests, and any credentialed or active probing.
- Uses no credentials.
- Treats DNS output as untrusted; missing-record conditions are handled as normal outcomes, while resolver/transport failures return a generic `dns lookup error` (no raw exception leakage).
- Emits evidence records marked `redacted=True` with bounded metadata for SRV and address findings.

## Misuse cases (explicitly blocked or denied)

- Running without a scope file or engagement authorization context.
- Scanning targets not present in the allowlist.
- Enabling credential dumping, coercion, exploitation, C2, or bypass behavior.
- Storing raw secrets in reports or git.
- Executing real target interaction without `--execute` and an explicit `--target`.

## Residual risks

- Heuristic redaction is improved but remains pattern-based; it may still miss novel secret forms or over-redact benign values. Additional hardening and test coverage are still useful.
- No git history existed at audit time, so change provenance and rollback history were not available in the repository. No commit has been created in this step; this may change later.
- No CI automation exists yet; QA gates are manual local commands.
- `recon.dns_ldap` is implemented but still new: DNS responses are untrusted input, resolver behavior can vary by environment, and passive lookups can still create load or expose unexpected metadata in evidence.
- Remaining recon/authz/scan modules (`recon.ad_enum` and others) are still stubs; future collectors will introduce new parsing, dependency, and runtime risk that must be reviewed before use.
- External tool risks remain relevant for future integrations (unsafe defaults, parser bugs, license drift, and command execution hazards).
- An authorized operator can still misuse access inside approved scope.
- Read-only DNS, LDAP, SMB, or RPC queries can still create load; profiles should remain conservative.

## Security review checklist

- [x] Scope check runs before network or tool action in the runner path.
- [x] Authorization gate requires confirmation and engagement ID.
- [x] Dry-run is the default and makes no target contact.
- [x] Parsed profile safety flags are validated and enforced in config and runner (strict bool validation and tier/profile gates).
- [x] Redaction covers serialized results and log formatting, including full-token and camelCase sensitive-key matching and exception/stack trace redaction.
- [x] No dangerous module enabled by default; `recon.ad_enum` is a stub.
- [x] `.gitignore` blocks evidence and secret artifacts.
- [x] Phase 2 module work implemented and reviewed (first real collector: `recon.dns_ldap`).
- [x] Dependency and license notes updated for the first real DNS dependency.
- [ ] CI automation added.
- [ ] Evidence hashing and tamper-evident export finalized for real collectors.
- [ ] Additional redaction hardening and regression coverage for novel secret formats.
