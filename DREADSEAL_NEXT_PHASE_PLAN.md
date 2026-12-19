# DreadSeal Next Phase Plan

Approved: 2026-12-17
Execution started: 2026-12-17
Last updated: 2026-12-19 (Phase 2 guardrail fixes completed; local commit pending)

This is the active execution plan. Completed work is recorded in `DREADSEAL_STATUS.md`.

## Confirmed decisions

1. First Phase C module: `recon.dns_ldap`.
2. Copyright holder stays `Ivan Kryvosheyev` in `LICENSE` and `pyproject.toml`.
3. DNS resolution uses optional `dnspython>=2.6,<3` in a new `dns` extra. Preflight fails closed when the dependency is missing for a real run. Version, source, license and access date are recorded in `docs/dependencies.md`.
4. Phase 0 local work and QA happened on 2026-12-17; Phase 2 guardrail fixes were verified on 2026-12-19. GitHub publication happens only after a separate explicit instruction. The first local commit is authorized after green QA; no remote and no push without that explicit instruction.

## Phase 0: corrections before the first module (completed 2026-12-17)

Phase 0 is complete. The corrections below are implemented and verified locally.

Documentation, English only, no em dashes:

- `DREADSEAL_MASTER_PLAN.md`, `README.md`, and status/plan docs updated to reflect real state at Phase 0 completion (Phase A complete, Phase B mostly complete, Phase C not started at that checkpoint).
- Core docs aligned with implemented gates and module status; residual risks recorded.
- `docs/dependencies.md` updated for the dependency policy (dnspython was planned at Phase 0 and adopted with the `dns` extra in Phase 2).
- `.opencode/.gitignore` and root `.gitignore` adjusted so package manifest files are not ignored while node_modules remain ignored.

Code corrections:

- Profile tier allowlist enforcement wired through runner checks.
- Unused helpers and dead scope model field removed.
- Config fail-closed validation tightened (`default_mode`, redaction, required scope/authz/engagement settings).
- `--dry-run` kept as a compatibility alias; `dry_run = not args.execute` remains the source of truth.
- Runner `check` reports include entries that are not registered.
- `recon.ad_enum` marked as `status = "stub"` and shown in `list-modules`.
- Redaction tightened to full-token key matching plus Bearer and `key: value` patterns.
- Module context typing tightened.

Tests:

- Added `test_config.py`, `test_output.py`, `test_logging.py`.
- Extended `test_cli.py` and `test_redact.py`.
- Phase 0 result: 70 tests total (above the ~50 target); current total after Phase 2 guardrail regressions: 90 tests.

QA gates for Phase 0 (passed locally on 2026-12-17):

```bash
python -m compileall dreadseal tests
python -m pytest -q          # 70 passed at Phase 0; 90 passed after Phase 2
python -m ruff check .       # passed
python -m mypy dreadseal     # passed
python -m dreadseal --help
python -m dreadseal list-modules
python -m dreadseal check --scope-file profiles/example-scope.yaml
python -m dreadseal run --profile profiles/recon-readonly.yaml --scope-file profiles/example-scope.yaml --dry-run
```

Local QA note: a `.venv` was created for verification. It is not part of the product.

## Phase 1: local git (ready for the first commit)

- `git init -b main` was completed in the project directory.
- Review status and diff, then create one commit with a semantic prefix.
- No remote, no push, no deploy.
- GitHub publication gate remains explicit: after midnight on 2026-12-18 and only after a separate explicit instruction.

## Phase 2: recon.dns_ldap, red first (complete)

Phase 2 is implemented and verified. `recon.dns_ldap` is active and registered; the `dns` extra declares `dnspython>=2.6,<3`.

- Contract: `id="recon.dns_ldap"`, name, version 0.1.0, category RECON, safety tier READ_ONLY, requires DNS/UDP and optional dnspython, no credentials and no external tools.
- `preflight`: target must be a domain allowed by the scope. The resolver comes from profile config with no hardcoded addresses. Dependency check fails closed for real execution. No target contact.
- `run`: executes only with `--execute`. Query SRV records for `_ldap._tcp`, `_kerberos._tcp` and `_gc._tcp`, then A and AAAA for returned hosts, with timeouts. Zone transfer, subdomain brute force, LDAP binds and Kerberos requests are explicitly excluded.
- Results: findings `DNS-AD-DC-SRV` and `DNS-AD-DC-A` with severity and confidence. Evidence carries hash, timestamp and redaction flag. Serialize through `result_to_dict()`.
- Tests: out-of-scope preflight denial, zero resolver calls on dry-run, mocked SRV and A answers to findings, redaction of metadata, no exception leakage, cleanup no-op, registry and profile selection.
- Docs: README module table, module-contract status field, threat model note about passive DNS only, dependency entry.
- Registration: import `recon.dns_ldap` from the recon package and keep it in the recon-readonly profile include list.

## Phase 3: GitHub publication after midnight, gated

- Confirm clean tree, no secrets, effective `.gitignore`, README and LICENSE.
- Local `git init` and first commit may happen after green QA. This is not publication.
- Create the GitHub repository, add the remote, and push only after midnight on 2026-12-18 and only after a separate explicit instruction at that time.
- Verify public tree and key links after push.

## Execution rules

- Launch path: `cd /home/kali/OpenCode-Lab/projects/Dreadseal_project && opencode`.
- Use specific agents, not build or general: `tdd-guide` for tests, `python-pro` for implementation, `security-reviewer` for guardrails, `docs-writer` and `threat-modeler` for documentation.
- Files, docs and comments stay in English. Chat stays in Polish.
- No secrets, no em dashes in new text, no commit or push beyond the authorization recorded above.
