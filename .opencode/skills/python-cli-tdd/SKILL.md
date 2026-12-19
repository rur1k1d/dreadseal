---
name: python-cli-tdd
description: Use when implementing the DreadSeal Python CLI; applies pytest-first workflow, typed interfaces, and dry-run safety tests.
---

# Python CLI TDD

## Workflow
1. Write failing pytest for the behavior.
2. Implement minimal code.
3. Refactor with types and clear errors.

## Required tests
- CLI `--help` and dry-run.
- Scope allow/deny.
- Authz deny-by-default.
- Redaction.
- Module contract validation.

## Commands
```bash
python -m compileall dreadseal tests
python -m pytest -q
python -m dreadseal --help
```
