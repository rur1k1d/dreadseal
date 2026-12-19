# Dependencies

## Policy

- No third-party code is copied into this repository.
- Prefer Python standard library.
- New runtime dependencies require justification, license review, and an entry in this file.
- External tools are optional and must be detected at runtime; DreadSeal does not vendor them.

## Runtime Python dependencies (v0.1 scaffold)

| Name | Version | License | Source | Use | Notes |
|---|---|---|---|---|---|
| Python | >=3.11 | PSF License | https://www.python.org/ | Runtime | Standard runtime |

No third-party Python runtime dependencies are required by the scaffold.

## Optional Python dependencies

| Name | Version | License | Source | Use | Status |
|---|---|---|---|---|---|
| PyYAML | >=6.0 | MIT | https://pyyaml.org/ | Parse YAML profiles/scope files | Adopted in both `dev` and `yaml` extras (`python -m pip install -e '.[dev,yaml]'`) |
| dnspython | >=2.6,<3 | ISC | https://www.dnspython.org/ (accessed 2026-12-17) | DNS discovery used by active `recon.dns_ldap` | Adopted in the `dns` extra declared in `pyproject.toml` |
| ldap3 | not adopted | LGPL-3.0 | https://github.com/cannatag/ldap3 | Native LDAP enumeration | Not adopted |
| rich | not adopted | MIT | https://github.com/Textualize/rich | CLI output formatting | Not adopted |
| typer | not adopted | MIT | https://github.com/fastapi/typer | CLI framework | Not adopted |

PyYAML is declared in both the `dev` and `yaml` extras in `pyproject.toml`. The `dns` extra is declared in `pyproject.toml` with `dnspython>=2.6,<3` and is adopted for the active `recon.dns_ldap` module. `dnspython` is optional for the CLI. A real `recon.dns_ldap` run fails closed when it is missing; dry-run does not require it.

## Optional external tools (never vendored)

| Tool | License | Source | Intended use | Invocation mode |
|---|---|---|---|---|
| BloodHound.py | MIT | https://github.com/dirkjanm/BloodHound.py | Optional AD collection integration | External subprocess, metadata/import only in v0.1 |
| Certipy | MIT | https://github.com/ly4k/Certipy | Optional AD CS read/audit reference | External subprocess, read-only modes only |
| Impacket | Apache-2.0 (upstream) | https://github.com/fortra/impacket | Optional read-only recon helpers | External subprocess, read-only modes only |
| PowerShell / RSAT | Microsoft terms | https://learn.microsoft.com/ | Optional Windows-side enumeration | External/local operator tooling |

## Licensing notes

- Project license: Apache-2.0 (`LICENSE`).
- Before adding a dependency, confirm license compatibility and record it here.
- If an external tool's license or usage terms are unclear, do not integrate it by default.
