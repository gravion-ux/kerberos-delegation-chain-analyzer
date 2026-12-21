# Changelog

All notable changes to Kerberos Delegation Chain Analyzer are recorded here.

## [1.1.0] - 2026-12-21

### Added
- `--format {text,json,markdown}` output (Markdown report export for audit findings; `--json` kept as an alias).
- `sample_hardened.json`: hardened-estate sample with zero chains, documented in the README.
- Unknown `--from` / `--remove` principals now error out (exit 1) instead of silently reporting 0 chains.
- Snapshot validation: duplicate principals and unknown delegation modes are rejected with a clear error.
- One-line --summary verdict for CI logs.
- SECURITY.md, CODE_OF_CONDUCT.md and CodeQL workflow.
