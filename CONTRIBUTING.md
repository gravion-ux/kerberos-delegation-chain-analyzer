# Contributing

Thanks for helping improve the Kerberos Delegation Chain Analyzer.
This is a defensive, offline analysis tool: contributions must keep it
that way — no live-domain contact, no exploitation code, no network calls.

## Quick start

```bash
git clone https://github.com/gravion-ux/kerberos-delegation-chain-analyzer
cd kerberos-delegation-chain-analyzer
python3 delegation_analyzer.py sample_ad.json   # try it
python3 -m unittest -v                          # 31 tests, stdlib only
```

No dependencies to install: Python 3.10+ standard library only, and that
is a hard rule for the analyzer itself. Please do not add third-party
imports.

## Making a change

1. Pick an issue (ones labelled `good first issue` are scoped for a first
   PR) or open one describing the problem before writing lots of code.
2. Keep the change small and focused — one concern per pull request.
3. Add or update a test in `test_delegation_analyzer.py` for any behaviour
   change. Bug fixes should include a test that fails without the fix.
4. Run the full suite locally before pushing: `python3 -m unittest -v`.
   CI runs the same suite on Python 3.10, 3.11 and 3.12, plus a CLI
   smoke test on `sample_ad.json` — it must be green.
5. If you change CLI output, update the README example and `docs/demo.png`
   so they always show real output.

## Snapshot-format changes

New snapshot fields should be optional with a safe default, so existing
snapshots keep working. Document the field in the README's snapshot
section and cover it with a test.

## Reporting bugs

Open an issue with a minimal (sanitised) snapshot JSON that reproduces
the problem, the command you ran, and the output you expected. Never
paste real credentials, hashes or production directory data.

## Security issues

If you find a flaw that could make the tool report a dangerous chain as
safe (a false negative), please report it privately to the maintainer
first rather than in a public issue.

Maintainer: Priyanshu Kumar Thakur. License: MIT — by contributing you
agree your contribution is licensed under the same terms.
