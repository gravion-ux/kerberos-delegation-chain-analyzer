# Kerberos Delegation Chain Analyzer

[![CI](https://github.com/gravion-ux/kerberos-delegation-chain-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/kerberos-delegation-chain-analyzer/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

**Your AD delegation settings look harmless one by one. Chained together,
they hand an attacker Domain Admin. This tool finds every such chain — and
the smallest set of fixes that breaks them all.**

In the bundled sample, **7 separate domain-compromise chains** exist, and
the exact minimum remediation is just **2 fixes**:
remove delegation from `WEB01$` and `backup-admin` — 7 chains → 0.

```bash
git clone https://github.com/gravion-ux/kerberos-delegation-chain-analyzer && cd kerberos-delegation-chain-analyzer && python3 delegation_analyzer.py sample_ad.json
```

![Real output on sample_ad.json: 7 domain-compromise chains, minimum remediation of 2 fixes](docs/demo.png)

Offline analysis of Active Directory **Kerberos delegation abuse chains** —
unconstrained delegation, constrained delegation (S4U2Self/S4U2Proxy), and
resource-based constrained delegation (RBCD) — from a JSON snapshot.
Pure Python 3 standard library, no network access, never contacts a domain
controller. No dependencies, nothing to install to try it.

> For authorized security assessment and defence only. This tool analyses a
> snapshot you supply; it performs no exploitation.

**Author:** Priyanshu Kumar Thakur · **License:** MIT · **Tests:** 31, stdlib only

## Why this exists (uniqueness)

Existing tooling either *lists* delegation misconfigurations (enumeration
scripts, graph edges) or *executes* one delegation primitive at a time
against a live domain. Neither answers the defender's actual questions:

1. **Do the primitives compose into a full chain to domain compromise?**
   A service account constrained to a harmless web host becomes critical
   when it can impersonate a second account that itself holds delegation
   to a domain controller. This tool composes multi-hop chains
   (impersonated victim's delegation rights unlock the next hop), including
   ACL → RBCD steps (`GenericWrite`/`GenericAll`/`WriteDacl`/`WriteOwner`
   over a computer, gated on MachineAccountQuota or an already-controlled
   machine account).
2. **Is the chain actually feasible, or blocked?** Protected Users members
   and accounts flagged *"sensitive and cannot be delegated"* cannot be
   impersonated — naive path lists report them anyway. Every chain here
   carries a verdict: *directly exploitable*, *exploitable with coercion*
   (unconstrained delegation), or *conditional* (constrained delegation
   without protocol transition needs a victim's forwardable ticket first).
3. **What does the altservice pivot change?** The service class in an S4U
   ticket is not integrity-protected, so a ticket for `cifs/dc01` can be
   presented as `ldap/dc01`. The analyzer expands same-host service classes
   and collapses the resulting variants so reports stay readable.
4. **What is the smallest fix?** An exact minimum-remediation search (greedy
   set-cover for large estates) finds the smallest set of delegation
   configurations whose removal breaks **every** domain-compromise chain —
   e.g. "fix these 2 accounts, kill all 7 chains" — plus `--remove`
   what-if simulation before you touch production.
5. **Encryption downgrade interplay:** RC4/DES-only accounts combined with
   delegation rights are flagged critical (a Kerberoasted RC4 ticket for a
   delegation account is a direct chain entry point).

## Attack background

- **Unconstrained delegation** (`TRUSTED_FOR_DELEGATION`): any user
  authenticating to the host leaves a forwardable TGT in memory. Coercing a
  domain controller to authenticate (PrinterBug/PetitPotam-class coercion)
  yields the DC machine TGT and full domain compromise (DCSync).
- **Constrained delegation** (`msDS-AllowedToDelegateTo`): the account may
  use S4U2Proxy to impersonate users to listed SPNs. With **protocol
  transition** (`TRUSTED_TO_AUTH_FOR_DELEGATION`) it first mints a ticket
  for any user via S4U2Self — no victim interaction at all. Without it, a
  forwardable ticket from the victim is required first.
- **RBCD** (`msDS-AllowedToActOnBehalfOfOtherIdentity`): the *resource*
  lists who may act on behalf of others to it. Anyone with write access
  over a computer object can configure RBCD pointing at an account they
  control, then impersonate a privileged user to that computer.
- **Blockers:** Protected Users and the *"sensitive and cannot be
  delegated"* flag make an account non-impersonatable through delegation —
  the standard hardening for tier-0 accounts, and the reason some apparent
  paths are dead ends.

## Usage

```bash
python3 delegation_analyzer.py sample_ad.json
python3 delegation_analyzer.py snapshot.json --from helpdesk
python3 delegation_analyzer.py snapshot.json --remove WEB01$ --remove backup-admin
python3 delegation_analyzer.py snapshot.json --json
python3 delegation_analyzer.py snapshot.json --format markdown  # paste into reports
python3 delegation_analyzer.py sample_hardened.json --fail-on-chain  # hardened estate: 0 chains, exit 0
python3 delegation_analyzer.py snapshot.json --fail-on-chain   # CI gate, exit 2
```

`--format {text,json,markdown}` selects the output format (`--json` stays
as an alias). An unknown `--from` / `--remove` principal is an error
(exit 1), never a silent "0 chains" result. `sample_hardened.json` shows
the target state: tier-0 accounts in Protected Users / not-delegated, no
unconstrained delegation on non-DCs, constrained delegation without
protocol transition scoped to non-DC services, `MachineAccountQuota` 0
and AES-only encryption.

### Snapshot format

```json
{
  "domain": "corp.local",
  "machine_account_quota": 10,
  "principals": [
    {"name": "WEB01$", "type": "computer",
     "delegation": {"mode": "unconstrained"}},
    {"name": "svc-web", "type": "user", "spns": ["http/web01"],
     "encryption": ["aes256"],
     "delegation": {"mode": "constrained", "protocol_transition": false,
                    "allowed_to": ["http/web01"]}},
    {"name": "FS01$", "type": "computer", "rbcd_allowed_from": ["svc-backup"]},
    {"name": "Administrator", "type": "user", "privileged": true},
    {"name": "ceo-admin", "type": "user", "privileged": true,
     "protected_users": true},
    {"name": "DC01$", "type": "computer", "is_dc": true}
  ],
  "acl": [{"from": "helpdesk", "to": "FS01$", "right": "GenericWrite"}],
  "groups": {"Domain Admins": ["Administrator"]}
}
```

Optional per-principal fields: `enabled`, `not_delegated`, `encryption`,
`password_age_days`, `controls` (accounts already controlled, for the
MachineAccountQuota = 0 case). See `sample_ad.json` for a full example.

## Example output

```text
$ python3 delegation_analyzer.py sample_ad.json
Kerberos Delegation Chain Analysis -- corp.local
============================================================
Unconstrained delegation (non-DC): ['WEB01$']
Constrained delegation: ['backup-admin', 'svc-web', 'svc-sql']
  without protocol transition: ['svc-web']
RBCD configured on: ['FS01$']

Privileged accounts delegation CANNOT impersonate:
  - ceo-admin: member of Protected Users (delegation forbidden)
  - krbtgt: 'sensitive and cannot be delegated' flag set

Encryption findings:
  [CRITICAL] svc-sql ['rc4']: weak Kerberos encryption (RC4/DES only) combined with delegation rights

Domain-compromise delegation chains: 7

  Chain 1: 1 hop(s), score 10, directly exploitable
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

  Chain 2: 1 hop(s), score 13, exploitable with coercion
    WEB01$ --[unconstrained]--> impersonate DC01$ to ldap/DC01 [needs coercion]

  Chain 3: 2 hop(s), score 20, directly exploitable
    svc-backup --[rbcd]--> impersonate backup-admin to cifs/FS01
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

  Chain 4: 2 hop(s), score 20, directly exploitable
    svc-sql --[constrained]--> impersonate backup-admin to mssqlsvc/sql01
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

  Chain 5: 2 hop(s), score 22, directly exploitable
    helpdesk --[rbcd-via-acl]--> impersonate backup-admin to cifs/FS01
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

  Chain 6: 2 hop(s), score 23, exploitable with coercion
    WEB01$ --[unconstrained]--> impersonate backup-admin to host/WEB01 [needs coercion]
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

  Chain 7: 2 hop(s), score 25, conditional (needs a victim forwardable ticket first)
    svc-web --[constrained]--> impersonate backup-admin to http/web01 [needs victim forwardable ticket: no protocol transition]
    backup-admin --[constrained]--> impersonate Administrator to cifs/dc01

Minimum remediation (exact): remove delegation from ['WEB01$', 'backup-admin'] (7 chain(s) -> 0)
```

A chain counts as domain compromise when its final step impersonates a
privileged user (or the DC machine account) to a critical service
(`ldap`/`cifs`/`host`/`rpcss`/`wsman`) on a domain controller. Chains are
scored by hops and preconditions (coercion, missing protocol transition,
altservice pivot, ACL setup) — lower is easier for an attacker.

## Tests

```bash
python3 -m unittest -v   # 31 tests, stdlib only
```

## Defensive takeaways

- Remove unconstrained delegation from every non-DC; prefer constrained
  delegation with protocol transition **off**, or gMSA-backed RBCD scoped
  to one resource.
- Put tier-0 accounts in Protected Users and set *"sensitive and cannot be
  delegated"* — it verifiably kills impersonation paths.
- Set MachineAccountQuota to 0 and audit write ACLs over computer objects.
- Disable RC4/DES (`msDS-SupportedEncryptionTypes` = AES only), especially
  on accounts holding delegation rights.
- Re-run the analyzer after each change; `--fail-on-chain` gates CI on a
  fresh snapshot export.

## Install (optional)

No install is needed — the single file runs anywhere Python 3.10+ does.
For a `kerberos-delegation-analyzer` command on your PATH:

```bash
pip install .
kerberos-delegation-analyzer sample_ad.json
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are labelled
[`good first issue`](https://github.com/gravion-ux/kerberos-delegation-chain-analyzer/labels/good%20first%20issue).

## Who is this for

Red teamers and AD security auditors who need to prove delegation risk with concrete attack chains, and defenders who want the minimum set of fixes instead of a flat findings list.

**Keywords:** Kerberos delegation abuse, resource-based constrained delegation (RBCD), constrained delegation S4U2Self/S4U2Proxy, unconstrained delegation, Active Directory privilege escalation, Domain Admin attack path, AD security audit.

Built by Priyanshu Kumar Thakur — https://gravion-ux.github.io/portfolio/
