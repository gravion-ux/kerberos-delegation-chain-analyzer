#!/usr/bin/env python3
"""Kerberos Delegation Chain Analyzer.

Offline analysis of Active Directory Kerberos delegation abuse chains
(unconstrained, constrained S4U2Self/S4U2Proxy, and resource-based
constrained delegation) from a JSON snapshot. No network access, no
domain controller contact: pure graph reasoning over supplied data.

Author: Priyanshu Kumar Thakur
License: MIT
"""
from __future__ import annotations

__version__ = "1.1.0"

import argparse
import itertools
import json
import sys
from collections import deque
from dataclasses import dataclass, field

# Service classes an S4U ticket can be re-targeted to on the same host
# (the service class is not integrity-protected in the ticket, so a
# ticket obtained for one SPN class can be presented as another class
# on the same computer -- the well-known "altservice" pivot).
ALTSERVICE_CLASSES = ("cifs", "host", "ldap", "http", "mssqlsvc", "wsman", "rpcss")

# ACL rights over a computer object that let the holder write
# msDS-AllowedToActOnBehalfOfOtherIdentity (i.e. configure RBCD).
RBCD_WRITE_RIGHTS = {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner"}

# Services on a domain controller whose impersonation ticket is
# effectively domain compromise.
DC_CRITICAL_SERVICES = {"ldap", "cifs", "host", "rpcss", "wsman"}


@dataclass
class Principal:
    name: str
    type: str = "user"  # user | computer | group
    enabled: bool = True
    privileged: bool = False
    is_dc: bool = False
    spns: list = field(default_factory=list)
    delegation_mode: str = "none"  # none | unconstrained | constrained
    protocol_transition: bool = False
    allowed_to: list = field(default_factory=list)  # SPNs for constrained
    rbcd_allowed_from: list = field(default_factory=list)
    protected_users: bool = False
    not_delegated: bool = False  # "Account is sensitive and cannot be delegated"
    encryption: list = field(default_factory=list)
    password_age_days: int | None = None
    controls: list = field(default_factory=list)  # accounts this principal already controls

    @property
    def delegation_blocked(self) -> str | None:
        """Why this account cannot be impersonated via delegation, if so."""
        if self.protected_users:
            return "member of Protected Users (delegation forbidden)"
        if self.not_delegated:
            return "'sensitive and cannot be delegated' flag set"
        if not self.enabled:
            return "account disabled"
        return None


@dataclass
class Edge:
    """One delegation step: `source` (controlled) can impersonate
    `victim` to service `service` on `target_host` via `technique`."""
    source: str
    victim: str
    target_host: str
    service: str
    technique: str  # unconstrained | constrained | rbcd | rbcd-via-acl
    needs_coercion: bool = False
    needs_forwardable_ticket: bool = False
    via_altservice: bool = False
    config_owner: str = ""  # principal whose delegation config enables this

    @property
    def reaches_dc_critical(self) -> bool:
        return self.service in DC_CRITICAL_SERVICES

    def describe(self) -> str:
        bits = [f"{self.source} --[{self.technique}]--> impersonate "
                f"{self.victim} to {self.service}/{self.target_host}"]
        if self.via_altservice:
            bits.append("(altservice pivot)")
        if self.needs_coercion:
            bits.append("[needs coercion]")
        if self.needs_forwardable_ticket:
            bits.append("[needs victim forwardable ticket: no protocol transition]")
        return " ".join(bits)


class Snapshot:
    def __init__(self, data: dict):
        self.domain = data.get("domain", "unknown")
        self.machine_account_quota = data.get("machine_account_quota", 10)
        self.principals: dict[str, Principal] = {}
        seen: set[str] = set()
        for raw in data.get("principals", []):
            name = raw.get("name")
            if not name:
                raise ValueError("principal entry missing 'name'")
            if name in seen:
                raise ValueError(f"duplicate principal in snapshot: {name}")
            seen.add(name)
            d = raw.get("delegation", {}) or {}
            mode = d.get("mode", "none")
            if mode not in ("none", "unconstrained", "constrained"):
                raise ValueError(
                    f"unknown delegation mode {mode!r} for principal {name} "
                    "(expected none|unconstrained|constrained)")
            p = Principal(
                name=raw["name"],
                type=raw.get("type", "user"),
                enabled=raw.get("enabled", True),
                privileged=raw.get("privileged", False),
                is_dc=raw.get("is_dc", False),
                spns=list(raw.get("spns", [])),
                delegation_mode=mode,
                protocol_transition=d.get("protocol_transition", False),
                allowed_to=list(d.get("allowed_to", [])),
                rbcd_allowed_from=list(raw.get("rbcd_allowed_from", [])),
                protected_users=raw.get("protected_users", False),
                not_delegated=raw.get("not_delegated", False),
                encryption=[e.lower() for e in raw.get("encryption", [])],
                password_age_days=raw.get("password_age_days"),
                controls=list(raw.get("controls", [])),
            )
            self.principals[p.name] = p
        self.acl = list(data.get("acl", []))
        self.groups = {k: list(v) for k, v in data.get("groups", {}).items()}
        for members in self.groups.values():
            for m in members:
                if m not in self.principals:
                    self.principals[m] = Principal(name=m)
        # Domain Admins group members count as privileged victims.
        for m in self.groups.get("Domain Admins", []):
            self.principals[m].privileged = True

    # -- helpers ------------------------------------------------------
    def host_of_spn(self, spn: str) -> tuple[str, str]:
        service, _, host = spn.partition("/")
        return service.lower(), host

    def computer_for_host(self, host: str) -> Principal | None:
        for p in self.principals.values():
            if p.type == "computer" and p.name.rstrip("$").lower() == host.lower():
                return p
            if any(self.host_of_spn(s)[1].lower() == host.lower() for s in p.spns):
                return p
        return None

    def impersonatable_privileged(self) -> list[Principal]:
        return [p for p in self.principals.values()
                if p.privileged and p.delegation_blocked is None]

    def blocked_privileged(self) -> list[tuple[Principal, str]]:
        out = []
        for p in self.principals.values():
            if p.privileged and p.delegation_blocked:
                out.append((p, p.delegation_blocked))
        return out

    # -- edge construction --------------------------------------------
    def build_edges(self, removed: frozenset = frozenset()) -> list[Edge]:
        """All single-step delegation edges. `removed` holds principal
        names whose delegation configuration is treated as remediated."""
        edges: list[Edge] = []
        victims = self.impersonatable_privileged()
        dcs = [p for p in self.principals.values() if p.is_dc]

        for p in self.principals.values():
            if not p.enabled or p.name in removed:
                continue
            if p.delegation_mode == "unconstrained" and not p.is_dc:
                # Anyone authenticating here hands over a forwardable TGT.
                # Coercing a DC yields the DC machine TGT -> DCSync.
                for dc in dcs:
                    if dc.delegation_blocked is None:
                        edges.append(Edge(p.name, dc.name, dc.name.rstrip("$"),
                                          "ldap", "unconstrained",
                                          needs_coercion=True, config_owner=p.name))
                for v in victims:
                    edges.append(Edge(p.name, v.name, p.name.rstrip("$"),
                                      "host", "unconstrained",
                                      needs_coercion=True, config_owner=p.name))
            elif p.delegation_mode == "constrained":
                for spn in p.allowed_to:
                    service, host = self.host_of_spn(spn)
                    target = self.computer_for_host(host)
                    services = [(service, False)]
                    # Altservice: same host, other service classes.
                    for alt in ALTSERVICE_CLASSES:
                        if alt != service:
                            services.append((alt, True))
                    for svc, via_alt in services:
                        for v in victims:
                            if v.name == p.name:
                                continue
                            edges.append(Edge(
                                p.name, v.name, host, svc, "constrained",
                                needs_forwardable_ticket=not p.protocol_transition,
                                via_altservice=via_alt, config_owner=p.name))
                    _ = target
            # RBCD configured on this object: listed principals may
            # impersonate anyone (unblocked) to this computer.
            for actor in p.rbcd_allowed_from:
                if actor in removed:
                    continue
                a = self.principals.get(actor)
                if a is not None and not a.enabled:
                    continue
                for v in victims:
                    for svc in ("cifs", "host", "ldap"):
                        edges.append(Edge(actor, v.name, p.name.rstrip("$"),
                                          svc, "rbcd", config_owner=p.name))

        # ACL -> RBCD: write access over a computer lets the holder
        # configure RBCD, provided they can obtain a machine account
        # (MachineAccountQuota > 0) or already control a computer.
        # A holder needs a machine account to delegate FROM: either they
        # can create one (MachineAccountQuota > 0) or they already
        # control a computer account (snapshot "controls" field).
        computer_owners = {
            p.name for p in self.principals.values()
            if any((self.principals.get(c) is not None
                    and self.principals[c].type == "computer")
                   or c.endswith("$") for c in p.controls)}
        for a in self.acl:
            if a.get("right") not in RBCD_WRITE_RIGHTS:
                continue
            holder, target_name = a["from"], a["to"]
            if holder in removed or target_name in removed:
                continue
            target = self.principals.get(target_name)
            if target is None or target.type != "computer" or not target.enabled:
                continue
            if self.machine_account_quota <= 0 and holder not in computer_owners:
                continue
            # Already-configured RBCD for this holder is a direct edge.
            if holder in target.rbcd_allowed_from:
                continue
            for v in victims:
                for svc in ("cifs", "host", "ldap"):
                    edges.append(Edge(holder, v.name, target.name.rstrip("$"),
                                      svc, "rbcd-via-acl", config_owner=target.name))
        return edges

    # -- chain composition --------------------------------------------
    def is_domain_compromise(self, edge: Edge) -> bool:
        target = self.computer_for_host(edge.target_host)
        victim = self.principals.get(edge.victim)
        if target is not None and target.is_dc and edge.reaches_dc_critical:
            return True
        if victim is not None and victim.is_dc:
            return True
        return False

    def find_chains(self, start: str | None = None, max_depth: int = 4,
                    removed: frozenset = frozenset()) -> list[list[Edge]]:
        """Compose delegation steps: impersonating a victim who holds
        their own delegation rights unlocks the next hop. A chain ends
        at domain compromise (critical service on a DC)."""
        edges = self.build_edges(removed)
        by_source: dict[str, list[Edge]] = {}
        for e in edges:
            by_source.setdefault(e.source, []).append(e)
        starts = [start] if start else sorted(by_source)
        chains: list[list[Edge]] = []
        seen: set[tuple] = set()
        queue = deque()
        for s in starts:
            for e in by_source.get(s, []):
                queue.append([e])
        while queue:
            chain = queue.popleft()
            last = chain[-1]
            key = tuple((e.source, e.victim, e.service, e.target_host,
                         e.technique) for e in chain)
            if key in seen:
                continue
            seen.add(key)
            if self.is_domain_compromise(last):
                chains.append(chain)
                continue
            if len(chain) >= max_depth:
                continue
            # Next hop: act as the impersonated victim (their delegation
            # rights), avoiding cycles through already-used sources.
            used = {e.source for e in chain}
            for nxt in by_source.get(last.victim, []):
                if nxt.source in used:
                    continue
                queue.append(chain + [nxt])
        # Collapse service-class variants of the same principal chain
        # (altservice permutations) keeping the easiest variant, then
        # prefer shortest, then fewest preconditions.
        best: dict[tuple, list[Edge]] = {}
        for c in chains:
            sig = tuple((e.source, e.victim, e.technique, e.target_host)
                        for e in c)
            if sig not in best or chain_score(c) < chain_score(best[sig]):
                best[sig] = c
        chains = sorted(best.values(), key=lambda c: (len(c), chain_score(c)))
        return chains

    # -- remediation ----------------------------------------------------
    def minimum_remediation(self, max_exact: int = 16) -> dict:
        """Smallest set of delegation configurations whose removal breaks
        every domain-compromise chain. Exact search for small candidate
        sets, greedy set-cover otherwise."""
        chains = self.find_chains()
        if not chains:
            return {"fix": [], "chains_before": 0, "chains_after": 0,
                    "method": "exact"}
        candidates = sorted({e.config_owner for c in chains for e in c if e.config_owner})
        if len(candidates) <= max_exact:
            for size in range(1, len(candidates) + 1):
                for combo in itertools.combinations(candidates, size):
                    if not self.find_chains(removed=frozenset(combo)):
                        return {"fix": list(combo), "chains_before": len(chains),
                                "chains_after": 0, "method": "exact"}
        remaining, fix = chains, []
        while remaining:
            counts: dict[str, int] = {}
            for c in remaining:
                for owner in {e.config_owner for e in c}:
                    counts[owner] = counts.get(owner, 0) + 1
            best = max(counts, key=lambda k: counts[k])
            fix.append(best)
            remaining = self.find_chains(removed=frozenset(fix))
        return {"fix": fix, "chains_before": len(chains),
                "chains_after": 0, "method": "greedy"}

    # -- audits ---------------------------------------------------------
    def encryption_findings(self) -> list[dict]:
        out = []
        for p in self.principals.values():
            if not p.enabled:
                continue
            enc = set(p.encryption)
            weak = enc and enc <= {"rc4", "des"}
            has_delegation = (p.delegation_mode != "none"
                              or bool(p.rbcd_allowed_from))
            if weak and has_delegation:
                out.append({"principal": p.name, "encryption": sorted(enc),
                            "severity": "critical",
                            "issue": "weak Kerberos encryption (RC4/DES only) "
                                     "combined with delegation rights"})
            elif weak and p.spns:
                out.append({"principal": p.name, "encryption": sorted(enc),
                            "severity": "high",
                            "issue": "RC4/DES-only SPN account: Kerberoast "
                                     "ticket cracks at RC4 speed"})
            elif "des" in enc:
                out.append({"principal": p.name, "encryption": sorted(enc),
                            "severity": "high",
                            "issue": "DES encryption still enabled"})
        return out

    def delegation_inventory(self) -> dict:
        inv = {"unconstrained": [], "constrained": [], "rbcd": [],
               "constrained_no_protocol_transition": []}
        for p in self.principals.values():
            if not p.enabled:
                continue
            if p.delegation_mode == "unconstrained" and not p.is_dc:
                inv["unconstrained"].append(p.name)
            if p.delegation_mode == "constrained":
                inv["constrained"].append(p.name)
                if not p.protocol_transition:
                    inv["constrained_no_protocol_transition"].append(p.name)
            if p.rbcd_allowed_from:
                inv["rbcd"].append(p.name)
        return inv


def chain_score(chain: list[Edge]) -> int:
    """Lower is easier for an attacker: preconditions add friction."""
    score = len(chain) * 10
    for e in chain:
        if e.needs_coercion:
            score += 3
        if e.needs_forwardable_ticket:
            score += 5
        if e.via_altservice:
            score += 1
        if e.technique == "rbcd-via-acl":
            score += 2
    return score


def chain_verdict(chain: list[Edge]) -> str:
    if any(e.needs_forwardable_ticket for e in chain):
        return "conditional (needs a victim forwardable ticket first)"
    if any(e.needs_coercion for e in chain):
        return "exploitable with coercion"
    return "directly exploitable"


def load_snapshot(path: str) -> Snapshot:
    with open(path, encoding="utf-8") as fh:
        return Snapshot(json.load(fh))


def analyze(snap: Snapshot, start: str | None = None,
            removed: frozenset = frozenset()) -> dict:
    chains = snap.find_chains(start=start, removed=removed)
    return {
        "domain": snap.domain,
        "inventory": snap.delegation_inventory(),
        "blocked_privileged": [
            {"principal": p.name, "reason": r}
            for p, r in snap.blocked_privileged()],
        "encryption_findings": snap.encryption_findings(),
        "chains": [
            {"hops": len(c), "score": chain_score(c),
             "verdict": chain_verdict(c),
             "steps": [e.describe() for e in c]}
            for c in chains],
        "minimum_remediation": snap.minimum_remediation(),
    }


def render_text(report: dict) -> str:
    lines = [f"Kerberos Delegation Chain Analysis -- {report['domain']}", "=" * 60]
    inv = report["inventory"]
    lines.append(f"Unconstrained delegation (non-DC): {inv['unconstrained'] or 'none'}")
    lines.append(f"Constrained delegation: {inv['constrained'] or 'none'}")
    lines.append("  without protocol transition: "
                 f"{inv['constrained_no_protocol_transition'] or 'none'}")
    lines.append(f"RBCD configured on: {inv['rbcd'] or 'none'}")
    if report["blocked_privileged"]:
        lines.append("\nPrivileged accounts delegation CANNOT impersonate:")
        for b in report["blocked_privileged"]:
            lines.append(f"  - {b['principal']}: {b['reason']}")
    if report["encryption_findings"]:
        lines.append("\nEncryption findings:")
        for f in report["encryption_findings"]:
            lines.append(f"  [{f['severity'].upper()}] {f['principal']} "
                         f"{f['encryption']}: {f['issue']}")
    lines.append(f"\nDomain-compromise delegation chains: {len(report['chains'])}")
    for i, c in enumerate(report["chains"], 1):
        lines.append(f"\n  Chain {i}: {c['hops']} hop(s), score {c['score']}, "
                     f"{c['verdict']}")
        for step in c["steps"]:
            lines.append(f"    {step}")
    fix = report["minimum_remediation"]
    lines.append(f"\nMinimum remediation ({fix['method']}): remove delegation "
                 f"from {fix['fix'] or 'nothing'} "
                 f"({fix['chains_before']} chain(s) -> {fix['chains_after']})")
    return "\n".join(lines)


def _md_cell(value) -> str:
    return str(value).replace("|", "\\|")


def render_markdown(report: dict) -> str:
    """Markdown report for pasting into audit findings."""
    inv = report["inventory"]
    lines = [f"# Kerberos Delegation Chain Analysis -- {report['domain']}", "",
             "## Delegation inventory", "",
             "| Category | Principals |", "| --- | --- |",
             f"| Unconstrained delegation (non-DC) | "
             f"{_md_cell(', '.join(inv['unconstrained']) or 'none')} |",
             f"| Constrained delegation | "
             f"{_md_cell(', '.join(inv['constrained']) or 'none')} |",
             f"| Constrained without protocol transition | "
             f"{_md_cell(', '.join(inv['constrained_no_protocol_transition']) or 'none')} |",
             f"| RBCD configured on | "
             f"{_md_cell(', '.join(inv['rbcd']) or 'none')} |", ""]
    if report["blocked_privileged"]:
        lines += ["## Privileged accounts delegation cannot impersonate", ""]
        for b in report["blocked_privileged"]:
            lines.append(f"- **{_md_cell(b['principal'])}**: {b['reason']}")
        lines.append("")
    if report["encryption_findings"]:
        lines += ["## Encryption findings", ""]
        for f in report["encryption_findings"]:
            lines.append(f"- **[{f['severity'].upper()}] "
                         f"{_md_cell(f['principal'])}** "
                         f"({', '.join(f['encryption'])}): {f['issue']}")
        lines.append("")
    lines += [f"## Domain-compromise delegation chains: "
              f"{len(report['chains'])}", ""]
    for i, c in enumerate(report["chains"], 1):
        lines += [f"### Chain {i}: {c['hops']} hop(s), score {c['score']}, "
                  f"{c['verdict']}", ""]
        for step in c["steps"]:
            lines.append(f"- `{step}`")
        lines.append("")
    fix = report["minimum_remediation"]
    lines.append(f"**Minimum remediation ({fix['method']}):** remove "
                 f"delegation from {', '.join(fix['fix']) or 'nothing'} "
                 f"({fix['chains_before']} chain(s) -> {fix['chains_after']})")
    return "\n".join(lines)


def render_summary(report: dict) -> str:
    """One-line verdict for CI logs."""
    chains = report["chains"]
    fix = report["minimum_remediation"]
    verdict = "FAIL" if chains else "OK"
    return (f"{verdict} {report['domain']}: {len(chains)} delegation "
            f"chain(s) to Domain Admin; minimum remediation: remove "
            f"delegation from {', '.join(fix['fix']) or 'nothing'}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Offline Kerberos delegation abuse-chain analyzer "
                    "(unconstrained / constrained S4U / RBCD).")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("snapshot", help="JSON snapshot of delegation-relevant AD data")
    ap.add_argument("--from", dest="start", default=None,
                    help="only chains starting at this principal")
    ap.add_argument("--remove", action="append", default=[],
                    help="what-if: treat this principal's delegation as "
                         "remediated (repeatable)")
    ap.add_argument("--json", action="store_true",
                    help="JSON output (alias for --format json)")
    ap.add_argument("--format", choices=("text", "json", "markdown"),
                    default=None, help="output format (default: text)")
    ap.add_argument("--summary", action="store_true",
                    help="one-line verdict for CI logs")
    ap.add_argument("--fail-on-chain", action="store_true",
                    help="exit 2 if any domain-compromise chain exists (CI gate)")
    args = ap.parse_args(argv)
    try:
        snap = load_snapshot(args.snapshot)
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"error: cannot load snapshot: {exc}", file=sys.stderr)
        return 1
    # A typo'd principal must never look like a clean result: --from
    # with an unknown name would report 0 chains, --remove would
    # silently simulate removing nothing.
    for name in ([args.start] if args.start else []) + list(args.remove):
        if name not in snap.principals:
            print(f"error: unknown principal: {name}", file=sys.stderr)
            return 1
    report = analyze(snap, start=args.start,
                     removed=frozenset(args.remove))
    fmt = args.format or ("json" if args.json else "text")
    print(render_summary(report) if args.summary else
          json.dumps(report, indent=2) if fmt == "json" else
          render_markdown(report) if fmt == "markdown" else
          render_text(report))
    if args.fail_on_chain and report["chains"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
