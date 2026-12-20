import copy
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from delegation_analyzer import (Snapshot, analyze, chain_score,
                                 chain_verdict, load_snapshot,
                                 render_markdown, render_summary)

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "sample_ad.json")) as fh:
    SAMPLE = json.load(fh)


def snap(mutator=None):
    data = copy.deepcopy(SAMPLE)
    if mutator:
        mutator(data)
    return Snapshot(data)


class TestInventoryAndBlockers(unittest.TestCase):
    def test_unconstrained_excludes_dc_and_disabled(self):
        inv = snap().delegation_inventory()
        self.assertEqual(inv["unconstrained"], ["WEB01$"])

    def test_constrained_inventory(self):
        inv = snap().delegation_inventory()
        self.assertIn("svc-web", inv["constrained"])
        self.assertEqual(inv["constrained_no_protocol_transition"], ["svc-web"])

    def test_rbcd_inventory(self):
        self.assertEqual(snap().delegation_inventory()["rbcd"], ["FS01$"])

    def test_protected_users_blocked(self):
        blocked = dict((p.name, r) for p, r in snap().blocked_privileged())
        self.assertIn("Protected Users", blocked["ceo-admin"])

    def test_not_delegated_blocked(self):
        blocked = dict((p.name, r) for p, r in snap().blocked_privileged())
        self.assertIn("cannot be delegated", blocked["krbtgt"])

    def test_blocked_victims_never_in_edges(self):
        victims = {e.victim for e in snap().build_edges()}
        self.assertNotIn("ceo-admin", victims)
        self.assertNotIn("krbtgt", victims)
        self.assertIn("Administrator", victims)

    def test_domain_admins_group_marks_privileged(self):
        s = snap(lambda d: [p.pop("privileged", None) for p in d["principals"]])
        self.assertTrue(s.principals["Administrator"].privileged)


class TestEdges(unittest.TestCase):
    def test_unconstrained_dc_coercion_edge(self):
        edges = [e for e in snap().build_edges()
                  if e.technique == "unconstrained" and e.victim == "DC01$"]
        self.assertTrue(edges and all(e.needs_coercion for e in edges))

    def test_constrained_without_pt_needs_forwardable(self):
        edges = [e for e in snap().build_edges() if e.source == "svc-web"]
        self.assertTrue(edges)
        self.assertTrue(all(e.needs_forwardable_ticket for e in edges))

    def test_constrained_with_pt_direct(self):
        edges = [e for e in snap().build_edges() if e.source == "svc-sql"]
        self.assertTrue(edges)
        self.assertFalse(any(e.needs_forwardable_ticket for e in edges))

    def test_altservice_pivot_same_host(self):
        edges = [e for e in snap().build_edges()
                 if e.source == "backup-admin" and e.service == "ldap"]
        self.assertTrue(edges)
        self.assertTrue(all(e.via_altservice and e.target_host == "dc01"
                            for e in edges))

    def test_rbcd_configured_edge(self):
        edges = [e for e in snap().build_edges()
                 if e.technique == "rbcd" and e.source == "svc-backup"]
        self.assertTrue(edges)

    def test_acl_to_rbcd_edge(self):
        edges = [e for e in snap().build_edges()
                 if e.technique == "rbcd-via-acl" and e.source == "helpdesk"]
        self.assertTrue(edges)
        self.assertTrue(all(e.target_host == "FS01" for e in edges))

    def test_readproperty_does_not_grant_rbcd(self):
        edges = [e for e in snap().build_edges()
                 if e.target_host == "SQL01" and e.technique == "rbcd-via-acl"]
        self.assertEqual(edges, [])

    def test_maq_zero_blocks_acl_rbcd(self):
        s = snap(lambda d: d.update(machine_account_quota=0))
        edges = [e for e in s.build_edges() if e.technique == "rbcd-via-acl"]
        # helpdesk controls no computer account, MAQ=0 -> no synthetic RBCD
        self.assertEqual(edges, [])

    def test_removed_config_drops_edges(self):
        edges = snap().build_edges(removed=frozenset({"WEB01$"}))
        self.assertFalse(any(e.source == "WEB01$" for e in edges))


class TestChains(unittest.TestCase):
    def test_chains_exist_and_end_at_dc(self):
        s = snap()
        chains = s.find_chains()
        self.assertTrue(chains)
        self.assertTrue(all(s.is_domain_compromise(c[-1]) for c in chains))

    def test_multihop_helpdesk_chain(self):
        chains = snap().find_chains(start="helpdesk")
        self.assertTrue(chains)
        self.assertTrue(any(len(c) == 2 for c in chains))
        two = [c for c in chains if len(c) == 2][0]
        self.assertEqual(two[0].technique, "rbcd-via-acl")
        self.assertEqual(two[1].source, "backup-admin")

    def test_svc_web_chain_is_conditional_multihop(self):
        # svc-web alone reaches only web01, but impersonating
        # backup-admin unlocks backup-admin's delegation to the DC.
        # Without protocol transition the chain stays conditional.
        chains = snap().find_chains(start="svc-web")
        self.assertTrue(chains)
        self.assertTrue(all(len(c) == 2 for c in chains))
        self.assertIn("conditional", chain_verdict(chains[0]))

    def test_no_chain_when_bridge_account_fixed(self):
        # Removing backup-admin's delegation strands svc-sql on sql01:
        # altservice pivots on a non-DC host are not domain compromise.
        chains = snap().find_chains(
            start="svc-sql", removed=frozenset({"backup-admin"}))
        self.assertEqual(chains, [])

    def test_service_variants_collapsed(self):
        chains = snap().find_chains()
        sigs = [tuple((e.source, e.victim, e.technique) for e in c)
                for c in chains]
        self.assertEqual(len(sigs), len(set(sigs)))
        self.assertLess(len(chains), 20)

    def test_whatif_remove_breaks_chains(self):
        s = snap()
        chains = s.find_chains(removed=frozenset({"WEB01$", "backup-admin"}))
        self.assertEqual(chains, [])

    def test_chain_score_and_verdict(self):
        chains = snap().find_chains(start="WEB01$")
        self.assertTrue(chains)
        self.assertIn("coercion", chain_verdict(chains[0]))
        self.assertGreater(chain_score(chains[0]), 10)

    def test_cycles_do_not_hang(self):
        def mut(d):
            for p in d["principals"]:
                if p["name"] == "Administrator":
                    p["delegation"] = {"mode": "constrained",
                                       "protocol_transition": True,
                                       "allowed_to": ["cifs/fs01"]}
        chains = snap(mut).find_chains(max_depth=3)
        self.assertTrue(chains)  # terminates with results


class TestRemediationAndEncryption(unittest.TestCase):
    def test_minimum_remediation_exact(self):
        fix = snap().minimum_remediation()
        self.assertEqual(fix["method"], "exact")
        self.assertEqual(sorted(fix["fix"]), ["WEB01$", "backup-admin"])
        self.assertEqual(fix["chains_after"], 0)
        self.assertGreater(fix["chains_before"], 0)

    def test_minimum_remediation_none_needed(self):
        def mut(d):
            for p in d["principals"]:
                p.pop("delegation", None)
                p.pop("rbcd_allowed_from", None)
            d["acl"] = []
        fix = snap(mut).minimum_remediation()
        self.assertEqual(fix["fix"], [])

    def test_rc4_delegation_is_critical(self):
        findings = snap().encryption_findings()
        sql = [f for f in findings if f["principal"] == "svc-sql"]
        self.assertTrue(sql and sql[0]["severity"] == "critical")

    def test_aes_only_no_finding(self):
        findings = snap().encryption_findings()
        self.assertFalse(any(f["principal"] == "svc-web" for f in findings))


class TestCliAndReport(unittest.TestCase):
    def test_analyze_report_shape(self):
        report = analyze(load_snapshot(os.path.join(HERE, "sample_ad.json")))
        self.assertEqual(report["domain"], "corp.local")
        self.assertTrue(report["chains"])
        self.assertIn("minimum_remediation", report)

    def test_cli_json_and_fail_gate(self):
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "delegation_analyzer.py"),
             os.path.join(HERE, "sample_ad.json"), "--json",
             "--fail-on-chain"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["domain"], "corp.local")

    def test_cli_whatif_remove(self):
        r = subprocess.run(
            [sys.executable, os.path.join(HERE, "delegation_analyzer.py"),
             os.path.join(HERE, "sample_ad.json"),
             "--remove", "WEB01$", "--remove", "backup-admin",
             "--fail-on-chain"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("chains: 0", r.stdout)


class TestMarkdownHardenedAndUnknownPrincipal(unittest.TestCase):
    def run_cli(self, *extra, sample="sample_ad.json"):
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "delegation_analyzer.py"),
             os.path.join(HERE, sample), *extra],
            capture_output=True, text=True)

    def test_markdown_report_has_all_chains_and_remediation(self):
        report = analyze(snap())
        md = render_markdown(report)
        self.assertIn("# Kerberos Delegation Chain Analysis -- corp.local", md)
        self.assertIn("| Unconstrained delegation (non-DC) | WEB01$ |", md)
        self.assertEqual(md.count("### Chain "), 7)
        self.assertIn("Minimum remediation (exact):** remove delegation "
                      "from WEB01$, backup-admin", md)

    def test_cli_format_markdown(self):
        r = self.run_cli("--format", "markdown")
        self.assertEqual(r.returncode, 0)
        self.assertIn("## Domain-compromise delegation chains: 7", r.stdout)

    def test_cli_json_alias_still_works(self):
        r = self.run_cli("--json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["domain"], "corp.local")

    def test_hardened_sample_has_zero_chains(self):
        report = analyze(load_snapshot(
            os.path.join(HERE, "sample_hardened.json")))
        self.assertEqual(report["chains"], [])
        self.assertEqual(report["inventory"]["unconstrained"], [])
        self.assertEqual(report["encryption_findings"], [])
        r = self.run_cli("--fail-on-chain", sample="sample_hardened.json")
        self.assertEqual(r.returncode, 0)
        self.assertIn("chains: 0", r.stdout)

    def test_unknown_from_principal_is_an_error(self):
        r = self.run_cli("--from", "helpdeskk")
        self.assertEqual(r.returncode, 1)
        self.assertIn("error: unknown principal: helpdeskk", r.stderr)
        self.assertEqual(r.stdout, "")

    def test_unknown_remove_principal_is_an_error(self):
        r = self.run_cli("--remove", "WEB02$")
        self.assertEqual(r.returncode, 1)
        self.assertIn("error: unknown principal: WEB02$", r.stderr)

    def test_valid_from_principal_unchanged(self):
        r = self.run_cli("--from", "helpdesk", "--summary")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(r.stdout.startswith("FAIL corp.local:"))


class TestSnapshotValidation(unittest.TestCase):
    def test_duplicate_principal_rejected(self):
        def dup(d): d["principals"].append(dict(d["principals"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate principal"):
            snap(dup)

    def test_unknown_delegation_mode_rejected(self):
        def bad(d): d["principals"][0]["delegation"] = {"mode": "sideways"}
        with self.assertRaisesRegex(ValueError, "unknown delegation mode"):
            snap(bad)

    def test_missing_name_rejected(self):
        def bad(d): d["principals"][0].pop("name")
        with self.assertRaisesRegex(ValueError, "missing 'name'"):
            snap(bad)

    def test_summary_is_one_line_with_verdict(self):
        line = render_summary(analyze(snap()))
        self.assertNotIn("\n", line)
        self.assertTrue(line.startswith(("OK ", "FAIL ")))


if __name__ == "__main__":
    unittest.main()
