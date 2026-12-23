import tempfile
import unittest
from pathlib import Path

from comet import policy
from comet.mapping import unmapped_component, out_of_scope_files


def survey(*components, anchors=()):
    return {"components": list(components), "threat_profile": {"trust_anchors": list(anchors), "assets": ["tenant data"]}}


SAAS = {"name": "api", "paths": ["src/api"], "kind": "service", "product_type": "saas", "role": "runtime"}
AGENT = {"name": "agent", "paths": ["agent"], "kind": "service", "product_type": "desktop_agent", "role": "runtime"}
CI = {"name": "ci", "paths": [".github"], "kind": "tool", "product_type": "server", "role": "build_deploy"}


class JudgeTests(unittest.TestCase):
    def setUp(self):
        self.p = policy.build_profile(survey(SAAS, AGENT))

    def flow(self, **kw):
        return {"entrypoint": "src/api/x.cs:10", "impact_rung": 6, "restricted_by": "src/api/auth.cs:3", **kw}

    def test_no_profile_keeps_everything(self):
        self.assertTrue(policy.judge(self.flow(attacker_start="internal_service"), None)[0])

    def test_internal_and_admin_starts_are_out_by_default(self):
        for start in ("internal_service", "admin", "infra_access"):
            ok, why, *_ = policy.judge(self.flow(attacker_start=start), self.p)
            self.assertFalse(ok, start);self.assertIn(start, why)
        self.assertFalse(policy.judge(self.flow(exposure="internal"), self.p)[0])

    def test_privileged_label_needs_a_real_cited_check(self):
        cited = lambda ref: ref.startswith("src/api/auth.cs:")
        for ref in (None, "", "nowhere.cs:4"):
            ok, why, *_ = policy.judge(self.flow(attacker_start="internal_service", restricted_by=ref), self.p, cited)
            self.assertTrue(ok, ref);self.assertEqual(why, policy.UNVERIFIED)
        self.assertFalse(policy.judge(self.flow(attacker_start="admin"), self.p, cited)[0])
        # only privileged labels need a citation; a start the product type does not allow drops without one
        local = {"entrypoint": "src/api/x.cs:1", "attacker_start": "local_user"}
        self.assertFalse(policy.judge(local, self.p, cited)[0])

    def test_near_bar_and_gate_stats(self):
        self.assertTrue(policy.near_bar({"outcome": "availability_server", "cvss": 6.5}))
        self.assertFalse(policy.near_bar({"outcome": "availability_server", "cvss": 7.0}))
        self.assertFalse(policy.near_bar({"outcome": "availability_other", "cvss": 6.5}))
        with tempfile.TemporaryDirectory() as d:
            policy.record(d, [{"key": "a", "reason": "r", "near_bar": True, "cvss": 6.5, "name": "crash"}], {"saas": {"judged": 3, "excluded": 1}})
            policy.record(d, [], {"saas": {"judged": 2, "kept_unverified": 1}})
            s = policy.summary(d)
            self.assertEqual(s["gate"], {"saas": {"judged": 5, "excluded": 1, "kept_unverified": 1}})
            self.assertEqual(s["near_bar_total"], 1);self.assertEqual(s["near_bar"][0]["cvss"], 6.5)

    def test_low_trust_attacker_crossing_is_in(self):
        ok, _, start, risk = policy.judge(self.flow(attacker_start="tenant_user", outcome="read", crosses_privilege=True), self.p)
        self.assertTrue(ok);self.assertEqual(start, "tenant_user");self.assertEqual(risk, 6)

    def test_conflicting_labels_keep_the_lead(self):
        self.assertTrue(policy.judge(self.flow(exposure="unauthenticated", attacker_start="internal_service"), self.p)[0])

    def test_excluded_preconditions_outcomes_and_dos(self):
        self.assertFalse(policy.judge(self.flow(attacker_start="user", preconditions=["prior_compromise"]), self.p)[0])
        self.assertFalse(policy.judge(self.flow(attacker_start="user", outcome="availability_self"), self.p)[0])
        self.assertFalse(policy.judge(self.flow(attacker_start="user", outcome="availability_other"), self.p)[0])
        self.assertTrue(policy.judge(self.flow(attacker_start="anonymous", outcome="availability_other"), self.p)[0])
        self.assertFalse(policy.judge(self.flow(attacker_start="user", crosses_privilege=False), self.p)[0])

    def test_server_flaws_from_any_user_need_cvss_7(self):
        for start in ("user", "tenant_user", "untrusted_input", "anonymous"):
            ok, _, _, risk = policy.judge(self.flow(attacker_start=start, outcome="availability_server", cvss=7.5, impact_rung=3), self.p)
            self.assertTrue(ok, start);self.assertEqual(risk, 5)
        self.assertTrue(policy.judge(self.flow(attacker_start="user", outcome="execute", cvss=8.8, crosses_privilege=False), self.p)[0])
        # below the bar, or unscored: normal rules (a signed-in user's DoS, no crossing) keep it out
        for cvss in (6.5, None):
            self.assertFalse(policy.judge(self.flow(attacker_start="tenant_user", outcome="availability_server", cvss=cvss), self.p)[0])
            self.assertFalse(policy.judge(self.flow(attacker_start="user", outcome="write", cvss=cvss, crosses_privilege=False), self.p)[0])
        # never widens who the attacker may be
        self.assertFalse(policy.judge(self.flow(attacker_start="internal_service", outcome="execute", cvss=9.8), self.p)[0])
        self.assertEqual(policy.normalize_flow({"outcome": "availability_server", "cvss": "7.5"}), {"outcome": "availability_server", "cvss": 7.5})
        self.assertEqual(policy.normalize_flow({"cvss": 11}), {})

    def test_penalized_preconditions_lower_risk(self):
        ok, _, _, risk = policy.judge(self.flow(attacker_start="anonymous", preconditions=["victim_action"]), self.p)
        self.assertTrue(ok);self.assertEqual(risk, 5)

    def test_product_type_changes_the_rules(self):
        local = {"entrypoint": "agent/svc.cs:5", "attacker_start": "local_user", "preconditions": ["local_access"], "outcome": "privilege"}
        self.assertTrue(policy.judge(local, self.p)[0])
        self.assertFalse(policy.judge({**local, "entrypoint": "src/api/x.cs:1"}, self.p)[0])

    def test_opt_ins_widen_scope(self):
        p = policy.build_profile(survey(SAAS), {"threat_includes": ["internal_attackers", "authenticated_dos"]})
        self.assertTrue(policy.judge(self.flow(attacker_start="internal_service"), p)[0])
        self.assertTrue(policy.judge(self.flow(attacker_start="user", outcome="availability_other"), p)[0])

    def test_override_bypasses_policy(self):
        self.assertTrue(policy.judge(self.flow(attacker_start="admin", policy_override=True), self.p)[0])

    def test_normalize_flow_drops_bad_values(self):
        out = policy.normalize_flow({"attacker_start": "Tenant User", "preconditions": ["race", "bogus"], "outcome": "x",
            "crosses_privilege": "yes", "control_gap": " missing tenant check "})
        self.assertEqual(out, {"attacker_start": "tenant_user", "preconditions": ["race"], "control_gap": "missing tenant check"})


class ProfileTests(unittest.TestCase):
    def test_kind_fallback_and_role_default(self):
        p = policy.build_profile({"components": [{"name": "w", "paths": ["w"], "kind": "worker"}]})
        self.assertEqual(p["components"][0]["product_type"], "server");self.assertEqual(p["components"][0]["role"], "runtime")
        self.assertEqual(p["main_type"], "server")

    def test_triage_out_and_report_gate(self):
        p = policy.build_profile(survey(SAAS))
        self.assertIn("internal_service", policy.triage_out({"attacker": "internal"}, p, ["src/api/a"]))
        self.assertTrue(policy.triage_out({"in_policy": False}, p, []))
        self.assertEqual(policy.triage_out({"attacker": "tenant_user"}, p, ["src/api/a"]), "")
        gate = policy.report_gate
        self.assertTrue(gate({"status": "refuted"}));self.assertTrue(gate({"likelihood": "unlikely"}))
        self.assertTrue(gate({"attacker": "internal"}));self.assertTrue(gate({"attacker": "admin", "file": "src/api/a"}, p))
        self.assertEqual(gate({"attacker": "tenant_user", "likelihood": "conditional"}, p), "")

    def test_learned_defaults_need_repeats(self):
        with tempfile.TemporaryDirectory() as d:
            for i in range(policy.LEARN_MIN - 1):policy.learn(d, "s", f"f{i}", "needs_victim", "saas")
            self.assertEqual(policy.learned_knobs(policy.load_learning(d)), {})
            policy.learn(d, "s", "f-last", "needs_victim", "saas");policy.learn(d, "s", "f-x", "duplicate", "saas")
            learned = policy.learned_knobs(policy.load_learning(d))
            self.assertEqual(learned, {"saas": ["needs_victim"]})
            p = policy.build_profile(survey(SAAS), None, policy.load_learning(d))
            self.assertIn("victim_action", p["types"]["saas"]["excluded_preconditions"])
            policy.learn(d, "s", "f-last", None, "saas")
            self.assertEqual(policy.learned_knobs(policy.load_learning(d)), {})


class LedgerAndAnchorTests(unittest.TestCase):
    def test_ledger_dedupes_and_reopens_by_anchor(self):
        with tempfile.TemporaryDirectory() as d:
            items = [{"key": "a", "reason": "r1", "trust_anchor": "Internal API key"}, {"key": "b", "reason": "r1"}]
            self.assertEqual(policy.record(d, items), 2);self.assertEqual(policy.record(d, items), 0)
            self.assertEqual([x["key"] for x in policy.take_anchor(d, "internal api key")], ["a"])
            self.assertEqual(policy.take_anchor(d, "internal api key"), [])
            s = policy.summary(d);self.assertEqual((s["total"], s["reopened"], s["by_reason"]), (2, 1, {"r1": 2}))

    def test_anchor_boundaries_point_at_real_lines(self):
        class Src:
            index = {"src/api/auth.cs": 1}
            def line_count(self, f):return 40
        p = policy.build_profile(survey(SAAS, anchors=[{"name": "X-Internal-Key", "kind": "header", "where": "src/api/auth.cs:12"},
            {"name": "gone", "where": "missing.cs:3"}, {"name": "bad", "where": "src/api/auth.cs:99"}]))
        out = policy.anchor_boundaries(p, Src())
        self.assertEqual(len(out), 1);self.assertEqual(out[0]["anchor"], "X-Internal-Key")
        self.assertEqual(out[0]["evidence"][0], {"file": "src/api/auth.cs", "start": 4, "end": 32})
        self.assertIn(out[0]["attacker_start"], p["types"]["saas"]["starts"])


class ScopeTests(unittest.TestCase):
    def test_tooling_roles_are_unmapped_unless_opted_in(self):
        self.assertTrue(unmapped_component(CI));self.assertFalse(unmapped_component(CI, tooling=True))
        self.assertFalse(unmapped_component(CI, map_scope="all"));self.assertFalse(unmapped_component(SAAS))
        s = {"components": [SAAS, CI]}
        self.assertIn(".github/x.yml", out_of_scope_files([".github/x.yml", "src/api/a.cs"], s))
        self.assertNotIn(".github/x.yml", out_of_scope_files([".github/x.yml"], {"components": [CI, {**SAAS, "product_type": "iac"}]}))


if __name__ == "__main__":
    unittest.main()
