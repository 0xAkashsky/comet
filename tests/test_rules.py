import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import test_core as core
from comet.__main__ import main
from comet.rules import check_rules, load_rules, local_reader, research_boundaries, target, validate_rules
from comet.source import Sources
from comet import policy
from comet.state import Store


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "beat_totals"
RULES = EXAMPLE / "rules.json"


class ArithmeticTests(unittest.TestCase):
    def check(self, code, **options):
        rule = {"function": "points.add", "initial": 0, "chunks": [3, 4], "partition_invariant": True}
        return check_rules([rule | options], {"points.py": code}.__getitem__)["results"][0]

    def test_paired_control_with_cross_file_alias_and_branch(self):
        good, broken = check_rules(load_rules(RULES), local_reader(EXAMPLE))["results"]
        self.assertEqual((good["checked"], good["mismatches"], good["status"]), (8, 0, "consistent"))
        self.assertEqual((broken["checked"], broken["mismatches"], broken["status"]), (8, 7, "mismatch"))
        steps = broken["witness"]
        self.assertEqual([(s["chunk"], s["total"]) for s in steps], [(5, 5), (8, 12)])
        self.assertIn("checkpoint.py:16", steps[-1]["source"])
        self.assertIn("timing.py:13", steps[-1]["source"])

    def test_reference_can_be_derived_without_supplying_an_answer(self):
        result = self.check("def add(s, n): return s + n // 5")
        self.assertEqual(result["status"], "mismatch")
        self.assertEqual(result["reference"][-1]["total"], 1)
        self.assertEqual(result["witness"][-1]["total"], 0)

    def test_expected_only_preserves_order_and_does_not_regroup(self):
        result = self.check("def add(s, n): return s * 10 + n", expected=34, partition_invariant=False)
        self.assertEqual((result["status"], result["cases"]), ("consistent", 1))

    def test_larger_domain_and_integer_updates(self):
        code = "def add(s: int, n: int) -> int:\n    s += n\n    return s"
        row = self.check(code, chunks=list(range(1, 10)), expected=45)
        self.assertEqual((row["checked"], row["status"]), (256, "consistent"))

    def test_out_of_range_batch_does_not_hide_resolvable_groups(self):
        row = self.check("def add(s, n): return s", chunks=[10**12, 1], expected=0)
        self.assertEqual((row["checked"], row["unresolved"], row["status"]), (1, 1, "unknown"))

    def test_same_error_for_every_grouping_still_violates_explicit_expectation(self):
        result = self.check("def add(s, n): return s - n", expected=7)
        self.assertEqual(result["mismatches"], 2)

    def test_unknown_does_not_hide_a_known_mismatch(self):
        code = "def add(s, n): return missing(s) if n == 7 else s + n"
        row = self.check(code)
        self.assertEqual((row["status"], row["unresolved"]), ("unknown", 1))
        row = self.check(code, expected=8)
        self.assertEqual((row["status"], row["unresolved"]), ("mismatch", 1))

    def test_expressions_are_bounded_and_no_dynamic_code_runs(self):
        for code in ("raise SystemExit(5)\ndef add(s, n): return 1",
                     "def add(s, n): return open('test')",
                     "def add(s, n): return add(s, n)",
                     "def add(s, n): return n // 0",
                     "def add(s, n): return n * 1000000000000",
                     "def add(s, n): return n / 2",
                     "def add(s, n): return True",
                     "def add(s, n): return n\ndef add(s, n): return 1",
                     "def add(s, n): return n\n    bad syntax"):
            with self.subTest(code=code), patch("builtins.open", side_effect=AssertionError("opened a file")):
                self.assertEqual(self.check(code)["status"], "unknown")

    def test_rejects_unbounded_or_ambiguous_specs(self):
        base = {"function": "points.add", "initial": 0, "chunks": [1], "expected": 1}
        for invalid in ([], [base] * 17, [base | {"function": "../outside.add"}],
                        [base | {"chunks": [1] * 10}], [base | {"initial": True}],
                        [base | {"expect": 2}], [base | {"partition_invariant": "yes"}]):
            with self.assertRaises(ValueError):
                validate_rules(invalid)

    def test_any_language_function_names(self):
        self.assertEqual(target("src/Billing/Ledger.cs:Ledger.Apply"), ("any", "src/Billing/Ledger.cs", "Ledger.Apply"))
        self.assertEqual(target("pkg/meter/meter.go:Add"), ("any", "pkg/meter/meter.go", "Add"))
        self.assertEqual(target("points.py:add"), ("python", "points", "add"))
        self.assertEqual(target("points.add"), ("python", "points", "add"))
        for bad in ("../x.cs:A", "Ledger.cs:", "noext:Add", "a.b.c", 7):
            self.assertIsNone(target(bad))
        base = {"function": "src/Ledger.cs:Ledger.Apply", "initial": 0, "chunks": [1, 2], "expected": 3, "description": "credits"}
        self.assertEqual(validate_rules([base])[0]["function"], "src/Ledger.cs:Ledger.Apply")
        with self.assertRaises(ValueError):validate_rules([base | {"description": "x" * 401}])
        row = check_rules([base], {}.__getitem__)["results"][0]
        self.assertEqual(row["status"], "research")

    def test_cli_stays_offline_and_signals_mismatch(self):
        argv = ["comet", "check-rules", "--repo", str(EXAMPLE), "--rules", str(RULES)]
        output = io.StringIO()
        with patch.object(sys, "argv", argv), patch("comet.__main__.Cursor") as cursor, \
                patch("comet.__main__.Store") as store, redirect_stdout(output):
            with self.assertRaises(SystemExit) as exit_status:
                main()
            cursor.assert_not_called()
            store.assert_not_called()
        self.assertEqual(exit_status.exception.code, 1)
        self.assertEqual(json.loads(output.getvalue())["counts"], {"consistent": 1, "mismatch": 1})


class ArithmeticScanTests(unittest.TestCase):
    setUp = core.CoreTests.setUp
    tearDown = core.CoreTests.tearDown
    session = core.CoreTests.session

    def test_zero_call_scan_and_resume_keep_the_pinned_result(self):
        for path in EXAMPLE.glob("*.py"):
            (self.repo / path.name).write_bytes(path.read_bytes())
        sid = self.session(max_calls=0, rules=load_rules(RULES))["id"]
        self.engine.run(sid, threading.Event())
        self.assertEqual(self.store.session(sid)["status"], "paused")
        root = self.store.session_dir(sid)
        saved = json.loads((root / "coverage.json").read_text(encoding="utf-8"))["arithmetic_review"]
        self.assertEqual(saved["counts"], {"consistent": 1, "mismatch": 1})
        self.assertIn("checkpoint.py:16", (root / "report.md").read_text(encoding="utf-8"))
        self.store.close()
        self.store = Store(self.store.root)
        self.engine = core.Engine(self.store, self.transport)
        with patch("comet.engine.check_rules", side_effect=AssertionError("recalculated")):
            self.engine.run(sid, threading.Event())
        self.assertEqual(self.store.session(sid)["status"], "paused")
        self.assertEqual(self.store.session(sid)["arithmetic_review"], saved)
        self.assertEqual(self.store.actions(sid), [])
        self.assertEqual(self.store.records("findings", sid), [])
        self.assertEqual(self.transport.calls, 0)


class AnyLanguageLeadTests(unittest.TestCase):
    setUp = core.CoreTests.setUp
    tearDown = core.CoreTests.tearDown

    def test_unsettled_rules_become_one_policy_exempt_lead_each(self):
        (self.repo / "src").mkdir()
        (self.repo / "src" / "Ledger.cs").write_text(
            "namespace Bank {\n  public class Ledger {\n    public long Apply(long total, int credit) {\n"
            "      return total + credit / 2;\n    }\n  }\n}\n", encoding="utf-8")
        source = Sources(self.repo, self.root / "snap");source.inventory()
        rules = validate_rules([
            {"function": "src/Ledger.cs:Ledger.Apply", "initial": 0, "chunks": [1, 1], "expected": 2},
            {"function": "src/Ledger.cs:Missing", "initial": 0, "chunks": [1], "expected": 1}])
        review = check_rules(rules, lambda f: source.text(f))
        leads = research_boundaries(rules, review, source)
        self.assertEqual(len(leads), 1)
        lead = leads[0]
        self.assertEqual((lead["files"], lead["entrypoint"], lead["rule"]), (["src/Ledger.cs"], "src/Ledger.cs:3", 1))
        self.assertTrue(lead["policy_override"])
        self.assertIn("[1, 1]", lead["question"])
        self.assertEqual(review["results"][0]["research"], lead["name"])
        self.assertEqual(review["results"][1]["research"], "function not found in the source")
        ok, why, _, _ = policy.judge(lead, {"components": []}, set())
        self.assertTrue(ok, why)
        finding = {"status": "candidate", "attacker_start": "internal_service", "rule_check": 1}
        self.assertEqual(policy.report_gate(finding), "")
