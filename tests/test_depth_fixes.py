"""Fixes from a root-cause review: Classifier checks with explicit polarity, batch depth that scales with the leads in a
batch, whole-function windows, a host-fetched follow-up turn for leads left unresolved for missing code, and clients that
take network input are never set aside as offline."""
import json
import tempfile
import unittest
from pathlib import Path

import test_core as core
import test_budget as budget
from test_budget import ScreenFake
from test_batch import LEADS
from comet.mapping import out_of_scope_files, unmapped_component
from comet.skills import (cls_check, CLS_CHECKS, batch_budget, unit_window, resolve_needs, BATCH_SOURCE_CHARS,
    BATCH_TOOL_LOOKUPS, BATCH_LOOKUPS_MAX, BATCH_SOURCE_CHARS_MAX)
from comet.source import Sources


class ClassifierCheckTests(unittest.TestCase):
    def test_true_means_passed_and_ambiguous_legacy_names_never_count(self):
        self.assertTrue(all(cls_check({k: True for k in CLS_CHECKS}, k) for k in CLS_CHECKS))
        self.assertFalse(cls_check({"no_blocking_control": False}, "no_blocking_control"))
        # legacy names whose meaning was clear still read; "controls"/"disapproval" had no stated polarity
        self.assertTrue(cls_check({"exploit_path": True}, "exploit_path_sound"))
        self.assertFalse(cls_check({"controls": True}, "no_blocking_control"))
        self.assertFalse(cls_check({"disapproval": False}, "not_disapproved"))


class BatchBudgetTests(unittest.TestCase):
    def test_depth_scales_with_high_impact_leads(self):
        self.assertEqual(batch_budget([3, 3]), (BATCH_SOURCE_CHARS, BATCH_TOOL_LOOKUPS))
        chars, lookups = batch_budget([7, 6, 5, 4])
        self.assertEqual((chars, lookups), (54000, 10))
        self.assertEqual(batch_budget([7] * 12), (BATCH_SOURCE_CHARS_MAX, BATCH_LOOKUPS_MAX))


class WindowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory();root = Path(self.tmp.name)
        body = "\n".join(f"    x{i} = step({i})" for i in range(60))
        (root / "svc.py").write_text(f"def handler(req):\n{body}\n    return run(req)\n\ndef run(cmd):\n    os.system(cmd)\n")
        (root / "lib.py").write_text("class Parser:\n    def parse(self, b):\n        return b\n")
        (root / "repo").mkdir()
        for f in ("svc.py", "lib.py"):(root / f).rename(root / "repo" / f)
        self.src = Sources(root / "repo", root / "snap");self.src.inventory()

    def tearDown(self):self.tmp.cleanup()

    def test_entry_window_covers_the_whole_function_not_24_lines(self):
        w = unit_window(self.src, "svc.py:1", 80)
        self.assertEqual((w["start"], w["end"]), (1, 63))
        self.assertEqual(unit_window(self.src, "svc.py:65", 60)["start"], 64)

    def test_needs_resolve_paths_lines_and_symbols_without_a_model(self):
        got = resolve_needs(self.src, ["svc.py:65", "lib.py", "Parser", "nowhere.py:3", "x"], ["svc.py"])
        self.assertEqual([(w["file"], w["start"]) for w in got], [("svc.py", 64), ("lib.py", 1), ("lib.py", 1)])


class ScopeTests(unittest.TestCase):
    def test_network_facing_client_is_never_offline(self):
        tmp = tempfile.TemporaryDirectory();root = Path(tmp.name) / "repo"
        (root / "client").mkdir(parents=True);(root / "viewer").mkdir()
        (root / "client/conn.cs").write_text("class Conn { void Run() { var s = new TcpClient(); } }\n")
        (root / "viewer/ui.cs").write_text("class Ui { void Show() {} }\n")
        src = Sources(root, Path(tmp.name) / "snap");src.inventory()
        comps = [{"name": "client", "kind": "client", "paths": ["client"], "exposure": "offline"},
                 {"name": "viewer", "kind": "client", "paths": ["viewer"], "exposure": "offline"}]
        files = ["client/conn.cs", "viewer/ui.cs"]
        self.assertEqual(set(out_of_scope_files(files, {"components": comps})), set(files))
        self.assertEqual(set(out_of_scope_files(files, {"components": comps}, source=src)), {"viewer/ui.cs"})
        self.assertIsNone(unmapped_component({**comps[1], "product_type": "desktop_agent"}))
        tmp.cleanup()


class MissingCode(ScreenFake):
    """First batched turn: every lead is unresolved and names the code it lacked; the follow-up turn answers normally."""
    def __init__(self, **kw):
        super().__init__(**kw);self.followups = 0
    def batch(self, stage, c):
        out = super().batch(stage, c)
        if stage == "cluster":
            for entry, lead in zip(out["leads"], c["task"]["leads"]):
                if lead.get("followup"):
                    self.followups += 1;continue
                entry.update(disposition="unresolved", reason="sink helper not in the packet; lookup budget used",
                    needs=["service.py:3"])
        return out


class FollowupEngineTests(unittest.TestCase):
    setUp = core.CoreTests.setUp
    tearDown = core.CoreTests.tearDown
    session = core.CoreTests.session
    mapped = budget.BudgetEngineTests.mapped
    resume_and_run = budget.BudgetEngineTests.resume_and_run

    def test_unresolved_for_missing_code_gets_one_host_fetched_turn(self):
        fake = MissingCode()
        sid, ids = self.mapped(fake, leads=LEADS[:3], batching=True)
        tasks = self.resume_and_run(sid)
        follow = [t for t in tasks.values() if t["stage"] == "investigate" and t["data"].get("code_followup")]
        self.assertEqual(len(follow), 3)
        for t in follow:
            self.assertIn(("service.py", 3), [(w["file"], w["start"]) for w in t["data"]["source_ranges"]])
            self.assertEqual(t["state"], "done")
        self.assertEqual(fake.followups, 3)
        # Never a second follow-up, and the first turns route nowhere else.
        for tid in ids.values():self.assertEqual(tasks[tid]["data"]["routing"]["depth"], "code_followup")


if __name__ == "__main__":
    unittest.main()
