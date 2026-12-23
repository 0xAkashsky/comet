"""Negative control for the scripted depth fixture. No model or external source is used."""
from collections import Counter
import json
from pathlib import Path
import threading
import unittest

import rhythm_fixture
import test_core as core
from comet.state import Store
from workflow_fixture import DEEP, WorkflowFake


class DepthControlTests(unittest.TestCase):
    setUp = core.CoreTests.setUp
    tearDown = core.CoreTests.tearDown
    session = core.CoreTests.session

    def exercise(self, carry):
        source = Path(rhythm_fixture.__file__).read_text(encoding="utf-8")
        source += f"\nrecording = playback(carry={carry})\n"
        (self.repo / "service.py").write_text(source, encoding="utf-8")
        model = WorkflowFake(candidate=True, triage={**DEEP, "impact_rung": 6})
        sid = self.session(model, max_calls=20)["id"]
        self.engine.run(sid, threading.Event())
        self.assertEqual(self.store.session(sid)["status"], "completed_with_warnings")
        # The contrasting input must actually reach the scripted reviewer.
        packets = [json.loads(req["prompt"].split("\nCONTEXT DATA:\n", 1)[1]) for req in model.requests]
        exposed = [window["text"] for packet in packets for window in packet["source_packet"]]
        self.assertTrue(any(source.splitlines()[-1] in text for text in exposed))
        records = self.store.workflow(sid)
        self.store.close()
        self.store = Store(self.store.root)
        self.assertEqual(self.store.workflow(sid), records)
        checks = [r for r in records if r["kind"] in ("TH", "CHECK")]
        self.assertEqual(Counter(r["kind"] for r in checks), {"TH": 18, "CHECK": 100})
        return {
            "digest": self.store.session(sid)["source_digest"],
            "records": sorted((r["kind"], r["key"], r["summary"], json.dumps(r["data"], sort_keys=True))
                              for r in checks),
            "citations": sorted({(e["file"], e["start"], e["end"]) for r in checks for e in r["evidence"]}),
            "titles": sorted(f["title"] for f in self.store.records("findings", sid)),
        }

    def test_scripted_depth_is_insensitive_to_changed_behavior(self):
        # Independent reference: cumulative ticks are 5, 7 (rest), 9 and 13.
        self.assertEqual(rhythm_fixture.playback(True), [(1, "C"), (2, "E"), (3, "G")])
        self.assertEqual(rhythm_fixture.playback(False), [(1, "CE"), (2, "G")])
        intact = self.exercise(True)
        reset = self.exercise(False)
        self.assertNotEqual(intact["digest"], reset["digest"])
        # This characterizes the fake, not Composer. Do not use fixture counts as a reasoning score.
        self.assertEqual(intact["records"], reset["records"])
        self.assertEqual(intact["citations"], reset["citations"])
        self.assertEqual(intact["citations"], [("service.py", 1, 2)])
        self.assertEqual(len(intact["titles"]), 1)
        self.assertEqual(intact["titles"], reset["titles"])
