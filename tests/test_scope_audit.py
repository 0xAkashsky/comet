"""Synthetic input only. No scan target, saved assessment or provider required."""
import json
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

import test_core as core
from workflow_fixture import WorkflowFake
from comet.report import scope_quality, scope_lines
from comet.source import Sources
from comet.scope_audit import InventoryAudit
from tools import profile_efficiency


class InventoryReportingTests(unittest.TestCase):
    setUp = core.CoreTests.setUp
    tearDown = core.CoreTests.tearDown
    session = core.CoreTests.session

    def put(self, files):
        for name, body in files.items():
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body if isinstance(body, bytes) else body.encode())

    def test_multilingual_labels_and_false_suffix_matches(self):
        # Expected reporting labels are independent of the scan's original role.
        fixtures = {
            "core": ("main.go", "billing.py", "lib.rs", "main.cpp", "Home.swift",
                     "Store.kt", "View.razor", "module.ex", "index.php", "page.erb",
                     "module.scala", "server.fs", "app.dart", "schema.sql", "README.md"),
            "test": ("StoreTest.java", "ViewTests.cs", "test_view.py", "tests/Latest.cs",
                     "main_test.go", "user_spec.rb", "home.spec.ts", "WorkerTests.swift"),
            "ambiguous_suffix": ("Contest.java", "Latest.cs", "Protest.kt", "Latest.scala"),
            "frontend": ("Widget.vue", "component.tsx", "public/basic.html", "main.svelte"),
            "docs": ("notes.md",),
            "excluded": ("model.g.cs", "package-lock.json", "foo.pb.go"),
        }
        self.put({name: "example" for names in fixtures.values() for name in names})
        self.put({"ui/package.json": '{"dependencies":{"react":"1"}}',
                  "ui/templates/header.html": "{{ title }}",
                  "ui/module.ts": '"use server";',
                  "ui/client.ts": "export const title = 'example'",
                  "ui/nested/package.json": "{}",
                  "ui/nested/main.ts": '"use server";'})
        source = Sources(self.repo, self.root/"snap")
        index = source.inventory()
        audit = source.audit
        reasons = {name: item["role_reason"] for name, item in index.items()}
        reasons.update({item["file"]: item["reason"] for item in source.excluded})
        def label(name):
            return audit.exceptions.get(name, audit.rules[reasons[name]])["label"]
        for expected, names in fixtures.items():
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual(label(name), expected)
        self.assertEqual(label("ui/templates/header.html"), "template_in_ui_package")
        self.assertEqual(label("ui/module.ts"), "mixed_package")
        self.assertEqual(label("ui/client.ts"), "frontend")
        self.assertEqual(label("ui/nested/main.ts"), "core")
        self.assertEqual(len(audit.exceptions), 6)
        self.assertEqual(sum(audit.confidence.values()), len(reasons))
        self.assertFalse(set(audit.exceptions).intersection(source.mapped_files()))
        self.assertEqual(set(source.mapped_files("all")), set(index))
        self.assertTrue(all(set(item)=={"sha256","bytes","lines","role","role_reason"}
                            for item in index.values()))

    def test_walk_counts_every_encounter_and_never_logs_private_names(self):
        self.put({".env.private": "private", "blocked.py": "unreadable", "icon.png": b"x",
                  "api.newformat": "ignored", "LICENSE": "text", "binary.js": b"\0",
                  "node_modules/hidden.js": "ignored", "custom/pyvenv.cfg": "ignored",
                  "custom/file.py": "ignored", "styles.min.js": "bundle", "excluded.py": "blind"})
        source = Sources(self.repo, self.root/"snap", exclusions=["excluded.py"])
        original = Path.read_bytes
        opened = []
        def read(path):
            opened.append(path.name)
            if path.name == "blocked.py":
                raise PermissionError("private")
            return original(path)
        with patch.object(Path, "read_bytes", read):
            source.inventory()
        audit = source.audit
        counts = audit.summary(len(source.index),len(source.excluded),len(source.mapped_files()))
        self.assertEqual(counts["unaccounted"], 0)
        self.assertEqual(counts["encountered_files"], 9)
        self.assertEqual(counts["skipped_directories"], {"policy":1,"virtualenv":1})
        self.assertEqual(counts["omitted"], {"environment":1,"unsupported":3,
                                           "explicit":1,"nul_bytes":1,"unreadable":1})
        self.assertCountEqual(opened, ["blocked.py","binary.js","service.py","styles.min.js"])
        self.assertNotIn("private", json.dumps(vars(audit)))
        self.assertEqual(sum(audit.formats.values()),3)

    def test_unsupported_histogram_is_bounded(self):
        audit = InventoryAudit()
        for n in range(5000):
            audit.unsupported(f"file.f{n}")
        self.assertLessEqual(len(audit.formats),65)
        self.assertEqual(sum(audit.formats.values()),5000)

    def test_initial_selection_honors_all_and_no_core_fallback(self):
        self.put({"ui.tsx":"text", "notes.md":"notes"})
        source = Sources(self.repo, self.root/"snap")
        source.inventory()
        summary = source.scope_summary("all")
        self.assertEqual(summary["frontend_files_not_mapped"],0)
        self.assertEqual(source.inventory_report("all",summary)["readable_not_mapped"],{})
        # Synthetic inventory with no core files falls back to all indexed files.
        source = Sources(self.repo, self.root/"snap", exclusions=["service.py"])
        source.inventory()
        summary = source.scope_summary()
        self.assertEqual(summary["audit"]["mapping_candidates"],2)
        self.assertEqual(summary["readable_not_mapped"],{})
        self.assertEqual(summary["audit"]["unaccounted"],0)

    def test_report_flags_unreconciled_totals(self):
        audit=InventoryAudit()
        audit.encountered=5
        session={"inventory_scope":{"audit":audit.summary(3,2,3)}}
        quality=scope_quality(session,{"files":1,"set_aside":1,"read_depth":{"full":1}})
        self.assertEqual(quality["selection_difference"],1)
        self.assertIn("do not reconcile"," ".join(scope_lines(quality)))

    def test_report_and_requests_are_separate(self):
        self.put({"Latest.cs":"example", "notes.md":"notes", "image.png":"image",
                  "vendor/hidden.js":"never visit", ".env.private":"private"})
        sid = self.session(WorkflowFake())["id"]
        self.engine.run(sid,threading.Event())
        out = self.store.session_dir(sid)
        ledger = json.loads((out/"inventory-scope.json").read_text(encoding="utf-8"))
        quality = json.loads((out/"coverage.json").read_text(encoding="utf-8"))["scope_quality"]
        self.assertEqual(quality["mapping_candidates"],1)
        self.assertEqual(quality["readable_outside_initial_scope"],2)
        self.assertEqual(quality["read_depth_difference"],0)
        self.assertEqual(quality["selection_difference"],0)
        self.assertEqual(ledger["label_exceptions"]["Latest.cs"]["confidence"],"low")
        self.assertNotIn("private", json.dumps(ledger))
        self.assertTrue(self.transport.requests)
        for req in self.transport.requests:
            for key in ("ambiguous_suffix","label_exceptions","confidence_by_reason","inventory_ms"):
                self.assertNotIn(key, req["prompt"])
        self.assertIn("Source inventory",(out/"report.md").read_text(encoding="utf-8"))

    def test_missing_audit_is_not_reported_as_zero(self):
        quality=scope_quality({}, {"files":42})
        self.assertFalse(quality["available"])
        self.assertIn("unavailable", " ".join(scope_lines(quality)))

    def test_legacy_replays_and_unsent_requests_do_not_inflate_overhead(self):
        sid=self.session()["id"]
        for n,stage in enumerate(("survey","outline","trace","review","legacy")):
            tid=self.store.task(sid,stage,{})
            profile={"policy_characters":4,"source_windows":[{"file":"x","start":1,"end":4}]}
            req={"prompt":"abcd"+str(n)}
            if stage!="legacy":req["profile"]=profile
            action=self.store.prepare(sid,tid,req)
            if stage!="review":self.store.response(action["id"],{"text":"{}","batched":stage=="trace"},0)
        result=self.store.efficiency(sid)
        self.assertEqual(result["calls"],3)
        overhead=result["overhead"]
        self.assertEqual(overhead["window_profiled_calls"],2)
        self.assertEqual(overhead["source_windows"],2)
        self.assertEqual(overhead["repeated_source_windows"],1)
        self.assertEqual(overhead["repeated_policy_characters"],4)


class OfflineCostRegression(unittest.TestCase):
    @patch.dict(os.environ, {"COMET_TEST_ONLY_COMPOSER":"1"})
    def test_unlimited_scripted_workloads(self):
        result = profile_efficiency.benchmark()
        # Pre-audit offline measurements. Allow small platform differences in path lengths.
        baseline = {
            "current": (577768, 0, 1, {"survey":1, "outline":1, "trace":1, "investigate":1,
                                       "tryharder":1, "escalate":5, "reproduce":2, "validate":1}),
            "batch": (416058, 24, 0, {"cluster":2, "deep":3, "observer":1, "closure":3}),
        }
        for name,(chars,replays,unfinished,calls) in baseline.items():
            row=result[name]
            self.assertEqual({k:v["calls"] for k,v in row["stages"].items() if v["calls"]},calls)
            self.assertEqual(row["local_replays"],replays)
            self.assertEqual(row["unfinished"],unfinished)
            self.assertEqual(row["malformed_responses"],0)
            self.assertLessEqual(row["prompt_characters"], chars*1.01)
            self.assertEqual(row["overhead"]["window_profiled_calls"],sum(calls.values()))
        self.assertEqual(result["current"]["required_checks"],{"TH":18,"CHECK":100})
        self.assertEqual(result["batch"]["fixture_leads"],8)
