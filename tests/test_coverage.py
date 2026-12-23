import json
import threading
import unittest
from unittest.mock import patch
import test_core as core
from test_core import Fake
import test_efficiency as efficiency
from workflow_fixture import WorkflowFake,record,TRACE,DEEP
from comet.source import Sources,uncovered
from comet.skills import missing,VERSION,queue_review
from comet.state import atomic


class CoverageTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source
    ready=efficiency.EfficiencyEngineTests.ready

    def test_504_line_file_routes_each_get_a_traced_owner(self):
        lines=["// filler"]*504
        for n in (1,250,490):lines[n-1]="app.get('/route"+str(n)+"', handler);"
        (self.repo/"service.py").write_text("\n".join(lines))
        class Mapper(WorkflowFake):
            def mapping(self,stage,c):
                obj=super().mapping(stage,c)
                if stage=="survey":obj["conventions"][0]["pattern"]=r"app\.get\("
                if stage=="trace":
                    obj["boundaries"]=[{"name":"route","actor":"guest","boundary":"HTTP","files":[o["file"]],"exposure":"unauthenticated",
                        "impact_rung":4,"entrypoints":[f"{o['file']}:{o['line']}"],"question":"Check route controls",
                        "evidence":[{"file":o["file"],"start":o["line"],"end":o["line"]}]} for o in c["obligations_outstanding"]]
                    obj["entrypoint_reviews"]=[]
                return obj
        # No exploit signal: below critical/high these close after the independent audit (no deep pass).
        s=self.session(Mapper(triage={**DEEP,"signal":"none","likelihood":"low"}));sid=s["id"];self.engine.run(sid,threading.Event())
        traces=[t for t in self.store.tasks(sid) if t["stage"]=="trace"]
        # The whole file is one tracing packet; no line is left to a separate window.
        self.assertEqual([(r["start"],r["end"]) for t in traces for r in t["data"]["source_ranges"]],[(1,504)])
        self.assertTrue(all(t["state"]=="done" for t in traces))
        self.assertEqual({o["line"] for t in traces for o in t["data"]["obligations"]},{1,250,490})
        owners=[t for t in self.store.tasks(sid) if t["stage"]=="investigate"]
        self.assertEqual({t["data"]["entrypoint"] for t in owners},{"service.py:1","service.py:250","service.py:490"})
        # Each route is its own site; below critical/high and without a finding, all close after ONE batched audit.
        self.assertFalse([t for t in self.store.tasks(sid) if t["stage"] in ("tryharder","escalate")])
        audits=[t for t in self.store.tasks(sid) if t["stage"]=="observer"]
        self.assertEqual(len(audits),1);self.assertEqual(set(audits[0]["data"]["threads"]),{t["id"] for t in owners})
        self.assertTrue(all(r["verdict"]=="OK" for r in audits[0]["data"]["audit_results"].values()))
        self.assertTrue(any(e.get("end")==504 for e in self.store.records("evidence",sid)))
        self.assertTrue((self.store.session_dir(sid)/"mapping-coverage.json").exists())
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def trace_step(self,answer):
        (self.repo/"service.py").write_text("app.get('/one', handler);\napp.post('/two', handler);\n")
        s=self.session(Fake([answer]))
        source=self.source(s["id"])
        tid=self.store.task(s["id"],"trace",{"name":"trace","files":["service.py"],"round":1,"turn":0,"observations":[],
            "source_ranges":[{"file":"service.py","start":1,"end":2}],
            "obligations":[{"file":"service.py","line":1,"kind":"entrypoint"},{"file":"service.py","line":2,"kind":"entrypoint"}]})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        return s,tid

    def test_broad_boundary_becomes_one_lead_with_a_verdict_per_entrypoint(self):
        s,tid=self.trace_step({"action":"done","boundaries":[{"name":"HTTP","actor":"guest","question":"Inspect HTTP boundary",
            "files":["service.py"],"evidence":TRACE,"exposure":"unauthenticated","impact_rung":4,"entrypoints":["service.py:1","service.py:2"]}]})
        owners=[t for t in self.store.tasks(s["id"]) if t["stage"]=="investigate"]
        # One investigation for the shared site; every entrypoint is a pair that needs its own verdict.
        self.assertEqual(len(owners),1)
        self.assertEqual([p["entrypoint"] for p in owners[0]["data"]["pairs"]],["service.py:1","service.py:2"])
        self.assertEqual(self.store.tasks(s["id"])[0]["state"],"done")

    def test_unaddressed_route_cannot_silently_close_mapping(self):
        s,tid=self.trace_step({"action":"done","boundaries":[]})
        task=self.store.tasks(s["id"])[0]
        self.assertEqual(task["state"],"pending");self.assertNotEqual(task["data"].get("disposition"),"completed")
        feedback=json.dumps(task["data"]["observations"])
        self.assertIn("outstanding",feedback);self.assertIn('"line": 2',feedback)

    def test_partial_trace_answer_is_saved_and_only_the_rest_is_asked_for(self):
        s,tid=self.trace_step({"action":"done","entrypoint_reviews":[{"file":"service.py","line":1,
            "reason":"health probe route; returns a constant and reads no input"}]})
        task=self.store.tasks(s["id"])[0]
        self.assertEqual(task["state"],"pending");self.assertEqual(len(task["data"]["reviews"]),1)
        last=task["data"]["observations"][-1]
        self.assertEqual([o["line"] for o in last["outstanding"]],[2]);self.assertEqual(last["accepted_items"],1)
        self.assertEqual(task["data"].get("consecutive_schema_errors",0),0)

    def test_invalid_boundary_is_retained_for_repair(self):
        s,tid=self.trace_step({"action":"done","boundaries":[{"name":"bad","question":"Check control","files":["unknown.py"],
            "evidence":TRACE,"exposure":"unauthenticated","impact_rung":4}]})
        self.assertEqual(self.store.tasks(s["id"])[0]["state"],"pending")
        self.assertIn("unknown.py",json.dumps(self.store.tasks(s["id"])[0]["data"]["observations"]))
        self.assertFalse(any(t["stage"]=="investigate" for t in self.store.tasks(s["id"])))

    def test_source_ranges_have_no_false_coverage_from_search_or_partial_read(self):
        windows=[{"file":"main.js","start":1,"end":504}]
        self.assertEqual(uncovered(windows,[{"file":"main.js","start":1,"end":241}]),[{"file":"main.js","start":242,"end":504}])
        self.assertEqual(uncovered(windows,[{"file":"main.js","line":490}]),windows)

    def test_blind_benchmark_omits_answers_without_editing_repo(self):
        for file in ("BENCHMARK.md","ops/ground-truth.js","scripts/verify-catalog.js"):
            p=self.repo/file;p.parent.mkdir(exist_ok=True);p.write_text("fixture catalog")
        s=self.session(WorkflowFake(),blind_benchmark=True);self.engine.run(s["id"],threading.Event())
        inventory=json.loads((self.store.session_dir(s["id"])/"inventory.json").read_text())
        self.assertEqual(set(inventory),{"service.py"})
        self.assertTrue((self.repo/"ops/ground-truth.js").exists())

    def test_schema_failures_stop_explicitly_and_resume_preserves_actions(self):
        from comet.engine import CONTRACT_FEEDBACK_LIMIT
        s=self.session(Fake(["bad output"]*CONTRACT_FEEDBACK_LIMIT));source=self.source(s["id"])
        tid=self.store.task(s["id"],"trace",{"files":["service.py"],"source_ranges":[{"file":"service.py","start":1,"end":2}]})
        for n in range(CONTRACT_FEEDBACK_LIMIT):
            self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
            expected="blocked" if n==CONTRACT_FEEDBACK_LIMIT-1 else "pending"
            self.assertEqual(self.store.tasks(s["id"])[0]["state"],expected)
        self.assertEqual(len([e for e in self.store.events(s["id"]) if e["kind"]=="schema_error"]),CONTRACT_FEEDBACK_LIMIT)
        self.store.patch(s["id"],status="contract_error")
        with patch.object(self.engine,"start"):self.engine.resume(s["id"],retry_contract=True)
        self.assertEqual(self.store.tasks(s["id"])[0]["state"],"pending")
        self.assertEqual(self.store.tasks(s["id"])[0]["data"]["consecutive_schema_errors"],0)
        self.assertEqual(len(self.store.actions(s["id"])),CONTRACT_FEEDBACK_LIMIT)

    def test_standalone_can_report_with_independent_proof_without_chain(self):
        s,source,f=self.ready();sid=s["id"]
        atomic(self.store.output_dir(sid,"tests")/"proof.json",{"id":"proof","finding_id":f["id"],
            "source_digest":self.store.session(sid)["source_digest"],"status":"completed","attempts":1,
            "original_exit_codes":[1],"fixed_exit_codes":[0],"assertion":"foreign tenant denied",
            "fixed_digest":"overlay","test_source":"assert tenant_isolation()"})
        tid=queue_review(self.store,sid,f)
        self.transport.replies=[{"action":"read_test","test_id":"proof","file":"test_source"},
            {"action":"done","records":[record("CLS","decision")],"verdict":"path_traced","classification":"REPORT",
             "evidence":TRACE,"test_record_ids":["proof"],"severity":"high","severity_reason":"foreign tenant data",
             "security_boundary_crossed":True,"incremental_impact":"foreign tenant read","outcome_type":"unauthorized_read"}]
        for _ in range(2):self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        finding=self.store.records("findings",sid)[0]
        self.assertTrue(finding["reportable"]);self.assertEqual(finding["status"],"reproduced")

    def test_occupied_port_fails_before_sdk_initialization(self):
        import socket
        import sys
        import io
        from comet.__main__ import main
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));listener.listen()
            port=listener.getsockname()[1]
            with patch.object(sys,"argv",["comet","web","--port",str(port)]),patch("comet.__main__.Store",return_value=self.store),patch("comet.__main__.Cursor") as cursor,patch.object(sys,"stderr",io.StringIO()):
                with self.assertRaises(SystemExit):main()
                cursor.assert_not_called()

    def test_health_runtime_contract_is_loaded_version_and_not_session_version(self):
        from comet.web import RUNTIME
        self.assertEqual(RUNTIME["skill_version"],VERSION)
        self.assertEqual(len(RUNTIME["runtime_id"]),16)
