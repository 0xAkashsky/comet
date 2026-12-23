import json
import threading
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import test_core as core
import test_efficiency as efficiency
from test_core import Fake
from workflow_fixture import MAPPING,WorkflowFake,record,TRACE,CANDIDATE
from comet.source import Sources,uncovered
from comet.state import atomic
from comet.sandbox import propose_test


class ProcessingTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source

    def test_outline_triage_gives_every_file_one_verdict_duty_in_bounded_packets(self):
        for i in range(12):(self.repo/f"file{i}.py").write_text("x = 1\n"*300)
        (self.repo/"big.py").write_text("".join(f"def handler_{i}(request):\n    return run(request.args)\n" for i in range(2000)))
        source=Sources(self.repo,self.root/"snapshot");source.inventory()
        from comet.mapping import outline_batches,OUTLINE_BATCH_CHARS
        batches=outline_batches(source,list(source.index),[],{})
        listed=[f for b in batches for f in b["files"]]
        self.assertEqual(sorted(listed),sorted(source.index))
        # Small files are supplied whole; large ones as an outline of declarations and calls.
        self.assertIn("big.py",[f for b in batches for f in b["outline_files"]])
        self.assertTrue(all(sum(source.outline_cost(f,2500)[1] for f in b["files"])<=OUTLINE_BATCH_CHARS for b in batches if len(b["files"])>1))
        self.assertLess(len(batches),len(source.index))

    def test_trace_windows_cover_every_line_of_huge_files_and_huge_lines(self):
        (self.repo/"large.py").write_text(("x"*1000+"\n")*170+"y"*90000+"\n"+"z = 1\n")
        source=Sources(self.repo,self.root/"snapshot");source.inventory()
        from comet.mapping import plan_traces
        units=plan_traces(source,["large.py"],[],[{"file":"large.py","kind":"file","why":"test"}],[],1)
        windows=[w for u in units for w in u["source_ranges"]]
        self.assertGreater(len(windows),1)
        self.assertFalse(uncovered([{"file":"large.py","start":1,"end":172}],windows))
        self.assertTrue(any(w["start"]<=171<=w["end"] for w in windows))

    def test_cached_source_remains_pinned_after_target_changes(self):
        source=Sources(self.repo,self.root/"snapshot");source.inventory()
        text=source.text("service.py")
        (self.repo/"service.py").write_text("changed target")
        self.assertEqual(source.text("service.py"),text)
        self.assertIn("service.py",source.changed())

    def test_investigation_waits_until_mapping_has_merged_every_entrypoint(self):
        (self.repo/"slow.py").write_text("x = 1\n")
        investigated=threading.Event()
        class Pipeline(WorkflowFake):
            def run(self,request,action,store,sid,stop):
                c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
                # Investigations start only after mapping: every entrypoint reaching a sink site is in ONE lead by then.
                if c["stage"]=="investigate":
                    assert not [t for t in store.tasks(sid) if t["stage"] in MAPPING and t["state"]=="pending"],"Investigation overlapped mapping"
                    investigated.set()
                result=super().run(request,action,store,sid,stop)
                obj=json.loads(result["text"])
                for r in obj.get("records",[]):
                    r["evidence"]=[{"file":c["task"]["files"][0],"start":1,"end":1}]
                if c["stage"]=="trace" and "service.py" in c["task"]["files"]:
                    obj["boundaries"]=[{"name":"lookup","actor":"user","boundary":"tenant","question":"Check isolation","files":["service.py"],
                        "entrypoints":["service.py:1"],"exposure":"tenant_user","impact_rung":4,"evidence":TRACE}]
                result["text"]=json.dumps(obj);return result
        s=self.session(Pipeline());self.engine.run(s["id"],threading.Event())
        self.assertTrue(investigated.is_set());self.assertEqual(self.store.session(s["id"])["status"],"completed")

    def test_graceful_pause_keeps_answers_and_resume_does_not_repeat_mapping(self):
        entered=threading.Event();release=threading.Event()
        class Waiting(WorkflowFake):
            def run(self,*args):entered.set();assert release.wait(15);return super().run(*args)
        model=Waiting();s=self.session(model);sid=s["id"]
        self.engine.start(sid);self.assertTrue(entered.wait(10))
        with patch.object(model,"cancel",wraps=model.cancel) as cancel:
            self.assertEqual(self.engine.pause(sid),{"draining":True})
            release.set();self.engine.threads[sid].join(20);cancel.assert_not_called()
        self.assertFalse(self.engine.threads[sid].is_alive())
        self.assertEqual(self.store.session(sid)["status"],"paused")
        original=self.store.actions(sid)
        self.assertTrue(original);self.assertTrue(all(a["state"]=="committed" for a in original))
        self.engine.resume(sid);self.engine.threads[sid].join(30)
        self.assertEqual(self.store.session(sid)["status"],"completed")
        current={a["id"]:a for a in self.store.actions(sid)}
        for a in original:self.assertEqual(current[a["id"]]["response"],a["response"])

    def test_inflight_usage_is_not_misreported_as_missing_completed_usage(self):
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"files":["service.py"]})
        a=self.store.prepare(sid,tid,{"prompt":"fixture"});self.store.remote(a["id"],{"phase":"sending"})
        usage=self.store.usage(sid)
        self.assertEqual(usage["in_flight_calls"],1);self.assertEqual(usage["missing_usage_calls"],0)
        self.store.response(a["id"],{"text":"{}"})
        usage=self.store.usage(sid)
        self.assertEqual(usage["in_flight_calls"],0);self.assertEqual(usage["missing_usage_calls"],1)

    def test_node_regression_is_saved_as_unavailable_without_docker_attempts(self):
        (self.repo/"app.js").write_text("app.get('/x', handler);\n")
        s=self.session();sid=s["id"];self.source(sid)
        finding={**CANDIDATE,"id":"node","file":"app.js","session":sid}
        self.store.save_finding(finding)
        with patch("comet.sandbox.subprocess.run") as docker:
            result=propose_test(self.store,sid,{"finding_id":"node","runtime":"node","test_source":"assert.equal(denied, true)",
                "assertion":"foreign tenant denied","fixed_files":{"app.js":"fixed()"}},"nodeplan",execute_image="python@sha256:"+"a"*64)
            docker.assert_not_called()
        self.assertEqual(result["state"],"unavailable")
        self.assertTrue((self.store.output_dir(sid,"test-plans")/"nodeplan.json").exists())

    def test_explicit_retry_covers_all_incomplete_tasks_and_preserves_completed_work(self):
        s=self.session();sid=s["id"];cancelled=[]
        self.transport.client=SimpleNamespace(get_run=lambda rid:SimpleNamespace(cancel=lambda:cancelled.append(rid)))
        incomplete=[]
        for i in range(3):
            tid=self.store.task(sid,"trace",{"files":["service.py"],"turn":i},key=i+1)
            a=self.store.prepare(sid,tid,{"prompt":"fixture"+str(i)})
            self.store.remote(a["id"],{"run_id":"run"+str(i)});incomplete.append(a)
        unsent=self.store.task(sid,"trace",{"files":["service.py"]},key="unsent")
        self.store.prepare(sid,unsent,{"prompt":"never dispatched"})
        done=self.store.task(sid,"trace",{"files":["service.py"]},key="done")
        a=self.store.prepare(sid,done,{"prompt":"saved"});self.store.response(a["id"],{"text":"{}"})
        self.store.commit(a["id"],done,{},done=True)
        saved=next(x for x in self.store.actions(sid) if x["id"]==a["id"])
        self.engine.retry_incomplete(sid)
        self.assertEqual(len(cancelled),3)
        self.assertTrue(all(t["data"].get("retry_generation")==1 for t in self.store.tasks(sid) if t["id"]!=done))
        self.assertEqual(next(x for x in self.store.actions(sid) if x["id"]==a["id"]),saved)
        self.assertEqual(self.store.usage(sid)["unresolved_prior_calls"],3)
        self.assertEqual(self.store.usage(sid)["calls"],4)
        self.assertFalse(self.store.waiting_calls(sid))

    def test_completed_mapping_and_actions_are_not_replanned_on_resume(self):
        (self.repo/"service.py").write_text("x=1\n"*504)
        model=WorkflowFake();s=self.session(model);sid=s["id"]
        self.engine.run(sid,threading.Event())
        mapping=sorted((t["stage"],t["id"]) for t in self.store.tasks(sid) if t["stage"] in ("survey","outline","trace","sweep","coverage"))
        self.assertTrue(mapping)
        self.engine.mappers.clear();self.store.patch(sid,mapping={})
        self.engine.run(sid,threading.Event())
        # Re-planning from scratch recreates exactly the same task identities; nothing is asked again.
        self.assertEqual(sorted((t["stage"],t["id"]) for t in self.store.tasks(sid) if t["stage"] in ("survey","outline","trace","sweep","coverage")),mapping)
        before=self.store.actions(sid);model.calls=0
        self.engine.run(sid,threading.Event())
        self.assertEqual(model.calls,0)
        self.assertEqual(self.store.actions(sid),before)

    def test_unmet_dependencies_are_reported_without_speculative_calls(self):
        model=WorkflowFake();s=self.session(model);sid=s["id"]
        self.store.task(sid,"investigate",{"name":"unready","files":["service.py"],"depends_on":["missing-parent"]})
        self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"reconciliation_required")
        self.assertFalse(any(json.loads(r["prompt"].split("\nCONTEXT DATA:\n",1)[1])["stage"]=="investigate" for r in model.requests))
