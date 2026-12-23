"""Offline accounting, call ceilings and report quality using synthetic data."""
import json
import threading
import unittest
from unittest.mock import patch

import test_core as core
import test_budget as budget
from workflow_fixture import WorkflowFake
from comet.cursor import RunWatch
from comet.pricing import call_cost
from comet.report import render
from comet.source import Sources
from comet.skills import prompt
from comet.state import Store
from comet.web import App,save_triage


class ReviewMetricsTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    mapped=budget.BudgetEngineTests.mapped
    resume_and_run=budget.BudgetEngineTests.resume_and_run

    def test_prompt_omits_host_metadata_and_keeps_evidence(self):
        sid=self.session()["id"]
        paths=self.store.paths(sid)
        context={"paths":paths,"source_packet":[{"file":"service.py","text":"fixture"}]}
        body=json.loads(prompt("trace",context).split("\nCONTEXT DATA:\n",1)[1])
        self.assertEqual(body["paths"],{"scan_root":paths["scan_root"]})
        self.assertEqual(body["source_packet"],context["source_packet"])
        self.assertIn("state_database",paths)

    def test_parallel_limit_survives_restart(self):
        model=budget.ScreenFake()
        sid,_=self.mapped(model,depth_policy="exhaustive",max_calls=3)
        self.resume_and_run(sid)
        self.assertEqual(self.store.session(sid)["status"],"paused")
        self.assertEqual(model.calls,3)
        original=self.store.actions(sid)
        self.assertTrue(all(a["state"]=="committed" for a in original))
        self.store.close()
        self.store=Store(self.store.root)
        self.engine=core.Engine(self.store,model)
        self.resume_and_run(sid)
        self.assertEqual(model.calls,3)
        self.resume_and_run(sid,max_calls=5)
        self.assertEqual(model.calls,5)
        self.assertEqual(self.store.actions(sid)[:3],original)

    def test_zero_limit_and_invalid_limits(self):
        for value in (-1,True,1.2,"3"):
            with self.assertRaises(ValueError):self.session(max_calls=value)
        sid=self.session(WorkflowFake(),max_calls=0)["id"]
        self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"paused")
        self.assertFalse(self.store.actions(sid))
        self.assertEqual(self.transport.calls,0)
        self.resume_and_run(sid,max_calls=100)
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def test_pause_joins_periodic_writers_before_final_render(self):
        sid=self.session(max_calls=0)["id"]
        writers=[]
        def periodic(sid,signal,finished):
            writers.append(threading.current_thread())
            finished.wait(10)
            # Simulate a write still in progress when shutdown signals arrive.
            threading.Event().wait(0.05)
        def final_render(sid):
            self.assertEqual(len(writers),2)
            self.assertFalse(any(t.is_alive() for t in writers))
        with patch.object(self.engine,"refresher",periodic),patch.object(self.engine,"heartbeat",periodic), \
             patch.object(self.engine,"update",final_render):
            self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"paused")

    def test_received_response_at_limit_keeps_price_without_rebuilding_prompt(self):
        model=core.Fake([{"action":"read","file":"service.py","start":1,"end":2}])
        sid=self.session(model,max_calls=1)["id"]
        source=Sources(self.repo,self.root/"snap");source.inventory()
        tid=self.store.task(sid,"trace",{"files":["service.py"],"turn":0})
        def step():self.engine.step(sid,self.store.get_task(sid,tid),source,threading.Event())
        with patch.object(self.store,"commit",side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):step()
        before=self.store.actions(sid)[0]
        with patch.object(self.store,"response",side_effect=AssertionError("duplicate write")), \
             patch.object(self.engine,"build_request",side_effect=AssertionError("rebuilt prompt")):
            step()
        self.assertEqual(self.store.actions(sid)[0],{**before,"state":"committed"})
        self.assertEqual(model.calls,1)

    def test_legacy_batch_and_missing_usage_do_not_poison_counters(self):
        sid=self.session()["id"]
        tid=self.store.task(sid,"trace",{})
        for i,payload in enumerate([{"batched":True},{"usage":{}},{"usage":{"input_tokens":1,"output_tokens":2}}]):
            a=self.store.prepare(sid,tid,{"prompt":str(i)})
            self.store.response(a["id"],{"text":"{}"}|payload,0.25 if i==2 else 0)
        self.store.prepare(sid,tid,{"prompt":"never sent"})
        with self.store.db(sid) as db:db.execute("UPDATE action_usage SET counts='null'")
        fresh=Store(self.store.root)
        for m in (fresh.usage(sid),fresh.efficiency(sid)):
            self.assertEqual((m["calls"],m["local_replays"],m["priced_calls"],m["cost_usd"]),(2,1,1,0.25))
            self.assertFalse(m["cost_complete"])
        self.assertEqual(fresh.usage(sid)["missing_usage_calls"],1)
        self.assertEqual(fresh.efficiency(sid)["prompt_characters"],2)

    def test_stream_counters_and_list_price(self):
        watch=RunWatch()
        for u in ({"inputTokens":100,"outputTokens":10},{"input_tokens":50,"output_tokens":3}):
            watch.see({"type":"usage","usage":u})
        self.assertEqual(watch.usage(),{"inputTokens":150,"outputTokens":13})
        watch.see({"type":"usage","usage":{"inputTokens":2}})
        for u in (None,{},watch.usage(),{"inputTokens":-2,"outputTokens":1},{"inputTokens":0.5,"outputTokens":1}):
            self.assertIsNone(call_cost("composer-2.5",[],u))

    def test_interrupted_screen_and_correction_count_separately(self):
        sid=self.session()["id"]
        tid=self.store.task(sid,"screen",{})
        for i in range(2):
            a=self.store.prepare(sid,tid,{"prompt":"abc","turn":i})
            self.store.response(a["id"],{"text":"" if i==0 else '```json\n{"action":"done"}\n```',
                "transient":i==0,"usage":{"inputTokens":1,"outputTokens":2}},0.1)
            self.store.commit(a["id"],tid,{},done=i==1)
        m=self.store.efficiency(sid)
        self.assertEqual(m["malformed_responses"],0)
        self.assertEqual(m["by_stage"]["screen"]["interrupted_cost_usd"],0.1)
        self.assertEqual(m["by_stage"]["screen"]["interrupted_prompt_characters"],3)
        self.assertEqual(render(self.store,sid)["coverage"]["research_budget"]["screen_calls"],2)

    def test_priority_review_cost_and_policy_consistent_in_all_exports(self):
        sid=self.session()["id"]
        self.store.patch(sid,status="completed")
        base={"session":sid,"reportable":True,"status":"source_proven","severity":"high","likelihood":"realistic"}
        for key,overrides in (("conditional",{"severity":"critical","likelihood":"conditional"}),
                              ("urgent",{}),("second",{}),("unlikely",{"likelihood":"unlikely"}),
                              ("held",{"out_of_policy":"out"}),("pending",{"status":"candidate"})):
            self.store.save_finding(base|{"title":key,"id":key}|overrides)
        tid=self.store.task(sid,"validate",{})
        a=self.store.prepare(sid,tid,{"prompt":"test"})
        self.store.response(a["id"],{"text":"{}","usage":{"inputTokens":1,"outputTokens":2}},0.25)
        self.store.commit(a["id"],tid,{},done=True)
        save_triage(self.store,sid,{"finding_id":"urgent","status":"valid","comment":"private note"})
        self.assertIsNone(render(self.store,sid)["coverage"]["review"]["scan_usd_per_valid_priority"])
        save_triage(self.store,sid,{"finding_id":"second","status":"low_severity"})
        result=render(self.store,sid)
        review=result["coverage"]["review"]
        self.assertEqual((review["verified"],review["priority"],review["scan_usd_per_valid_priority"]),(3,2,0.25))
        self.assertEqual(review["priority_reviews"]["low_severity"],1)
        rows=App(self.store,self.engine,self.transport).findings(sid,result)
        self.assertEqual([r["id"] for r in rows["findings"]],["urgent","second","conditional","pending"])
        root=self.store.session_dir(sid)
        sarif=json.loads((root/"report.sarif").read_text(encoding="utf-8"))
        self.assertEqual(len(sarif["runs"][0]["results"]),3)
        self.assertNotIn("private note",(root/"report.md").read_text(encoding="utf-8"))
        self.assertEqual(len(json.loads((root/"findings.json").read_text(encoding="utf-8"))),6)
