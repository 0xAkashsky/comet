"""Regression tests for the 2026-12-07 casa scan: one malformed record per answer used to discard the
whole answer and block every task, so ~12 source-backed vulnerabilities never reached the report.
Shapes below are taken from those real composer-2.5 answers. Offline only; no model calls."""
import json
import threading
import unittest
from unittest.mock import patch
import test_core as core
from test_core import Fake
import test_efficiency as efficiency
from workflow_fixture import record,CANDIDATE,TRACE
from comet.engine import CONTRACT_FEEDBACK_LIMIT
from comet.skills import normalize_record,validate_record,missing


def bedrock_as_model_wrote_it():
    # Real answer used belief/server_enforcer/server_trace spellings and omitted blast/fix/test_plan.
    return {"kind":"BEDROCK","key":"contract","summary":"Defender belief vs counterexample","evidence":TRACE,
        "data":{"status":"OPEN","defender_belief":"lookup is tenant scoped","counterexample":"foreign id",
                "server_enforcer":"none on route","server_trace":"service.py:1 -> service.py:2"}}


class ContractFeedbackTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source

    def investigate(self,replies,data=None):
        s=self.session(Fake(replies));source=self.source(s["id"])
        self.store.task(s["id"],"investigate",{"name":"login","files":["service.py"],"turn":0,"observations":[],**(data or {})})
        return s,source

    def step(self,s,source):
        task=next(t for t in self.store.tasks(s["id"]) if t["stage"]=="investigate")
        self.engine.step(s["id"],task,source,threading.Event())
        return next(t for t in self.store.tasks(s["id"]) if t["stage"]=="investigate")

    def test_observed_field_spellings_normalize_and_errors_name_missing_fields(self):
        r=normalize_record(bedrock_as_model_wrote_it())
        self.assertEqual(r["data"]["enforcer"],"none on route")
        self.assertEqual(r["data"]["path"],"service.py:1 -> service.py:2")
        with self.assertRaises(ValueError) as error:validate_record(r,TRACE,[])
        self.assertIn("['blast', 'fix', 'test_plan']",str(error.exception))
        path={"kind":"PATH","key":"1","summary":"Obvious path. Falsifier: handler checks owner","evidence":TRACE,"data":{"status":"OPEN"}}
        with self.assertRaisesRegex(ValueError,"hypothesis.*falsifier"):validate_record(normalize_record(path),TRACE,[])

    def test_feedback_turn_lets_the_model_repair_and_the_thread_advances(self):
        paths=[record("PATH",str(i)) for i in range(1,4)]
        first={"action":"done","disposition":"candidate","reason":"tenant lookup","evidence":TRACE,
               "records":paths+[bedrock_as_model_wrote_it()],"findings":[CANDIDATE]}
        second={"action":"done","disposition":"candidate","reason":"tenant lookup","evidence":TRACE,
                "records":[record("BEDROCK","contract")],"findings":[CANDIDATE]}
        s,source=self.investigate([first,second])
        task=self.step(s,source)
        self.assertEqual(task["state"],"pending")
        self.assertEqual(len(self.store.records("findings",s["id"])),1,"lead saved before repair")
        self.assertEqual(len(self.store.workflow(s["id"])),3,"valid PATH records kept")
        task=self.step(s,source)
        self.assertEqual(task["state"],"done")
        self.assertEqual(task["data"]["consecutive_schema_errors"],0)
        self.assertTrue(any(t["stage"]=="tryharder" for t in self.store.tasks(s["id"])))
        self.assertEqual(self.transport.calls,2)

    def test_rejected_record_never_discards_valid_records_or_the_read(self):
        bad={"kind":"PATH","key":"2","summary":"no data","evidence":TRACE,"data":{"status":"OPEN"}}
        s,source=self.investigate([{"action":"read","file":"service.py","start":1,"end":2,"records":[record("PATH","1"),bad]}])
        task=self.step(s,source)
        self.assertEqual(task["state"],"pending")
        self.assertEqual(task["data"]["consecutive_schema_errors"],0,"a read that executed is progress")
        self.assertEqual([r["key"] for r in self.store.workflow(s["id"])],["1"])
        feedback=next(o for o in task["data"]["observations"] if "host_feedback" in o)
        self.assertEqual(feedback["rejected_records"][0]["key"],"2")
        self.assertTrue(any(o.get("file")=="service.py" and o.get("text") for o in task["data"]["observations"]))

    def test_batch_read_skips_unknown_files_instead_of_failing(self):
        s,source=self.investigate([{"action":"read_batch","reads":[{"file":"service.py","start":1,"end":2},{"file":"Dockerfile","start":1,"end":120}]}])
        task=self.step(s,source)
        self.assertEqual(task["state"],"pending");self.assertEqual(task["data"]["consecutive_schema_errors"],0)
        batch=next(o for o in task["data"]["observations"] if "excerpts" in o)
        self.assertEqual([e["file"] for e in batch["excerpts"]],["service.py"])
        self.assertTrue(any("skipped_reads" in n for o in task["data"]["observations"] for n in o.get("notes",[]) if isinstance(n,dict)))

    def test_draft_then_final_action_executes_only_the_final_action(self):
        s,source=self.investigate([])
        text='{"action":"read_batch","reads":[{"file":"nope","start":1,"end":5}]}\n</think>\n{"action":"read","file":"service.py","start":1,"end":2}'
        self.transport.run=lambda *a:{"text":text,"usage":{}}
        task=self.step(s,source)
        self.assertEqual(task["state"],"pending");self.assertEqual(task["data"]["consecutive_schema_errors"],0)
        self.assertTrue(any(o.get("file")=="service.py" for o in task["data"]["observations"]))

    def test_search_hits_are_citable_but_never_mapping_coverage(self):
        s,source=self.investigate([{"action":"search","pattern":"docs[id]"}])
        self.step(s,source)
        hits=[e for e in self.store.records("evidence",s["id"]) if e.get("kind")=="search"]
        self.assertEqual([(h["file"],h["start"],h["end"]) for h in hits],[("service.py",2,2)])
        from comet.source import uncovered
        windows=[{"file":"service.py","start":1,"end":2}]
        self.assertEqual(uncovered(windows,[e for e in hits if e.get("kind")!="search"]),windows)

    def test_uncited_coverage_note_is_saved_as_gap_not_rejected(self):
        rows=[record("TM","INV:tenant-scope"),record("TM","INV:auth"),record("PATH","1")]
        rows[0]={**rows[0],"evidence":[],"data":{"status":"observed"}}
        s=self.session(Fake([{"action":"record","records":rows}]));source=self.source(s["id"])
        self.store.task(s["id"],"investigate",{"name":"m","files":["service.py"],"turn":0,"observations":[]})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        saved={(r["kind"],r["key"]):r for r in self.store.workflow(s["id"])}
        self.assertEqual(len(saved),len(rows))
        first=saved[(rows[0]["kind"],rows[0]["key"])]
        self.assertEqual(first["data"]["status"],"gap");self.assertEqual(first["data"]["model_status"],"observed")
        self.assertEqual(first["evidence"],[])

    def test_same_task_revision_of_its_own_slot_supersedes_instead_of_failing(self):
        revised=record("PATH","1");revised["summary"]="Revised path after reading the guard"
        s,source=self.investigate([{"action":"record","records":[record("PATH","1")]},{"action":"record","records":[revised]}])
        self.step(s,source);task=self.step(s,source)
        rows=self.store.workflow(s["id"])
        self.assertEqual(len(rows),2);self.assertEqual(rows[1]["data"]["supersedes"],rows[0]["id"])
        self.assertEqual(task["data"]["consecutive_schema_errors"],0)

    def test_unusable_finding_gets_one_repair_turn_before_done_is_accepted(self):
        rows=[record("PATH",str(i)) for i in range(1,4)]+[record("BEDROCK","contract")]
        untraced={**CANDIDATE,"title":"SSRF","trace":[{"file":"service.py","start":40,"end":41}]}
        done={"action":"done","disposition":"candidate","reason":"r","evidence":TRACE,"records":rows,"findings":[untraced]}
        fixed={"action":"done","disposition":"candidate","reason":"r","evidence":TRACE,"findings":[CANDIDATE]}
        s,source=self.investigate([done,fixed])
        task=self.step(s,source)
        self.assertEqual(task["state"],"pending")
        self.assertEqual(task["data"]["observations"][-1]["rejected_findings"][0]["title"],"SSRF")
        task=self.step(s,source)
        self.assertEqual(task["state"],"done")
        self.assertEqual(len(self.store.records("findings",s["id"])),1)

    def test_one_failing_task_does_not_stop_independent_tasks(self):
        s,source=self.investigate(["garbage"]*CONTRACT_FEEDBACK_LIMIT)
        for _ in range(CONTRACT_FEEDBACK_LIMIT):task=self.step(s,source)
        self.assertEqual(task["state"],"blocked")
        self.assertEqual(task["data"]["disposition"],"unresolved")
        self.assertNotIn(s["id"],self.engine.contract_errors)
        self.assertNotEqual(self.store.session(s["id"])["status"],"pausing")

    def test_resume_reopens_tasks_blocked_by_older_builds_but_not_their_closure(self):
        s=self.session();sid=s["id"]
        old={"name":"login","turn":6,"consecutive_schema_errors":3,"disposition":"unresolved","reason":"Repeated schema errors"}
        inv=self.store.task(sid,"investigate",dict(old));self.store.set_task(inv,"blocked",dict(old))
        clo=self.store.task(sid,"closure",dict(old,name="Final"));self.store.set_task(clo,"blocked",dict(old,name="Final"))
        self.store.patch(sid,status="completed_with_warnings")
        with patch.object(self.engine,"start") as start:self.engine.resume(sid)
        start.assert_called_once()
        states={t["stage"]:t for t in self.store.tasks(sid)}
        self.assertEqual(states["investigate"]["state"],"pending")
        self.assertEqual(states["investigate"]["data"]["turn"],6,"completed turns are preserved")
        self.assertEqual(states["closure"]["state"],"blocked")

    def test_server_refuses_new_scans_when_its_loaded_code_is_stale(self):
        from comet import web
        self.assertFalse(web.code_changed())
        with patch.object(web,"code_fingerprint",return_value="0"*16):
            self.assertTrue(web.code_changed())
            with self.assertRaisesRegex(ValueError,"Restart the server"):web.require_current_code()


if __name__=="__main__":
    unittest.main()
