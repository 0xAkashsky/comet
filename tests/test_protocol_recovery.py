import copy
import json
import threading
import unittest
import test_core as core
import test_efficiency as efficiency
from test_core import Fake
from workflow_fixture import record,CANDIDATE,WorkflowFake,TRACE
from comet.skills import parse_response,normalize_record,validate_record,supplied_citations,prompt
from comet.recovery import recover_assessment


class ProtocolRecoveryTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source

    def test_recorded_uppercase_gap_and_claim_status_are_safe_normalizations(self):
        gap={"kind":"RECON","key":"history","summary":"Unavailable history","evidence":[],"data":{"status":"GAP"}}
        r=normalize_record(gap);validate_record(r,[],[])
        self.assertEqual(r["data"]["status"],"gap");self.assertEqual(gap["data"]["status"],"GAP")
        path=record("PATH","1");path["data"]["status"]="CONFIRMED"
        r=normalize_record(path);validate_record(r,TRACE,[])
        self.assertEqual(r["data"]["status"],"claimed")
        forged=record("TH","1");forged["data"].update(method="host_test",yield_=10,test_record_ids=["invented"]);forged["data"]["yield"]=10
        with self.assertRaises(ValueError):validate_record(normalize_record(forged),TRACE,[])

    def test_actual_partial_bedrock_shape_does_not_invent_missing_evidence(self):
        r={"kind":"BEDROCK","key":"contract","summary":"Recorded shape","data":{"belief":"tenant scoped","counterexample":"foreign id","status":"OPEN"},"evidence":TRACE}
        normalized=normalize_record(r)
        self.assertEqual(normalized["data"]["assumption"],"tenant scoped")
        self.assertNotIn("fix",normalized["data"])
        with self.assertRaisesRegex(ValueError,"Incomplete bedrock"):validate_record(normalized,TRACE,[])

    def test_parser_recovers_wrapped_and_record_plus_done_but_rejects_ambiguous_actions(self):
        done={"action":"done","findings":[CANDIDATE]}
        self.assertEqual(parse_response("Analysis complete.\n"+json.dumps(done)),done)
        merged=parse_response(json.dumps({"action":"record","records":[record("PATH","1")]})+"\n"+json.dumps(done))
        self.assertEqual(len(merged["records"]),1)
        # Independent read-only lookups all run (up to 4); anything else keeps only the model's final action.
        both=parse_response('{"action":"read","file":"one"}\n</think>\n{"action":"search","pattern":"two"}')
        self.assertEqual(both["action"],"lookups");self.assertEqual([x["action"] for x in both["items"]],["read","search"])
        many=parse_response("\n".join(json.dumps({"action":"read","file":str(i)}) for i in range(6)))
        self.assertEqual(len(many["items"]),4);self.assertIn("_host_note",many)
        final=parse_response('{"action":"read","file":"one"}\n</think>\n{"action":"done","summary":"two"}')
        self.assertEqual(final["action"],"done");self.assertIn("_host_note",final)
        self.assertEqual(parse_response("I cannot assist with a live target. "+json.dumps(done))["action"],"blocked")

    def test_adjacent_supplied_windows_allow_contiguous_citation_but_not_holes(self):
        s=self.session();source=self.source(s["id"])
        windows=[{"file":"service.py","start":1,"end":1},{"file":"service.py","start":2,"end":2}]
        self.assertEqual(len(supplied_citations(source,TRACE,windows)),1)
        self.assertFalse(supplied_citations(source,TRACE,windows[:1]))

    def test_candidate_survives_partial_record_rejection_without_becoming_reportable(self):
        paths=[record("PATH",str(i)) for i in range(1,4)];paths[-1]["data"]["status"]="CONFIRMED"
        bedrock={"kind":"BEDROCK","key":"contract","summary":"Recorded incomplete bedrock","evidence":TRACE,"data":{"belief":"owner scoped","counterexample":"foreign id","status":"OPEN"}}
        s=self.session(Fake([{"action":"done","records":paths+[bedrock],"findings":[CANDIDATE],"disposition":"candidate"}]))
        source=self.source(s["id"]);self.store.task(s["id"],"investigate",{"files":["service.py"]})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        findings=self.store.records("findings",s["id"])
        self.assertEqual(len(findings),1);self.assertFalse(findings[0]["reportable"])
        self.assertEqual(findings[0]["status"],"candidate")
        self.assertEqual(len(self.store.workflow(s["id"])),3)
        task=self.store.tasks(s["id"])[0]
        self.assertEqual(task["state"],"pending")
        feedback=task["data"]["observations"][-1]
        self.assertIn("host_feedback",feedback)
        rejected=feedback["rejected_records"][0]
        self.assertEqual((rejected["kind"],rejected["key"]),("BEDROCK","contract"))
        for field in ("enforcer","path","blast","fix","test_plan"):self.assertIn(field,rejected["reason"])
        self.assertEqual(feedback["required_data_fields"]["BEDROCK"],["assumption","enforcer","counterexample","path","blast","fix","test_plan"])

    def test_unusable_answers_set_aside_one_task_without_halting_the_scan(self):
        from comet.engine import CONTRACT_FEEDBACK_LIMIT
        # Every answer is unusable: each mapping phase sets its task aside and the scan still moves on. A file whose
        # triage packet was set aside is not dropped: it becomes a whole-file tracing duty.
        model=Fake(["not a JSON response"]*(3*CONTRACT_FEEDBACK_LIMIT));s=self.session(model)
        self.engine.run(s["id"],threading.Event())
        self.assertEqual(model.calls,3*CONTRACT_FEEDBACK_LIMIT)
        session=self.store.session(s["id"])
        self.assertEqual(session["status"],"completed_with_warnings")
        mapping=[t for t in self.store.tasks(s["id"]) if t["stage"] in ("survey","outline","trace")]
        self.assertEqual([(t["stage"],t["state"]) for t in mapping],[("survey","blocked"),("outline","blocked"),("trace","blocked")])
        self.assertEqual(mapping[2]["data"]["obligations"][0]["kind"],"file")
        for t in mapping:self.assertTrue(all("host_feedback" in o for o in t["data"]["observations"][-CONTRACT_FEEDBACK_LIMIT:]))
        ledger=json.loads((self.store.session_dir(s["id"])/"mapping-coverage.json").read_text())
        self.assertEqual(len(ledger["summary"]["unresolved_tasks"]),3)
        # Closure is settled by the host preflight (blocked research => OPEN), without another model call.
        self.assertTrue(any(t["stage"]=="closure" and t["data"].get("host_preflight") for t in self.store.tasks(s["id"])))
        self.assertTrue(any("set aside" in line for line in self.store.log_tail(s["id"])))

    def test_offline_recovery_is_idempotent_and_keeps_original_actions_and_proof(self):
        s=self.session();sid=s["id"];source=self.source(sid)
        tid=self.store.task(sid,"investigate",{"files":["service.py"]})
        context={"stage":"investigate","task":{"files":["service.py"]},"scope":{"source_digest":self.store.session(sid)["source_digest"]},"source_packet":[source.read("service.py",1,2)]}
        a=self.store.prepare(sid,tid,{"stage":"investigate","prompt":prompt("investigate",context)})
        self.store.response(a["id"],{"text":json.dumps({"action":"done","findings":[CANDIDATE],"records":[{"kind":"BEDROCK","key":"contract","summary":"incomplete","data":{"belief":"owner scoped"},"evidence":TRACE}]})})
        self.store.commit(a["id"],tid,{"files":["service.py"]},task_state="blocked")
        before=self.store.actions(sid)
        self.assertEqual(recover_assessment(self.store,sid,apply=True)["new_candidate_leads"],1)
        self.assertEqual(recover_assessment(self.store,sid,apply=True)["new_candidate_leads"],0)
        self.assertEqual(self.store.actions(sid),before)
        self.assertFalse(self.store.workflow(sid));self.assertFalse(self.store.records("findings",sid)[0]["reportable"])
        self.assertEqual(self.transport.calls,0)
