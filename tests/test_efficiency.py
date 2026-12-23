"""Efficiency changes must retain evidence, depth, review independence and recovery."""
import copy
import json
import threading
import unittest
from unittest.mock import patch
import test_core as core
from test_core import Fake
from workflow_fixture import DEEP,WorkflowFake,TRACE,CANDIDATE,record
from comet.state import atomic,digest
from comet.source import Sources
from comet.skills import (VERSION,MAX_RECORDS,MAX_RECORD_CHARS,bundle,prompt,done_schema,scope_notice,context_packet,
    inheritance,effective_records,closure_gaps,missing,queue_review,closure_preflight,hypothesis_signature,
    invalidated_records,invalidation_scope,research_ready)


class PromptEfficiencyTests(unittest.TestCase):
    def test_only_current_final_schema_and_one_copy_of_identical_skill_are_sent(self):
        p=prompt("trace",{})
        self.assertIn(done_schema("trace"),p)
        self.assertNotIn(done_schema("survey"),p)
        self.assertNotIn(done_schema("validate"),p)
        self.assertEqual(p.count(scope_notice({})),1)
        observer=bundle()["Observer"]
        p=prompt("observer",{})
        self.assertEqual(p.count(observer),1)
        self.assertIn("--- Observer/SKILL.md ---",p);self.assertIn("--- IamChampion/SKILL.md ---",p)
        self.assertNotIn("--- TryHarder/SKILL.md ---",p)
        self.assertLess(p.index("Authorization/SKILL.md"),p.index("STAGE CONTRACT:"))

    def fixture(self):
        session={"source_digest":"src","options":{"skill_version":VERSION}}
        def row(kind,key,rid,file,dependencies=()):
            r=record(kind,key)
            return {**r,"id":rid,"task":"previous","thread":"T","stage":"tryharder",
                "evidence":[{"file":file,"start":1,"end":2}],"provenance":{
                    "source_digest":"src","skill_version":VERSION,"hypothesis_signature":"H","dependencies":list(dependencies)}}
        a=row("TM","INV:a","a","a.py");b=row("TM","INV:b","b","b.py")
        one=row("TH","1","one","a.py",["a"]);two=row("TH","2","two","b.py",["b"])
        workflow=[a,b,one,two]
        previous={"id":"previous","stage":"tryharder","state":"done","data":{"thread":"T","hypothesis_signature":"H"}}
        current={"id":"current","stage":"tryharder","state":"pending","data":{
            "thread":"T","hypothesis_signature":"H","correction_generation":1,"reuse_allowed":True,"invalidated_records":["a"]}}
        return session,workflow,previous,current

    def test_targeted_correction_reuses_only_unaffected_records(self):
        s,w,old,new=self.fixture();original=copy.deepcopy(w)
        new["data"].update(inheritance(new,[old,new],w,s))
        self.assertEqual(new["data"]["inherited_records"],["two"])
        self.assertEqual([r["id"] for r in effective_records(new,w,s)],["two"])
        self.assertEqual(w,original)
        self.assertIn("TH:1",closure_gaps("tryharder",effective_records(new,w,s)))

    def test_changed_source_hypothesis_dependency_or_new_fact_invalidates_reuse(self):
        s,w,old,new=self.fixture();new["data"].update(inheritance(new,[old,new],w,s))
        self.assertFalse(effective_records(new,w,{**s,"source_digest":"changed"}))
        changed=copy.deepcopy(new);changed["data"]["hypothesis_signature"]="different"
        self.assertFalse(effective_records(changed,w,s))
        fact=copy.deepcopy(w[1]);fact.update(id="b-new",data={"supersedes":"b"})
        self.assertFalse(effective_records(new,w+[fact],s))
        fact["data"]={};self.assertFalse(effective_records(new,w+[fact],s))
        new["data"]["reuse_allowed"]=False
        self.assertEqual(inheritance(new,[old,new],w,s),{})

    def test_dependency_invalidation_is_transitive(self):
        s,w,old,new=self.fixture();w[-1]["provenance"]["dependencies"].append("one")
        self.assertEqual(inheritance(new,[old,new],w,s)["inherited_records"],[])

    def test_host_invalidation_reopens_own_records_and_persists_after_resolution(self):
        s,w,old,new=self.fixture()
        seeds=invalidation_scope(w,"T",["a"])
        self.assertEqual(set(seeds),{"a","one"})
        marker={"id":"invalidate","task":"audit","thread":"T","kind":"OBS","key":"invalidation:audit",
            "data":{"host_invalidation":True,"status":"OPEN","invalidated_records":seeds}}
        self.assertEqual([r["id"] for r in effective_records(old,w+[marker],s)],["b","two"])
        resolved={**marker,"id":"resolved","data":marker["data"]|{"status":"resolved","supersedes":"invalidate"}}
        self.assertTrue({"a","one"}.issubset(invalidated_records(w+[marker,resolved])))
        self.assertEqual([r["id"] for r in effective_records(old,w+[marker,resolved],s)],["b","two"])
        forged={**resolved,"data":{"supersedes":"invalidate","status":"resolved"}}
        self.assertTrue({"a","one"}.issubset(invalidated_records(w+[marker,forged])))

    def test_closure_skip_is_limited_to_environment_only_and_never_goal(self):
        s={"options":{}};f={"id":"f","status":"path_traced"};plans=[{"finding_id":"f","state":"pending"}]
        result=closure_preflight(s,[],[f],[],plans)
        self.assertTrue(result["environment_only"]);self.assertEqual(result["verdict"],"OPEN")
        self.assertFalse(closure_preflight(s,[],[],[],[])["environment_only"])
        task={"stage":"escalate","state":"blocked","data":{}}
        self.assertFalse(closure_preflight(s,[task],[f],[],plans)["environment_only"])
        gap={"id":"gap","kind":"TM","data":{"status":"gap"}}
        self.assertFalse(closure_preflight(s,[],[f],[gap],plans)["environment_only"])
        self.assertFalse(closure_preflight({"options":{"test_image":"configured"}},[],[f],[],plans)["environment_only"])


class EfficiencyEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def source(self,sid,seed=True):
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        atomic(self.store.session_dir(sid)/"inventory.json",source.index)
        self.store.patch(sid,source_digest=digest(source.index))
        if seed:
            e=source.read("service.py",1,2);e.update(id="source",session=sid,kind="source")
            with self.store.db(sid) as db:db.execute("INSERT INTO evidence VALUES(?,?,?)",(e["id"],sid,json.dumps(e)))
        return source

    def test_packet_excludes_unrelated_and_superseded_records_but_keeps_source(self):
        s=self.session();source=self.source(s["id"])
        tid=self.store.task(s["id"],"investigate",{"thread":"T","files":["service.py"],"observations":[{"error":"recent"}]*6})
        task=self.store.tasks(s["id"])[0]
        def fact(rid,summary,thread,file):return {"id":rid,"kind":"TM","key":"INV","summary":summary,"thread":thread,"task":"task",
            "stage":"map","session":s["id"],"data":{},"evidence":[{"file":file,"start":1,"end":2}]}
        old=fact("old","superseded marker","T","service.py")
        current=fact("new","current fact","T","service.py");current["data"]["supersedes"]="old"
        other=fact("other","foreign unrelated marker","OTHER","other.py")
        c=context_packet("investigate",task,self.store.session(s["id"]),source,self.store.records("evidence",s["id"]),
            [old,current,other],self.store.tasks(s["id"]),[],[],[],self.store.paths(s["id"]))
        self.assertNotIn("foreign unrelated marker",json.dumps(c));self.assertNotIn("superseded marker",json.dumps(c))
        self.assertIn("current fact",json.dumps(c));self.assertIn("def read",c["source_packet"][0]["text"])
        self.assertNotIn("session",c["shared_ledger"][0])
        # Host bookkeeping is not sent to the model.
        for key in ("ledger_total","assessment_summary","thread_progress","source_hashes","missing_record_fields"):self.assertNotIn(key,c)

    def test_final_records_and_done_commit_in_one_call(self):
        records=[record(*slot.split(":",1)) for slot in missing("tryharder",[])]
        s=self.session(Fake([{"action":"done","records":records,"disposition":"completed","reason":"r","evidence":TRACE}]))
        source=self.source(s["id"]);self.store.task(s["id"],"tryharder",{"files":["service.py"],"turn":0})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.transport.calls,1);self.assertEqual(self.store.tasks(s["id"])[0]["state"],"done")
        self.assertEqual(len(self.store.workflow(s["id"])),18)

    def test_oversized_record_batches_keep_leading_records_and_report_overflow(self):
        records=[record(*slot.split(":",1)) for slot in missing("tryharder",[])]
        oversized=copy.deepcopy(records);oversized[0]["summary"]="x"*(MAX_RECORD_CHARS+10)
        done={"action":"done","disposition":"completed","reason":"r","evidence":TRACE}
        # 8x18 records exceed the per-response count: the leading records are applied, the rest are named back.
        s=self.session(Fake([{**done,"records":records*8},{"action":"record","records":oversized},{**done,"records":records}]))
        source=self.source(s["id"]);tid=self.store.task(s["id"],"tryharder",{"files":["service.py"],"turn":0})
        task=lambda:next(t for t in self.store.tasks(s["id"]) if t["id"]==tid)
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual(len(self.store.workflow(s["id"])),18)
        self.assertEqual(task()["state"],"pending")
        overflow=[n for o in task()["data"]["observations"] for n in o.get("notes",[]) if isinstance(n,dict) and "record_overflow" in n]
        self.assertEqual(len(overflow[0]["unapplied"]),8*18-MAX_RECORDS)
        # A single record larger than the response limit is rejected with the exact reason, nothing partial.
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual(len(self.store.workflow(s["id"])),18)
        self.assertIn("exceeds",task()["data"]["observations"][-1]["contract_error"])
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual(task()["state"],"done")

    def test_batch_reads_are_bounded_deduplicated_and_journaled(self):
        (self.repo/"big.py").write_text("x"*50000)
        reads=[{"file":"service.py","start":1,"end":2}]*2+[{"file":"big.py","start":1,"end":1}]
        s=self.session(Fake([{"action":"read_batch","reads":reads}]))
        source=self.source(s["id"],seed=False);self.store.task(s["id"],"trace",{"files":["service.py"],"turn":0})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        result=self.store.tasks(s["id"])[0]["data"]["observations"][-1]
        self.assertEqual(len(result["excerpts"]),1);self.assertEqual(len(result["deferred"]),1)
        self.assertTrue(result["truncated"]);self.assertEqual(len(self.store.records("evidence",s["id"])),1)

    def test_batch_reads_only_pinned_source_and_reports_unknown_windows(self):
        s=self.session(Fake([{"action":"read_batch","reads":[{"file":"service.py"},{"file":"unknown.py"}]}]))
        source=self.source(s["id"],seed=False);self.store.task(s["id"],"trace",{"files":["service.py"],"turn":0})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual({e["file"] for e in self.store.records("evidence",s["id"])},{"service.py"})
        notes=[n for o in self.store.tasks(s["id"])[0]["data"]["observations"] for n in o.get("notes",[]) if isinstance(n,dict)]
        self.assertEqual(notes[0]["skipped_reads"][0]["read"]["file"],"unknown.py")

    def test_broken_invariant_forces_bedrock_inside_a_larger_record_batch(self):
        lab=record("LAB","prediction");broken=record("CHECK","authz:1");broken["data"]["score"]="broken-inv"
        following=record("CHECK","authz:2");bedrock=record("BEDROCK","authz:1")
        s=self.session(Fake([{"action":"record","records":[lab,broken,following]},
            {"action":"record","records":[lab,broken,bedrock,following]}]))
        source=self.source(s["id"]);self.store.task(s["id"],"escalate",{"files":["service.py"],"turn":0})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        # The premature CHECK is rejected on its own; the lab and broken check are kept.
        self.assertEqual([r["key"] for r in self.store.workflow(s["id"])],["prediction","authz:1"])
        rejected=self.store.tasks(s["id"])[0]["data"]["quarantined_records"]
        self.assertEqual(rejected[0]["key"],"authz:2");self.assertIn("Bedrock required",rejected[0]["reason"])
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(len(self.store.workflow(s["id"])),4)

    def test_engine_correction_inherits_provenance_and_reopens_overlapping_checks(self):
        (self.repo/"other.py").write_text("def other():\n    return 1\n")
        s=self.session(Fake([{"action":"record","records":[record("TH","1")]}]));sid=s["id"]
        source=self.source(sid)
        e=source.read("other.py",1,2);e.update(id="other-source",session=sid,kind="source")
        with self.store.db(sid) as db:db.execute("INSERT INTO evidence VALUES(?,?,?)",(e["id"],sid,json.dumps(e)))
        root=self.store.task(sid,"investigate",{"name":"same hypothesis","files":["service.py","other.py"],"question":"same Q"})
        root_task=next(t for t in self.store.tasks(sid) if t["id"]==root)
        signature=hypothesis_signature(root_task,self.store.tasks(sid))
        d={"name":"same hypothesis","thread":root,"files":["service.py","other.py"],"hypothesis_signature":signature}
        previous=self.store.task(sid,"tryharder",d)
        rows=[]
        for i in range(1,19):
            r=record("TH",str(i));r["evidence"][0]["file"]="service.py" if i%2 else "other.py"
            rows.append({**r,"id":"old"+str(i),"task":previous,"thread":root,"stage":"tryharder","session":sid,
                "provenance":{"hypothesis_signature":signature,"source_digest":self.store.session(sid)["source_digest"],
                    "skill_version":VERSION,"dependencies":[]}})
        self.store.commit("seed",previous,d,done=True,workflow=rows)
        current=self.store.task(sid,"tryharder",{**d,"turn":0,"correction_generation":1,"reuse_allowed":True,
            "invalidated_records":["old1"]},key="correction")
        task=next(t for t in self.store.tasks(sid) if t["id"]==current)
        self.engine.step(sid,task,source,threading.Event())
        task=next(t for t in self.store.tasks(sid) if t["id"]==current)
        self.assertEqual(len(task["data"]["inherited_records"]),9)
        effective=effective_records(task,self.store.workflow(sid),self.store.session(sid))
        self.assertEqual(len(closure_gaps("tryharder",effective)),8)
        self.assertEqual(len(self.store.workflow(sid)),19)
        self.assertTrue(any(r["data"].get("supersedes")=="old1" for r in effective))

    def ready(self):
        s=self.session();source=self.source(s["id"]);sid=s["id"];thread="research-thread"
        for stage in ("investigate","tryharder","escalate","observer"):
            d={"thread":thread,"name":"fixture","files":["service.py"],"turn":0,"result":{"verdict":"OK"}}
            tid=self.store.task(sid,stage,d)
            rows=[{**record(*slot.split(":",1)),"id":stage+str(i),"session":sid,"thread":thread,"task":tid,"stage":stage}
                  for i,slot in enumerate(missing(stage,[]))]
            self.store.commit("seed",tid,d,done=True,workflow=rows)
        f={**CANDIDATE,"id":"candidate","session":sid,"thread":thread,"status":"candidate","reportable":False}
        with self.store.db(sid) as db:db.execute("INSERT INTO findings VALUES(?,?,?)",(f["id"],sid,json.dumps(f)))
        return s,source,f

    def test_review_queue_coalesces_same_evidence_and_supersedes_old_pending_version(self):
        s,source,f=self.ready();sid=s["id"]
        first=queue_review(self.store,sid,f)
        self.assertEqual(first,queue_review(self.store,sid,f))
        atomic(self.store.output_dir(sid,"tests")/"new.json",{"id":"new","finding_id":f["id"],"status":"completed"})
        second=queue_review(self.store,sid,f)
        self.assertNotEqual(first,second);self.assertEqual(second,queue_review(self.store,sid,f))
        rows=[t for t in self.store.tasks(sid) if t["stage"]=="validate"]
        self.assertEqual(sum(t["state"]=="pending" for t in rows),1)
        self.assertEqual(next(t for t in rows if t["id"]==first)["data"]["disposition"],"superseded")

    def test_changed_evidence_revokes_previous_reportability_until_fresh_review(self):
        s,source,f=self.ready();sid=s["id"]
        tid=queue_review(self.store,sid,f)
        self.store.set_task(tid,"done",next(t for t in self.store.tasks(sid) if t["id"]==tid)["data"])
        self.store.save_finding({**f,"reportable":True,"status":"reproduced"})
        atomic(self.store.output_dir(sid,"tests")/"new.json",{"id":"new","finding_id":f["id"],"status":"completed"})
        fresh=queue_review(self.store,sid,f)
        self.assertNotEqual(fresh,tid)
        finding=self.store.records("findings",sid)[0]
        self.assertFalse(finding["reportable"]);self.assertTrue(finding["review_stale"])
        self.assertEqual(finding["status"],"path_traced")

    def test_compact_candidate_retains_chain_and_related_claim_evidence(self):
        s,source,f=self.ready();sid=s["id"]
        proof={"kind":"chain","coupling":"same object crosses tenant boundary","rungs":[2,3],
            "combined_rung":5,"counter_held":True,"cwe":"CWE-863","related_claims":[{"title":"alternate caller"}]}
        f.update(proof);self.store.save_finding(f)
        tid=queue_review(self.store,sid,f);task=next(t for t in self.store.tasks(sid) if t["id"]==tid)
        c=context_packet("validate",task,self.store.session(sid),source,self.store.records("evidence",sid),
            self.store.workflow(sid),self.store.tasks(sid),[f],[],[],self.store.paths(sid))
        for key,value in proof.items():self.assertEqual(c["task"]["candidate"][key],value)
        self.store.save_finding({**f,"combined_rung":6})
        self.assertNotEqual(queue_review(self.store,sid,f),tid)

    def test_evidence_change_during_review_preserves_answer_without_applying_it(self):
        s,source,f=self.ready();sid=s["id"];tid=queue_review(self.store,sid,f)
        def changed(request,action,store,sid,stop):
            atomic(store.output_dir(sid,"tests")/"new.json",{"id":"new","finding_id":f["id"],"status":"completed"})
            return {"text":json.dumps({"action":"done","verdict":"refuted","evidence":TRACE,
                "records":[record("CLS","decision")]})}
        with patch.object(self.transport,"run",side_effect=changed):
            self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        actions=self.store.actions(sid,tid)
        self.assertEqual(actions[0]["state"],"committed");self.assertIsNotNone(actions[0]["response"])
        self.assertEqual(next(t for t in self.store.tasks(sid) if t["id"]==tid)["data"]["disposition"],"superseded")
        self.assertEqual(self.store.records("findings",sid)[0]["status"],"candidate")
        self.assertFalse(any(r["kind"]=="CLS" for r in self.store.workflow(sid)))

    def test_saved_received_review_reconciles_after_evidence_change_without_model_call(self):
        s,source,f=self.ready();sid=s["id"];tid=queue_review(self.store,sid,f)
        self.transport.replies=[{"action":"done","verdict":"refuted","evidence":TRACE,
            "records":[record("CLS","decision")]}]
        with patch.object(self.store,"commit",side_effect=RuntimeError("crash before applying answer")):
            with self.assertRaises(RuntimeError):
                self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        saved_request=self.store.actions(sid,tid)[0]["request"]
        atomic(self.store.output_dir(sid,"tests")/"new.json",{"id":"new","finding_id":f["id"],"status":"completed"})
        self.transport.calls=0
        self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        self.assertEqual(self.transport.calls,0)
        actions=self.store.actions(sid,tid)
        self.assertEqual(len(actions),1);self.assertEqual(actions[0]["request"],saved_request)
        self.assertEqual(actions[0]["state"],"committed")
        self.assertEqual(self.store.records("findings",sid)[0]["status"],"candidate")

    def test_observer_correction_invalidates_overlapping_proof_and_routes_to_earliest_owner(self):
        s,source,f=self.ready();sid=s["id"];thread=f["thread"]
        self.store.save_finding({**f,"status":"reproduced","reportable":True})
        old=next(r for r in self.store.workflow(sid) if r["kind"]=="TH")
        tid=self.store.task(sid,"observer",{"name":"new audit","files":["service.py"],"thread":thread},key="new audit")
        self.transport.replies=[{"action":"done","verdict":"VIOLATION","return_stage":"tryharder",
            "correction_scope":"targeted","invalidated_records":[old["id"]],"directive":"Recheck ownership evidence",
            "records":[record("OBS","audit")],"evidence":TRACE}]
        self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        corrections=[t for t in self.store.tasks(sid) if t["data"].get("correction_generation")]
        self.assertEqual(corrections[0]["stage"],"investigate")
        self.assertFalse(research_ready(self.store.tasks(sid),self.store.workflow(sid),thread))
        self.assertFalse(self.store.records("findings",sid)[0]["reportable"])
        proofs=[r for r in self.store.workflow(sid) if r["kind"] in ("PATH","TH","CHECK")]
        self.assertTrue(all(r["id"] in invalidated_records(self.store.workflow(sid)) for r in proofs))

    def test_stale_review_is_superseded_without_another_model_call(self):
        s,source,f=self.ready();sid=s["id"];tid=queue_review(self.store,sid,f)
        atomic(self.store.output_dir(sid,"tests")/"new.json",{"id":"new","finding_id":f["id"],"status":"completed"})
        task=next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.engine.step(sid,task,source,threading.Event())
        self.assertEqual(self.transport.calls,0)
        self.assertEqual(next(t for t in self.store.tasks(sid) if t["id"]==tid)["data"]["disposition"],"superseded")

    def test_offline_fixture_reduces_calls_and_text_while_preserving_all_checks(self):
        # A critical lead (impact rung 6) keeps the full original depth: 18 lenses and 100 checks.
        model=WorkflowFake(candidate=True,triage={**DEEP,"impact_rung":6});s=self.session(model);sid=s["id"]
        self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"completed_with_warnings")
        rows=self.store.workflow(sid)
        self.assertEqual(sum(r["kind"]=="TH" for r in rows),18)
        self.assertEqual(sum(r["kind"]=="CHECK" for r in rows),100)
        metrics=self.store.efficiency(sid)
        self.assertLess(metrics["actions"],22);self.assertLess(metrics["prompt_characters"],1500000)
        self.assertEqual(metrics["malformed_responses"],0)
        closure=next(t for t in self.store.tasks(sid) if t["stage"]=="closure")
        self.assertTrue(closure["data"]["host_preflight"]);self.assertEqual(closure["data"]["result"]["verdict"],"OPEN")
        self.assertEqual(self.store.session(sid)["stages"]["closure"]["state"],"warning")
        self.assertFalse(self.store.records("findings",sid)[0]["reportable"])
        self.assertTrue((self.store.session_dir(sid)/"efficiency.json").exists())
        self.assertIsNone(metrics["by_stage"]["trace"]["cache_read_tokens"])
