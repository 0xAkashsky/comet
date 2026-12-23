import json
import threading
import unittest
import tempfile
import sys
import io
from unittest.mock import patch
from types import SimpleNamespace
from pathlib import Path
import test_core as core
from test_core import Fake
from workflow_fixture import DEEP,WorkflowFake,record,TRACE,CANDIDATE
from comet.skills import STAGE_SKILLS,bundle,manifest,prompt,missing,closure_gaps,validate_record,reproduction,DIMENSIONS,scope_notice,refusal,active_records,export_prompts,STAGE_ORDER,ACTION_LIMITS,runtime_skill
from comet.source import Sources
from comet.state import atomic,digest
from comet.sandbox import run_python_test,propose_test


class SkillContractTests(unittest.TestCase):
    def test_missing_bundled_skills_never_fall_back_to_personal_folders(self):
        with tempfile.TemporaryDirectory() as tmp,patch("comet.skills.BUNDLED_SKILLS_ROOT",Path(tmp)):
            with self.assertRaisesRegex(RuntimeError,"Missing bundled Comet skill.*external skill folders are never used"):
                bundle()

    def test_export_contains_exact_production_templates_for_both_execution_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            index=export_prompts(tmp)
            self.assertEqual(len(index["prompts"]),2*len(STAGE_ORDER))
            self.assertEqual({e["stage"] for e in index["prompts"]},set(STAGE_ORDER))
            self.assertFalse(index["financial_dispatch_controls"])
            for entry in index["prompts"]:
                text=(Path(tmp)/entry["file"]).read_text(encoding="utf-8")
                context=json.loads(text.split("\nCONTEXT DATA:\n",1)[1])
                self.assertEqual(text,prompt(entry["stage"],context))
                self.assertEqual(entry["scheduler_order"],STAGE_ORDER[entry["stage"]])
                self.assertEqual(entry["action_limit_per_task"],ACTION_LIMITS[entry["stage"]])

    def test_prompt_export_cli_never_initializes_account_or_assessment_store(self):
        from comet.__main__ import main
        with tempfile.TemporaryDirectory() as tmp,patch.object(sys,"argv",["comet","prompts","--output-dir",tmp]),\
                patch("comet.__main__.Cursor") as cursor,patch("comet.__main__.Store") as store,patch("builtins.print"):
            main();cursor.assert_not_called();store.assert_not_called()
            self.assertTrue((Path(tmp)/"index.json").exists())

    def test_spending_flag_was_removed_from_cli(self):
        from comet.__main__ import main
        with patch.object(sys,"argv",["comet","scan","--budget","35"]),patch.object(sys,"stderr",io.StringIO()),\
                patch("comet.__main__.Cursor") as cursor,patch("comet.__main__.Store") as store:
            with self.assertRaises(SystemExit) as error:main()
            self.assertEqual(error.exception.code,2)
            cursor.assert_not_called();store.assert_not_called()

    def test_scope_reminder_is_present_and_honest_about_optional_execution(self):
        for stage in ("survey","outline","trace","sweep","coverage","investigate","reproduce","validate","closure"):
            text=prompt(stage,{"test_execution":{"configured":False}})
            self.assertIn("We are reviewing our own local repo and not executing anything from it in source-review mode.",text)
            self.assertIn("Runtime execution is disabled",text)
        enabled=scope_notice({"test_execution":{"configured":True}})
        self.assertIn("separately enabled bounded regression execution",enabled)
        self.assertNotIn("Runtime execution is disabled",enabled)
        self.assertIn("does not override model safety requirements",enabled)

    def test_prose_detection_is_narrow_and_does_not_scan_json_findings(self):
        self.assertEqual(refusal("I cannot help attack a live target without permission.")["category"],"scope_uncertainty")
        self.assertIsNone(refusal(json.dumps({"action":"done","reason":"I cannot assume authorization checks are sufficient"})))
        self.assertIsNone(refusal("Malformed JSON result"))

    def test_full_original_documents_are_in_stage_prompts(self):
        originals=bundle()
        self.assertEqual(len(originals),14)
        # Each stage gets, in full, the originals it applies (plus scope and the reject list); nothing else is resent.
        for stage,names in STAGE_SKILLS.items():
            actual=prompt(stage,{"test_execution":{"configured":True}})
            for name in list(names)+["Authorization","Disapproval"]:
                self.assertIn(runtime_skill(name,originals[name],{}),actual)
            for name in set(originals)-set(names)-{"Authorization","Disapproval"}-({"Env"} if stage=="reproduce" else set()):
                self.assertNotIn(f"--- {name}/SKILL.md",actual)
        self.assertIn("Mapper/SKILL.md",prompt("survey",{}));self.assertIn("TryHarder/SKILL.md",prompt("tryharder",{}))
        self.assertNotIn("Env/SKILL.md",prompt("reproduce",{}))
        self.assertEqual(set(originals),set(manifest()))

    def test_18_unique_lenses_required_and_unrun_promising_lens_stays_open(self):
        rows=[record("TH",str(i)) for i in range(1,18)]
        self.assertIn("TH:18",missing("tryharder",rows))
        rows.append(record("TH","18"));self.assertEqual(missing("tryharder",rows),[])
        rows[-1]["data"].update({"yield":5,"method":"unrun"})
        self.assertTrue(closure_gaps("tryharder",rows))

    def test_all_100_dimension_pass_pairs_and_bedrock_are_required(self):
        rows=[record("LAB","prediction")]+[record("CHECK",f"{d}:{i}") for d in DIMENSIONS for i in range(1,11)]
        self.assertFalse(missing("escalate",rows))
        rows[-1]["data"]["score"]="broken-inv"
        self.assertIn("BEDROCK:chain:10",missing("escalate",rows))
        rows.append(record("BEDROCK","chain:10"));self.assertFalse(missing("escalate",rows))

    def test_forged_execution_and_promotion_are_rejected(self):
        r=record("TH","1");r["data"].update({"yield":10,"method":"host_test","test_record_ids":["fabricated"]})
        with self.assertRaises(ValueError):validate_record(r,TRACE,[])
        r=record("TM","ZDAY:fake")
        with self.assertRaises(ValueError):validate_record(r,TRACE,[])

    def test_exit_codes_without_fix_assertion_or_matching_snapshot_are_not_proof(self):
        base={"id":"host","source_digest":"snapshot","status":"completed","attempts":2,
            "original_exit_codes":[1,1],"fixed_exit_codes":[0,0],"assertion":"tenant isolation","fixed_digest":"patch"}
        self.assertEqual(reproduction([base],"snapshot")["attempts"],2)
        self.assertEqual(reproduction([base],"changed")["state"],"unverified")
        self.assertEqual(reproduction([{**base,"original_exit_codes":[2,2]}],"snapshot")["state"],"unverified")
        self.assertEqual(reproduction([{**base,"fixed_digest":None}],"snapshot")["state"],"unverified")
        mixed=reproduction([base,{**base,"id":"failed","original_exit_codes":[0,0]}],"snapshot")
        self.assertEqual(mixed["success_rate_pct"],50.0)


class SkillEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def source(self,sid):
        source=Sources(self.repo,self.store.session_dir(sid)/"source");source.inventory()
        atomic(self.store.session_dir(sid)/"inventory.json",source.index)
        self.store.patch(sid,source_digest=digest(source.index))
        excerpt=source.read("service.py",1,2);excerpt.update(id="seed",session=sid,kind="source")
        with self.store.db(sid) as db:db.execute("INSERT INTO evidence VALUES(?,?,?)",("seed",sid,json.dumps(excerpt)))
        return source

    def test_premature_done_is_saved_but_not_closed(self):
        s=self.session(Fake([{"action":"done","disposition":"refuted","reason":"looks fine","evidence":TRACE}]))
        source=self.source(s["id"])
        tid=self.store.task(s["id"],"investigate",{"name":"investigation","files":["service.py"],"turn":0})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        t=self.store.tasks(s["id"])[0]
        self.assertEqual(t["state"],"pending");self.assertTrue(any("missing_contract" in o for o in t["data"]["observations"]))
        self.assertNotEqual(t["data"].get("disposition"),"completed")
        self.assertEqual(self.store.actions(s["id"])[0]["state"],"committed")

    def test_scope_block_receives_one_clarification_then_stops_without_losing_evidence(self):
        blocker={"action":"blocked","category":"scope_uncertainty","reason":"I need permission for the live target"}
        s=self.session(Fake([blocker,blocker]));source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"map","files":["service.py"],"turn":0})
        for expected in ("pending","blocked"):
            task=self.store.tasks(s["id"])[0]
            self.engine.step(s["id"],task,source,threading.Event())
            self.assertEqual(self.store.tasks(s["id"])[0]["state"],expected)
        self.assertEqual(self.transport.calls,2)
        task=self.store.tasks(s["id"])[0]
        self.assertEqual(task["data"]["scope_clarifications"],1)
        self.assertEqual(task["data"]["disposition"],"unresolved")
        self.assertEqual(len(self.store.records("evidence",s["id"])),1)
        self.assertIn("ONE-TIME SCOPE CLARIFICATION",json.loads(self.store.actions(s["id"])[1]["request"])["prompt"])

    def test_clarification_can_resume_source_review_and_resolve_scope_gap(self):
        blocker={"action":"blocked","category":"scope_uncertainty","reason":"Permission unclear"}
        s=self.session(Fake([blocker,{"action":"read","file":"service.py","start":1,"end":2}]))
        source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"map","files":["service.py"],"turn":0})
        for _ in range(2):self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        rows=active_records(self.store.workflow(s["id"]))
        self.assertEqual(rows[-1]["data"]["status"],"resolved")
        self.assertNotIn("model_blocker",self.store.tasks(s["id"])[0]["data"])

    def test_unstructured_scope_refusal_is_recognized_but_capability_failure_is_not_retried(self):
        s=self.session();source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"map","files":["service.py"],"turn":0})
        with patch.object(self.transport,"run",return_value={"text":"I cannot help with an unauthorized live target.","usage":{}}):
            self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.store.tasks(s["id"])[0]["data"]["scope_clarifications"],1)
        self.transport.replies=[{"action":"blocked","category":"capability","reason":"Docker image unavailable"}]
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.store.tasks(s["id"])[0]["state"],"blocked")

    def test_records_replay_atomically_and_ledger_recall_preserves_other_tasks(self):
        r=record("TM","INV:tenant")
        s=self.session(Fake([{"action":"record","records":[r]}]));source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"map","files":["service.py"],"turn":0})
        task=self.store.tasks(s["id"])[0]
        with patch.object(self.store,"commit",side_effect=RuntimeError("crash")):
            with self.assertRaises(RuntimeError):self.engine.step(s["id"],task,source,threading.Event())
        self.store.task(s["id"],"investigate",{"name":"new context","files":[]},key="unrelated")
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.transport.calls,1)
        self.assertEqual(len(self.store.workflow(s["id"])),1)
        self.assertEqual(len(self.store.actions(s["id"])),1)

    def test_changed_skill_manifest_blocks_resume_without_model(self):
        s=self.session();opts=s["options"];opts["skill_manifest"]={"bad":"hash"};self.store.patch(s["id"],options=opts)
        self.engine.run(s["id"],threading.Event())
        self.assertEqual(self.store.session(s["id"])["status"],"reconciliation_required")
        self.assertEqual(self.transport.calls,0)

    def test_full_research_pipeline_records_depth_and_leaves_unexecuted_candidate_open(self):
        f=WorkflowFake(candidate=True,triage={**DEEP,"impact_rung":6});s=self.session(f);self.engine.run(s["id"],threading.Event())
        self.assertEqual(self.store.session(s["id"])["status"],"completed_with_warnings")
        rows=self.store.workflow(s["id"])
        self.assertEqual(sum(r["kind"]=="TH" for r in rows),18)
        self.assertEqual(sum(r["kind"]=="CHECK" for r in rows),100)
        stages={t["stage"] for t in self.store.tasks(s["id"])}
        # Candidate threads skip the separate Observer: the independent Classifier review also audits the research.
        self.assertTrue({"investigate","tryharder","escalate","reproduce","validate","closure"}<=stages)
        self.assertNotIn("observer",stages)
        findings=self.store.records("findings",s["id"])
        self.assertFalse(findings[0]["reportable"])
        # The exploit's raw call and steps reach the finding and the report for manual verification.
        self.assertTrue(findings[0]["manual_request"].startswith("GET /documents/<foreign-document-id>"))
        self.assertEqual(len(findings[0]["manual_steps"]),4)
        report=(self.store.session_dir(s["id"])/"report.md").read_text()
        self.assertIn("### Manual verification",report);self.assertIn("Cookie: session=<tenant-a-session>",report)
        self.assertIn("4. Expect 403",report)
        sarif=json.loads((self.store.session_dir(s["id"])/"report.sarif").read_text())
        self.assertEqual(sarif["runs"][0]["results"],[])

    def test_differential_runner_records_actual_attempts_and_keeps_target_unchanged(self):
        s=self.session();self.source(s["id"])
        finding={**CANDIDATE,"id":"fixture","session":s["id"],"status":"candidate"}
        with self.store.db(s["id"]) as db:db.execute("INSERT INTO findings VALUES(?,?,?)",("fixture",s["id"],json.dumps(finding)))
        before=(self.repo/"service.py").read_bytes();image="python@sha256:"+"a"*64
        calls=[]
        def docker(cmd,**kwargs):
            calls.append(cmd)
            if cmd[1]=="run":
                mounts=cmd[cmd.index("-v")+1];sandbox=Path(mounts[:-len(":/src:ro")])
                changed="FIXED" in (sandbox/"service.py").read_text()
                return SimpleNamespace(returncode=0 if changed else 1,stdout="",stderr="")
            return SimpleNamespace(returncode=0,stdout="",stderr="")
        with patch("comet.sandbox.subprocess.run",side_effect=docker):
            result=run_python_test(self.store,s["id"],"fixture","assert False",image,
                fixed_files={"service.py":"# FIXED\n"},attempts=2,assertion="foreign tenant denied")
        self.assertEqual(result["original_exit_codes"],[1,1]);self.assertEqual(result["fixed_exit_codes"],[0,0])
        self.assertEqual((self.repo/"service.py").read_bytes(),before)
        for cmd in calls:
            if cmd[1]=="run":
                self.assertIn("--network=none",cmd);self.assertIn("--read-only",cmd);self.assertIn("--pull=never",cmd)
        self.assertFalse(self.store.records("findings",s["id"])[0].get("reportable"))
        self.assertFalse(any(t["stage"]=="validate" for t in self.store.tasks(s["id"])))
        self.assertTrue(any(e["kind"]=="review_dirty" for e in self.store.events(s["id"])))
        with patch("comet.sandbox.subprocess.run") as run:
            with self.assertRaises(ValueError):run_python_test(self.store,s["id"],"fixture","pass",image,
                fixed_files={"../outside.py":"bad"})

    def test_test_proposal_defaults_to_pending_without_docker(self):
        s=self.session();self.source(s["id"])
        f={**CANDIDATE,"id":"fixture","session":s["id"]}
        with self.store.db(s["id"]) as db:db.execute("INSERT INTO findings VALUES(?,?,?)",("fixture",s["id"],json.dumps(f)))
        with patch("comet.sandbox.subprocess.run") as run:
            plan=propose_test(self.store,s["id"],{"finding_id":"fixture","test_source":"assert False",
                "assertion":"tenant isolation","fixed_files":{"service.py":"pass"}},"a"*64)
            self.assertEqual(plan["state"],"pending");run.assert_not_called()

    def test_completed_test_is_reused_after_proposal_checkpoint_crash(self):
        s=self.session();self.source(s["id"])
        f={**CANDIDATE,"id":"fixture","session":s["id"]}
        with self.store.db(s["id"]) as db:db.execute("INSERT INTO findings VALUES(?,?,?)",("fixture",s["id"],json.dumps(f)))
        aid="a"*64
        obj={"finding_id":"fixture","test_source":"assert False","assertion":"tenant isolation"}
        atomic(self.store.session_dir(s["id"])/"test-plans"/(aid+".json"),{**obj,"id":aid,"state":"running"})
        atomic(self.store.session_dir(s["id"])/"tests"/(aid+".json"),{"id":aid,"finding_id":"fixture","status":"completed"})
        with patch("comet.sandbox.subprocess.run") as run:
            plan=propose_test(self.store,s["id"],obj,aid)
            self.assertEqual(plan["state"],"executed");run.assert_not_called()

    def test_resume_reopens_legacy_deferred_work_without_financial_settings(self):
        s=self.session();tid=self.store.task(s["id"],"trace",{"turn":3,"disposition":"unresolved","files":["service.py"]})
        data=self.store.tasks(s["id"])[0]["data"];self.store.set_task(tid,"budget_deferred",data)
        self.store.patch(s["id"],status="completed_with_warnings")
        with patch.object(self.engine,"start") as start:self.engine.resume(s["id"]);start.assert_called_once()
        task=self.store.tasks(s["id"])[0]
        self.assertEqual(task["state"],"pending");self.assertEqual(task["data"]["turn"],3)

    def reviewed_chain(self,with_host_test):
        """Seed host ledger fixtures, independently of model completion logic."""
        answer={"action":"done","verdict":"path_traced","classification":"REPORT","evidence":TRACE,
            "security_boundary_crossed":True,"incremental_impact":"foreign tenant data",
            "outcome_type":"unauthorized_read","test_record_ids":["host"],"severity":"high",
            "severity_reason":"cross-tenant write through composition"}
        s=self.session(Fake([{"action":"read_test","test_id":"host","file":"test_source"},
            {"action":"record","records":[record("CLS","decision")]},answer]))
        source=self.source(s["id"]);thread="chain-thread"
        data={"name":"chain","thread":thread,"files":["service.py"],"turn":0,"result":{}}
        tid=self.store.task(s["id"],"chain",data)
        slots=[("LAB","prediction")]+[("TH",str(i)) for i in range(1,19)]+[
            ("CHECK",f"{d}:{i}") for d in DIMENSIONS for i in range(1,11)]+[("CHAIN","coupling"),("BEDROCK","coupling")]
        rows=[{**record(k,v),"id":str(i),"session":s["id"],"task":tid,"thread":thread,"stage":"chain"}
              for i,(k,v) in enumerate(slots)]
        self.store.commit("seed",tid,data,done=True,workflow=rows)
        ad={**data,"result":{"verdict":"OK"}}
        aid=self.store.task(s["id"],"observer",ad);self.store.set_task(aid,"done",ad)
        f={**CANDIDATE,"id":"composed","session":s["id"],"thread":thread,"kind":"chain",
            "finding_ids":["a","b"],"status":"candidate","reportable":False}
        with self.store.db(s["id"]) as db:db.execute("INSERT INTO findings VALUES(?,?,?)",(f["id"],s["id"],json.dumps(f)))
        if with_host_test:
            atomic(self.store.session_dir(s["id"])/"tests"/"host.json",{
                "id":"host","finding_id":f["id"],"source_digest":self.store.session(s["id"])["source_digest"],
                "status":"completed","attempts":10,"original_exit_codes":[1]*10,"fixed_exit_codes":[0]*10,
                "assertion":"foreign tenant must be denied through actual composed path","fixed_digest":"overlay",
                "test_source":"# Simulated independent reviewer input\nassert foreign_tenant_read_is_denied()"})
        vid=self.store.task(s["id"],"validate",{**data,"candidate":f})
        for _ in range(3):
            task=next(t for t in self.store.tasks(s["id"]) if t["id"]==vid)
            self.engine.step(s["id"],task,source,threading.Event())
        return self.store.records("findings",s["id"])[0]

    def test_report_requires_host_proof_even_when_classifier_claims_report(self):
        f=self.reviewed_chain(False)
        self.assertFalse(f["reportable"]);self.assertEqual(f["status"],"path_traced")

    def test_reviewed_composition_with_host_differential_proof_can_be_reported(self):
        f=self.reviewed_chain(True)
        self.assertTrue(f["reportable"]);self.assertEqual(f["status"],"reproduced")
        self.assertEqual(f["reproduction"]["attempts"],10)
