"""Batched research: leads that share code travel in one call; each lead's part is applied to its own task.

Covers the pure rules (packing, sizing toward the dollar target, splitting a merged deep-pass answer, short forms, tiers)
and whole scans with the offline fixture model: no lead is paid for twice, every lead keeps its own records and routing,
a lead whose part is missing or rejected gets exact feedback in a later batch and finally runs on its own."""
import json
import threading
import unittest
import test_core as core
import test_budget as budget
from test_budget import ScreenFake,SERVICE
from workflow_fixture import WorkflowFake,record,TRACE
from comet.source import Sources
from comet.batch import pack,choose_size,per_lead_cost,split,merge_entry,learned_ratio,eligible
from comet.skills import (expand_compact,missing,tier_lenses,tier_dimensions,next_research,BATCH_CRITICAL,BATCH_ATTEMPTS,
    CARRIER_STAGES,STAGE_BUDGETS)

# name, handler line, mapping impact rung, exposure
LEADS=[(f"lead-{i}",(1,3,5,7,9)[i%5],r,"tenant_user") for i,r in enumerate((4,4,3,6,4,3,7,4))]


def lead(i,file="a.py",rung=4,stage="investigate",**data):
    return {"id":f"t{i}","stage":stage,"state":"pending","data":{"site":f"{file}:{i}","files":[file],"impact_rung":rung,
        "plan":{"impact_rung":rung},**data}}


class BatchRuleTests(unittest.TestCase):
    def test_pack_keeps_files_together_and_critical_batches_small(self):
        tasks=[lead(i,"x/a.py") for i in range(5)]+[lead(10+i,"y/b.py") for i in range(5)]+[lead(20+i,"x/a.py",rung=7) for i in range(6)]
        batches=pack(tasks,6)
        crit=[b for b in batches if all(t["data"]["impact_rung"]==7 for t in b)]
        self.assertTrue(crit and all(len(b)<=BATCH_CRITICAL for b in crit))
        self.assertEqual(sum(len(b) for b in batches),16)
        # The ten others fill two batches of five, one per file.
        others=[b for b in batches if b not in crit]
        self.assertEqual(sorted({t["data"]["files"][0] for t in b}.__len__() for b in others),[1,1])

    def test_batch_size_grows_until_the_projection_fits_the_target(self):
        size,projected=choose_size("cluster",400,0.0,10.0)
        self.assertEqual(size,6);self.assertLessEqual(projected,10.0)
        bigger,_=choose_size("cluster",400,0.0,5.5)
        self.assertGreater(bigger,6)
        # Nothing fits: the largest size, and the projection says by how much.
        size,projected=choose_size("deep",900,0.0,10.0)
        self.assertEqual(size,10);self.assertGreater(projected,10.0)
        self.assertEqual(choose_size("deep",10,0.0,None),(6,None))
        # Measured batches scale the model once enough have finished.
        carriers=[{"id":f"c{i}","stage":"cluster","state":"done","data":{"members":[1]*6}} for i in range(3)]
        costs={f"c{i}":2*per_lead_cost("cluster",6)*6 for i in range(3)}
        self.assertAlmostEqual(learned_ratio(carriers,costs),2.0)
        self.assertEqual(learned_ratio(carriers[:2],costs),1.0)

    def test_merged_deep_answer_splits_into_each_stage_and_short_na_answers_cite_the_lead(self):
        ref={"file":"a.py","start":3,"end":4}
        entry={"id":"t1","disposition":"refuted","reason":"r","lenses":[{"n":1,"y":2,"m":"source_trace","h":"h","r":"r","f":"f","e":["a.py:3-4"]},
            {"n":7,"na":"no file paths on this flow"}],"lab":{"hypothesis":"h","setup":"s","twist":"t","if_true":"a","if_false":"b","e":["a.py:3"]},
            "checks":[{"k":"authz:1","s":"na","w":"no identity check here"}],"triage":{"impact_rung":5}}
        parts=split("deep","tryharder",entry,ref)
        self.assertEqual(set(parts),{"tryharder","escalate"})
        th,esc=expand_compact(parts["tryharder"]),expand_compact(parts["escalate"])
        self.assertEqual([r["kind"] for r in th["records"]],["TRIAGE","TH","TH"])
        na=next(r for r in th["records"] if r["kind"]=="TH" and r["key"]=="7")
        self.assertEqual(na["evidence"],[ref]);self.assertIn("no file paths",na["data"]["result"])
        # The prediction comes before its checks, and a short na check cites the lead's own lines.
        self.assertEqual([r["kind"] for r in esc["records"]],["LAB","CHECK"]);self.assertEqual(esc["records"][1]["evidence"],[ref])
        self.assertEqual(set(split("deep","tryharder",entry,ref,wants_checks=False)),{"tryharder"})
        self.assertEqual(set(split("deep","escalate",entry,ref)),{"escalate"})
        self.assertEqual(split("cluster","investigate",{"id":"x","reason":"r"},ref),{"investigate":{"reason":"r","action":"done"}})

    def test_short_investigation_forms_expand_into_the_usual_records(self):
        obj=expand_compact({"paths":[{"n":i,"h":f"attack {i}","f":"guard","e":["a.py:1-2"]} for i in (1,2,3)],
            "bedrock":{"assumption":"a","enforcer":"e","counterexample":"c","path":"p","blast":"b","fix":"f","test_plan":"t","e":["a.py:1"]},
            "triage":{"attacker":"any_user","reachability":"traced","impact_rung":4,"signal":"weak","likelihood":"medium",
                "lenses":[1,2,3,4,5,6],"dimensions":["authz","state"],"e":["a.py:1-2"]}})
        self.assertEqual([(r["kind"],r["key"]) for r in obj["records"]],[("TRIAGE","exploitability"),("PATH","1"),("PATH","2"),("PATH","3"),("BEDROCK","contract")])
        self.assertEqual(obj["records"][1]["evidence"],[{"file":"a.py","start":1,"end":2}])
        self.assertEqual(obj["records"][0]["data"]["dimensions"],["authz","state"])

    def test_resent_lead_entries_add_to_the_earlier_one(self):
        old={"id":"t1","lenses":[{"n":1,"h":"a"},{"n":2,"h":"b"}],"reason":"first"}
        new=merge_entry(old,{"id":"t1","lenses":[{"n":2,"h":"fixed"},{"n":3,"h":"c"}],"reason":"second"})
        self.assertEqual([(x["n"],x["h"]) for x in new["lenses"]],[(1,"a"),(2,"fixed"),(3,"c")]);self.assertEqual(new["reason"],"second")

    def test_tiers_set_lenses_dimensions_and_deep_passes(self):
        plan=lambda tier:{"policy":"adaptive","depth":"focused" if tier=="C" else "deep","tier":tier,"lenses":[9,4,2,1,3,5],
            "dimensions":["authz","dataflow","state","trust","config","error","parser"]}
        self.assertEqual(tier_lenses(plan("C")),[9,4,2,1,3,5]);self.assertEqual(len(tier_lenses(plan("B"))),10)
        self.assertEqual(tier_lenses(plan("B"))[:6],[9,4,2,1,3,5]);self.assertEqual(len(tier_lenses(plan("A"))),18)
        self.assertEqual(tier_dimensions(plan("C")),["authz","dataflow","state","trust"]);self.assertEqual(len(tier_dimensions(plan("A"))),10)
        self.assertEqual(len([s for s in missing("tryharder",[],plan("B")) if s.startswith("TH:")]),10)
        def check(key,score):r=record("CHECK",key);r["data"]["score"]=score;return r
        gates=lambda d,s:[check(f"{d}:{i}",s) for i in (1,2,9)]
        rows=gates("authz","ok")+gates("dataflow","gap")+gates("state","broken-inv")
        deep_for=lambda tier:sorted({s.split(":")[1] for s in missing("escalate",rows,plan(tier)) if s.startswith("CHECK:") and s.endswith(":3")})
        # A: every reachable dimension; B: where a gate shows gap or broken-inv; C: only broken-inv.
        self.assertEqual(deep_for("A"),["authz","dataflow","state"]);self.assertEqual(deep_for("B"),["dataflow","state"])
        self.assertEqual(deep_for("C"),["state"])

    def test_a_budget_cap_keeps_the_light_tier(self):
        triage={"kind":"TRIAGE","key":"exploitability","id":"t","data":{"attacker":"any_user","reachability":"traced","impact_rung":7,
            "signal":"strong","likelihood":"high","lenses":[1,2,3,4,5,6],"dimensions":["authz","dataflow"]}}
        nxt,plan=next_research("investigate",{"policy":"adaptive","depth_cap":"focused"},[triage],False)
        self.assertEqual((nxt,plan["depth"],plan["tier"]),("tryharder","focused","C"))
        nxt,plan=next_research("investigate",{"policy":"exhaustive"},[triage],False)
        self.assertNotIn("tier",plan)

    def test_eligibility(self):
        done=set()
        self.assertTrue(eligible(lead(1),done,set()))
        self.assertFalse(eligible(lead(1),done,{"t1"}))
        self.assertFalse(eligible(lead(1,batch_task="c"),done,set()))
        self.assertFalse(eligible(lead(1,batch_attempts=BATCH_ATTEMPTS),done,set()))
        self.assertFalse(eligible(lead(1,turn=2),done,set()))
        self.assertTrue(eligible(lead(1,turn=2,batch_feedback=True),done,set()))
        # Low-impact leads are screened first; with screening off they batch too.
        self.assertFalse(eligible(lead(1,rung=2),done,set()))
        self.assertTrue(eligible(lead(1,rung=2),done,set(),screening=False))
        self.assertFalse(eligible(lead(1,stage="tryharder",plan=None),done,set()))


class DropFake(ScreenFake):
    """Leaves named leads out of batched answers (missing), or gives them an incomplete part (broken)."""
    def __init__(self,missing=(),broken=(),**kw):
        super().__init__(**kw);self.missing=set(missing);self.broken=set(broken);self.batches=[]
    def batch(self,stage,c):
        obj=super().batch(stage,c);self.batches.append((stage,[l["name"] for l in c["task"]["leads"]]))
        names={l["id"]:l["name"] for l in c["task"]["leads"]}
        out=[]
        for entry in obj["leads"]:
            name=names[entry["id"]]
            if name in self.missing:self.missing.discard(name);continue
            if stage=="cluster" and name in self.broken:entry={**entry,"records":[r for r in entry["records"] if r["kind"]!="TRIAGE"]}
            out.append(entry)
        return {**obj,"leads":out}


class BatchEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    mapped=budget.BudgetEngineTests.mapped
    resume_and_run=budget.BudgetEngineTests.resume_and_run
    asked=budget.BudgetEngineTests.asked

    def run_batched(self,transport,leads=LEADS,**kw):
        sid,ids=self.mapped(transport,leads=leads,batching=True,**kw)
        return sid,ids,self.resume_and_run(sid)

    def test_leads_are_investigated_and_deepened_in_batches_without_paying_per_lead(self):
        sid,ids,tasks=self.run_batched(ScreenFake())
        self.assertEqual(self.store.session(sid)["status"],"completed")
        # No lead had a call of its own: investigation and the deep pass ran only as batches.
        for stage in ("investigate","tryharder","escalate"):self.assertEqual(self.asked(stage),[],stage)
        carriers={k:[t for t in tasks.values() if t["stage"]==k] for k in CARRIER_STAGES}
        self.assertTrue(carriers["cluster"] and carriers["deep"])
        self.assertLess(len(carriers["cluster"]),len(LEADS))
        self.assertEqual(sorted(m["id"] for c in carriers["cluster"] for m in c["data"]["members"]),sorted(ids.values()))
        # Every lead keeps its own records and routing, exactly like a single-lead answer.
        workflow=self.store.workflow(sid)
        for name,tid in ids.items():
            mine={(r["kind"],r["key"]) for r in workflow if r["task"]==tid}
            self.assertTrue({("PATH","1"),("PATH","2"),("PATH","3"),("BEDROCK","contract"),("TRIAGE","exploitability")}<=mine,name)
            self.assertEqual(tasks[tid]["state"],"done");self.assertIn("tryharder",tasks[tid]["data"]["routing"]["route"])
        # Critical leads got the full tier, medium ones the light tier; ZeroDayEater answers came with the same batch.
        tiers={(t["data"]["plan"]["impact_rung"],t["data"]["plan"]["tier"]) for t in tasks.values() if t["stage"]=="tryharder"}
        self.assertEqual({tier for _,tier in tiers},{"A","C"})
        crit=[t for t in tasks.values() if t["stage"]=="escalate" and t["data"]["plan"]["tier"]=="A"]
        self.assertTrue(crit)
        for t in crit:
            checks={r["key"] for r in workflow if r["task"]==t["id"] and r["kind"]=="CHECK"}
            self.assertEqual(len(checks),100)
        # Applying a batch part is journaled with no cost and never counted as a model call.
        replays=[a for a in self.store.actions(sid) if json.loads(a["request"]).get("batched")]
        self.assertTrue(replays);self.assertTrue(all((a["cost"] or 0)==0 and a["state"]=="committed" for a in replays))
        for metrics in (self.store.usage(sid),self.store.efficiency(sid)):
            self.assertEqual(metrics["calls"],self.transport.calls)
            self.assertEqual(metrics["local_replays"],len(replays))
            self.assertEqual(metrics["priced_calls"],self.transport.calls)
        self.assertEqual(self.store.usage(sid)["missing_usage_calls"],0)
        self.assertEqual(self.store.efficiency(sid)["prompt_characters"],sum(len(r["prompt"]) for r in self.transport.requests))
        coverage=json.loads((self.store.session_dir(sid)/"coverage.json").read_text())
        self.assertEqual(coverage["research_budget"]["batching"]["batches"]["cluster"]["leads"],len(LEADS))
        self.assertIn("Batched investigation",(self.store.session_dir(sid)/"report.md").read_text())

    def test_one_run_can_commit_all_local_parts_at_the_limit(self):
        sid,ids,tasks=self.run_batched(ScreenFake(),max_calls=1)
        self.assertEqual(self.store.session(sid)["status"],"paused")
        self.assertEqual(self.transport.calls,1)
        self.assertGreater(self.store.usage(sid)["local_replays"],0)
        self.assertFalse(any(t["data"].get("batch_answer") for t in tasks.values()))

    def test_a_lead_left_out_gets_one_corrective_turn(self):
        model=DropFake(missing={"lead-0"})
        sid,ids,tasks=self.run_batched(model)
        self.assertEqual(self.store.session(sid)["status"],"completed")
        first=next(t for t in tasks.values() if t["stage"]=="cluster" and ids["lead-0"] in [m["id"] for m in t["data"]["members"]])
        self.assertTrue(first["data"]["batch_feedback_given"])
        self.assertEqual(self.asked("investigate"),[])
        self.assertTrue(any(r["kind"]=="TRIAGE" for r in self.store.workflow(sid) if r["task"]==ids["lead-0"]))

    def test_a_rejected_part_rejoins_a_batch_with_feedback_then_runs_on_its_own(self):
        model=DropFake(broken={"lead-1","lead-2"})
        sid,ids,tasks=self.run_batched(model)
        self.assertEqual(self.store.session(sid)["status"],"completed")
        for name in ("lead-1","lead-2"):
            t=tasks[ids[name]]
            self.assertEqual(t["data"]["batch_attempts"],BATCH_ATTEMPTS)
            # It was batched again (with its exact missing slots), then investigated on its own.
            again=[names for stage,names in model.batches if stage=="cluster" and name in names]
            self.assertEqual(len(again),BATCH_ATTEMPTS)
            self.assertTrue(any(r["kind"]=="TRIAGE" for r in self.store.workflow(sid) if r["task"]==ids[name]))
        retry=[c for c in model.batches if c[0]=="cluster" and set(c[1])=={"lead-1","lead-2"}]
        self.assertEqual(len(retry),1)
        self.assertEqual(set(self.asked("investigate")),{"lead-1","lead-2"})
        # The other leads' parts of the same batches were applied normally.
        self.assertEqual({tasks[i]["state"] for i in ids.values()},{"done"})

    def test_host_tool_submits_are_checked_lead_by_lead_and_merged(self):
        test=self
        class ToolModel(WorkflowFake):
            supports_tools=True
            def __init__(self):super().__init__();self.reports=[]
            def run(self,request,action,store,sid,stop,tools=None):
                c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
                if c["stage"]!="cluster":return super().run(request,action,store,sid,stop)
                full=self.batch("cluster",c)["leads"]
                first=[full[0]]+[{**e,"records":[r for r in e["records"] if r["kind"]!="TRIAGE"]} for e in full[1:]]
                one=json.loads(tools.call("submit",{"answer":{"action":"done","leads":first,"summary":"s"}}))
                test.assertFalse(one["complete"]);test.assertEqual(one["leads_complete"],1)
                test.assertTrue(all("TRIAGE:exploitability" in p["investigate"]["missing"] for p in one["problems"]))
                test.assertEqual(store.workflow(sid,c["task"]["leads"][0]["id"]),[])  # checked, never saved
                fix=[{"id":e["id"],"records":[r for r in e["records"] if r["kind"]=="TRIAGE"]} for e in full[1:]]
                two=json.loads(tools.call("submit",{"answer":{"action":"done","leads":fix}}))
                test.assertTrue(two["complete"],two)
                return {"text":tools.final_text(),"usage":{"inputTokens":9000,"outputTokens":900},"tool_evidence":tools.evidence,"status":"FINISHED"}
        sid,ids,tasks=self.run_batched(ToolModel(),leads=LEADS[:3])
        self.assertEqual(self.store.session(sid)["status"],"completed")
        workflow=self.store.workflow(sid)
        for tid in ids.values():
            self.assertEqual(sorted(f'{r["kind"]}:{r["key"]}' for r in workflow if r["task"]==tid),
                ["BEDROCK:contract","PATH:1","PATH:2","PATH:3","TRIAGE:exploitability"])

    def test_resume_applies_a_received_batch_without_a_new_call(self):
        model=ScreenFake()
        sid,ids=self.mapped(model,leads=LEADS[:4],batching=True)
        # First run: stop right after the batch answer is saved (as if the app stopped before applying it).
        real=self.engine.apply_batch
        def crash(*a,**k):raise KeyboardInterrupt
        self.engine.apply_batch=crash
        try:
            with unittest.mock.patch.object(self.engine,"start"):self.engine.resume(sid)
            self.engine._run(sid,threading.Event())
        except KeyboardInterrupt:pass
        else:self.fail(self.store.session(sid).get("error") or "Did not reach simulated interruption")
        finally:self.engine.apply_batch=real
        calls=self.transport.calls
        self.store.patch(sid,status="paused")
        tasks=self.resume_and_run(sid)
        session=self.store.session(sid)
        self.assertEqual(session["status"],"completed",session.get("error"))
        cluster=[t for t in tasks.values() if t["stage"]=="cluster"]
        self.assertEqual(len(cluster),1)
        self.assertEqual(sum(1 for r in self.transport.requests[calls:] if r["stage"]=="cluster"),0)
        self.assertEqual({tasks[i]["state"] for i in ids.values()},{"done"})

    def test_target_steers_batch_size_and_demotes_medium_last(self):
        sid,ids=self.mapped(ScreenFake(),leads=[],batching=True)
        source=None
        # Three finished deep batches cost 4x the model: the projection is far over a $1 target.
        for i in range(3):
            cid=self.store.task(sid,"deep",{"name":"old","members":[{"id":f"m{i}{j}","stage":"tryharder"} for j in range(6)]},key=["old",i])
            a=self.store.prepare(sid,cid,{"p":i});self.store.response(a["id"],{"text":"{}"},4*per_lead_cost("deep",6)*6)
            self.store.commit(a["id"],cid,{"name":"old","members":[{"id":f"m{i}{j}","stage":"tryharder"} for j in range(6)]},done=True)
        self.store.patch(sid,options={**self.store.session(sid)["options"],"stage_budgets":{"tryharder":1.0}})
        thread=self.store.task(sid,"investigate",{"name":"root"},key="root")
        self.store.set_task(thread,"done",{"name":"root","files":["service.py"],"disposition":"completed"})
        made=[]
        for i,(tier,rung) in enumerate([("C",3),("C",4),("B",5),("A",6)]):
            plan={"policy":"adaptive","depth":"focused" if tier=="C" else "deep","tier":tier,"impact_rung":rung,"route":["investigate","tryharder"]}
            made.append(self.store.task(sid,"tryharder",{"name":f"t{i}","files":["service.py"],"thread":thread,"turn":0,"observations":[],
                "plan":plan,"depends_on":[]},key=["th",i]))
        tasks=self.store.tasks(sid)
        changed,hold=self.engine.plan_batches(sid,tasks,{t["id"] for t in tasks if t["state"]=="done"},{},False)
        self.assertTrue(changed)
        after={t["id"]:t for t in self.store.tasks(sid)}
        # Medium leads were sent to audit instead of the deep pass; critical ones were kept.
        self.assertEqual([after[t]["data"].get("disposition") for t in made[:2]],["budget_skipped"]*2)
        self.assertEqual(after[made[0]]["data"]["budget"]["decision"],"demote")
        self.assertFalse(after[made[3]]["data"].get("disposition"))


if __name__=="__main__":unittest.main()
