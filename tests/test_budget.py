"""Budgeted research: batched lead screening and per-stage dollar budgets.

Screening closes clearly defended or impact-free leads in batches (closed leads are audited: all critical/high and
unauthenticated ones, a sample of the rest); stage budgets fund the highest-impact work first and defer, downgrade or
skip the rest. A scan planned before screening existed resumes into it without touching completed work."""
import json
import threading
import unittest
from unittest.mock import patch
import test_core as core
from workflow_fixture import WorkflowFake
from comet.source import Sources
from comet.state import atomic,digest
from comet.skills import (allocate,check_screen,screen_audit_due,next_research,normalize_budgets,cost_estimates,
    stage_budgets,STAGE_COST_PRIOR,SCREEN_AUDIT_EVERY,prompt,context_packet,BUDGET_CEILING)

SERVICE=("def read(user, docs, id):\n    return docs[id]\n"
         "def write(user, docs, id, v):\n    docs[id] = v\n"
         "def admin(user, cfg):\n    return cfg\n"
         "def delete(user, docs, id):\n    docs.pop(id)\n"
         "def export(user, docs):\n    return list(docs)\n")
# name, handler line, mapping impact rung, exposure
LEADS=[("refute-read",1,6,"tenant_user"),("noimpact-export",9,2,"tenant_user"),("inv-write",3,4,"tenant_user"),
       ("inv-delete",7,3,"tenant_user"),("inv-admin",5,2,"admin")]
CONTROL=[{"file":"service.py","start":1,"end":2}]


class ScreenFake(WorkflowFake):
    """The fixture model, also answering lead screening by lead name (refute-*, noimpact-*, else investigate)."""
    def __init__(self,usage=None,drop_first=False,**kw):
        super().__init__(**kw);self.usage=usage;self.drop_first=drop_first;self.screens=[]
    def run(self,request,action,store,sid,stop):
        c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
        if c["stage"]!="screen":
            result=super().run(request,action,store,sid,stop)
            if self.usage:result["usage"]=dict(self.usage)
            return result
        self.calls+=1;self.requests.append(request);self.screens.append(c)
        out=[]
        for lead in c["task"]["leads"]:
            name=lead["name"]
            if name.startswith("refute"):out.append({"id":lead["id"],"verdict":"refuted","impact_rung":lead.get("impact_rung",3),
                "reachability":"traced","reason":"The handler checks document ownership before the lookup on every path.","control":CONTROL})
            elif name.startswith("noimpact"):out.append({"id":lead["id"],"verdict":"no_impact","impact_rung":1,
                "reason":"Lists the caller's own documents only; no other tenant's data or state is reachable."})
            else:out.append({"id":lead["id"],"verdict":"investigate","impact_rung":lead.get("impact_rung",3),
                "reason":"Attacker-chosen id reaches the store without an evident ownership check."})
        if self.drop_first and len(self.screens)==1:out=out[1:]
        return {"text":json.dumps({"action":"done","leads":out,"summary":"fixture screen"}),"usage":dict(self.usage or {"input_tokens":100,"output_tokens":30})}


class BudgetRuleTests(unittest.TestCase):
    EST=dict(STAGE_COST_PRIOR)

    def item(self,i,stage="investigate",**kw):return {"id":i,"stage":stage,"turn":0,"waiting":False,**kw}

    def test_screens_first_then_leads_by_impact_and_the_rest_deferred(self):
        items=[self.item("s1","screen"),self.item("a"),self.item("b"),self.item("c")]
        out=allocate(items,avail=0.2,spent=0,budget=0.25,est=self.EST,active=False)
        self.assertEqual(out,{"s1":"run","a":"run","b":"hold","c":"hold"})
        # Nothing in flight and nothing funded: what does not fit is deferred, never held forever.
        self.assertEqual(allocate([self.item("c")],avail=0.01,spent=0.24,budget=0.25,est=self.EST,active=False),{"c":"defer"})
        # While other work of the stage is in flight the actual costs may come in lower: hold instead.
        self.assertEqual(allocate([self.item("c")],avail=0.01,spent=0.24,budget=0.25,est=self.EST,active=True),{"c":"hold"})
        # A started investigation finishes while the stage is under budget.
        self.assertEqual(allocate([self.item("c",turn=2)],avail=0.0,spent=0.24,budget=0.25,est=self.EST,active=False),{"c":"run"})
        self.assertEqual(allocate([self.item("c",turn=2)],avail=0.0,spent=0.25,budget=0.25,est=self.EST,active=False),{"c":"defer"})

    def test_waiting_leads_reserve_their_expected_share(self):
        items=[self.item("hi",waiting=True,weight=1.0),self.item("lo")]
        self.assertEqual(allocate(items,avail=0.1,spent=0,budget=1,est=self.EST,active=True),{"lo":"hold"})
        self.assertEqual(allocate(items,avail=0.2,spent=0,budget=1,est=self.EST,active=True),{"lo":"run"})

    def test_deep_research_is_spread_so_every_lead_keeps_focused_depth(self):
        deep=lambda i:self.item(i,"tryharder",depth="deep")
        # Plenty: everyone deep.
        self.assertEqual(set(allocate([deep("a"),deep("b")],avail=5,spent=0,budget=5,est=self.EST,active=False).values()),{"run"})
        # Tight: the first stays deep only while everything behind it can still get focused depth.
        out=allocate([deep("a"),deep("b"),deep("c")],avail=0.5,spent=0,budget=0.5,est=self.EST,active=False)
        self.assertEqual(out,{"a":"run","b":"downgrade","c":"downgrade"})
        # Expected arrivals from open investigations count too.
        out=allocate([deep("a")],avail=0.5,spent=0,budget=0.5,est=self.EST,active=False,future=4)
        self.assertEqual(out,{"a":"downgrade"})
        # Exhausted: skipped (the thread moves on to proof or audit), never left pending.
        self.assertEqual(allocate([deep("a")],avail=0.05,spent=0.9,budget=1,est=self.EST,active=False),{"a":"skip"})
        # The first is funded (focused); one that no longer fits waits for actual costs.
        self.assertEqual(allocate([deep("a"),deep("b")],avail=0.15,spent=0,budget=1,est=self.EST,active=False),{"a":"downgrade","b":"hold"})

    def test_budget_cap_holds_depth_after_triage(self):
        triage={"kind":"TRIAGE","key":"exploitability","id":"t1","data":{"attacker":"any_user","reachability":"traced",
            "impact_rung":6,"signal":"strong","likelihood":"high","lenses":[1,2,3,4,5,6],"dimensions":["authz","dataflow"]}}
        nxt,plan=next_research("tryharder",{"policy":"adaptive","depth":"deep","route":["investigate","tryharder"]},[triage],False)
        self.assertEqual((nxt,plan["depth"]),("escalate","deep"))
        nxt,plan=next_research("tryharder",{"policy":"adaptive","depth":"focused","depth_cap":"focused","route":["investigate","tryharder"]},[triage],False)
        # Capped below deep, a critical thread keeps the light tier (ZeroDayEater gates) instead of the full one.
        self.assertEqual((nxt,plan["depth"],plan["tier"]),("escalate","focused","C"))
        self.assertIn("stage budget",plan["reason"])

    def test_budget_options_are_validated(self):
        self.assertEqual(normalize_budgets({"investigate":12,"escalate":None}),{"investigate":12.0,"escalate":None})
        for bad in ({"validate":3},{"investigate":-1},{"investigate":"ten"},{"investigate":True},[1]):
            with self.assertRaises(ValueError):normalize_budgets(bad)
        self.assertEqual(stage_budgets({"options":{"stage_budgets":{"investigate":15}}})["investigate"],15.0)
        self.assertEqual(stage_budgets({"options":{}})["tryharder"],10.0)

    def test_cost_estimates_learn_from_this_scan(self):
        rows=[{"stage":"investigate","state":"done","cost":c,"depth":None} for c in (0.02,0.04,0.06)]
        self.assertAlmostEqual(cost_estimates(rows)[("investigate",None)],0.04)
        self.assertEqual(cost_estimates(rows[:2])[("investigate",None)],STAGE_COST_PRIOR[("investigate",None)])

    def test_screen_answers_need_a_cited_control_to_refute(self):
        d={"leads":[{"id":"a"},{"id":"b"},{"id":"c"}]}
        cite=lambda refs:[r for r in refs if r.get("file")=="service.py"]
        answer={"leads":[
            {"id":"a","verdict":"refuted","reason":"Ownership is checked before the lookup on every path.","control":[{"file":"service.py","start":1,"end":2}]},
            {"id":"b","verdict":"refuted","reason":"Ownership is checked before the lookup on every path."},
            {"id":"zz","verdict":"investigate","reason":"Unknown lead id should be reported back."}]}
        verdicts,problems,outstanding=check_screen(d,answer,cite)
        self.assertEqual(set(verdicts),{"a"});self.assertEqual(verdicts["a"]["control"],[{"file":"service.py","start":1,"end":2}])
        self.assertEqual(outstanding,["b","c"])
        self.assertTrue(any("control" in p for p in problems));self.assertTrue(any("not a task.leads id" in p for p in problems))
        short={"leads":[{"id":"c","verdict":"no_impact","reason":"fine"}]}
        self.assertTrue(any("specific" in p for p in check_screen(d,short,cite)[1]))

    def test_closed_critical_or_unauthenticated_leads_are_always_audited(self):
        self.assertTrue(screen_audit_due("x",{"impact_rung":6},{"verdict":"refuted"}))
        self.assertTrue(screen_audit_due("x",{"impact_rung":1,"exposure":"unauthenticated"},{"verdict":"no_impact"}))
        sampled=[screen_audit_due(f"lead-{i}",{"impact_rung":2},{"verdict":"refuted"}) for i in range(600)]
        self.assertTrue(0.5/SCREEN_AUDIT_EVERY<sum(sampled)/len(sampled)<2.0/SCREEN_AUDIT_EVERY)
        self.assertEqual(sampled,[screen_audit_due(f"lead-{i}",{"impact_rung":2},{"verdict":"refuted"}) for i in range(600)])


class BudgetEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def mapped(self,transport,leads=LEADS,**kw):
        """A paused assessment whose mapping finished with these leads pending (like a scan planned before screening)."""
        (self.repo/"service.py").write_text(SERVICE)
        # Screening and budget mechanics on their own; batched research has its own tests (test_batch.py).
        s=self.session(transport,**{"batching":False,**kw});sid=s["id"]
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        atomic(self.store.session_dir(sid)/"inventory.json",source.index)
        self.store.patch(sid,source_digest=digest(source.index),inventory_count=len(source.index),mapping={"complete":True,"step":"done"})
        sv=self.store.task(sid,"survey",{"name":"Architecture survey"},key="survey")
        self.store.set_task(sv,"done",{"name":"Architecture survey","disposition":"completed","survey":{"components":[
            {"name":"app","kind":"service","paths":["service.py"],"exposure":"authenticated"}],"critical_files":[],"conventions":[]}})
        ids={}
        for name,line,rung,exposure in leads:
            entry=f"service.py:{line}";sink=f"service.py:{line+1}"
            pair={"entrypoint":entry,"sink":sink,"actor":"tenant user","exposure":exposure,"impact_rung":rung,"question":f"Abuse {name}?"}
            data={"name":name,"actor":"tenant user","boundary":"tenant","files":["service.py"],"turn":0,"observations":[],"priority":5,
                "depends_on":[],"evidence":[{"file":"service.py","start":line,"end":line+1}],"questions":[{"actor":"tenant user","question":f"Abuse {name}?"}],
                "plan":{"policy":"adaptive","impact_rung":rung,"mapping_rung":rung,"attacker":exposure},"site":entry,"pairs":[pair],
                "entrypoint":entry,"entrypoints":[entry],"sink":sink,"question":f"Abuse {name}?","impact_rung":rung,"exposure":exposure,
                "hops":[{"file":"service.py","start":line,"end":line,"fact":"handler takes an id"},{"file":"service.py","start":line+1,"end":line+1,"fact":"store access"}]}
            ids[name]=self.store.task(sid,"investigate",data,key=["lead",name])
        self.store.patch(sid,status="paused")
        return sid,ids

    def resume_and_run(self,sid,**kw):
        with patch.object(self.engine,"start"):self.engine.resume(sid,**kw)
        self.engine.run(sid,threading.Event())
        return {t["id"]:t for t in self.store.tasks(sid)}

    def asked(self,stage):
        out=[]
        for r in self.transport.requests:
            c=json.loads(r["prompt"].split("\nCONTEXT DATA:\n",1)[1])
            if c["stage"]==stage:out.append(c["task"].get("name"))
        return out

    def test_screening_closes_defended_leads_and_investigates_the_rest(self):
        sid,ids=self.mapped(ScreenFake())
        tasks=self.resume_and_run(sid)
        self.assertEqual(self.store.session(sid)["status"],"completed")
        screens=[t for t in tasks.values() if t["stage"]=="screen"]
        self.assertEqual(len(screens),1);self.assertEqual(len(screens[0]["data"]["leads"]),5)
        # The screen call saw every lead's entry and sink lines.
        packet=self.transport.screens[0]["source_packet"]
        self.assertTrue(any(e["file"]=="service.py" and e["start"]<=9<=e["end"] for e in packet))
        for name,verdict in (("refute-read","refuted"),("noimpact-export","no_impact")):
            d=tasks[ids[name]]["data"]
            self.assertEqual((tasks[ids[name]]["state"],d["disposition"],d["screen"]["verdict"]),("done","screened_out",verdict))
        self.assertEqual(tasks[ids["refute-read"]]["data"]["screen"]["control"],CONTROL)
        # Only surviving leads got a full (paid) investigation.
        self.assertEqual(sorted(set(self.asked("investigate"))),["inv-admin","inv-delete","inv-write"])
        # A closed critical/high lead is always independently audited, with the control it was closed on.
        self.assertNotEqual(tasks[ids["refute-read"]]["data"]["audit"],"sampled_out")
        audits=[t for t in tasks.values() if t["stage"]=="observer" and t["data"].get("leads")]
        lead=next(l for t in audits for l in t["data"]["leads"] if l["thread"]==ids["refute-read"])
        self.assertEqual(lead["closed_after"],"screen");self.assertEqual(lead["screen"]["control"],CONTROL)
        coverage=json.loads((self.store.session_dir(sid)/"coverage.json").read_text())
        self.assertEqual(coverage["research_budget"]["screened_leads"],{"refuted":1,"no_impact":1,"investigate":3})
        self.assertIn("## Research budget",(self.store.session_dir(sid)/"report.md").read_text())

    def test_one_corrective_turn_for_leads_without_a_verdict(self):
        sid,ids=self.mapped(ScreenFake(drop_first=True))
        tasks=self.resume_and_run(sid)
        screen=next(t for t in tasks.values() if t["stage"]=="screen")
        self.assertEqual(len(self.transport.screens),2)
        self.assertTrue(screen["data"]["screen_feedback_given"])
        self.assertEqual(len(screen["data"]["screen_results"]),5)
        self.assertEqual(tasks[ids["refute-read"]]["data"]["disposition"],"screened_out")

    def test_an_exhausted_budget_defers_work_and_resume_with_more_budget_finishes_it(self):
        sid,ids=self.mapped(ScreenFake(),stage_budgets={"investigate":0})
        tasks=self.resume_and_run(sid)
        self.assertEqual(self.store.session(sid)["status"],"completed_with_warnings")
        self.assertEqual({tasks[i]["state"] for i in ids.values()},{"budget_deferred"})
        self.assertEqual(self.transport.screens,[]);self.assertEqual(self.asked("investigate"),[])
        # Closure is OPEN without a model call while work is deferred.
        self.assertEqual(self.asked("closure"),[])
        self.assertIn("raise the budget",tasks[ids["inv-write"]]["data"]["reason"])
        tasks=self.resume_and_run(sid,budgets={"investigate":None})
        self.assertEqual(self.store.session(sid)["status"],"completed")
        self.assertEqual(len(self.transport.screens),1)
        self.assertEqual({tasks[i]["state"] for i in ids.values()},{"done"})

    def test_a_tight_budget_funds_the_highest_impact_leads_first(self):
        # Every call costs $0.05: the screen, then two investigations fit $0.20; the lowest-impact survivor is deferred.
        usage={"input_tokens":100000,"output_tokens":0}
        # The budget is a target: work stops at BUDGET_CEILING x target, here exactly $0.20.
        sid,ids=self.mapped(ScreenFake(usage=usage),stage_budgets={"investigate":0.2/BUDGET_CEILING})
        tasks=self.resume_and_run(sid)
        self.assertEqual(tasks[ids["inv-admin"]]["state"],"budget_deferred")
        self.assertEqual({tasks[ids[n]]["state"] for n in ("inv-write","inv-delete")},{"done"})
        spent=sum(self.store.task_costs(sid).get(t["id"],0) for t in tasks.values() if t["stage"] in ("screen","investigate"))
        self.assertLessEqual(spent,0.2)

    def test_resume_screens_a_pre_screening_scan_and_replays_received_work(self):
        sid,ids=self.mapped(ScreenFake())
        # One lead already has an answered call from the previous run: it replays, unscreened and without a model call.
        lead=self.store.get_task(sid,ids["inv-write"])
        request={"prompt":"policy\nCONTEXT DATA:\n"+json.dumps({"stage":"investigate","task":{"name":"inv-write"},"source_packet":[]}),
            "model":"composer-2.5","params":[],"stage":"investigate","continuation":{"turn":0,"retry_generation":0}}
        action=self.store.prepare(sid,lead["id"],request)
        self.store.response(action["id"],{"text":json.dumps({"action":"read","file":"service.py","start":3,"end":4}),
            "usage":{"input_tokens":10,"output_tokens":5}},0.001)
        tasks=self.resume_and_run(sid)
        screened={l["id"] for t in tasks.values() if t["stage"]=="screen" for l in t["data"]["leads"]}
        self.assertNotIn(ids["inv-write"],screened);self.assertIn(ids["inv-delete"],screened)
        self.assertEqual(next(a for a in self.store.actions(sid) if a["id"]==action["id"])["state"],"committed")
        # The answered first turn was not asked again.
        turns=[r["continuation"]["turn"] for r in self.transport.requests
            if json.loads(r["prompt"].split("\nCONTEXT DATA:\n",1)[1])["task"].get("name")=="inv-write" and r["stage"]=="investigate"]
        self.assertTrue(turns);self.assertNotIn(0,turns)
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def test_fewer_leads_than_a_batch_are_investigated_directly(self):
        sid,ids=self.mapped(ScreenFake(),leads=LEADS[2:4])
        tasks=self.resume_and_run(sid)
        self.assertFalse(any(t["stage"]=="screen" for t in tasks.values()))
        self.assertEqual({tasks[i]["data"]["screen"]["verdict"] for i in ids.values()},{"unscreened"})

    def test_exhaustive_depth_never_screens(self):
        sid,ids=self.mapped(ScreenFake(),depth_policy="exhaustive")
        self.engine.plan_screens(sid,self.store.tasks(sid),set())
        self.assertFalse(any(t["stage"]=="screen" for t in self.store.tasks(sid)))

    def research_task(self,sid,stage,depth,finding=False):
        thread=self.store.task(sid,"investigate",{"name":"lead"},key=["root",stage,finding])
        self.store.set_task(thread,"done",{"name":"lead","files":["service.py"],"disposition":"completed"})
        if finding:
            self.store.save_finding({"id":"f1","session":sid,"thread":thread,"title":"t","file":"service.py","line_start":2,
                "trace":[{"file":"service.py","start":1,"end":2}],"status":"candidate","kind":"standalone"})
        plan={"policy":"adaptive","depth":depth,"route":["investigate","tryharder"] if stage=="tryharder" else ["investigate","tryharder","escalate"],
            "lenses":[1,2,3,4,5,6],"impact_rung":6}
        tid=self.store.task(sid,stage,{"name":"lead","files":["service.py"],"thread":thread,"turn":0,"observations":[],"plan":plan},key=[stage,thread])
        return tid,thread

    def test_skipped_research_routes_the_thread_onward(self):
        sid,_=self.mapped(ScreenFake(),leads=[])
        tid,thread=self.research_task(sid,"escalate","deep",finding=True)
        self.assertTrue(self.engine.apply_budget(sid,tid,"skip","escalate",10.0,10.0))
        t=self.store.get_task(sid,tid)
        self.assertEqual((t["state"],t["data"]["disposition"]),("done","budget_skipped"))
        self.assertEqual(t["data"]["routing"]["route"],["investigate","tryharder","reproduce"])
        repro=next(x for x in self.store.tasks(sid) if x["stage"]=="reproduce")
        self.assertEqual(repro["data"]["plan"]["candidate_ids"],["f1"]);self.assertEqual(repro["data"]["depends_on"],[tid])
        # Without a candidate the lead is closed for independent audit instead.
        tid2,_=self.research_task(sid,"tryharder","deep")
        self.engine.apply_budget(sid,tid2,"skip","tryharder",10.0,10.0)
        t2=self.store.get_task(sid,tid2)
        self.assertEqual((t2["data"]["audit"],t2["data"]["routing"]["route"]),("pending",["investigate"]))

    def test_downgrade_caps_depth(self):
        sid,_=self.mapped(ScreenFake(),leads=[])
        tid,_=self.research_task(sid,"tryharder","deep")
        self.engine.apply_budget(sid,tid,"downgrade","tryharder",9.0,10.0)
        plan=self.store.get_task(sid,tid)["data"]["plan"]
        self.assertEqual((plan["depth"],plan["depth_cap"],plan["budget_downgraded"]),("focused","focused",True))

    def test_task_costs_match_the_action_table(self):
        sid,ids=self.mapped(ScreenFake(),leads=LEADS[:1])
        tid=ids["refute-read"]
        a=self.store.prepare(sid,tid,{"p":1});self.store.response(a["id"],{"text":"{}"},0.25)
        self.assertEqual(self.store.task_costs(sid),{tid:0.25})
        b=self.store.prepare(sid,tid,{"p":2})
        self.assertEqual(self.store.task_costs(sid,with_open=True),({tid:0.25},{tid}))
        self.store.response(b["id"],{"text":"{}"},0.5);self.store.commit(a["id"],tid,self.store.get_task(sid,tid)["data"])
        self.assertEqual(self.store.task_costs(sid),{tid:0.75})

    def test_screen_prompt_carries_contract_and_lead_sources(self):
        sid,ids=self.mapped(ScreenFake())
        self.engine.plan_screens(sid,self.store.tasks(sid),set())
        screen=next(t for t in self.store.tasks(sid) if t["stage"]=="screen")
        s=self.store.session(sid);source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        c=context_packet("screen",screen,s,source,[],[],self.store.tasks(sid),[],[],[],{})
        text=prompt("screen",c,tools=True)
        self.assertIn("Screen a batch of leads",text);self.assertIn("refuted|no_impact|investigate",text)
        self.assertNotIn("depends_on",json.dumps(c["task"]))
        self.assertEqual(len(c["task"]["leads"]),5)
        self.assertTrue(any(e["file"]=="service.py" for e in c["source_packet"]))


if __name__=="__main__":unittest.main()
