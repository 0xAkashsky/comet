"""Adaptive research depth, source-level exploit proof and duplicate merging (offline, scripted model)."""
import json
import tempfile
import threading
import unittest
from pathlib import Path
from comet.engine import Engine,urgency,boundary_priority,correction_plan
from comet.skills import (triage_depth,next_research,validate_record,missing,candidate_leads,merge_duplicate,exploit_score)
from comet.state import Store,close_all
from comet.source import Sources
from workflow_fixture import WorkflowFake,record,TRACE,CANDIDATE,DEEP,CLOSE,FOCUSED

BOUNDARY=[{"name":"read document","actor":"tenant user","boundary":"tenant","files":["service.py"],
    "question":"Foreign tenant document?","evidence":TRACE,"impact_rung":4,"exposure":"tenant_user","sink":"service.py:2"}]


def triage(**data):return {"kind":"TRIAGE","key":"exploitability","data":{**DEEP,**data}}


class DepthRulesTests(unittest.TestCase):
    def test_triage_depth_is_deterministic_and_deep_only_for_critical_or_high(self):
        # Deep research (18 lenses + ZeroDayEater) only for reachable critical/high leads without a proven exploit.
        self.assertEqual(triage_depth(triage(impact_rung=6),False)[0],"deep")
        self.assertEqual(triage_depth(triage(impact_rung=5),True)[0],"deep")
        self.assertEqual(triage_depth(triage(impact_rung=7),True,proven=True)[0],"close")
        self.assertEqual(triage_depth(triage(impact_rung=6),True,deep_taken=True)[0],"focused")
        self.assertEqual(triage_depth(triage(impact_rung=6,signal="none"),False)[0],"close")
        self.assertEqual(triage_depth(triage(impact_rung=6,reachability="unreachable"),False)[0],"close")
        # Below critical/high: candidates get an exploit proof (focused); leads without one close after an audit.
        self.assertEqual(triage_depth(triage(),True)[0],"focused")
        self.assertEqual(triage_depth(triage(),False)[0],"close")
        self.assertEqual(triage_depth(triage(reachability="unreachable"),True)[0],"focused")
        self.assertEqual(triage_depth(None,False)[0],"close")
        self.assertEqual(triage_depth(triage(signal="none",impact_rung=1),False,"exhaustive")[0],"deep")
        self.assertEqual(triage_depth(triage(signal="none",impact_rung=1),False,floor="focused")[0],"focused")

    def test_triage_rung_cannot_drop_below_mapping_rung_without_a_cited_blocking_control(self):
        plan={"policy":"adaptive","mapping_rung":6}
        self.assertEqual(triage_depth(triage(impact_rung=2),False,plan=plan)[0],"deep")
        self.assertEqual(triage_depth(triage(impact_rung=2,blocking_control="auth.py:12 [Authorize] on the controller"),False,plan=plan)[0],"close")
        # With no usable triage the mapping estimate stands: a critical/high lead still gets deep research.
        self.assertEqual(triage_depth(None,False,plan=plan)[0],"deep")

    def test_focused_plan_narrows_lenses_and_checks_but_deep_keeps_full_contract(self):
        focused={"policy":"adaptive","depth":"focused","lenses":[3,1,4,15,9,2],"dimensions":["authz","state"]}
        self.assertEqual(missing("tryharder",[],focused),[f"TH:{i}" for i in (3,1,4,15,9,2)])
        checks=[s for s in missing("escalate",[],focused) if s.startswith("CHECK:")]
        # Gate passes (1 existence, 2 reachability, 9 attacker) come first for the chosen dimensions.
        self.assertEqual(checks,[f"CHECK:{d}:{i}" for d in ("authz","state") for i in (1,2,9)])
        deep={"policy":"adaptive","depth":"deep"}
        self.assertEqual(len(missing("tryharder",[],deep)),18)
        self.assertEqual(len([s for s in missing("escalate",[],deep) if s.startswith("CHECK:")]),30)
        self.assertEqual(len([s for s in missing("escalate",[],{"policy":"exhaustive","depth":"deep"}) if s.startswith("CHECK:")]),100)
        # Too few lenses never silently shrinks the contract.
        self.assertEqual(len(missing("tryharder",[],{**focused,"lenses":[1,2]})),18)
        # Legacy (no plan) contract is unchanged.
        self.assertIn("TEST:plan",missing("reproduce",[]))
        # Mapping stages are validated structurally (comet/mapping.py), never by a record floor.
        for stage in ("survey","outline","trace","sweep","coverage"):
            self.assertEqual(missing(stage,[]),[]);self.assertEqual(missing(stage,[],{"policy":"adaptive"}),[])
        self.assertEqual(missing("reproduce",[],{"candidate_ids":["f1"],"test_runtime":False}),["EXPLOIT:f1"])
        self.assertEqual(missing("reproduce",[],{"candidate_ids":["f1"],"test_runtime":True}),["TEST:plan","EXPLOIT:f1"])

    def test_research_funnel_routes_to_deep_research_exploit_proof_review_or_audit(self):
        rows=lambda **kw:[{**triage(**kw),"id":"t"}]
        # Critical/high, unproven: deep research.
        nxt,plan=next_research("investigate",{"policy":"adaptive","impact_rung":6},rows(impact_rung=6),False)
        self.assertEqual((nxt,plan["depth"],plan["route"]),("tryharder","deep",["investigate","tryharder"]))
        # Below critical/high with a candidate: exploit proof, then the merged independent review.
        nxt,plan=next_research("investigate",{"policy":"adaptive"},rows(),True)
        self.assertEqual((nxt,plan["route"],plan["review"]),("reproduce",["investigate","reproduce"],"merged"))
        # Already proven: straight to independent review, whatever the rung.
        nxt,plan=next_research("investigate",{"policy":"adaptive"},rows(impact_rung=7),True,proven=True)
        self.assertEqual((nxt,plan["route"]),("review",["investigate"]))
        # No candidate below critical/high and no signal: batched closed-lead audit.
        nxt,plan=next_research("investigate",{"policy":"adaptive"},rows(signal="none",likelihood="low"),False)
        self.assertEqual((nxt,plan["review"]),("audit","audit"))
        # A reachable medium lead with signal: the light deep pass (tier C), then ZeroDayEater gates.
        nxt,plan=next_research("investigate",{"policy":"adaptive"},rows(),False)
        self.assertEqual((nxt,plan["depth"],plan["tier"]),("tryharder","focused","C"))
        self.assertEqual(next_research("tryharder",plan,rows(),False)[0],"escalate")
        # Critical tiers: A for rung 6+ or unauthenticated rung 5, B for other rung 5.
        self.assertEqual(next_research("investigate",{"policy":"adaptive"},rows(impact_rung=7),False)[1]["tier"],"A")
        self.assertEqual(next_research("investigate",{"policy":"adaptive"},rows(impact_rung=5,attacker="unauthenticated"),False)[1]["tier"],"A")
        self.assertEqual(next_research("investigate",{"policy":"adaptive"},rows(impact_rung=5),False)[1]["tier"],"B")
        nxt,plan=next_research("tryharder",{"policy":"adaptive","depth":"deep","route":["investigate","tryharder"]},rows(impact_rung=6),False)
        self.assertEqual(nxt,"escalate")
        self.assertEqual(next_research("escalate",{"policy":"adaptive","depth":"deep"},rows(impact_rung=6),True)[0],"reproduce")
        self.assertEqual(next_research("escalate",{"policy":"adaptive","depth":"deep"},rows(impact_rung=6),False)[0],"audit")
        # A deepened thread is never reduced.
        nxt,plan=next_research("tryharder",{"policy":"adaptive","depth":"deep"},rows(signal="none",impact_rung=2),False)
        self.assertEqual((nxt,plan["depth"]),("escalate","deep"))

    def test_audit_correction_cannot_reclose_below_audited_depth(self):
        self.assertEqual(correction_plan({"policy":"adaptive","depth":"close"},"investigate")["min_depth"],"focused")
        self.assertEqual(correction_plan({"policy":"adaptive","depth":"deep"},"investigate")["min_depth"],"deep")
        kept=correction_plan({"policy":"adaptive","depth":"focused","route":["investigate","tryharder"]},"escalate")
        self.assertEqual(kept["route"],["investigate","tryharder","escalate"])

    def test_medium_audit_correction_reinvestigates_once_without_the_deep_pass(self):
        rows=lambda **kw:[{**triage(**kw),"id":"t"}]
        plan=correction_plan({"policy":"adaptive","depth":"focused","tier":"C","impact_rung":4},"investigate")
        plan.update(depth_cap="close",cap_reason="a medium-impact audit correction")
        nxt,routed=next_research("investigate",plan,rows(impact_rung=4),False)
        self.assertEqual((nxt,routed["depth"]),("audit","close"));self.assertNotIn("tier",routed)
        self.assertIn("medium-impact audit correction",routed["reason"])
        self.assertEqual(next_research("investigate",plan,rows(impact_rung=4),True)[0],"reproduce")

    def test_gate_checks_close_unreachable_dimensions_and_open_reachable_ones(self):
        deep={"policy":"adaptive","depth":"deep"}
        def check(key,score):r=record("CHECK",key);r["data"]["score"]=score;return r
        rows=[check(f"authz:{i}","ok") for i in (1,2,9)]+[check("parser:1","na"),check("parser:2","ok"),check("parser:9","ok")]
        rows+=[check("state:1","ok"),check("state:2","na")]
        left=[s for s in missing("escalate",rows,deep) if s.startswith("CHECK:")]
        self.assertIn("CHECK:authz:3",left);self.assertEqual(len([s for s in left if s.startswith("CHECK:authz:")]),7)
        self.assertFalse([s for s in left if s.startswith("CHECK:parser:")])
        self.assertFalse([s for s in left if s.startswith("CHECK:state:")])
        # 7 dimensions still need their gates; nothing deeper is demanded for them yet.
        self.assertEqual(len(left),7+7*3)

    def test_triage_and_exploit_records_are_strictly_validated(self):
        cite=[{"file":"service.py","start":1,"end":2}]
        validate_record(record("TRIAGE","exploitability"),cite,[])
        bad=record("TRIAGE","exploitability");bad["data"]["impact_rung"]=9;bad["data"]["lenses"]=[1,1,2]
        with self.assertRaisesRegex(ValueError,"impact_rung.*lenses"):validate_record(bad,cite,[])
        validate_record(record("EXPLOIT","f1"),cite,[])
        thin=record("EXPLOIT","f1");thin["data"]["steps"]=thin["data"]["steps"][:1]
        with self.assertRaisesRegex(ValueError,">=2 ordered hops"):validate_record(thin,cite,[])
        cls=record("CLS","decision");del cls["data"]["exploit_path_sound"]
        with self.assertRaisesRegex(ValueError,"explicit boolean"):validate_record(cls,cite,[])

    def test_scheduler_runs_highest_impact_first_and_closure_last(self):
        def t(stage,rung=None):return {"stage":stage,"data":{"plan":{"impact_rung":rung}} if rung is not None else {}}
        ordered=sorted([t("closure"),t("investigate",1),t("trace"),t("escalate",6),t("investigate",4),t("outline")],key=urgency)
        # Mapping phases first (every later phase waits on them), then research by impact, closure last.
        self.assertEqual([(x["stage"],(x["data"].get("plan") or {}).get("impact_rung")) for x in ordered],
            [("outline",None),("trace",None),("escalate",6),("investigate",4),("investigate",1),("closure",None)])
        self.assertLess(boundary_priority({"impact_rung":6,"exposure":"unauthenticated"}),boundary_priority({"impact_rung":2,"exposure":"admin"}))

    def test_exploit_score_ranks_exposure_impact_likelihood_and_proof(self):
        strong=exploit_score({"status":"source_proven","likelihood":"realistic"},triage(attacker="unauthenticated",impact_rung=7))
        weak=exploit_score({"status":"path_traced","likelihood":"unlikely"},triage(attacker="admin",impact_rung=2))
        self.assertGreater(strong,80);self.assertLess(weak,10)


class DuplicateTests(unittest.TestCase):
    def test_restated_issue_merges_into_one_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo=Path(tmp)/"repo";repo.mkdir()
            (repo/"service.py").write_text("\n".join(f"line{i}" for i in range(1,30))+"\n")
            source=Sources(repo,Path(tmp)/"snap");source.inventory()
            evidence=[{"file":"service.py","start":1,"end":29,"sha256":source.index["service.py"]["sha256"]}]
            first={**CANDIDATE,"cwe":"CWE-639","line_start":2,"trace":[{"file":"service.py","start":1,"end":5}]}
            saved=candidate_leads({"findings":[first]},"investigate","s","t1",source,evidence)
            self.assertEqual(len(saved),1)
            again={**first,"title":"Cross-tenant document read (IDOR)","cwe":"CWE-862","line_start":6,
                "trace":[{"file":"service.py","start":4,"end":8}]}
            other={**first,"title":"SQL injection","cwe":"CWE-89","line_start":6,"trace":[{"file":"service.py","start":4,"end":8}]}
            leads=candidate_leads({"findings":[again,other]},"tryharder","s","t2",source,evidence,saved)
            self.assertEqual(leads[0]["id"],saved[0]["id"]);self.assertNotEqual(leads[1]["id"],saved[0]["id"])
            merged,changed=merge_duplicate(saved[0],leads[0])
            self.assertTrue(changed);self.assertEqual(merged["related_claims"][0]["title"],again["title"])
            self.assertFalse(merge_duplicate(merged,leads[0])[1])


class DepthEngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.repo=self.root/"repo";self.repo.mkdir()
        (self.repo/"service.py").write_text("def read(user, docs, id):\n    return docs[id]\n")
        self.store=Store(self.root/"state")
    def tearDown(self):close_all();self.tmp.cleanup()
    def run_scan(self,model,**kw):
        self.engine=Engine(self.store,model);s=self.engine.create(self.repo,**kw)
        self.engine.run(s["id"],threading.Event());return s["id"]
    def counts(self,sid):
        rows=self.store.workflow(sid)
        return {k:sum(r["kind"]==k for r in rows) for k in ("TH","CHECK","TRIAGE","EXPLOIT","MAP","RECON")}

    def test_audit_corrections_scale_with_impact(self):
        self.engine=Engine(self.store,WorkflowFake());sid=self.engine.create(self.repo)["id"]
        def violate(rung,generation=0,**verdict):
            thread=f"T-{rung}-{generation}-{sorted(verdict.items())}"
            owner={"name":"lead","thread":thread,"correction_generation":generation,
                "plan":{"policy":"adaptive","depth":"close","impact_rung":rung}}
            before={t["id"] for t in self.store.tasks(sid)}
            reopened=self.engine.apply_violation(sid,{"id":"a"+thread},{"id":"o"+thread,"stage":"observer"},owner,thread,
                {"verdict":"VIOLATION","directive":"recheck the enforcer",**verdict},[],[],[])
            return reopened,owner,[t for t in self.store.tasks(sid) if t["id"] not in before]
        # Low impact: no new research, left open for manual review.
        reopened,owner,new=violate(1)
        self.assertFalse(reopened);self.assertEqual(new,[]);self.assertIn("low-impact",owner["unresolved_reason"])
        # An overstated rung corrected by the auditor to low impact does not buy more research either.
        self.assertFalse(violate(7,impact_rung=1,triage_honest=False)[0])
        # Understated: the auditor's honest rung decides, and the correction researches at that rung.
        reopened,owner,new=violate(1,impact_rung=6,triage_honest=False)
        self.assertTrue(reopened);self.assertEqual(new[0]["data"]["plan"]["impact_rung"],6);self.assertNotIn("depth_cap",new[0]["data"]["plan"])
        # Medium: one re-investigation capped at close (no TryHarder/ZeroDayEater), then left open.
        reopened,owner,new=violate(4)
        self.assertTrue(reopened);self.assertEqual((new[0]["stage"],new[0]["data"]["plan"]["depth_cap"]),("investigate","close"))
        reopened,owner,new=violate(4,generation=1)
        self.assertFalse(reopened);self.assertEqual(new,[]);self.assertIn("after 1 correction",owner["unresolved_reason"])
        # Critical/high: up to three correction cycles.
        self.assertTrue(violate(6,generation=2)[0]);self.assertFalse(violate(6,generation=3)[0])

    def test_low_signal_thread_closes_after_audit_without_lenses_or_checks(self):
        sid=self.run_scan(WorkflowFake(boundaries=BOUNDARY,triage=CLOSE))
        stages=[t["stage"] for t in self.store.tasks(sid)]
        self.assertNotIn("tryharder",stages);self.assertNotIn("escalate",stages);self.assertIn("observer",stages)
        c=self.counts(sid)
        self.assertEqual((c["TH"],c["CHECK"],c["TRIAGE"],c["RECON"],c["MAP"]),(0,0,1,0,0))

    def test_lead_below_critical_without_findings_closes_after_one_batched_audit(self):
        sid=self.run_scan(WorkflowFake(boundaries=BOUNDARY,triage={**FOCUSED,"signal":"none","likelihood":"low"}))
        stages=[t["stage"] for t in self.store.tasks(sid)]
        self.assertNotIn("tryharder",stages);self.assertNotIn("escalate",stages)
        audit=next(t for t in self.store.tasks(sid) if t["stage"]=="observer")
        self.assertEqual(audit["data"]["plan"],{"batch":True});self.assertEqual(len(audit["data"]["threads"]),1)
        self.assertEqual(list(audit["data"]["audit_results"].values())[0]["verdict"],"OK")
        self.assertEqual((self.counts(sid)["TH"],self.counts(sid)["CHECK"]),(0,0))
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def test_candidate_below_critical_gets_exploit_proof_and_review_without_deep_research(self):
        sid=self.run_scan(WorkflowFake(candidate=True,triage=FOCUSED))
        c=self.counts(sid);stages=[t["stage"] for t in self.store.tasks(sid)]
        self.assertEqual((c["TH"],c["CHECK"],c["EXPLOIT"]),(0,0,1))
        self.assertIn("validate",stages);self.assertNotIn("observer",stages)

    def test_finding_with_cited_exploit_goes_straight_to_review(self):
        model=WorkflowFake(candidate=True,report=True,triage={**DEEP,"impact_rung":6})
        real=model.finished
        def with_exploit(stage,c=None):
            obj=real(stage,c)
            if stage=="investigate":
                exploit=record("EXPLOIT","x")["data"]
                obj["findings"]=[{**CANDIDATE,"exploit":{k:exploit[k] for k in ("attacker","steps","missing_control","effect","production_likelihood")}}]
            return obj
        model.finished=with_exploit
        sid=self.run_scan(model)
        stages=[t["stage"] for t in self.store.tasks(sid)]
        # Proven at investigation: no deep research, no separate exploit stage, no separate Observer.
        for stage in ("tryharder","escalate","reproduce","observer"):self.assertNotIn(stage,stages)
        f=self.store.records("findings",sid)[0]
        self.assertEqual(f["status"],"source_proven");self.assertTrue(f["reportable"])

    def test_exhaustive_policy_keeps_original_full_depth(self):
        sid=self.run_scan(WorkflowFake(boundaries=BOUNDARY,triage=CLOSE),depth_policy="exhaustive")
        c=self.counts(sid)
        # Exhaustive research depth is unchanged; mapping is never record-padded (no RECON/MAP rows).
        self.assertEqual((c["TH"],c["CHECK"],c["RECON"]),(18,100,0))

    def test_source_proven_exploit_is_reportable_without_execution(self):
        sid=self.run_scan(WorkflowFake(candidate=True,report=True,triage={**DEEP,"impact_rung":6}))
        f=self.store.records("findings",sid)[0]
        self.assertEqual(f["status"],"source_proven");self.assertTrue(f["reportable"]);self.assertEqual(f["proof"],"source_trace")
        self.assertGreater(f["exploit_score"],0);self.assertIn("lookup without tenant predicate",f["exploit_scenario"])
        self.assertEqual((self.counts(sid)["TH"],self.counts(sid)["CHECK"]),(18,100))
        sarif=json.loads((self.store.session_dir(sid)/"report.sarif").read_text(encoding="utf-8"))
        result=sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"],"error");self.assertEqual(result["properties"]["proof"],"source_trace")

    def test_gap_and_not_applicable_checks_still_reach_independent_review(self):
        # Pilot finding: honest gap/na checks used to block the Classifier forever, leaving a real IDOR a candidate.
        model=WorkflowFake(candidate=True,report=True,triage={**DEEP,"impact_rung":6})
        real=model.run
        def mixed(request,action,store,sid,stop):
            out=real(request,action,store,sid,stop);obj=json.loads(out["text"])
            for i,r in enumerate(obj.get("records",[])):
                if r["kind"]=="CHECK":r["data"]["score"]=("na","gap","ok")[i%3]
            return {**out,"text":json.dumps(obj)}
        model.run=mixed
        sid=self.run_scan(model)
        checks=[r for r in self.store.workflow(sid) if r["kind"]=="CHECK"]
        self.assertTrue(any(r["data"]["score"]=="gap" for r in checks) and any(r["data"]["score"]=="na" for r in checks))
        self.assertIn("validate",[t["stage"] for t in self.store.tasks(sid)])
        f=self.store.records("findings",sid)[0]
        self.assertEqual(f["status"],"source_proven");self.assertTrue(f["reportable"])

    def test_classifier_report_without_exploit_proof_stays_unproven(self):
        model=WorkflowFake(candidate=True,report=True)
        real=model.run
        def no_exploit(request,action,store,sid,stop):
            c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
            if c["stage"]=="reproduce":
                model.calls+=1
                return {"text":json.dumps({"action":"done","reason":"no proof"}),"usage":{}}
            return real(request,action,store,sid,stop)
        model.run=no_exploit
        sid=self.run_scan(model)
        f=self.store.records("findings",sid)[0]
        self.assertFalse(f.get("reportable"));self.assertNotIn(f["status"],("source_proven","reproduced"))


if __name__=="__main__":unittest.main()
