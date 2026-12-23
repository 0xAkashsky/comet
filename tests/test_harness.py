"""Transport resilience, host tools, location-merged leads and lean context (offline; no model calls)."""
import json
import threading
import unittest
from unittest.mock import patch
import test_core as core
from test_core import Fake
from workflow_fixture import record,TRACE,DEEP
from comet.pricing import call_cost
from comet.cursor import RunWatch,run_status,safe_cancel,NO_PROGRESS_ATTEMPTS
from comet.engine import TRANSPORT_RETRY_LIMIT
from comet.skills import (expand_compact,parse_ref,pack_windows,exploit_records,pair_gaps,PAIRS_PER_THREAD,SOURCE_PACKET_CHARS,
    context_packet,prompt,done_schema,normalize_record,manual_reproduction)
from comet.report import manual_verification
from comet.tools import HostTools,normalize_lookup,inventory_path
from comet.mapping import plan_traces,TRACE_MIX_OBLIGATIONS
from comet.source import Sources
from comet.state import atomic,digest

SERVICE="""def handler_a(req, docs):
    return lookup(req.id, docs)

def handler_b(req, docs):
    return lookup(req.id, docs)

def lookup(id, docs):
    return docs[id]
"""


class PricingAndTransportTests(unittest.TestCase):
    def test_cost_is_metered_from_usage_at_list_price(self):
        usage={"inputTokens":1_000_000,"cacheReadTokens":400_000,"outputTokens":100_000}
        self.assertAlmostEqual(call_cost("composer-2.5",[],usage),0.63)
        self.assertAlmostEqual(call_cost("composer-2.5",[{"id":"fast","value":"true"}],usage),3.5)
        self.assertAlmostEqual(call_cost("composer-2.5",[],{"input_tokens":1000,"output_tokens":0}),0.0005)
        self.assertIsNone(call_cost("unknown-model",[],usage))

    def test_lifecycle_status_is_normalised(self):
        self.assertEqual(run_status({"status":"RUN_LIFECYCLE_STATUS_ERROR"}),"error")
        self.assertEqual(run_status({"status":"RUN_LIFECYCLE_STATUS_FINISHED"}),"finished")
        self.assertEqual(run_status({"status":"cancelled"}),"cancelled")
        self.assertEqual(run_status({"status":"EXPIRED"}),"expired")

    def test_stall_guard_counts_attempts_without_a_checkpoint(self):
        w=RunWatch()
        for _ in range(NO_PROGRESS_ATTEMPTS-1):w.see({"type":"usage","usage":{"input_tokens":100,"output_tokens":5}})
        self.assertFalse(w.stalled())
        # A completed host tool call is a checkpoint: the bridge resumes from it, so the count restarts.
        w.see({"type":"tool_call","status":"completed"});w.see({"type":"usage","usage":{"input_tokens":100}})
        self.assertFalse(w.stalled())
        for _ in range(NO_PROGRESS_ATTEMPTS):w.see({"type":"usage","usage":{"input_tokens":100,"cache_read_tokens":50}})
        self.assertTrue(w.stalled())
        self.assertEqual(w.usage()["inputTokens"],100*(NO_PROGRESS_ATTEMPTS-1)+100+100*NO_PROGRESS_ATTEMPTS)

    def test_cancel_of_a_finished_run_is_not_an_error(self):
        class Done:
            def cancel(self):raise RuntimeError("run already finished")
        class Live:
            def cancel(self):return None
        self.assertEqual(safe_cancel(Done()),(False,"RuntimeError"));self.assertEqual(safe_cancel(Live()),(True,None))


class CompactAnswerTests(unittest.TestCase):
    def test_compact_lenses_checks_and_citations_expand_into_records(self):
        self.assertEqual(parse_ref("src/a.py:12-30"),{"file":"src/a.py","start":12,"end":30})
        self.assertEqual(parse_ref("a.py:7"),{"file":"a.py","start":7,"end":7})
        self.assertIsNone(parse_ref("no line here"))
        obj=expand_compact({"action":"done","lenses":[{"n":3,"y":"2","m":"source_trace","h":"swap id","r":"guard holds","f":"guard","e":["service.py:1-2"]}],
            "checks":[{"k":"authz:1","s":"ok","w":"on path","e":["service.py:2"]},{"k":"parser:1","s":"gap","w":"config absent"}],
            "evidence":["service.py:1-2"],"findings":[{"title":"t","file":"service.py","line_start":2,
                "exploit":{"steps":["service.py:1 handler takes id","service.py:2 lookup without tenant"]}}]})
        th,authz,parser=obj["records"]
        self.assertEqual((th["kind"],th["key"],th["data"]["yield"],th["evidence"]),("TH","3",2,[{"file":"service.py","start":1,"end":2}]))
        self.assertEqual((authz["key"],authz["data"]["score"]),("authz:1","ok"))
        self.assertEqual(parser["data"],{"score":"gap","status":"gap"})
        self.assertEqual(obj["evidence"],[{"file":"service.py","start":1,"end":2}])
        steps=obj["findings"][0]["exploit"]["steps"]
        self.assertEqual(steps[1],{"file":"service.py","start":2,"end":2,"fact":"lookup without tenant"})
        # A finding with an exploit path but no trace is traced by its exploit hops.
        self.assertEqual(obj["findings"][0]["trace"][1],{"file":"service.py","start":2,"end":2})
        self.assertNotIn("lenses",obj);self.assertNotIn("checks",obj)

    def test_finding_exploit_becomes_an_exploit_record_keyed_by_the_lead(self):
        exploit=record("EXPLOIT","x")["data"]
        finding={"title":"t","file":"service.py","line_start":2,"entrypoint":"service.py:1",
            "exploit":{k:exploit[k] for k in ("attacker","steps","missing_control","effect","production_likelihood")}}
        rows=exploit_records({"findings":[finding]},[{"id":"lead1","title":"t","file":"service.py","line_start":2}],
            [{"id":"old","kind":"EXPLOIT","key":"lead1","data":{}}])
        self.assertEqual((rows[0]["key"],rows[0]["data"]["entrypoint"],rows[0]["data"]["supersedes"]),("lead1","service.py:1","old"))
        self.assertEqual(rows[0]["data"]["preconditions"],[])

    def test_every_entrypoint_needs_a_verdict(self):
        d={"pairs":[{"entrypoint":"a.py:1"},{"entrypoint":"a.py:9"}]}
        self.assertEqual(pair_gaps(d,{"pairs":[{"entrypoint":"a.py:1","verdict":"refuted"}]}),["a.py:9"])
        self.assertEqual(pair_gaps(d,{"pairs":[{"entrypoint":"a.py:1 GET /x","verdict":"refuted"},{"entrypoint":"a.py:9","verdict":"candidate"}]}),[])
        self.assertEqual(pair_gaps({"pairs":[{"entrypoint":"a.py:1"}]},{}),[])


class ToolArgumentTests(unittest.TestCase):
    INDEX={"src/a.py":{},"src/b.py":{},"README.md":{}}
    SNAP="/mnt/c/work/app/.comet/scans/20261208T1-x/source"

    def lookup(self,name,args):return normalize_lookup(name,args,self.INDEX)

    def test_model_spellings_of_lookups_map_to_the_protocol(self):
        snap=self.SNAP
        self.assertEqual(self.lookup("read",{"paths":[{"file":"src/a.py","start":1,"end":8}]})["reads"],[{"file":"src/a.py","start":1,"end":8}])
        self.assertEqual(self.lookup("read",{"file":"README.md","ranges":[{"start":1,"end":20}]})["reads"],[{"file":"README.md","start":1,"end":20}])
        self.assertEqual(self.lookup("read",{"path":snap+"/src/b.py","start":"3","end":9})["reads"],[{"file":"src/b.py","start":3,"end":9}])
        self.assertEqual(self.lookup("read",{"regions":["src/a.py:4-10","README.md"]})["reads"],[{"file":"src/a.py","start":4,"end":10},{"file":"README.md"}])
        self.assertEqual(self.lookup("read",{"file":"C:\\work\\app\\src\\a.py","lines":"5-9"})["reads"],[{"file":"src/a.py","start":5,"end":9}])
        s=self.lookup("search",{"query":"getUser|loadUser","path":snap})
        # The snapshot root means the whole repository; no regex flag lets the host retry an alternation as a regex.
        self.assertEqual((s["pattern"],s["files"],s["regex"],s["_explicit_regex"]),("getUser|loadUser",[],False,False))
        self.assertEqual(self.lookup("search",{"pattern":"x","paths":[snap+"/src"],"regex":"false"})["files"],["src"])
        self.assertTrue(self.lookup("search",{"regex":"a.*b"})["regex"])
        self.assertEqual(self.lookup("outline",{"paths":["./src/a.py",snap+"/README.md"]})["files"],["src/a.py","README.md"])
        r=self.lookup("recall",{"kind":"findings","page":2});self.assertEqual((r["kind"],r["offset"]),("finding",20))
        self.assertEqual(self.lookup("recall",{"kind":"tm","q":"auth"})["kind"],"TM")
        self.assertEqual(inventory_path("src/missing.py",self.INDEX),"src/missing.py")  # relative: unchanged for the hint
        # Literal alternatives need no escaping (invalid JSON escapes in regexes made the bridge drop whole calls).
        a=self.lookup("search",{"any":["g.user","getUser(","X-User"]})
        self.assertEqual((a["pattern"],a["regex"]),(r"g\.user|getUser\(|X\-User",True))
        self.assertEqual(self.lookup("outline",{"files":["src/"]})["files"],["src/a.py","src/b.py"])
        self.assertEqual(self.lookup("recall",{"kind":"inventory","page":2})["offset"],100)

    def test_research_stages_see_only_their_own_compact_fields_and_stray_values_are_dropped(self):
        inv,th,esc=done_schema("investigate"),done_schema("tryharder"),done_schema("escalate")
        for text,has,lacks in ((inv,(),('"lenses"','"checks"')),(th,('"lenses"',),('"checks"',)),(esc,('"checks"',),('"lenses"',))):
            for k in has:self.assertIn(k,text)
            for k in lacks:self.assertNotIn(k,text)
            json.loads(text.rsplit("\n (",1)[0].replace("\n",""))
        r=normalize_record({"kind":"TRIAGE","key":"exploitability","summary":"s","data":{
            "dimensions":["authz","query","dataflow","ssrf"],"lenses":[1,2,4,7,9,12,40]}})
        self.assertEqual((r["data"]["dimensions"],r["data"]["lenses"]),(["authz","dataflow"],[1,2,4,7,9,12]))
        one=normalize_record({"kind":"TRIAGE","key":"exploitability","summary":"s","data":{"dimensions":["authz","query"]}})
        self.assertEqual(one["data"]["dimensions"],["authz","query"])  # too few valid: left for the rejection

    def test_a_call_whose_arguments_were_dropped_says_why(self):
        tools=HostTools(None,"sid",{"id":"t","stage":"investigate"},None,[])
        reply=json.loads(tools.call("search",{}))["error"]
        self.assertIn("no arguments",reply);self.assertIn('"any"',reply)
        self.assertEqual(tools.calls[0]["ok"],False);self.assertEqual(tools.lookups,0)

    def test_manual_verification_is_kept_only_when_well_formed_and_rendered_only_when_present(self):
        clean=manual_reproduction({"request":"  POST /api/x HTTP/1.1\nAuthorization: Bearer crsr_abcdef123  ","manual_steps":["a",""," b ",{"x":1}]})
        self.assertEqual(clean,{"request":"POST /api/x HTTP/1.1\nAuthorization: Bearer [REDACTED]","manual_steps":["a","b"]})
        self.assertEqual(manual_reproduction({"manual_request":"curl <host>/x","manual_steps":"one step"}),
            {"request":"curl <host>/x","manual_steps":["one step"]})
        self.assertEqual(manual_reproduction({"request":"","manual_steps":[]}),{})
        self.assertEqual(manual_verification({"title":"t"}),[])
        lines="\n".join(manual_verification({"manual_request":"GET /a\n```\nbody","manual_steps":["log in","call it"]}))
        self.assertIn("````\nGET /a\n```\nbody\n````",lines)  # a fence inside the request cannot close the block
        self.assertIn("1. log in\n2. call it",lines);self.assertIn("not executed by Comet",lines)
        exploit=record("EXPLOIT","x")["data"]
        rows=exploit_records({"findings":[{"title":"t","file":"service.py","line_start":2,"exploit":{**exploit,"steps":exploit["steps"]}}]},
            [{"id":"lead1","title":"t","file":"service.py","line_start":2}])
        self.assertEqual(rows[0]["data"]["manual_steps"][0],"Create documents in tenants A and B")
        self.assertTrue(rows[0]["data"]["request"].startswith("GET /documents/"))

    def test_typed_records_filed_under_tm_are_recovered(self):
        obj=expand_compact({"records":[{"kind":"TM","key":"PATH:1","summary":"s","data":{}},{"kind":"bedrock","key":"contract"},
            {"kind":"TM","key":"entry-notes"},{"kind":"SATURATION","key":"1","data":{"SATURATION":["auth flow",0]}}]})
        r=obj["records"]
        self.assertEqual([(x["kind"],x["key"]) for x in r],[("PATH","1"),("BEDROCK","contract"),("TM","entry-notes"),("SATURATION","1")])
        self.assertEqual(r[3]["data"],{"frontier":"auth flow","new_facts":0})

    def test_record_forms_show_exact_types_and_enums(self):
        p=prompt("investigate",{},tools=True)
        self.assertIn('"dimensions":[2..10 distinct NAMES from dataflow|parser',p)
        self.assertIn('"attacker":"unauthenticated|any_user|tenant_user|admin|internal"',p)
        self.assertIn("never TM",p);self.assertIn('read {"reads":[',p)
        self.assertIn('"new_facts":integer >= 0',prompt("closure",{},tools=True))


class HarnessEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def source(self,sid):
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        atomic(self.store.session_dir(sid)/"inventory.json",source.index)
        self.store.patch(sid,source_digest=digest(source.index))
        return source

    def boundary(self,name,entry,sink,question="Foreign tenant document?"):
        line=int(sink.split(":")[1].split()[0])
        return {"name":name,"actor":"tenant user","boundary":"tenant","files":["service.py"],"entrypoints":[entry],"sink":sink,
            "exposure":"tenant_user","impact_rung":4,"question":question,"evidence":[{"file":"service.py","start":line,"end":line}]}

    def investigations(self,sid):return [t for t in self.store.tasks(sid) if t["stage"]=="investigate"]

    def test_leads_merge_by_sink_site_whatever_the_wording(self):
        (self.repo/"service.py").write_text(SERVICE)
        s=self.session();sid=s["id"];source=self.source(sid);session=self.store.session(sid)
        self.engine.spawn_investigations(sid,{"id":"map"},session,source,[
            self.boundary("IDOR via handler a","service.py:1","service.py:8"),
            self.boundary("Cross-tenant read in b","service.py:4","service.py:8 dict lookup",question="Tenant scoping?"),
            self.boundary("other sink","service.py:1","service.py:2")])
        leads=self.investigations(sid)
        self.assertEqual(len(leads),2)
        merged=next(t for t in leads if len(t["data"]["pairs"])==2)
        self.assertEqual([p["entrypoint"] for p in merged["data"]["pairs"]],["service.py:1","service.py:4"])
        self.assertEqual(merged["data"]["site"],"service.py:7");self.assertEqual(len(merged["data"]["questions"]),2)
        # A pair arriving after the investigation started gets its own investigation; nothing is changed under it.
        self.store.prepare(sid,merged["id"],{"prompt":"x"})
        self.engine.spawn_investigations(sid,{"id":"map"},session,source,[self.boundary("late","service.py:5","service.py:8")])
        self.assertEqual(len(self.investigations(sid)),3)
        self.assertEqual(len(next(t for t in self.investigations(sid) if t["id"]==merged["id"])["data"]["pairs"]),2)

    def test_more_entrypoints_than_the_cap_open_a_sibling_at_the_same_site(self):
        (self.repo/"service.py").write_text("\n".join(f"def h{i}(r):\n    return lookup(r)" for i in range(8))+"\ndef lookup(r):\n    return DB[r.id]\n")
        s=self.session();sid=s["id"];source=self.source(sid)
        b=self.boundary("many","service.py:1","service.py:18");b["entrypoints"]=[f"service.py:{2*i+1}" for i in range(8)]
        self.engine.spawn_investigations(sid,{"id":"map"},self.store.session(sid),source,[b])
        sizes=sorted(len(t["data"]["pairs"]) for t in self.investigations(sid))
        self.assertEqual(sizes,[8-PAIRS_PER_THREAD,PAIRS_PER_THREAD])

    def test_packet_sends_each_line_once_with_no_line_cap(self):
        (self.repo/"big.py").write_text("\n".join(f"def f{i}():\n    return {i}" if i%20==0 else f"x{i} = {i}" for i in range(1,700))+"\n")
        s=self.session();source=self.source(s["id"])
        excerpts=pack_windows(source,[[{"file":"big.py","start":10,"end":20},{"file":"big.py","start":15,"end":30}],
            [{"file":"big.py","start":500,"end":520}]])
        lines=[int(l.split(":",1)[0]) for e in excerpts for l in e["text"].splitlines()]
        self.assertEqual(len(lines),len(set(lines)))
        self.assertEqual((min(lines),max(lines)),(10,520));self.assertIn(505,lines)
        self.assertLessEqual(sum(len(e["text"]) for e in excerpts),SOURCE_PACKET_CHARS)

    def test_research_packet_is_windows_of_this_lead_without_bookkeeping(self):
        (self.repo/"service.py").write_text(SERVICE+"\n".join(f"# filler {i} "+"x"*80 for i in range(200))+"\n")
        s=self.session();sid=s["id"];source=self.source(sid)
        self.engine.spawn_investigations(sid,{"id":"map"},self.store.session(sid),source,[self.boundary("a","service.py:1","service.py:8")])
        task=self.investigations(sid)[0]
        c=context_packet("investigate",task,self.store.session(sid),source,[],[],self.store.tasks(sid),[],[],[],self.store.paths(sid))
        text="".join(e["text"] for e in c["source_packet"])
        self.assertIn("1: def handler_a",text);self.assertIn("8:     return docs[id]",text);self.assertNotIn("filler 150",text)
        for key in ("evidence","depends_on","priority","plan","site"):self.assertNotIn(key,c["task"])
        self.assertEqual(c["task"]["pairs"][0]["entrypoint"],"service.py:1")

    def test_transport_failure_retries_as_a_fresh_call_without_contract_feedback(self):
        class Flaky(Fake):
            def __init__(self,replies):super().__init__(replies);self.fail=1
            def run(self,request,action,store,sid,stop):
                if self.fail:
                    self.fail-=1;self.calls+=1
                    return {"text":"","usage":{"inputTokens":5000,"outputTokens":0},"transient":True,"status":"RUN_LIFECYCLE_STATUS_ERROR",
                        "error":"stalled: 3 attempts without progress"}
                return super().run(request,action,store,sid,stop)
        s=self.session(Flaky([{"action":"read","file":"service.py","start":1,"end":2}]));sid=s["id"];source=self.source(sid)
        tid=self.store.task(sid,"trace",{"name":"map","turn":0,"files":["service.py"],"observations":[]})
        task=lambda:next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.engine.step(sid,task(),source,threading.Event())
        d=task()["data"]
        self.assertEqual((task()["state"],d["transport_failures"],d["retry_generation"],d.get("turn",0)),("pending",1,1,0))
        self.assertFalse(d["observations"]);self.assertFalse([e for e in self.store.events(sid) if e["kind"]=="schema_error"])
        self.assertTrue([e for e in self.store.events(sid) if e["kind"]=="transport_retry"])
        self.engine.step(sid,task(),source,threading.Event())
        self.assertEqual(len(self.store.actions(sid)),2);self.assertNotIn("transport_failures",task()["data"])
        self.assertEqual(len(self.store.records("evidence",sid)),1)
        # The interrupted call is still metered.
        self.assertGreater(self.store.usage(sid)["cost_usd"],0)

    def test_repeated_transport_failures_set_the_task_aside_and_resume_retries_it(self):
        class Down(Fake):
            def run(self,request,action,store,sid,stop):
                self.calls+=1;return {"text":"","usage":{},"transient":True,"error":"error: run failed"}
        s=self.session(Down());sid=s["id"];source=self.source(sid)
        tid=self.store.task(sid,"trace",{"name":"map","turn":0,"files":["service.py"],"observations":[]})
        for _ in range(TRANSPORT_RETRY_LIMIT):self.engine.step(sid,next(t for t in self.store.tasks(sid) if t["id"]==tid),source,threading.Event())
        t=next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.assertEqual(t["state"],"blocked");self.assertEqual(len({a["id"] for a in self.store.actions(sid)}),TRANSPORT_RETRY_LIMIT)
        with patch.object(self.engine,"start"):self.engine.resume(sid)
        self.assertEqual(next(t for t in self.store.tasks(sid) if t["id"]==tid)["state"],"pending")

    def test_host_tools_check_each_submit_and_commit_only_the_final_answer(self):
        test=self
        class ToolModel:
            supports_tools=True
            def __init__(self):self.calls=0;self.replies=[]
            def models(self):return []
            def cancel(self,sid):return []
            def run(self,request,action,store,sid,stop,tools=None):
                self.calls+=1
                test.assertIn("HOST TOOLS",request["prompt"]);test.assertNotIn("JSON PROTOCOL",request["prompt"])
                read=tools.call("read",{"reads":[{"file":"service.py","start":1,"end":2}]})
                test.assertIn("1: def read",read)
                bad=record("PATH","3");del bad["data"]["falsifier"]
                first=json.loads(tools.call("submit",{"answer":{"action":"done","disposition":"refuted","reason":"tenant scoped",
                    "evidence":["service.py:1-2"],"records":[record("PATH","1"),record("PATH","2"),bad,record("BEDROCK","contract"),
                    record("TRIAGE","exploitability",triage=DEEP)]}}))
                test.assertFalse(first["complete"]);test.assertIn("PATH:3",first["missing"])
                test.assertIn("falsifier",first["rejected_records"][0]["reason"])
                test.assertEqual(store.workflow(sid),[])  # a submit is checked, never saved
                second=json.loads(tools.call("submit",{"answer":{"action":"record","records":[record("PATH","3")]}}))
                test.assertTrue(second["complete"],second)
                return {"text":tools.final_text(),"usage":{"inputTokens":20000,"cacheReadTokens":15000,"outputTokens":800},
                    "tool_evidence":tools.evidence,"tool_calls":tools.calls,"status":"FINISHED"}
        model=ToolModel();s=self.session(model);sid=s["id"];source=self.source(sid)
        tid=self.store.task(sid,"investigate",{"name":"lead","turn":0,"files":["service.py"],"observations":[],
            "evidence":TRACE,"plan":{"policy":"adaptive","impact_rung":4}})
        self.engine.step(sid,self.store.tasks(sid)[0],source,threading.Event())
        t=next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.assertEqual(model.calls,1);self.assertEqual(t["state"],"done")
        self.assertEqual(sorted(f'{r["kind"]}:{r["key"]}' for r in self.store.workflow(sid)),
            ["BEDROCK:contract","PATH:1","PATH:2","PATH:3","TRIAGE:exploitability"])
        # Rung 4 (medium), reachable with a strong signal and no candidate: the light deep pass (tier C) comes next.
        self.assertEqual(t["data"]["routing"]["route"],["investigate","tryharder"])
        nxt=next(x for x in self.store.tasks(sid) if x["stage"]=="tryharder")
        self.assertEqual((nxt["data"]["plan"]["tier"],nxt["data"]["plan"]["depth"]),("C","focused"))
        action=self.store.actions(sid)[0]
        self.assertIsNotNone(action["cost"]);self.assertEqual(json.loads(action["request"])["tools"],"host-v1")

    def test_host_tools_take_model_spellings_without_extra_round_trips(self):
        """Pilot failures: absolute snapshot paths, 'paths'/'query' argument names, an alternation searched literally,
        PATH records filed as TM 'PATH:1', records sent beside the answer, and a stray CHECK holding the run open."""
        test=self
        class ToolModel:
            supports_tools=True
            def __init__(self):self.calls=0
            def models(self):return []
            def cancel(self,sid):return []
            def run(self,request,action,store,sid,stop,tools=None):
                self.calls+=1
                snap=str(store.output_dir(sid,"source")).replace("\\","/")
                found=tools.call("search",{"query":"docs\\[|nothing_here","path":snap})
                test.assertIn("service.py:2",found);test.assertIn("regular expression",found)
                read=tools.call("read",{"paths":[{"path":snap+"/service.py","start":"1","end":2}]})
                test.assertIn("1: def read",read)
                test.assertIn("service.py (2 lines",tools.call("recall",{"kind":"files","page":1}))
                # Every query word must appear, in any order.
                test.assertIn("service.py (2 lines",tools.call("recall",{"kind":"inventory","query":"py service"}))
                test.assertEqual(sum(not c["ok"] for c in tools.calls),0)
                path=[{**record("PATH",str(i)),"kind":"TM","key":f"PATH:{i}"} for i in (1,2,3)]
                stray={"kind":"CHECK","key":"authz:1","summary":"x","evidence":["service.py:1-2"],"data":{"score":"ok"}}
                rep=json.loads(tools.call("submit",{"action":"done","answer":{"action":"done","disposition":"refuted",
                    "reason":"tenant scoped","evidence":["service.py:1-2"]},
                    "records":path+[record("BEDROCK","contract"),record("TRIAGE","exploitability",triage=DEEP),stray]}))
                test.assertTrue(rep["complete"],rep);test.assertEqual([r["kind"] for r in rep["rejected_records"]],["CHECK"])
                return {"text":tools.final_text(),"usage":{"inputTokens":20000,"outputTokens":800},
                    "tool_evidence":tools.evidence,"tool_calls":tools.calls,"status":"FINISHED"}
        model=ToolModel();s=self.session(model);sid=s["id"];source=self.source(sid)
        tid=self.store.task(sid,"investigate",{"name":"lead","turn":0,"files":["service.py"],"observations":[],
            "evidence":TRACE,"plan":{"policy":"adaptive","impact_rung":4}})
        self.engine.step(sid,self.store.tasks(sid)[0],source,threading.Event())
        t=next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.assertEqual(model.calls,1);self.assertEqual(t["state"],"done")
        self.assertEqual(sorted(f'{r["kind"]}:{r["key"]}' for r in self.store.workflow(sid)),
            ["BEDROCK:contract","PATH:1","PATH:2","PATH:3","TRIAGE:exploitability"])

    def test_small_components_share_a_tracing_packet(self):
        for i in range(30):(self.repo/f"file{i:02}.py").write_text("x = 1\ny = 2\n")
        s=self.session();sid=s["id"];source=self.source(sid)
        files=sorted(f for f in source.index if f.startswith("file"))
        components=[{"name":f"svc{i:02}","kind":"service","paths":[f]} for i,f in enumerate(files)]
        duties=[{"file":f,"kind":"entrypoint","line":1} for f in files]
        units=plan_traces(source,files,components,duties,files,1)
        # 30 one-line components: three packets of at most TRACE_MIX_OBLIGATIONS duties, not 30 calls.
        self.assertEqual([len(u["obligations"]) for u in units],[TRACE_MIX_OBLIGATIONS,TRACE_MIX_OBLIGATIONS,30-2*TRACE_MIX_OBLIGATIONS])
        self.assertEqual(sorted(o["file"] for u in units for o in u["obligations"]),files)
        self.assertTrue(units[0]["name"].startswith("Trace svc00+svc01+svc02 +"))

    def test_investigation_must_give_each_entrypoint_a_verdict(self):
        (self.repo/"service.py").write_text(SERVICE)
        records=[record("PATH",str(i)) for i in (1,2,3)]+[record("BEDROCK","contract"),record("TRIAGE","exploitability",triage=DEEP)]
        for r in records:r["evidence"]=[{"file":"service.py","start":1,"end":8}]
        done={"action":"done","disposition":"refuted","reason":"scoped","evidence":[{"file":"service.py","start":1,"end":8}]}
        s=self.session(Fake([{**done,"records":records,"pairs":[{"entrypoint":"service.py:1","verdict":"refuted","reason":"scoped"}]},
            {**done,"pairs":[{"entrypoint":"service.py:1","verdict":"refuted","reason":"scoped"},
                {"entrypoint":"service.py:4","verdict":"refuted","reason":"scoped"}]}]))
        sid=s["id"];source=self.source(sid)
        b=self.boundary("a","service.py:1","service.py:8");b["entrypoints"]=["service.py:1","service.py:4"]
        self.engine.spawn_investigations(sid,{"id":"map"},self.store.session(sid),source,[b])
        tid=self.investigations(sid)[0]["id"]
        task=lambda:next(t for t in self.store.tasks(sid) if t["id"]==tid)
        self.engine.step(sid,task(),source,threading.Event())
        self.assertEqual(task()["state"],"pending");self.assertIn("service.py:4",task()["data"]["observations"][-1]["contract_error"])
        self.engine.step(sid,task(),source,threading.Event())
        self.assertEqual(task()["state"],"done")


if __name__=="__main__":unittest.main()
