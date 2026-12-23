"""AI route-first mapping: compression, the model's own patterns, validators, coverage audit and escalation."""
import json
import re
import threading
import unittest
import test_core as core
import test_efficiency as efficiency
from test_core import Fake
from workflow_fixture import WorkflowFake,TRACE
from comet.source import Sources,compile_safe,call_names,text_line_count,required_literal
from comet import mapping as m

class TextFake(Fake):
    """Replies given as strings are returned verbatim (several JSON objects in one response)."""
    def run(self,request,action,store,sid,stop):
        self.calls+=1
        if not self.replies:raise RuntimeError("Unexpected model call")
        reply=self.replies.pop(0)
        return {"text":reply if isinstance(reply,str) else json.dumps(reply),"usage":{"input_tokens":100,"output_tokens":30}}


SAMPLES={
"api/Controllers/OrdersController.cs":'''using System;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Api.Controllers
{
    [ApiController]
    [Route("api/orders")]
    public class OrdersController : ControllerBase
    {
        [HttpPost("export")]
        public IActionResult Export([FromBody] ExportRequest req)
        {
            var cmd = "zip " + req.Name;
            Process.Start("sh", "-c " + cmd);
            return Ok();
        }
    }
}
''',
"svc/Handler.java":'''package com.shop.svc;

import org.springframework.web.bind.annotation.*;

@RestController
public class Handler {
    @GetMapping("/{id}")
    public User get(@PathVariable String id) {
        return jdbc.queryForObject("SELECT * FROM users WHERE id = " + id, mapper);
    }
}
''',
"cmd/server/main.go":'''package main

import (
    "net/http"
    "os/exec"
)

func handleRun(w http.ResponseWriter, r *http.Request) {
    name := r.URL.Query().Get("name")
    exec.Command("convert", name).Run()
}
''',
"web/app.py":'''from flask import Flask, request
import subprocess

app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args["host"]
    return subprocess.check_output("ping -c1 " + host, shell=True)
''',
"web/routes.ts":'''import express from "express";
const router = express.Router();

router.get("/file", async (req, res) => {
  const p = req.query.path as string;
  res.sendFile(p);
});
''',
"public/show.php":'''<?php
function show($id) {
    $row = mysqli_query($conn, "SELECT * FROM t WHERE id=" . $_GET['id']);
}
''',
}


class SourceLayerTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown

    def sources(self,samples=SAMPLES):
        for name,text in samples.items():
            p=self.repo/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
        source=Sources(self.repo,self.root/"snap");source.inventory();return source

    def test_outline_shows_routes_attributes_imports_and_sinks_across_languages(self):
        source=self.sources()
        expect={"api/Controllers/OrdersController.cs":['[HttpPost("export")]',"Process.Start","public IActionResult Export"],
            "svc/Handler.java":['@GetMapping("/{id}")',"SELECT * FROM users"],
            "cmd/server/main.go":['"os/exec"',"func handleRun","exec.Command"],
            "web/app.py":['@app.route("/ping")',"subprocess.check_output"],
            "web/routes.ts":['router.get("/file"',"res.sendFile"],
            "public/show.php":["function show","mysqli_query"]}
        for f,needles in expect.items():
            o=source.outline(f)
            for n in needles:self.assertIn(n,o["outline"],f)
            # Every line number points at the line it shows, and call ranges never run backwards.
            for row in o["outline"].splitlines():
                mm=re.match(r"\s*(\d+): (.*)$",row)
                if mm:self.assertEqual(source.lines(f)[int(mm.group(1))-1].strip()[:200],mm.group(2).strip()[:200])
                r=re.match(r"\s*~(\d+)-(\d+) calls",row)
                if r:self.assertLessEqual(int(r.group(1)),int(r.group(2)))
            self.assertNotIn("async",re.findall(r"calls: (.*)",o["outline"])[0] if "calls:" in o["outline"] else "")

    def test_call_names_skip_words_inside_numbers_and_identifiers(self):
        self.assertEqual(call_names("mask = 0xff (little endian)"),[])
        self.assertEqual(call_names("stashed into 32bit (16bit each)"),[])
        self.assertEqual(call_names("var invoice = _db.Invoices.Find(id);"),["_db.Invoices.Find"])
        self.assertEqual(call_names("result = client -> send (x) ; if (ok) done()"),["client->send","done"])
        self.assertEqual(call_names("no calls here"),[])

    def test_inventory_line_counts_match_numbering_for_every_newline_style(self):
        raw={"crlf.py":b"a\r\nb\r\n","lone_cr.py":b"a\rb\rc","mixed.py":b"a\r\r\nb\nc\r","none.py":b"x","empty.py":b"",
             "blank_lines.py":b"\n\n\n"}
        for name,data in raw.items():(self.repo/name).write_bytes(data)
        source=Sources(self.repo,self.root/"snap");source.inventory()
        for name,data in raw.items():
            if name not in source.index:continue
            self.assertEqual(source.index[name]["lines"],len(source.lines(name)),name)
            self.assertEqual(source.line_count(name),len(source.lines(name)),name)
        self.assertEqual(text_line_count(b"a\rb\rc"),3);self.assertEqual(text_line_count(b"a\r\r\nb\nc\r"),4)

    def test_pattern_prefilter_skips_files_without_the_literal_and_changes_no_result(self):
        source=self.sources()
        self.assertEqual(required_literal(r"\bProcess\.Start\("),"Process.Start(")
        self.assertEqual(required_literal(r"a?bc"),"");self.assertEqual(required_literal(r"(?:get|post)\("),"")
        conventions=[{"role":"sink","name":"proc","pattern":r"\bProcess\.Start\("},{"role":"sink","name":"any","pattern":r"(?i)process\.start"},
            {"role":"entrypoint","name":"routes","pattern":r"@(?:Get|Post)Mapping|\[Http(?:Get|Post)"},{"role":"sink","name":"sys","pattern":r"os\.system\("}]
        files=list(source.index);fast=source.scan(conventions,files)
        import comet.source as src_module
        real=src_module.required_literal;src_module.required_literal=lambda p:""
        try:slow=source.scan(conventions,files)
        finally:src_module.required_literal=real
        self.assertEqual(fast,slow)
        self.assertEqual(fast["counts"][0],fast["counts"][1])  # the case-insensitive twin is never prefiltered away
        found=source.search(r"Process\.Start\(",regex=True)
        self.assertEqual([m["file"] for m in found["matches"]],["api/Controllers/OrdersController.cs"])

    def test_outlines_build_in_the_background_and_warm_waits_for_them(self):
        source=self.sources({f"pkg/m{i}.py":"import os\n\ndef run(x):\n    return os.system(x)\n"*(i+1) for i in range(30)})
        files=list(source.index)
        source.prepare_outlines(files);source.warm(files)
        self.assertEqual({source.index[f]["sha256"] for f in files},set(source._outlines))
        self.assertFalse(source._pending)
        self.assertIn("os.system",source.outline("pkg/m3.py")["outline"])

    def test_compile_safe_rejects_patterns_that_can_take_exponential_time(self):
        for bad in ["(a+)+$","(\\w*)*x","(a|aa)+\\1",".*password","x"*201,"","(?P<n>a)(?P=n)"]:
            with self.assertRaises(ValueError,msg=bad):compile_safe(bad)
        for good in [r"\[Http(Get|Post|Put|Delete)",r"@(Get|Post)Mapping\(",r"Process\.Start\(",r"^\s*func \w+\(w http\.ResponseWriter"]:
            self.assertTrue(compile_safe(good).search("[HttpGet] @GetMapping( Process.Start( func h(w http.ResponseWriter") or True)

    def test_scan_reports_roles_honours_paths_and_caps_runaway_patterns(self):
        source=self.sources()
        conventions=[{"role":"entrypoint","name":"aspnet","pattern":r"\[Http(Get|Post)"},
            {"role":"sink","name":"exec","pattern":r"exec\.Command|Process\.Start|subprocess\.","paths":["cmd/","web/"]},
            {"role":"sink","name":"every line","pattern":r"\S"}]
        scan=source.scan(conventions,list(source.index),per_file=40,total_cap=30)
        hits=scan["hits"]
        self.assertEqual([h["line"] for h in hits["api/Controllers/OrdersController.cs"] if h["convention"]=="aspnet"],[10])
        exec_files={f for f,rows in hits.items() for h in rows if h["convention"]=="exec"}
        self.assertEqual(exec_files,{"cmd/server/main.go","web/app.py"})
        self.assertIn(2,scan["capped"])


class ValidatorTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    sources=SourceLayerTests.sources

    def test_survey_needs_matching_components_safe_patterns_and_hits_or_a_reason(self):
        source=self.sources();files=list(source.index)
        bad={"components":[{"name":"ghost","kind":"service","paths":["nowhere/"]}],
            "conventions":[{"role":"entrypoint","name":"nested","pattern":"(a+)+"},{"role":"sink","name":"none","pattern":"NoSuchCall\\("}]}
        accepted,problems,notes,scan=m.check_survey(bad,source,files)
        text=json.dumps(problems)
        self.assertIn("match no mapped file",text);self.assertIn("nested",text);self.assertIn("no entrypoint pattern",text)
        good={"components":[{"name":"api","kind":"service","paths":["api","web/*.py"]}],
            "conventions":[{"role":"entrypoint","name":"aspnet","pattern":r"\[Http(Get|Post)"},{"role":"sink","name":"none","pattern":"NoSuchCall\\("},
                {"role":"sink","name":"exec","pattern":r"Process\.Start"}],"critical_files":["web/app.py"]}
        accepted,problems,notes,scan=m.check_survey(good,source,files)
        self.assertEqual(problems,[]);self.assertEqual(notes,[{"patterns_without_matches":["none"]}])
        self.assertEqual(accepted["critical_files"][0]["file"],"web/app.py")

    def test_triage_keeps_valid_verdicts_and_returns_only_the_rest(self):
        source=self.sources()
        d={"files":["web/app.py","web/routes.ts","public/show.php"]}
        got,problems,outstanding=m.check_triage(d,{"files":[
            {"file":"web/app.py","verdict":"surface","entrypoints":[{"line":6,"what":"route"}],"sinks":[{"line":9}]},
            {"file":"web/routes.ts","verdict":"no_surface","reason":"no"},
            {"file":"public/show.php","verdict":"surface","entrypoints":[{"line":99}]}]},source)
        self.assertEqual(list(got),["web/app.py"])
        self.assertEqual(outstanding,["public/show.php","web/routes.ts"])
        text=json.dumps(problems)
        self.assertIn("no_surface needs a specific reason",text);self.assertIn("line 99 is outside 1..4",text)

    def test_dense_route_table_each_route_needs_its_own_answer(self):
        source=self.sources({"routes.js":"".join(f"app.get('/r{i}', h{i});\n" for i in range(1,6))})
        d={"files":["routes.js"],"obligations":[{"file":"routes.js","line":i,"kind":"entrypoint"} for i in range(1,6)]}
        cite=lambda refs:[{"file":r["file"],"start":r["start"],"end":r["end"]} for r in refs if isinstance(r,dict) and r.get("file")=="routes.js"]
        update,_,_,outstanding=m.check_trace(d,{"entrypoint_reviews":[{"file":"routes.js","line":2,"reason":"static health page with no input at all"}]},source,cite,("unauthenticated",))
        self.assertEqual([o["line"] for o in outstanding],[1,3,4,5])
        # A boundary whose cited source spans routes 3..5 takes them all on, each as its own entrypoint.
        b={"name":"r","files":["routes.js"],"question":"q","exposure":"unauthenticated","impact_rung":3,
            "entrypoints":["routes.js:3"],"evidence":[{"file":"routes.js","start":3,"end":5}]}
        update,boundaries,problems,outstanding=m.check_trace({**d,**update},{"boundaries":[b]},source,cite,("unauthenticated",))
        self.assertEqual(problems,[]);self.assertEqual([o["line"] for o in outstanding],[1])
        self.assertEqual(boundaries[0]["entrypoints"],["routes.js:3","routes.js:4","routes.js:5"])

    def test_sweep_verdicts_need_a_reaching_flow_or_a_cited_reason(self):
        source=self.sources()
        cite=lambda refs:[{"file":r["file"],"start":r["start"],"end":r["end"]} for r in refs if isinstance(r,dict) and r.get("file") in source.index]
        d={"sinks":[{"id":"web/app.py:9","file":"web/app.py","line":9},{"id":"cmd/server/main.go:10","file":"cmd/server/main.go","line":10},
            {"id":"public/show.php:3","file":"public/show.php","line":3}]}
        obj={"sinks":[{"id":"web/app.py:9","verdict":"reachable"},
            {"id":"cmd/server/main.go:10","verdict":"unreachable","reason":"only called from the CLI migration tool"},
            {"id":"public/show.php:3","verdict":"reachable","entrypoint":"public/show.php:2"}]}
        update,boundaries,problems,outstanding=m.check_sweep(d,obj,source,cite,("unauthenticated",),traced_files={"web/app.py"})
        self.assertEqual(sorted(outstanding),["cmd/server/main.go:10","web/app.py:9"])
        self.assertEqual(update["new_entrypoints"][0]["file"],"public/show.php")
        self.assertEqual(len(problems),2)

    def test_new_entrypoints_need_a_kind_and_untraceable_pointers_become_gaps(self):
        source=self.sources()
        cite=lambda refs:[]
        d={"files":["cmd/server/main.go"],"obligations":[]}
        obj={"new_entrypoints":[{"file":"api/Controllers","line":1,"what":"Program.cs startup and JWT registration"},
                {"file":"GAP: publisher of the reports queue","line":0,"what":"who can publish"},
                {"file":"web/app.py","line":2,"what":"model class I want to read"},
                {"file":"web/app.py","line":2,"kind":"HTTP","what":"POST /run"}],
            "gaps":[{"what":"identity provider settings are not in the repository","where":"auth config"},"   "]}
        update,_,problems,_=m.check_trace(d,obj,source,cite,("unauthenticated",))
        self.assertEqual(update["new_entrypoints"],[{"file":"web/app.py","line":2,"kind":"http","what":"POST /run"}])
        self.assertEqual(len(problems),1);self.assertIn("kind must be one of",problems[0])
        self.assertEqual([g.get("where") for g in update["gaps"]],["auth config","api/Controllers","GAP: publisher of the reports queue"])
        # The sweep keeps the same rules.
        update,_,problems,_=m.check_sweep({"sinks":[]},{"new_entrypoints":obj["new_entrypoints"][:2]},source,cite,("unauthenticated",),set())
        self.assertEqual((update["new_entrypoints"],problems,len(update["gaps"])),([],[],2))

    def test_a_boundary_without_an_entrypoint_goes_to_the_sink_sweep_not_to_an_investigator(self):
        source=self.sources({"lib/legacy.py":"import yaml\n\n\ndef load(raw):\n    return yaml.load(raw, Loader=yaml.Loader)\n"})
        cite=lambda refs:[{"file":r["file"],"start":r["start"],"end":r["end"]} for r in refs if isinstance(r,dict) and r.get("file") in source.index]
        unrooted={"name":"yaml","files":["lib/legacy.py"],"question":"who passes text in?","exposure":"any_user","impact_rung":7,
            "entrypoints":[],"sink":"lib/legacy.py:5 yaml.load","evidence":[{"file":"lib/legacy.py","start":4,"end":5}]}
        d={"files":["lib/legacy.py"],"obligations":[{"file":"lib/legacy.py","kind":"file","why":"critical"}]}
        obj={"boundaries":[unrooted],"reached_sinks":[{"file":"lib/legacy.py","line":5,"what":"yaml.load"}],
            "reviewed_files":[{"file":"lib/legacy.py","verdict":"surface","reason":"unsafe yaml loader with unknown callers"}]}
        update,boundaries,problems,outstanding=m.check_trace(d,obj,source,cite,("any_user",))
        self.assertEqual((boundaries,problems,outstanding),([],[],[]))
        self.assertEqual([(s["file"],s["line"]) for s in update["unrooted_sinks"]],[("lib/legacy.py",5)])
        task={"stage":"trace","state":"done","data":{**d,**update}}
        self.assertFalse(m._near(m.reached([task])[0],"lib/legacy.py",5),"a listed but unrooted sink is not reached")
        sweeps=m.plan_sweep(source,list(source.index),{},{},[task],1)
        self.assertEqual([s["id"] for t in sweeps for s in t["sinks"]],["lib/legacy.py:5"])
        # Where proof of reach is required (sweep), a rootless boundary is a problem to fix instead.
        _,accepted,problems,_=m.check_sweep({"sinks":[]},{"boundaries":[unrooted]},source,cite,("any_user",),set())
        self.assertEqual(accepted,[]);self.assertIn("entrypoints must name",problems[0])

    def test_a_long_running_mapping_task_is_told_to_answer(self):
        source=self.sources()
        self.assertNotIn("host_directive",m.view("survey",{"turn":2},source))
        self.assertIn("architecture and patterns",m.view("survey",{"turn":3},source)["host_directive"])
        self.assertNotIn("host_directive",m.view("trace",{"turn":4},source))
        self.assertIn("gaps",m.view("trace",{"turn":5},source)["host_directive"])

    def test_prompt_schemas_list_exactly_the_entrypoint_kinds_the_validator_accepts(self):
        from comet.skills import done_schema
        for stage in ("trace","sweep"):
            kinds=re.search(r'"kind":"(http\|[a-z_|]+)"',done_schema(stage)).group(1).split("|")
            self.assertEqual(tuple(kinds),m.ENTRY_KINDS,stage)

    def test_coverage_forces_contradictions_and_samples_deterministically(self):
        source=self.sources({**{f"lib/u{i}.py":"x = 1\n" for i in range(80)},"lib/run.py":"import os\nos.system(cmd)\n"})
        files=list(source.index)
        dispositions={f:{"verdict":"no_surface","reason":"helpers only"} for f in files}
        hits={"lib/run.py":[{"line":2,"role":"sink","convention":"os.system"}]}
        tasks,stats=m.plan_coverage(source,files,[],dispositions,hits,[],[],seed="sid")
        again,_=m.plan_coverage(source,files,[],dispositions,hits,[],[],seed="sid")
        self.assertEqual(tasks,again)
        self.assertEqual(stats["forced"],1);self.assertEqual(stats["sampled"],9)
        duties=[o for t in tasks for o in t["obligations"]]
        self.assertIn("own sink pattern",next(o["why"] for o in duties if o["file"]=="lib/run.py"))


class PipelineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source

    def test_coverage_miss_rereads_the_triage_batch_and_traces_the_missed_route(self):
        (self.repo/"jobs.py").write_text("def nightly(queue):\n    payload = queue.pop()\n    eval(payload)\n")
        (self.repo/"util.py").write_text("def add(a, b):\n    return a + b\n")
        class Auditor(WorkflowFake):
            def mapping(self,stage,c):
                obj=super().mapping(stage,c)
                if stage=="outline":
                    # Triage wrongly dismisses the queue consumer; its own entrypoint pattern contradicts that.
                    obj["files"]=[{"file":"jobs.py","verdict":"no_surface","reason":"looks like a plain helper module"}
                        if f["file"]=="jobs.py" else f for f in obj["files"]]
                if stage=="coverage":
                    obj["files"]=[{"file":f["file"],"verdict":"missed","entrypoints":[{"line":1,"what":"queue consumer"}],
                        "sinks":[{"line":3,"what":"eval"}]} if f["file"]=="jobs.py" else f for f in obj["files"]]
                if stage=="trace" and any(o.get("file")=="jobs.py" for o in c["obligations_outstanding"]):
                    obj["boundaries"]=[{"name":"queue eval","actor":"queue producer","boundary":"message","files":["jobs.py"],
                        "entrypoints":["jobs.py:1"],"sink":"jobs.py:3","exposure":"unauthenticated","attacker_start":"untrusted_input","impact_rung":6,
                        "question":"Can a queued message reach eval?","evidence":[{"file":"jobs.py","start":1,"end":3}]}]
                return obj
        s=self.session(Auditor());sid=s["id"];self.engine.run(sid,threading.Event())
        traces=[t for t in self.store.tasks(sid) if t["stage"]=="trace"]
        review=[t for t in traces if t["data"].get("round",1)>1]
        self.assertTrue(review,"a coverage miss must create an escalation tracing round")
        self.assertIn("jobs.py",[f for t in review for f in t["data"]["files"]])
        self.assertTrue(any(t["stage"]=="investigate" and t["data"].get("entrypoint")=="jobs.py:1" for t in self.store.tasks(sid)))
        ledger=json.loads((self.store.session_dir(sid)/"mapping-coverage.json").read_text())
        self.assertEqual(ledger["files"]["jobs.py"]["audit"],"missed")

    def test_internal_only_flow_is_recorded_out_of_policy_not_researched(self):
        (self.repo/"jobs.py").write_text("def nightly(queue):\n    payload = queue.pop()\n    eval(payload)\n")
        class Internal(WorkflowFake):
            def mapping(self,stage,c):
                obj=super().mapping(stage,c)
                if stage=="trace" and any(o.get("file")=="jobs.py" for o in c["obligations_outstanding"]):
                    obj["boundaries"]=[{"name":"queue eval","actor":"internal queue producer","boundary":"message","files":["jobs.py"],
                        "entrypoints":["jobs.py:1"],"sink":"jobs.py:3","exposure":"internal","attacker_start":"internal_service","restricted_by":"jobs.py:1",
                        "impact_rung":6,"question":"Can a queued message reach eval?","evidence":[{"file":"jobs.py","start":1,"end":3}]}]
                return obj
        s=self.session(Internal());sid=s["id"];self.engine.run(sid,threading.Event())
        self.assertFalse(any(t["stage"]=="investigate" and t["data"].get("entrypoint")=="jobs.py:1" for t in self.store.tasks(sid)))
        ledger=json.loads((self.store.session_dir(sid)/"out-of-policy.json").read_text())
        self.assertTrue(any(x["reason"].startswith("attacker 'internal_service'") for x in ledger["items"]))
        self.assertIn("## Out-of-policy surface",(self.store.session_dir(sid)/"report.md").read_text())

    def test_sweep_entrypoint_in_untraced_file_starts_a_second_tracing_round(self):
        (self.repo/"helpers.py").write_text("def run_query(sql):\n    return db.execute(sql)\n")
        (self.repo/"cli.py").write_text("import sys\nfrom helpers import run_query\nrun_query(sys.argv[1])\n")
        class Sweeper(WorkflowFake):
            def mapping(self,stage,c):
                obj=super().mapping(stage,c)
                if stage=="survey":obj["conventions"][1]["pattern"]=r"db\.execute\("
                if stage=="sweep":
                    obj["sinks"]=[{"id":x["id"],"verdict":"reachable","entrypoint":"cli.py:3","reason":"argv flows into run_query"}
                        for x in c["sinks_outstanding"]]
                return obj
        s=self.session(Sweeper());sid=s["id"];self.engine.run(sid,threading.Event())
        rounds={(t["data"].get("round"),tuple(t["data"]["files"])) for t in self.store.tasks(sid) if t["stage"]=="trace"}
        self.assertIn((2,("cli.py",)),rounds)
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def test_outline_action_and_regex_search_give_the_model_more_files(self):
        (self.repo/"other.py").write_text("def helper(x):\n    return os.system(x)\n")
        s=self.session(Fake([{"action":"outline","files":["other.py","./service.py","missing.py"],"question":"who runs commands?"},
            {"action":"search","pattern":r"os\.system\(","regex":True},
            {"action":"search","pattern":"(a+)+","regex":True}]))
        source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"t","files":["service.py"],"source_ranges":[{"file":"service.py","start":1,"end":2}],"obligations":[]})
        task=lambda:self.store.tasks(s["id"])[0]
        self.engine.step(s["id"],task(),source,threading.Event())
        seen=task()["data"]["observations"][-1]
        self.assertEqual([o["file"] for o in seen["outlines"]],["other.py","service.py"])
        self.assertIn("os.system",seen["outlines"][0]["outline"])
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual([(x["file"],x["line"]) for x in task()["data"]["observations"][-1]["matches"]],[("other.py",2)])
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertIn("contract_error",task()["data"]["observations"][-1])

    def test_independent_lookups_in_one_response_all_run_in_one_turn(self):
        (self.repo/"other.py").write_text("def helper(x):\n    return os.system(x)\n")
        reply="\n".join(json.dumps(x) for x in ({"action":"search","pattern":"os.system"},
            {"action":"outline","files":["other.py"]},{"action":"read","file":"./missing.py"},
            {"action":"read_batch","reads":[{"file":"./other.py","start":1,"end":2}]}))
        s=self.session(TextFake([reply]));source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"name":"t","files":["service.py"],"source_ranges":[{"file":"service.py","start":1,"end":2}],"obligations":[]})
        task=lambda:self.store.tasks(s["id"])[0]
        self.engine.step(s["id"],task(),source,threading.Event())
        d=task()["data"];seen=d["observations"]
        self.assertEqual(d["turn"],1)  # one model call (TextFake holds a single reply) ran all four lookups
        pick=lambda key:[o for o in seen if key in o]
        self.assertEqual([(x["file"],x["line"]) for x in pick("matches")[0]["matches"]],[("other.py",2)])
        self.assertEqual([o["file"] for o in pick("outlines")[0]["outlines"]],["other.py"])
        self.assertEqual(pick("excerpts")[0]["excerpts"][0]["file"],"other.py")
        # The unrunnable read is explained to the model, not silently dropped.
        self.assertIn("missing.py",json.dumps(pick("host_feedback")))

    def test_map_only_writes_the_ledger_and_starts_no_investigation(self):
        s=self.session(WorkflowFake(candidate=True),map_only=True);sid=s["id"];self.engine.run(sid,threading.Event())
        stages={t["stage"] for t in self.store.tasks(sid)}
        self.assertFalse(stages-{"survey","outline","trace","sweep","coverage"})
        trace=next(t for t in self.store.tasks(sid) if t["stage"]=="trace")
        self.assertEqual(trace["data"]["boundaries"][0]["entrypoints"],["service.py:1"])
        ledger=json.loads((self.store.session_dir(sid)/"mapping-coverage.json").read_text())
        self.assertEqual(ledger["files"]["service.py"]["verdict"],"surface")
        self.assertEqual(ledger["files"]["service.py"]["read"],"full")
        coverage=json.loads((self.store.session_dir(sid)/"coverage.json").read_text())
        self.assertTrue(coverage["mapping"]["complete"])
        self.assertEqual(self.store.session(sid)["status"],"completed")

    def test_survey_problems_get_one_corrective_turn_then_the_draft_is_used(self):
        bad={"action":"done","components":[{"name":"app","kind":"service","paths":["service.py"]}],
            "conventions":[{"role":"entrypoint","name":"handler","pattern":r"^def \w+\("},{"role":"sink","name":"broken","pattern":"(a+)+"},
                {"role":"sink","name":"lookup","pattern":r"docs\["}]}
        s=self.session(Fake([bad,bad]));source=self.source(s["id"])
        from comet.mapping import survey_task
        self.store.task(s["id"],"survey",survey_task(source,list(source.index)),key="survey")
        task=lambda:self.store.tasks(s["id"])[0]
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual(task()["state"],"pending");self.assertIn("survey_draft",task()["data"])
        self.assertIn("broken",json.dumps(task()["data"]["observations"][-1]["problems"]))
        self.engine.step(s["id"],task(),source,threading.Event())
        self.assertEqual(task()["state"],"done")
        self.assertEqual([c["name"] for c in task()["data"]["survey"]["conventions"]],["handler","lookup"])


if __name__=="__main__":unittest.main()
