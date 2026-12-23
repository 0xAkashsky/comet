"""Survey-labelled scope: vendored, offline client and tool code is not mapped, and a resumed scan sets aside
work an older release planned there without touching completed actions, evidence or findings."""
import json
import threading
import time
import unittest
from unittest.mock import patch
import test_core as core
from workflow_fixture import WorkflowFake
from comet.mapping import out_of_scope_files,OUT_OF_SCOPE
from comet.source import Sources
from comet.state import atomic,digest

VENDORED="clients/Misc/libwebp/decode.c"
DESKTOP="clients/Desktop/Viewer.cs"
CORE_LIB="clients/Core/Codec.cs"
COMPONENTS=[
    {"name":"app","kind":"service","paths":["service.py"],"exposure":"authenticated"},
    {"name":"Vendored libwebp","kind":"third_party","paths":["clients/Misc/libwebp/"],"exposure":"offline"},
    {"name":"Desktop clients","kind":"client","paths":["clients/"],"exposure":"offline"},
    {"name":"Core library","kind":"library","paths":["clients/Core/"],"exposure":"offline"}]


def write_repo(repo):
    for path,text in ((VENDORED,"int decode(char *p) {\n  return p[0];\n}\n"),
                      (DESKTOP,"class Viewer {\n  void Show() {}\n}\n"),
                      (CORE_LIB,"class Codec {\n  byte[] Read(byte[] b) { return b; }\n}\n")):
        p=repo/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)


class ScopedSurvey(WorkflowFake):
    """The fixture model, answering the survey with component labels like a real-world survey."""
    def mapping(self,stage,c):
        obj=super().mapping(stage,c)
        if stage=="survey":obj["components"]=COMPONENTS
        return obj


class ScopeRuleTests(unittest.TestCase):
    def test_labels_decide_scope_and_critical_files_stay(self):
        files=["service.py",VENDORED,DESKTOP,CORE_LIB]
        survey={"components":COMPONENTS,"critical_files":[]}
        self.assertEqual(set(out_of_scope_files(files,survey)),{VENDORED,DESKTOP})
        # The broader scope still maps client code, never vendored code.
        self.assertEqual(set(out_of_scope_files(files,survey,"all")),{VENDORED})
        # A client someone can send data to (not offline) is mapped.
        reachable=[dict(c,exposure="internet") if c["kind"]=="client" else c for c in COMPONENTS]
        self.assertEqual(set(out_of_scope_files(files,{"components":reachable})),{VENDORED})
        # A file the survey calls security-critical is always mapped.
        keep={"components":COMPONENTS,"critical_files":[{"file":DESKTOP,"why":"token cache"}]}
        self.assertEqual(set(out_of_scope_files(files,keep)),{VENDORED})


class ScopeEngineTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_new_scan_never_outlines_or_traces_out_of_scope_components(self):
        write_repo(self.repo)
        s=self.session(ScopedSurvey(candidate=True));sid=s["id"]
        self.engine.run(sid,threading.Event())
        # A candidate finding without a test runtime finishes "with warnings" (its regression test is pending).
        self.assertIn(self.store.session(sid)["status"],("completed","completed_with_warnings"))
        self.assertTrue(any(t["stage"]=="investigate" for t in self.store.tasks(sid)))
        tasks=self.store.tasks(sid)
        mapped={f for t in tasks if t["stage"] in ("outline","trace","sweep","coverage") for f in t["data"].get("files",[])}
        self.assertIn("service.py",mapped);self.assertIn(CORE_LIB,mapped)
        self.assertNotIn(VENDORED,mapped);self.assertNotIn(DESKTOP,mapped)
        book=json.loads((self.store.session_dir(sid)/"mapping-coverage.json").read_text())
        self.assertEqual(set(book["out_of_scope"]),{VENDORED,DESKTOP})
        self.assertNotIn(VENDORED,book["files"])
        self.assertEqual(book["summary"]["out_of_scope"]["files"],2)
        # Out-of-scope files stay readable on demand: they are still in the inventory.
        self.assertIn(VENDORED,json.loads((self.store.session_dir(sid)/"inventory.json").read_text()))

    def test_resume_sets_aside_older_out_of_scope_work_and_keeps_completed_work(self):
        """A scan planned before the scope rule (like a long-running scan) resumes cleanly."""
        write_repo(self.repo)
        s=self.session(WorkflowFake());sid=s["id"]
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        atomic(self.store.session_dir(sid)/"inventory.json",source.index)
        self.store.patch(sid,source_digest=digest(source.index),inventory_count=len(source.index))
        files=["service.py",VENDORED,DESKTOP,CORE_LIB]
        survey={"components":COMPONENTS,"critical_files":[],"auth_model":"fixture","trust_zones":"fixture","summary":"fixture",
            "conventions":[{"role":"entrypoint","name":"python handler","pattern":r"^def \w+\(","paths":[]}]}
        sv=self.store.task(sid,"survey",{"name":"Architecture survey"},key="survey")
        self.store.set_task(sv,"done",{"name":"Architecture survey","survey":survey,"disposition":"completed"})
        ol=self.store.task(sid,"outline",{"name":"outline"},key=["outline",files])
        self.store.set_task(ol,"done",{"name":"outline","files":files,"disposition":"completed","dispositions":{
            f:{"verdict":"surface" if f=="service.py" else "no_surface","entrypoints":[{"line":1,"what":"handler"}] if f=="service.py" else [],
               "sinks":[],"controls":[],"reason":"fixture"} for f in files}})
        def trace(name,unit_files,state="pending",**extra):
            tid=self.store.task(sid,"trace",{"name":name},key=["trace",1,unit_files])
            self.store.set_task(tid,state,{"name":name,"files":unit_files,"round":1,"turn":0,"observations":[],
                "source_ranges":[{"file":f,"start":1,"end":source.line_count(f)} for f in unit_files],
                "obligations":[{"file":f,"kind":"file","why":"fixture"} for f in unit_files],**extra})
            return tid
        # Finished earlier: a desktop trace with a committed (paid) action and its evidence.
        done_desktop=trace("Trace Desktop clients: Viewer.cs",[DESKTOP])
        action=self.store.prepare(sid,done_desktop,{"prompt":"earlier call"})
        self.store.response(action["id"],{"text":"{}","usage":{"input_tokens":5,"output_tokens":1}},0.01)
        evidence={"id":"ev-desktop","session":sid,"file":DESKTOP,"start":1,"end":3,"text":"1: class Viewer {","sha256":source.index[DESKTOP]["sha256"],"kind":"source"}
        self.store.commit(action["id"],done_desktop,{**self.store.tasks(sid)[-1]["data"],"disposition":"completed"},done=True,evidence=[evidence])
        vendored=trace("Trace Vendored: decode.c",[VENDORED])
        mixed=trace("Trace Desktop clients+Core library",[DESKTOP,CORE_LIB])
        app=trace("Trace app: service.py",["service.py"])
        inv=self.store.task(sid,"investigate",{"name":"libwebp decode"},key="inv-vendored")
        self.store.set_task(inv,"pending",{"name":"libwebp decode","files":[VENDORED],"site":VENDORED+":2","turn":0,"observations":[]})
        self.store.patch(sid,status="paused",mapping={"step":"trace","round":1})
        before={a["id"]:(a["state"],a["cost"]) for a in self.store.actions(sid)}

        with patch.object(self.engine,"start"):self.engine.resume(sid)
        self.engine.run(sid,threading.Event())

        tasks={t["id"]:t for t in self.store.tasks(sid)}
        self.assertEqual(self.store.session(sid)["status"],"completed")
        for tid in (vendored,inv):
            self.assertEqual(tasks[tid]["state"],"done");self.assertEqual(tasks[tid]["data"]["disposition"],OUT_OF_SCOPE)
            self.assertIn("Not mapped in this scope",tasks[tid]["data"]["reason"])
        # Work touching an in-scope file still runs; completed work and its paid action and evidence are untouched.
        for tid in (mixed,app):
            self.assertEqual(tasks[tid]["state"],"done");self.assertNotEqual(tasks[tid]["data"].get("disposition"),OUT_OF_SCOPE)
        self.assertEqual(tasks[done_desktop]["data"]["disposition"],"completed")
        after={a["id"]:(a["state"],a["cost"]) for a in self.store.actions(sid)}
        self.assertEqual({k:after[k] for k in before},before)
        self.assertIn("ev-desktop",{e["id"] for e in self.store.records("evidence",sid)})
        # No model call was made for the set-aside work.
        sent=[json.loads(r["prompt"].split("\nCONTEXT DATA:\n",1)[1])["task"].get("name") for r in self.transport.requests]
        self.assertNotIn("Trace Vendored: decode.c",sent);self.assertNotIn("libwebp decode",sent)
        self.assertTrue(any("set aside pending work" in line for line in self.store.log_tail(sid)))

    def test_resume_applies_newer_scope_rules_to_a_pinned_inventory(self):
        """A scan inventoried under older path rules (migrations, vendored copies mapped) is narrowed on resume."""
        write_repo(self.repo)
        migration="app/migrations/0003_load_initial_data.py"
        lib="static/js/lib/jquery-ui-1.11.4.js"
        for path,text in ((migration,"def forwards(apps, schema_editor):\n    pass\n"),(lib,"/*! jQuery UI */\nvar a=1;\n")):
            p=self.repo/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
        s=self.session(WorkflowFake());sid=s["id"]
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        report=source.inventory_report("core",source.scope_summary("core"))
        # As the older rules pinned it: the migration was mapped and the library copy was indexed and mapped.
        old=dict(source.index);old[migration]={**old[migration],"role":"core","role_reason":"application source"}
        raw=(self.repo/lib).read_bytes();import hashlib;h=hashlib.sha256(raw).hexdigest()
        (self.store.output_dir(sid,"source")/h).write_bytes(raw)
        old[lib]={"sha256":h,"bytes":len(raw),"lines":2,"role":"core","role_reason":"unclassified script (kept)"}
        directory=self.store.session_dir(sid)
        atomic(directory/"inventory.json",old);atomic(directory/"inventory-scope.json",report)
        self.store.patch(sid,source_digest=digest(old),inventory_count=len(old),inventory_scope=report)
        pinned=Sources(self.repo,self.store.output_dir(sid,"source"));pinned.load(json.loads((directory/"inventory.json").read_text()))
        moved=self.engine.apply_scope_rules(sid,pinned)
        self.assertEqual(set(moved),{migration,lib})
        saved=json.loads((directory/"inventory.json").read_text())
        self.assertEqual(saved[migration]["role"],"migration");self.assertEqual(saved[lib]["role"],"excluded")
        self.assertEqual(saved[lib]["sha256"],h)  # still pinned and readable
        scope=json.loads((directory/"inventory-scope.json").read_text())
        self.assertEqual(scope["audit"],report["audit"]);self.assertIn(migration,scope["rescoped"]["files"])
        self.assertEqual(self.store.session(sid)["source_digest"],digest(old))
        self.assertTrue(any("Scope rules updated: 2 files" in line for line in self.store.log_tail(sid)))
        self.assertEqual(self.engine.apply_scope_rules(sid,pinned),{})  # once per rules version

    def test_work_with_a_call_in_flight_is_left_to_finish(self):
        write_repo(self.repo)
        s=self.session(WorkflowFake());sid=s["id"]
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        sv=self.store.task(sid,"survey",{"name":"survey"},key="survey")
        self.store.set_task(sv,"done",{"name":"survey","survey":{"components":COMPONENTS,"conventions":[],"critical_files":[]}})
        tid=self.store.task(sid,"trace",{"name":"vendored","files":[VENDORED]},key="t")
        mapper=self.engine.mapper(sid,source)
        self.assertEqual(mapper.set_aside(self.store.tasks(sid),busy={tid}),{})
        self.assertEqual(self.store.tasks(sid)[-1]["state"],"pending")
        self.assertEqual(mapper.set_aside(self.store.tasks(sid)),{"trace":1})


class SubmitCheckTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_submit_check_does_not_wait_for_the_step_lock(self):
        s=self.session();sid=s["id"]
        source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        tid=self.store.task(sid,"trace",{"name":"t","files":["service.py"],"round":1,"turn":0,"observations":[],
            "source_ranges":[{"file":"service.py","start":1,"end":2}],"obligations":[{"file":"service.py","kind":"file","why":"x"}]})
        result={}
        def check():result["out"]=self.engine.preview(sid,tid,source,{"action":"done","boundaries":[],
            "reviewed_files":[{"file":"service.py","verdict":"no_surface","reason":"fixture: no request handling here"}]},[])
        # Another task holds the step lock (e.g. applying its answer); the check must not queue behind it.
        with self.engine.step_lock:
            worker=threading.Thread(target=check);worker.start();worker.join(10)
            self.assertFalse(worker.is_alive(),"submit check waited for the global step lock")
        self.assertIn("problems",result["out"])

    def test_per_call_state_is_separate_per_thread(self):
        s=self.session();engine=self.engine
        engine._current_packet=["main"]
        seen={}
        def other():
            seen["before"]=list(engine._current_packet);engine._current_packet=["other"]
        t=threading.Thread(target=other);t.start();t.join()
        self.assertEqual(seen["before"],[]);self.assertEqual(engine._current_packet,["main"])


class EvidenceCacheTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_cached_evidence_matches_the_table(self):
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"name":"t"})
        def add(i,text="x"):
            a=self.store.prepare(sid,tid,{"p":i})
            self.store.commit(a["id"],tid,{"name":"t"},evidence=[{"id":f"e{i}","session":sid,"file":"f","start":i,"end":i,"text":text}])
        for i in range(3):add(i)
        self.assertEqual(sorted(e["id"] for e in self.store.records("evidence",sid)),["e0","e1","e2"])
        add(3);add(2,"replaced")
        got={e["id"]:e for e in self.store.records("evidence",sid)}
        self.assertEqual(sorted(got),["e0","e1","e2","e3"]);self.assertEqual(got["e2"]["text"],"replaced")
        # Callers get copies: changing one does not change the cache.
        got["e0"]["text"]="mutated"
        self.assertEqual(next(e for e in self.store.records("evidence",sid) if e["id"]=="e0")["text"],"x")
        with self.store.db(sid) as db:db.execute("DELETE FROM evidence WHERE id='e1'")
        self.assertEqual(sorted(e["id"] for e in self.store.records("evidence",sid)),["e0","e2","e3"])

    def test_checkpoint_summarizes_tasks_and_counts_evidence(self):
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"name":"t","source_ranges":[{"file":"f","start":1,"end":2}]*500})
        a=self.store.prepare(sid,tid,{"p":1})
        self.store.commit(a["id"],tid,{"name":"t"},evidence=[{"id":"e","session":sid,"file":"f","start":1,"end":1,"text":"y"*50000}])
        self.store.heartbeat(sid)
        saved=json.loads((self.store.session_dir(sid)/"recovery.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["evidence_records"],1);self.assertLess(len(json.dumps(saved)),20000)
        self.assertEqual(saved["tasks"][0]["name"],"t")


class LiveViewTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_live_view_reads_do_not_parse_every_task(self):
        from comet.web import App
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"name":"waiting trace"})
        for i in range(5):self.store.task(sid,"investigate",{"name":f"i{i}"})
        a=self.store.prepare(sid,tid,{"p":1});self.store.remote(a["id"],{"run_id":"r"})
        app=App.__new__(App);app.store=self.store
        with patch.object(self.store,"tasks",side_effect=AssertionError("live view must not read every task")):
            detail=app.detail(sid)
            self.assertEqual(detail["waiting_calls"][0]["name"],"waiting trace")
            self.assertEqual(detail["waiting_calls"][0]["stage"],"trace")
            self.assertEqual(detail["findings"]["coverage"]["tasks"],6)
            self.assertEqual(self.store.get_task(sid,tid)["data"]["name"],"waiting trace")
            self.assertIsNone(self.store.get_task(sid,"missing"))
        first=self.store.change_marker(sid)
        self.assertEqual(first,self.store.change_marker(sid))
        self.store.emit(sid,"log",{"line":"x"})
        self.assertNotEqual(first,self.store.change_marker(sid))
        second=self.store.change_marker(sid);self.store.patch(sid,phase="trace")
        self.assertNotEqual(second,self.store.change_marker(sid))


if __name__=="__main__":unittest.main()
