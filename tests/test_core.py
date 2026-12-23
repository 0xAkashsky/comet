import json
from pathlib import Path
import tempfile
import threading
import unittest
from comet.state import Store,atomic,digest,ReconciliationRequired,token_counts,close_all
from comet.engine import Engine
from comet.source import Sources
from comet.web import App,Server
import urllib.request
from workflow_fixture import WorkflowFake
from unittest.mock import patch

class Fake:
    def __init__(self,replies=()):
        self.replies=list(replies);self.calls=0
    def models(self):return [{"id":"composer-2.5","variants":[]}]
    def run(self,request,action,store,sid,stop):
        assert request["model"]=="composer-2.5"
        self.calls+=1
        if not self.replies:raise RuntimeError("Unexpected model call")
        return {"text":json.dumps(self.replies.pop(0)),"usage":{"input_tokens":100,"output_tokens":30}}
    def cancel(self,sid):return []
    def close(self):pass

class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        self.repo=self.root/"repo";self.repo.mkdir()
        (self.repo/"service.py").write_text("def read(user, docs, id):\n    return docs[id]\n")
        self.store=Store(self.root/"state")
    def tearDown(self):close_all();self.tmp.cleanup()
    def session(self,transport=None,**kw):
        self.transport=transport or Fake()
        self.engine=Engine(self.store,self.transport)
        return self.engine.create(self.repo,**kw)
    def test_action_preparation_is_idempotent_without_financial_limits(self):
        s=self.session();a=self.store.prepare(s["id"],"t",{"p":"x"})
        self.assertEqual(a["id"],self.store.prepare(s["id"],"t",{"p":"x"})["id"])
        with self.store.db(s["id"]) as db:db.execute("UPDATE actions SET reservation=999999,cost=999999 WHERE id=?",(a["id"],))
        b=self.store.prepare(s["id"],"t",{"p":"y"})
        self.assertNotEqual(a["id"],b["id"])
        self.assertNotIn("budget_usd",s)
    def test_task_list_cache_follows_every_write_and_hands_out_copies(self):
        sid=self.session()["id"]
        a=self.store.task(sid,"investigate",{"name":"a","turn":0});before=self.store.tasks(sid)
        b=self.store.task(sid,"investigate",{"name":"b","turn":0})
        self.assertEqual([t["id"] for t in self.store.tasks(sid)],[t["id"] for t in before]+[b])
        self.store.set_task(a,"pending",{"name":"a","turn":1})
        mine=next(t for t in self.store.tasks(sid) if t["id"]==a);self.assertEqual(mine["data"]["turn"],1)
        mine["data"]["turn"]=99  # a caller's copy never changes the cache
        self.assertEqual(next(t for t in self.store.tasks(sid) if t["id"]==a)["data"]["turn"],1)
        act=self.store.prepare(sid,b,{"p":"x"});self.store.commit(act["id"],b,{"name":"b","turn":1},done=True)
        self.assertEqual(next(t for t in self.store.tasks(sid) if t["id"]==b)["state"],"done")
        self.store.retry_batch(sid,[{"id":b,"data":{"name":"b","turn":2}}],[])
        fresh=Store(self.store.root)  # a reopened store reads exactly what the cached one shows
        self.assertEqual(self.store.tasks(sid),fresh.tasks(sid))
        self.assertEqual(self.store.tasks(sid),[self.store.get_task(sid,t["id"]) for t in self.store.tasks(sid)])
    def test_cost_usage_and_checkpoint_never_read_saved_prompts(self):
        sid=self.session()["id"];tid=self.store.task(sid,"investigate",{"name":"a","turn":0})
        act=self.store.prepare(sid,tid,{"p":"x"*200000})
        self.store.response(act["id"],{"text":"{}","usage":{"input_tokens":7,"output_tokens":3}},0.5)
        self.assertEqual(self.store.usage(sid)["input_tokens"],7);self.assertEqual(self.store.task_costs(sid)[tid],0.5)
        self.store.heartbeat(sid)
        fresh=Store(self.store.root)  # token counts come from action_usage, not from re-parsing the answer
        self.assertEqual(fresh.usage(sid)["output_tokens"],3)
        with self.store.db(sid) as db:
            for q in ("SELECT rowid AS n,id,task,state,cost FROM actions WHERE session=? AND rowid>? ORDER BY rowid",
                      "SELECT id,task,state,created FROM actions WHERE session=? AND ?>=0 ORDER BY rowid"):
                plan=" ".join(r[-1] for r in db.execute("EXPLAIN QUERY PLAN "+q,(sid,0)))
                self.assertIn("COVERING INDEX actions_meta",plan)
    def test_received_response_replays_without_model(self):
        s=self.session();source=Sources(self.repo,self.root/"snap");source.inventory()
        tid=self.store.task(s["id"],"trace",{"name":"map","turn":0,"files":["service.py"],"observations":[]})
        t=self.store.tasks(s["id"])[0]
        self.transport.replies=[{"action":"read","file":"service.py","start":1,"end":2}]
        with patch.object(self.store,"commit",side_effect=RuntimeError("simulated crash")):
            with self.assertRaises(RuntimeError):self.engine.step(s["id"],t,source,threading.Event())
        self.transport.calls=0
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.transport.calls,0)
        self.assertEqual(len(self.store.records("evidence",s["id"])),1)
    def test_source_changed_blocks_resume(self):
        s=self.session();source=Sources(self.repo,self.store.session_dir(s["id"])/"source")
        source.inventory();atomic(self.store.session_dir(s["id"])/"inventory.json",source.index)
        (self.repo/"service.py").write_text("changed")
        self.engine.run(s["id"],threading.Event())
        self.assertEqual(self.store.session(s["id"])["status"],"reconciliation_required")
        self.assertEqual(self.transport.calls,0)
    def test_checkpoint_and_completed_artifacts(self):
        s=self.session(WorkflowFake())
        self.engine.run(s["id"],threading.Event())
        self.assertTrue((self.store.session_dir(s["id"])/"recovery.json").exists())
        self.assertTrue((self.store.session_dir(s["id"])/"findings.json").exists())
        self.assertGreater(self.transport.calls,1)
        self.assertEqual(self.store.session(s["id"])["status"],"completed")
    def test_source_excludes_secrets_symlinks_and_old_reports(self):
        (self.repo/".env").write_text("secret")
        (self.repo/"security-scan").mkdir();(self.repo/"security-scan"/"findings.json").write_text("{}")
        source=Sources(self.repo,self.root/"snap");source.inventory()
        self.assertEqual(set(source.index),{"service.py"})
    def test_token_counts_keep_cached_input_as_subset(self):
        self.assertEqual(token_counts({"input_tokens":100,"cache_read_tokens":50,"output_tokens":20}),
            {"input_tokens":100,"cache_read_tokens":50,"output_tokens":20})
    def test_offline_end_to_end_candidate_and_independent_review(self):
        trace=[{"file":"service.py","start":1,"end":2}]
        fixture={"title":"Missing object authorization","file":"service.py","line_start":2,
          "actor":"authenticated tenant user","boundary":"tenant","attacker_control":"document id",
          "entrypoint":"service.py:1","description":"No tenant predicate","impact":"Other tenant data",
          "severity":"high","trace":trace}
        f=WorkflowFake(candidate=True)
        s=self.session(f);self.engine.run(s["id"],threading.Event())
        findings=self.store.records("findings",s["id"])
        self.assertEqual(len(findings),1)
        self.assertEqual(findings[0]["status"],"path_traced")
        self.assertNotEqual(findings[0]["status"],"reproduced")
        self.assertFalse(findings[0]["reportable"])
        self.assertEqual(self.store.session(s["id"])["status"],"completed_with_warnings")
        self.assertEqual({p.name for p in self.repo.iterdir() if p.name!=".comet"},{"service.py"})

if __name__=="__main__":unittest.main()
