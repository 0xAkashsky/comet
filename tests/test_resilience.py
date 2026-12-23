import json
import threading
from types import SimpleNamespace
from unittest.mock import patch
import unittest
import test_core as core
from test_core import Fake
from comet.state import QuotaStop,Paused
from comet.cursor import Cursor
from comet.state import token_counts
from comet.source import Sources
from comet.sandbox import run_python_test
from workflow_fixture import WorkflowFake

class ResilienceTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    def test_quota_stops_before_any_followup(self):
        class Limited(Fake):
            def run(self,*args):
                self.calls+=1;raise QuotaStop("monthly limit")
        f=Limited();s=self.session(f)
        self.engine.run(s["id"],threading.Event())
        self.assertEqual(f.calls,1)
        self.assertEqual(self.store.session(s["id"])["status"],"quota_paused")
    def test_pause_stops_dispatch(self):
        f=Fake();s=self.session(f);stop=threading.Event();stop.set()
        self.engine.run(s["id"],stop)
        self.assertEqual(f.calls,0)
        self.assertEqual(self.store.session(s["id"])["status"],"paused")
    def test_fabricated_citation_not_accepted(self):
        s=self.session();source=Sources(self.repo,self.root/"snap");source.inventory()
        self.engine._current_session=s["id"]
        self.assertEqual(self.engine.citations(source,[{"file":"service.py","start":1,"end":2}]),[])
    def test_future_source_line_not_accepted(self):
        s=self.session();source=Sources(self.repo,self.root/"snap");source.inventory()
        self.assertEqual(self.engine.citations(source,[{"file":"service.py","start":1,"end":999}]),[])
    def test_restated_boundaries_at_one_site_merge_into_one_investigation(self):
        trace=[{"file":"service.py","start":1,"end":2}]
        f=WorkflowFake(boundaries=[
              {"name":"tenant","actor":"user","files":["service.py"],"evidence":trace,"question":"Tenant?"},
              {"name":"auth","actor":"guest","files":["service.py"],"evidence":trace,"question":"Authentication?"}])
        s=self.session(f);self.engine.run(s["id"],threading.Event())
        tasks=[t for t in self.store.tasks(s["id"]) if t["stage"]=="investigate"]
        # Same entrypoint, same lines: one investigation answers both questions, whatever their wording.
        self.assertEqual(len(tasks),1);self.assertEqual({q["question"] for q in tasks[0]["data"]["questions"]},{"Tenant?","Authentication?"})
        self.assertGreater(f.calls,3)
    def test_proto_usage_string_counts(self):
        self.assertEqual(token_counts({"inputTokens":"100","cacheReadTokens":"30","outputTokens":"20"}),
            {"input_tokens":100,"cache_read_tokens":30,"output_tokens":20})
    def test_missing_usage_is_unmeasured_and_never_a_dispatch_stop(self):
        class MissingUsage(WorkflowFake):
            def run(self,*args):
                result=super().run(*args);result["usage"]={};return result
        f=MissingUsage();s=self.session(f);self.engine.run(s["id"],threading.Event())
        self.assertEqual(self.store.session(s["id"])["status"],"completed")
        usage=self.store.usage(s["id"])
        self.assertGreater(usage["missing_usage_calls"],3)
        self.assertIsNone(usage["input_tokens"])
        self.assertNotIn("estimated_usd",usage)
    def test_invalid_usage_is_not_reported_as_zero(self):
        self.assertIsNone(token_counts({"input_tokens":-1,"output_tokens":10}))
        self.assertIsNone(token_counts({"input_tokens":True,"output_tokens":10}))
    def test_recovered_terminal_does_not_wait_on_detached_handle(self):
        s=self.session()
        terminal={"status":"finished","result":"{}","usage":{"input_tokens":4,"output_tokens":2}}
        run=SimpleNamespace(id="run-test",usage=None,observe=lambda:iter([
            {"kind":"result","result":terminal}]),wait=lambda:(_ for _ in ()).throw(AssertionError("Detached wait")))
        c=Cursor.__new__(Cursor);c.active={};c.lock=threading.RLock()
        c.client=SimpleNamespace(get_run=lambda x:run)
        action={"id":"a","state":"sent","remote":json.dumps({"run_id":"run-test"}),"response":None}
        result=c.run({"model":"composer-2.5"},action,self.store,s["id"],threading.Event())
        self.assertEqual(result["text"],"{}")
    def test_stream_quota_translated(self):
        s=self.session()
        def stream():raise RuntimeError("You've reached your monthly usage limit")
        c=Cursor.__new__(Cursor);c.active={};c.lock=threading.RLock()
        c.client=SimpleNamespace(get_run=lambda x:SimpleNamespace(observe=stream))
        with self.assertRaises(QuotaStop):
            c.run({"model":"composer-2.5"},{"id":"a","state":"sent","remote":'{"run_id":"r"}'},
                  self.store,s["id"],threading.Event())
    def test_periodic_checkpoint_does_not_call_model(self):
        s=self.session();self.engine.heartbeat_interval=.02
        finished=threading.Event()
        thread=threading.Thread(target=self.engine.heartbeat,args=(s["id"],threading.Event(),finished))
        thread.start()
        for _ in range(50):
            if (self.store.session_dir(s["id"])/"recovery.json").exists():break
            finished.wait(.01)
        finished.set();thread.join()
        self.assertTrue((self.store.session_dir(s["id"])/"recovery.json").exists())
        self.assertEqual(self.transport.calls,0)
    def test_unpinned_container_image_rejected_without_execution(self):
        s=self.session()
        with patch("comet.sandbox.subprocess.run") as run:
            with self.assertRaises(ValueError):run_python_test(self.store,s["id"],"x","print(1)","python:latest")
            run.assert_not_called()

if __name__=="__main__":unittest.main()
