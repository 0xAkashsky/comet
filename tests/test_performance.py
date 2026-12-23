"""Performance guards: the hot path must not reopen SQLite, journal token deltas or duplicate prompts."""
import json
import sqlite3
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import test_core as core
from comet.cursor import Cursor
from comet.report import render


class PerformanceTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_store_reuses_one_connection_per_database(self):
        s=self.session();sid=s["id"]
        with patch("comet.state.sqlite3.connect",wraps=sqlite3.connect) as connect:
            for i in range(50):
                self.store.emit(sid,"log",{"line":str(i)});self.store.tasks(sid);self.store.session(sid)
            self.assertEqual(connect.call_count,0)
        self.assertEqual(self.store.log_tail(sid,1),["49"])

    def test_token_deltas_are_counted_not_journaled(self):
        s=self.session();sid=s["id"]
        events=[{"kind":"sdk_message","sdk_message":{"type":"assistant","text":"t"}} for _ in range(500)]
        events+=[{"kind":"sdk_message","sdk_message":{"type":"thinking","text":"t"}} for _ in range(50)]
        events+=[{"kind":"sdk_message","sdk_message":{"type":"status","status":"FINISHED"}},
            {"kind":"result","result":{"status":"finished","result":"{}","usage":{"input_tokens":1,"output_tokens":1}}}]
        c=Cursor.__new__(Cursor);c.active={};c.lock=threading.RLock()
        c.client=SimpleNamespace(get_run=lambda _:SimpleNamespace(id="run",observe=lambda:iter(events)))
        payload=c.run({"model":"composer-2.5"},{"id":"a","state":"sent","remote":'{"run_id":"run"}'},self.store,sid,threading.Event())
        self.assertEqual(payload["text"],"{}")
        saved=[r["data"] for r in self.store.events(sid) if r["kind"]=="cursor"]
        self.assertEqual(len(saved),3)
        self.assertEqual(saved[1],{"kind":"stream_summary","delta_events":{"assistant":500,"thinking":50}})
        self.assertEqual(saved[-1]["kind"],"result")

    def test_recovery_checkpoint_does_not_duplicate_prompts(self):
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"name":"m","turn":0})
        action=self.store.prepare(sid,tid,{"prompt":"P"*50000})
        self.store.response(action["id"],{"text":"A"*50000,"usage":{"input_tokens":3,"output_tokens":4}})
        self.store.heartbeat(sid)
        saved=json.loads((self.store.session_dir(sid)/"recovery.json").read_text(encoding="utf-8"))
        self.assertLess(len(json.dumps(saved)),20000)
        # The summary lists each action without reading its prompt or answer (sizes included: that walked every prompt).
        self.assertEqual({k for k in saved["actions"][0]},{"id","task","state","created"})
        self.assertEqual(self.store.actions(sid)[0]["id"],action["id"])

    def test_usage_is_cached_per_received_answer(self):
        s=self.session();sid=s["id"]
        tid=self.store.task(sid,"trace",{"name":"m","turn":0})
        a=self.store.prepare(sid,tid,{"prompt":"p"});self.store.remote(a["id"],{"run_id":"r"})
        self.store.response(a["id"],{"text":"{}","usage":{"inputTokens":"10","outputTokens":"2"}})
        self.assertEqual(self.store.usage(sid)["input_tokens"],10)
        with patch("comet.state.json.loads",side_effect=AssertionError("answers must not be re-parsed")):
            self.assertEqual(self.store.usage(sid)["output_tokens"],2)

    def test_progress_render_skips_full_prompt_scan(self):
        s=self.session();sid=s["id"]
        render(self.store,sid)
        with patch.object(self.store,"efficiency",side_effect=AssertionError("periodic refresh must not scan prompts")):
            render(self.store,sid,full=False)


if __name__=="__main__":unittest.main()
