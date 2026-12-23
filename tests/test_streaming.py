import copy
import json
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import test_core as core
import test_efficiency as efficiency
from test_core import Fake
from workflow_fixture import record
from comet.cursor import Cursor
from comet.skills import missing
from comet.state import QuotaStop,ReconciliationRequired


class StreamingTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session
    source=efficiency.EfficiencyEngineTests.source

    def cursor(self,events):
        c=Cursor.__new__(Cursor);c.active={};c.lock=threading.RLock()
        c.client=SimpleNamespace(get_run=lambda _:SimpleNamespace(id="run",observe=lambda:iter(events)))
        return c

    def test_stream_events_are_preserved_in_far_fewer_transactions(self):
        s=self.session();sid=s["id"]
        events=[{"kind":"sdk_message","sequence":i} for i in range(1000)]
        events.append({"kind":"result","result":{"status":"finished","result":"{}","usage":{"input_tokens":10,"output_tokens":2}}})
        c=self.cursor(events)
        with patch.object(self.store,"emit_batch",wraps=self.store.emit_batch) as batches:
            payload=c.run({"model":"composer-2.5"},{"id":"a","state":"sent","remote":'{"run_id":"run"}'},self.store,sid,threading.Event())
            self.assertLess(batches.call_count,20)
        self.assertEqual(payload["text"],"{}")
        saved=[r["data"] for r in self.store.events(sid) if r["kind"]=="cursor"]
        self.assertEqual(saved,events)

    def test_buffer_is_flushed_on_quota_error(self):
        s=self.session();sid=s["id"]
        def stream():
            yield {"kind":"sdk_message","sequence":0}
            raise QuotaStop("quota")
        c=self.cursor([]);c.client=SimpleNamespace(get_run=lambda _:SimpleNamespace(id="run",observe=stream))
        with self.assertRaises(QuotaStop):c.run({"model":"composer-2.5"},{"id":"a","state":"sent","remote":'{"run_id":"run"}'},self.store,sid,threading.Event())
        self.assertEqual(len([r for r in self.store.events(sid) if r["kind"]=="cursor"]),1)

    def test_bridge_disconnect_preserves_diagnostics_and_requires_reconciliation(self):
        s=self.session();sid=s["id"]
        def stream():
            yield {"kind":"sdk_message","sequence":0}
            raise ConnectionResetError("bridge connection reset")
        c=self.cursor([]);c.client=SimpleNamespace(get_run=lambda _:SimpleNamespace(id="run",observe=stream))
        with self.assertRaises(ReconciliationRequired):c.run({"model":"composer-2.5"},{"id":"a","state":"sent","remote":'{"run_id":"run"}'},self.store,sid,threading.Event())
        self.assertEqual(len([r for r in self.store.events(sid) if r["kind"]=="cursor"]),1)

    def test_log_tail_does_not_decode_unrelated_cursor_payloads(self):
        s=self.session();sid=s["id"]
        with self.store.db(sid) as db:
            db.execute("INSERT INTO events(session,ts,kind,data) VALUES(?,?,?,?)",(sid,"now","cursor","intentionally not JSON"))
        for i in range(4):self.store.emit(sid,"log",{"line":str(i)})
        self.assertEqual(self.store.log_tail(sid,2),["2","3"])

    def test_mapping_done_keeps_cited_records_and_completes_without_extra_call(self):
        # Mapping stages have no record floor; facts the model chooses to record are still saved.
        self.assertEqual([missing(stage,[]) for stage in ("survey","outline","trace","sweep","coverage")],[[]]*5)
        rows=[record("TM","INV:tenant"),record("TM","INV:auth")]
        s=self.session(Fake([{"action":"done","records":rows}]))
        source=self.source(s["id"])
        self.store.task(s["id"],"trace",{"files":["service.py"],"source_ranges":[{"file":"service.py","start":1,"end":2}],"obligations":[]})
        self.engine.step(s["id"],self.store.tasks(s["id"])[0],source,threading.Event())
        self.assertEqual(self.store.tasks(s["id"])[0]["state"],"done")
        self.assertEqual(self.transport.calls,1)
        self.assertEqual(len(self.store.workflow(s["id"])),2)
