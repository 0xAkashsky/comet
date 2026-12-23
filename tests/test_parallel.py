import json
import threading
import time
import unittest
from unittest.mock import patch
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import test_core as core
from test_core import Fake
from workflow_fixture import record,WorkflowFake,MAPPING
from comet.state import Paused,QuotaStop
from comet.source import Sources
from comet.skills import PARALLEL_START,PARALLEL_MAX


class ParallelTests(unittest.TestCase):
    setUp=core.CoreTests.setUp
    tearDown=core.CoreTests.tearDown
    session=core.CoreTests.session

    def test_independent_calls_overlap_up_to_the_adaptive_limit_without_duplicates_or_closure_overlap(self):
        (self.repo/"service.py").unlink()
        for i in range(30):(self.repo/f"file{i:02}.py").write_text("x = 1\ny = 2\n")
        class Concurrent(WorkflowFake):
            """30 components with one entrypoint each: 30 independent tracing packets."""
            def __init__(self):
                super().__init__();self.lock=threading.Lock();self.active=0;self.peak=0;self.first_wave=threading.Event();self.owned=Counter();self.probed=False
            def mapping(self,stage,c):
                obj=super().mapping(stage,c)
                if stage=="survey":
                    obj["components"]=[{"name":f"svc{i:02}","kind":"service","paths":[f"file{i:02}.py"]} for i in range(30)]
                    obj["conventions"][0]["pattern"]=r"^x = 1"
                return obj
            def run(self,request,action,store,sid,stop):
                c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1]);stage=c["stage"]
                with self.lock:
                    probe=stage=="trace" and not self.probed
                    if probe:self.probed=True
                    self.calls+=1;self.active+=1;self.peak=max(self.peak,self.active);self.owned[action["task"]]+=1
                    if self.active==PARALLEL_START:self.first_wave.set()
                    if stage=="closure":assert self.active==1,"Closure overlapped research"
                try:
                    if stage=="trace" and not probe:assert self.first_wave.wait(20),"requests did not overlap after validation probe"
                    if stage in MAPPING:return {"text":json.dumps(self.mapping(stage,c)),"usage":{}}
                    slots=c["missing_contract"][:1]
                    rows=[record(*s.split(":",1)) for s in slots]
                    for r in rows:r["evidence"]=[{"file":"file00.py","start":1,"end":2}]
                    return {"text":json.dumps({"action":"done" if len(slots)==len(c["missing_contract"]) else "record","records":rows,"verdict":"GOAL"})}
                finally:
                    with self.lock:self.active-=1
        model=Concurrent();s=self.session(model);sid=s["id"]
        # One duty per packet keeps the 30 components independent (small ones are normally packed together).
        with patch("comet.mapping.TRACE_MIX_OBLIGATIONS",1):self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"completed")
        traces=[t for t in self.store.tasks(sid) if t["stage"]=="trace"]
        self.assertEqual(len(traces),30)
        # Concurrency starts at PARALLEL_START and rises with clean completions, never above PARALLEL_MAX.
        self.assertGreaterEqual(model.peak,PARALLEL_START);self.assertLessEqual(model.peak,PARALLEL_MAX)
        # survey + one outline packet + 30 traces + 3 closure saturation passes; nothing is called twice.
        self.assertEqual(model.calls,1+1+30+3)
        self.assertTrue(all(model.owned[t["id"]]==1 for t in traces))
        self.assertEqual(len(self.store.actions(sid)),model.calls)
        self.assertEqual(len(self.store.workflow(sid)),3)

    def test_different_packets_cannot_authorize_each_others_citations(self):
        (self.repo/"other.py").write_text("a=1\nb=2\nc=3\nd=4\n")
        (self.repo/"service.py").write_text("a=1\nb=2\nc=3\nd=4\n")
        barrier=threading.Barrier(2)
        class Concurrent(Fake):
            def run(self,request,*args):
                c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1]);barrier.wait(10)
                # Deliberately cite a different file that this action never received.
                file="other.py" if c["task"]["files"]==["service.py"] else "service.py"
                return {"text":json.dumps({"action":"record","records":[{"kind":"TM","key":"fact","summary":"invalid unseen source","data":{"status":"observed"},"evidence":[{"file":file,"start":3,"end":3}]}]})}
        s=self.session(Concurrent());sid=s["id"];source=Sources(self.repo,self.store.output_dir(sid,"source"));source.inventory()
        for file in ("service.py","other.py"):
            self.store.task(sid,"trace",{"files":[file],"source_ranges":[{"file":file,"start":1,"end":1}]},key=file)
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(self.engine.step,sid,t,source,threading.Event()) for t in self.store.tasks(sid)]
            for f in futures:f.result()
        # Both actions were prepared before either response; each packet remains isolated.
        # Previously committed evidence may become globally usable, but not an in-flight packet.
        # The notes survive only as uncited gaps: no unseen citation is ever attached.
        rows=self.store.workflow(sid)
        self.assertTrue(rows and all(r["evidence"]==[] and r["data"]["status"]=="gap" for r in rows))

    def test_pause_drains_inflight_and_retains_received_answers(self):
        for i in range(3):(self.repo/f"file{i}.py").write_text("x = 1\n")
        class Stopper(Fake):
            def run(self,request,action,store,sid,stop):
                stop.set();raise Paused()
        s=self.session(Stopper());sid=s["id"]
        self.engine.run(sid,threading.Event())
        self.assertEqual(self.store.session(sid)["status"],"paused")
        self.assertFalse(any(a["state"]=="committed" for a in self.store.actions(sid)))
