"""Replay saved answers through Engine.step in disposable copies; never call a model."""
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
from comet.engine import Engine
from comet.state import Store,atomic,digest
from comet.source import Sources

root=Path(sys.argv[1]);sid=sys.argv[2]
db=sqlite3.connect((root/"state.sqlite3").resolve().as_uri()+"?mode=ro",uri=True);db.row_factory=sqlite3.Row
actions=[dict(a) for a in db.execute("SELECT * FROM actions WHERE session=? ORDER BY rowid",(sid,))]
workflow=[json.loads(r[0]) for r in db.execute("SELECT data FROM workflow WHERE session=? ORDER BY rowid",(sid,))]
inventory=json.loads((root/"inventory.json").read_text());results=[];past_ids=set()
class Recorded:
    calls=0
    def run(self,*args):
        self.calls+=1
        if self.calls!=1:raise AssertionError("Offline replay cannot dispatch another action")
        return {"text":json.loads(current["response"])["text"]}
    def cancel(self,*args):return []

with tempfile.TemporaryDirectory(prefix="comet-response-replay-") as tmp:
    base=Path(tmp);repo=base/"repo";repo.mkdir()
    for file,meta in inventory.items():
        target=(repo/file).resolve()
        if not target.is_relative_to(repo.resolve()):raise ValueError("Invalid pinned source path")
        target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(root/"source"/meta["sha256"],target)
    for number,current in enumerate(actions):
        if not current.get("response"):continue
        request=json.loads(current["request"]);context=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1]);stage=request["stage"]
        store=Store(base/("state"+str(number)));transport=Recorded();engine=Engine(store,transport)
        session=engine.create(repo);new_sid=session["id"]
        source=Sources(repo,store.output_dir(new_sid,"source"));source.inventory()
        store.patch(new_sid,source_digest=digest(inventory));atomic(store.session_dir(new_sid)/"inventory.json",inventory)
        data=dict(context["task"]);data["turn"]=0
        tid=store.task(new_sid,stage,data,key="recorded-action")
        supplied=list(context.get("source_packet",[]))
        for obs in data.get("observations",[]):
            if obs.get("file") and obs.get("text"):supplied.append(obs)
            supplied.extend(obs.get("excerpts",[]))
        evidence=[{**e,"id":digest([new_sid,i]),"session":new_sid,"kind":"source","sha256":inventory[e["file"]]["sha256"]} for i,e in enumerate(supplied) if e.get("file") in inventory]
        prior=[{**r,"session":new_sid,"task":tid if r["task"]==current["task"] else r["task"]} for r in workflow if r["id"] in past_ids]
        store.commit("seed",tid,data,evidence=evidence,workflow=prior)
        engine.step(new_sid,store.tasks(new_sid)[0],source,threading.Event())
        task=store.tasks(new_sid)[0];findings=store.records("findings",new_sid)
        assert not any(f.get("reportable") for f in findings),"Replay cannot promote raw model claims"
        results.append({"original_action":current["id"],"stage":stage,"task_state":task["state"],"leads_preserved":len(findings),"reason":task["data"].get("reason") if task["state"]=="blocked" else None})
        # Original stored record IDs use the response array index.
        past_ids.update(digest([current["id"],i]) for i in range(64))
print(json.dumps({"replayed_answers":len(results),"real_model_calls":0,"candidate_occurrences_preserved":sum(r["leads_preserved"] for r in results),
    "blocked_answers":sum(r["task_state"]=="blocked" for r in results),"results":results},indent=2))
