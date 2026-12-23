"""Read-only latency/throughput diagnosis for one independent Comet assessment."""
import collections
from datetime import datetime,timezone
import json
from pathlib import Path
import sqlite3
import sys

db=sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+"?mode=ro",uri=True,timeout=5)
db.row_factory=sqlite3.Row
sid=sys.argv[2];now=datetime.now(timezone.utc)
tasks={r["id"]:dict(r) for r in db.execute("SELECT * FROM tasks WHERE session=?",(sid,))}
for t in tasks.values():t["data"]=json.loads(t["data"])
actions=[]
for r in db.execute("SELECT * FROM actions WHERE session=? ORDER BY rowid",(sid,)):
    req=json.loads(r["request"]);resp=json.loads(r["response"]) if r["response"] else {}
    try:reply=json.loads(resp.get("text",""))
    except (ValueError,TypeError):reply={}
    age=round((now-datetime.fromisoformat(r["created"])).total_seconds())
    actions.append({"task":tasks[r["task"]]["data"].get("name"),"state":r["state"],"age_seconds":age,
        "prompt_chars":len(req.get("prompt","")),"reply_action":reply.get("action"),"reply_keys":list(reply),"record_count":len(reply.get("records",[])),"response_chars":len(resp.get("text","")),
        "record_slots":[str(x.get("kind"))+":"+str(x.get("key")) for x in reply.get("records",[]) if isinstance(x,dict)],
        "remote_phase":json.loads(r["remote"] or "{}").get("phase")})
event_stats=[dict(r) for r in db.execute("SELECT kind,count(*) AS count,sum(length(data)) AS characters FROM events WHERE session=? GROUP BY kind",(sid,))]
cursor_stats=[dict(r) for r in db.execute("SELECT json_extract(data,'$.kind') AS event_kind,count(*) AS count,sum(length(data)) AS characters FROM events WHERE session=? AND kind='cursor' GROUP BY event_kind",(sid,))]
print(json.dumps({"action_states":dict(collections.Counter(a["state"] for a in actions)),"recent_actions":actions[-22:],
    "tasks":[{"name":t["data"].get("name"),"stage":t["stage"],"state":t["state"],"turn":t["data"].get("turn"),
        "last_error":next((o for o in reversed(t["data"].get("observations",[])) if any(k in o for k in ("error","mapping_directive","observer_directive"))),None)} for t in tasks.values()],
    "events":event_stats,"cursor_events":cursor_stats},indent=2))
