"""Read-only, scoped summary of an independent Comet assessment; no model calls."""
import collections
import json
from pathlib import Path
import sqlite3
import sys

db=sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+"?mode=ro",uri=True)
db.row_factory=sqlite3.Row
sid=sys.argv[2]
session=json.loads(db.execute("SELECT data FROM sessions WHERE id=?",(sid,)).fetchone()[0])
actions=[dict(r) for r in db.execute("SELECT * FROM actions WHERE session=? ORDER BY rowid",(sid,))]
tasks=[]
for row in db.execute("SELECT * FROM tasks WHERE session=? ORDER BY rowid",(sid,)):
    data=json.loads(row["data"]);owned=[a for a in actions if a["task"]==row["id"]]
    details=[]
    for a in owned:
        request=json.loads(a["request"]);payload=json.loads(a["response"]) if a["response"] else {}
        try:answer=json.loads(payload.get("text",""))
        except (ValueError,TypeError):answer={"action":"non_json"}
        details.append({k:answer[k] for k in ("action","file","start","end","pattern","disposition","reason","verdict") if k in answer})
        if answer.get("boundaries"):details[-1]["boundaries"]=[{"name":b.get("name"),"files":b.get("files")} for b in answer["boundaries"]]
        if answer["action"]=="non_json":
            details[-1].update(fenced=payload.get("text","").lstrip().startswith("```"),text_length=len(payload.get("text","")),response_fields=sorted(payload))
        if answer.get("findings"):details[-1]["finding_titles"]=[f.get("title") for f in answer["findings"]]
    tasks.append({"stage":row["stage"],"state":row["state"],"name":data.get("name"),"files":data.get("files"),
        "turn":data.get("turn"),"disposition":data.get("disposition"),"reason":data.get("reason"),
        "errors":[o["error"] for o in data.get("observations",[]) if "error" in o],"actions":details})
evidence=[json.loads(r[0]) for r in db.execute("SELECT data FROM evidence WHERE session=?",(sid,))]
windows=collections.defaultdict(list)
for e in evidence:
    if e.get("file"):windows[e["file"]].append([e.get("start"),e.get("end")])
print(json.dumps({"session":{k:session.get(k) for k in ("id","repo","options","status","inventory_count")},
    "tasks":tasks,"evidence_windows":windows,"prompt_characters":[len(json.loads(a["request"]).get("prompt","")) for a in actions]},indent=2))
