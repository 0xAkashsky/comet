"""Print response shapes, not source/secrets, for one independent assessment."""
import json
from pathlib import Path
import sqlite3
import sys
db=sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+"?mode=ro",uri=True);db.row_factory=sqlite3.Row
sid=sys.argv[2]
failures={json.loads(r[0])["action"]:json.loads(r[0])["reason"] for r in db.execute("SELECT data FROM events WHERE session=? AND kind='schema_error'",(sid,))}
seen=set()
for a in db.execute("SELECT * FROM actions WHERE session=? ORDER BY rowid",(sid,)):
    req=json.loads(a["request"]);payload=json.loads(a["response"] or "{}")
    reason=failures.get(a["id"])
    marker=(req.get("stage"),reason)
    if not reason or marker in seen:continue
    seen.add(marker)
    text=payload.get("text","")
    try:obj=json.loads(text)
    except ValueError:
        print(json.dumps({"stage":req.get("stage"),"reason":reason,"prefix_type":"xml" if text.lstrip().startswith("<") else "fence" if text.lstrip().startswith("```") else "prose","contains_json_action":'"action"' in text}));continue
    print(json.dumps({"stage":req.get("stage"),"reason":reason,"action":obj.get("action"),"finding_keys":[list(f) for f in obj.get("findings",[])],
        "records":[{"kind":r.get("kind"),"key":r.get("key"),"top_fields":list(r),"data_fields":list(r.get("data",{})),"status":r.get("data",{}).get("status"),"evidence":r.get("evidence",[])} for r in obj.get("records",[])]}))
