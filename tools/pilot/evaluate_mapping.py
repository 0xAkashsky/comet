"""Score a finished mapping run of examples/polyglot_fixture against the answer key. Read-only; no model calls.

Usage: python tools/pilot/evaluate_mapping.py <repo>/.comet/scans/<assessment-id> [answer-key.json]
"""
import json
import sqlite3
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

NEAR = 3
MAPPING = ("survey", "outline", "trace", "sweep", "coverage")


def load(scan):
    db = sqlite3.connect(Path(scan, "state.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    session = json.loads(db.execute("SELECT data FROM sessions").fetchone()[0])
    tasks = [{"id": r["id"], "stage": r["stage"], "state": r["state"], "data": json.loads(r["data"])}
             for r in db.execute("SELECT * FROM tasks ORDER BY rowid")]
    actions = [dict(r) for r in db.execute("SELECT id,task,state,request,response FROM actions ORDER BY rowid")]
    return session, tasks, actions


def point(text):
    if isinstance(text, str) and ":" in text:
        f, _, line = text.rpartition(":")
        if line.isdigit():return f, int(line)
    return None


def main():
    scan = Path(sys.argv[1])
    key = json.loads(Path(sys.argv[2] if len(sys.argv) > 2 else Path(__file__).with_name("polyglot-answer-key.json")).read_text())
    session, tasks, actions = load(scan)
    inventory = json.loads((scan / "inventory.json").read_text())
    entries, ranges, sink_points = [], [], []
    reviews, triage_entries, triage_sinks, sweep = [], defaultdict(list), defaultdict(list), {}
    for t in tasks:
        d = t["data"]
        for ref in d.get("boundary_refs", []):
            entries += [p for p in map(point, ref.get("entrypoints", [])) if p]
            ranges += [(r["file"], r["start"], r["end"]) for r in ref.get("evidence", []) + ref.get("hops", [])]
            if ref.get("sink_point"):sink_points.append(tuple(ref["sink_point"]))
        reviews += [(r["file"], r["line"]) for r in d.get("reviews", [])]
        for f, v in d.get("dispositions", {}).items():
            triage_entries[f] += [e["line"] for e in v.get("entrypoints", [])]
            triage_sinks[f] += [s["line"] for s in v.get("sinks", [])]
        for v in d.get("sink_verdicts", []):sweep[(v["file"], v["line"])] = v["verdict"]
    near = lambda pts, f, a, b: any(pf == f and a - NEAR <= pl <= b + NEAR for pf, pl in pts)
    within = lambda f, line: any(rf == f and a <= line <= b for rf, a, b in ranges)

    result = {"entrypoints": {}, "sinks": {}, "dead_sinks": {}, "excluded": {}}
    for e in key["entrypoints"]:
        a, b = e["lines"]
        state = ("traced" if near(entries, e["file"], a, b) else "dismissed" if near(reviews, e["file"], a, b) else "missed")
        result["entrypoints"][e["id"]] = {"state": state, "triage_listed": any(a - NEAR <= x <= b + NEAR for x in triage_entries[e["file"]])}
    for s in key["sinks"]:
        f, line = s["file"], s["line"]
        state = ("reached" if near(sink_points, f, line, line) or within(f, line) else
                 "swept:" + sweep[(f, line)] if (f, line) in sweep else "missed")
        result["sinks"][s["id"]] = {"state": state, "triage_listed": any(abs(x - line) <= NEAR for x in triage_sinks[f])}
    for s in key["dead_sinks"]:
        f, line = s["file"], s["line"]
        result["dead_sinks"][s["id"]] = ("boundary (should be unreachable)" if near(sink_points, f, line, line) or within(f, line)
            else "swept:" + sweep[(f, line)] if (f, line) in sweep else "not raised")
    for f in key["excluded"]:result["excluded"][f] = "excluded" if f not in inventory else "INDEXED"

    by_stage = defaultdict(lambda: {"calls": 0, "prompt_chars": 0, "input_tokens": 0, "output_tokens": 0})
    stage_of = {t["id"]: t["stage"] for t in tasks}
    for a in actions:
        if a["state"] in ("prepared", "discarded"):continue
        row = by_stage[stage_of.get(a["task"], "?")];row["calls"] += 1
        row["prompt_chars"] += len(json.loads(a["request"]).get("prompt", ""))
        usage = (json.loads(a["response"]) or {}).get("usage") or {} if a["response"] else {}
        row["input_tokens"] += int(usage.get("input_tokens") or usage.get("inputTokens") or 0)
        row["output_tokens"] += int(usage.get("output_tokens") or usage.get("outputTokens") or 0)
    seconds = None
    if session.get("started_at") and session.get("finished_at"):
        seconds = (datetime.fromisoformat(session["finished_at"]) - datetime.fromisoformat(session["started_at"])).total_seconds()
    traced = sum(v["state"] == "traced" for v in result["entrypoints"].values())
    reached = sum(v["state"] == "reached" or v["state"] == "swept:reachable" for v in result["sinks"].values())
    summary = {"status": session.get("status"), "seconds": seconds,
        "entrypoint_recall": f"{traced}/{len(key['entrypoints'])}", "sink_recall": f"{reached}/{len(key['sinks'])}",
        "triage_entrypoint_recall": f"{sum(v['triage_listed'] for v in result['entrypoints'].values())}/{len(key['entrypoints'])}",
        "mapping_calls": sum(by_stage[s]["calls"] for s in MAPPING if s in by_stage),
        "investigations": sum(t["stage"] == "investigate" for t in tasks),
        "task_states": {f"{s}:{st}": n for (s, st), n in Counter((t["stage"], t["state"]) for t in tasks if t["stage"] in MAPPING).items()}}
    print(json.dumps({"summary": summary, "by_stage": by_stage, **result}, indent=2, default=str))


if __name__ == "__main__":
    main()
