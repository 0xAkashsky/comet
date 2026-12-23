"""Batched research: several leads that share code travel in ONE model call.

Why: a research call's cost is mostly fixed (skills, policy, the bridge prompt and every tool round trip re-sending
all of it) plus output. Sending that once for 4-10 leads instead of once per lead is what lets a 400-900 lead scan
finish each research stage near its dollar target.

How it stays exact: the batch answer is split per lead and applied to that lead's OWN task as a pre-received answer
(replayed without a paid call). Records, findings, routing, audits and resume are therefore the same code paths as a
single-lead call. A lead whose part is rejected gets the exact host feedback and joins a later batch; after
BATCH_ATTEMPTS it runs on its own."""
import json
from collections import defaultdict

from .skills import (BATCH_ATTEMPTS, BATCH_COST, BATCH_CRITICAL, BATCH_SIZES, BATCH_DEFAULT, closure_gaps, compact_record,
                     lead_rung, missing, parse_ref)

MEMBER_STAGES = {"cluster": ("investigate",), "deep": ("tryharder", "escalate")}
# Kinds a deep-pass answer carries for each half of the merged pass.
TRYHARDER_KINDS = ("TH", "TRIAGE")
ESCALATE_KINDS = ("LAB", "CHECK", "BEDROCK")


def kind_of(stage):
    for kind, stages in MEMBER_STAGES.items():
        if stage in stages:return kind
    return None


def eligible(t, done_ids, started, screening=True):
    """A pending research task that may join a batch now."""
    d = t["data"]
    if t["state"] != "pending" or kind_of(t["stage"]) is None or t["id"] in started:return False
    if d.get("batch_task") or d.get("batch_answer") or d.get("batch_attempts", 0) >= BATCH_ATTEMPTS:return False
    if d.get("correction_generation") or d.get("scope_clarification") or d.get("model_blocker"):return False
    if d.get("turn") and not d.get("batch_feedback"):return False
    if not set(d.get("depends_on") or []).issubset(done_ids):return False
    if t["stage"] == "investigate":
        # A code follow-up continues its lead's thread and still travels in a batch (never a call of its own).
        if d.get("thread", t["id"]) != t["id"] and not d.get("code_followup"):return False
        rung = lead_rung(d)
        # Low-impact leads are screened first (batched too); the rest are investigated in batches.
        if screening and rung is not None and rung <= 2 and "screen" not in d:return False
    elif d.get("plan") is None:return False
    return True


def _file(t):
    d = t["data"];site = d.get("site")
    ref = parse_ref(site) if isinstance(site, str) else None
    if ref and ref.get("file"):return ref["file"]
    files = d.get("files") or []
    return files[0] if files else ""


def critical(t):
    d = t["data"];plan = d.get("plan") or {}
    rung = plan.get("impact_rung") if t["stage"] != "investigate" else lead_rung(d)
    return (type(rung) is int and rung >= 6) or plan.get("tier") == "A"


def pack(tasks, size):
    """Batches of up to size leads, keeping leads of the same file, then directory, together (they share source).
    Critical leads travel in smaller batches so each keeps the model's attention."""
    def key(t):
        f = _file(t);return (f.rsplit("/", 1)[0] if "/" in f else "", f, t["id"])
    out = []
    for group, cap in ((sorted([t for t in tasks if critical(t)], key=key), min(size, BATCH_CRITICAL)),
                       (sorted([t for t in tasks if not critical(t)], key=key), size)):
        if not group:continue
        n = -(-len(group) // cap);per = -(-len(group) // n)
        out += [group[i:i + per] for i in range(0, len(group), per)]
    return out


def per_lead_cost(kind, size, ratio=1.0):
    fixed, each = BATCH_COST[kind]
    return (fixed / max(1, size) + each) * ratio


def learned_ratio(carriers, costs, minimum=3):
    """Actual over modelled cost of finished batches of this kind (1.0 until enough have finished)."""
    actual = modelled = 0.0;n = 0
    for t in carriers:
        c = costs.get(t["id"]) or 0
        members = len(t["data"].get("members") or [])
        if t["state"] != "done" or c <= 0 or not members:continue
        actual += c;modelled += per_lead_cost(t["stage"], members) * members;n += 1
    return actual / modelled if n >= minimum and modelled > 0 else 1.0


def choose_size(kind, remaining, spent, target, ratio=1.0):
    """Smallest batch size whose projected stage cost stays within the target (the largest when none does).
    Returns (size, projected dollars)."""
    if target is None:return BATCH_DEFAULT, None
    for size in (s for s in BATCH_SIZES if s >= BATCH_DEFAULT):
        projected = spent + remaining * per_lead_cost(kind, size, ratio)
        if projected <= target:return size, projected
    size = BATCH_SIZES[-1]
    return size, spent + remaining * per_lead_cost(kind, size, ratio)


def anchor(d):
    """A citation the host already supplied for this lead (its mapping evidence), for short 'na' answers."""
    for e in list(d.get("evidence") or []) + [h for h in d.get("hops") or [] if isinstance(h, dict)]:
        if isinstance(e, dict) and e.get("file") and type(e.get("start")) is int:
            return {"file": e["file"], "start": e["start"], "end": e.get("end", e["start"])}
    return None


def _cite(refs, n=6):
    return [{k: e[k] for k in ("file", "start", "end") if k in e} for e in refs or [] if isinstance(e, dict)][:n]


def _feedback(d):
    """The latest host feedback for this lead (what a previous batched answer lacked)."""
    for o in reversed(d.get("observations") or []):
        if isinstance(o, dict) and (o.get("host_feedback") or o.get("contract_error")):
            keep = {k: o[k] for k in ("host_feedback", "rejected_records", "rejected_findings", "notes") if o.get(k)}
            text = json.dumps(keep, ensure_ascii=False, default=str)
            return json.loads(text) if len(text) <= 3000 else {"host_feedback": str(o.get("host_feedback"))[:2500]}
    return None


def deep_rule(plan):
    if (plan or {}).get("policy") == "exhaustive":return "all passes 1-10 for every dimension"
    tier = (plan or {}).get("tier")
    if tier == "B":return "passes 3-8 and 10 only for dimensions where a gate scored gap or broken-inv"
    if tier == "C":return "passes 3-8 and 10 only for dimensions where a gate scored broken-inv"
    return "passes 3-8 and 10 for every dimension whose three gates are all non-na"


def escalate_plan(plan):
    """The escalate plan a tryharder thread will route with (depth and tier unchanged by a deep pass)."""
    plan = dict(plan or {});plan["route"] = list(dict.fromkeys(list(plan.get("route") or []) + ["tryharder", "escalate"]))
    return plan


def owes_checks(plan):
    plan = plan or {}
    return plan.get("policy") == "exhaustive" or plan.get("depth") == "deep" or plan.get("tier") == "C"


def lead_view(kind, t, records, thread_records, findings):
    """What a batched call sees of one lead (sources travel in the shared source_packet)."""
    d = t["data"];plan = d.get("plan") or {}
    view = {"id": t["id"], "name": d.get("name"), "actor": d.get("actor"), "exposure": d.get("exposure") or plan.get("attacker")}
    if kind == "cluster":
        view.update(impact_rung=lead_rung(d),
            questions=[q.get("question") for q in d.get("questions") or [] if isinstance(q, dict) and q.get("question")][:4]
                or ([d["question"]] if d.get("question") else []),
            pairs=[{k: p.get(k) for k in ("entrypoint", "sink") if p.get(k)} for p in d.get("pairs") or [] if isinstance(p, dict)][:8],
            hops=[{k: h.get(k) for k in ("file", "start", "end", "fact") if h.get(k) is not None} for h in d.get("hops") or [] if isinstance(h, dict)][:8],
            evidence=_cite(d.get("evidence")))
        if d.get("code_followup"):
            # Second turn: the code the first turn lacked is now in the source_packet (fetched by the host).
            view["followup"] = {"earlier_reason": str((d.get("prior_result") or {}).get("reason") or "")[:400],
                "fetched": [f"{w['file']}:{w['start']}-{w['end']}" for w in d.get("source_ranges") or [] if isinstance(w, dict)][-6:]}
        done = [":".join((r["kind"], str(r["key"]))) for r in records]
        if done:view.update(completed=done, missing=closure_gaps("investigate", records, plan))
    else:
        view.update(stage=t["stage"], impact_rung=plan.get("impact_rung"), attacker=plan.get("attacker"), tier=plan.get("tier"),
            pairs=[{k: p.get(k) for k in ("entrypoint", "sink") if p.get(k)} for p in d.get("pairs") or [] if isinstance(p, dict)][:6])
        owes = {}
        if t["stage"] == "tryharder":
            owes["lenses"] = [int(s.split(":", 1)[1]) for s in closure_gaps("tryharder", records, plan) if s.startswith("TH:")]
            if owes_checks(plan):
                pred = escalate_plan(plan)
                owes["lab"] = True
                owes["dimensions"] = [s.split(":")[1] for s in missing("escalate", [], pred) if s.startswith("CHECK:") and s.endswith(":1")]
                owes["deep_passes"] = deep_rule(pred)
        else:
            gaps = closure_gaps("escalate", records, plan)
            owes["missing"] = gaps[:60]
            owes["deep_passes"] = deep_rule(plan)
        view["owes"] = owes
        # Earlier research on this thread, compact: what investigation concluded and why.
        research = [compact_record(r) for r in thread_records if r["kind"] in ("PATH", "BEDROCK", "TRIAGE", "LAB")][-6:]
        if research:view["research"] = research
        if findings:view["findings"] = [{k: f.get(k) for k in ("id", "title", "file", "line_start", "severity") if f.get(k) is not None}
                                        for f in findings][:4]
    fb = _feedback(d)
    if fb and d.get("batch_feedback"):view["feedback"] = fb
    return {k: v for k, v in view.items() if v not in (None, "", [], {})}


def _expand_na(entry, ref):
    """Short 'does not apply' answers become ordinary lens/check entries citing the lead's own supplied lines."""
    out = dict(entry);cite = [ref] if ref else []
    lenses = []
    for x in entry.get("lenses") or []:
        if isinstance(x, dict) and x.get("na") is not None and not x.get("h"):
            why = str(x.get("na")).strip() or "does not apply to this code"
            x = {"n": x.get("n"), "y": 0, "m": "source_trace", "h": f"Lens {x.get('n')}: whether it applies to this lead",
                 "r": "na: " + why, "f": "Does not apply: " + why, "e": x.get("e") or cite}
        lenses.append(x)
    if "lenses" in entry:out["lenses"] = lenses
    checks = []
    for x in entry.get("checks") or []:
        if isinstance(x, dict) and x.get("s", x.get("score")) == "na" and not (x.get("e") or x.get("evidence")):x = {**x, "e": cite}
        checks.append(x)
    if "checks" in entry:out["checks"] = checks
    return out


def _route_records(records):
    th, esc = [], []
    for r in records or []:
        kind = str(r.get("kind", "")).upper() if isinstance(r, dict) else ""
        (esc if kind in ESCALATE_KINDS else th).append(r)
    return th, esc


def split(kind, member_stage, entry, ref, wants_checks=True):
    """One lead's part of a batch answer as the answer(s) its own task would have given.
    Returns {stage: answer}: investigate; or tryharder (+ escalate for the merged pass); or escalate."""
    entry = {k: v for k, v in entry.items() if k != "id"}
    common = {k: entry[k] for k in ("disposition", "reason", "evidence") if k in entry}
    if kind == "cluster":
        return {"investigate": {**entry, "action": "done"}}
    entry = _expand_na(entry, ref)
    th_records, esc_records = _route_records(entry.get("records"))
    esc = {**common, "action": "done", **{k: entry[k] for k in ("lab", "checks") if k in entry}}
    if isinstance(entry.get("bedrock"), (list, dict)):esc["bedrock"] = entry["bedrock"]
    if member_stage == "escalate":
        esc.update({k: entry[k] for k in ("findings", "triage") if k in entry})
        esc["records"] = th_records + esc_records if (th_records or esc_records) else []
        if not esc["records"]:esc.pop("records")
        return {"escalate": esc}
    th = {**common, "action": "done", **{k: entry[k] for k in ("lenses", "triage", "findings") if k in entry}}
    if th_records:th["records"] = th_records
    if esc_records:esc["records"] = esc_records
    out = {"tryharder": th}
    if wants_checks and any(k in esc for k in ("lab", "checks", "bedrock", "records")):out["escalate"] = esc
    return out


def leads_of(answer):
    """The lead entries of a batch answer by id (the last entry for an id wins)."""
    out = {}
    for x in answer.get("leads") or [] if isinstance(answer, dict) else []:
        if isinstance(x, dict) and isinstance(x.get("id"), str):out[x["id"]] = x
    return out


# ---- merging resubmitted lead entries (host tools) ------------------------------------------------------------
_LIST_KEYS = {"lenses": ("n",), "checks": ("k",), "paths": ("n",), "pairs": ("entrypoint",),
              "findings": ("title", "file", "line_start"), "bedrock": ("k",), "records": ("kind", "key")}


def _ident(item, keys):
    if not isinstance(item, dict):return json.dumps(item, sort_keys=True, default=str)
    return tuple(str(item.get(k, item.get("key") if k == "k" else None)) for k in keys)


def merge_entry(old, new):
    """A resent lead entry adds to its earlier one: list items replace those with the same identity, fields overwrite."""
    out = dict(old or {})
    for k, v in new.items():
        if k in _LIST_KEYS and isinstance(v, list) and isinstance(out.get(k), list):
            merged = {_ident(x, _LIST_KEYS[k]): x for x in out[k]}
            for x in v:merged[_ident(x, _LIST_KEYS[k])] = x
            out[k] = list(merged.values())
        else:out[k] = v
    return out


def summary(tasks,runs_by_task=None):
    """Batching figures for the report: calls, leads carried and tiers."""
    carriers = [t for t in tasks if t["stage"] in MEMBER_STAGES]
    by = defaultdict(lambda: {"calls": 0, "leads": 0})
    for t in carriers:
        runs=1 if runs_by_task is None else runs_by_task.get(t["id"],0)
        if not runs:continue
        by[t["stage"]]["calls"] += runs
        by[t["stage"]]["leads"] += len(t["data"].get("members") or [])
    tiers = defaultdict(int)
    for t in tasks:
        if t["stage"] == "tryharder":tiers[(t["data"].get("plan") or {}).get("tier") or "none"] += 1
    demoted = sum(1 for t in tasks if (t["data"].get("budget") or {}).get("decision") == "demote")
    return {"batches": {k: {**v, "leads_per_call": round(v["leads"] / v["calls"], 1) if v["calls"] else 0} for k, v in by.items()},
            "deep_tiers": dict(tiers), "medium_demoted": demoted}
