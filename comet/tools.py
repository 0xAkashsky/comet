"""Host tools a model run calls instead of answering in one long reply (Cursor SDK custom tools).

Why: the Cursor bridge re-sends a run's whole request whenever its stream stalls, and a run with no tool calls has no
checkpoint to resume from. Every host tool call is a checkpoint, so a stalled run resumes after its last lookup or
submit instead of starting over. Lookups run the same validated read-only actions as the JSON protocol; submit checks
an answer exactly as the commit will (engine.preview) and tells the model at once what was accepted, what was
rejected and why, and what is still missing. Nothing is saved until the engine commits the final answer."""
import fnmatch
import json
import re
import threading
import time

from .batch import merge_entry
from .skills import (KINDS, LOOKUP_ACTIONS, MAX_BATCH_READS, RECALL_INVENTORY_PAGE, STAGE_RECORD_KINDS, TOOL_LOOKUPS, TOOL_SUBMITS, SCREEN_TOOL_LOOKUPS,
                     BATCH_TOOL_LOOKUPS, CARRIER_STAGES,
                     expand_compact,
                     parse_ref, parse_response)
from .source import compile_safe, norm_path

PROTOCOL = "host-v1"
# Final actions end the run: the engine applies them as the turn's answer.
FINAL_ACTIONS = ("blocked", "propose_test", "read_test")
# Records are applied in this order, so a prediction or bedrock is saved before the checks that depend on it.
KIND_ORDER = {"LAB": 0, "TRIAGE": 1, "PATH": 2, "BEDROCK": 3, "TM": 4, "EXPLOIT": 5, "TH": 7, "CHECK": 8}
RESULT_CHARS = 60000
IDENTITY = ("id", "thread", "file", "line", "line_start", "entrypoint", "name", "title", "sink")

_REF = {"type": "object", "properties": {"file": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}},
        "required": ["file"]}
SPECS = {
    "read": {"description": "Read numbered source lines from the pinned snapshot: up to 6 independent ranges per call "
             "(at most 241 lines each). Batch everything you need in one call.",
             "input_schema": {"type": "object", "properties": {
                 "reads": {"type": "array", "items": _REF, "minItems": 1, "maxItems": MAX_BATCH_READS},
                 "question": {"type": "string", "description": "the fact you need"}}, "required": ["reads"]}},
    "search": {"description": "Search the pinned snapshot. any: literal strings, a line matching any of them is returned "
               "(no escaping needed, prefer this); or pattern: one literal string, or a regular expression with regex=true "
               "(not starting with .*, no nested repeats; write each backslash twice inside JSON). Up to 40 matching "
               "lines; files narrows the scope (paths, directory prefixes or globs).",
               "input_schema": {"type": "object", "properties": {
                   "any": {"type": "array", "items": {"type": "string"}, "maxItems": 12},
                   "pattern": {"type": "string"}, "regex": {"type": "boolean"},
                   "files": {"type": "array", "items": {"type": "string"}}, "question": {"type": "string"}}}},
    "outline": {"description": "Outline up to 12 files: declarations, imports, literal lines and '~a-b calls:' summaries "
                "with real line numbers. Use it before reading large files.",
                "input_schema": {"type": "object", "properties": {
                    "files": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 12},
                    "question": {"type": "string"}}, "required": ["files"]}},
    "recall": {"description": "Page saved assessment facts: kind=inventory (file paths), kind=finding (saved findings) "
               "or a record kind (TM, PATH, BEDROCK, TRIAGE, EXPLOIT, CLS...). Every query word must appear. 20 rows per "
               "page (inventory: 100 paths).",
               "input_schema": {"type": "object", "properties": {
                   "kind": {"type": "string"}, "query": {"type": "string"}, "offset": {"type": "integer"}}}},
    "submit": {"description": "Send your answer: the stage's done object, {\"action\":\"record\",\"records\":[...]} to save "
               "progress, or {\"action\":\"blocked\",...}. Returns what was accepted, rejected (with the reason) and still "
               "missing. Resend only those items; when it returns complete=true, reply DONE.",
               "input_schema": {"type": "object", "properties": {"answer": {"type": "object"}}, "required": ["answer"]}},
}


EXAMPLES = {"read": '{"reads":[{"file":"src/a.py","start":1,"end":80}]}',
            "search": '{"any":["getUser(","loadUser"],"files":["src/"]}',
            "outline": '{"files":["src/a.py"]}', "recall": '{"kind":"inventory","query":"auth"}',
            "submit": '{"answer":{"action":"done",...}}'}
_FILE_KEYS = ("file", "path", "name", "filename", "file_path")
_READ_LISTS = ("reads", "ranges", "regions", "windows", "paths", "files", "items", "requests", "lines")
_REGEX_CHARS = set("|\\[]()^$*+?{}")


def _first(args, keys):
    for k in keys:
        if args.get(k) not in (None, "", []):return args[k]
    return None


def _int(v):
    if type(v) is int:return v
    if isinstance(v, str) and v.strip().isdigit():return int(v.strip())
    return v


def inventory_path(p, index):
    """Inventory spelling of a model-written path. Absolute snapshot/repository paths are cut to the longest suffix that
    is an inventory file or directory; an absolute path naming the snapshot root itself becomes None (whole repository).
    Relative paths only get the usual slash/./ normalisation."""
    if not isinstance(p, str):return p
    raw = p.replace("\\", "/").strip()
    rel = norm_path(raw)
    if rel in index:return rel
    absolute = raw.startswith("/") or (len(raw) > 2 and raw[1] == ":" and raw[2] == "/")
    if not absolute:return rel
    parts = rel.split("/")
    if len(raw) > 2 and raw[1] == ":":parts = parts[1:]
    for i in range(len(parts)):
        cand = "/".join(parts[i:]).rstrip("/")
        if not cand:continue
        if cand in index or any(f.startswith(cand + "/") for f in index) or (
                any(c in cand for c in "*?[") and any(fnmatch.fnmatchcase(f, cand) for f in index)):
            return cand
    return None


def normalize_lookup(name, args, index):
    """One host-tool lookup in the protocol's own form. Models name arguments their own way (paths, ranges, regions,
    query, page...) and write absolute snapshot paths; each refusal cost a full-context round trip, so the spellings
    seen in real runs are accepted here. Only names and shapes change; no value is invented."""
    question = str(args.get("question", "") or "")[:300]
    if name == "read":
        items = _first(args, _READ_LISTS)
        top = _first(args, _FILE_KEYS)
        if not isinstance(items, list):items = [args] if top else []
        reads = []
        for it in items:
            if isinstance(it, str):
                ref = parse_ref(it)
                it = dict(ref) if ref else {"file": it}
            if not isinstance(it, dict):continue
            f = _first(it, _FILE_KEYS) or top
            start = _int(_first(it, ("start", "from", "line_start", "start_line", "begin")))
            end = _int(_first(it, ("end", "to", "line_end", "end_line", "stop")))
            span = it.get("lines") if isinstance(it.get("lines"), str) else it.get("range") if isinstance(it.get("range"), str) else None
            if span and start is None:
                ref = parse_ref("x:" + span.strip())
                if ref:start, end = ref["start"], ref["end"]
            if isinstance(f, str) and start is None:
                ref = parse_ref(f)
                if ref:f, start, end = ref["file"], ref["start"], ref["end"]
            f = inventory_path(f, index) if isinstance(f, str) else f
            reads.append({"file": f, **({"start": start} if start is not None else {}), **({"end": end} if end is not None else {})})
        return {"action": "read_batch", "reads": reads[:MAX_BATCH_READS], "question": question,
                **({"_note": f"only the first {MAX_BATCH_READS} ranges were read"} if len(reads) > MAX_BATCH_READS else {})}
    if name == "search":
        flag = args.get("regex", args.get("is_regex", args.get("use_regex")))
        pattern = _first(args, ("pattern", "query", "q", "text", "term", "search", "string"))
        if pattern is None and isinstance(flag, str):pattern, flag = flag, True
        alternatives = _first(args, ("any", "terms", "patterns", "literals", "anyOf"))
        if isinstance(pattern, list) and alternatives is None:alternatives, pattern = pattern, None
        if isinstance(alternatives, list) and pattern is None:
            # Literal alternatives: the host escapes them, so the model never writes a backslash.
            words = list(dict.fromkeys(str(x) for x in alternatives if isinstance(x, (str, int)) and str(x).strip()))[:12]
            pattern = "|".join(re.escape(w) for w in words) if words else None;flag = True
        scope = _first(args, ("files", "paths", "path", "file", "include", "glob", "globs", "scope", "dir", "directory"))
        scope = scope if isinstance(scope, list) else [scope] if isinstance(scope, str) else []
        files = []
        for s in scope:
            s = inventory_path(s, index) if isinstance(s, str) else None
            if s:files.append(s)
        return {"action": "search", "pattern": pattern, "regex": flag is True or str(flag).lower() == "true",
                "files": files, "question": question, "_explicit_regex": flag is not None}
    if name == "outline":
        files = _first(args, ("files", "paths", "file", "path", "names"))
        files = files if isinstance(files, list) else [files] if isinstance(files, str) else files
        if isinstance(files, list):
            out = []
            for x in files:
                x = inventory_path(x, index) if isinstance(x, str) else x
                if x is None:continue
                if isinstance(x, str) and x not in index:
                    # A directory (or glob) outlines the files it holds, up to the per-call limit.
                    inside = [f for f in index if f.startswith(x.rstrip("/") + "/") or (any(c in x for c in "*?[") and fnmatch.fnmatchcase(f, x))]
                    if inside:out.extend(inside);continue
                out.append(x)
            files = list(dict.fromkeys(out))
            if len(files) > 12:files = files[:12]
        return {"action": "outline", "files": files, "question": question}
    kind = args.get("kind")
    if isinstance(kind, str):
        k = kind.strip()
        kind = {"findings": "finding", "files": "inventory", "file": "inventory", "inventory": "inventory"}.get(k.lower(), k.upper() if k.upper() in KINDS else k)
    offset = _int(args.get("offset"))
    page = _int(args.get("page"))
    size = RECALL_INVENTORY_PAGE if kind == "inventory" else 20
    if type(offset) is not int:offset = (page - 1) * size if type(page) is int and page > 0 else 0
    query = _first(args, ("query", "q", "search", "text", "pattern"))
    return {"action": "recall", "kind": kind, "query": query if isinstance(query, str) else "", "offset": max(0, offset)}


def _identity(item):
    if not isinstance(item, dict):return json.dumps(item, sort_keys=True, default=str)
    key = tuple(json.dumps(item.get(k), sort_keys=True, default=str) for k in IDENTITY)
    return key if any(item.get(k) is not None for k in IDENTITY) else json.dumps(item, sort_keys=True, default=str)


def merge_lists(old, new):
    """Union of two answer lists; an item resent with the same identity replaces the earlier one."""
    out = {}
    for item in list(old) + list(new):out[_identity(item)] = item
    return list(out.values())


def _record_key(r):
    if not isinstance(r, dict):return ("?", json.dumps(r, default=str)[:200])
    return (str(r.get("kind", "")).upper(), str(r.get("key")))


class HostTools:
    """One model run's tools. Thread-safe (the model may issue parallel calls); call() never raises."""

    def __init__(self, engine, sid, task, source, packet):
        self.engine = engine;self.sid = sid;self.task_id = task["id"];self.stage = task["stage"];self.source = source
        self.packet = list(packet)
        self.evidence = [];self.calls = []
        self.lookups = 0;self.submits = 0
        self.max_lookups = SCREEN_TOOL_LOOKUPS if self.stage == "screen" else (
            int(task["data"].get("lookups_max") or BATCH_TOOL_LOOKUPS)) if self.stage in CARRIER_STAGES else TOOL_LOOKUPS
        self.leads = {}  # batched calls: lead id -> merged entry (a resent entry adds to the earlier one)
        self.records = {};self.done = None;self.final = None;self.complete = False;self.last_report = None
        self.lock = threading.Lock();self.persist = None

    def specs(self):
        return SPECS

    def bind(self, persist):
        self.persist = persist

    def call(self, name, args):
        started = time.monotonic()
        with self.lock:
            try:
                if not isinstance(args, dict):args = {}
                if not args and name in EXAMPLES:
                    # The bridge drops arguments that are not valid JSON (typically a regex with "\[" or "\." written
                    # unescaped); say so, or the model repeats the same broken call.
                    raise ValueError(f"{name} arrived with no arguments: the call's JSON was probably invalid. Inside JSON "
                                     f"strings write each regex backslash twice (\"\\\\.\"). Example: {EXAMPLES[name]}")
                if name == "submit":text = self._submit(args)
                elif name in ("read", "search", "outline", "recall"):text = self._lookup(name, args)
                else:text = json.dumps({"error": "unknown tool " + repr(name)[:60]})
                ok = True
            except Exception as e:  # the model gets the reason; the run continues
                text = json.dumps({"error": f"{type(e).__name__}: {str(e)[:600]}"});ok = False
            self.calls.append({"tool": name, "ok": ok, "ms": int(1000 * (time.monotonic() - started))})
            return text[:RESULT_CHARS]

    # ---- lookups -------------------------------------------------------------------------------------------------
    def _lookup(self, name, args):
        if self.lookups >= self.max_lookups:
            return json.dumps({"error": f"lookup budget ({self.max_lookups}) used; submit your answer now with what you have, "
                               "recording any open question as a gap"})
        obj = normalize_lookup(name, args, self.source.index)
        assert obj["action"] in LOOKUP_ACTIONS
        notes = [obj.pop("_note")] if obj.get("_note") else []
        explicit = obj.pop("_explicit_regex", True)
        if obj["action"] == "search" and obj.get("regex") and isinstance(obj.get("pattern"), str):
            try:compile_safe(obj["pattern"])
            except ValueError as e:
                # An unsafe or invalid expression is searched literally instead of refused (one round trip saved).
                obj["regex"] = False;notes.append(f"searched literally: {str(e)[:160]}")
        self.engine.check_lookup(obj, self.source, notes)
        self.lookups += 1
        scratch = {"observations": []}
        shared = self.engine.store.workflow(self.sid) if obj["action"] == "recall" else []
        found = self.engine.run_lookup(self.sid, obj, self.source, scratch, shared)
        observation = scratch["observations"][-1] if scratch["observations"] else {}
        if (obj["action"] == "search" and not obj.get("regex") and not explicit and not observation.get("matches")
                and _REGEX_CHARS & set(obj["pattern"])):
            # No literal match for a pattern written like an expression (a|b, foo\(): search it as one.
            try:
                compile_safe(obj["pattern"])
                retry = {**obj, "regex": True};scratch = {"observations": []}
                found = self.engine.run_lookup(self.sid, retry, self.source, scratch, shared)
                observation = scratch["observations"][-1] if scratch["observations"] else {}
                notes.append("no literal match; searched as a regular expression")
            except ValueError:pass
        self.evidence.extend(e for e in found if e.get("kind") == "source" or e.get("kind") == "search")
        return self._format(obj["action"], observation, notes)

    def _format(self, action, o, notes):
        parts = []
        if action == "read_batch":
            for e in o.get("excerpts", []):parts.append(f"--- {e['file']}:{e['start']}-{e['end']} ---\n{e['text']}")
            for x in o.get("deferred", []):parts.append(f"(not read: {x.get('file')}:{x.get('start')}-{x.get('end')}: {x.get('reason')})")
        elif action == "search":
            rows = o.get("matches", [])
            parts.append("\n".join(f"{m['file']}:{m['line']}: {m['text']}" for m in rows) or "no matches")
            if o.get("truncated"):parts.append("(truncated at 40 matches; narrow the pattern or files)")
            if o.get("notice"):parts.append(o["notice"])
        elif action == "outline":
            for x in o.get("outlines", []):
                if x.get("deferred"):parts.append(f"--- {x['file']} --- {x['deferred']}");continue
                parts.append(f"--- {x['file']} ({x.get('lines')} lines{', truncated' if x.get('truncated') else ''}) ---\n{x.get('outline','')}")
        else:
            rows = o.get("ledger", [])
            if rows and all(isinstance(r, dict) and "file" in r and "sha256" in r for r in rows):
                # Inventory rows: path, size and role only (hashes and byte counts are host bookkeeping).
                parts.append("\n".join(f"{r['file']} ({r.get('lines', '?')} lines{', ' + r['role'] if r.get('role') else ''})" for r in rows))
                parts.append(f"(rows {o.get('offset', 0) + 1}-{o.get('offset', 0) + len(rows)} of {o.get('total', len(rows))})")
            else:
                parts.append(json.dumps({"rows": rows, "total": o.get("total", 0), "offset": o.get("offset", 0)},
                                        ensure_ascii=False, default=str))
        if notes:parts.append("notes: " + json.dumps(notes, default=str)[:2000])
        parts.append(f"(lookups used {self.lookups}/{self.max_lookups})")
        return "\n".join(parts)

    # ---- submit --------------------------------------------------------------------------------------------------
    def _submit(self, args):
        if self.complete:
            return json.dumps({"complete": True, "next": "Already complete: reply DONE."})
        if self.submits >= TOOL_SUBMITS:
            return json.dumps({"complete": False, "next": f"Submit budget ({TOOL_SUBMITS}) used: reply DONE. The host saves what "
                               "was accepted and returns the rest on the next turn."})
        answer = args.get("answer", args)
        if isinstance(answer, str):answer = parse_response(answer)
        if not isinstance(answer, dict):raise ValueError("answer must be a JSON object")
        if answer is not args:
            # Fields sent beside "answer" (most often its records) belong to the answer; dropping them silently cost
            # a whole resubmit.
            extra = {k: v for k, v in args.items() if k not in ("answer", "action")}
            if isinstance(extra.get("records"), list):
                answer = {**answer, "records": list(answer.get("records") or []) + extra.pop("records")}
            answer = {**{k: v for k, v in extra.items() if k not in answer}, **answer}
        self.submits += 1
        answer = expand_compact(answer)
        action = answer.get("action") or ("record" if set(answer) <= {"records"} else "done")
        if action in LOOKUP_ACTIONS or action == "lookups":
            raise ValueError("use the read/search/outline/recall tools for lookups; submit carries answers only")
        answer = {**answer, "action": action}
        for r in answer.get("records") or []:self.records[_record_key(r)] = r
        if action in FINAL_ACTIONS:
            self.final = {k: v for k, v in answer.items() if k != "records"};self.complete = True
            self._save()
            return json.dumps({"complete": True, "next": "Saved as this turn's final action: reply DONE."})
        if action == "done" and self.stage in CARRIER_STAGES:
            for x in answer.get("leads") or []:
                if isinstance(x, dict) and isinstance(x.get("id"), str):self.leads[x["id"]] = merge_entry(self.leads.get(x["id"]), x)
            self.done = {**(self.done or {}), **{k: v for k, v in answer.items() if k not in ("records", "leads")}}
        elif action == "done":
            body = {k: v for k, v in answer.items() if k != "records"}
            if self.done is None or self.stage == "survey":self.done = body
            else:
                merged = dict(self.done)
                for k, v in body.items():
                    merged[k] = merge_lists(merged[k], v) if isinstance(v, list) and isinstance(merged.get(k), list) else v
                self.done = merged
        candidate = self.final_answer()
        report = self.engine.preview(self.sid, self.task_id, self.source, candidate, self.packet + self.evidence)
        # Rejected records leave the answer (the model was told why); it resends corrected versions.
        listed = list(self._ordered())
        for rej in report.get("rejected_records", []):
            i = rej.get("index")
            if type(i) is int and 0 <= i < len(listed):self.records.pop(_record_key(listed[i]), None)
        # A rejected record outside this stage's contract (e.g. a CHECK sent during investigate) was dropped with its
        # reason; it does not hold the run open. Contract kinds and exploit proofs must be fixed.
        owned = set(STAGE_RECORD_KINDS.get(self.stage, ())) | {"EXPLOIT"}
        blocking = [r for r in report.get("rejected_records", []) if str(r.get("kind", "")).upper() in owned]
        report["complete"] = bool(self.done is not None and not blocking and not any(report.get(k) for k in
            ("rejected_findings", "missing", "problems", "outstanding")))
        if report["complete"]:
            self.complete = True
            report["next"] = "Complete: reply DONE." + (" Records outside this stage's contract were dropped (see rejected_records)."
                                                       if report.get("rejected_records") else "")
        elif self.done is None:
            report["next"] = "Progress saved. Submit the stage's done object once the contract is met."
        else:
            report["next"] = "Fix and resubmit only the rejected or missing items (same kind/key); accepted items are kept."
        report["submits_left"] = TOOL_SUBMITS - self.submits
        self.last_report = report
        self._save()
        return json.dumps(report, ensure_ascii=False, default=str)

    def _ordered(self):
        return sorted(self.records.values(), key=lambda r: KIND_ORDER.get(_record_key(r)[0], 6))

    def final_answer(self):
        records = list(self._ordered())
        if self.final is not None:
            return {**self.final, **({"records": records} if records else {})}
        if self.done is not None and self.stage in CARRIER_STAGES:
            return {**self.done, "action": "done", "leads": [{**v, "id": k} for k, v in self.leads.items()]}
        if self.done is not None:
            return {**self.done, "action": "done", "records": records}
        if records:
            return {"action": "record", "records": records}
        return None

    def final_text(self):
        with self.lock:
            answer = self.final_answer()
            return json.dumps(answer, ensure_ascii=False, default=str) if answer is not None else None

    def _save(self):
        if self.persist is None:return
        answer = self.final_answer()
        try:self.persist({"text": json.dumps(answer, ensure_ascii=False, default=str) if answer is not None else "",
                          "evidence": self.evidence[-200:]})
        except Exception:pass
