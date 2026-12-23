"""AI-led route-first mapping: survey -> outline triage -> entrypoint tracing -> sink sweep -> coverage audit.

The model makes every security judgement: which components exist and how they are exposed, how this repository
declares entrypoints, sinks and controls (as search patterns it writes), what each file contains, which flows reach
which sinks, and whether an unreached sink is reachable. Python only:
  * compresses source into outlines so one call sees a whole directory instead of 240 lines,
  * runs the model's own patterns over every file (a second, independent net beside the outline triage),
  * builds packets (whole entrypoint files + outlines of the files they call),
  * keeps the books: every file gets a verdict, every listed entrypoint a boundary or a reasoned dismissal,
    every candidate sink a reaching flow or a sweep verdict, and a random sample of "no surface" files is
    re-read in full (a miss re-reads the whole batch it came from).

Each phase is planned only from earlier phases, so re-planning after a crash recreates identical task keys."""
import json
import math
import random
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from .source import compile_safe, path_filter, redact, declared_name, structural, line_starts, norm_path

STAGES = ("survey", "outline", "trace", "sweep", "coverage")
BOUNDARY_STAGES = ("trace", "sweep", "coverage", "closure")
FINISHED = ("done", "blocked", "budget_deferred")
# Packet budgets (characters of source/outline per call; the fixed instructions add ~40K).
LAYOUT_CHARS = 40000
SURVEY_SOURCE_CHARS = 60000
SURVEY_FILE_CHARS = 14000
OUTLINE_BATCH_CHARS = 110000
OUTLINE_BATCH_FILES = 160
FULL_TEXT_CHARS = 2500
TRACE_SOURCE_CHARS = 70000
TRACE_OUTLINE_CHARS = 24000
TRACE_RELATED = 10
# Small components share a tracing packet up to this much source and this many duties: every call pays the whole
# fixed prompt, and one call per tiny component (a 2-line crontab, an 8-line job) was most of mapping's cost.
TRACE_MIX_CHARS = 24000
TRACE_MIX_OBLIGATIONS = 12
SWEEP_SOURCE_CHARS = 60000
SWEEP_SINKS = 40
SWEEP_CONTEXT = 30
COVERAGE_SOURCE_CHARS = 80000
SAMPLE_RATE = .10
SAMPLE_MIN = 5
SAMPLE_MAX = 60
CHALLENGES_MAX = 40
MAX_ROUNDS = 3
NEAR = 3
# Turns after which a mapping task is told to answer (each lookup turn resends the whole prompt). Hard limits: ACTION_LIMITS.
SOFT_TURNS = {"survey": 3, "outline": 3, "trace": 5, "sweep": 4, "coverage": 4}
HITS_PER_FILE = 30
ROLES = ("entrypoint", "sink", "control")
COMPONENT_KINDS = ("service", "worker", "library", "cli", "infra", "tool", "client", "third_party", "generated", "test", "docs")
# Components the survey labels with these kinds are not mapped (their files stay readable and searchable on demand).
# Vendored libraries often live under ordinary directory names (clients/Misc/libwebp), so the survey's label, not the
# path, decides. Client and tool code is set aside in the default scope only when the survey found no way in ("offline").
UNMAPPED_KINDS = {"core": ("third_party", "generated", "test", "docs"), "all": ("third_party", "generated")}
UNMAPPED_OFFLINE_KINDS = {"core": ("client", "tool"), "all": ()}
# An "offline" label is a model judgement; host checks override it. Product types whose attackers include remote peers,
# other apps or web pages are never offline, and neither is a client/tool whose own code takes network or IPC input.
NEVER_OFFLINE_TYPES = ("desktop_agent", "mobile", "browser_extension", "firmware")
NETWORK_INPUT = re.compile(r"\b(Socket|TcpClient|TcpListener|UdpClient|WebSocket\w*|HttpListener|HttpClient|NamedPipe\w*|"
    r"NetworkStream|SslStream|PipeStream|GrpcChannel|HubConnection|MessageReceived|OnMessage|recv|recvfrom|accept|listen|"
    r"XMLHttpRequest|URLSession|OkHttpClient|net\.Dial|net\.Listen|http\.Get|ListenAndServe|asyncio\.start_server|"
    r"socketserver|websockets?|BinaryFormatter|DataContractSerializer|ReadFromStream|Deserialize\w*)\b")
NETWORK_SCAN_FILES = 400
OUT_OF_SCOPE = "out_of_scope"
VERDICTS = ("surface", "no_surface", "uncertain")
SWEEP_VERDICTS = ("reachable", "unreachable", "not_a_sink")
# How outside input reaches a new entrypoint. "caller" is set by the host for a sweep's reaching code, not by the model.
ENTRY_KINDS = ("http", "grpc", "rpc", "graphql", "websocket", "soap", "queue", "event", "webhook", "cron", "job", "cli", "ipc",
    "service", "file_watch", "plugin", "library_api")
MIN_REASON = 12
MIN_DISMISSAL = 20
KEY_NAMES = {"readme.md": 0, "security.md": 1, "program.cs": 0, "startup.cs": 0, "main.go": 0, "app.py": 0, "urls.py": 0,
    "server.js": 0, "app.js": 0, "server.ts": 0, "app.ts": 0, "main.ts": 0, "routes.rb": 0, "routes.php": 0, "web.php": 0,
    "api.php": 0, "package.json": 1, "pom.xml": 1, "build.gradle": 1, "build.gradle.kts": 1, "go.mod": 1, "cargo.toml": 1,
    "pyproject.toml": 1, "gemfile": 1, "composer.json": 1, "docker-compose.yml": 1, "docker-compose.yaml": 1,
    "compose.yml": 1, "compose.yaml": 1, "settings.py": 1, "main.py": 1, "application.yml": 1, "application.yaml": 1,
    "application.properties": 1, "web.config": 1, "appsettings.json": 1, "serverless.yml": 1, "web.xml": 1, "global.asax": 1,
    "dockerfile": 2, "setup.py": 2, "requirements.txt": 2, "manage.py": 2, "wsgi.py": 2, "asgi.py": 2, "index.js": 2,
    "index.ts": 2, "nginx.conf": 2, "settings.gradle": 2}
KEY_EXT = {".proto": 1, ".graphql": 1, ".gql": 1, ".thrift": 1, ".csproj": 2}
KEY_HINT = re.compile(r"openapi|swagger|routes?[._]|router|endpoints?|startup|program\.|urls\.", re.I)


# ---- small helpers ------------------------------------------------------------------------------
def _int(value):
    if type(value) is int:return value
    if isinstance(value, str) and value.strip().isdigit():return int(value.strip())
    return None


def _text(value, limit=400):
    return redact(value.strip())[:limit] if isinstance(value, str) else ""


def _point(value):
    """'path:12' or {'file','line'} -> (file, line) or None."""
    if isinstance(value, dict):
        line = _int(value.get("line", value.get("start")))
        return (value.get("file"), line) if isinstance(value.get("file"), str) and line else None
    if isinstance(value, str):
        m = re.match(r"\s*(.+?):(\d+)(?:[-:]\d+)?\s*(?:\s.*)?$", value)
        if m:return norm_path(m.group(1)), int(m.group(2))
    return None


def _near(points, file, line, tolerance=NEAR):
    return any(f == file and abs(l - line) <= tolerance for f, l in points)


def _within(ranges, file, line, tolerance=NEAR):
    return any(r["file"] == file and r["start"] - tolerance <= line <= r["end"] + tolerance for r in ranges)


def finished(tasks):
    return all(t["state"] in FINISHED for t in tasks)


def component_entry(file, components):
    """The survey component owning a file (longest path prefix), or None."""
    best = None;length = -1
    for c in components:
        for p in c.get("paths", []):
            p = p.rstrip("/")
            if (file == p or file.startswith(p + "/") or p in ("", ".")) and len(p) > length:best, length = c, len(p)
    return best


def unmapped_component(component, map_scope="core", tooling=False):
    """Why a survey component is not mapped in this scope, or None when it is mapped. Build/deploy and developer
    tooling is product code only for infrastructure-as-code products (or when the scan opts in)."""
    if not component:return None
    kind = str(component.get("kind", "")).lower();exposure = str(component.get("exposure", "")).strip().lower()
    role = str(component.get("role", "")).lower()
    if map_scope != "all" and not tooling and role in ("build_deploy", "dev_tooling"):return f"{role} component"
    if role in ("test", "docs") and map_scope != "all":return f"{role} component"
    if kind in UNMAPPED_KINDS.get(map_scope, UNMAPPED_KINDS["core"]):return f"{kind} component"
    if kind in UNMAPPED_OFFLINE_KINDS.get(map_scope, ()) and exposure == "offline" \
            and component.get("product_type") not in NEVER_OFFLINE_TYPES:return f"offline {kind} component"
    return None


def takes_network_input(files, source, limit=NETWORK_SCAN_FILES):
    """First file (of at most limit) whose code takes network/IPC input, or None. In-memory regex, no model call."""
    for f in list(files)[:limit]:
        try:text = source.text(f)
        except (KeyError, OSError, ValueError):continue
        if NETWORK_INPUT.search(text):return f
    return None


def out_of_scope_files(files, survey, map_scope="core", tooling=False, source=None):
    """{file: reason} for mapped-candidate files whose survey component is not mapped. Critical files always stay.
    With source, a component labelled offline whose own files take network/IPC input is mapped after all."""
    components = survey.get("components", []) if survey else []
    tooling = tooling or any(c.get("product_type") == "iac" for c in components)
    critical = {c.get("file") for c in (survey or {}).get("critical_files", []) if isinstance(c, dict)}
    out = {};members = {};verdict = {}
    for f in files:
        if f in critical:continue
        c = component_entry(f, components);why = unmapped_component(c, map_scope, tooling)
        if why:out[f] = (c, why);members.setdefault(id(c), []).append(f)
    for f, (c, why) in list(out.items()):
        if source is not None and why.startswith("offline "):
            if id(c) not in verdict:verdict[id(c)] = takes_network_input(members[id(c)], source)
            if verdict[id(c)]:
                del out[f];continue
        out[f] = f"{c['name']}: {why}"
    return out


def component_of(file, components):
    best = component_entry(file, components)
    if best:return best["name"]
    parts = file.split("/")
    return "/".join(parts[:2]) if len(parts) > 2 else parts[0] if len(parts) > 1 else "(root)"


def _windows(source, file, budget):
    """Split one file into line windows of at most budget characters (whole file when it fits)."""
    lines = source.lines(file);out = [];start = 1;size = 0
    for number, line in enumerate(lines, 1):
        cost = len(line) + 8
        if size and size + cost > budget:
            out.append({"file": file, "start": start, "end": number - 1});start = number;size = 0
        size += cost
    if lines:out.append({"file": file, "start": start, "end": len(lines)})
    return out


def _span_chars(source, span):
    lines = source.lines(span["file"])
    return sum(len(lines[i]) + 8 for i in range(span["start"] - 1, min(span["end"], len(lines))))


# ---- survey -------------------------------------------------------------------------------------
def layout(source, files, budget=LAYOUT_CHARS):
    rows = defaultdict(lambda: {"files": 0, "bytes": 0, "ext": Counter(), "sample": []})
    for f in files:
        directory, _, name = f.rpartition("/")
        r = rows[directory or "."];r["files"] += 1;r["bytes"] += source.index[f].get("bytes", 0)
        r["ext"][PurePosixPath(name).suffix.lower() or name.lower()] += 1
        if len(r["sample"]) < 6:r["sample"].append(name)
    out = []
    for depth in (99, 8, 6, 5, 4, 3, 2, 1):
        merged = defaultdict(lambda: {"files": 0, "bytes": 0, "ext": Counter(), "sample": []})
        for d, r in rows.items():
            key = "/".join(d.split("/")[:depth]) if d != "." else "."
            m = merged[key];m["files"] += r["files"];m["bytes"] += r["bytes"];m["ext"].update(r["ext"])
            m["sample"].extend(x for x in r["sample"] if len(m["sample"]) < 6)
        out = [{"dir": d, "files": r["files"], "kb": round(r["bytes"] / 1024), "ext": dict(r["ext"].most_common(4)),
                "sample": r["sample"]} for d, r in sorted(merged.items())]
        if len(json.dumps(out, separators=(",", ":"))) <= budget:return {"depth": None if depth == 99 else depth, "directories": out}
    text = [];size = 0
    for row in out:
        size += len(json.dumps(row)) + 1
        if size > budget:break
        text.append(row)
    return {"depth": 1, "directories": text, "truncated": True}


def key_files(source, files, budget=SURVEY_SOURCE_CHARS, per_file=SURVEY_FILE_CHARS):
    ranked = []
    for f in files:
        name = f.rsplit("/", 1)[-1].lower();ext = PurePosixPath(name).suffix
        rank = KEY_NAMES.get(name, KEY_EXT.get(ext, 3 if KEY_HINT.search(name) else None))
        if rank is None and (name.startswith("dockerfile") or name.endswith(".dockerfile")):rank = 2
        if rank is not None:ranked.append((rank, f.count("/"), f))
    # Then one ordinary source file per area, so the model writes its patterns against real code of each language.
    keyed = {f for _, _, f in ranked};areas = set()
    for f in sorted((f for f in files if f not in keyed), key=lambda f: (f.count("/"), f)):
        area = "/".join(f.split("/")[:2][:f.count("/")]) or "."
        if area not in areas and source.line_count(f):areas.add(area);ranked.append((9, f.count("/"), f))
    ranked.sort()
    spans = [];size = 0;seen_names = Counter()
    for rank, _, f in ranked:
        name = f.rsplit("/", 1)[-1].lower()
        # Many services repeat the same startup file; show a few, the model reads the rest on demand.
        if seen_names[name] >= 4:continue
        window = _windows(source, f, per_file)[:1]
        if not window:continue
        cost = _span_chars(source, window[0])
        if size + cost > budget:continue
        spans.append(window[0]);size += cost;seen_names[name] += 1
    return spans


def survey_task(source, files, scope_summary=None):
    spans = key_files(source, files)
    return {"name": "Architecture survey", "files": [s["file"] for s in spans], "source_ranges": spans,
        "layout": layout(source, files), "mapped_files": len(files), "not_mapped": scope_summary or {},
        "turn": 0, "observations": []}


def check_survey(obj, source, files):
    """Validate the survey and run the model's patterns. Returns (accepted, problems, notes, scan)."""
    problems = [];notes = []
    components = obj.get("components")
    if not isinstance(components, list) or not components or len(components) > 120:
        problems.append("components must list 1..120 components of this repository")
        components = []
    accepted_components = []
    for i, c in enumerate(components):
        if not isinstance(c, dict):problems.append(f"components[{i}] must be an object");continue
        name = _text(c.get("name"), 120);kind = str(c.get("kind", "")).strip().lower()
        paths = [norm_path(p) for p in c.get("paths", []) if isinstance(p, str)] if isinstance(c.get("paths"), list) else []
        if not name or not paths:problems.append(f"components[{i}] needs name and paths (directory prefixes)");continue
        if kind not in COMPONENT_KINDS:problems.append(f"components[{i}].kind must be one of {'|'.join(COMPONENT_KINDS)}");continue
        allowed = path_filter(paths)
        if not any(allowed(f) for f in files):
            problems.append(f"components[{i}] ({name}) paths match no mapped file: {paths[:4]}");continue
        from .policy import PRODUCT_TYPES, ROLES as COMPONENT_ROLES
        ptype = str(c.get("product_type", "")).strip().lower();role = str(c.get("role", "")).strip().lower()
        accepted_components.append({"name": name, "kind": kind, "paths": paths, "exposure": _text(c.get("exposure"), 80),
            "reason": _text(c.get("reason"), 400), **({"product_type": ptype} if ptype in PRODUCT_TYPES else {}),
            **({"role": role} if role in COMPONENT_ROLES else {})})
    conventions = obj.get("conventions")
    if not isinstance(conventions, list) or not conventions or len(conventions) > 80:
        problems.append("conventions must list 1..80 search patterns (role entrypoint|sink|control) written for this repository")
        conventions = []
    accepted_conventions = []
    for i, c in enumerate(conventions):
        if not isinstance(c, dict):problems.append(f"conventions[{i}] must be an object");continue
        role = str(c.get("role", "")).strip().lower()
        if role not in ROLES:problems.append(f"conventions[{i}].role must be entrypoint|sink|control");continue
        try:compile_safe(c.get("pattern"))
        except ValueError as e:problems.append(f"conventions[{i}] ({_text(c.get('name'), 60)}): {e}");continue
        accepted_conventions.append({"role": role, "name": _text(c.get("name"), 120) or c["pattern"][:60], "pattern": c["pattern"],
            "paths": [p for p in c.get("paths", []) if isinstance(p, str)][:20] if isinstance(c.get("paths"), list) else []})
    critical = [];unknown = []
    for item in obj.get("critical_files", []) if isinstance(obj.get("critical_files"), list) else []:
        f = item.get("file") if isinstance(item, dict) else item
        if isinstance(f, str) and norm_path(f) in source.index:
            critical.append({"file": norm_path(f), "why": _text(item.get("why") if isinstance(item, dict) else "", 200)})
        elif f:unknown.append(str(f)[:200])
    if unknown:problems.append({"unknown_critical_files": unknown[:20], "hint": "use exact inventory paths (recall kind=inventory)"})
    scan = source.scan(accepted_conventions, files) if accepted_conventions else {"hits": {}, "counts": {}, "errors": {}, "capped": []}
    for i, error in scan["errors"].items():problems.append(f"conventions ({accepted_conventions[i]['name']}): {error}")
    for i in scan["capped"]:
        problems.append(f"convention '{accepted_conventions[i]['name']}' matched over 4000 lines; make it specific to the dangerous form")
    counts = {accepted_conventions[i]["name"]: n for i, n in scan["counts"].items()}
    for role, waiver in (("entrypoint", "no_entrypoints_reason"), ("sink", "no_sinks_reason")):
        hit = any(n for i, n in scan["counts"].items() if accepted_conventions[i]["role"] == role)
        if accepted_conventions and not hit and len(_text(obj.get(waiver))) < MIN_DISMISSAL:
            problems.append(f"no {role} pattern matches any mapped file; check the syntax against the supplied source "
                f"or explain in {waiver} why this repository has none")
    zero = [name for name, n in counts.items() if not n]
    if zero:notes.append({"patterns_without_matches": zero[:30]})
    accepted = {"components": accepted_components, "conventions": accepted_conventions, "critical_files": critical,
        "auth_model": _text(obj.get("auth_model"), 2000), "trust_zones": _text(obj.get("trust_zones"), 2000),
        "summary": _text(obj.get("summary"), 2000), "pattern_matches": counts,
        **({"threat_profile": obj["threat_profile"]} if isinstance(obj.get("threat_profile"), dict) else {})}
    return accepted, problems, notes, scan


# ---- outline triage -----------------------------------------------------------------------------
def outline_batches(source, files, components, hits):
    """Group files by component and directory into large outline packets; small files go in full."""
    order = sorted(files, key=lambda f: (component_of(f, components), f.rsplit("/", 1)[0] if "/" in f else "", f))
    batches = [];current = [];size = 0;home = None
    def flush():
        nonlocal current, size
        if current:batches.append(current)
        current = [];size = 0
    for f in order:
        if not source.line_count(f):continue
        kind, cost = source.outline_cost(f, FULL_TEXT_CHARS)
        comp = component_of(f, components)
        if current and (size + cost > OUTLINE_BATCH_CHARS or len(current) >= OUTLINE_BATCH_FILES or
                (comp != home and size > OUTLINE_BATCH_CHARS / 2)):flush()
        current.append((f, kind));size += cost;home = comp
    flush()
    out = []
    for batch in batches:
        names = [f for f, _ in batch]
        comps = Counter(component_of(f, components) for f in names)
        first = names[0].rsplit("/", 1)[0] if "/" in names[0] else "(root)"
        out.append({"name": f"Outline {comps.most_common(1)[0][0]}: {first} ({len(names)} files)", "files": names,
            "outline_files": [f for f, k in batch if k == "outline"],
            "source_ranges": [{"file": f, "start": 1, "end": source.line_count(f)} for f, k in batch if k == "full"],
            "hits": {f: hits[f][:HITS_PER_FILE] for f in names if hits.get(f)},
            "components": {f: component_of(f, components) for f in names}, "turn": 0, "observations": []})
    return out


def _normal_verdict(value):
    v = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return {"none": "no_surface", "nosurface": "no_surface", "no": "no_surface", "unknown": "uncertain",
        "unsure": "uncertain", "yes": "surface", "has_surface": "surface"}.get(v, v)


def _lines_list(value, limit, problems, label):
    out = []
    if value is None:return out
    if not isinstance(value, list):problems.append(f"{label} must be a list of {{line, what}}");return out
    for e in value[:60]:
        line = _int(e.get("line")) if isinstance(e, dict) else _int(e)
        if not line or not 1 <= line <= limit:problems.append(f"{label}: line {e.get('line') if isinstance(e, dict) else e!r} is outside 1..{limit}");continue
        out.append({"line": line, "what": _text(e.get("what") if isinstance(e, dict) else "", 200)})
    return out


def check_triage(d, obj, source):
    """Returns (accepted {file: disposition}, problems, outstanding files)."""
    expected = set(d.get("files", []));done = d.get("dispositions", {});accepted = {};problems = []
    items = obj.get("files")
    if not isinstance(items, list):return {}, ["files must list one verdict object per file in this batch"], sorted(expected - set(done))
    for i, item in enumerate(items):
        if not isinstance(item, dict):problems.append(f"files[{i}] must be an object");continue
        f = norm_path(item.get("file", ""))
        if f not in expected:problems.append({"file": f[:200], "problem": "not in this batch; give verdicts only for task.files"});continue
        verdict = _normal_verdict(item.get("verdict"))
        if verdict not in VERDICTS:problems.append({"file": f, "problem": "verdict must be surface|no_surface|uncertain"});continue
        local = [];limit = source.line_count(f)
        lists = {k: _lines_list(item.get(k), limit, local, f"{f} {k}") for k in ("entrypoints", "sinks", "controls")}
        reason = _text(item.get("reason"), 300)
        if verdict == "surface" and not any(lists.values()):local.append(f"{f}: surface needs at least one entrypoint, sink or control line")
        if verdict == "no_surface" and len(reason) < MIN_REASON:local.append(f"{f}: no_surface needs a specific reason")
        if local:problems.extend(local);continue
        accepted[f] = {"verdict": verdict, **lists, "reason": reason}
    outstanding = sorted(expected - set(done) - set(accepted))
    return accepted, problems, outstanding


# ---- boundaries (trace, sweep, coverage) --------------------------------------------------------
def check_boundaries(items, source, cite, exposure, problems, unrooted=None):
    """Accepted boundaries. Each must start at an entrypoint (path:line where outside input enters). With unrooted
    (a list), a boundary naming none is handed to the sink sweep as a candidate sink instead of costing a corrective
    turn: the sweep follows its callers backwards, so dead code is told apart from a real flow."""
    accepted = []
    if items is None:return accepted
    if not isinstance(items, list) or len(items) > 64:problems.append("boundaries must be a list of up to 64 objects");return accepted
    for i, b in enumerate(items):
        if not isinstance(b, dict):problems.append(f"boundaries[{i}] must be an object");continue
        local = []
        files = [norm_path(f) for f in b.get("files", []) if isinstance(f, str)] if isinstance(b.get("files"), list) else []
        unknown = [f for f in files if f not in source.index]
        if not files or unknown:local.append(f"boundaries[{i}].files must list inventory paths" + (f" (unknown: {unknown[:3]})" if unknown else ""))
        if not _text(b.get("question")):local.append(f"boundaries[{i}].question is required")
        evidence = cite(b.get("evidence", []))
        if not evidence:local.append(f"boundaries[{i}].evidence must cite file/start/end ranges the host supplied (read them first)")
        if b.get("exposure") not in exposure:local.append(f"boundaries[{i}].exposure must be one of {'|'.join(exposure)}")
        rung = _int(b.get("impact_rung"))
        if rung is None or not 0 <= rung <= 7:local.append(f"boundaries[{i}].impact_rung must be an integer 0..7")
        if type(b.get("priority", 5)) is not int:local.append(f"boundaries[{i}].priority must be an integer")
        entries = b.get("entrypoints") if isinstance(b.get("entrypoints"), list) else []
        if b.get("entrypoint"):entries = [b["entrypoint"]] + entries
        points = [p for p in (_point(e) for e in entries) if p and p[0] in source.index]
        hops = [];bad_hops = 0
        for h in b.get("hops", []) if isinstance(b.get("hops"), list) else []:
            c = cite([h]) if isinstance(h, dict) else []
            if c and isinstance(h.get("fact"), str) and h["fact"].strip():hops.append({**c[0], "fact": _text(h["fact"], 300)})
            else:bad_hops += 1
        if bad_hops:local.append(f"boundaries[{i}].hops: {bad_hops} hop(s) lack a supplied citation or a fact")
        sink = _point(b.get("sink"))
        if not points and not local:
            if unrooted is not None:
                at = sink if sink and sink[0] in source.index and 1 <= sink[1] <= source.line_count(sink[0]) else (
                    evidence[0]["file"], evidence[0]["start"])
                unrooted.append({"file": at[0], "line": at[1], "what": _text(b.get("sink") or b.get("name"), 200),
                    "question": _text(b.get("question"), 300)})
                continue
            local.append(f"boundaries[{i}].entrypoints must name where outside input enters (path:line); a flow with no "
                "known entrypoint is not a boundary")
        if local:problems.extend(local);continue
        from .policy import normalize_flow
        structured = ("attacker_start", "preconditions", "outcome", "crosses_privilege", "cvss", "control_gap", "trust_anchor", "restricted_by")
        accepted.append({**{k: v for k, v in b.items() if k not in ("evidence", "hops", "entrypoints", "files") + structured},
            **normalize_flow(b),
            "files": files, "impact_rung": rung, "evidence": evidence, "hops": hops,
            "entrypoint": f"{points[0][0]}:{points[0][1]}" if points else b.get("entrypoint"),
            "entrypoints": [f"{f}:{l}" for f, l in points], "sink_point": list(sink) if sink and sink[0] in source.index else None})
    return accepted


def boundary_reach(boundaries):
    """Points and ranges a set of accepted boundaries demonstrably reaches."""
    points = [];ranges = []
    for b in boundaries:
        points += [p for p in (_point(e) for e in b.get("entrypoints", [])) if p]
        if b.get("sink_point"):points.append(tuple(b["sink_point"]))
        ranges += [{"file": r["file"], "start": r["start"], "end": r["end"]} for r in b.get("evidence", []) + b.get("hops", [])]
    return points, ranges


def _points_list(items, source, problems, label, need_reason=0):
    out = []
    if items is None:return out
    if not isinstance(items, list):problems.append(f"{label} must be a list");return out
    for i, e in enumerate(items[:200]):
        if not isinstance(e, dict):problems.append(f"{label}[{i}] must be an object");continue
        f = norm_path(e.get("file", ""));line = _int(e.get("line"))
        if f not in source.index or not line or not 1 <= line <= source.line_count(f):
            problems.append(f"{label}[{i}] needs an inventory file and a line inside it");continue
        reason = _text(e.get("reason"), 400)
        if need_reason and len(reason) < need_reason:problems.append(f"{label}[{i}] ({f}:{line}) needs a specific reason");continue
        out.append({**{k: _text(v, 300) for k, v in e.items() if isinstance(v, str) and k not in ("file",)}, "file": f, "line": line})
    return out


def gaps_list(items, limit=20):
    """Open questions the pinned snapshot cannot answer (code that is not in it, deployment, infrastructure)."""
    out = []
    for g in items[:limit] if isinstance(items, list) else []:
        what = _text(g.get("what") if isinstance(g, dict) else g, 400)
        if what:out.append({"what": what, **({"where": _text(g.get("where"), 200)} if isinstance(g, dict) and g.get("where") else {})})
    return out


def new_entrypoints(items, source, problems, label="new_entrypoints"):
    """Places outside input enters the system, found while tracing: (entries, gaps).
    A pointer to something that is not an inventory file (a directory, a missing file, a placeholder) cannot be traced
    and cannot be corrected, so it is kept as a gap rather than costing a corrective turn."""
    entries = [];gaps = []
    if items is None:return entries, gaps
    if not isinstance(items, list):problems.append(f"{label} must be a list");return entries, gaps
    for i, e in enumerate(items[:60]):
        if not isinstance(e, dict):problems.append(f"{label}[{i}] must be an object");continue
        f = norm_path(e.get("file", ""));line = _int(e.get("line"));what = _text(e.get("what"), 300)
        if f not in source.index:
            gaps.append({"what": what or "untraceable pointer", "where": _text(e.get("file"), 200)});continue
        if not line or not 1 <= line <= source.line_count(f):
            problems.append(f"{label}[{i}] ({f}): line must be inside the file (1..{source.line_count(f)})");continue
        kind = str(e.get("kind", "")).strip().lower()
        if kind not in ENTRY_KINDS:
            problems.append(f"{label}[{i}] ({f}:{line}): kind must be one of {'|'.join(ENTRY_KINDS)}. Only code invoked from outside "
                "the process is an entrypoint; read callees, models and startup code yourself, and put open questions in gaps");continue
        entries.append({"file": f, "line": line, "kind": kind, "what": what})
    return entries, gaps


def check_trace(d, obj, source, cite, exposure):
    """Returns (update dict to merge into task data, accepted boundaries, problems, outstanding obligations)."""
    problems = [];unrooted = []
    boundaries = check_boundaries(obj.get("boundaries"), source, cite, exposure, problems, unrooted)
    reviews = _points_list(obj.get("entrypoint_reviews"), source, problems, "entrypoint_reviews", MIN_DISMISSAL)
    controls = _points_list(obj.get("controls"), source, problems, "controls")
    sinks = _points_list(obj.get("reached_sinks"), source, problems, "reached_sinks")
    new_entries, gaps = new_entrypoints(obj.get("new_entrypoints"), source, problems)
    gaps = gaps_list(obj.get("gaps")) + gaps
    unit = set(d.get("files", []))
    inside = [e for e in new_entries if e["file"] in unit]
    if inside:problems.append({"new_entrypoints_inside_this_unit": [f"{e['file']}:{e['line']}" for e in inside][:20],
        "fix": "address entrypoints in task.files with a boundary or an entrypoint_review instead"})
    new_entries = [e for e in new_entries if e["file"] not in unit]
    reviewed = []
    for i, r in enumerate(obj.get("reviewed_files", []) if isinstance(obj.get("reviewed_files"), list) else []):
        f = norm_path(r.get("file", "")) if isinstance(r, dict) else ""
        verdict = _normal_verdict(r.get("verdict")) if isinstance(r, dict) else ""
        if f not in source.index or verdict not in ("surface", "no_surface") or len(_text(r.get("reason"))) < MIN_REASON:
            problems.append(f"reviewed_files[{i}] needs an inventory file, verdict surface|no_surface and a reason");continue
        reviewed.append({"file": f, "verdict": verdict, "reason": _text(r.get("reason"), 300)})
    # An entrypoint duty inside the source a boundary cites joins that boundary, so it gets its own investigator.
    pending = trace_outstanding(d.get("obligations", []), {**d, "reviews": d.get("reviews", []) + reviews,
        "boundary_refs": d.get("boundary_refs", []) + [{k: b[k] for k in ("entrypoints", "evidence", "hops", "sink_point")} for b in boundaries]})
    for o in pending:
        if o["kind"] != "entrypoint":continue
        owner = next((b for b in boundaries if _within([{"file": r["file"], "start": r["start"], "end": r["end"]}
            for r in b["evidence"] + b["hops"]], o["file"], o["line"], 0)), None)
        if owner is not None:owner["entrypoints"].append(f"{o['file']}:{o['line']}")
    update = {"boundary_refs": d.get("boundary_refs", []) + [{k: b[k] for k in ("entrypoints", "evidence", "hops", "sink_point")} for b in boundaries],
        "reviews": d.get("reviews", []) + reviews, "controls_found": d.get("controls_found", []) + controls,
        "reached_sinks": d.get("reached_sinks", []) + sinks, "new_entrypoints": d.get("new_entrypoints", []) + new_entries,
        "reviewed_files": d.get("reviewed_files", []) + reviewed, "gaps": (d.get("gaps", []) + gaps)[-40:],
        "unrooted_sinks": d.get("unrooted_sinks", []) + unrooted}
    outstanding = trace_outstanding(d.get("obligations", []), update)
    return update, boundaries, problems, outstanding


def _claimed(points, obligations):
    """Each cited point settles only the duty nearest to it (within NEAR lines, for decorator/signature drift),
    so one answer about a route never silently settles the adjacent route in a dense route table."""
    lines = defaultdict(set)
    for o in obligations:lines[o["file"]].add(o["line"])
    ok = set()
    for f, line in points:
        if f not in lines or line is None:continue
        best = min(abs(x - line) for x in lines[f])
        if best <= NEAR:ok.update((f, x) for x in lines[f] if abs(x - line) == best)
    return ok


def trace_outstanding(obligations, state):
    refs = state.get("boundary_refs", [])
    _, ranges = boundary_reach(refs)
    entries = [p for b in refs for p in (_point(e) for e in b.get("entrypoints", [])) if p]
    sinks = [tuple(b["sink_point"]) for b in refs if b.get("sink_point")]
    reviews = [(r["file"], r["line"]) for r in state.get("reviews", [])]
    controls = [(c["file"], c["line"]) for c in state.get("controls_found", [])]
    reviewed = {r["file"] for r in state.get("reviewed_files", [])}
    entry_ok = _claimed(entries + reviews, [o for o in obligations if o["kind"] == "entrypoint"])
    control_ok = _claimed(controls + entries + sinks, [o for o in obligations if o["kind"] == "control"])
    out = []
    for o in obligations:
        f, line, kind = o["file"], o.get("line"), o["kind"]
        if kind == "file":ok = f in reviewed
        elif kind == "entrypoint":ok = (f, line) in entry_ok
        else:ok = (f, line) in control_ok or _within(ranges, f, line)
        if not ok:out.append(o)
    return out


def plan_traces(source, files, components, obligations, related_pool, round_no, label="Trace"):
    """Pack obligations into units of whole files (giant files split into windows) plus related outlines."""
    by_file = defaultdict(list)
    for o in obligations:by_file[o["file"]].append(o)
    rank = {"entrypoint": 0, "control": 1, "file": 2}
    order = sorted(by_file, key=lambda f: (component_of(f, components), min(rank.get(o["kind"], 3) for o in by_file[f]), f))
    units = [];current = [];size = 0;duties = 0;home = None
    def flush():
        nonlocal current, size, duties
        if current:units.append(current)
        current = [];size = 0;duties = 0
    for f in order:
        comp = component_of(f, components)
        for window in _windows(source, f, TRACE_SOURCE_CHARS):
            cost = _span_chars(source, window)
            obligations_here = [o for o in by_file[f] if o["kind"] == "file" or window["start"] <= o["line"] <= window["end"]]
            # A new component starts a new packet only once the current one is substantial; small ones are packed.
            mixed_full = comp != home and (size + cost > TRACE_MIX_CHARS or duties + len(obligations_here) > TRACE_MIX_OBLIGATIONS)
            if current and (size + cost > TRACE_SOURCE_CHARS or mixed_full):flush()
            current.append((window, obligations_here));size += cost;duties += len(obligations_here);home = comp
    flush()
    out = []
    for unit in units:
        unit_files = list(dict.fromkeys(w["file"] for w, _ in unit))
        related = [];chars = 0
        for f in source.related(unit_files, related_pool, TRACE_RELATED * 2):
            o = source.outline(f)
            if chars + len(o["outline"]) > TRACE_OUTLINE_CHARS or len(related) >= TRACE_RELATED:continue
            related.append(f);chars += len(o["outline"])
        names = ", ".join(f.rsplit("/", 1)[-1] for f in unit_files[:3]) + (f" +{len(unit_files) - 3}" if len(unit_files) > 3 else "")
        comps = list(dict.fromkeys(component_of(f, components) for f in unit_files))
        title = "+".join(comps[:3]) + (f" +{len(comps) - 3}" if len(comps) > 3 else "")
        out.append({"name": f"{label} {title}: {names}", "files": unit_files,
            "source_ranges": [w for w, _ in unit], "outline_files": related,
            "obligations": [o for _, obs in unit for o in obs], "round": round_no, "turn": 0, "observations": []})
    return out


def first_obligations(dispositions, critical, files=()):
    """Round-1 tracing duties from the outline triage and the survey's critical files. A file without a verdict
    (its triage packet was set aside) is never dropped: it is read in full like an uncertain one."""
    out = [{"file": f, "kind": "file", "why": "no triage verdict (outline packet unresolved): read in full"}
        for f in files if f not in dispositions]
    for f, v in sorted(dispositions.items()):
        if v.get("verdict") == "uncertain":out.append({"file": f, "kind": "file", "why": "triage uncertain: read in full"});continue
        for e in v.get("entrypoints", []):out.append({"file": f, "line": e["line"], "kind": "entrypoint", "what": e.get("what", "")})
        if not v.get("entrypoints"):
            for c in v.get("controls", []):out.append({"file": f, "line": c["line"], "kind": "control", "what": c.get("what", "")})
    listed = {o["file"] for o in out}
    for c in critical:
        if c["file"] not in listed:out.append({"file": c["file"], "kind": "file", "why": "survey: security-critical file: " + c.get("why", "")})
    return out


# ---- sink sweep ---------------------------------------------------------------------------------
def reached(tasks):
    """Everything traced so far: entry/sink points and cited ranges from every mapping answer."""
    points = [];ranges = []
    unrooted = [(s["file"], s["line"]) for t in tasks for s in t["data"].get("unrooted_sinks", [])]
    for t in tasks:
        d = t["data"]
        p, r = boundary_reach(d.get("boundary_refs", []))
        points += p;ranges += r
        # A sink the tracer saw but could not root at an entrypoint is not reached merely because it was listed.
        points += [(s["file"], s["line"]) for s in d.get("reached_sinks", []) if not _near(unrooted, s["file"], s["line"])]
    return points, ranges


def sink_candidates(dispositions, hits):
    out = {}
    for f, v in dispositions.items():
        for s in v.get("sinks", []):out.setdefault((f, s["line"]), {"file": f, "line": s["line"], "what": s.get("what", ""), "origin": "triage"})
    for f, rows in hits.items():
        for h in rows:
            if h.get("role") == "sink":out.setdefault((f, h["line"]), {"file": f, "line": h["line"], "what": h.get("convention", ""), "origin": "pattern"})
    return out


def swept(tasks):
    return {(v["file"], v["line"]) for t in tasks if t["stage"] == "sweep" for v in t["data"].get("sink_verdicts", [])}


def enclosing_name(source, file, line):
    lines = source.lines(file)
    for number in range(min(line, len(lines)), max(0, line - 400), -1):
        stripped = lines[number - 1].strip()
        if stripped and structural(stripped[:400]):
            name = declared_name(stripped[:400])
            if name and len(name) >= 3:return name, number
    return None, None


def caller_hints(source, files, sinks, per_name=8):
    names = {}
    for s in sinks:
        name, decl = enclosing_name(source, s["file"], s["line"])
        if name:names.setdefault(name, []).append((s["id"], s["file"], decl))
    found = defaultdict(list)
    keys = sorted(names, key=len, reverse=True)
    for chunk in (keys[i:i + 150] for i in range(0, len(keys), 150)):
        rx = re.compile(r"\b(" + "|".join(re.escape(k) for k in chunk) + r")\b")
        for f in files:
            text = source.text(f);starts = None
            for m in rx.finditer(text):
                name = m.group(1)
                if len(found[name]) >= per_name * 3:continue
                if starts is None:starts = line_starts(text)
                line = bisect_right(starts, m.start())
                if any(f == file and line == decl for _, file, decl in names[name]):continue
                found[name].append((f, line))
    out = []
    for name, owners in names.items():
        lines = [];seen = set()
        for f, line in found.get(name, []):
            if (f, line) in seen:continue
            seen.add((f, line))
            text = source.lines(f)[line - 1].strip() if line <= source.line_count(f) else ""
            lines.append({"file": f, "line": line, "text": redact(text[:200])})
            if len(lines) >= per_name:break
        for sink_id, _, _ in owners:out.append({"sink": sink_id, "function": name, "callers": lines})
    return out


def plan_sweep(source, files, dispositions, hits, prior_tasks, round_no, scope=None):
    """Candidate sinks (triage + the model's sink patterns) not reached by any flow and not yet swept.
    scope (a set of files) keeps only sinks in mapped files."""
    points, ranges = reached(prior_tasks)
    done = swept(prior_tasks)
    candidates = sink_candidates(dispositions, hits)
    for t in prior_tasks:
        for s in t["data"].get("unrooted_sinks", []):
            candidates.setdefault((s["file"], s["line"]), {"file": s["file"], "line": s["line"], "what": s.get("what", ""),
                "origin": "tracing (no entrypoint found)"})
    open_sinks = [s for key, s in sorted(candidates.items())
        if key not in done and not _near(points, s["file"], s["line"]) and not _within(ranges, s["file"], s["line"], 0)
        and (scope is None or s["file"] in scope)]
    by_file = defaultdict(list)
    for s in open_sinks:
        s["id"] = f"{s['file']}:{s['line']}";by_file[s["file"]].append(s)
    tasks = [];current = [];windows = [];size = 0
    def flush():
        nonlocal current, windows, size
        if current:
            tasks.append({"name": f"Sweep {current[0]['file'].rsplit('/', 1)[-1]} (+{len(current) - 1} sinks)", "sinks": current,
                "files": list(dict.fromkeys(s["file"] for s in current)), "source_ranges": windows, "round": round_no,
                "turn": 0, "observations": []})
        current = [];windows = [];size = 0
    for f in sorted(by_file):
        total = source.line_count(f);spans = []
        for s in by_file[f]:
            a, b = max(1, s["line"] - SWEEP_CONTEXT), min(total, s["line"] + SWEEP_CONTEXT)
            if spans and a <= spans[-1]["end"] + 1:spans[-1]["end"] = max(spans[-1]["end"], b)
            else:spans.append({"file": f, "start": a, "end": b})
        for span in spans:
            mine = [s for s in by_file[f] if span["start"] <= s["line"] <= span["end"]]
            cost = _span_chars(source, span)
            if current and (size + cost > SWEEP_SOURCE_CHARS or len(current) + len(mine) > SWEEP_SINKS):flush()
            current += mine;windows.append(span);size += cost
    flush()
    if tasks:
        # One pass over the repository for every open sink's enclosing function, then shared out per packet.
        hints = defaultdict(list)
        for h in caller_hints(source, files, open_sinks):hints[h["sink"]].append(h)
        for t in tasks:t["caller_hints"] = [h for s in t["sinks"] for h in hints.get(s["id"], [])]
    return tasks


def check_sweep(d, obj, source, cite, exposure, traced_files):
    problems = []
    boundaries = check_boundaries(obj.get("boundaries"), source, cite, exposure, problems)
    new_entries, gaps = new_entrypoints(obj.get("new_entrypoints"), source, problems)
    gaps = gaps_list(obj.get("gaps")) + gaps
    refs = d.get("boundary_refs", []) + [{k: b[k] for k in ("entrypoints", "evidence", "hops", "sink_point")} for b in boundaries]
    points, ranges = boundary_reach(refs)
    expected = {s["id"]: s for s in d.get("sinks", [])}
    verdicts = {v["id"]: v for v in d.get("sink_verdicts", [])}
    items = obj.get("sinks") if isinstance(obj.get("sinks"), list) else []
    if obj.get("sinks") is not None and not isinstance(obj.get("sinks"), list):problems.append("sinks must be a list")
    for i, item in enumerate(items):
        if not isinstance(item, dict):problems.append(f"sinks[{i}] must be an object");continue
        p = _point(item.get("id")) or _point(item)
        sid = f"{p[0]}:{p[1]}" if p else None
        if sid not in expected:problems.append(f"sinks[{i}] is not one of task.sinks (use its id)");continue
        verdict = str(item.get("verdict", "")).strip().lower().replace("-", "_").replace(" ", "_")
        reason = _text(item.get("reason"), 400);s = expected[sid]
        if verdict not in SWEEP_VERDICTS:problems.append(f"{sid}: verdict must be reachable|unreachable|not_a_sink");continue
        if verdict == "reachable":
            entry = _point(item.get("entrypoint"))
            covered = _near(points, s["file"], s["line"]) or _within(ranges, s["file"], s["line"], 0)
            if not covered and not (entry and entry[0] in source.index and entry[0] not in traced_files):
                problems.append(f"{sid}: reachable needs a boundary in this answer that cites the sink line, or an entrypoint "
                    "file:line in a file not yet traced (it becomes a new trace duty)");continue
            if entry and entry[0] in source.index and entry[0] not in traced_files and not covered:
                new_entries.append({"file": entry[0], "line": entry[1], "kind": "caller", "what": f"reaches sink {sid}: " + reason[:200]})
        elif verdict == "unreachable":
            if len(reason) < MIN_DISMISSAL or not cite(item.get("evidence", [])):
                problems.append(f"{sid}: unreachable needs a specific reason and evidence citing why (e.g. its only callers)");continue
        elif len(reason) < MIN_REASON:problems.append(f"{sid}: not_a_sink needs a reason");continue
        verdicts[sid] = {"id": sid, "file": s["file"], "line": s["line"], "verdict": verdict, "reason": reason}
    update = {"boundary_refs": refs, "new_entrypoints": d.get("new_entrypoints", []) + new_entries,
        "sink_verdicts": list(verdicts.values()), "gaps": (d.get("gaps", []) + gaps)[-40:]}
    outstanding = [sid for sid in expected if sid not in verdicts]
    return update, boundaries, problems, outstanding


# ---- coverage audit -----------------------------------------------------------------------------
def full_read(tasks):
    """Files whose every line some mapping packet supplied in full."""
    out = set()
    for t in tasks:
        if t["stage"] in ("trace", "coverage", "outline"):
            for r in t["data"].get("source_ranges", []):
                if r.get("start", 1) == 1:out.add(r["file"])
    return out


def contradictions(dispositions, hits):
    """Files the model called no_surface although its own patterns matched an entrypoint or sink there."""
    out = {}
    for f, v in dispositions.items():
        if v.get("verdict") != "no_surface":continue
        roles = {h["role"] for h in hits.get(f, []) if h.get("role") in ("entrypoint", "sink")}
        if roles:out[f] = "triage said no_surface but its own " + "/".join(sorted(roles)) + " pattern matched here"
    return out


def second_read(tasks):
    """Files a later phase (tracing or an audit) read in full, independently of the triage verdict being checked.
    Text supplied to triage itself does not count: the audit exists to challenge that very judgment."""
    return full_read([t for t in tasks if t["stage"] in ("trace", "coverage")])


def plan_coverage(source, files, components, dispositions, hits, truncated, prior_tasks, seed):
    reads = second_read(prior_tasks)
    forced = {f: why for f, why in contradictions(dispositions, hits).items() if f not in reads}
    for f in truncated:
        if dispositions.get(f, {}).get("verdict") == "no_surface" and f not in reads:forced.setdefault(f, "outline was truncated; no_surface was judged on part of the file")
    rest = sorted(f for f, v in dispositions.items() if v.get("verdict") == "no_surface" and f not in reads and f not in forced)
    want = min(len(rest), SAMPLE_MAX, max(SAMPLE_MIN, math.ceil(SAMPLE_RATE * len(rest))))
    rng = random.Random(seed);groups = defaultdict(list)
    for f in rest:groups[component_of(f, components)].append(f)
    sample = []
    for comp in sorted(groups, key=lambda c: -len(groups[c])):
        share = max(1, round(want * len(groups[comp]) / max(1, len(rest))))
        sample += rng.sample(groups[comp], min(share, len(groups[comp])))
    sample = sorted(sample[:want] if len(sample) > want else sample)
    challenges = [{"id": v["id"], "file": v["file"], "line": v["line"], "decision": "unreachable", "reason": v["reason"]}
        for t in prior_tasks if t["stage"] == "sweep" for v in t["data"].get("sink_verdicts", []) if v["verdict"] == "unreachable"][:CHALLENGES_MAX]
    duties = [(f, forced[f]) for f in sorted(forced)] + [(f, "random sample of no_surface verdicts") for f in sample]
    tasks = [];current = [];windows = [];size = 0
    def flush():
        nonlocal current, windows, size
        if current:
            tasks.append({"name": f"Coverage audit ({len(current)} files)", "files": [f for f, _ in current],
                "source_ranges": windows, "obligations": [{"file": f, "why": why} for f, why in current], "turn": 0, "observations": []})
        current = [];windows = [];size = 0
    for f, why in duties:
        spans = _windows(source, f, COVERAGE_SOURCE_CHARS)
        cost = sum(_span_chars(source, s) for s in spans)
        if current and size + cost > COVERAGE_SOURCE_CHARS:flush()
        current.append((f, why));windows += spans;size += cost
    flush()
    if challenges:
        if tasks:tasks[0]["challenges"] = challenges
        else:tasks.append({"name": "Coverage audit (sweep decisions)", "files": sorted({c["file"] for c in challenges}),
            "source_ranges": [], "obligations": [], "challenges": challenges, "turn": 0, "observations": []})
    return tasks, {"forced": len(forced), "sampled": len(sample), "no_surface_files": len(rest) + len(forced), "challenges": len(challenges)}


def check_coverage(d, obj, source, cite, exposure):
    problems = []
    boundaries = check_boundaries(obj.get("boundaries"), source, cite, exposure, problems)
    expected = {o["file"] for o in d.get("obligations", [])}
    verdicts = {v["file"]: v for v in d.get("file_verdicts", [])}
    for i, item in enumerate(obj.get("files", []) if isinstance(obj.get("files"), list) else []):
        if not isinstance(item, dict):problems.append(f"files[{i}] must be an object");continue
        f = norm_path(item.get("file", ""))
        if f not in expected:problems.append(f"files[{i}] ({f[:120]}) is not in task.obligations");continue
        verdict = str(item.get("verdict", "")).strip().lower().replace("-", "_").replace(" ", "_")
        local = []
        lists = {k: _lines_list(item.get(k), source.line_count(f), local, f"{f} {k}") for k in ("entrypoints", "sinks", "controls")}
        if verdict not in ("confirmed", "missed"):local.append(f"{f}: verdict must be confirmed|missed")
        elif verdict == "missed" and not any(lists.values()):local.append(f"{f}: missed needs the entrypoint/sink/control lines triage missed")
        elif verdict == "confirmed" and len(_text(item.get("reason"))) < MIN_REASON:local.append(f"{f}: confirmed needs a reason")
        if local:problems.extend(local);continue
        verdicts[f] = {"file": f, "verdict": verdict, **lists, "reason": _text(item.get("reason"), 300)}
    challenges = {c["id"]: c for c in d.get("challenge_verdicts", [])}
    wanted = {c["id"] for c in d.get("challenges", [])}
    for i, item in enumerate(obj.get("challenges", []) if isinstance(obj.get("challenges"), list) else []):
        cid = item.get("id") if isinstance(item, dict) else None
        verdict = str(item.get("verdict", "")).strip().lower() if isinstance(item, dict) else ""
        if cid not in wanted or verdict not in ("agree", "disagree") or len(_text(item.get("reason"))) < MIN_REASON:
            problems.append(f"challenges[{i}] needs a task.challenges id, verdict agree|disagree and a reason");continue
        challenges[cid] = {"id": cid, "verdict": verdict, "reason": _text(item.get("reason"), 300)}
    update = {"file_verdicts": list(verdicts.values()), "challenge_verdicts": list(challenges.values()),
        "boundary_refs": d.get("boundary_refs", []) + [{k: b[k] for k in ("entrypoints", "evidence", "hops", "sink_point")} for b in boundaries]}
    outstanding = sorted(expected - set(verdicts)) + sorted(wanted - set(challenges))
    return update, boundaries, problems, outstanding


def escalations(tasks, dispositions):
    """Coverage misses re-read their whole outline batch; disputed sink verdicts re-read the sink's file."""
    batch_of = {}
    for t in tasks:
        if t["stage"] == "outline":
            for f in t["data"].get("files", []):batch_of[f] = t["data"].get("files", [])
    reads = second_read(tasks);out = {}
    for t in tasks:
        if t["stage"] != "coverage":continue
        d = t["data"]
        for v in d.get("file_verdicts", []):
            if v["verdict"] != "missed":continue
            for e in v.get("entrypoints", []):out.setdefault((v["file"], e["line"], "entrypoint"), {"file": v["file"], "line": e["line"], "kind": "entrypoint", "what": e.get("what", "")})
            for f in batch_of.get(v["file"], []):
                if f != v["file"] and f not in reads and dispositions.get(f, {}).get("verdict") == "no_surface":
                    out.setdefault((f, None, "file"), {"file": f, "kind": "file", "why": f"coverage audit found triage missed surface in {v['file']} from the same batch"})
        for c in d.get("challenge_verdicts", []):
            if c["verdict"] == "disagree":
                p = _point(c["id"])
                if p:out.setdefault((p[0], None, "file"), {"file": p[0], "kind": "file", "why": "coverage audit disputes sweep verdict: " + c["reason"]})
    return list(out.values())


# ---- coverage ledger ----------------------------------------------------------------------------
def ledger(source, files, components, tasks):
    dispositions = {}
    for t in tasks:
        if t["stage"] == "outline":dispositions.update(t["data"].get("dispositions", {}))
    reads = full_read(tasks);windows = defaultdict(int);boundaries = Counter();sampled = {}
    for t in tasks:
        if t["stage"] == "sweep":
            for r in t["data"].get("source_ranges", []):windows[r["file"]] += 1
        if t["stage"] == "coverage":
            for v in t["data"].get("file_verdicts", []):sampled[v["file"]] = v["verdict"]
        for ref in t["data"].get("boundary_refs", []):
            for f in {r["file"] for r in ref.get("evidence", [])}:boundaries[f] += 1
    rows = {}
    for f in files:
        v = dispositions.get(f, {})
        depth = "full" if f in reads else "windows" if f in windows else "outline" if f in dispositions else "none"
        rows[f] = {"component": component_of(f, components), "verdict": v.get("verdict", "empty" if not source.line_count(f) else "missing"),
            "entrypoints": len(v.get("entrypoints", [])), "sinks": len(v.get("sinks", [])), "controls": len(v.get("controls", [])),
            "read": depth, "audit": sampled.get(f), "boundaries": boundaries.get(f, 0)}
    summary = {"files": len(rows), "verdicts": dict(Counter(r["verdict"] for r in rows.values())),
        "read_depth": dict(Counter(r["read"] for r in rows.values())), "audited": dict(Counter(v for v in sampled.values())),
        "unresolved_tasks": [{"stage": t["stage"], "name": t["data"].get("name"), "reason": t["data"].get("reason")}
            for t in tasks if t["stage"] in STAGES and (t["state"] != "done" or t["data"].get("disposition") == "unresolved")],
        # What tracing could not settle from the snapshot (missing code, deployment): context for investigators and readers.
        "open_questions": [{"task": t["data"].get("name"), **g} for t in tasks if t["stage"] in STAGES for g in t["data"].get("gaps", [])][:200]}
    return {"summary": summary, "files": rows,
        "notice": "full: every line was supplied to a model; windows: sink neighbourhoods; outline: declarations, imports and call names only."}


# ---- prompt view --------------------------------------------------------------------------------
HIDDEN = ("dispositions", "boundary_refs", "reviews", "controls_found", "reached_sinks", "new_entrypoints", "reviewed_files",
    "sink_verdicts", "file_verdicts", "challenge_verdicts", "outline_files", "hits", "components", "source_ranges",
    "progress_turns", "gaps", "unrooted_sinks")


def view(stage, d, source, survey=None):
    """Extra context for a mapping prompt: outlines (with the model's own pattern hits) and progress so far."""
    extra = {}
    if d.get("outline_files"):
        extra["outlines"] = [{**source.outline(f), **({"component": d["components"][f]} if d.get("components", {}).get(f) else {}),
            **({"pattern_hits": d["hits"][f]} if d.get("hits", {}).get(f) else {})} for f in d["outline_files"] if f in source.index]
    if stage == "outline":
        full = {r["file"] for r in d.get("source_ranges", [])}
        extra["full_text_files"] = sorted(full)
        extra["pattern_hits_full_text"] = {f: d["hits"][f] for f in full if d.get("hits", {}).get(f)}
        done = d.get("dispositions", {})
        if done:extra["verdicts_saved"] = sorted(done);extra["verdicts_outstanding"] = [f for f in d.get("files", []) if f not in done]
    if stage in ("trace", "sweep", "coverage") and survey:
        extra["architecture"] = {k: survey.get(k) for k in ("summary", "auth_model", "trust_zones")} | {
            "components": [{k: c[k] for k in ("name", "kind", "exposure", "paths")} for c in survey.get("components", [])][:60]}
    if stage == "trace":
        extra["obligations_outstanding"] = trace_outstanding(d.get("obligations", []), d)
    if stage == "sweep":
        done = {v["id"] for v in d.get("sink_verdicts", [])}
        extra["sinks_outstanding"] = [s for s in d.get("sinks", []) if s["id"] not in done]
    if stage == "coverage":
        done = {v["file"] for v in d.get("file_verdicts", [])} | {c["id"] for c in d.get("challenge_verdicts", [])}
        extra["outstanding"] = [o["file"] for o in d.get("obligations", []) if o["file"] not in done] + [
            c["id"] for c in d.get("challenges", []) if c["id"] not in done]
    turn = d.get("turn", 0)
    if turn >= SOFT_TURNS.get(stage, 99):
        extra["host_directive"] = (f"This task has used {turn} turns. Answer done now with what you have established "
            + ("(later phases read every file, so the survey needs only the architecture and patterns)" if stage == "survey" else
               "(put anything still unknown in gaps; partial answers are saved)") + "; look up only what blocks the answer.")
    return extra


# ---- phase controller ---------------------------------------------------------------------------
class Mapper:
    """Creates each mapping phase's tasks once the previous phase has finished. State lives in tasks (results)
    and in session['mapping'] (which step is current); task keys are deterministic, so re-planning is idempotent."""

    def __init__(self, store, sid, source, options, log=lambda text: None):
        self.store = store;self.sid = sid;self.source = source;self.log = log
        self.map_scope = options.get("map_scope", "core")
        self.tooling = "build_tooling" in (options.get("threat_includes") or [])
        # Candidate files (path rules); the survey then sets aside components it labels out of scope (see scoped()).
        self.files = [f for f in source.mapped_files(self.map_scope)]
        self._hits = None;self._hits_signature = None;self._survey = None;self._scope = None

    # -- scope -------------------------------------------------------------------------------------
    def scoped(self, survey=None):
        """(files mapped after the survey, {file: reason} set aside by the survey's component labels)."""
        survey = survey if survey is not None else self.survey()
        key = json.dumps([survey.get("components", []), survey.get("critical_files", [])], sort_keys=True, default=str)
        if self._scope is None or self._scope[0] != key:
            excluded = out_of_scope_files(self.files, survey, self.map_scope, self.tooling, self.source)
            self._scope = (key, [f for f in self.files if f not in excluded], excluded)
        return self._scope[1], self._scope[2]

    def mapped_files(self, tasks=None):
        """Files to outline and trace: every candidate before the survey, the in-scope ones after it."""
        survey = self.survey(tasks)
        return self.scoped(survey)[0] if survey.get("components") else list(self.files)

    def in_scope(self, files):
        """False only when every listed file belongs to a component the survey set aside."""
        excluded = self.scoped()[1]
        files = [f for f in files if f]
        return not files or any(f not in excluded for f in files)

    def set_aside(self, tasks, busy=()):
        """Close pending mapping and investigation work that lies wholly outside today's scope: in components the
        survey labelled out of scope, or in files the scope rules no longer map (a scan planned under older rules).
        Nothing is deleted: tasks stay, marked done/out_of_scope with the reason, so completed actions, evidence and
        findings are untouched. A not-yet-started trace packet that mixes in- and out-of-scope files keeps only its
        in-scope files. Tasks with a call in flight (busy) are left alone. Returns counts by stage (and 'trimmed')."""
        survey = self.survey(tasks)
        excluded = dict(self.scoped(survey)[1]) if survey.get("components") else {}
        labelled = set(excluded)
        index = self.source.index;candidates = set(self.files)
        # Rule-based: inventory files the path/content rules no longer map (vendored copies, migrations, tooling...).
        unmapped = {f: f"{v.get('role')}: {v.get('role_reason', '')}" for f, v in index.items()
                    if f not in candidates and "role" in v}
        excluded.update({f: why for f, why in unmapped.items() if f not in excluded})
        if not excluded:return {}
        # Investigations may legitimately start in a readable non-mapped file (a template, a client script): only
        # survey-excluded components and third-party, migration and tooling files close one.
        foreign = labelled | {f for f, v in index.items() if v.get("role") in ("excluded", "migration", "tooling")}
        counts = Counter()
        for t in tasks:
            if t["state"] != "pending" or t["id"] in busy or t["stage"] not in ("trace", "sweep", "coverage", "investigate"):continue
            d = t["data"]
            files = list(d.get("files") or [])
            if t["stage"] == "investigate" and isinstance(d.get("site"), str):files.append(d["site"].rsplit(":", 1)[0])
            if t["stage"] == "sweep":files += [s.get("file") for s in d.get("sinks", []) if isinstance(s, dict)]
            files = [f for f in files if f]
            if not files:continue
            closing = foreign if t["stage"] == "investigate" else excluded
            if all(f in closing for f in files):
                reasons = sorted({excluded.get(f) or unmapped.get(f) or "out of scope" for f in files})
                d = {**d, "disposition": OUT_OF_SCOPE, "reason": "Not mapped in this scope: " + "; ".join(reasons)[:400]}
                self.store.set_task(t["id"], "done", d);counts[t["stage"]] += 1
            elif t["stage"] == "trace" and not d.get("turn") and not d.get("observations") and any(f in excluded for f in files):
                keep = lambda f: f not in excluded
                d = {**d, "files": [f for f in d.get("files", []) if keep(f)],
                     "set_aside_files": sorted({f for f in files if not keep(f)} | set(d.get("set_aside_files") or []))}
                for k in ("source_ranges", "obligations"):
                    if isinstance(d.get(k), list):d[k] = [x for x in d[k] if not (isinstance(x, dict) and x.get("file") in excluded)]
                if isinstance(d.get("outline_files"), list):d["outline_files"] = [f for f in d["outline_files"] if not (isinstance(f, str) and f in excluded)]
                self.store.set_task(t["id"], "pending", d);counts["trimmed"] += 1
        return dict(counts)

    # -- persisted products -----------------------------------------------------------------------
    def survey(self, tasks=None):
        if self._survey is None:
            tasks = tasks if tasks is not None else self.store.tasks(self.sid)
            t = next((t for t in tasks if t["stage"] == "survey"), None)
            if t and t["state"] in FINISHED:
                # A survey set aside after repeated problems still contributes its best (validated) draft.
                self._survey = t["data"].get("survey") or t["data"].get("survey_draft") or {"components": [], "conventions": [], "critical_files": []}
        return self._survey or {"components": [], "conventions": [], "critical_files": []}

    def _hits_path(self):
        return self.store.session_dir(self.sid) / "mapping" / "pattern-hits.json"

    def save_hits(self, survey, scan):
        """Keep the scan the survey check already ran, so the patterns are not run twice."""
        from .state import atomic
        signature = json.dumps(survey.get("conventions", []), sort_keys=True)
        self._hits, self._hits_signature = scan["hits"], signature
        atomic(self._hits_path(), {"signature": signature, "hits": scan["hits"]})

    def hits(self, survey):
        signature = json.dumps(survey.get("conventions", []), sort_keys=True)
        if self._hits is None or self._hits_signature != signature:
            self._hits = None
            try:
                saved = json.loads(self._hits_path().read_text(encoding="utf-8"))
                if saved.get("signature") == signature:self._hits = saved["hits"]
            except (OSError, ValueError, KeyError, TypeError):pass
            if self._hits is None:
                scan = self.source.scan(survey.get("conventions", []), self.files) if survey.get("conventions") else {"hits": {}}
                self.save_hits(survey, scan)
            self._hits_signature = signature
        return self._hits

    def dispositions(self, tasks):
        out = {}
        for t in tasks:
            if t["stage"] == "outline":out.update(t["data"].get("dispositions", {}))
        # A coverage audit that found missed surface overrides triage: its lines become tracing and sweep duties.
        for t in tasks:
            if t["stage"] == "coverage":
                for v in t["data"].get("file_verdicts", []):
                    if v["verdict"] == "missed":
                        out[v["file"]] = {"verdict": "surface", **{k: v.get(k, []) for k in ("entrypoints", "sinks", "controls")},
                            "reason": "coverage audit: " + v.get("reason", "")}
        files = self.mapped_files(tasks);keep = set(files)
        # Verdicts an older scan gave files of out-of-scope components do not create tracing, sweep or audit duties.
        out = {f: v for f, v in out.items() if f in keep}
        for f in files:
            if f not in out and not self.source.line_count(f):out[f] = {"verdict": "no_surface", "entrypoints": [], "sinks": [], "controls": [], "reason": "empty file"}
        return out

    def traced_files(self, tasks):
        return {f for t in tasks if t["stage"] == "trace" and t["data"].get("disposition") != OUT_OF_SCOPE for f in t["data"].get("files", [])}

    # -- the state machine -----------------------------------------------------------------------
    def advance(self, tasks):
        """Plan the next phase when the current one is finished. True when tasks or the step changed."""
        meta = dict(self.store.session(self.sid).get("mapping") or {})
        if meta.get("complete"):return False
        mapping = [t for t in tasks if t["stage"] in STAGES]
        if not finished(mapping):return False
        changed = False
        for _ in range(12):
            step = meta.get("step")
            created = self._plan(step, meta, tasks)
            if created is None:
                meta["complete"] = True;changed = True
                self._write_ledger(self.store.tasks(self.sid), meta);break
            changed = True
            if created:break
            tasks = self.store.tasks(self.sid)
        self.store.patch(self.sid, mapping=meta)
        return changed

    def _create(self, stage, items, key):
        ids = [self.store.task(self.sid, stage, item, key=key(item)) for item in items]
        return len(ids)

    def _plan(self, step, meta, tasks):
        """Plan the step after `step`; update meta; return number of tasks created, or None when mapping is complete."""
        source = self.source;files = self.files
        if step is None:
            meta.update(step="survey", round=0)
            if not files:return None
            self.log(f"Mapping: architecture survey of {len(files)} application files")
            return self._create("survey", [survey_task(source, files)], lambda item: "survey")
        survey = self.survey(tasks)
        components = survey.get("components", [])
        files, excluded = self.scoped(survey);scope = set(files)
        hits = {f: h for f, h in self.hits(survey).items() if f in scope}
        if step == "survey":
            if excluded:
                by = Counter(excluded.values())
                self.log(f"Mapping: {len(excluded)} files in components the survey labelled out of scope are not mapped "
                    f"(readable on demand): " + "; ".join(f"{k} ({n})" for k, n in by.most_common(8)))
            meta.update(out_of_scope_files=len(excluded))
            if not files:return None
            source.warm(files)  # usually already built in the background during the survey; otherwise in parallel now
            batches = outline_batches(source, files, components, hits)
            meta.update(step="outline", outline_batches=len(batches), pattern_files=len(hits))
            self.log(f"Mapping: {len(survey.get('conventions', []))} repository-specific patterns matched in {len(hits)} files; "
                f"{len(batches)} outline triage packets for {len(files)} files")
            return self._create("outline", batches, lambda item: ["outline", item["files"]])
        dispositions = self.dispositions(tasks)
        if step == "outline":
            meta.update(step="trace", round=1)
            units = plan_traces(source, files, components, first_obligations(dispositions, survey.get("critical_files", []), files), files, 1)
            verdicts = Counter(v.get("verdict") for v in dispositions.values())
            self.log(f"Mapping: triage verdicts {dict(verdicts)}; {len(units)} tracing packets")
            return self._create("trace", units, lambda item: ["trace", 1, item["source_ranges"]])
        round_no = meta.get("round", 1)
        # Never plan from work of the round being planned (it may exist if a crash interrupted the last plan).
        upto = [t for t in tasks if not (t["stage"] == "trace" and t["data"].get("round", 1) > round_no)]
        if step == "trace":
            prior = [t for t in upto if t["stage"] in ("trace", "coverage") or (t["stage"] == "sweep" and t["data"].get("round", 0) < round_no)]
            sweeps = plan_sweep(source, files, dispositions, hits, prior, round_no, scope)
            meta.update(step="sweep")
            self.log(f"Mapping: {sum(len(t['sinks']) for t in sweeps)} candidate sinks not reached by a traced flow; {len(sweeps)} sweep packets")
            return self._create("sweep", sweeps, lambda item: ["sweep", round_no, [s["id"] for s in item["sinks"]]])
        traced = self.traced_files(upto)
        if step == "sweep":
            pending = {}
            for t in upto:
                if t["stage"] in ("trace", "sweep") and t["data"].get("round", 1) <= round_no:
                    for e in t["data"].get("new_entrypoints", []):
                        if e["file"] not in traced and e["file"] in scope:pending.setdefault((e["file"], e["line"]), {"file": e["file"], "line": e["line"], "kind": "entrypoint", "what": e.get("what", "")})
            if pending and round_no < MAX_ROUNDS:
                meta.update(step="trace", round=round_no + 1)
                units = plan_traces(source, files, components, list(pending.values()), files, round_no + 1)
                self.log(f"Mapping: {len(pending)} entrypoints found by tracing/sweeping in untraced files; tracing round {round_no + 1}")
                return self._create("trace", units, lambda item: ["trace", round_no + 1, item["source_ranges"]])
            if pending:self.log(f"Mapping: {len(pending)} further entrypoints left for closure after {MAX_ROUNDS} rounds")
            if meta.get("coverage_done"):return None
            truncated = [f for f in files if source.outline(f)["truncated"]]
            audits, stats = plan_coverage(source, files, components, dispositions, hits, truncated,
                [t for t in upto if t["stage"] != "coverage"], self.sid)
            meta.update(step="coverage", coverage=stats)
            self.log(f"Mapping: coverage audit re-reads {stats['sampled']} sampled and {stats['forced']} contradicting no_surface files "
                f"of {stats['no_surface_files']}; {stats['challenges']} sweep decisions challenged")
            return self._create("coverage", audits, lambda item: ["coverage", item["files"], [c["id"] for c in item.get("challenges", [])]])
        if step == "coverage":
            meta["coverage_done"] = True
            extra = escalations(upto, dispositions)
            if extra:
                meta.update(step="trace", round=round_no + 1)
                units = plan_traces(source, files, components, extra, files, round_no + 1, "Review")
                self.log(f"Mapping: coverage audit found misses; {len(extra)} files/entrypoints re-read in full in {len(units)} packets")
                return self._create("trace", units, lambda item: ["trace", round_no + 1, item["source_ranges"]])
            return None
        return None

    def _write_ledger(self, tasks, meta):
        from .state import atomic
        survey = self.survey(tasks)
        files, excluded = self.scoped(survey)
        book = ledger(self.source, files, survey.get("components", []), tasks)
        if excluded:
            book["out_of_scope"] = excluded
            book["summary"]["out_of_scope"] = {"files": len(excluded), "components": dict(Counter(excluded.values())),
                "notice": "Labelled third_party/generated/test/docs (or offline client/tool) by the survey: readable on demand, not mapped."}
        book["summary"].update(mapping={k: v for k, v in meta.items() if k != "complete"},
            components=survey.get("components", []), pattern_matches=survey.get("pattern_matches", {}))
        atomic(self.store.session_dir(self.sid) / "mapping-coverage.json", book)
        s = book["summary"]
        self.log(f"Mapping complete: {s['files']} files; read in full {s['read_depth'].get('full', 0)}, outline {s['read_depth'].get('outline', 0)}, "
            f"sink windows {s['read_depth'].get('windows', 0)}; audit {s['audited'] or 'none'}")
