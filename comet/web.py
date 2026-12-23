"""Loopback API compatible with the retained Comet interface."""
from collections import Counter
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import importlib.util
import json
import mimetypes
import os
from pathlib import Path
import re
import threading
import time
from urllib.parse import urlparse,parse_qs
from .engine import PHASES,call_limit
from .report import render,load_triage
from .source import Sources,redact
from .skills import VERSION
from .state import atomic,now
from . import __version__, policy, providers
from .transport import profile_of
import hashlib

CODE_FILES=("engine.py","skills.py","source.py","scope_audit.py","web.py","state.py","cursor.py","sandbox.py","recovery.py","report.py","pricing.py","policy.py","batch.py","rules.py","transport.py","providers.py","openai_chat.py","anthropic_messages.py","router.py","__init__.py")
def code_fingerprint():
    return hashlib.sha256(b"".join((Path(__file__).parent/name).read_bytes() for name in CODE_FILES)).hexdigest()[:16]
RUNTIME={"version":__version__,"skill_version":VERSION,"pid":os.getpid(),"source_root":str(Path(__file__).resolve().parent.parent),
    "runtime_id":code_fingerprint()}
def code_changed():
    """True when the Python code on disk differs from what this process loaded (server needs a restart)."""
    try:return code_fingerprint()!=RUNTIME["runtime_id"]
    except OSError:return False
def require_current_code():
    if code_changed():
        raise ValueError(f"Comet code changed on disk after this server started (running build {RUNTIME['runtime_id']}, version {RUNTIME['version']}). "
            "Restart the server (stop it, then start Comet again) so scans use the latest fixes. Saved work is kept.")

STATIC=Path(__file__).parent/"static"
LIVE={"running","queued","pausing"}
ARTIFACTS={"report":"report.md","findings":"findings.json","coverage":"coverage.json","manifest":"manifest.json","sarif":"report.sarif",
    "workflow":"workflow.json","tests":"tests.json","efficiency":"efficiency.json"}
# Reviewer triage of findings (marks, comments, reviewer details): kept beside the scan's artifacts in triage.json,
# never in the engine's state, so it survives re-renders and resumes and never affects the research itself.
TRIAGE_STATES=("triage","valid","invalid","low_severity")
REVIEWER_FIELDS=("name","email","team")
TRIAGE_LOCK=threading.Lock()
def save_triage(store,sid,body):
    """Apply one change: reviewer details, or one finding's mark and/or comment. Returns the saved triage."""
    with TRIAGE_LOCK:
        d=load_triage(store,sid)
        if "reviewer" in body:
            r=body["reviewer"]
            if not isinstance(r,dict):raise ValueError("reviewer must be an object")
            d["reviewer"]={k:str(r.get(k) or "").strip()[:200] for k in REVIEWER_FIELDS if str(r.get(k) or "").strip()}
        fid=body.get("finding_id")
        if fid is not None:
            if not isinstance(fid,str) or not any(f.get("id")==fid for f in store.records("findings",sid)):raise ValueError("Unknown finding")
            entry=dict(d["findings"].get(fid) or {})
            if "status" in body:
                if body["status"] in (None,""):entry.pop("status",None)
                elif body["status"] in TRIAGE_STATES:entry["status"]=body["status"]
                else:raise ValueError("Unknown triage status")
            if "reason" in body:
                if body["reason"] in (None,""):entry.pop("reason",None)
                elif body["reason"] in policy.REASONS:entry["reason"]=body["reason"]
                else:raise ValueError("Unknown triage reason")
            if entry.get("status") not in ("invalid","low_severity"):entry.pop("reason",None)
            if "comment" in body:
                if not isinstance(body["comment"],str):raise ValueError("comment must be text")
                entry["comment"]=body["comment"][:8000]
                if not entry["comment"].strip():entry.pop("comment")
            if entry.get("status") or entry.get("comment"):d["findings"][fid]=entry|{"updated_at":now()}
            else:d["findings"].pop(fid,None)
            if "reason" in body or "status" in body:
                # Learned defaults (Phase 3): the reason counts toward this product type's policy for future scans.
                f=next(f for f in store.records("findings",sid) if f.get("id")==fid)
                c=policy.component_for((store.session(sid) or {}).get("threat_profile"),[f.get("file","")]) or {}
                policy.learn(store.root,sid,fid,entry.get("reason"),c.get("product_type"))
        d["updated_at"]=now()
        atomic(store.session_dir(sid)/"triage.json",d)
        return d

class App:
    def __init__(self,store,engine,transport):
        self.store=store;self.engine=engine;self.transport=transport
        # Saved provider keys are redacted from logs and errors from the start; a broken file never stops Cursor.
        try:providers.remember_saved_secrets()
        except Exception:pass
        for s in store.sessions():
            if s["status"] in LIVE:store.patch(s["id"],status="paused" if s["status"]=="pausing" else "interrupted",error="Server restarted; resume saved actions")
    def models(self,provider=None):
        # A routing transport (several providers) lists the chosen provider's models; a single transport its own.
        if hasattr(self.transport,"profiles"):rows=self.transport.models(provider)
        else:
            if provider and provider!=profile_of(self.transport)[0]:raise ValueError("Provider unavailable on this server")
            rows=self.transport.models()
        if os.environ.get("COMET_TEST_ONLY_COMPOSER")=="1":rows=[x for x in rows if x["id"]=="composer-2.5"]
        return rows
    def findings(self,sid,rendered=None):
        f=rendered["findings"] if rendered else [x for x in self.store.records("findings",sid) if x.get("status")!="dropped"]
        coverage=rendered["coverage"] if rendered else {}
        rows=[dict(x,index=i,line=x.get("line_start"),verdict=x.get("status","candidate")) for i,x in enumerate(f,1)]
        return {"findings":rows,"count":len(rows),"severity":dict(Counter(x.get("severity","unknown") for x in f)),
          "chains":sum(x.get("kind")=="chain" for x in f),"chains_detail":[x for x in rows if x.get("kind")=="chain"],
          "dropped":len(coverage["threat_policy"]["not_reported"]) if rendered else sum(x.get("status")=="refuted" for x in f),
          "dropped_detail":coverage["threat_policy"]["not_reported"] if rendered else [],
          "summary":"Verified high and critical findings with realistic likelihood appear first in review order. The appendix lists withheld candidates." if rendered else "Candidates require independent verification.",
          "coverage":{"tasks":self.store.task_count(sid),**{k:coverage[k] for k in
              ("inventory","usage","review","mapping","unfinished_by_stage") if k in coverage}},"metrics":{}}
    def detail(self,sid):
        s=self.store.session(sid)
        if not s:raise KeyError("Session not found")
        logs=self.store.log_tail(sid)
        return {"session":s,"findings":self.findings(sid),"log":logs,"waiting_calls":self.store.waiting_calls(sid)}
    def source_excerpt(self,sid,file,start=1,end=None):
        """Read bounded context from this assessment's pinned source, never the live target."""
        root=self.store.session_dir(sid)
        inventory=root/"inventory.json"
        if not inventory.is_file():raise ValueError("Saved source is not available for this scan")
        index=json.loads(inventory.read_text(encoding="utf-8"))
        if file not in index:raise ValueError("File is not in the pinned source inventory")
        sha=index[file].get("sha256","")
        if not re.fullmatch(r"[a-f0-9]{64}",sha):raise ValueError("Invalid source snapshot")
        directory=root/"source";snapshot=directory/sha
        if not snapshot.resolve().is_relative_to(root.resolve()) or snapshot.is_symlink():
            raise ValueError("Invalid source snapshot")
        if not snapshot.is_file():raise ValueError("Saved source is no longer available")
        if snapshot.stat().st_size>8000000:raise ValueError("Saved file is too large to preview")
        source=Sources(".",directory);source.load({file:index[file]})
        lines=source.lines(file)
        start=int(start);end=int(end) if end is not None else start
        if not 1<=start<=len(lines) or end<start:raise ValueError("Source line is outside the saved file")
        end=min(end,start+79,len(lines));first=max(1,start-8);last=min(len(lines),end+8)
        excerpt=[redact(line[:2000]) for line in lines[first-1:last]]
        return {"file":file,"sha256":sha,"start":first,"end":last,"total_lines":len(lines),
          "focus_start":start,"focus_end":end,"lines":excerpt,"snapshot":True,
          "truncated":any(len(line)>2000 for line in lines[first-1:last])}
    def config(self):
        if hasattr(self.transport,"profiles"):
            profiles=self.transport.profiles();default=self.transport.default
        else:
            name,label,account=profile_of(self.transport)
            profiles=[{"name":name,"label":label,"available":True,"sandbox":False,"detail":"Evidence-led research","account":account}]
            default=name
        cursor_ready=any(p["name"]=="cursor" and p["available"] for p in profiles)
        return {"version":__version__,"runtime":RUNTIME,"skill_version":VERSION,"parallel_model_calls":25,"phases":PHASES,
          "profiles":profiles,
          "modes":[{"name":"detect","label":"Security research","detail":"Source review with practical impact"}],
          "default_profile":default,"credentials":{"cursor_key":cursor_ready,"cursor_sdk":cursor_ready},
          "credentials_file":str(providers.credentials_file()),
          "recent_repos":list(dict.fromkeys(x["repo"] for x in self.store.sessions()))[:10],"max_parallel":1,
          "state_root":str(self.store.root),"scan_output_layout":"<repo>/.comet/scans/<assessment-id>"}

class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self,address,app):
        self.app=app
        super().__init__(address,Handler)
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def respond(self,data,status=200,media="application/json; charset=utf-8"):
        body=json.dumps(data,ensure_ascii=False,default=str).encode() if media.startswith("application/json") else data
        self.send_response(status);self.send_header("Content-Type",media)
        self.send_header("Content-Length",str(len(body)));self.send_header("Cache-Control","no-store")
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers();self.wfile.write(body)
    def safe_host(self):
        host=self.headers.get("Host","")
        return host in {f"localhost:{self.server.server_port}",f"127.0.0.1:{self.server.server_port}"}
    def do_GET(self):
        if not self.safe_host():return self.respond({"error":"Invalid host"},403)
        try:self.get()
        except (ValueError,KeyError,FileNotFoundError) as e:self.respond({"error":redact(str(e))},400)
        except (BrokenPipeError,ConnectionResetError):pass
        except Exception as e:self.respond({"error":redact(type(e).__name__+": "+str(e))[:400]},503)
    def get(self):
        u=urlparse(self.path);p=u.path;q=parse_qs(u.query);a=self.server.app
        if p=="/api/health":return self.respond({"ok":True,"product":"Comet2",**RUNTIME,"code_changed_on_disk":code_changed()})
        if p=="/api/config":return self.respond(a.config())
        if p=="/api/cursor/models":return self.respond({"models":a.models("cursor" if hasattr(a.transport,"profiles") else None)})
        if p=="/api/models":return self.respond({"models":a.models(q.get("provider",[None])[0])})
        if p=="/api/providers":return self.respond({"providers":providers.status(),"credentials_file":str(providers.credentials_file())})
        if p=="/api/recent":return self.respond({"recent":a.config()["recent_repos"]})
        if p=="/api/sessions":return self.respond({"sessions":a.store.sessions()})
        if p=="/api/fs":
            raw=q.get("path",["~"])[0]
            base=Path(raw).expanduser().resolve()
            if not base.is_dir():raise ValueError("Not a directory")
            entries=[{"name":x.name,"path":str(x),"is_repo":(x/".git").exists(),"hidden":x.name.startswith(".")}
              for x in sorted(base.iterdir()) if x.is_dir() and x.name not in (".git",".comet","node_modules",".venv")]
            return self.respond({"path":str(base),"parent":str(base.parent),"home":str(Path.home()),"entries":entries[:800]})
        m=re.fullmatch(r"/api/sessions/([A-Za-z0-9_-]+)(/.*)?",p)
        if m:
            sid,tail=m.group(1),m.group(2) or ""
            if not a.store.session(sid):return self.respond({"error":"Session not found"},404)
            if not tail:return self.respond(a.detail(sid))
            if tail=="/events":return self.events(sid)
            if tail=="/findings":return self.respond(a.findings(sid))
            if tail=="/source":return self.respond(a.source_excerpt(sid,q.get("file",[""])[0],
                q.get("start",["1"])[0],q.get("end",[None])[0]))
            if tail=="/triage":return self.respond(load_triage(a.store,sid))
            if tail=="/report":
                rendered=render(a.store,sid);root=a.store.session_dir(sid)
                return self.respond({"session":a.store.session(sid),"findings":a.findings(sid,rendered),
                  "report_order":[f["id"] for f in rendered["findings"]],"triage":load_triage(a.store,sid),
                  "triage_reasons":{k:v["label"] for k,v in policy.REASONS.items()},
                  "markdown":(root/"report.md").read_text(),"sarif":json.loads((root/"report.sarif").read_text()),
                  "artifacts":[{"role":k,"label":k,"url":f"/api/sessions/{sid}/artifact?role={k}"} for k in ARTIFACTS]})
            if tail=="/artifact":
                role=q.get("role",[""])[0]
                if role not in ARTIFACTS:raise ValueError("Unknown artifact")
                f=a.store.session_dir(sid)/ARTIFACTS[role]
                return self.respond(f.read_bytes(),media="text/plain; charset=utf-8" if role=="report" else "application/octet-stream")
            raise ValueError("Unknown session endpoint")
        name="index.html" if p=="/" else "report.html" if p=="/report" else p.removeprefix("/static/").lstrip("/")
        f=(STATIC/name).resolve()
        if not f.is_relative_to(STATIC.resolve()) or not f.is_file():return self.respond({"error":"Not found"},404)
        media=mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        return self.respond(f.read_bytes(),media=media+"; charset=utf-8")
    def events(self,sid):
        self.send_response(200);self.send_header("Content-Type","text/event-stream")
        self.send_header("Cache-Control","no-cache");self.send_header("Connection","close");self.end_headers()
        # A snapshot is rebuilt and sent only when the session, its event log or its findings changed; otherwise a
        # keep-alive comment every 15 s. Rebuilding every second for every open tab competed with the scan itself.
        last=None;quiet=0
        try:
            while True:
                marker=self.server.app.store.change_marker(sid)
                if marker!=last:
                    detail=self.server.app.detail(sid);last=marker;quiet=0
                    self.wfile.write(("event: snapshot\ndata: "+json.dumps(detail)+"\n\n").encode());self.wfile.flush()
                    if detail["session"]["status"] not in LIVE:
                        self.wfile.write(b"event: done\ndata: {}\n\n");self.wfile.flush();break
                else:
                    quiet+=1
                    if quiet>=15:self.wfile.write(b": keep-alive\n\n");self.wfile.flush();quiet=0
                time.sleep(1)
        except (BrokenPipeError,ConnectionResetError):pass
    def do_POST(self):
        origin=self.headers.get("Origin")
        if not self.safe_host() or (origin and origin not in {f"http://localhost:{self.server.server_port}",f"http://127.0.0.1:{self.server.server_port}"}):
            return self.respond({"error":"Cross-origin request rejected"},403)
        if self.headers.get("Sec-Fetch-Site")=="cross-site":return self.respond({"error":"Cross-site request rejected"},403)
        if not self.headers.get("Content-Type","").startswith("application/json"):return self.respond({"error":"JSON required"},415)
        try:
            n=int(self.headers.get("Content-Length",0))
            if not 0<n<=65536:raise ValueError("Invalid request size")
            d=json.loads(self.rfile.read(n));a=self.server.app
            if not isinstance(d,dict):raise ValueError("JSON object required")
            p=urlparse(self.path).path
            if p=="/api/sessions":
                require_current_code()
                cap=call_limit(d.get("max_calls"))
                provider=str(d.get("profile") or "") or None
                if provider and not hasattr(a.transport,"profiles") and provider==profile_of(a.transport)[0]:provider=None
                chosen=d.get("deepdive_initial_model") or d.get("cursor_model")
                if not chosen and provider not in (None,"cursor"):raise ValueError("Choose a research model for this provider")
                primary=chosen or "composer-2.5"
                expert=d.get("deepdive_escalation_model") or primary
                catalog={x["id"]:x for x in a.models(provider)}
                for model,params in [(primary,d.get("deepdive_initial_params",[])),(expert,d.get("deepdive_escalation_params",[]))]:
                    if model not in catalog:raise ValueError("Model unavailable in account catalog")
                    variants=catalog[model].get("variants") or []
                    if params and params not in [x["params"] for x in variants]:raise ValueError("Model variant unavailable")
                s=a.engine.create(d["repo"],primary=primary,expert=expert,note=d.get("note",""),
                    primary_params=d.get("deepdive_initial_params",[]),expert_params=d.get("deepdive_escalation_params",[]),
                    test_image=d.get("test_image"),blind_benchmark=d.get("blind_benchmark",False),max_calls=cap,rules=d.get("rules"),
                    depth_policy="exhaustive" if d.get("exhaustive_depth") else "adaptive",
                    map_scope="all" if d.get("map_frontend") else "core",provider=provider,stage_budgets=d.get("stage_budgets"),threat_includes=d.get("threat_includes") or [])
                a.engine.start(s["id"]);return self.respond({"session":s},201)
            m=re.fullmatch(r"/api/sessions/([A-Za-z0-9_-]+)/triage",p)
            if m:
                if not a.store.session(m.group(1)):raise ValueError("Session not found")
                return self.respond(save_triage(a.store,m.group(1),d))
            m=re.fullmatch(r"/api/sessions/([A-Za-z0-9_-]+)/(pause|resume|cancel|recover)",p)
            if not m:raise ValueError("Unknown endpoint")
            sid,act=m.groups()
            if not a.store.session(sid):raise ValueError("Session not found")
            if act=="recover":
                if a.engine.threads.get(sid) and a.engine.threads[sid].is_alive():raise ValueError("Pause before offline recovery")
                from .recovery import recover_assessment
                result=recover_assessment(a.store,sid,apply=True);a.engine.update(sid)
                return self.respond({"session":a.store.session(sid),"recovery":result})
            if act=="resume":
                require_current_code()
                cap=call_limit(d.get("max_calls"))
                if d.get("retry_incomplete") is True:a.engine.retry_incomplete(sid)
                a.engine.resume(sid,retry_contract=d.get("retry_contract") is True,budgets=d.get("stage_budgets"),max_calls=cap)
            else:a.engine.pause(sid,force=act=="cancel")
            return self.respond({"session":a.store.session(sid)})
        except (BrokenPipeError,ConnectionResetError):pass  # the client gave up waiting; the action itself completed
        except (ValueError,KeyError,TypeError) as e:self.respond({"error":redact(str(e))},400)
        except Exception as e:self.respond({"error":redact(type(e).__name__+": "+str(e))[:400]},503)
