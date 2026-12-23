"""Boundary-driven scheduler; each received action is replayable without a paid call."""
import json
import os
import re
from pathlib import Path
import threading
import time
import uuid
import fnmatch
import copy
from collections import Counter
from concurrent.futures import ThreadPoolExecutor,wait,FIRST_COMPLETED
from .state import Store,atomic,digest,now,worker_lock,Paused,QuotaStop,ReconciliationRequired
from .source import Sources,redact,compile_safe,norm_path,SCOPE_RULES
from .mapping import (Mapper,STAGES as MAPPING_STAGES,check_survey,check_triage,check_trace,check_sweep,check_coverage)
from .skills import (prompt,prompt_context,RECALL_INVENTORY_PAGE,manual_reproduction,VERSION,manifest,closure_gaps,validate_record,reproduction,research_ready,active_records,
    scope_notice,refusal,scope_concern,STAGE_ORDER,ACTION_LIMITS,PROMPT_CHAR_LIMIT,MAX_RECORDS,MAX_RECORD_CHARS,
    MAX_BATCH_READS,LOOKUP_ACTIONS,MAX_LOOKUPS,cls_check,batch_budget,resolve_needs,context_packet,effective_records,hypothesis_signature,inheritance,record_provenance,
    queue_review,review_spec,closure_preflight,invalidation_scope,invalidated_records,
    parse_response,normalize_record,supplied_citations,candidate_leads,lead_problems,REQUIRED_DATA,
    next_research,latest_triage,merge_duplicate,exploit_score,REPORTABLE_STATUSES,DEPTH_POLICIES,EXPOSURE,thread_route,
    expand_compact,exploit_records,pair_gaps,audit_gaps,PAIRS_PER_THREAD,AUDIT_BATCH,PARALLEL_START,PARALLEL_MAX,PARALLEL_MIN,
    RESEARCH_STAGES,parse_ref,SCREEN_LEADS,SCREEN_MIN,SCREEN_AUDIT_EVERY,BUDGET_GROUP,BUDGET_SAFETY,lead_rung,screen_lead,
    check_screen,screen_audit_due,cost_estimates,estimate,allocate,stage_budgets,normalize_budgets,screen_survival,
    expected_arrivals,budget_summary,CARRIER_STAGES,BATCH_MIN,BATCH_SOURCE_CHARS,BATCH_TOOL_LOOKUPS,BUDGET_CEILING,
    research_windows,pack_windows,visible_observations,BRIEF_FINDING_FIELDS,CORRECTION_CYCLES,impact_band)
from . import policy
from .batch import (kind_of,eligible,pack,learned_ratio,choose_size,per_lead_cost,anchor,lead_view,split,leads_of,
    owes_checks,escalate_plan)
from .pricing import call_cost,priced
from .transport import profile_of,can_resume
from .report import render,verified,report_order
from .rules import validate_rules,check_rules,snapshot_reader,research_boundaries

# Consecutive turns whose answer could not be applied before ONE task is set aside as unresolved.
# Each such turn returns exact host feedback to the model; other tasks keep running throughout.
CONTRACT_FEEDBACK_LIMIT=4
# Runs that ended with no answer (stalled or failed in transit) before ONE task is set aside; Resume retries it.
# These are transport failures, never model contract failures: no feedback is sent and nothing is re-asked.
TRANSPORT_RETRY_LIMIT=3
# Clean completions in a row before concurrency is raised by one again.
PARALLEL_RAISE_AFTER=4
# Applying a lead's part of a batched answer is local work, serialized by the step lock: a couple at a time keep it
# moving, more only queue in the pool ahead of paid calls.
REPLAY_LANES=2
# Ordering/position rules that make a record premature rather than malformed.
COVERAGE_KINDS=("RECON","MAP","TM")

PHASES=[{"id":k,"label":v,"short":v} for k,v in [
 ("inventory","Inventory"),("survey","Architecture survey"),("outline","Outline triage"),("trace","Entrypoint tracing"),
 ("sweep","Sink sweep"),("coverage","Coverage audit"),("screen","Lead screening"),
 ("cluster","Batched investigation"),("investigate","Investigate"),("deep","Batched deep pass: TryHarder + ZeroDayEater"),
 ("tryharder","TryHarder: 18 lenses"),("escalate","ZeroDayEater: 100 checks"),
 ("reproduce","Exploit proof"),
 ("observer","Observer audit"),("validate","Classifier review"),("chain","Chain lab"),
 ("closure","Closure review"),("report","Report")]]
TOOLS_PROTOCOL="host-v1"
class ContractError(Exception):pass

def call_limit(value):
    if value is not None and (type(value) is not int or value<0):
        raise ValueError("max_calls must be a nonnegative integer")
    return value


def urgency(task):
    """Scheduling key: research threads with the highest potential impact get model calls first.
    Mapping phases go first: they are few at a time and every later phase waits on them. Closure always last."""
    d=task["data"];plan=d.get("plan") or {}
    # Leads (and their screens) rank by the highest estimate they carry; later research by the triaged rung.
    rung=plan.get("impact_rung") if task["stage"] not in ("screen","investigate") else None
    if type(rung) is not int or not 0<=rung<=7:rung=lead_rung(d)
    rung=rung if rung is not None else 3
    return (task["stage"]=="closure",task["stage"] not in MAPPING_STAGES,-rung,STAGE_ORDER[task["stage"]],d.get("priority",5))


def correction_plan(plan,target):
    """After an audit violation the re-run may not fall below the depth already audited (close -> focused)."""
    depths=("close","focused","deep")
    floor=max(depths.index(plan.get("depth") or "close"),depths.index(plan.get("min_depth") or "close"),1)
    if target=="investigate":
        return {k:plan[k] for k in ("policy","impact_rung","attacker") if k in plan}|{"min_depth":depths[floor]}
    kept={k:v for k,v in plan.items() if k not in ("candidate_ids","test_runtime")}
    return kept|{"depth":depths[floor],"min_depth":depths[floor],"route":["investigate","tryharder","escalate"]}


def boundary_priority(b):
    """Lower runs first: impact rung and attacker exposure from mapping, else the model's priority."""
    rung=b.get("impact_rung")
    if type(rung) is not int or not 0<=rung<=7:return b.get("priority",5) if type(b.get("priority",5)) is int else 5
    bonus={"unauthenticated":2,"any_user":1}.get(b.get("exposure"),0)
    return max(1,9-rung-bonus)

def _per_thread(name,default):
    """Per-call working state (session, packet, evidence cache, leads) kept per thread, so a host-tool submit check
    can run beside a step's apply without sharing these values (and without the global step lock)."""
    def get(self):
        calls=self.__dict__.get("_calls")
        return getattr(calls,name,default()) if calls is not None else default()
    def put(self,value):setattr(self._calls,name,value)
    return property(get,put)

def account_label(transport,session):
    """Provider name for account messages; falls back to the transport's own when the scan's provider is gone."""
    try:return profile_of(transport,(session or {}).get("profile"))[2]
    except ValueError:return (session or {}).get("profile_label") or profile_of(transport)[2]

class Engine:
    _current_session=_per_thread("session",lambda:None)
    _evidence_cache=_per_thread("evidence_cache",lambda:None)
    _current_packet=_per_thread("packet",list)
    _answer_leads=_per_thread("leads",list)
    def __init__(self,store,transport):
        self._calls=threading.local()
        self.store=store;self.transport=transport
        self.stops={};self.threads={};self.lock=threading.RLock();self.execution=threading.Lock();self.heartbeat_interval=120
        self.step_lock=threading.RLock();self.drains={};self.contract_errors={};self.mappers={}
        self.transport_events={};self._current_packet=[];self._answer_leads=[]
        self._calls_used={}
    def create(self,repo,**options):
        raw=str(repo)
        if os.name!="nt" and re.match(r"^[A-Za-z]:[\\/]",raw):
            raw="/mnt/"+raw[0].lower()+"/"+raw[3:].replace("\\","/")
        repo=str(Path(raw).expanduser().resolve())
        if not Path(repo).is_dir():raise ValueError("Repository directory does not exist")
        if ".comet" in Path(repo).parts:raise ValueError("Select application source, not a Comet output directory")
        if str(Path(repo))==Path(repo).anchor:raise ValueError("Select a repository, not filesystem root")
        sid=time.strftime("%Y%m%dT%H%M%S")+"-"+uuid.uuid4().hex[:6]
        provider=profile_of(self.transport,options.get("provider"))
        primary=options.get("primary") or "composer-2.5"
        expert=options.get("expert") or primary
        test_image=options.get("test_image")
        depth_policy=options.get("depth_policy") or "adaptive"
        map_scope=options.get("map_scope") or "core"
        if map_scope not in ("core","all"):raise ValueError("Mapping scope must be core or all")
        if depth_policy not in DEPTH_POLICIES:raise ValueError("Depth policy must be adaptive or exhaustive")
        budgets=normalize_budgets(options.get("stage_budgets"))
        cap=call_limit(options.get("max_calls"))
        rules=options.get("rules")
        if rules is not None:validate_rules(rules)
        includes=sorted({str(x) for x in (options.get("threat_includes") or [])})
        if any(x not in policy.INCLUDES for x in includes):raise ValueError("Unknown threat opt-in: "+", ".join(x for x in includes if x not in policy.INCLUDES))
        if test_image and not re.fullmatch(r"[^\s]+@sha256:[a-fA-F0-9]{64}",test_image):
            raise ValueError("Test image must be a local digest-pinned reference")
        if os.environ.get("COMET_TEST_ONLY_COMPOSER")=="1" and any(m!="composer-2.5" for m in [primary,expert]):
            raise ValueError("Only Composer is permitted in testing")
        s={"id":sid,"repo":repo,"repo_name":Path(repo).name,"created_at":now(),"started_at":now(),
           "status":"queued","phase":"inventory","stages":{p["id"]:{"id":p["id"],"label":p["label"],"state":"pending"} for p in PHASES},
           "primary":primary,"expert":expert,"primary_params":options.get("primary_params",[]),
           "expert_params":options.get("expert_params",[]),"scope":{"authorization":"user-requested source review","network":"none","source_edits":False,
               "output_writes":"assessment-owned .comet subtree only","excluded_benchmark_paths":["BENCHMARK.md","ops/ground-truth.js","scripts/verify-catalog.js"] if options.get("blind_benchmark") else []},
           "note":redact(options.get("note","")),"options":{"engine":"research","skill_version":VERSION,
               "skill_manifest":manifest(),"test_image":options.get("test_image"),"blind_benchmark":bool(options.get("blind_benchmark")),"parallel_calls":PARALLEL_START,"parallel_max":PARALLEL_MAX,"parallel_min":PARALLEL_MIN,"mapping":"ai-route-first-v1","depth_policy":depth_policy,"map_scope":map_scope,
               "map_only":bool(options.get("map_only")),**({"stage_budgets":budgets} if budgets else {}),**({"threat_includes":includes} if includes else {}),
               **({"max_calls":cap} if cap is not None else {}),
               **({"rules":rules} if rules is not None else {}),
               **({"batching":False} if options.get("batching") is False else {})},
           "profile":provider[0],"profile_label":provider[1],"mode":"detect","mode_label":"Security research",
           "cursor_model":primary,"deepdive_initial_model":primary,"deepdive_escalation_model":expert,
           "pilot":bool(options.get("pilot")),"stats":{},"artifacts":{}}
        directory=self.store.register(sid,repo)
        s.update(artifacts_dir=str(directory),storage_layout="repo-local-v1")
        self.store.save_session(s);self.log(sid,"Assessment created; source-only review, no live traffic")
        if s["profile"]!="cursor":
            for m in dict.fromkeys((primary,expert)):
                if not priced(m):self.log(sid,f"{m} has no price, so dollar stage budgets cannot stop it: add it to "
                                              "~/.config/comet2/prices.json or set a call limit")
        atomic(self.store.session_dir(sid)/"scope.json",s["scope"]|{"repo":repo,"session":sid})
        return s
    def log(self,sid,text):
        self.store.emit(sid,"log",{"line":redact(text),"ts":now()})
    def start(self,sid):
        with self.lock:
            if self.threads.get(sid) and self.threads[sid].is_alive():return
            stop=threading.Event();self.stops[sid]=stop;self.drains[sid]=threading.Event()
            t=threading.Thread(target=self.run,args=(sid,stop),daemon=True);self.threads[sid]=t;t.start()
    def pause(self,sid,force=False):
        worker=self.threads.get(sid)
        if not force and worker and worker.is_alive():
            self.drains.setdefault(sid,threading.Event()).set()
            self.store.patch(sid,status="pausing",error="Finishing in-flight requests; no new calls will be dispatched")
            return {"draining":True}
        if sid in self.stops:self.stops[sid].set()
        self.store.patch(sid,status="pausing")
        result=self.transport.cancel(sid)
        self.store.emit(sid,"cancellation",result)
        self.store.heartbeat(sid)
        worker=self.threads.get(sid)
        if worker is None or not worker.is_alive():self.store.patch(sid,status="paused")
        return result
    def retry_incomplete(self,sid):
        with self.lock:
            if self.threads.get(sid) and self.threads[sid].is_alive():raise ValueError("Pause before retrying")
            pending=[a for a in self.store.actions(sid) if a["state"] in ("sent","prepared")]
            if not pending:raise ValueError("No incomplete action to retry")
            latest={a["task"]:a for a in pending}
            # Explicit UI consent covers the outstanding batch, not just the last slot.
            # Do not advance any continuation if cancellation/reconciliation fails.
            for a in latest.values():
                remote=json.loads(a.get("remote") or "{}")
                if remote.get("run_id"):
                    cancel_remote=getattr(self.transport,"cancel_remote",None)
                    try:
                        if cancel_remote:cancel_remote(remote)
                        else:self.transport.client.get_run(remote["run_id"]).cancel()
                    except Exception as e:
                        # Already finished or cancelled runs refuse cancel(); anything else stops the retry.
                        if not re.search(r"(?i)finish|cancel|complete|not.?found|terminal",str(e)):raise
            retry_tasks=[]
            for t in self.store.tasks(sid):
                if t["id"] not in latest:continue
                d=t["data"];d["retry_generation"]=d.get("retry_generation",0)+1
                retry_tasks.append(t)
            self.store.retry_batch(sid,retry_tasks,pending)
            self.log(sid,"Explicit retry authorized for "+str(len(latest))+" incomplete tasks; prior actions and unknown usage retained")
    def resume(self,sid,retry_contract=False,budgets=None,max_calls=None):
        previous=self.store.session(sid)
        saved_profile=previous.get("profile") or "cursor"
        if not can_resume(self.transport,saved_profile):
            # Saved run identifiers and prices belong to the provider that created the scan.
            raise ValueError(f"This assessment was created with {previous.get('profile_label') or saved_profile}; "
                             "resume it with that provider (it is not configured on this server)")
        if previous["status"]=="contract_error" and not retry_contract:raise ValueError("Contract failure: review diagnostics before explicitly retrying blocked work")
        if max_calls is not None:
            if self.threads.get(sid) and self.threads[sid].is_alive():raise ValueError("Pause before changing the call limit")
            call_limit(max_calls)
        if budgets is not None:
            # A raised budget funds the work it deferred: those tasks return to pending below.
            options=previous.get("options",{});options["stage_budgets"]={**(options.get("stage_budgets") or {}),**normalize_budgets(budgets)}
            previous=self.store.patch(sid,options=options)
            self.log(sid,"Stage budgets: "+", ".join(f"{g} {'unlimited' if v is None else f'${v:.2f}'}" for g,v in stage_budgets(previous).items()))
        # Restore work deferred by older releases without modifying completed actions.
        for t in self.store.tasks(sid):
            # A closure review is recreated for the final research revision; never reopen a stale one.
            if t["stage"]=="closure":continue
            if t["state"]=="blocked" and (t["data"].get("consecutive_schema_errors",0)>=3 or (retry_contract and t["data"].get("contract_issue"))):
                d=t["data"];d["consecutive_schema_errors"]=0;d.pop("disposition",None);d.pop("reason",None)
                self.store.set_task(t["id"],"pending",d)
            if t["state"]=="blocked" and t["data"].get("transport_failures"):
                d=t["data"];d["transport_failures"]=0;d.pop("disposition",None);d.pop("reason",None)
                self.store.set_task(t["id"],"pending",d)
            if t["state"]=="budget_deferred":
                d=t["data"];d.pop("disposition",None);d.pop("reason",None)
                self.store.set_task(t["id"],"pending",d)
        if previous["status"] in ("completed","completed_with_warnings") and not any(t["state"]=="pending" for t in self.store.tasks(sid)):
            raise ValueError("Completed assessments need a new revision")
        if max_calls is not None:self.store.patch(sid,options={**previous["options"],"max_calls":max_calls})
        self.start(sid)
    def refresher(self,sid,dirty,finished,interval=30):
        """Progress/report refresh off the dispatch path (it used to block the scheduler for seconds per completion)."""
        while not finished.is_set():
            dirty.wait()
            if finished.is_set():return
            dirty.clear()
            try:self.update(sid,full=False)
            except Exception as e:self.log(sid,redact(f"Progress refresh skipped: {type(e).__name__}: {e}")[:300])
            finished.wait(interval)
    def heartbeat(self,sid,stop,finished):
        while not finished.wait(self.heartbeat_interval):
            self.store.heartbeat(sid)
            self.log(sid,"Checkpoint saved; "+str(self.store.usage(sid)))
    def citations(self,sources,items):
        sid=getattr(self,"_current_session",None)
        if not sid:return supplied_citations(sources,items,None)
        # Evidence only changes at commit; steps apply under step_lock, so one load per step is exact.
        cached=getattr(self,"_evidence_cache",None)
        if cached is None or cached[0]!=sid:
            cached=(sid,self.store.records("evidence",sid));self._evidence_cache=cached
        return supplied_citations(sources,items,cached[1]+getattr(self,"_current_packet",[]))
    def run(self,sid,stop):
        while not self.execution.acquire(timeout=.2):
            if stop.is_set():
                self.store.patch(sid,status="paused");return
        try:
            with worker_lock(self.store.root,stop):self._run(sid,stop)
        except Paused:self.store.patch(sid,status="paused")
        finally:self.execution.release()
    def apply_scope_rules(self,sid,source,scope="core"):
        """A scan inventoried under older scope rules: narrow its mapped set (vendored libraries, migrations, build
        tooling...) once. Files stay pinned and readable; pending work on them is set aside when mapping resumes."""
        if self.store.session(sid).get("scope_rules")==SCOPE_RULES:return {}
        moved=source.rescope();directory=self.store.session_dir(sid)
        if moved:atomic(directory/"inventory.json",source.index)
        # The scope figures are refreshed even when nothing moved now: an interrupted earlier attempt may already
        # have saved the narrowed inventory.
        # The walk's own statistics (audit) belong to the original inventory: keep them, update the scope figures.
        summary=source.scope_summary(scope)
        try:report=json.loads((directory/"inventory-scope.json").read_text())
        except (OSError,ValueError):report={}
        outside=summary["readable_not_mapped"]
        report.update({k:v for k,v in summary.items() if k!="audit"},map_scope=scope,
            readable_not_mapped={f:v["role"] for f,v in source.index.items() if v["role"] in outside},
            **({"rescoped":{"scope_rules":SCOPE_RULES,"files":{f:{"role":r,"reason":why} for f,(r,why) in moved.items()}}} if moved else {}))
        atomic(directory/"inventory-scope.json",report)
        self.store.patch(sid,inventory_scope={**(self.store.session(sid).get("inventory_scope") or {}),
            **{k:v for k,v in summary.items() if k!="audit"}})
        reasons=Counter(why for _,why in moved.values())
        if moved:self.log(sid,f"Scope rules updated: {len(moved)} files no longer mapped ("+", ".join(f"{n} {r}" for r,n in reasons.most_common())+")")
        self.store.patch(sid,scope_rules=SCOPE_RULES)
        return moved
    def _run(self,sid,stop):
        self.contract_errors.pop(sid,None)
        finished=threading.Event()
        pool=ThreadPoolExecutor(max_workers=PARALLEL_MAX+REPLAY_LANES,thread_name_prefix="comet-action")
        running={}
        last_execution=None
        dirty=threading.Event()
        checkpoint=threading.Thread(target=self.heartbeat,args=(sid,stop,finished),daemon=True)
        progress=threading.Thread(target=self.refresher,args=(sid,dirty,finished),daemon=True)
        checkpoint.start();progress.start()
        try:
            saved=self.store.session(sid).get("options",{})
            cap=call_limit(saved.get("max_calls"))
            if cap is not None:self._calls_used[sid]=self.store.usage(sid)["calls"]
            if saved.get("skill_version")!=VERSION or saved.get("skill_manifest")!=manifest():
                raise ReconciliationRequired("Skill contract changed; saved work retained. Create a new assessment")
            self.store.patch(sid,status="running",finished_at=None,error=None)
            exclusions=["BENCHMARK.md","ops/ground-truth.js","scripts/verify-catalog.js"] if saved.get("blind_benchmark") else []
            source=Sources(self.store.session(sid)["repo"],self.store.output_dir(sid,"source"),exclusions)
            indexfile=self.store.session_dir(sid)/"inventory.json"
            if indexfile.exists():
                source.load(json.loads(indexfile.read_text()))
                changed=source.changed(self.store.session_dir(sid)/"source-stamps.json")
                if changed:raise ReconciliationRequired(f"Source changed in {len(changed)} pinned files; create a new assessment")
                self.apply_scope_rules(sid,source,saved.get("map_scope","core"))
            else:
                source.inventory()
                scope=saved.get("map_scope","core")
                scope_summary=source.scope_summary(scope)
                counts=scope_summary["audit"]
                atomic(self.store.session_dir(sid)/"inventory-scope.json",source.inventory_report(scope,scope_summary))
                atomic(indexfile,source.index)
                self.store.patch(sid,inventory_count=len(source.index),source_digest=digest(source.index),inventory_scope=scope_summary,scope_rules=SCOPE_RULES)
                self.log(sid,f"Inventory: {counts['mapping_candidates']} mapping candidates, "
                    f"{counts['readable_outside_initial_scope']} readable outside initial scope, "
                    f"{counts['classified_excluded']} classified exclusions, {sum(counts['omitted'].values())} other omissions")
            current=self.store.session(sid)
            if saved.get("rules") and not current.get("arithmetic_review"):
                result=check_rules(saved["rules"],snapshot_reader(source))
                # Rules the static (Python-only) check could not settle are researched on their own code, any language.
                leads=research_boundaries(saved["rules"],result,source)
                if leads and not saved.get("map_only"):
                    with self.step_lock:self.spawn_investigations(sid,{"id":"rules","stage":"rules"},current,source,leads)
                self.store.patch(sid,arithmetic_review=result)
                self.log(sid,"Arithmetic rules: "+str(result["counts"])+(f"; {len(leads)} researched on their code" if leads else ""))
            atomic(self.store.session_dir(sid)/"scope.json",current["scope"]|{
                "repo":current["repo"],"session":sid,"source_digest":current.get("source_digest")})
            self.phase(sid,"inventory","done")
            mapper=self.mapper(sid,source)
            mapping_complete=bool((self.store.session(sid).get("mapping") or {}).get("complete"))
            # Work an older scan planned inside components the survey labelled out of scope is closed (kept, never
            # deleted); a task whose call is still in flight finishes normally.
            with self.step_lock:
                outstanding=self.store.actions(sid,uncommitted=True)
                busy={a["task"] for a in outstanding if a["state"] in ("prepared","sent","received")}
                recoverable={a["task"] for a in outstanding if a["state"] in ("sent","received")}
                del outstanding
                aside=mapper.set_aside(self.store.tasks(sid),busy)
            if aside:self.log(sid,"Scope: set aside pending work in out-of-scope components: "+", ".join(f"{n} {k}" for k,n in sorted(aside.items())))
            with self.step_lock:self.trim_corrections(sid,busy)
            # Outline triage needs every mapped file outlined: build them in the background while the survey runs.
            if not mapping_complete:source.prepare_outlines(mapper.mapped_files())
            # One ledger read for the whole check (it used to re-read and re-scan the ledger once per finished task).
            ledger=self.store.workflow(sid);validated_stages=set()
            for t in self.store.tasks(sid,shared=True):
                if t["state"]=="done" and t["stage"] not in validated_stages and not closure_gaps(t["stage"],effective_records(t,ledger),t["data"].get("plan")):
                    validated_stages.add(t["stage"])
            # Adaptive concurrency: interrupted runs (bridge stalls) halve it; clean completions raise it slowly.
            ceiling=max(PARALLEL_MIN,min(PARALLEL_MAX,int(saved.get("parallel_max",PARALLEL_MAX))))
            floor=max(1,min(ceiling,int(saved.get("parallel_min",PARALLEL_MIN))))
            limit=max(floor,min(ceiling,int(saved.get("parallel_calls",PARALLEL_START))));clean=0
            self.transport_events.pop(sid,None)
            while True:
                if stop.is_set():raise Paused()
                # A rejected answer only affects its own task (see contract_failure); it never stops the scan.
                draining=self.drains.get(sid,threading.Event()).is_set()
                with self.step_lock:
                    all_tasks=self.store.tasks(sid)
                    # The next mapping phase is planned as soon as the current one has finished.
                    changed=False if mapping_complete else mapper.advance(all_tasks)
                if changed:
                    mapping_complete=bool((self.store.session(sid).get("mapping") or {}).get("complete"))
                    dirty.set();continue
                done_ids={t["id"] for t in all_tasks if t["state"]=="done"}
                pending=[t for t in all_tasks if t["state"]=="pending" and t["id"] not in running]
                if draining and not running:raise Paused()
                busy_stages={t["stage"] for t in pending}|{t["stage"] for _,t in running.values()}
                if not draining and not busy_stages.intersection(RESEARCH_STAGES+MAPPING_STAGES):
                    # Leads research closed without a finding are audited together, up to AUDIT_BATCH per call.
                    waiting=[t for t in all_tasks if t["state"]=="done" and t["data"].get("audit")=="pending"]
                    if waiting:
                        with self.step_lock:self.queue_audits(sid,waiting)
                        dirty.set();continue
                if not pending and not running:
                    if saved.get("map_only"):break
                    # One composition review over the high and critical findings, when there are at least two.
                    live=[f for f in self.store.records("findings",sid) if f.get("status") not in ("refuted","dropped") and f.get("kind")!="chain"]
                    high=sorted({f["id"]:f for f in live if str(f.get("severity","")).lower() in ("high","critical")}.values(),
                        key=lambda f:(-(f.get("exploit_score") or 0),f["id"]))[:10]
                    if len(high)>=2:
                        tid=self.store.task(sid,"chain",{"name":"Composition review of high and critical findings","candidates":high,
                            "files":sorted({r["file"] for f in high for r in f.get("trace",[])}),"turn":0,"observations":[]},key=digest(sorted(f["id"] for f in high)))
                        if any(t["id"]==tid and t["state"]=="pending" for t in self.store.tasks(sid)):continue
                    revision=digest([(t["id"],t["state"]) for t in self.store.tasks(sid) if t["stage"]!="closure"]+
                        [(f["id"],f.get("status")) for f in self.store.records("findings",sid)])
                    closure_id=self.store.task(sid,"closure",{"name":"Final coverage and saturation review",
                        "files":list(source.index),"turn":0,"observations":[]},key=revision)
                    preflight=closure_preflight(self.store.session(sid),self.store.tasks(sid),self.store.records("findings",sid),
                        self.store.workflow(sid),self.store.test_plans(sid))
                    ct=self.store.get_task(sid,closure_id)
                    if ct["state"]=="pending" and (preflight["environment_only"] or preflight.get("host_open")):
                        cd=ct["data"];cd.update(result=preflight,disposition="unresolved",reason=preflight["reason"],host_preflight=True)
                        self.store.set_task(closure_id,"done",cd)
                        self.store.emit(sid,"closure_preflight",preflight)
                    for older in self.store.tasks(sid):
                        if older["stage"]=="closure" and older["id"]!=closure_id:
                            prior=older["data"];prior["disposition"]="superseded"
                            self.store.set_task(older["id"],older["state"],prior)
                    if any(t["id"]==closure_id and t["state"]=="pending" for t in self.store.tasks(sid)):continue
                    break
                busy={t["data"].get("thread",t["id"]) for _,t in running.values()}
                stage_busy={t["stage"] for _,t in running.values()}
                # Highest potential impact first (rung from triage or mapping), then pipeline order and priority.
                pending.sort(key=urgency)
                research_open=any(t["stage"]!="closure" for t in pending)or any(t["stage"]!="closure" for _,t in running.values())
                # Investigations wait for mapping, so every entrypoint reaching a sink site joins ONE investigation.
                mapping_busy=bool(busy_stages.intersection(MAPPING_STAGES))
                hold=set()
                if not draining:
                    with self.step_lock:
                        # New leads are screened in batches first; then every research stage is funded by impact within its budget.
                        changed=False if mapping_busy else self.plan_screens(sid,all_tasks,done_ids)
                        # Leads sharing code are batched into one call each (investigation, then the merged deep pass).
                        gather=set()
                        if not changed:changed,gather=self.plan_batches(sid,all_tasks,done_ids,running,mapping_busy)
                        if not changed:hold,changed=self.budget_gate(sid,all_tasks,pending,running,done_ids,mapping_busy)
                        hold=hold|gather
                    if changed:dirty.set();continue
                # Model calls and local replays have separate lanes: a backlog of replays never holds back paid calls.
                replays=sum(1 for _,t in running.values() if t["data"].get("batch_answer"))
                calls=len(running)-replays
                capped=cap is not None and self._calls_used[sid]>=cap
                for task in ([] if draining else pending):
                    thread=task["data"].get("thread",task["id"])
                    # Applying a lead's part of a batched answer is local work (no model call): it does not take a call slot.
                    free=bool(task["data"].get("batch_answer"))
                    if capped and not free and task["id"] not in recoverable:continue
                    if (replays>=REPLAY_LANES) if free else (calls>=limit):continue
                    if task["stage"] in ("screen","cluster","investigate") and mapping_busy:continue
                    if task["id"] in hold:continue
                    # Final closure only reviews finished research (e.g. a reopened older closure waits).
                    if task["stage"]=="closure" and research_open:continue
                    if thread in busy or not set(task["data"].get("depends_on",[])).issubset(done_ids):continue
                    if task["stage"] not in validated_stages and task["stage"] in stage_busy:continue
                    recoverable.discard(task["id"])
                    running[task["id"]]=(pool.submit(self.step,sid,task,source,stop),task);busy.add(thread)
                    if free:replays+=1
                    else:calls+=1
                    stage_busy.add(task["stage"])
                if running:
                    counts=dict(Counter(t["stage"] for _,t in running.values()))
                    stage=min(counts,key=lambda name:STAGE_ORDER[name])
                    execution={"parallel_limit":limit,"active_tasks":len(running),"model_tasks":calls,"replays":replays,"by_stage":counts,"stage":stage,"draining":draining}
                    if execution!=last_execution:
                        self.phase(sid,stage,"active")
                        self.store.patch(sid,execution=execution);last_execution=execution
                    # Nothing can become dispatchable until a running step finishes (or a stop/drain arrives),
                    # so block here instead of re-reading every task several times a second.
                    completed=set()
                    while not completed and not stop.is_set() and self.drains.get(sid,threading.Event()).is_set()==draining:
                        completed,_=wait([f for f,_ in running.values()],timeout=1.0,return_when=FIRST_COMPLETED)
                    for tid,(future,task) in list(running.items()):
                        if future not in completed:continue
                        del running[tid]
                        future.result()
                        latest=self.store.get_task(sid,tid)
                        # A stage's protocol is proven by its first accepted answer, not only its first finished task.
                        if latest["data"].get("protocol_validated") or latest["data"].get("accepted_turns"):validated_stages.add(task["stage"])
                    with self.lock:events=self.transport_events.pop(sid,[])
                    for ok in events:
                        if not ok:
                            new=max(floor,limit//2);clean=0
                            if new!=limit:self.log(sid,f"Model run interrupted in transit; concurrency {limit} -> {new}")
                            limit=new
                        else:
                            clean+=1
                            if clean>=PARALLEL_RAISE_AFTER and limit<ceiling:limit+=1;clean=0
                    if completed:dirty.set()
                elif pending and capped:
                    message=f"Call limit reached ({cap}). Raise the total limit to continue. Pending work is saved."
                    self.store.patch(sid,status="paused",error=message)
                    self.log(sid,message)
                    return
                elif pending:raise ReconciliationRequired("Pending task prerequisites are incomplete; no speculative calls dispatched")
            self.phase(sid,"report","done")
            incomplete=[t for t in self.store.tasks(sid,shared=True) if t["state"]!="done" or t["data"].get("disposition")=="unresolved"]
            self.store.patch(sid,status="completed_with_warnings" if incomplete else "completed",
                             finished_at=now(),duration_sec=self.duration(sid))
            self.summarize(sid)
        except Paused:
            self.store.patch(sid,status="paused",error="Paused; completed actions preserved")
        except QuotaStop:
            stop.set();self.transport.cancel(sid)
            self.store.patch(sid,status="quota_paused",error=account_label(self.transport,self.store.session(sid))+" account usage limit; new dispatch stopped")
        except ReconciliationRequired as e:
            self.store.patch(sid,status="reconciliation_required",error=str(e))
        except ContractError as e:
            self.store.patch(sid,status="contract_error",error=str(e))
        except Exception as e:
            self.store.patch(sid,status="failed",error=redact(f"{type(e).__name__}: {e}")[:600])
            self.log(sid,redact(f"Stopped: {type(e).__name__}: {e}"))
        finally:
            # Never leave a dispatched action unobserved when pausing/erroring the scheduler.
            if running:
                stop.set();self.transport.cancel(sid)
            pool.shutdown(wait=True,cancel_futures=True)
            self._calls_used.pop(sid,None)
            # Finish any periodic writes before publishing the final report and checkpoint.
            # Otherwise a stale progress snapshot can overwrite them or race os.replace on Windows.
            finished.set();dirty.set()
            progress.join();checkpoint.join()
            self.store.patch(sid,execution={"parallel_limit":locals().get("limit",PARALLEL_START),"active_tasks":0})
            self.update(sid);self.store.heartbeat(sid)
            self.log(sid,"Session state: "+self.store.session(sid)["status"])
    def summarize(self,sid):
        """Say plainly what the scan produced and what it could not finish."""
        findings=[f for f in self.store.records("findings",sid) if f.get("status") not in ("dropped",)]
        session=self.store.session(sid)
        open_=[f for f in findings if not policy.report_gate(f,session.get("threat_profile"))]
        severity=Counter(f.get("severity","unknown") for f in open_)
        order=["critical","high","medium","low","unknown"]
        sev=", ".join(f"{severity[k]} {k}" for k in order if severity.get(k))
        proven=Counter(f.get("status") for f in open_ if verified(session,f))
        self.log(sid,f"Result: {len(open_)} findings ({sev or 'none'}); {sum(proven.values())} reportable "
            f"({proven.get('source_proven',0)} source-proven exploit paths, {proven.get('reproduced',0)} differential tests)")
        tasks=self.store.tasks(sid)
        runs={}
        self.store.usage(sid,runs)
        budget=budget_summary(session,tasks,self.store.task_costs(sid),runs)
        if budget["screen_calls"] or any(budget["spent_usd"].values()):
            spend=", ".join(f"{g} ${v:.2f}" + (f" of ${budget['budgets_usd'][g]:.2f}" if budget["budgets_usd"].get(g) is not None else "")
                for g,v in budget["spent_usd"].items())
            screened=budget["screened_leads"]
            self.log(sid,f"Research budget: {spend}. Screening: {screened.get('refuted',0)} refuted, {screened.get('no_impact',0)} no impact, "
                f"{screened.get('investigate',0)+screened.get('unscreened',0)} investigated in full"
                +(f"; deferred {sum(budget['deferred'].values())}" if budget["deferred"] else "")
                +(f"; downgraded to focused {sum(budget['downgraded_to_focused'].values())}" if budget["downgraded_to_focused"] else "")
                +(f"; skipped {sum(budget['skipped'].values())}" if budget["skipped"] else ""))
        batching=budget["batching"]
        if batching["batches"]:
            self.log(sid,"Batched research: "+"; ".join(f"{k} {v['calls']} calls for {v['leads']} leads ({v['leads_per_call']} per call)"
                for k,v in sorted(batching["batches"].items()))+(f"; deep-pass tiers {batching['deep_tiers']}" if batching["deep_tiers"] else "")
                +(f"; {batching['medium_demoted']} medium leads demoted to audit to stay near the target" if batching["medium_demoted"] else ""))
        for f in sorted(open_,key=lambda f:report_order(session,f))[:25]:
            self.log(sid,f"  [{f.get('severity','unknown')}/{f.get('status','candidate')}/score {f.get('exploit_score','-')}] {f.get('title','')} — {f.get('file','')}:{f.get('line_start','')}")
        for t in tasks:
            if t["state"]=="blocked":
                self.log(sid,f"Unfinished {t['stage']}: {t['data'].get('name','task')} — {str(t['data'].get('reason',''))[:240]}")
    def duration(self,sid):
        from datetime import datetime
        return max(0,(datetime.fromisoformat(now())-datetime.fromisoformat(self.store.session(sid)["started_at"])).total_seconds())
    def phase(self,sid,stage,state):
        s=self.store.session(sid);stages=s["stages"]
        stages.setdefault(stage,{"id":stage,"label":stage,"state":"pending"})
        stages[stage]["state"]=state
        stages[stage].setdefault("started_at",now())
        self.store.patch(sid,phase=stage,stages=stages)
    def update(self,sid,full=True):
        result=render(self.store,sid,full=full)
        findings=result["findings"]
        session=self.store.session(sid);stages=session["stages"]
        all_tasks=self.store.tasks(sid,shared=True);all_workflow=self.store.workflow(sid)
        for phase in PHASES:
            if phase["id"] in ("inventory","report"):continue
            stages.setdefault(phase["id"],{"id":phase["id"],"label":phase["label"],"state":"pending"})
            tasks=[t for t in all_tasks if t["stage"]==phase["id"]]
            done=sum(t["state"]=="done" and t["data"].get("disposition")!="unresolved" for t in tasks)
            pending=sum(t["state"]=="pending" for t in tasks)
            stages[phase["id"]].update(total=len(tasks),completed=done,blocked=len(tasks)-done-pending,
                detail=f"{done}/{len(tasks)} completed; {len(tasks)-done-pending} unresolved/deferred")
            stage_records=[r for r in all_workflow if r["stage"]==phase["id"]]
            stages[phase["id"]]["workflow_records"]=len(stage_records)
            if tasks and not pending:stages[phase["id"]]["state"]="done" if done==len(tasks) else "warning"
            elif pending:stages[phase["id"]]["state"]="active" if session.get("execution",{}).get("by_stage",{}).get(phase["id"]) else "pending"
        # Pipeline order, also for phases added after this assessment was created (e.g. lead screening).
        order=[p["id"] for p in PHASES]
        stages=dict(sorted(stages.items(),key=lambda kv:order.index(kv[0]) if kv[0] in order else len(order)))
        self.store.patch(sid,stages=stages)
        self.store.patch(sid,stats={"findings":len(findings),"findings_provisional":True,
          "severity":dict(Counter(f.get("severity","unknown") for f in findings)),
          "usage":result["coverage"]["usage"],"tasks":len(all_tasks)},
          artifacts={k:{"available":True} for k in ["report","sarif","findings","coverage","manifest","workflow","tests","efficiency"]})
    def mapper(self,sid,source):
        m=self.mappers.get(sid)
        if m is None or m.source is not source:
            m=Mapper(self.store,sid,source,self.store.session(sid).get("options",{}),lambda text:self.log(sid,text))
            self.mappers[sid]=m
        return m
    @staticmethod
    def _mapping_size(d):
        return sum(len(d.get(k,[])) for k in ("boundary_refs","reviews","controls_found","reached_sinks","new_entrypoints",
            "reviewed_files","sink_verdicts","file_verdicts","challenge_verdicts","unrooted_sinks"))
    def check_lookup(self,obj,source,notes):
        """Validate (and normalise in place) one read-only lookup; raises ValueError with what to fix."""
        if not isinstance(obj,dict) or obj.get("action") not in LOOKUP_ACTIONS:
            raise ValueError("a lookup must be one of "+"|".join(LOOKUP_ACTIONS))
        kind=obj["action"]
        if kind=="read":
            if isinstance(obj.get("file"),str):obj["file"]=norm_path(obj["file"])
            if obj.get("file") not in source.index:raise ValueError("Unknown file "+repr(obj.get("file"))[:200]+" (not in the pinned inventory); candidates: "+str(self.suggest(source,obj.get("file"))))
            for k in ("start","end"):
                if obj.get(k) is not None and not isinstance(obj[k],int):raise ValueError("Line must be an integer")
        if kind=="read_batch":
            reads=obj.get("reads")
            if not isinstance(reads,list) or not 1<=len(reads)<=MAX_BATCH_READS:raise ValueError("Batch needs 1..6 independent reads")
            reads=[{**r,"file":norm_path(r["file"])} if isinstance(r,dict) and isinstance(r.get("file"),str) else r for r in reads]
            valid=[r for r in reads if isinstance(r,dict) and r.get("file") in source.index and
                all(r.get(k) is None or type(r.get(k)) is int for k in ("start","end"))]
            skipped=[{"read":r,"reason":"unknown file, not in pinned inventory; candidates: "+str(self.suggest(source,r.get("file")))
                if isinstance(r,dict) and r.get("file") not in source.index else "start/end must be integers"} for r in reads if r not in valid]
            if not valid:raise ValueError("Invalid batch source window: "+json.dumps(skipped)[:1500])
            if skipped:notes.append({"skipped_reads":skipped})
            obj["reads"]=[{"file":r["file"],"start":r.get("start") or 1,"end":r.get("end")} for r in valid]
        if kind=="outline":
            names=obj.get("files")
            if not isinstance(names,list) or not 1<=len(names)<=12 or any(not isinstance(x,str) for x in names):
                raise ValueError("outline needs files: a list of 1..12 inventory paths")
            wanted=[norm_path(x) for x in names]
            unknown=[x for x in wanted if x not in source.index]
            if unknown:notes.append({"unknown_outline_files":[{"file":x[:200],"candidates":self.suggest(source,x)} for x in unknown]})
            obj["files"]=[x for x in wanted if x in source.index]
            if not obj["files"]:raise ValueError("outline: none of these files is in the pinned inventory; candidates: "+str([self.suggest(source,x) for x in unknown][:4]))
        if kind=="search":
            if not isinstance(obj.get("pattern"),str) or not obj["pattern"] or len(obj["pattern"])>200:raise ValueError("Invalid search: pattern must be 1..200 characters")
            if obj.get("regex"):compile_safe(obj["pattern"])
            if obj.get("files"):
                if not isinstance(obj["files"],list) or len(obj["files"])>64 or any(not isinstance(x,str) for x in obj["files"]):raise ValueError("Invalid search scope")
                patterns=[x.replace("\\","/") for x in obj["files"]]
                obj["files"]=[f for f in source.index if any(f==p or f.startswith(p.rstrip("/")+"/") or fnmatch.fnmatchcase(f,p) or (p.startswith("**/") and fnmatch.fnmatchcase(f,p[3:])) for p in patterns)]
                obj["empty_search_scope"]=not obj["files"]
        if kind=="recall" and (type(obj.get("offset",0)) is not int or not isinstance(obj.get("query",""),str)):
            raise ValueError("Recall needs integer offset and literal query")
    def run_lookup(self,sid,obj,source,d,shared):
        """Run one validated read-only lookup; its result joins the task observations. Returns citable evidence."""
        act=obj.get("action");ev=[]
        if act=="read":
            excerpt=source.read(obj["file"],obj.get("start",1),obj.get("end"))
            excerpt.update(id=digest([sid,"read",excerpt]),session=sid,kind="source")
            ev.append(excerpt);d.setdefault("observations",[]).append(excerpt)
        elif act=="read_batch":
            batch=source.read_batch(obj["reads"])
            for excerpt in batch["excerpts"]:
                excerpt.update(id=digest([sid,"read",excerpt]),session=sid,kind="source")
                ev.append(excerpt)
            d.setdefault("observations",[]).append(batch)
        elif act=="outline":
            outlines=[];chars=0
            for f in obj["files"]:
                o=source.outline(f)
                if outlines and chars+len(o["outline"])>40000:
                    outlines.append({"file":f,"deferred":"outline budget for one action reached; request it again"});continue
                outlines.append(o);chars+=len(o["outline"])
            d.setdefault("observations",[]).append({"outlines":outlines,"question":str(obj.get("question",""))[:300]})
        elif act=="search":
            found={"matches":[],"truncated":False,"scope_matched":False,"notice":"No pinned inventory paths matched; this is not proof the pattern is absent"} if obj.get("empty_search_scope") else source.search(str(obj["pattern"]),obj.get("files") or None,regex=bool(obj.get("regex")))
            d.setdefault("observations",[]).append(found)
            # Matched lines were supplied verbatim, so they are citable; they never count as mapping coverage.
            for m in found.get("matches",[]):
                item={"file":m["file"],"start":m["line"],"end":m["line"],"sha256":source.index[m["file"]]["sha256"],
                    "text":f"{m['line']}: {m['text']}","session":sid,"kind":"search"}
                item["id"]=digest([sid,"search",item["file"],item["start"],item["sha256"]]);ev.append(item)
        elif act=="recall":
            # Every word of the query must appear (any order): "vendor gateway" finds src/gateway/vendor/...
            words=str(obj.get("query","")).lower().split()
            hit=lambda text:all(w in text for w in words)
            if obj.get("kind")=="inventory":rows=[{"file":f,**source.index[f]} for f in source.index if hit(f.lower())]
            elif obj.get("kind")=="finding":rows=[f for f in self.store.records("findings",sid) if hit(json.dumps(f).lower())]
            else:
                from .skills import compact_record
                rows=[compact_record(r) for r in shared if (not obj.get("kind") or r["kind"]==obj["kind"]) and hit(json.dumps(r).lower())]
            offset=max(0,int(obj.get("offset",0)));page=RECALL_INVENTORY_PAGE if obj.get("kind")=="inventory" else 20
            d.setdefault("observations",[]).append({"ledger":rows[offset:offset+page],"total":len(rows),"offset":offset})
        return ev
    def apply_mapping(self,sid,task,d,obj,source):
        """Validate a mapping answer and merge everything valid into the task. Never discards valid parts."""
        stage=task["stage"];mapper=self.mapper(sid,source)
        cite=lambda refs:self.citations(source,refs if isinstance(refs,list) else [])
        notes=[];boundaries=[];outstanding=[];accepted=0
        if stage=="survey":
            result,problems,notes,scan=check_survey(obj,source,mapper.files)
            mapper.save_hits(result,scan)
            if problems:
                # A usable draft (components and patterns) is progress: one corrective turn, then it is accepted.
                d["survey_draft"]=result;accepted=int(bool(result["components"] and result["conventions"]))
            else:
                d["survey"]=result;d.pop("survey_draft",None);accepted=1
            if result.get("components"):
                s=self.store.session(sid)
                profile=policy.build_profile(result,s.get("options"),policy.load_learning(self.store.root))
                self.store.patch(sid,threat_profile=profile)
                if not problems:
                    types=", ".join(f"{p} ({policy.TYPES[p]['label']})" for p in sorted(profile["types"]) if p in policy.TYPES)
                    self.log(sid,f"Threat policy: {types}; in-scope attackers for {profile['main_type']}: "
                        +", ".join(profile["types"][profile["main_type"]]["starts"])
                        +(f"; opt-ins: {', '.join(profile['includes'])}" if profile["includes"] else "")
                        +(f"; learned: {profile['learned']}" if profile["learned"] else "")
                        +f"; {len(profile['trust_anchors'])} trust anchors")
                    boundaries=policy.anchor_boundaries(profile,source)
        elif stage=="outline":
            got,problems,outstanding=check_triage(d,obj,source)
            d.setdefault("dispositions",{}).update(got);accepted=len(got)
        else:
            before=self._mapping_size(d)
            if stage=="trace":update,boundaries,problems,outstanding=check_trace(d,obj,source,cite,EXPOSURE)
            elif stage=="sweep":update,boundaries,problems,outstanding=check_sweep(d,obj,source,cite,EXPOSURE,mapper.traced_files(self.store.tasks(sid)))
            else:update,boundaries,problems,outstanding=check_coverage(d,obj,source,cite,EXPOSURE)
            d.update(update);accepted=self._mapping_size(d)-before
        if boundaries:
            d.setdefault("boundaries",[]).extend({k:b.get(k) for k in ("name","actor","boundary","files","entrypoints","sink",
                "impact_rung","exposure","question","attacker_start","outcome","cvss") if b.get(k) is not None} for b in boundaries)
        return {"boundaries":boundaries,"problems":problems,"outstanding":outstanding,"accepted":accepted,"notes":notes}
    def lead_site(self,source,b,cited):
        """Where a lead's harm happens: its sink, else its last hop, else its last cited line; keyed by enclosing unit."""
        refs=[parse_ref(b.get("sink").split(" ",1)[0]) if isinstance(b.get("sink"),str) else None]
        hops=[h for h in b.get("hops") or [] if isinstance(h,dict)]
        refs+=[{"file":hops[-1].get("file"),"start":hops[-1].get("start")}] if hops else []
        refs+=[cited[-1]] if cited else []
        for ref in refs:
            if not ref or ref.get("file") not in source.index:continue
            try:line=int(ref.get("start"))
            except (TypeError,ValueError):continue
            if 1<=line<=max(1,source.line_count(ref["file"])):return source.site(ref["file"],line)
        return None
    def spawn_investigations(self,sid,task,s,source,boundaries,wait=False):
        """One investigation per sink site (file + enclosing handler), whatever the boundary's wording.

        Every entrypoint that reaches the site joins it as a pair needing its own verdict; more than PAIRS_PER_THREAD
        open a sibling investigation of the same site. Pairs arriving after an investigation started get their own."""
        if s["options"].get("map_only"):return
        tasks={t["id"]:t for t in self.store.tasks(sid)}
        mapper=self.mapper(sid,source)
        profile=self.store.session(sid).get("threat_profile");excluded=[];stats={}
        def cited(ref):
            r=parse_ref(str(ref).split(" ",1)[0])
            try:return bool(r) and r.get("file") in source.index and 1<=int(r.get("start") or 0)<=source.line_count(r["file"])
            except (TypeError,ValueError):return False
        for b in boundaries:
            files=[f for f in b.get("files",[]) if f in source.index]
            if not files:continue
            bc=self.citations(source,b.get("evidence",[]))
            if not bc:continue
            site=self.lead_site(source,b,bc) or digest([sorted(files),b.get("name"),b.get("question")])
            # A flow lying wholly inside components the survey set aside (vendored, offline client/tool code) opens no investigation.
            if not mapper.in_scope(files+[site.rsplit(":",1)[0] if ":" in site else None]):continue
            rung=b.get("impact_rung") if type(b.get("impact_rung")) is int and 0<=b["impact_rung"]<=7 else None
            exposure=b.get("exposure") if b.get("exposure") in EXPOSURE else None
            ok,why,start,risk=policy.judge(b,profile,cited)
            if profile:
                row=stats.setdefault(policy.rules_for(profile,files)["type"],{})
                row["judged"]=row.get("judged",0)+1
                if not ok:row["excluded"]=row.get("excluded",0)+1
                if ok and why==policy.UNVERIFIED:row["kept_unverified"]=row.get("kept_unverified",0)+1
                if not ok and policy.near_bar(b):row["near_bar"]=row.get("near_bar",0)+1
            if not ok:
                excluded.append({"key":digest([site,b.get("name"),b.get("question")]),"name":b.get("name"),"files":files,
                    "entrypoints":b.get("entrypoints") or [],"attacker_start":start,"exposure":exposure,"preconditions":b.get("preconditions"),
                    "outcome":b.get("outcome"),"cvss":b.get("cvss"),"impact_rung":rung,"reason":why,"trust_anchor":b.get("trust_anchor"),
                    "source_task":task["id"],"at":now(),"near_bar":policy.near_bar(b),"restricted_by":b.get("restricted_by"),"boundary":{k:v for k,v in b.items() if k!="sink_point"}})
                continue
            if b.get("control_gap"):
                # Leads sharing one missing check are one root cause: key them by where the check belongs.
                gap=parse_ref(str(b["control_gap"]).split(" ",1)[0])
                if gap and gap.get("file") in source.index:
                    try:site="gap:"+source.site(gap["file"],max(1,min(int(gap.get("start") or 1),source.line_count(gap["file"]))))
                    except (TypeError,ValueError):pass
            if risk is not None and rung is not None and risk!=rung:b={**b,"mapping_impact_rung":rung};rung=risk
            entries=list(dict.fromkeys(e for e in list(b.get("entrypoints") or [])+[b.get("entrypoint")] if isinstance(e,str) and e.strip()))
            pairs=[{"entrypoint":e,"sink":b.get("sink"),"actor":b.get("actor"),"exposure":exposure,"impact_rung":rung,
                "question":b.get("question")} for e in entries] or [{"entrypoint":None,"sink":b.get("sink"),"actor":b.get("actor"),
                "exposure":exposure,"impact_rung":rung,"question":b.get("question")}]
            question={"actor":b.get("actor"),"question":b.get("question")}
            if b.get("rule"):site=f"rule:{b['rule']}:{site}"
            for n in range(64):
                if not pairs:break
                key=digest(["site",site,n]);tid=digest([sid,"investigate",key])
                existing=tasks.get(tid)
                if existing is None:
                    take,pairs=pairs[:PAIRS_PER_THREAD],pairs[PAIRS_PER_THREAD:]
                    plan={"policy":s["options"].get("depth_policy","adaptive"),"impact_rung":rung,"mapping_rung":rung,"attacker":exposure,
                        **({"attacker_start":start} if start else {})}
                    data={k:v for k,v in b.items() if k not in ("sink_point","entrypoints","entrypoint","evidence")}
                    if rung is not None:data["impact_rung"]=rung
                    data.update(files=files,turn=0,observations=[],priority=boundary_priority(b),depends_on=[task["id"]] if wait else [],
                        evidence=bc,questions=[question],plan=plan,site=site,pairs=take,
                        entrypoint=take[0]["entrypoint"],entrypoints=[p["entrypoint"] for p in take if p["entrypoint"]])
                    self.store.task(sid,"investigate",data,key=key)
                    tasks[tid]={"id":tid,"stage":"investigate","state":"pending","data":data}
                    continue
                ed=existing["data"]
                known={p.get("entrypoint") for p in ed.get("pairs") or []}
                pairs=[p for p in pairs if p["entrypoint"] not in known]
                # Merging changes what the investigator is asked: only before its first call.
                started=existing["state"]!="pending" or ed.get("turn",0) or self.store.actions(sid,tid)
                if not pairs:
                    # Same entrypoints, another question about them: the one investigation answers both.
                    if not started and question not in ed.get("questions",[]):
                        ed.setdefault("questions",[]).append(question);self.store.set_task(tid,existing["state"],ed)
                    break
                room=0 if started else PAIRS_PER_THREAD-len(ed.get("pairs") or [])
                if room<=0:continue
                take,pairs=pairs[:room],pairs[room:]
                ed["pairs"]=list(ed.get("pairs") or [])+take
                ed["entrypoints"]=list(dict.fromkeys(list(ed.get("entrypoints") or [])+[p["entrypoint"] for p in take if p["entrypoint"]]))
                ed["files"]=list(dict.fromkeys(list(ed.get("files") or [])+files))
                ed["evidence"]=ed.get("evidence",[])+[c for c in bc if c not in ed.get("evidence",[])]
                ed["hops"]=list(ed.get("hops") or [])+[h for h in b.get("hops") or [] if h not in (ed.get("hops") or [])]
                if question not in ed.get("questions",[]):ed.setdefault("questions",[]).append(question)
                if rung is not None and (type(ed.get("impact_rung")) is not int or rung>ed["impact_rung"]):
                    ed["impact_rung"]=rung;ed["plan"]={**(ed.get("plan") or {}),"impact_rung":rung,"mapping_rung":rung}
                if exposure and (ed.get("exposure") not in EXPOSURE or EXPOSURE.index(exposure)<EXPOSURE.index(ed["exposure"])):
                    ed["exposure"]=exposure;ed["plan"]={**(ed.get("plan") or {}),"attacker":exposure}
                ed["priority"]=min(ed.get("priority",5),boundary_priority(b))
                self.store.set_task(tid,existing["state"],ed)
        added=policy.record(self.store.session_dir(sid),excluded,stats)
        if added:
            self.log(sid,f"{task['stage']}: {added} traced flow(s) out of policy, not researched ("
                +"; ".join(sorted({x['reason'] for x in excluded})[:3])+")")
    def reopen_anchor(self,sid,task,s,source,anchor):
        """A trust anchor an in-scope attacker can reach: the flows that relied on it are researched after all."""
        items=policy.take_anchor(self.store.session_dir(sid),anchor)
        if not items:return
        self.spawn_investigations(sid,task,s,source,[{**x["boundary"],"policy_override":True} for x in items if x.get("boundary")])
        self.log(sid,f"Trust anchor '{anchor}' is reachable by an in-scope attacker: {len(items)} dependent flow(s) reopened for research")
    def step(self,sid,task,source,stop):
        # Prepare and apply actions serially; only independent remote inference overlaps.
        with self.step_lock:
            return self._step(sid,task,source,stop)
    def contract_failure(self,sid,task,d,action,reason,*,evidence=(),workflow=(),findings=(),feedback=None):
        """Save everything valid, then return the exact rejection to the model on the task's next turn.

        Only this task is affected. After CONTRACT_FEEDBACK_LIMIT consecutive unapplied answers the task
        is set aside as unresolved (resumable); the rest of the assessment keeps running."""
        count=d.get("consecutive_schema_errors",0)+1
        d.update(turn=d.get("turn",0)+1,contract_issue=True,consecutive_schema_errors=count)
        kinds=set(REQUIRED_DATA)&({str(r.get("kind")) for r in (feedback or {}).get("rejected_records",[])}|
            {s.split(":",1)[0] for s in closure_gaps(task["stage"],[],d.get("plan"))})
        note={"host_feedback":"Previous response was not accepted: "+reason[:3000],"contract_error":reason[:3000],
            "attempt":count,"attempts_remaining":max(0,CONTRACT_FEEDBACK_LIMIT-count),
            "required_data_fields":{k:REQUIRED_DATA[k] for k in sorted(kinds)},
            "accepted_records_saved":len(workflow),**(feedback or {})}
        d.setdefault("observations",[]).append(note)
        d["observations"]=d["observations"][-6:]
        exhausted=count>=CONTRACT_FEEDBACK_LIMIT
        if exhausted:d.update(disposition="unresolved",reason=f"Answer contract not met after {count} corrective turns: "+reason[:600])
        else:
            d.pop("disposition",None);d["reason"]=reason[:600]
        self.store.commit(action["id"],task["id"],d,task_state="blocked" if exhausted else "pending",evidence=evidence,workflow=workflow,findings=findings)
        self.store.emit(sid,"schema_error",{"task":task["id"],"action":action["id"],"stage":task["stage"],"reason":reason,"attempt":count,"exhausted":exhausted})
        name=d.get("name","task")
        if exhausted:self.log(sid,f"{task['stage']}: {name} set aside after {count} unaccepted answers ({reason[:200]}); saved leads kept; Resume retries it")
        else:self.log(sid,f"{task['stage']}: {name} answer not accepted ({reason[:200]}); exact feedback returned to the model ({count}/{CONTRACT_FEEDBACK_LIMIT})")

    @staticmethod
    def suggest(source,name):
        name=norm_path(name)
        base=name.rsplit("/",1)[-1]
        hits=[f for f in source.index if f==name or f.endswith("/"+base) or (base and base in f)]
        return hits[:3]

    def prepare_record(self,sid,task,source,session,shared,records,workflow,record,action,index,notes=None):
        r=normalize_record(record);stage=task["stage"];d=task["data"];thread=d.get("thread",task["id"])
        if isinstance(r,dict) and d.get("correction_generation") and isinstance(r.get("data",{}),dict) and not r.get("data",{}).get("supersedes"):
            prior=next((x for x in reversed(active_records(shared)) if x.get("thread")==thread and x.get("stage")==stage and x["kind"]==r.get("kind") and x["key"]==str(r.get("key"))),None)
            if prior:r={**r,"data":r.get("data",{})|{"supersedes":prior["id"]}}
        rc=self.citations(source,r.get("evidence",[])) if isinstance(r,dict) else []
        if (isinstance(r,dict) and r.get("kind") in COVERAGE_KINDS and not rc and isinstance(r.get("data",{}),dict)
                and r.get("data",{}).get("status")!="gap" and str(r.get("data",{}).get("status","")).upper()!="CONFIRMED"):
            # A coverage note without host-supplied citations is, by definition, a gap. Conservative: never a claim.
            r={**r,"data":{**r.get("data",{}),"status":"gap","model_status":r.get("data",{}).get("status"),"citations_rejected":bool(r.get("evidence"))}}
            if notes is not None:notes.append(f"{r['kind']}:{r.get('key')} cited no host-supplied source; saved as status=gap")
        validate_record(r,rc,self.store.tests(sid))
        if r["kind"]=="EXPLOIT":r=self.exploit_proof(sid,source,r)
        if r["kind"]=="TH":
            # Anti-padding: a lens must be a distinct attack, not a reworded copy of another lens in this thread.
            mine=" ".join(str(r["data"].get("hypothesis","")).casefold().split())
            twin=next((x for x in active_records(shared+workflow) if x["kind"]=="TH" and x.get("thread")==thread
                and x["key"]!=str(r["key"]) and " ".join(str(x["data"].get("hypothesis","")).casefold().split())==mine),None)
            if twin:raise ValueError(f"Lens TH:{r['key']} repeats the hypothesis of TH:{twin['key']}; choose a distinct, target-specific attack")
        if any(x["id"]==r.get("data",{}).get("supersedes") and x.get("data",{}).get("host_invalidation") for x in shared):raise ValueError("Only the host may resolve audit invalidation markers")
        if r.get("data",{}).get("supersedes") and not any(x["id"]==r["data"]["supersedes"] and x["kind"]==r["kind"] and x["key"]==str(r["key"]) for x in shared+workflow):raise ValueError("supersedes must identify the same existing record slot")
        previous=next((x for x in reversed(records+workflow) if x["kind"]==r["kind"] and x["key"]==str(r["key"])),None)
        if previous and r.get("data",{}).get("supersedes")!=previous["id"]:
            if previous["summary"]==r["summary"] and previous["data"]==r.get("data",{}) and previous.get("evidence")==rc:return None
            if previous.get("task")==task["id"] and not r.get("data",{}).get("supersedes"):
                # The same task refining its own slot: link the revision; the prior record stays in history.
                r={**r,"data":{**r.get("data",{}),"supersedes":previous["id"]}}
            else:raise ValueError(f"Changed slot {r['kind']}:{r['key']} needs data.supersedes=\"{previous['id']}\"; prior proof retained")
        if r["kind"]=="CHECK" and not any(x["kind"]=="LAB" for x in records+workflow):raise ValueError("Save lab prediction before checks")
        outstanding=[x["key"] for x in records+workflow if x["kind"]=="CHECK" and x["data"].get("score")=="broken-inv" and not any(b["kind"]=="BEDROCK" and b["key"]==x["key"] for b in records+workflow)]
        if r["kind"]=="CHECK" and outstanding:raise ValueError("Bedrock required before next check: "+outstanding[0])
        return {**r,"key":str(r["key"]),"data":r.get("data",{}),"evidence":rc,"provenance":record_provenance(task,session,shared+workflow,r),
            "id":digest([action["id"],index]),"session":sid,"task":task["id"],"thread":thread,"stage":stage,"at":now()}

    def exploit_proof(self,sid,source,r):
        """A source-level exploit path: every hop must cite supplied source, including the vulnerable line."""
        # A finding reported in this same answer is a valid key too (its exploit travels with it).
        finding=next((f for f in self.store.records("findings",sid)+list(self._answer_leads or []) if f["id"]==str(r["key"])),None)
        if not finding:raise ValueError("EXPLOIT key must be a saved finding id from findings/missing_contract")
        steps=r["data"]["steps"];cited=self.citations(source,steps)
        if len(cited)!=len(steps):
            raise ValueError("Every exploit step must cite file/start/end the host supplied; read the uncited hops first ("
                +str(len(steps)-len(cited))+" of "+str(len(steps))+" not supplied)")
        if finding.get("kind")!="chain" and not any(c["file"]==finding.get("file") and c["start"]<=finding.get("line_start",0)<=c["end"] for c in cited):
            raise ValueError(f"Exploit steps must include the vulnerable line {finding.get('file')}:{finding.get('line_start')}")
        hops=[{**c,"fact":s["fact"].strip()} for c,s in zip(cited,steps)]
        return {**r,"data":{**r["data"],"steps":hops}}

    def build_request(self,sid,task,s,source,evidence,shared,tasks,continuation):
        stage=task["stage"]
        context=(self.batch_context(sid,task,s,source,shared) if stage in CARRIER_STAGES else
            context_packet(stage,task,s,source,evidence,shared,tasks,self.store.records("findings",sid),
                self.store.tests(sid),self.store.test_plans(sid),self.store.paths(sid)))
        use_tools=bool(getattr(self.transport,"supports_tools",False))
        model="expert" if stage in ("escalate","deep") else "primary"
        request={"prompt":prompt(stage,context,tools=use_tools),"model":s[model],
                 "params":s[model+"_params"],"skill_version":VERSION,"stage":stage,"continuation":continuation}
        if use_tools:request["tools"]=TOOLS_PROTOCOL
        while len(request["prompt"])>PROMPT_CHAR_LIMIT and context["task"].get("observations"):
            context["task"]={**context["task"],"observations":context["task"]["observations"][1:]}
            request["prompt"]=prompt(stage,context,tools=use_tools)
        if len(request["prompt"])>PROMPT_CHAR_LIMIT:
            d=task["data"]
            d.update(disposition="unresolved",reason="Context needs explicit decomposition; request not sent")
            self.store.set_task(task["id"],"blocked",d)
            return None
        prompt_head,raw_context=request["prompt"].split("\nCONTEXT DATA:\n",1)
        request["profile"]={"policy_characters":len(prompt_head),"context_characters":len(raw_context),
            "prompt_characters":len(request["prompt"]),
            "context_fields":{k:len(json.dumps(v,ensure_ascii=False,separators=(",",":"))) for k,v in prompt_context(context).items()},
            "reused_slots":context.get("reused_slots",0),"source_windows":[{k:e[k] for k in ("file","start","end")} for e in context["source_packet"]]}
        return request

    def _step(self,sid,task,source,stop):
        if stop.is_set():raise Paused()
        # Another step may have merged entrypoints into this task, or closed it, since it was scheduled.
        fresh=self.store.get_task(sid,task["id"])
        if fresh is not None:
            if fresh["state"] in ("done","budget_deferred") and task["state"]=="pending":return
            task=fresh
        s=self.store.session(sid);d=task["data"];stage=task["stage"];turn=d.get("turn",0)
        self._current_session=sid;self._evidence_cache=None;self._current_packet=[];self._answer_leads=[]
        if d.get("oversized_source"):
            d.update(disposition="unresolved",reason="A source line exceeds the packet size; explicit decomposition is required")
            self.store.set_task(task["id"],"blocked",d);return
        limit=ACTION_LIMITS[stage]
        if turn>=limit:
            d.update(disposition="unresolved",reason="Action allowance reached; retained for selective continuation")
            self.store.set_task(task["id"],"blocked",d);self.log(sid,f"{stage}: saved unresolved investigation {d.get('name','')}")
            return
        evidence=self.store.records("evidence",sid)
        thread=d.get("thread",task["id"])
        shared=self.store.workflow(sid)
        tasks=self.store.tasks(sid,shared=True)
        if not d.get("inheritance_checked"):
            d["hypothesis_signature"]=hypothesis_signature(task,tasks)
            d.update(inheritance(task,tasks,shared,s));d["inheritance_checked"]=True
            self.store.set_task(task["id"],task["state"],d)
        if stage=="reproduce" and d.get("plan") is not None:
            # Every live candidate in this thread owes an exploit proof (and a regression only with a runtime).
            d["plan"]["candidate_ids"]=sorted(f["id"] for f in self.store.records("findings",sid)
                if f.get("thread")==thread and f.get("status") not in ("refuted","dropped"))
        open_actions=self.store.actions(sid,task["id"],uncommitted=True);inflight=bool(open_actions)
        if stage=="validate" and not inflight and d.get("review_fingerprint") and review_spec(self.store,sid,d["candidate"])!=d["review_fingerprint"]:
            d["disposition"]="superseded";self.store.set_task(task["id"],"done",d)
            latest=next((f for f in self.store.records("findings",sid) if f["id"]==d["candidate"]["id"]),d["candidate"])
            queue_review(self.store,sid,latest);return
        records=effective_records(task,shared,s)
        if stage in CARRIER_STAGES and not inflight and not self.batch_members(sid,task):
            # Every lead of this batch was closed or re-routed meanwhile (e.g. before a resume): nothing to ask.
            d.update(disposition="released",reason="No lead of this batch is still waiting for it")
            self.store.set_task(task["id"],"done",d);return
        batched=d.get("batch_answer") if stage not in CARRIER_STAGES else None
        if batched:
            # This lead's part of a batched answer: applied exactly like its own answer, without a new model call.
            request=self.batched_request(s,stage,d,turn,batched)
            action=self.store.prepare(sid,task["id"],request)
            if action["state"]=="committed":raise ReconciliationRequired("Committed action conflicts with task pointer")
            result={"text":json.dumps(batched.get("answer"),ensure_ascii=False,default=str),"usage":{},"batched":True}
            if action["response"]:result=json.loads(action["response"])
            else:self.store.response(action["id"],result,0.0)
            d.pop("batch_answer",None);d["batch_feedback"]=True;d["batch_attempts"]=d.get("batch_attempts",0)+1
        else:
            # A saved continuation must replay exactly, even if today's context is larger.
            continuation={"turn":turn,"retry_generation":d.get("retry_generation",0)}
            replay=None
            for old in reversed(open_actions):
                if old["state"] not in ("prepared","sent","received"):continue
                saved_request=json.loads(old["request"])
                if saved_request.get("continuation")==continuation:
                    replay=old;request=saved_request;break
            # Under step_lock, reserve only new dispatches. A worker can have been queued
            # before another worker claimed the last slot. Never create a phantom action.
            cap=s["options"].get("max_calls")
            charge=cap is not None and (not replay or replay["state"]=="prepared")
            if charge:
                if sid not in self._calls_used:self._calls_used[sid]=self.store.usage(sid)["calls"]
                if self._calls_used[sid]>=cap:return
            if not replay:
                request=self.build_request(sid,task,s,source,evidence,shared,tasks,continuation)
                if request is None:return
            use_tools=bool(request.get("tools"))
            action=replay or self.store.prepare(sid,task["id"],request)
            if charge:self._calls_used[sid]+=1
            self.log(sid,f"{stage}: {d.get('name','investigation')} action {turn+1}/{limit} ({request['model']})")
            if action["state"]=="committed":raise ReconciliationRequired("Committed action conflicts with task pointer")
            if action["response"]:result=json.loads(action["response"])
            else:
                tools=None
                if use_tools:
                    from .tools import HostTools
                    tools=HostTools(self,sid,task,source,self.packet_evidence(sid,source,request,self.store.records("evidence",sid)))
                self.step_lock.release()
                try:
                    result=(self.transport.run(request,action,self.store,sid,stop,tools=tools) if tools is not None
                        else self.transport.run(request,action,self.store,sid,stop))
                    self.store.response(action["id"],result,call_cost(request["model"],request.get("params"),result.get("usage")))
                finally:self.step_lock.acquire()
        # Another independent task may have committed while inference was in flight.
        self._current_session=sid;self._evidence_cache=None
        shared=self.store.workflow(sid);evidence=self.store.records("evidence",sid)
        records=effective_records(task,shared,self.store.session(sid))
        # Both paths already journaled the answer. Replays retain the original usage and price.
        packet_evidence=self.packet_evidence(sid,source,request,evidence)
        # Source the model read through host tools is citable exactly like the packet.
        packet_evidence+=[e for e in result.get("tool_evidence") or [] if isinstance(e,dict) and e.get("file") in source.index
            and e.get("sha256")==source.index[e["file"]]["sha256"] and e.get("id")]
        self._current_packet=packet_evidence
        if result.get("transient"):
            self.transport_failure(sid,task,d,action,result,packet_evidence);return
        if not result.get("batched"):self.note_transport(sid,True)
        d.pop("transport_failures",None)
        workflow=[];leads=[];record_errors=[];notes=[];dropped_findings=[];review_queue=[]
        if stage=="validate" and d.get("review_fingerprint") and review_spec(self.store,sid,d["candidate"])!=d["review_fingerprint"]:
            d["disposition"]="superseded";d["turn"]=turn+1
            self.store.commit(action["id"],task["id"],d,done=True,evidence=packet_evidence)
            queue_review(self.store,sid,d["candidate"]);return
        try:
            obj=parse_response(result["text"])
            if not isinstance(obj,dict):raise ValueError("Response is not an object")
            if obj.get("_host_note"):notes.append(obj.pop("_host_note"))
            obj=expand_compact(obj)
            # Source-backed leads are saved even when other parts of the answer are rejected.
            saved_findings=self.store.records("findings",sid)
            leads=candidate_leads(obj,stage,sid,thread,source,evidence+packet_evidence,saved_findings)
            if (task.get("data") or {}).get("rule"):leads=[{**x,"rule_check":task["data"]["rule"]} for x in leads]
            dropped_findings=lead_problems(obj,stage,source,evidence+packet_evidence,leads)
            # A finding's cited exploit path (findings[].exploit) becomes its EXPLOIT record in the same answer.
            self._answer_leads=leads
            extra=exploit_records(obj,leads,shared)
            if extra and isinstance(obj.get("records",[]),list):obj["records"]=list(obj.get("records") or [])+extra
            previous_findings={f["id"]:f for f in saved_findings}
            merged=[]
            for lead in leads:
                saved=previous_findings.get(lead["id"])
                if saved is None:merged.append({k:v for k,v in lead.items() if k!="duplicate_claim"});continue
                updated,changed=merge_duplicate(saved,lead)
                merged.append(updated)
                if changed:notes.append(f"'{lead['duplicate_claim']['title']}' restates saved finding '{saved.get('title')}' ({saved['id']}); merged as a related claim")
            leads=merged
            action_type=obj.get("action")
            if action_type not in ("read","read_batch","search","outline","read_test","recall","record","propose_test","blocked","done","lookups"):
                raise ValueError("Unknown action "+repr(action_type)[:60]+"; use read|read_batch|search|outline|recall|read_test|record|propose_test|blocked|done")
            if action_type=="blocked":
                if obj.get("category") not in ("scope_uncertainty","safety","capability","other") or not isinstance(obj.get("reason"),str) or not obj["reason"].strip():
                    raise ValueError("Blocked action needs category and specific reason")
            if action_type in LOOKUP_ACTIONS:self.check_lookup(obj,source,notes)
            if action_type=="lookups":
                items=obj.get("items") if isinstance(obj.get("items"),list) else [];kept=[];skipped=[]
                for i,item in enumerate(items[:MAX_LOOKUPS]):
                    try:self.check_lookup(item,source,notes);kept.append(item)
                    except (ValueError,TypeError,AttributeError) as error:
                        skipped.append({"index":i,"action":item.get("action") if isinstance(item,dict) else None,"reason":str(error)[:400]})
                if not kept:raise ValueError("None of the lookups could run: "+json.dumps(skipped)[:1500])
                if skipped:notes.append({"lookups_skipped":skipped})
                obj["items"]=kept
            if action_type=="read_test" and (not isinstance(obj.get("test_id"),str) or not isinstance(obj.get("file"),str)
                    or type(obj.get("start",1)) is not int or type(obj.get("end",100)) is not int):
                raise ValueError("read_test needs record id, field and integer lines")
            for k in ("boundaries","findings","evidence","chains"):
                if k in obj and (not isinstance(obj[k],list) or len(obj[k])>64 or any(not isinstance(x,dict) for x in obj[k])):raise ValueError(f"Invalid result list: {k} must be an array of up to 64 objects")
            # Malformed findings are explained individually (lead_problems); they never sink the whole answer.
            # Mapping boundaries are validated one by one in comet/mapping.py; closure keeps its strict form.
            for b in (obj.get("boundaries",[]) if stage=="closure" else []):
                if not isinstance(b.get("files"),list) or any(not isinstance(x,str) for x in b["files"]):raise ValueError("Boundary needs source files")
                if type(b.get("priority",5)) is not int:raise ValueError("Boundary priority must be an integer")
            if not isinstance(obj.get("records",[]),list):raise ValueError("records must be an array")
            if len(obj.get("records",[]))>MAX_RECORDS or len(json.dumps(obj.get("records",[])))>MAX_RECORD_CHARS:
                # Keep the leading records that fit instead of discarding a whole (paid) answer; ask for the rest.
                kept=[];size=2
                for r in obj["records"][:MAX_RECORDS]:
                    size+=len(json.dumps(r))+1
                    if size>MAX_RECORD_CHARS:break
                    kept.append(r)
                overflow=obj["records"][len(kept):]
                if not kept:raise ValueError(f"The first record alone exceeds {MAX_RECORD_CHARS} serialized characters; shorten it")
                obj["records"]=kept
                if obj.get("action")=="done":obj["action"]="record"
                notes.append({"record_overflow":f"Only the first {len(kept)} of {len(kept)+len(overflow)} records fit the per-response limit "
                    f"({MAX_RECORDS} records, {MAX_RECORD_CHARS} characters) and were applied; resend the unapplied records listed here, then done",
                    "unapplied":[{"kind":r.get("kind"),"key":r.get("key")} if isinstance(r,dict) else None for r in overflow][:80]})
            # Each record stands alone: valid records are saved, invalid ones are returned with the exact reason.
            for i,r in enumerate(obj.get("records",[])):
                try:
                    prepared=self.prepare_record(sid,task,source,s,shared,records,workflow,r,action,i,notes)
                    if prepared:workflow.append(prepared)
                except (ValueError,KeyError,TypeError,AttributeError) as error:
                    record_errors.append({"index":i,"kind":r.get("kind") if isinstance(r,dict) else None,
                        "key":r.get("key") if isinstance(r,dict) else None,"reason":str(error)[:600]})
        except (ValueError,KeyError,TypeError) as e:
            self.contract_failure(sid,task,d,action,str(e),evidence=packet_evidence,findings=leads,
                feedback={"notes":notes} if notes else None)
            return
        feedback={}
        if record_errors:feedback["rejected_records"]=record_errors;d["quarantined_records"]=record_errors
        else:d.pop("quarantined_records",None)
        if dropped_findings:feedback["rejected_findings"]=dropped_findings
        if notes:feedback["notes"]=notes
        if record_errors and obj.get("action")=="record" and not workflow:
            # Nothing in this answer could be applied: that is a non-progressing turn.
            self.contract_failure(sid,task,d,action,f"All {len(record_errors)} records were rejected",evidence=packet_evidence,findings=leads,feedback=feedback)
            return
        if (obj.get("action")=="done" and dropped_findings and not d.get("finding_feedback_given")
                and stage in ("investigate","tryharder","escalate")):
            # One chance to repair reported findings the host could not keep, before the task closes.
            d["finding_feedback_given"]=True
            self.contract_failure(sid,task,d,action,f"{len(dropped_findings)} reported findings lack a usable source trace or required fields; fix and resend them with done",
                evidence=packet_evidence,workflow=workflow,findings=leads,feedback=feedback)
            return
        if obj.get("action")=="done" and stage=="investigate" and not d.get("pair_feedback_given"):
            gaps=pair_gaps(d,obj)
            if gaps:
                # One corrective turn: every entrypoint reaching this site needs its own verdict.
                d["pair_feedback_given"]=True
                self.contract_failure(sid,task,d,action,f"done.pairs has no verdict for {len(gaps)} entrypoints of this lead: "+json.dumps(gaps)[:1500]
                    +"; give each entrypoint in task.pairs a candidate|refuted|unresolved verdict and resend done",
                    evidence=packet_evidence,workflow=workflow,findings=leads,feedback=feedback)
                return
        if obj.get("action")=="done" and stage=="observer" and d.get("threads") and not d.get("audit_feedback_given"):
            gaps=audit_gaps(d,obj)
            if gaps:
                d["audit_feedback_given"]=True
                self.contract_failure(sid,task,d,action,f"done.audits has no valid entry for {len(gaps)} leads: "+json.dumps(gaps)
                    +"; give each task.leads[].thread a verdict OK|VIOLATION with a reason and resend done",
                    evidence=packet_evidence,workflow=workflow,findings=leads,feedback=feedback)
                return
        if obj.get("action")=="done" and stage=="screen":
            verdicts,problems,outstanding=self.screen_verdicts(d,obj,source)
            d["screen_results"]=verdicts
            if outstanding and not d.get("screen_feedback_given"):
                # One corrective turn; accepted verdicts are kept and only the missing leads are asked for again.
                d["screen_feedback_given"]=True
                self.contract_failure(sid,task,d,action,f"done.leads has no accepted verdict for {len(outstanding)} of {len(d.get('leads') or [])} leads; "
                    "send done again with a verdict for each lead id in outstanding (accepted verdicts are kept)",
                    evidence=packet_evidence,workflow=workflow,findings=leads,feedback={**feedback,"outstanding":outstanding,"problems":problems[:20]})
                return
        if obj.get("action")=="done" and stage in CARRIER_STAGES:
            d["batch_results"]={**(d.get("batch_results") or {}),**leads_of(obj)}
            outstanding=self.batch_outstanding(sid,task,d)
            if outstanding and not d.get("batch_feedback_given"):
                # One corrective turn; lead entries already given are kept and only the missing leads are asked for.
                d["batch_feedback_given"]=True
                self.contract_failure(sid,task,d,action,f"done.leads has no entry for {len(outstanding)} of {len(d.get('members') or [])} leads; "
                    "send done again with an entry for each lead id in outstanding (entries already given are kept)",
                    evidence=packet_evidence,workflow=workflow,findings=leads,feedback={**feedback,"outstanding":outstanding})
                return
        unapplied_before=d.get("consecutive_schema_errors",0)
        d["consecutive_schema_errors"]=0;d.pop("contract_issue",None)
        # A mapping answer counts as accepted only once its content passes the mapping checks below.
        if obj.get("action") in ("record","done") and not record_errors and not (stage in MAPPING_STAGES and obj.get("action")=="done"):
            d["accepted_turns"]=d.get("accepted_turns",0)+1
        if feedback and obj.get("action")!="done":
            d.setdefault("observations",[]).append({"host_feedback":"Part of the previous response was not applied; the rest was saved",**feedback})
        ev=[];newfindings=leads;done=False;mapping_boundaries=[]
        if obj.get("action")=="done" and stage in MAPPING_STAGES:
            outcome=self.apply_mapping(sid,task,d,obj,source)
            mapping_boundaries=outcome["boundaries"]
            if outcome["accepted"] or not (outcome["problems"] or outcome["outstanding"]):d["accepted_turns"]=d.get("accepted_turns",0)+1
            if outcome["notes"]:d["mapping_notes"]=(d.get("mapping_notes",[])+outcome["notes"])[-10:]
            if outcome["problems"] or outcome["outstanding"]:
                note={"mapping_answer":"Resend the complete survey with these problems fixed." if stage=="survey" else
                        "Everything valid in the previous answer was saved. Send only what is listed here, then done.",
                    "accepted_items":outcome["accepted"],"problems":outcome["problems"][:40],
                    "outstanding":outcome["outstanding"][:150],"outstanding_total":len(outcome["outstanding"])}
                if outcome["notes"]:note["notes"]=outcome["notes"]
                # All duties met but a few items were malformed: one corrective turn, then accept and record the loss.
                if outcome["outstanding"] or not d.get("problem_retry"):
                    if outcome["accepted"]:
                        if not outcome["outstanding"]:d["problem_retry"]=True
                        self.spawn_investigations(sid,task,s,source,mapping_boundaries)
                        d["turn"]=turn+1;d.setdefault("observations",[]).append(note);d["observations"]=d["observations"][-6:]
                        self.store.commit(action["id"],task["id"],d,evidence=packet_evidence,workflow=workflow,findings=leads)
                        self.log(sid,f"{stage}: {d.get('name','')} partial answer saved ({outcome['accepted']} items); "
                            f"{len(outcome['outstanding'])} outstanding, {len(outcome['problems'])} problems returned")
                        return
                    # Nothing in this answer was usable: it counts toward the task's corrective-turn limit.
                    d["consecutive_schema_errors"]=unapplied_before
                    self.contract_failure(sid,task,d,action,f"Mapping answer not complete: nothing usable; {len(outcome['outstanding'])} "
                        f"duties outstanding, {len(outcome['problems'])} problems (see mapping_feedback)",
                        evidence=packet_evidence,workflow=workflow,findings=leads,feedback={**feedback,"mapping_feedback":note});return
                d["mapping_notes"]=(d.get("mapping_notes",[])+[{"accepted_with_problems":outcome["problems"][:20]}])[-10:]
                if stage=="survey" and d.get("survey_draft"):d["survey"]=d.pop("survey_draft")
        if obj.get("action")=="done" and stage=="closure":
            errors=[]
            for b in obj.get("boundaries",[]):
                if not b.get("question") or not b.get("files") or any(f not in source.index for f in b["files"]) or not self.citations(source,b.get("evidence",[])):
                    errors.append("Boundary needs known files, a question and source actually supplied; read its implementation first")
            if errors:
                d.setdefault("observations",[]).append({"mapping_directive":errors})
                self.contract_failure(sid,task,d,action,"Incomplete boundary obligations: "+json.dumps(errors),evidence=packet_evidence,workflow=workflow,findings=leads,feedback=feedback);return
        if obj.get("action")=="blocked":
            reason=redact(obj["reason"])[:2000]
            clarify=(obj["category"]=="scope_uncertainty" or (obj["category"]=="safety" and scope_concern(reason))) and not d.get("scope_clarifications",0)
            d["turn"]=turn+1
            d["model_blocker"]={"category":obj["category"],"reason":reason}
            if clarify:
                d["scope_clarifications"]=1
                d["scope_clarification"]=scope_notice(json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1]))
            else:
                d.update(disposition="unresolved",reason="Model blocker retained: "+reason)
            workflow.append({"id":digest([action["id"],"model-blocker"]),"session":sid,"task":task["id"],
                "thread":thread,"stage":stage,"at":now(),"kind":"OBS","key":"model-blocker:"+str(turn),
                "summary":"One scope clarification supplied" if clarify else "Unresolved model blocker",
                "evidence":[],"data":{"status":"gap","category":obj["category"],"reason":reason,"clarified":bool(clarify)}})
            self.store.commit(action["id"],task["id"],d,workflow=workflow,evidence=packet_evidence,task_state="pending" if clarify else "blocked")
            return
        if d.get("model_blocker"):
            prior=next((r for r in reversed(active_records(records)) if r["kind"]=="OBS" and
                r["key"].startswith("model-blocker:") and r["data"].get("clarified")),None)
            if prior:
                workflow.append({"id":digest([action["id"],"scope-resolved"]),"session":sid,"task":task["id"],
                    "thread":thread,"stage":stage,"at":now(),"kind":"OBS","key":prior["key"],
                    "summary":"Model continued the scoped task after clarification","evidence":[],
                    "data":{"status":"resolved","supersedes":prior["id"]}})
            d.pop("model_blocker",None);d.pop("scope_clarification",None)
        if obj.get("action")=="done" and stage=="reproduce" and (d.get("plan") is None or s["options"].get("test_image")):
            planned={p["finding_id"] for p in self.store.test_plans(sid)}|{p["finding_id"] for p in self.store.tests(sid)}
            unplanned=[f["id"] for f in self.store.records("findings",sid) if f.get("thread")==thread and f["id"] not in planned]
            if unplanned:
                d["turn"]=turn+1;d.setdefault("observations",[]).append({"error":"Save regression plans for every candidate","finding_ids":unplanned})
                self.store.commit(action["id"],task["id"],d,workflow=workflow,evidence=packet_evidence);return
        if obj.get("action")=="done" and closure_gaps(stage,records+workflow,d.get("plan")):
            gaps=closure_gaps(stage,records+workflow,d.get("plan"))
            d.setdefault("observations",[]).append({"observer_directive":"Premature closure; finish required evidence records",
                "missing_contract":gaps})
            self.contract_failure(sid,task,d,action,"Completion omitted required proof: "+str(gaps),evidence=packet_evidence,workflow=workflow,findings=leads,feedback=feedback)
            return
        if obj.get("action") in LOOKUP_ACTIONS:ev+=self.run_lookup(sid,obj,source,d,shared)
        elif obj.get("action")=="lookups":
            for item in obj["items"]:ev+=self.run_lookup(sid,item,source,d,shared)
        elif obj.get("action")=="read_test":
            test=next((t for t in self.store.tests(sid) if t["id"]==obj["test_id"]),None)
            field=obj["file"]
            value=None if test is None else (test.get("test_source") if field=="test_source" else
                json.dumps(test.get("runs",[]),indent=2) if field=="run_log" else test.get("fixed_files",{}).get(field))
            if value is None:d.setdefault("observations",[]).append({"error":"Unknown host test record or field"})
            else:
                lines=value.splitlines();start=max(1,obj.get("start",1));end=min(len(lines),obj.get("end",start+120),start+240)
                d.setdefault("observations",[]).append({"host_test":test["id"],"field":field,"start":start,"end":end,
                    "text":redact("\n".join(f"{i+1}: {lines[i]}" for i in range(start-1,end)))})
                if field=="test_source":
                    spans=d.setdefault("test_read_ranges",{}).setdefault(test["id"],[]);spans.append([start,end])
                    covered=0
                    for a,b in sorted(spans):
                        if a>covered+1:break
                        covered=max(covered,b)
                    if covered>=len(lines):d.setdefault("test_reads",[]).append(test["id"])
        elif obj.get("action")=="record":pass
        elif obj.get("action")=="propose_test":
            from .sandbox import propose_test
            if stage in ("observer","validate","closure"):
                d.setdefault("observations",[]).append({"error":"Reviewer cannot author or run regression tests; return test_plan for owning research skill"})
            else:
                try:
                    proposal=propose_test(self.store,sid,obj,action["id"],execute_image=s["options"].get("test_image"))
                    d.setdefault("observations",[]).append({"test_proposal":proposal})
                except ValueError as e:d.setdefault("observations",[]).append({"error":str(e)})
        elif obj.get("action")=="done":
            done=True;d["protocol_validated"]=True;d["reason"]=obj.get("reason",obj.get("summary",""))
            # Mapping answers are already merged into structured task data; keep only their prose.
            d["result"]={k:obj.get(k) for k in ("summary","reason") if obj.get(k)} if stage in MAPPING_STAGES else obj
            d["disposition"]=obj.get("disposition",obj.get("verdict","completed")) if stage not in MAPPING_STAGES else "completed"
            cites=self.citations(source,obj.get("evidence",[]))
            if stage in MAPPING_STAGES:self.spawn_investigations(sid,task,s,source,mapping_boundaries)
            if stage=="closure":self.spawn_investigations(sid,task,s,source,obj.get("boundaries",[]),wait=True)
            if stage=="screen":self.apply_screen(sid,task,d,d.get("screen_results") or {})
            if stage in CARRIER_STAGES:
                self.apply_batch(sid,task,d,d.pop("batch_results",None) or {},action)
                d["result"]={k:obj.get(k) for k in ("summary","reason") if obj.get(k)};d["disposition"]="completed"
            followup=None
            if stage=="investigate" and d.get("disposition")=="unresolved" and not d.get("code_followup") and obj.get("needs"):
                # Unresolved for missing code: fetch what it named (host, no model call) and give it ONE more turn.
                fetched=resolve_needs(source,obj.get("needs"),d.get("files") or [])
                if fetched:
                    followup={k:v for k,v in d.items() if k in ("name","actor","boundary","question","sink","impact_rung","exposure",
                        "files","hops","evidence","questions","plan","site","pairs","entrypoint","entrypoints","priority","thread",
                        "attacker_start","policy_override","rule","anchor","hypothesis_signature","correction_generation")}
                    followup.update(thread=thread,turn=0,observations=[],depends_on=[task["id"]],code_followup=1,
                        source_ranges=list(d.get("source_ranges") or [])+fetched,
                        files=list(dict.fromkeys(list(d.get("files") or [])+[w["file"] for w in fetched])),
                        prior_result={k:obj.get(k) for k in ("reason","needs") if obj.get(k)})
                    self.store.task(sid,"investigate",followup,key=task["id"]+":code")
                    d["routing"]={"route":["investigate"],"review":None,"depth":"code_followup"}
                    self.log(sid,f"investigate: {d.get('name','Boundary')} unresolved for missing code; fetched "
                        +", ".join(f"{w['file']}:{w['start']}-{w['end']}" for w in fetched)+" for one more turn")
            if stage in ("investigate","tryharder","escalate") and not followup:
                plan=dict(d["plan"]) if d.get("plan") is not None else None
                known={x["id"]:x for x in self.store.records("findings",sid)}
                known.update({x["id"]:x for x in newfindings})
                live=[f for f in known.values() if f.get("thread")==thread and f.get("status") not in ("refuted","dropped")]
                nd={"name":d.get("name","Boundary"),"question":d.get("question"),
                    "depends_on":[task["id"]],
                    "entrypoint":d.get("entrypoint"),"evidence":d.get("evidence",[]),
                    "files":d.get("files",[]),"thread":thread,"turn":0,"observations":[],"initial_result":obj,
                    "correction_generation":d.get("correction_generation",0),"hypothesis_signature":d["hypothesis_signature"],
                    "reuse_allowed":d.get("reuse_allowed",False),"invalidated_records":d.get("invalidated_records",[]),
                    **{k:d[k] for k in ("site","pairs","hops","sink","entrypoints","questions") if d.get(k)}}
                if plan is not None:
                    invalid=invalidated_records(shared+workflow)
                    current=[r for r in active_records(shared+workflow) if r["id"] not in invalid]
                    thread_records=[r for r in current if r.get("thread")==thread]
                    exploits={r["key"]:r for r in current if r["kind"]=="EXPLOIT"}
                    # Proven: every live candidate already has a cited, production-likely exploit path.
                    proven=bool(live) and all(f["id"] in exploits and exploits[f["id"]]["data"].get("production_likelihood") in ("high","medium") for f in live)
                    site=d.get("site")
                    deep_taken=bool(site) and any(t["data"].get("site")==site and t["data"].get("thread",t["id"])!=thread
                        and t["stage"] in ("tryharder","escalate") for t in self.store.tasks(sid,shared=True))
                    next_stage,plan=next_research(stage,plan,thread_records,bool(live),proven,deep_taken)
                    tri=latest_triage(thread_records)
                    why="" if d.get("policy_override") else policy.triage_out((tri or {}).get("data"),s.get("threat_profile"),d.get("files"))
                    if why:
                        next_stage="audit";plan.pop("tier",None)
                        plan.update(depth="close",reason=why,review="audit",route=list(dict.fromkeys(list(plan.get("route") or [])+[stage])))
                        for f in live:
                            f.update(status="dropped",reportable=False,drop_reason="out of policy: "+why);newfindings.append(f)
                        live=[];d["out_of_policy"]=why
                    elif d.get("anchor") and live:self.reopen_anchor(sid,task,s,source,d["anchor"])
                    d["routing"]={"route":plan["route"],"review":plan.get("review"),"depth":plan["depth"]}
                    self.log(sid,f"{stage}: {d.get('name','Boundary')} -> {plan['depth']} research ({plan['reason']}); next {next_stage}")
                    self.store.emit(sid,"research_depth",{"task":task["id"],"thread":thread,"depth":plan["depth"],"route":plan["route"],
                        "next":next_stage,"reason":plan["reason"]})
                else:
                    next_stage={"investigate":"tryharder","tryharder":"escalate","escalate":"observer"}[stage]
                    if stage=="escalate" and (newfindings or any(f.get("thread")==thread for f in self.store.records("findings",sid))):next_stage="reproduce"
                if next_stage=="review":
                    review_queue.extend(live);self.resolve_invalidations(sid,action,task,thread,shared,workflow)
                elif next_stage=="audit":d["audit"]="pending"
                else:
                    if next_stage=="reproduce" and plan is not None:
                        plan.update(test_runtime=bool(s["options"].get("test_image")),candidate_ids=sorted({f["id"] for f in live}))
                    if plan is not None:nd["plan"]=plan
                    # The merged deep pass already answered the next stage too: it is applied when that task runs.
                    ahead=(d.pop("batch_next",None) or {}).get(next_stage)
                    if ahead:nd["batch_answer"]=ahead
                    self.store.task(sid,next_stage,nd,key=task["id"])
            if stage=="reproduce":
                if d.get("plan") is not None:
                    # Exploit proof done: candidates go to independent review; a thread left without one is audited.
                    live=[f for f in self.store.records("findings",sid) if f.get("thread")==thread and f.get("status") not in ("refuted","dropped")]
                    d["routing"]={"route":list(dict.fromkeys(list(d["plan"].get("route") or [])+["reproduce"])),
                        "review":"merged" if live else "audit","depth":d["plan"].get("depth")}
                    if live:review_queue.extend(live);self.resolve_invalidations(sid,action,task,thread,shared,workflow)
                    else:d["audit"]="pending"
                else:
                    od={"name":d.get("name"),"files":d.get("files",[]),
                        "depends_on":[task["id"]],
                        "question":d.get("question"),"entrypoint":d.get("entrypoint"),"evidence":d.get("evidence",[]),
                        "thread":thread,"turn":0,"observations":[],"initial_result":obj,
                        "correction_generation":d.get("correction_generation",0),"hypothesis_signature":d["hypothesis_signature"]}
                    self.store.task(sid,"observer",od,key=task["id"])
            if stage=="observer" and d.get("threads"):
                self.apply_audits(sid,action,task,d,obj,shared,workflow,newfindings)
                d["disposition"]="completed"
            elif stage=="observer":
                audit=next((r for r in reversed(records+workflow) if r["kind"]=="OBS"),{}).get("data",{})
                if obj.get("verdict")=="OK" and not all(audit.get(k) is True for k in ("paths","lenses","checks","claims","contradictions","chains")):
                    obj["verdict"]="VIOLATION";obj["directive"]="Complete substantive Observer audit fields"
                if obj.get("verdict")!="OK":
                    d["disposition"]="unresolved"
                    if not self.apply_violation(sid,action,task,d,thread,obj,shared,workflow,newfindings):
                        d["reason"]=d.pop("unresolved_reason","Audit violation")+": "+str(obj.get("reason",""))[:400]
                else:
                    self.resolve_invalidations(sid,action,task,thread,shared,workflow)
                    for older in self.store.tasks(sid):
                        if older["stage"]=="observer" and older["id"]!=task["id"] and older["data"].get("thread")==thread:
                            prior=older["data"];prior["disposition"]="superseded"
                            self.store.set_task(older["id"],older["state"],prior)
                    for f in self.store.records("findings",sid):
                        if f.get("thread")==thread:
                            queue_review(self.store,sid,f,{**task,"data":d})
            if stage=="validate":
                if d.get("review_fingerprint") and review_spec(self.store,sid,d["candidate"])!=d["review_fingerprint"]:
                    d["disposition"]="superseded";d["turn"]=turn+1
                    self.store.commit(action["id"],task["id"],d,done=True,workflow=workflow,evidence=packet_evidence)
                    queue_review(self.store,sid,d["candidate"]);return
                f=next((f for f in self.store.records("findings",sid) if f["id"]==d["candidate"]["id"]),d["candidate"]);verdict=obj.get("verdict")
                if verdict not in ("path_traced","refuted","unresolved") or not cites:verdict="unresolved"
                outcome=obj.get("outcome_type","none")
                ready=research_ready(self.store.tasks(sid,shared=True),shared,thread)
                invalid=invalidated_records(shared)
                if verdict=="refuted" and (not ready or any(r["data"].get("score")=="gap" or
                    (r["kind"]=="TH" and r["data"].get("method")=="unrun") for r in shared if r.get("thread")==thread and r["id"] not in invalid)):
                    verdict="unresolved"
                repro=reproduction(self.store.tests(sid,f["id"]),s.get("source_digest"))
                review_record=next((r for r in reversed(records+workflow) if r["kind"]=="CLS"),{})
                assertion_review=review_record.get("data",{})
                # REAL is the Classifier's verdict for a real vulnerability; REPORT (legacy) meant the same plus a test.
                reviewed=bool(verdict=="path_traced" and obj.get("classification") in ("REAL","REPORT")
                    and obj.get("severity") in ("low","medium","high","critical") and obj.get("severity_reason")
                    and ready
                    and all(cls_check(assertion_review,k) for k in ("not_disapproved","access_confirmed","reachable","no_blocking_control","prerequisites_realistic","impact_shown"))
                    and obj.get("security_boundary_crossed") is True
                    and obj.get("incremental_impact") and outcome in ("unauthorized_read","unauthorized_write",
                    "privilege_gain","code_execution","secret_exposure","service_disruption"))
                differential=bool(reviewed and repro["state"]=="differential_test_observed"
                    and set(repro["test_record_ids"]).intersection(obj.get("test_record_ids",[]),d.get("test_reads",[]))
                    and cls_check(assertion_review,"test_confirms")
                    and (f.get("kind")!="chain" or repro["deterministic_10"]))
                # Source-level proof without execution: a cited hop-by-hop EXPLOIT saved by research, independently
                # re-read by the Classifier (its own citation of the vulnerable line) and judged exploitable in production.
                exploit=next((r for r in reversed(active_records(shared+workflow)) if r["kind"]=="EXPLOIT"
                    and r["key"]==f["id"] and r["id"] not in invalid),None)
                own=cites+review_record.get("evidence",[])
                saw_sink=any(c["file"]==f.get("file") and c["start"]<=f.get("line_start",0)<=c["end"] for c in own) or (
                    f.get("kind")=="chain" and bool(own))
                source_proven=bool(reviewed and not differential and exploit and saw_sink
                    and cls_check(assertion_review,"exploit_path_sound") and obj.get("production_exploitable") is True
                    and obj.get("likelihood") in ("realistic","conditional")
                    and exploit["data"].get("production_likelihood") in ("high","medium"))
                reportable=differential or source_proven
                status="reproduced" if differential else "source_proven" if source_proven else verdict
                f.update(status=status,reportable=reportable,review_stale=False,outcome_type=outcome,reproduction=repro,
                    proof="differential_test" if differential else "source_trace" if source_proven else None,
                    incremental_impact=obj.get("incremental_impact",""),review_reason=obj.get("reason",""),
                    likelihood=obj.get("likelihood","unknown"),test_plan=obj.get("test_plan",f.get("test_plan","")))
                if exploit:
                    f.update(exploit_scenario=" -> ".join(h["fact"] for h in exploit["data"]["steps"])[:4000],
                        missing_control=exploit["data"].get("missing_control"),exploit_entrypoint=exploit["data"].get("entrypoint"),
                        attacker=exploit["data"].get("attacker"),preconditions=exploit["data"].get("preconditions",f.get("preconditions",[])))
                # Manual verification aids: the reviewer's correction wins over the exploit author's; absent stays absent.
                manual=manual_reproduction(obj) or manual_reproduction(exploit["data"] if exploit else {})
                if manual.get("request"):f["manual_request"]=manual["request"]
                if manual.get("manual_steps"):f["manual_steps"]=manual["manual_steps"]
                triage=latest_triage([r for r in shared+workflow if r.get("thread")==thread and r["id"] not in invalid])
                f["exploit_score"]=exploit_score(f,triage,exploit)
                if obj.get("severity") in ("low","medium","high","critical"):
                    f.update(severity=obj["severity"],severity_reason=obj.get("severity_reason",""))
                newfindings=[f]
                if reportable and f.get("kind")=="chain":
                    for t in self.store.tasks(sid):
                        if t["stage"]=="chain" and t["data"].get("thread",t["id"])==thread:
                            td=t["data"];td["disposition"]="completed"
                            self.store.set_task(t["id"],t["state"],td)
                if obj.get("classification")=="DROP":
                    f.update(status="dropped",reportable=False)
            if stage=="chain":
                members={f["id"]:f for f in d.get("candidates",[])}
                d["chains"]=[]
                for x in obj.get("chains",[])[:10]:
                    refs=self.citations(source,x.get("evidence",[]));ids=x.get("finding_ids",[]);rungs=x.get("rungs",[])
                    if not (x.get("coupling") and refs and 2<=len(set(ids))<=5 and all(i in members for i in ids)
                            and len(rungs)==len(ids) and all(type(r) is int and 0<=r<=7 for r in rungs)
                            and type(x.get("combined_rung")) is int and max(rungs)+2<=x["combined_rung"]<=7
                            and x.get("counter_held") is True):continue
                    cid=digest([sid,"chain",sorted(ids),x["coupling"]])
                    f={**x,"id":cid,"session":sid,"kind":"chain","thread":thread,"trace":refs,
                        "file":refs[0]["file"],"line_start":refs[0]["start"],"status":"candidate","reportable":False,
                        "boundary":d.get("name"),"actor":members[ids[0]].get("actor"),"severity":"unknown"}
                    newfindings.append(f);d["chains"].append(x)
                if newfindings:
                    self.store.task(sid,"reproduce",{"name":"Chain regression","files":d.get("files",[]),
                        "thread":thread,"turn":0,"observations":[],"initial_result":obj},key=task["id"])
                # Composition candidates stay leads until their own host test and independent review.
                d["disposition"]="unresolved" if d["chains"] else "completed"
            if stage=="closure":
                open_tasks=[t for t in self.store.tasks(sid) if t["id"]!=task["id"] and
                    (t["state"]!="done" or t["data"].get("disposition")=="unresolved")]
                open_findings=[f for f in self.store.records("findings",sid) if f.get("status") not in REPORTABLE_STATUSES+("refuted","dropped") and not self.confirmed_chain(sid,f["id"])]
                saturation=[r for r in active_records(records+workflow) if r["kind"]=="SATURATION"]
                invalid=invalidated_records(shared+workflow)
                gaps=[r for r in active_records(shared+workflow) if r["id"] not in invalid and (r["data"].get("status") in ("gap","OPEN") or r["data"].get("score")=="gap")]
                if obj.get("verdict")!="GOAL" or open_tasks or open_findings or gaps or any(r["data"].get("new_facts")!=0 for r in saturation):
                    d["disposition"]="unresolved"
        else:
            d.setdefault("observations",[]).append({"error":"Unknown action; use read, read_batch, search, outline or done"})
        d["turn"]=turn+1
        d["observations"]=d.get("observations",[])[-6:]
        self.store.commit(action["id"],task["id"],d,done=done,evidence=packet_evidence+ev,findings=newfindings,workflow=workflow)
        # Candidates whose research is complete go to the independent Classifier (which also audits that research).
        for f in review_queue:queue_review(self.store,sid,f)
        # Deterministic task IDs make recovery safe even if a crash occurs around queue insertion.
        if stop.is_set():raise Paused()
    def packet_evidence(self,sid,source,request,evidence):
        """The source windows a request supplied, as citable evidence (reusing saved rows for identical windows)."""
        sent=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
        known={(e.get("file"),e.get("start"),e.get("end"),e.get("sha256")):e for e in evidence if e.get("text") is not None}
        out=[]
        for excerpt in sent.get("source_packet",[]):
            if excerpt.get("file") not in source.index:continue
            item={**excerpt,"sha256":source.index[excerpt["file"]]["sha256"]}
            existing=known.get((item["file"],item["start"],item["end"],item["sha256"]))
            if existing is not None and existing.get("text")==item.get("text"):item=existing
            else:item.update(id=digest([sid,"context",item]),session=sid,kind="source")
            out.append(item)
        return out
    def preview(self,sid,task_id,source,answer,packet):
        """Check a host-tool submission exactly as the commit will, without saving anything.

        It only reads saved state, and its working values are per thread, so it does not take the global step lock:
        holding it queued every submit behind other tasks' prepare/apply (3 min median, 37 min worst, on a 300-unit
        trace phase). The commit still re-validates under the lock, so a check against slightly older state is safe."""
        self._current_session=sid;self._evidence_cache=None;self._current_packet=list(packet)
        try:return self._preview(sid,task_id,source,answer or {})
        finally:self._current_packet=[];self._answer_leads=[];self._evidence_cache=None
    def _preview(self,sid,task_id,source,answer,task=None):
        s=self.store.session(sid);shared=self.store.workflow(sid);evidence=self.store.records("evidence",sid)
        task=task or self.store.get_task(sid,task_id);stage=task["stage"]
        if stage in CARRIER_STAGES:return self.batch_preview(sid,task,source,answer)
        d=copy.deepcopy(task["data"]);thread=d.get("thread",task["id"])
        records=effective_records(task,shared,s);packet=self._current_packet
        leads=candidate_leads(answer,stage,sid,thread,source,evidence+packet,self.store.records("findings",sid))
        if d.get("rule"):leads=[{**x,"rule_check":d["rule"]} for x in leads]
        dropped=lead_problems(answer,stage,source,evidence+packet,leads)
        self._answer_leads=leads
        listed=list(answer.get("records") or []) if isinstance(answer.get("records",[]),list) else []
        workflow=[];rejected=[];notes=[];action={"id":"preview:"+task_id}
        for i,r in enumerate(listed+exploit_records(answer,leads,shared)):
            try:
                prepared=self.prepare_record(sid,task,source,s,shared,records,workflow,r,action,i,notes)
                if prepared:workflow.append(prepared)
            except (ValueError,KeyError,TypeError,AttributeError) as error:
                entry={"kind":r.get("kind") if isinstance(r,dict) else None,"key":r.get("key") if isinstance(r,dict) else None,"reason":str(error)[:600]}
                if i<len(listed):entry["index"]=i
                else:entry["from_finding_exploit"]=True
                rejected.append(entry)
        out={"accepted_records":[f'{r["kind"]}:{r["key"]}' for r in workflow],"rejected_records":rejected,"rejected_findings":dropped,
            "findings_kept":len(leads),"missing":[],"problems":[],"outstanding":[]}
        if notes:out["notes"]=notes[:10]
        if answer.get("action")=="done":
            if stage=="survey":
                _,problems,_,_=check_survey(answer,source,self.mapper(sid,source).files);out["problems"]=problems[:40]
            elif stage in MAPPING_STAGES:
                outcome=self.apply_mapping(sid,task,d,answer,source)
                out["problems"]=outcome["problems"][:40];out["outstanding"]=outcome["outstanding"][:150]
                if len(outcome["outstanding"])>150:out["outstanding_total"]=len(outcome["outstanding"])
            else:
                out["missing"]=closure_gaps(stage,records+workflow,d.get("plan"))
                if stage=="investigate" and pair_gaps(d,answer):out["problems"].append({"pairs_without_verdict":pair_gaps(d,answer)})
                if stage=="screen":
                    _,problems,outstanding=self.screen_verdicts(d,answer,source)
                    out["problems"]+=problems[:40];out["outstanding"]=outstanding
                if stage=="observer" and d.get("threads") and audit_gaps(d,answer):out["problems"].append({"leads_without_audit":audit_gaps(d,answer)})
                if stage=="closure":
                    for b in answer.get("boundaries") or []:
                        if not isinstance(b,dict) or not b.get("question") or not b.get("files") or any(f not in source.index for f in b["files"]) or not self.citations(source,b.get("evidence",[])):
                            out["problems"].append("Boundary needs known files, a question and source actually supplied; read its implementation first")
        return out
    def note_transport(self,sid,ok):
        with self.lock:self.transport_events.setdefault(sid,[]).append(bool(ok))
    def transport_failure(self,sid,task,d,action,result,evidence):
        """A run that ended without an answer (bridge stall or failed run). Not a contract failure: nothing is sent back
        to the model; the task is retried later as a fresh call, and set aside (resumable) after TRANSPORT_RETRY_LIMIT."""
        count=d.get("transport_failures",0)+1
        d.update(transport_failures=count,retry_generation=d.get("retry_generation",0)+1)
        exhausted=count>=TRANSPORT_RETRY_LIMIT
        reason=redact(str(result.get("error") or result.get("status") or "no answer"))[:300]
        if exhausted:d.update(disposition="unresolved",reason=f"Model run ended without an answer {count} times ({reason}); Resume retries it")
        self.note_transport(sid,False)
        self.store.commit(action["id"],task["id"],d,evidence=evidence,task_state="blocked" if exhausted else "pending")
        self.store.emit(sid,"transport_retry",{"task":task["id"],"action":action["id"],"stage":task["stage"],"attempt":count,
            "exhausted":exhausted,"reason":reason,"tool_calls":len(result.get("tool_calls") or [])})
        self.log(sid,f"{task['stage']}: {d.get('name','task')} run ended without an answer ({reason[:120]}); "
            +("set aside; Resume retries it" if exhausted else f"retrying as a fresh call ({count}/{TRANSPORT_RETRY_LIMIT})"))
    def resolve_invalidations(self,sid,action,task,thread,shared,workflow):
        for prior in active_records(shared):
            if prior.get("thread")==thread and prior["data"].get("host_invalidation") and prior["data"].get("status")=="OPEN":
                workflow.append({**prior,"id":digest([action["id"],"resolve",prior["id"]]),"task":task["id"],"at":now(),
                    "data":prior["data"]|{"status":"resolved","supersedes":prior["id"]}})
    def apply_violation(self,sid,action,task,owner,thread,verdict,shared,workflow,newfindings):
        """Reopen a thread at the stage an audit names. Returns whether it reopened. Corrections scale with impact
        (CORRECTION_CYCLES): a low-impact lead is left open for manual review, a medium one is re-investigated once
        without reopening TryHarder/ZeroDayEater, critical/high up to three cycles."""
        target=verdict.get("return_stage","investigate")
        if target not in ("investigate","tryharder","escalate"):target="investigate"
        generation=owner.get("correction_generation",0)+1
        plan0=owner.get("plan") or {};honest=verdict.get("impact_rung")
        honest=honest if type(honest) is int and 0<=honest<=7 else None
        rung=plan0.get("impact_rung") if type(plan0.get("impact_rung")) is int else lead_rung(owner)
        if honest is not None:rung=honest
        elif verdict.get("triage_honest") is False:rung=max(rung if type(rung) is int else 3,3)
        band="high" if plan0.get("policy")=="exhaustive" else impact_band(rung)
        if generation>CORRECTION_CYCLES[band]:
            owner["unresolved_reason"]=(f"Audit disputed this {band}-impact closure (rung {rung if rung is not None else '?'}); left open for manual review"
                if generation==1 else f"Audit still disputes this {band}-impact lead after {generation-1} correction(s); left open for manual review")
            return False
        invalid=verdict.get("invalidated_records",[])
        targeted=verdict.get("correction_scope")=="targeted" and isinstance(invalid,list) and bool(invalid) and all(isinstance(x,str) and any(r["id"]==x and r.get("thread")==thread for r in shared) for x in invalid)
        root=self.store.get_task(sid,thread)
        if root and root["stage"]=="chain":target="chain"
        elif not targeted:target="investigate"
        seeds=invalidation_scope(shared,thread,invalid) if targeted else [r["id"] for r in shared if r.get("thread")==thread and r["kind"] in ("PATH","TH","LAB","CHECK","BEDROCK","CHAIN")]
        if target!="chain":
            affected=[r["stage"] for r in shared if r["id"] in seeds and r.get("stage") in ("investigate","tryharder","escalate")]
            target=min([target]+affected,key=lambda name:STAGE_ORDER[name])
        workflow.append({"id":digest([action["id"],"invalidate",thread]),"session":sid,"task":task["id"],
            "thread":thread,"stage":task["stage"],"at":now(),"kind":"OBS","key":"invalidation:"+task["id"]+":"+thread[:16],
            "summary":verdict.get("directive") or verdict.get("reason","Audit correction required"),"evidence":[],
            "data":{"host_invalidation":True,"status":"OPEN","invalidated_records":seeds}})
        rd=root["data"] if root else owner
        correction={"name":owner.get("name"),"files":owner.get("files",[]),"thread":thread,
            **{k:rd.get(k) for k in ("question","entrypoint","entrypoints","evidence","pairs","hops","sink","site","questions",
                "actor","boundary","exposure","impact_rung") if rd.get(k) is not None},
            "candidates":rd.get("candidates",[]) if root else [],
            "turn":0,"observations":[{"directive":verdict.get("directive",verdict.get("reason"))}],
            "correction_generation":generation,"hypothesis_signature":owner.get("hypothesis_signature"),
            "reuse_allowed":targeted,"invalidated_records":seeds if targeted else []}
        if owner.get("plan") is not None and target!="chain":
            correction["plan"]=correction_plan(owner["plan"],target)
            if honest is not None and honest>(plan0.get("impact_rung") if type(plan0.get("impact_rung")) is int else -1):
                correction["plan"].update(impact_rung=honest,mapping_rung=honest)
            if band=="medium":correction["plan"].update(depth_cap="close",cap_reason="a medium-impact audit correction")
        self.store.task(sid,target,correction,key=[thread,target,generation])
        for f in self.store.records("findings",sid):
            if f.get("thread")==thread:
                f.update(reportable=False,review_stale=True)
                if f.get("status") in REPORTABLE_STATUSES:f["status"]="path_traced"
                newfindings.append(f)
        return True
    def apply_audits(self,sid,action,task,d,obj,shared,workflow,newfindings):
        """A closed-lead audit batch: OK closes each lead; a VIOLATION (or an enforcer/triage judged false) reopens it."""
        tasks=self.store.tasks(sid);results={}
        given={a.get("thread"):a for a in obj.get("audits") or [] if isinstance(a,dict)}
        for thread in d.get("threads",[]):
            src=next((t for t in reversed(tasks) if t["data"].get("thread",t["id"])==thread and t["data"].get("audit_task")==task["id"]),None)
            if src is None:continue
            sd=src["data"];a=given.get(thread)
            if not a or a.get("verdict") not in ("OK","VIOLATION"):
                results[thread]={"verdict":"MISSING"}
                sd.update(audit="missing",disposition="unresolved",reason="The independent audit returned no verdict for this lead")
            elif a["verdict"]=="OK" and a.get("enforcer_real") is not False and a.get("triage_honest") is not False:
                results[thread]={"verdict":"OK","reason":str(a.get("reason",""))[:600]};sd["audit"]="ok"
                self.resolve_invalidations(sid,action,task,thread,shared,workflow)
            else:
                verdict={**a,"verdict":"VIOLATION","directive":a.get("directive") or a.get("reason")}
                reopened=self.apply_violation(sid,action,task,sd,thread,verdict,shared,workflow,newfindings)
                results[thread]={"verdict":"VIOLATION","reason":str(a.get("reason",""))[:600],"reopened":reopened}
                sd["audit"]="violation"
                if not reopened:sd.update(disposition="unresolved",reason=sd.pop("unresolved_reason","Audit violation")+": "+str(a.get("reason",""))[:400])
            self.store.set_task(src["id"],src["state"],sd)
        d["audit_results"]=results
        ok=sum(r["verdict"]=="OK" for r in results.values());again=sum(bool(r.get("reopened")) for r in results.values())
        self.log(sid,f"observer: closed-lead audit of {len(results)} leads: {ok} OK, {again} reopened, {len(results)-ok-again} left open for manual review")
    def queue_audits(self,sid,waiting):
        """Group closed leads into independent Observer audits of up to AUDIT_BATCH leads each (highest impact first)."""
        workflow=self.store.workflow(sid);invalid=invalidated_records(workflow)
        current=[r for r in active_records(workflow) if r["id"] not in invalid]
        waiting=sorted(waiting,key=urgency)
        for i in range(0,len(waiting),AUDIT_BATCH):
            group=waiting[i:i+AUDIT_BATCH]
            leads=[self.audit_lead(t,current) for t in group]
            threads=[x["thread"] for x in leads]
            tid=self.store.task(sid,"observer",{"name":f"Closed-lead audit ({len(group)} leads)","threads":threads,"leads":leads,
                "files":sorted({f for t in group for f in t["data"].get("files",[])})[:40],"turn":0,"observations":[],"plan":{"batch":True}},
                key=digest(["audit",sorted(t["id"] for t in group)]))
            for t in group:
                td=t["data"];td.update(audit="queued",audit_task=tid);self.store.set_task(t["id"],t["state"],td)
        self.log(sid,f"observer: {len(waiting)} closed leads queued for independent audit in {-(-len(waiting)//AUDIT_BATCH)} calls")
    @staticmethod
    def audit_lead(t,current):
        d=t["data"];thread=d.get("thread",t["id"])
        mine=[r for r in current if r.get("thread")==thread]
        triage=latest_triage(mine)
        bedrock=next((r for r in reversed(mine) if r["kind"]=="BEDROCK" and r["key"]=="contract"),None)
        cite=lambda refs:[{k:e[k] for k in ("file","start","end") if k in e} for e in refs if isinstance(e,dict)]
        lead={"thread":thread,"name":d.get("name"),"question":d.get("question"),"closed_after":t["stage"],
            "pairs":[{k:p.get(k) for k in ("entrypoint","sink")} for p in d.get("pairs") or []][:6],
            "pair_verdicts":[p for p in (d.get("result") or {}).get("pairs") or [] if isinstance(p,dict)][:6],
            "conclusion":str(d.get("reason") or "")[:600],"mapping_rung":(d.get("plan") or {}).get("mapping_rung"),
            "hops":cite(d.get("hops") or [])[:6],"evidence":cite(d.get("evidence") or [])[:6]}
        if d.get("out_of_policy"):lead["closed_reason"]="out of policy: "+str(d["out_of_policy"])[:300]
        if triage:lead["triage"]={k:triage["data"].get(k) for k in ("attacker","reachability","impact_rung","signal","likelihood","blocking_control") if triage["data"].get(k) is not None}
        if bedrock:lead["defense"]={k:str(bedrock["data"].get(k))[:400] for k in ("assumption","enforcer","counterexample")}|{"evidence":cite(bedrock.get("evidence",[]))[:4]}
        screen=d.get("screen") if d.get("disposition")=="screened_out" else None
        if isinstance(screen,dict):
            # Closed by a batched screen: the auditor sees its verdict and the control lines it cited.
            control=cite(screen.get("control") or [])
            lead.update(closed_after="screen",actor=d.get("actor"),exposure=d.get("exposure"),
                screen={k:screen[k] for k in ("verdict","reason","impact_rung","reachability") if k in screen}|({"control":control} if control else {}),
                evidence=(control+[e for e in lead.get("evidence") or [] if e not in control])[:8])
        return {k:v for k,v in lead.items() if v not in (None,"",[])}
    def plan_screens(self,sid,tasks,done_ids):
        """Batch new leads into screening calls of up to SCREEN_LEADS once mapping is done; each lead waits on its screen.

        A screen closes clearly defended or impact-free leads for a fraction of a full investigation (closed leads are
        audited: all critical/high and unauthenticated ones, a sample of the rest). Leads whose screen was set aside go on
        to full investigation; a budget-deferred screen defers its leads with it. Returns whether anything changed."""
        options=self.store.session(sid).get("options",{})
        if options.get("screening") is False or options.get("depth_policy")=="exhaustive" or options.get("map_only"):return False
        byid={t["id"]:t for t in tasks};changed=False
        for t in tasks:
            d=t["data"];sid_screen=d.get("screen_task")
            if t["stage"]!="investigate" or t["state"]!="pending" or not sid_screen or sid_screen not in (d.get("depends_on") or []):continue
            screen=byid.get(sid_screen)
            if screen is not None and screen["state"]=="pending":continue
            if screen is not None and screen["state"]=="budget_deferred":
                d.update(disposition="budget_deferred",reason=screen["data"].get("reason") or "Screening deferred by the stage budget",budget=screen["data"].get("budget"))
                self.store.set_task(t["id"],"budget_deferred",d);changed=True;continue
            d["depends_on"]=[x for x in d["depends_on"] if x!=sid_screen]
            d["screen"]={"verdict":"unscreened","reason":"Screening ended without a verdict for this lead; investigated in full"}
            self.store.set_task(t["id"],"pending",d);changed=True
            if screen is not None and screen["state"]=="blocked":
                sd=screen["data"];sd.update(disposition="released",reason="Set aside; its leads went on to full investigation")
                self.store.set_task(screen["id"],"done",sd);byid[screen["id"]]={**screen,"state":"done"}
        # With batched investigation, screening is kept for low-impact leads (rung <= 2): from rung 3 up a batched
        # investigation costs about what a screen does, without a second call for the leads that survive.
        low=lambda d:options.get("batching") is False or (lead_rung(d) is not None and lead_rung(d)<=2)
        fresh=[t for t in tasks if t["stage"]=="investigate" and t["state"]=="pending" and "screen" not in t["data"] and low(t["data"])
            and not t["data"].get("screen_task") and not t["data"].get("turn") and not t["data"].get("correction_generation")
            and t["data"].get("thread",t["id"])==t["id"] and set(t["data"].get("depends_on") or []).issubset(done_ids)]
        if fresh:
            started={a["task"] for a in self.store.actions(sid,uncommitted=True)}
            fresh=[t for t in fresh if t["id"] not in started]
        if not fresh:return changed
        if len(fresh)<SCREEN_MIN:
            for t in fresh:
                d=t["data"];d["screen"]={"verdict":"unscreened","reason":f"Fewer than {SCREEN_MIN} new leads to batch; investigated in full"}
                self.store.set_task(t["id"],"pending",d)
            return True
        # Leads at the same site share source, so they are screened together.
        fresh.sort(key=lambda t:(str(t["data"].get("site") or ""),t["id"]))
        batches=-(-len(fresh)//SCREEN_LEADS);size=-(-len(fresh)//batches)
        for i in range(0,len(fresh),size):
            group=fresh[i:i+size]
            rungs=[r for r in (lead_rung(t["data"]) for t in group) if r is not None]
            data={"name":f"Lead screening ({len(group)} leads)","leads":[screen_lead(t) for t in group],
                "files":sorted({f for t in group for f in t["data"].get("files") or []})[:40],"turn":0,"observations":[],
                "impact_rung":max(rungs) if rungs else None,
                "priority":min((t["data"].get("priority") if type(t["data"].get("priority")) is int else 5) for t in group)}
            tid=self.store.task(sid,"screen",data,key=digest(["screen",sorted(t["id"] for t in group)]))
            for t in group:
                d=t["data"];d["depends_on"]=list(d.get("depends_on") or [])+[tid];d["screen_task"]=tid
                self.store.set_task(t["id"],"pending",d)
        self.log(sid,f"screen: {len(fresh)} new leads batched into {batches} screening calls of up to {size}; leads closed there are "
            f"audited (every critical/high or unauthenticated one, 1 in {SCREEN_AUDIT_EVERY} of the rest)")
        return True
    def screen_verdicts(self,d,answer,source):
        """Accepted verdicts so far (earlier turns kept), problems with this answer, and lead ids still without a verdict."""
        verdicts,problems,_=check_screen(d,answer,lambda refs:self.citations(source,refs))
        merged={**(d.get("screen_results") or {}),**verdicts}
        return merged,problems,[x["id"] for x in d.get("leads") or [] if x["id"] not in merged]
    def apply_screen(self,sid,task,d,verdicts):
        """Close refuted/no-impact leads (sampled independent audit); the rest go on to full investigation."""
        closed=Counter();kept=0;audited=0
        for x in d.get("leads") or []:
            lead=self.store.get_task(sid,x["id"])
            if lead is None or lead["state"]!="pending" or task["id"] not in (lead["data"].get("depends_on") or []):continue
            ld=lead["data"];ld["depends_on"]=[y for y in ld["depends_on"] if y!=task["id"]]
            v=verdicts.get(lead["id"]) or {"verdict":"unscreened","reason":"No accepted screening verdict; investigated in full"}
            ld["screen"]=dict(v)
            if v["verdict"] in ("refuted","no_impact","out_of_policy"):
                due=screen_audit_due(lead["id"],ld,v)
                ld.update(disposition="screened_out",reason=f"Screened {v['verdict'].replace('_',' ')}: {v['reason']}",protocol_validated=True,
                    result={"verdict":v["verdict"],"reason":v["reason"],"pairs":[{"entrypoint":p.get("entrypoint"),"verdict":"refuted","reason":v["reason"]}
                        for p in ld.get("pairs") or [] if isinstance(p,dict)]},
                    routing={"route":["investigate"],"review":"audit","depth":"close","screened":True},
                    audit="pending" if due else "sampled_out")
                self.store.set_task(lead["id"],"done",ld);closed[v["verdict"]]+=1;audited+=due
            else:
                self.store.set_task(lead["id"],"pending",ld);kept+=1
        d["screen_summary"]={"refuted":closed["refuted"],"no_impact":closed["no_impact"],"out_of_policy":closed["out_of_policy"],
            "investigate":kept,"audited":audited}
        self.log(sid,f"screen: {d.get('name','batch')}: {closed['refuted']} refuted, {closed['no_impact']} no impact, "
            f"{closed['out_of_policy']} out of policy "
            f"(closed; {audited} go to independent audit), {kept} to full investigation")
    def budget_gate(self,sid,all_tasks,pending,running,done_ids,mapping_busy):
        """Fund research by impact within each stage group's dollar budget (STAGE_BUDGETS, or the assessment's own).

        Returns (task ids held back this round, whether any task was deferred, downgraded or skipped)."""
        budgets=stage_budgets(self.store.session(sid))
        # A lead carried by a batch is paid for by that batch; applying its part costs nothing.
        gated=[t for t in pending if budgets.get(BUDGET_GROUP.get(t["stage"])) is not None
            and not (mapping_busy and t["stage"] in ("screen","cluster","investigate"))
            and not t["data"].get("batch_answer") and not t["data"].get("batch_task")]
        if not gated:return set(),False
        costs,started=self.store.task_costs(sid,with_open=True)
        est=cost_estimates([{"stage":t["stage"],"state":t["state"],"cost":costs.get(t["id"],0),
            "depth":(t["data"].get("plan") or {}).get("depth"),"members":len(t["data"].get("members") or [])} for t in all_tasks])
        cost_of=lambda t:estimate(est,t["stage"],(t["data"].get("plan") or {}).get("depth"))*(len(t["data"].get("members") or []) or 1)
        survive=screen_survival(all_tasks)
        inflight=[t for _,t in running.values()]
        hold=set();changed=False
        for group in sorted({BUDGET_GROUP[t["stage"]] for t in gated}):
            # The stage budget is a target (batch sizes and tiers steer toward it); work stops only at the ceiling.
            target=budgets[group];budget=target*BUDGET_CEILING
            spent=sum(costs.get(t["id"],0) or 0 for t in all_tasks if BUDGET_GROUP.get(t["stage"])==group)
            active=[t for t in inflight if BUDGET_GROUP.get(t["stage"])==group]
            avail=budget*BUDGET_SAFETY-spent-sum(cost_of(t) for t in active)
            # Screens first (cheap, and they decide which leads need money), then by potential impact.
            queue=sorted((t for t in gated if BUDGET_GROUP[t["stage"]]==group),key=lambda t:(t["stage"]!="screen",urgency(t)))
            items=[]
            for t in queue:
                d=t["data"];deps=set(d.get("depends_on") or []);waiting=not deps.issubset(done_ids)
                items.append({"id":t["id"],"stage":t["stage"],"depth":(d.get("plan") or {}).get("depth") or "deep",
                    "can_downgrade":d.get("plan") is not None,"turn":d.get("turn",0) or int(t["id"] in started),
                    "waiting":waiting,"weight":survive if waiting and d.get("screen_task") in deps else 1.0,
                    **({"cost":cost_of(t)} if t["stage"] in CARRIER_STAGES else {})})
            decisions=allocate(items,avail,spent,budget,est,bool(active),expected_arrivals(group,all_tasks,survive))
            deferred=Counter()
            for t in queue:
                choice=decisions.get(t["id"])
                if choice=="hold":hold.add(t["id"])
                elif choice in ("defer","downgrade","skip") and self.apply_budget(sid,t["id"],choice,group,spent,budget):
                    changed=True
                    if choice=="defer":deferred[t["stage"]]+=1
            if deferred:
                self.log(sid,f"Budget: {group} ${spent:.2f} spent (target ${target:.2f}, ceiling ${budget:.2f}); deferred "+", ".join(f"{n} {k}" for k,n in sorted(deferred.items()))
                    +" (lowest potential impact; open, not clean). Raise the budget and Resume to continue them")
        return hold,changed
    def apply_budget(self,sid,tid,choice,group,spent,budget):
        t=self.store.get_task(sid,tid)
        if t is None or t["state"]!="pending":return False
        d=t["data"];note={"decision":choice,"group":group,"spent_usd":round(spent,4),"budget_usd":budget,"at":now()}
        if choice=="defer" and t["stage"]=="deep":
            # An unfunded deep pass is skipped like its stages would be: each thread moves on to proof or audit.
            for m in d.get("members") or []:
                mt=self.store.get_task(sid,m["id"])
                if mt and mt["state"]=="pending" and tid in (mt["data"].get("depends_on") or []):
                    md=mt["data"];md["depends_on"]=[x for x in md["depends_on"] if x!=tid];md.pop("batch_task",None)
                    self.skip_research(sid,{**mt,"data":md},note)
            d.update(disposition="budget_skipped",budget=note,reason=f"Stage budget: {group} ${spent:.2f} spent (ceiling ${budget:.2f}); deep pass not run")
            self.store.set_task(tid,"done",d)
        elif choice=="defer":
            d.update(disposition="budget_deferred",budget=note,
                reason=f"Stage budget: {group} has ${spent:.2f} spent (ceiling ${budget:.2f}); not funded (raise the budget and Resume to continue)")
            self.store.set_task(tid,"budget_deferred",d)
            for x in (d.get("leads") or []) if t["stage"]=="screen" else (d.get("members") or []) if t["stage"]=="cluster" else []:
                lead=self.store.get_task(sid,x["id"])
                if lead and lead["state"]=="pending" and tid in (lead["data"].get("depends_on") or []):
                    ld=lead["data"];ld.update(disposition="budget_deferred",reason=d["reason"],budget=note)
                    self.store.set_task(lead["id"],"budget_deferred",ld)
        elif choice=="downgrade":
            plan=dict(d.get("plan") or {});plan.update(depth="focused",depth_cap="focused",budget_downgraded=True)
            d.update(plan=plan,budget=note);self.store.set_task(tid,"pending",d)
            self.log(sid,f"{t['stage']}: {d.get('name','lead')} downgraded deep -> focused to stay within the {group} budget "
                f"(${spent:.2f} of ${budget:.2f} spent)")
        else:self.skip_research(sid,t,note)
        return True
    def trim_corrections(self,sid,busy=()):
        """Audit corrections queued before corrections scaled with impact: a low/medium lead's reopened TryHarder or
        ZeroDayEater closes as if it found nothing new (exploit proof for a live candidate, else the closed-lead audit,
        whose next violation leaves the lead open for manual review). Critical/high and exhaustive corrections run."""
        trimmed=0
        for t in self.store.tasks(sid):
            d=t["data"];plan=d.get("plan") or {}
            if (t["state"]!="pending" or t["id"] in busy or t["stage"] not in ("tryharder","escalate")
                    or not d.get("correction_generation") or plan.get("policy")=="exhaustive"):continue
            band=impact_band(plan.get("impact_rung") if type(plan.get("impact_rung")) is int else lead_rung(d))
            if band=="high":continue
            self.skip_research(sid,t,None,quiet=True,reason=f"Audit correction for a {band}-impact lead: {t['stage']} not reopened")
            trimmed+=1
        if trimmed:self.log(sid,f"Audit corrections: {trimmed} queued low/medium TryHarder/ZeroDayEater re-runs closed; their leads go to exploit proof or audit")
    def skip_research(self,sid,t,note,quiet=False,reason=None):
        """Close a tryharder/escalate task the stage budget cannot fund and route its thread on as if the stage found
        nothing new: live candidates go to exploit proof and independent review, otherwise the lead is audited."""
        s=self.store.session(sid);d=t["data"];stage=t["stage"];thread=d.get("thread",t["id"])
        live=[f for f in self.store.records("findings",sid) if f.get("thread")==thread and f.get("status") not in ("refuted","dropped")]
        if note is not None:d["budget"]=note
        d.update(disposition="budget_skipped" if note is not None else "correction_trimmed",
            reason=reason or f"Stage budget: {stage} not run (${note['spent_usd']:.2f} of ${note['budget_usd']:.2f} spent on {note['group']})")
        plan=dict(d["plan"]) if d.get("plan") is not None else None
        if plan is not None:
            route=[x for x in plan.get("route") or [] if x!=stage]
            if live:plan.update(route=route+["reproduce"],review="merged",test_runtime=bool(s["options"].get("test_image")),candidate_ids=sorted({f["id"] for f in live}))
            else:plan.update(route=route,review="audit")
            d["routing"]={"route":plan["route"],"review":plan["review"],"depth":plan.get("depth")}
        if live:
            nd={"name":d.get("name","Boundary"),"question":d.get("question"),"depends_on":[t["id"]],"entrypoint":d.get("entrypoint"),
                "evidence":d.get("evidence",[]),"files":d.get("files",[]),"thread":thread,"turn":0,"observations":[],
                "initial_result":{"reason":d["reason"],"disposition":d["disposition"]},"correction_generation":d.get("correction_generation",0),
                "hypothesis_signature":d.get("hypothesis_signature"),"reuse_allowed":d.get("reuse_allowed",False),
                "invalidated_records":d.get("invalidated_records",[]),**{k:d[k] for k in ("site","pairs","hops","sink","entrypoints","questions") if d.get(k)}}
            if plan is not None:nd["plan"]=plan
            self.store.task(sid,"reproduce",nd,key=t["id"])
        else:d["audit"]="pending"
        self.store.set_task(t["id"],"done",d)
        if not quiet:self.log(sid,f"{stage}: {d.get('name','lead')} skipped by the {note['group']} budget; "+("exploit proof next" if live else "closed for independent audit"))
    # ---- batched research (comet/batch.py) ---------------------------------------------------------------------
    @staticmethod
    def batched_request(s,stage,d,turn,batched):
        """The journal entry for applying a lead's part of a batched answer (no model call; deterministic, so a crash
        between saving and applying it resumes into the same action)."""
        return {"prompt":"BATCHED ANSWER: this lead's part of one batched call, applied without a new model call."
                "\nCONTEXT DATA:\n"+json.dumps({"source_packet":[]}),
            "model":s["expert"] if stage=="escalate" else s["primary"],"params":[],"skill_version":VERSION,"stage":stage,
            "batched":{"carrier":batched.get("carrier"),"action":batched.get("action")},
            "continuation":{"turn":turn,"retry_generation":d.get("retry_generation",0),"batch":batched.get("carrier"),
                "attempt":d.get("batch_attempts",0)}}
    def batch_members(self,sid,task):
        """Members still waiting on this batch (a member closed or re-routed meanwhile is left out)."""
        out=[]
        for m in task["data"].get("members") or []:
            mt=self.store.get_task(sid,m["id"])
            if mt and mt["state"]=="pending" and task["id"] in (mt["data"].get("depends_on") or []):out.append(mt)
        return out
    def batch_outstanding(self,sid,task,d):
        given=d.get("batch_results") or {}
        return [m["id"] for m in self.batch_members(sid,task) if m["id"] not in given]
    def batch_context(self,sid,task,s,source,shared):
        """One packet for the whole batch: every lead's entry, sink and hop windows first, then each lead's own notes."""
        kind=task["stage"];d=task["data"]
        invalid=invalidated_records(shared)
        current=[r for r in active_records(shared) if r["id"] not in invalid]
        findings=[f for f in self.store.records("findings",sid) if f.get("status") not in ("refuted","dropped")]
        leads=[];groups=[[],[],[],[]];visible=[]
        for m in self.batch_members(sid,task):
            md=m["data"];thread=md.get("thread",m["id"])
            mine=effective_records(m,shared,s)
            own=[r for r in current if r.get("thread")==thread]
            found=[f for f in findings if f.get("thread")==thread]
            leads.append(lead_view(kind,m,mine,own,found))
            exploits=[r for r in own if r["kind"]=="EXPLOIT"]
            for i,g in enumerate(research_windows(source,m["stage"],md,None,[],own[-6:],exploits,found)):groups[i]+=g
            visible+=[{k:v for k,v in f.items() if k in BRIEF_FINDING_FIELDS and v not in (None,"",[])} for f in found[:2]]
        excerpts=pack_windows(source,groups,d.get("source_chars") or BATCH_SOURCE_CHARS)
        configured=bool(s["options"].get("test_image"))
        view={"name":d.get("name"),"leads":leads,"lookups_max":d.get("lookups_max") or BATCH_TOOL_LOOKUPS,"observations":visible_observations(d,excerpts)}
        context={"stage":kind,"task":view,"scope":s["scope"]|{"repo":s["repo"],"source_digest":s.get("source_digest")},
            "paths":self.store.paths(sid),"source_packet":excerpts,"repository_inventory_count":len(source.index),
            "missing_contract":[],"completed_slots":[],"findings":visible[:12],
            "test_execution":{"configured":configured}}
        if s.get("note"):context["operator_focus"]=s["note"]
        return context
    def next_task_view(self,sid,mt,stage):
        """The task a member's next stage will become (same deterministic id), for checking that part of a merged answer."""
        md=mt["data"];plan=escalate_plan(md.get("plan"))
        data={k:md[k] for k in ("name","files","site","pairs","hops","sink","entrypoints","questions","evidence","hypothesis_signature") if md.get(k)}
        data.update(thread=md.get("thread",mt["id"]),plan=plan,turn=0,observations=[])
        return {"id":digest([sid,stage,mt["id"]]),"stage":stage,"state":"pending","data":data}
    def batch_preview(self,sid,task,source,answer):
        """Check a batched answer lead by lead, exactly as each lead's own task will apply its part."""
        kind=task["stage"];given={**(task["data"].get("batch_results") or {}),**leads_of(answer)}
        # Leads listed in problems or outstanding keep a host-tool run open; everything else is accepted as sent.
        out={"leads_complete":0,"problems":[],"outstanding":[]}
        owned={"investigate":("PATH","BEDROCK","TRIAGE","EXPLOIT"),"tryharder":("TH","TRIAGE","EXPLOIT"),"escalate":("LAB","CHECK","BEDROCK","EXPLOIT")}
        for mt in self.batch_members(sid,task):
            entry=given.get(mt["id"])
            if entry is None:out["outstanding"].append(mt["id"]);continue
            plan=mt["data"].get("plan") or {}
            parts=split(kind,mt["stage"],entry,anchor(mt["data"]),owes_checks(plan) if mt["stage"]=="tryharder" else True)
            report={};blocking=False
            for stage,part in parts.items():
                target=mt if stage==mt["stage"] else self.next_task_view(sid,mt,stage)
                self._answer_leads=[]
                r=self._preview(sid,target["id"],source,expand_compact(part),task=target)
                keep={k:v for k,v in r.items() if v and k in ("rejected_records","rejected_findings","missing","problems","notes")}
                if keep:report[stage]=keep
                if r.get("missing") or r.get("problems") or r.get("rejected_findings") or any(
                        str(x.get("kind","")).upper() in owned[stage] for x in r.get("rejected_records") or []):blocking=True
            if blocking:out["problems"].append({"lead":mt["id"],**report})
            else:out["leads_complete"]+=1
        return out
    def apply_batch(self,sid,task,d,results,action):
        """Hand each member its part of the batched answer; it is applied when that member's task runs."""
        kind=task["stage"];applied=0;without=0
        for mt in self.batch_members(sid,task):
            md=mt["data"];md["depends_on"]=[x for x in md["depends_on"] if x!=task["id"]];md.pop("batch_task",None)
            entry=results.get(mt["id"])
            if entry:
                plan=md.get("plan") or {}
                parts=split(kind,mt["stage"],entry,anchor(md),owes_checks(plan) if mt["stage"]=="tryharder" else True)
                carried={k:{"carrier":task["id"],"action":action["id"],"answer":v} for k,v in parts.items()}
                md["batch_answer"]=carried.pop(mt["stage"],None)
                if carried:md["batch_next"]=carried
                if not md["batch_answer"]:md.pop("batch_answer")
                applied+=1
            else:
                md["batch_attempts"]=md.get("batch_attempts",0)+1;without+=1
            self.store.set_task(mt["id"],"pending",md)
        d["batch_summary"]={"applied":applied,"without_answer":without}
        if without:self.log(sid,f"{kind}: {d.get('name','batch')}: {without} leads had no answer; they join a later batch")
    def release_batches(self,sid,tasks):
        """A batch set aside (unaccepted or no answer after its retries) releases its leads to a later batch, or to
        their own calls after BATCH_ATTEMPTS. The batch itself is closed as released, never re-run."""
        changed=False;byid={t["id"]:t for t in tasks}
        for c in tasks:
            if c["stage"] not in CARRIER_STAGES or c["state"]!="blocked":continue
            for m in c["data"].get("members") or []:
                mt=byid.get(m["id"])
                if mt and mt["state"]=="pending" and c["id"] in (mt["data"].get("depends_on") or []):
                    md=mt["data"];md["depends_on"]=[x for x in md["depends_on"] if x!=c["id"]];md.pop("batch_task",None)
                    md["batch_attempts"]=md.get("batch_attempts",0)+1
                    self.store.set_task(mt["id"],"pending",md)
            cd=c["data"];cd.update(disposition="released",reason="Set aside: "+str(cd.get("reason") or "")[:300]+"; its leads continue in later batches or on their own")
            self.store.set_task(c["id"],"done",cd);changed=True
            self.log(sid,f"{c['stage']}: {cd.get('name','batch')} set aside; its leads continue in later batches or on their own")
        return changed
    @staticmethod
    def batch_upstream(kind,tasks,running_ids):
        """Whether work still open can add leads to this kind of batch (so a small batch waits for company)."""
        # Parts of earlier batches still to be applied can be rejected, and those leads join a later batch.
        if any(t["state"]=="pending" and t["data"].get("batch_answer") and kind_of(t["stage"])==kind for t in tasks):return True
        if kind=="cluster":
            return any((t["stage"]=="screen" and t["state"]=="pending") or t["id"] in running_ids and t["stage"]=="screen" for t in tasks)
        return any(t["state"]=="pending" and t["stage"] in ("screen","cluster","investigate") for t in tasks) or any(
            t["id"] in running_ids and t["stage"] in ("screen","cluster","investigate") for t in tasks)
    def plan_batches(self,sid,tasks,done_ids,running,mapping_busy):
        """Group leads that share code into batched calls, sized so each stage lands near its dollar target.

        Returns (changed, ids held back): a small batch waits while upstream work can still add leads to it."""
        s=self.store.session(sid);options=s.get("options",{})
        if options.get("batching") is False or options.get("map_only"):return False,set()
        if self.release_batches(sid,tasks):return True,set()
        # Cheap pre-check before reading the open actions: anything that could join a batch at all?
        if not any(t["state"]=="pending" and kind_of(t["stage"]) and not t["data"].get("batch_task") and not t["data"].get("batch_answer")
                for t in tasks):return False,set()
        started={a["task"] for a in self.store.actions(sid,uncommitted=True)}
        running_ids={t["id"] for _,t in running.values()}
        screening=not (options.get("screening") is False or options.get("depth_policy")=="exhaustive")
        budgets=stage_budgets(s);costs=None;hold=set();changed=False
        for kind in CARRIER_STAGES:
            if kind=="cluster" and mapping_busy:continue
            pool=[t for t in tasks if kind_of(t["stage"])==kind and t["id"] not in running_ids and eligible(t,done_ids,started,screening)]
            if not pool:continue
            if costs is None:costs=self.store.task_costs(sid)
            group=BUDGET_GROUP[kind];target=budgets.get(group)
            spent=sum(costs.get(t["id"],0) or 0 for t in tasks if BUDGET_GROUP.get(t["stage"])==group)
            ratio=learned_ratio([t for t in tasks if t["stage"]==kind],costs)
            arrivals=expected_arrivals("tryharder",tasks,screen_survival(tasks)) if kind=="deep" else 0.0
            size,projected=choose_size(kind,len(pool)+arrivals,spent,target,ratio)
            if kind=="deep" and target is not None and projected is not None and projected>target:
                pool,demoted=self.demote_medium(sid,pool,projected-target,per_lead_cost(kind,size,ratio),spent,target,ratio)
                changed=changed or bool(demoted)
                if not pool:continue
            upstream=self.batch_upstream(kind,tasks,running_ids)
            made=0;carried=0
            for group_tasks in pack(pool,size):
                if len(group_tasks)<BATCH_MIN or (upstream and len(group_tasks)<min(size,4)):
                    # Too small to share a call: wait for company while upstream is busy, else run on its own.
                    if upstream:hold.update(t["id"] for t in group_tasks)
                    continue
                self.create_batch(sid,kind,group_tasks);made+=1;carried+=len(group_tasks)
            if made:
                changed=True
                self.log(sid,f"{kind}: {carried} leads batched into {made} calls of up to {size} (stage {group}: ${spent:.2f} spent"
                    +(f", projected ${projected:.2f} of a ${target:.2f} target" if target is not None and projected is not None else "")+")")
        return changed,hold
    def create_batch(self,sid,kind,members):
        rungs=[r for r in ((t["data"].get("plan") or {}).get("impact_rung") if t["stage"]!="investigate" else lead_rung(t["data"]) for t in members) if type(r) is int]
        label={"cluster":"Batched investigation","deep":"Batched deep pass"}[kind]
        data={"name":f"{label} ({len(members)} leads)","members":[{"id":t["id"],"stage":t["stage"]} for t in members],
            "files":sorted({f for t in members for f in t["data"].get("files") or []})[:40],"turn":0,"observations":[],
            "impact_rung":max(rungs) if rungs else None,
            **dict(zip(("source_chars","lookups_max"),batch_budget([(t["data"].get("plan") or {}).get("impact_rung") if t["stage"]!="investigate" else lead_rung(t["data"]) for t in members]))),
            "priority":min((t["data"].get("priority") if type(t["data"].get("priority")) is int else 5) for t in members)}
        key=digest(["batch",kind,sorted((t["id"],t["data"].get("batch_attempts",0),t["data"].get("turn",0)) for t in members)])
        tid=self.store.task(sid,kind,data,key=key)
        for t in members:
            d=t["data"];d["depends_on"]=list(d.get("depends_on") or [])+[tid];d["batch_task"]=tid
            self.store.set_task(t["id"],"pending",d)
        return tid
    def demote_medium(self,sid,pool,excess,each,spent,target,ratio):
        """Over the target even at the largest batch size: the lowest-impact medium (tier C) threads skip the deep pass
        (they go on to exploit proof or independent audit), lowest rung first, until the projection fits. Needs
        measured batch costs first (no demotion on the prior alone)."""
        if ratio==1.0 or each<=0:return pool,0
        medium=sorted([t for t in pool if t["stage"]=="tryharder" and (t["data"].get("plan") or {}).get("tier")=="C"],
            key=lambda t:((t["data"].get("plan") or {}).get("impact_rung") or 0,t["id"]))
        n=min(len(medium),int(-(-excess//each)))
        if not n:return pool,0
        note={"decision":"demote","group":"tryharder","spent_usd":round(spent,4),"budget_usd":target,"at":now()}
        dropped={t["id"] for t in medium[:n]}
        for t in medium[:n]:self.skip_research(sid,t,note,quiet=True)
        self.log(sid,f"Budget: deep pass projected over its ${target:.2f} target; {n} medium-impact leads go straight to "
            "independent audit or exploit proof instead (lowest impact first)")
        return [t for t in pool if t["id"] not in dropped],n
    def confirmed_chain(self,sid,finding_id):
        return any(f.get("kind")=="chain" and f.get("reportable") is True and
                   finding_id in f.get("finding_ids",[]) for f in self.store.records("findings",sid))
