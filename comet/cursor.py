"""Cursor-only transport with explicit idempotency and exposed-event persistence."""
import dataclasses
import json
import os
from pathlib import Path
import threading
import uuid
import time
from .state import now
from .source import redact
from .state import Paused, QuotaStop, ReconciliationRequired

STREAM_DELTAS=("assistant","thinking")
# The one built-in tool enabled for host-tool runs: it invokes the host's own custom tools (MCP) and nothing else.
TOOL_ACCESS=("mcp_tool_call",)
# Model attempts in a row with no saved checkpoint before the host stops a run the bridge keeps re-sending.
NO_PROGRESS_ATTEMPTS=3
QUOTA_WORDS=("usage limit","quota","monthly limit")

def plain(value):
    if dataclasses.is_dataclass(value): return plain(dataclasses.asdict(value))
    if isinstance(value,dict):return {k:plain(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):return [plain(v) for v in value]
    if hasattr(value,"value"):return value.value
    if isinstance(value,(str,int,float,bool)) or value is None:return value
    return str(value)

def credential():
    if os.environ.get("CURSOR_API_KEY"):return os.environ["CURSOR_API_KEY"]
    p=Path.home()/".config/comet2/credentials.env"
    if p.exists():
        for line in p.read_text().splitlines():
            if line.startswith("CURSOR_API_KEY="):return line.split("=",1)[1].strip()
    raise ValueError("Set CURSOR_API_KEY or ~/.config/comet2/credentials.env")

def reap_orphan_bridges(state_root):
    """Stop Cursor bridge processes left behind by an earlier Comet server for THIS state root.

    A bridge is an orphan when no Python process is among its ancestors (its server was killed without
    closing it). Bridges of a live Comet process, other state roots or other tools are never touched."""
    proc=Path("/proc")
    if not proc.is_dir():return []
    marker=str(state_root)
    def info(pid):
        try:
            cmd=(proc/str(pid)/"cmdline").read_bytes().split(b"\0")
            ppid=int((proc/str(pid)/"stat").read_text().rsplit(")",1)[1].split()[1])
            return [c.decode(errors="replace") for c in cmd if c],ppid
        except (OSError,ValueError,IndexError):return None
    reaped=[]
    for entry in proc.iterdir():
        if not entry.name.isdigit() or int(entry.name)==os.getpid():continue
        row=info(entry.name)
        if not row:continue
        cmd,ppid=row
        if not any("cursor-sdk-bridge" in c for c in cmd) or "--state-root" not in cmd:continue
        if cmd[cmd.index("--state-root")+1:cmd.index("--state-root")+2]!=[marker]:continue
        parent=ppid;owned=False
        for _ in range(64):
            if parent<=1:break
            up=info(parent)
            if not up:break
            if any(Path(c).name.startswith("python") for c in up[0][:1]):owned=True;break
            parent=up[1]
        if owned:continue
        try:
            import signal
            os.kill(int(entry.name),signal.SIGTERM);reaped.append(int(entry.name))
        except OSError:pass
    return reaped

class Cursor:
    # Transport contract (comet/transport.py): profile saved with each assessment.
    name="cursor"
    label="Cursor research"
    account_label="Cursor"
    supports_tools=True
    def __init__(self, root):
        import cursor_sdk as cs
        self.cs=cs
        self.key=credential()
        self.root=Path(root)
        self.root.mkdir(parents=True,exist_ok=True)
        self.reaped=reap_orphan_bridges(self.root/"bridge")
        # Bridge runs outside source targets; project hooks and instructions aren't loaded.
        self.client=cs.CursorClient.launch_bridge(workspace=str(self.root),state_root=str(self.root/"bridge"),client_timeout=30)
        self.active={}
        self.lock=threading.RLock()
    def models(self):
        return [plain(x) for x in self.client.list_models(api_key=self.key)]
    def cancel(self, sid):
        with self.lock: runs=list(self.active.get(sid,[]))
        outcomes=[]
        for run in runs:
            ok,error=safe_cancel(run)
            outcomes.append({"run_id":getattr(run,"id",None),"acknowledged":ok,**({"error":error} if error else {})})
        return outcomes
    def cancel_remote(self, remote):
        """Cancel one saved run by its identifiers (explicit retry). Raises when the bridge refuses."""
        self.client.get_run(remote["run_id"]).cancel()
    def _custom_tools(self, tools):
        """Host tools as SDK custom tools; each call runs in this process and checkpoints the run."""
        out={}
        for name,spec in tools.specs().items():
            out[name]=self.cs.CustomTool(execute=lambda args,ctx,n=name:tools.call(n,args),
                description=spec["description"],input_schema=spec["input_schema"])
        return out
    def _options(self, model, request, custom):
        local={"cwd":str(self.root),"setting_sources":[]}
        if custom:local["custom_tools"]=custom
        # Only the built-in that invokes host tools is enabled: no file, shell, web or edit tools.
        return self.cs.AgentOptions(model={"id":model,"params":request.get("params",[])},api_key=self.key,
            tools=list(TOOL_ACCESS) if custom else [],agents={},mcp_servers={},local=self.cs.LocalAgentOptions(**local))
    def run(self, request, action, store, sid, stop, tools=None):
        model=request["model"]
        if os.environ.get("COMET_TEST_ONLY_COMPOSER")=="1" and model!="composer-2.5":
            raise ValueError("Testing is restricted to composer-2.5")
        if action["state"] in ("received","committed"):
            return json.loads(action["response"])
        if stop.is_set():raise Paused()
        remote=json.loads(action["remote"]) if action.get("remote") else {}
        aid=action["id"]
        custom=self._custom_tools(tools) if tools is not None else None
        if tools is not None:
            def persist(partial):
                remote["partial"]=partial;store.remote(aid,remote)
            tools.bind(persist)
        recovered=False
        if tools is not None and (remote.get("run_id") or remote.get("phase")=="sending"):
            # A tool run's handlers lived in the process that sent it; never re-attach. Keep what it submitted.
            self._abandon(remote)
            partial=remote.get("partial") or {}
            return {"text":partial.get("text",""),"usage":{},"remote":remote,"status":"interrupted",
                    "transient":not partial.get("text"),"tool_evidence":partial.get("evidence",[]),
                    "error":"run interrupted before it finished; submitted progress kept"}
        if remote.get("run_id"):
            try:run=self.client.get_run(remote["run_id"]);recovered=True
            except Exception as e:raise ReconciliationRequired("Cannot recover saved Cursor run; no duplicate request sent") from e
        elif remote.get("phase")=="sending":
            try:runs=self.client.list_runs(remote["agent_id"],cwd=str(self.root),api_key=self.key).items
            except Exception as e:raise ReconciliationRequired("Cannot reconcile uncertain local send") from e
            if len(runs)!=1:raise ReconciliationRequired("Uncertain local send needs operator reconciliation; no replacement dispatched")
            run=runs[0];recovered=True;remote["run_id"]=run.id;store.remote(aid,remote)
        else:
            try:
                if remote.get("agent_id"):
                    agent=self.client.resume_agent(remote["agent_id"],self._options(model,request,custom))
                else:
                    remote.clear();remote.update(agent_id="",phase="creating")
                    store.remote(aid,remote)
                    agent=self.client.create_agent(self._options(model,request,custom))
                    remote["agent_id"]=agent.agent_id
                remote["phase"]="sending"
                store.remote(aid,remote)
                run=agent.send(request["prompt"],self.cs.SendOptions(model={"id":model,"params":request.get("params",[])}))
                remote["run_id"]=run.id
                store.remote(aid,remote)
            except Exception as e:
                text=redact(str(e))
                if any(x in text.lower() for x in QUOTA_WORDS):raise QuotaStop(text) from e
                raise ReconciliationRequired("Cursor dispatch uncertain; saved identifiers retained. " + type(e).__name__ + ": " + text[:300]) from e
        with self.lock:self.active.setdefault(sid,[]).append(run)
        buffered=[];last_flush=time.monotonic();deltas={}
        watch=RunWatch()
        try:
            if stop.is_set():
                safe_cancel(run);raise Paused()
            terminal=None
            stream=run.observe() if recovered else run.events()
            for event in stream:
                if stop.is_set():
                    safe_cancel(run)
                    raise Paused()
                obj=plain(event)
                if obj.get("kind")=="result" and obj.get("result"):terminal=obj["result"]
                message=obj.get("sdk_message") if obj.get("kind")=="sdk_message" else None
                if isinstance(message,dict):watch.see(message)
                # Token-by-token text/thinking deltas were ~99.8% of all saved rows (~1,700 per call) and the
                # final answer is already saved with the action, so only count them. Lifecycle, status, usage,
                # tool and result events are still persisted (exposed events only; never credentials).
                if isinstance(message,dict) and message.get("type") in STREAM_DELTAS:
                    deltas[message["type"]]=deltas.get(message["type"],0)+1;continue
                if obj.get("kind") in ("result","done") and deltas:
                    buffered.append((now(),{"kind":"stream_summary","delta_events":deltas}));deltas={}
                buffered.append((now(),json.loads(redact(json.dumps(obj,default=str)))))
                if len(buffered)>=128 or time.monotonic()-last_flush>=1 or obj.get("kind") in ("result","done"):
                    store.emit_batch(sid,"cursor",buffered);buffered=[];last_flush=time.monotonic()
                if terminal is None and watch.stalled():
                    # The bridge keeps re-sending the whole request without saving progress: stop paying for it.
                    safe_cancel(run)
                    buffered.append((now(),{"kind":"stall_guard","attempts":watch.attempts,"tool_calls":watch.tool_calls}))
                    return self._transient(remote,watch.usage(),tools,f"stalled: {watch.attempts} attempts without progress")
            if recovered and terminal is None:
                if getattr(run,"status",None)=="running":
                    raise ReconciliationRequired("Detached local run is not observable; no replacement dispatched")
            d=terminal if terminal is not None else plain(run.wait())
            status=run_status(d)
            usage=plain(d.get("usage") or getattr(run,"usage",None)) or watch.usage()
            if status in ("error","cancelled","expired"):
                text=str(d.get("error_message") or watch.message or d.get("result") or "")
                if any(x in text.lower() for x in QUOTA_WORDS):raise QuotaStop(redact(text))
                return self._transient(remote,usage,tools,status+": "+text,raw_status=str(d.get("status")))
            text=tools.final_text() if tools is not None else None
            payload={"text":text if text is not None else redact(d.get("result") or run.text()),"usage":usage,
                     "remote":remote,"status":str(d.get("status"))}
            if tools is not None:payload.update(tool_evidence=tools.evidence,tool_calls=tools.calls)
            return payload
        except (Paused,ReconciliationRequired,QuotaStop):raise
        except Exception as e:
            text=redact(str(e))
            if any(x in text.lower() for x in QUOTA_WORDS):raise QuotaStop(text) from e
            if isinstance(e,(ConnectionError,TimeoutError,OSError)) or type(e).__name__ in ("NetworkError","ReadError","ConnectError","RemoteProtocolError","PoolTimeout","ReadTimeout","ConnectTimeout"):
                raise ReconciliationRequired("Model stream disconnected; saved run identifiers retained. Resume to reconcile; no replacement call was dispatched") from e
            raise
        finally:
            if buffered:store.emit_batch(sid,"cursor",buffered)
            with self.lock:
                if run in self.active.get(sid,[]):self.active[sid].remove(run)
    def _transient(self,remote,usage,tools,reason,raw_status="interrupted"):
        """A run that ended without an answer. Anything already submitted through host tools is kept and applied;
        with nothing submitted the engine retries later, never as a model contract failure."""
        text=tools.final_text() if tools is not None else None
        payload={"text":text or "","usage":usage or {},"remote":remote,"status":raw_status,
                 "transient":not text,"error":redact(reason)[:400]}
        if tools is not None:payload.update(tool_evidence=tools.evidence,tool_calls=tools.calls)
        return payload
    def _abandon(self,remote):
        try:
            if remote.get("run_id"):safe_cancel(self.client.get_run(remote["run_id"]))
            elif remote.get("agent_id"):
                for run in self.client.list_runs(remote["agent_id"],cwd=str(self.root),api_key=self.key).items:safe_cancel(run)
        except Exception:pass
    def close(self):
        self.client.close()


class RunWatch:
    """Reads the event stream for progress. Each usage event closes one model attempt (the first send or a bridge
    resume); a completed host tool call is a saved checkpoint. Attempts with no checkpoint between them are the
    bridge re-sending the whole request after a stall."""
    def __init__(self):
        self.attempts=0;self.stale=0;self.tool_calls=0;self.progress=False;self.message="";self._usage=[]
    def see(self,message):
        kind=message.get("type")
        if kind=="tool_call" and str(message.get("status","")).lower() in ("completed","success","error","failed"):
            self.tool_calls+=1;self.progress=True
        elif kind=="usage":
            self.attempts+=1;self._usage.append(message.get("usage") or {})
            self.stale=0 if self.progress else self.stale+1
            self.progress=False
        elif kind=="status" and message.get("message"):self.message=str(message["message"])
    def stalled(self):
        return self.stale>=NO_PROGRESS_ATTEMPTS
    def usage(self):
        # An incomplete stream cannot establish a zero for a missing counter.
        total={}
        if not self._usage:return total
        for key,alias in (("input_tokens","inputTokens"),("output_tokens","outputTokens"),
                          ("cache_read_tokens","cacheReadTokens"),("reasoning_tokens","reasoningTokens")):
            count=0
            for u in self._usage:
                if not isinstance(u,dict):break
                value=u.get(key,u.get(alias))
                if isinstance(value,bool) or (isinstance(value,float) and not value.is_integer()):break
                try:value=int(value)
                except (TypeError,ValueError,OverflowError):break
                if value<0:break
                count+=value
            else:total[alias]=count
        return total


def run_status(result):
    """Normalise the bridge's lifecycle status (e.g. RUN_LIFECYCLE_STATUS_ERROR) to one short word."""
    s=str((result or {}).get("status") or "").upper()
    if "ERROR" in s or "FAIL" in s:return "error"
    if "CANCEL" in s:return "cancelled"
    if "EXPIR" in s:return "expired"
    if "FINISH" in s or "COMPLETE" in s or s in ("DONE","SUCCESS"):return "finished"
    return s.lower() or "unknown"


def safe_cancel(run):
    """Cancel a run; one that already finished or was already cancelled is not an error."""
    try:
        run.cancel();return True,None
    except Exception as e:
        return False,redact(type(e).__name__)
