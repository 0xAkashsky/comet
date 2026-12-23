"""Offline scripted model, with intentionally simple evidence for a tiny fixture."""
import json
from comet.skills import CLS_CHECKS

TRACE=[{"file":"service.py","start":1,"end":2}]
MAPPING=("survey","outline","trace","sweep","coverage")
CANDIDATE={"title":"Missing object authorization","file":"service.py","line_start":2,
    "actor":"tenant user","boundary":"tenant","attacker_control":"document id","entrypoint":"service.py:1",
    "description":"No tenant predicate","impact":"Other tenant data","severity":"high","trace":TRACE}

# Triage profiles: DEEP keeps the full 18-lens/100-check depth for a reachable high-impact candidate.
DEEP={"attacker":"tenant_user","reachability":"traced","impact_rung":4,"signal":"strong","likelihood":"high",
    "lenses":[1,2,3,4,5,6],"dimensions":["authz","dataflow"]}
CLOSE={**DEEP,"impact_rung":2,"signal":"none","likelihood":"none"}
FOCUSED={**DEEP,"impact_rung":3,"signal":"weak","likelihood":"medium"}

def record(kind,key,triage=None):
    data={"status":"observed"}
    if kind=="PATH":data.update(hypothesis="Object lookup without tenant predicate",falsifier="Caller checks ownership")
    if kind=="BEDROCK":data.update(assumption="lookup is tenant scoped",enforcer="service.py:2",
        counterexample="other tenant id",path="service.py:1 -> service.py:2",blast="tenant read",
        fix="scope lookup",test_plan="two tenants, denied foreign object")
    if kind=="TH":data.update(hypothesis="Inspect lens "+key+" against document lookup",falsifier="authoritative guard",
        result="source examined, no runtime claim",yield_=0,method="source_trace");data["yield"]=0
    if kind=="LAB":data.update(hypothesis="foreign id",setup="two tenants",twist="swap document id",
        if_true="foreign data",if_false="denial")
    if kind=="CHECK":data["score"]="ok"
    if kind=="SATURATION":data.update(new_facts=0,frontier="tiny fixture source")
    if kind=="CLS":data.update({k:True for k in CLS_CHECKS})
    if kind=="TRIAGE":data.update(triage or DEEP)
    if kind=="EXPLOIT":data.update(entrypoint="service.py:1",attacker="tenant_user",preconditions=["two tenants exist"],
        steps=[{"file":"service.py","start":1,"end":1,"fact":"handler accepts document id"},
               {"file":"service.py","start":2,"end":2,"fact":"lookup without tenant predicate"}],
        missing_control="tenant ownership predicate on lookup",effect="read another tenant's document",production_likelihood="high",
        request="GET /documents/<foreign-document-id> HTTP/1.1\nHost: <host>\nCookie: session=<tenant-a-session>",
        manual_steps=["Create documents in tenants A and B","Sign in as a tenant A user","Request tenant B's document id","Expect 403; the vulnerable build returns it"])
    if kind=="OBS":data.update({k:True for k in ("paths","lenses","checks","claims","contradictions","chains")})
    return {"kind":kind,"key":key,"summary":"Fixture evidence for "+kind+":"+key,"data":data,"evidence":[dict(e) for e in TRACE]}

class WorkflowFake:
    def __init__(self,candidate=False,boundaries=None,fold=True,batch_size=24,triage=None,report=False):
        self.calls=0;self.requests=[];self.candidate=candidate;self.boundaries=boundaries;self.fold=fold;self.batch_size=batch_size
        self.triage=triage or DEEP;self.report=report
    def models(self):return [{"id":"composer-2.5","variants":[]}]
    def cancel(self,sid):return []
    def run(self,request,action,store,sid,stop):
        assert request["model"]=="composer-2.5"
        self.calls+=1;self.requests.append(request)
        c=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1]);stage=c["stage"]
        if stage in MAPPING:
            # Mapping packets already carry their source; the fake answers from the packet like a model would.
            return {"text":json.dumps(self.mapping(stage,c)),"usage":{"input_tokens":100,"output_tokens":30}}
        if stage in ("cluster","deep"):
            return {"text":json.dumps(self.batch(stage,c)),"usage":{"input_tokens":100,"output_tokens":30}}
        if stage=="reproduce" and not c["test_plans"]:
            obj={"action":"propose_test","finding_id":c["findings"][0]["id"],"test_source":"assert False",
                "assertion":"Fixture only: foreign tenant access denied","fixed_files":{"service.py":"pass\n"}}
        elif not store.records("evidence",sid):obj={"action":"read","file":"service.py","start":1,"end":2}
        elif c["missing_contract"]:
            slots=c["missing_contract"][:self.batch_size]
            if stage=="closure":slots=slots[:1]
            obj={"action":"record","records":[record(*s.split(":",1),triage=self.triage) for s in slots]}
            if self.fold and len(slots)==len(c["missing_contract"]):obj.update(self.finished(stage,c))
        else:
            obj=self.finished(stage,c)
        return {"text":json.dumps(obj),"usage":{"input_tokens":100,"output_tokens":30}}
    def batch(self,stage,c):
        """A batched call answered lead by lead, each entry exactly what that lead owes."""
        leads=[]
        for lead in c["task"]["leads"]:
            if stage=="cluster":
                slots=lead.get("missing") if lead.get("missing") is not None else ["PATH:1","PATH:2","PATH:3","BEDROCK:contract","TRIAGE:exploitability"]
                entry={**{k:v for k,v in self.finished("investigate").items() if k!="action"},
                    "records":[record(*s.split(":",1),triage=self.triage) for s in slots]}
                if len(lead.get("pairs") or [])>1:
                    entry["pairs"]=[{"entrypoint":p["entrypoint"],"verdict":"refuted","reason":"fixture verdict"} for p in lead["pairs"]]
            else:
                owes=lead.get("owes") or {}
                recs=[record("TH",str(n)) for n in owes.get("lenses",[])]
                if owes.get("lab"):recs.append(record("LAB","prediction"))
                passes=range(1,11) if "every dimension" in owes.get("deep_passes","") else (1,2,9)
                recs+=[record("CHECK",f"{d}:{i}") for d in owes.get("dimensions",[]) for i in passes]
                recs+=[record(*s.split(":",1)) for s in owes.get("missing",[])]
                entry={"disposition":"completed","reason":"fixture deep pass","evidence":TRACE,"records":recs}
            leads.append({"id":lead["id"],**entry})
        return {"action":"done","leads":leads,"summary":"fixture batch"}
    def boundary_list(self):
        if self.boundaries is not None:
            # Every mapped flow starts at an entrypoint; the fixture's handler is service.py:1.
            return [{"exposure":"tenant_user","impact_rung":4,"entrypoints":["service.py:1"],**b} for b in self.boundaries]
        return [{"name":"read document","actor":"tenant user","boundary":"tenant","files":["service.py"],
            "entrypoints":["service.py:1"],"sink":"service.py:2","exposure":"tenant_user","impact_rung":4,
            "question":"Foreign tenant document?","evidence":TRACE,
            "hops":[{"file":"service.py","start":1,"end":1,"fact":"handler takes a document id"},
                    {"file":"service.py","start":2,"end":2,"fact":"lookup by id only"}]}] if self.candidate else []
    def mapping(self,stage,c):
        """Answers for the five mapping stages, derived from the packet (fixture repositories are tiny)."""
        task=c["task"];why="fixture review: no request handling, external input or dangerous operation here"
        done={"action":"done","summary":"fixture mapping answer"}
        if stage=="survey":
            files=sorted({e["file"] for e in c["source_packet"]})
            return {**done,"components":[{"name":"app","kind":"service","paths":files or ["."],"exposure":"tenant users",
                "reason":"fixture application"}],"conventions":[
                {"role":"entrypoint","name":"python handler","pattern":r"^def \w+\("},
                {"role":"sink","name":"keyed lookup","pattern":r"return \w+\[\w+\]"}],
                "critical_files":[],"auth_model":"fixture","no_entrypoints_reason":"fixture repositories may contain no handler",
                "no_sinks_reason":"fixture repositories may contain no keyed lookup sink"}
        if stage=="outline":
            hits={**{o["file"]:o.get("pattern_hits",[]) for o in c.get("outlines",[])},**c.get("pattern_hits_full_text",{})}
            out=[]
            for f in c.get("verdicts_outstanding") or task["files"]:
                rows=hits.get(f,[])
                entry=[{"line":h["line"],"what":h["convention"]} for h in rows if h["role"]=="entrypoint"]
                sinks=[{"line":h["line"],"what":h["convention"]} for h in rows if h["role"]=="sink"]
                out.append({"file":f,"verdict":"surface","entrypoints":entry,"sinks":sinks,"reason":"handler and lookup"} if entry or sinks
                    else {"file":f,"verdict":"no_surface","reason":why})
            return {**done,"files":out}
        if stage=="trace":
            obligations=c.get("obligations_outstanding",[])
            return {**done,"boundaries":self.boundary_list(),
                "entrypoint_reviews":[{"file":o["file"],"line":o["line"],"reason":"fixture: reviewed this entrypoint, no boundary beyond the listed ones"}
                    for o in obligations if o["kind"]=="entrypoint"],
                "controls":[{"file":o["file"],"line":o["line"],"what":"fixture control"} for o in obligations if o["kind"]=="control"],
                "reviewed_files":[{"file":o["file"],"verdict":"no_surface","reason":why} for o in obligations if o["kind"]=="file"]}
        if stage=="sweep":
            return {**done,"sinks":[{"id":s["id"],"verdict":"unreachable","reason":"fixture: no traced caller passes external input to this lookup",
                "evidence":[{"file":s["file"],"start":s["line"],"end":s["line"]}]} for s in c.get("sinks_outstanding",[])]}
        outstanding=set(c.get("outstanding",[]))
        return {**done,"files":[{"file":o["file"],"verdict":"confirmed","reason":why} for o in task.get("obligations",[]) if o["file"] in outstanding],
            "challenges":[{"id":x["id"],"verdict":"agree","reason":"fixture: sink is not reachable from input"} for x in task.get("challenges",[]) if x["id"] in outstanding]}
    def finished(self,stage,c=None):
        obj={"action":"done","reason":"fixture source conclusion","evidence":TRACE}
        leads=((c or {}).get("task") or {}).get("leads") or []
        if stage=="investigate":obj.update(disposition="candidate" if self.candidate else "refuted",findings=[CANDIDATE] if self.candidate else [])
        elif stage in ("tryharder","escalate"):obj["disposition"]="completed"
        elif stage=="observer":
            obj["verdict"]="OK"
            if leads:obj["audits"]=[{"thread":l["thread"],"verdict":"OK","enforcer_real":True,"triage_honest":True,
                "reason":"fixture audit: the cited enforcer is on every path"} for l in leads]
        elif stage=="validate" and self.report:obj.update(verdict="path_traced",classification="REPORT",severity="high",
            severity_reason="cross-tenant read of any document",security_boundary_crossed=True,incremental_impact="foreign tenant read",
            outcome_type="unauthorized_read",likelihood="realistic",production_exploitable=True)
        elif stage=="validate":obj.update(verdict="path_traced",classification="REAL")
        elif stage=="closure":obj["verdict"]="GOAL"
        return obj
