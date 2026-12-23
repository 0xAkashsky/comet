"""Recover source-backed candidate leads from saved answers without any model calls."""
import json
from collections import Counter
from .skills import parse_response,candidate_leads,normalize_record,validate_record,supplied_citations
from .source import Sources
from .state import now


def recover_assessment(store,sid,*,apply=False):
    session=store.session(sid)
    if not session:raise ValueError("Unknown assessment")
    source=Sources(session["repo"],store.session_dir(sid)/"source")
    source.load(json.loads((store.session_dir(sid)/"inventory.json").read_text()))
    tasks={t["id"]:t for t in store.tasks(sid)}
    existing={f["id"]:f for f in store.records("findings",sid)};recovered={};errors=[];decoded=0;valid=0;quarantined=0
    for action in store.actions(sid):
        if not action.get("response"):continue
        request=json.loads(action["request"])
        try:
            obj=parse_response(json.loads(action["response"]).get("text",""));decoded+=1
            context=json.loads(request["prompt"].split("\nCONTEXT DATA:\n",1)[1])
        except (ValueError,KeyError,TypeError) as error:
            errors.append({"action":action["id"],"reason":str(error)});continue
        if context.get("scope",{}).get("source_digest")!=session.get("source_digest"):continue
        evidence=list(context.get("source_packet",[]))
        for observation in context.get("task",{}).get("observations",[]):
            if observation.get("file") and observation.get("text"):evidence.append(observation)
            evidence.extend(observation.get("excerpts",[]))
        task=tasks.get(action["task"],{});stage=request.get("stage",task.get("stage"))
        thread=task.get("data",{}).get("thread",action["task"])
        for f in candidate_leads(obj,stage,sid,thread,source,evidence):
            if f["id"] in existing:continue
            item=recovered.setdefault(f["id"],{**f,"recovered_from_actions":[],"recovery_notice":"Recovered source-backed lead; incomplete research records and runtime proof remain unverified"})
            if action["id"] not in item["recovered_from_actions"]:item["recovered_from_actions"].append(action["id"])
        for raw in obj.get("records",[]) if isinstance(obj.get("records",[]),list) else []:
            try:
                r=normalize_record(raw)
                validate_record(r,supplied_citations(source,r.get("evidence",[]),evidence),store.tests(sid))
                valid+=1
            except (ValueError,KeyError,TypeError,AttributeError):quarantined+=1
    result={"decoded_answers":decoded,"new_candidate_leads":len(recovered),"valid_record_shapes":valid,"quarantined_record_shapes":quarantined,
        "undecodable_answers":errors,"model_calls":0,"applied":apply,"notice":"Recovered leads are candidates only. No proof record or completed action is rewritten."}
    if apply:
        with store.db(sid) as db:
            for f in recovered.values():db.execute("INSERT OR IGNORE INTO findings VALUES(?,?,?)",(f["id"],sid,json.dumps(f)))
        store.forget_findings(sid)
        store.emit(sid,"recovery",result|{"at":now()})
        all_findings=store.records("findings",sid)
        store.patch(sid,stats={**session.get("stats",{}),"findings":len(all_findings),"findings_provisional":True,"severity":dict(Counter(f.get("severity","unknown") for f in all_findings)),"usage":store.usage(sid)})
        if any(t["state"]=="blocked" for t in tasks.values()):store.patch(sid,status="contract_error",error="Research stopped on host/model contract errors; saved source-backed leads recovered without model calls")
    return result
