"""Offline structural benchmark. No provider calls, prices or real-token estimates."""
import json
import os
from pathlib import Path
import sys
import threading

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT));sys.path.insert(0,str(ROOT/"tests"))
from test_core import CoreTests
from workflow_fixture import WorkflowFake,DEEP
from test_batch import BatchEngineTests,ScreenFake
from comet.skills import STAGE_BUDGETS, stage_budgets

UNLIMITED={group:None for group in STAGE_BUDGETS}


def measured(case,sid):
    metrics=case.store.efficiency(sid)
    usage=case.store.usage(sid)
    assert stage_budgets(case.store.session(sid))==UNLIMITED
    assert metrics["calls"]==usage["calls"]==case.transport.calls
    assert metrics["prompt_characters"]==sum(len(r["prompt"]) for r in case.transport.requests)
    # Compare path serialization on the very same requests, independent of temp directory length.
    old_size=len(json.dumps(case.store.paths(sid),ensure_ascii=False,separators=(",",":")))
    saved=sum(old_size-r["profile"]["context_fields"]["paths"] for r in case.transport.requests)
    return {**{k:metrics[k] for k in ("actions","calls","local_replays","prompt_characters")},
            "overhead":metrics["overhead"],"malformed_responses":metrics["malformed_responses"],
            "unfinished":sum(t["state"]!="done" or t["data"].get("disposition") in
                             ("unresolved","budget_deferred") for t in case.store.tasks(sid)),
            "host_path_characters_removed":saved,
            "stages":{k:{x:v[x] for x in ("calls","local_replays","prompt_characters","policy_characters","context_characters")}
                      for k,v in metrics["by_stage"].items()}}


def benchmark():
    if os.environ.get("COMET_TEST_ONLY_COMPOSER")!="1":
        raise RuntimeError("Offline benchmark requires COMET_TEST_ONLY_COMPOSER=1")
    case=CoreTests(methodName="test_checkpoint_and_completed_artifacts");case.setUp()
    try:
        model=WorkflowFake(candidate=True,triage={**DEEP,"impact_rung":6})
        session=case.session(model,stage_budgets=UNLIMITED);sid=session["id"]
        case.engine.run(sid,threading.Event())
        records=case.store.workflow(sid)
        counts={kind:sum(r["kind"]==kind for r in records) for kind in ("TH","CHECK")}
        assert counts=={"TH":18,"CHECK":100},counts
        assert case.store.session(sid)["status"]=="completed_with_warnings"
        assert not any(f.get("reportable") for f in case.store.records("findings",sid))
        result={"current":measured(case,sid)|{"required_checks":counts},
                "notice":"Scripted fixtures measure model runs and text size. They cannot measure provider savings or finding accuracy."}
    finally:case.tearDown()
    case=BatchEngineTests()
    case.setUp()
    try:
        sid,ids,tasks=case.run_batched(ScreenFake(),stage_budgets=UNLIMITED)
        assert all(tasks[tid]["state"]=="done" for tid in ids.values())
        result["batch"]=measured(case,sid)|{"fixture_leads":len(ids)}
        return result
    finally:case.tearDown()


if __name__=="__main__":
    os.environ["COMET_TEST_ONLY_COMPOSER"]="1"
    print(json.dumps(benchmark(),indent=2))
