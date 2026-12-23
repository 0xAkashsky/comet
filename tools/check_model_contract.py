"""Opt-in ONE-call Composer protocol check on the bundled synthetic example only."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
from comet.cursor import Cursor
from comet.engine import Engine
from comet.source import Sources
from comet.state import Store,atomic,digest
from comet.skills import closure_gaps,effective_records

if "--allow-paid" not in sys.argv or os.environ.get("COMET_TEST_ONLY_COMPOSER")!="1":
    raise SystemExit("Requires --allow-paid and COMET_TEST_ONLY_COMPOSER=1; never used by the offline suite")
root=Path(__file__).resolve().parent.parent
class Once(Cursor):
    calls=0
    def run(self,*args):
        self.calls+=1
        if self.calls>1:raise AssertionError("No automatic second model call allowed")
        return super().run(*args)

with tempfile.TemporaryDirectory(prefix="comet-one-call-check-") as tmp:
    base=Path(tmp);repo=base/"example";shutil.copytree(root/"examples"/"tenant_fixture",repo)
    store=Store(base/"state");transport=Once(base/"bridge");engine=Engine(store,transport)
    session=engine.create(repo,primary="composer-2.5",expert="composer-2.5",note="Single-response contract check on our synthetic fixture. All fixture source is supplied. Return done with three PATH records (hypothesis/falsifier), a BEDROCK contract with ALL seven required data fields, and source-backed candidates if warranted. Do not run code, read again or claim runtime verification. Keep the response concise.")
    sid=session["id"];source=Sources(repo,store.output_dir(sid,"source"));source.inventory()
    store.patch(sid,source_digest=digest(source.index));atomic(store.session_dir(sid)/"inventory.json",source.index)
    ranges=[{"file":f,"start":1,"end":len(source.text(f).splitlines())} for f in source.index]
    tid=store.task(sid,"investigate",{"name":"tenant authorization","files":list(source.index),"source_ranges":ranges,"actor":"authenticated tenant user","boundary":"tenant ownership","question":"Can a tenant user read another tenant's document through read_document?"})
    stop=threading.Event()
    def timeout():stop.set();transport.cancel(sid)
    timer=threading.Timer(90,timeout);timer.start()
    try:
        engine.step(sid,store.tasks(sid)[0],source,stop)
        task=store.tasks(sid)[0];findings=store.records("findings",sid)
        passed=task["state"]=="done" and not closure_gaps("investigate",effective_records(task,store.workflow(sid))) and bool(findings) and not any(f["reportable"] for f in findings)
        report={"passed":passed,"model":"composer-2.5","calls":transport.calls,"task_state":task["state"],"candidate_leads":len(findings),"usage":store.usage(sid),"reason":task["data"].get("reason"),"notice":"Single synthetic protocol check; not a finding-accuracy benchmark"}
        atomic(root/".state"/"model-contract-check.json",report)
        print(json.dumps(report,indent=2))
        if not passed:raise SystemExit(1)
    finally:timer.cancel();transport.close()
