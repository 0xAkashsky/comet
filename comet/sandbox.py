"""Optional, explicit Docker regression-test execution; never runs code on the host."""
import json
import re
import subprocess
import tempfile
from pathlib import Path
import uuid
from .state import atomic,digest,now
from .source import redact

def propose_test(store,sid,obj,action_id,execute_image=None):
    """Durable model test proposal. Execution is opt-in per assessment."""
    finding_id=obj.get("finding_id")
    candidate=next((f for f in store.records("findings",sid) if f["id"]==finding_id),None)
    if candidate is None:
        raise ValueError("Test proposal needs a saved finding id")
    code=obj.get("test_source")
    if not isinstance(code,str) or not code or len(code)>32000:raise ValueError("Invalid test source")
    if not isinstance(obj.get("assertion"),str) or not obj["assertion"]:raise ValueError("Name the security assertion")
    attempts=obj.get("attempts",1)
    if type(attempts) is not int or not 1<=attempts<=10:raise ValueError("Attempts must be 1..10")
    fixed=obj.get("fixed_files",{})
    index=json.loads((store.session_dir(sid)/"inventory.json").read_text())
    if not isinstance(fixed,dict) or len(fixed)>10 or any(
        name not in index or not isinstance(text,str) or len(text)>100000
        for name,text in fixed.items()):raise ValueError("Fix overlay must contain bounded pinned files")
    runtime=obj.get("runtime") or ({".py":"python",".js":"node",".ts":"node",".jsx":"node",".tsx":"node"}.get(Path(candidate.get("file","")).suffix,"unsupported"))
    if not isinstance(runtime,str) or len(runtime)>40:raise ValueError("Invalid regression runtime")
    root=store.output_dir(sid,"test-plans")
    path=root/(action_id+".json")
    if path.exists():
        plan=json.loads(path.read_text())
        if plan.get("state")=="running":
            completed=next((t for t in store.tests(sid,finding_id) if t["id"]==action_id and t.get("status")=="completed"),None)
            if completed:
                plan.update(state="executed",test_record_id=completed["id"]);atomic(path,plan)
            else:
                from .state import ReconciliationRequired
                raise ReconciliationRequired("Test interrupted; inspect saved test before explicit retry")
        return {k:v for k,v in plan.items() if k not in ("test_source","fixed_files")}
    plan={"id":action_id,"finding_id":finding_id,"test_source":code,"assertion":obj["assertion"],
          "fixed_files":fixed,"attempts":attempts,"runtime":runtime,"state":"pending","at":now()}
    if runtime!="python" or any(not name.endswith(".py") for name in fixed):
        plan.update(state="unavailable",error="Native execution for this runtime/overlay is unsupported; plan saved without running it")
    atomic(path,plan)
    if execute_image and plan["state"]=="pending":
        plan["state"]="running";atomic(path,plan)
        try:
            record=run_python_test(store,sid,finding_id,code,execute_image,fixed_files=fixed,
                attempts=attempts,assertion=obj["assertion"],record_id=action_id)
            plan.update(state="executed",test_record_id=record["id"])
        except (FileNotFoundError,subprocess.CalledProcessError) as e:
            plan.update(state="unavailable",error=type(e).__name__+": local Docker runtime/image unavailable")
        atomic(path,plan)
    return {k:v for k,v in plan.items() if k not in ("test_source","fixed_files")}

def run_python_test(store,sid,finding_id,test_source,image,*,fixed_files=None,attempts=1,assertion="",record_id=None):
    if not image or not re.fullmatch(r"[^\s]+@sha256:[a-fA-F0-9]{64}",image):
        raise ValueError("Use an operator-provided, digest-pinned local Python image")
    if len(test_source)>32000:raise ValueError("Test source too large")
    if type(attempts) is not int or not 1<=attempts<=10:raise ValueError("Attempts must be 1..10")
    # No image pulls, no network, no target writes, no container engine socket.
    subprocess.run(["docker","image","inspect",image],check=True,capture_output=True)
    session=store.session(sid)
    if not session:raise ValueError("Unknown session")
    matching=[x for x in store.records("findings",sid) if x["id"]==finding_id]
    if not matching:raise ValueError("Unknown finding")
    root=store.session_dir(sid)
    store.output_dir(sid,"tests")
    index=json.loads((root/"inventory.json").read_text())
    fixed_files=fixed_files or {}
    if not isinstance(fixed_files,dict) or len(fixed_files)>10 or any(
        name not in index or not name.endswith(".py") or not isinstance(text,str) or len(text)>100000
        for name,text in fixed_files.items()):raise ValueError("Invalid fix overlay")
    tid=record_id or uuid.uuid4().hex
    if not tid.isalnum():raise ValueError("Invalid test record id")
    record_path=root/"tests"/(tid+".json")
    if record_path.exists():
        previous=json.loads(record_path.read_text())
        if previous.get("status")=="completed":return previous
        from .state import ReconciliationRequired
        raise ReconciliationRequired("Incomplete test execution requires explicit reconciliation")
    record={"id":tid,"finding_id":finding_id,"session":sid,"image":image,"started":now(),
            "status":"prepared","test_sha256":digest(test_source),"assertion":assertion,
            "source_digest":session.get("source_digest"),"attempts":attempts,
            "fixed_digest":digest(fixed_files) if fixed_files else None,"fixed_files":fixed_files,
            "test_source":test_source,"original_exit_codes":[],"fixed_exit_codes":[],"runs":[],
            "notice":"Observed test failure alone is not automatic proof of vulnerability"}
    atomic(root/"tests"/(tid+".json"),record)
    sandbox=store.output_dir(sid,"sandbox")
    with tempfile.TemporaryDirectory(prefix="test-",dir=sandbox) as tmp:
        tmp=Path(tmp);src=tmp/"source";src.mkdir()
        for name,meta in index.items():
            path=(src/name).resolve()
            if not path.is_relative_to(src.resolve()):raise ValueError("Invalid snapshot path")
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes((root/"source"/meta["sha256"]).read_bytes())
        (tmp/"regression.py").write_text(test_source)
        name="comet-test-"+tid
        cmd=["docker","run","--name",name,"--rm","--pull=never","--network=none","--read-only",
             "--cap-drop=ALL","--security-opt=no-new-privileges","--pids-limit=64","--memory=256m",
             "--cpus=1","--user=65534:65534","--tmpfs","/tmp:rw,noexec,nosuid,size=32m",
             "-v",str(src)+":/src:ro","-v",str(tmp/"regression.py")+":/regression.py:ro",
             "-w","/src",image,"python","-I","-B","/regression.py"]
        record["status"]="running";atomic(root/"tests"/(tid+".json"),record)
        try:
            # Same assertion against pinned and patched disposable copies, <=20 runs.
            for variant in ("original","fixed") if fixed_files else ("original",):
                if variant=="fixed":
                    for filename,text in fixed_files.items():(src/filename).write_text(text,encoding="utf-8")
                for attempt in range(attempts):
                    p=subprocess.run(cmd,capture_output=True,text=True,timeout=60)
                    record[variant+"_exit_codes"].append(p.returncode)
                    record["runs"].append({"variant":variant,"attempt":attempt+1,"exit_code":p.returncode,
                        "stdout":redact(p.stdout[-12000:]),"stderr":redact(p.stderr[-12000:])})
                    atomic(record_path,record)
            record.update(status="completed",exit_code=p.returncode,stdout=redact(p.stdout[-24000:]),stderr=redact(p.stderr[-24000:]))
        except subprocess.TimeoutExpired:
            record.update(status="timeout",exit_code=None)
        finally:
            subprocess.run(["docker","rm","-f",name],capture_output=True)
            record["finished"]=now();atomic(root/"tests"/(tid+".json"),record)
    store.emit(sid,"test",{"id":tid,"finding_id":finding_id,"status":record["status"]})
    f=matching[0]
    from .skills import queue_review
    review=queue_review(store,sid,f)
    store.emit(sid,"review_dirty",{"finding_id":finding_id,"test_record_id":tid,"review_task":review})
    if session["status"] in ("completed","completed_with_warnings"):
        store.patch(sid,status="paused",error="New host test evidence saved; resume independent review")
    return record
