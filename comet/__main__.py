import argparse
import os
from pathlib import Path
from .state import Store
from .cursor import Cursor
from .engine import Engine

def main():
    p=argparse.ArgumentParser(prog="comet")
    p.add_argument("command",choices=["web","scan","resume","doctor","test","prompts","recover","check-rules"])
    p.add_argument("--rules",help="JSON integer calculation rules for check-rules or scan")
    p.add_argument("--max-calls",type=int,help="Total model runs allowed across all stages and resumes. Zero allows local work only")
    p.add_argument("--port",type=int,default=8770)
    p.add_argument("--state-dir",default=os.environ.get("COMET_STATE_DIR",str(Path.home()/".local/share/comet2")),
        help="Application registry/SDK directory; new assessment data lives under <repo>/.comet/scans/<id>")
    p.add_argument("--repo");p.add_argument("--model",default=None,help="Primary model (Cursor default: composer-2.5)")
    p.add_argument("--expert",default=None,help="Expert model (Cursor default: composer-2.5; other providers: --model)")
    p.add_argument("--provider",default="cursor",choices=["cursor","openai","openai-compatible","anthropic","anthropic-compatible"],
        help="Model provider (default cursor). Keys: ~/.config/comet2/credentials.env or the environment; see docs/providers.md")
    p.add_argument("--session");p.add_argument("--finding-id");p.add_argument("--test-file");p.add_argument("--image")
    p.add_argument("--test-image",help="Opt in to bounded regression execution in this local digest-pinned Python image")
    p.add_argument("--blind-benchmark",action="store_true",help="Exclude BENCHMARK.md, ops/ground-truth.js and scripts/verify-catalog.js from the scan")
    p.add_argument("--map-scope",choices=["core","all"],default="core",help="core: map server-side application code only (default); all: also map client-only UI files")
    p.add_argument("--map-only",action="store_true",help="Stop after mapping: write mapping-coverage.json and boundaries, start no investigations")
    p.add_argument("--depth",choices=["adaptive","exhaustive"],default="adaptive",help="adaptive: triage sets depth per thread; exhaustive: 18 lenses and 100 checks everywhere")
    p.add_argument("--fixed-files",help="JSON map of pinned Python paths to fixed content; applied only in disposable sandbox")
    p.add_argument("--attempts",type=int,default=1)
    p.add_argument("--assertion",default="")
    p.add_argument("--output-dir",help="Output directory for offline prompt reference")
    p.add_argument("--dry-run",action="store_true",help="Inspect recovery without changing saved findings")
    p.add_argument("--no-batching",action="store_true",help="Research each lead in its own calls instead of batching leads that share code (costs several times more)")
    p.add_argument("--stage-budget",action="append",default=[],metavar="STAGE=DOLLARS",
        help="Research budget per stage (investigate, tryharder, escalate; default $10 each); 'none' for unlimited. Repeatable")
    args=p.parse_args()
    if args.rules and args.command not in ("scan","check-rules"):
        p.error("Use --rules with scan or check-rules. Resume uses the saved rules.")
    rules=None
    if args.rules:
        from .rules import load_rules
        try:rules=load_rules(args.rules)
        except (OSError,ValueError) as error:p.error(str(error))
    if args.max_calls is not None and (args.max_calls<0 or args.command not in ("scan","resume")):
        p.error("--max-calls needs scan or resume and a nonnegative total")
    if args.command=="resume" and not args.session:p.error("resume requires --session")
    if args.provider=="cursor":
        args.model=args.model or "composer-2.5";args.expert=args.expert or "composer-2.5"
    else:
        if args.command=="scan" and not args.model:p.error(f"--model is required with --provider {args.provider}")
        args.expert=args.expert or args.model
    if args.command=="check-rules":
        if not args.repo or not rules:p.error("check-rules requires --repo and --rules")
        import json
        from .rules import check_rules,local_reader
        try:result=check_rules(rules,local_reader(args.repo))
        except (OSError,ValueError) as error:p.error(str(error))
        print(json.dumps(result,indent=2))
        if result["counts"].get("mismatch"):raise SystemExit(1)
        if result["counts"].get("unknown"):raise SystemExit(2)
        return
    if args.command=="prompts":
        if not args.output_dir:p.error("prompts requires --output-dir")
        from .skills import export_prompts
        index=export_prompts(args.output_dir)
        print("Exported",len(index["prompts"]),"prompt templates to",Path(args.output_dir).resolve())
        return
    store=Store(args.state_dir)
    if args.command=="recover":
        if not args.session:p.error("recover requires --session")
        import json
        from .recovery import recover_assessment
        print(json.dumps(recover_assessment(store,args.session,apply=not args.dry_run),indent=2))
        if not args.dry_run:
            from .report import render
            render(store,args.session)
        return
    if args.command=="test":
        if not all((args.session,args.finding_id,args.test_file,args.image)):
            p.error("test requires --session --finding-id --test-file --image")
        from .sandbox import run_python_test
        import json
        record=run_python_test(store,args.session,args.finding_id,Path(args.test_file).read_text(encoding="utf-8"),args.image,
            fixed_files=json.loads(Path(args.fixed_files).read_text()) if args.fixed_files else None,
            attempts=args.attempts,assertion=args.assertion)
        print("Test record:",record["id"],record["status"]);return
    if args.command=="web":
        import socket
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            try:probe.bind(("127.0.0.1",args.port))
            except OSError:p.error(f"Port {args.port} is already in use. Stop the existing Comet process before starting this version.")
    if args.command=="web":
        # The console offers every configured provider; each scan runs on the one it was created with.
        from .router import Router
        try:transport=Router(lambda:Cursor(store.root/"cursor"),default=args.provider)
        except RuntimeError as error:p.error(str(error))
        if "cursor" in transport.errors:print("Cursor unavailable:",transport.errors["cursor"],flush=True)
    elif args.provider=="cursor":transport=Cursor(store.root/"cursor")
    else:
        from .openai_chat import OpenAIChat
        from .anthropic_messages import AnthropicMessages
        kind=AnthropicMessages if args.provider.startswith("anthropic") else OpenAIChat
        try:transport=kind(args.provider,store.root/args.provider)
        except ValueError as error:p.error(str(error))
    try:
        if args.command=="doctor" and args.provider!="cursor":
            print("Comet2 application registry:",store.root)
            print(f"{transport.label}: {transport.base_url}; credential: {'configured' if transport.key else 'none (allowed for this endpoint)'}")
            try:
                models=transport.models()
                print("Models available:",len(models),("(" + ", ".join(x["id"] for x in models[:8]) + (", ..." if len(models)>8 else "") + ")") if models else "")
            except ValueError as error:print("Models:",error)
            print("No model runs dispatched.")
        elif args.command=="doctor":
            models=transport.models()
            print("Comet2 application registry:",store.root)
            print("Cursor SDK: available; credential: configured")
            print("Composer available:",any(x["id"]=="composer-2.5" for x in models))
            print("No model runs dispatched.")
        elif args.command=="web":
            from .web import App,Server
            engine=Engine(store,transport);server=Server(("127.0.0.1",args.port),App(store,engine,transport))
            from .web import RUNTIME
            print(f"Comet: http://localhost:{args.port} ({RUNTIME['skill_version']}, build {RUNTIME['runtime_id']})",flush=True)
            if getattr(transport,"reaped",None):print(f"Stopped {len(transport.reaped)} orphaned Cursor bridge process(es) from an earlier run",flush=True)
            import signal
            def interrupt(*_):raise KeyboardInterrupt
            # kill/terminal close must still pause scans and close the bridge (otherwise node bridges are orphaned).
            for name in ("SIGTERM","SIGHUP"):
                if hasattr(signal,name):signal.signal(getattr(signal,name),interrupt)
            try:server.serve_forever()
            except KeyboardInterrupt:
                for name in ("SIGTERM","SIGHUP","SIGINT"):
                    if hasattr(signal,name):signal.signal(getattr(signal,name),signal.SIG_IGN)
                # Only live scans are paused; finished assessments keep their final status.
                for sid,worker in list(engine.threads.items()):
                    if worker.is_alive():engine.pause(sid,force=True)
                for worker in list(engine.threads.values()):worker.join(timeout=20)
            finally:server.server_close()
        else:
            if args.command=="scan" and not args.repo:p.error("--repo is required")
            engine=Engine(store,transport)
            budgets={}
            for item in args.stage_budget:
                stage,_,amount=item.partition("=")
                try:budgets[stage.strip()]=None if amount.strip().lower()=="none" else float(amount)
                except ValueError:p.error(f"--stage-budget {item!r}: expected STAGE=DOLLARS")
            if args.command=="resume":
                s=store.session(args.session)
                if not s:p.error("Unknown session")
                engine.resume(s["id"],budgets=budgets or None,max_calls=args.max_calls)
                try:engine.threads[s["id"]].join()
                except KeyboardInterrupt:
                    engine.pause(s["id"],force=True)
                    engine.threads[s["id"]].join()
            else:
                s=engine.create(args.repo,primary=args.model,expert=args.expert,test_image=args.test_image,blind_benchmark=args.blind_benchmark,depth_policy=args.depth,map_scope=args.map_scope,map_only=args.map_only,stage_budgets=budgets or None,batching=False if args.no_batching else None,max_calls=args.max_calls,rules=rules)
                import threading
                engine.run(s["id"],threading.Event())
            print("Session:",s["id"],"status:",store.session(s["id"])["status"])
            if store.session(s["id"]).get("error"):print(store.session(s["id"])["error"])
            print("Assessment files:",store.session_dir(s["id"]))
    finally:transport.close()
if __name__=="__main__":main()
