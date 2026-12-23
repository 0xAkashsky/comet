import json
from collections import Counter
from .state import atomic,now
from .skills import reproduction,VERSION,invalidated_records,REPORTABLE_STATUSES,budget_summary
from . import __version__, policy

MAPPING_STAGES=("survey","outline","trace","sweep","coverage")

def load_triage(store,sid):
    try:d=json.loads((store.session_dir(sid)/"triage.json").read_text(encoding="utf-8"))
    except (OSError,ValueError):d={}
    d=d if isinstance(d,dict) else {}
    return {"reviewer":d.get("reviewer") if isinstance(d.get("reviewer"),dict) else {},
        "findings":d.get("findings") if isinstance(d.get("findings"),dict) else {},"updated_at":d.get("updated_at")}

def verified(s,f):
    return (s.get("options",{}).get("skill_version")==VERSION and f.get("reportable") is True
            and f.get("status") in REPORTABLE_STATUSES and not policy.report_gate(f,s.get("threat_profile")))

def priority(f):
    return f.get("severity") in ("critical","high") and f.get("likelihood")=="realistic"

def report_order(s,f):
    severity={"critical":0,"high":1,"medium":2,"low":3}
    return (not verified(s,f),not priority(f),severity.get(f.get("severity"),4),-(f.get("exploit_score") or 0))

def review_summary(s,shown,marks,usage):
    """Measure observed yield. No inferred reviewer decisions or implied recall."""
    proven=[f for f in shown if verified(s,f)]
    urgent=[f for f in proven if priority(f)]
    decisions=Counter()
    for f in urgent:
        mark=marks.get(f["id"])
        status=mark.get("status") if isinstance(mark,dict) else None
        decisions[status if status in ("valid","invalid","low_severity") else "unreviewed"]+=1
    valid=decisions["valid"]
    complete=(s.get("status") in ("completed","completed_with_warnings") and not decisions["unreviewed"]
              and usage["cost_complete"] and usage["cost_usd"] is not None)
    return {"shown":len(shown),"verified":len(proven),"priority":len(urgent),
            "priority_reviews":{k:decisions[k] for k in ("valid","invalid","low_severity","unreviewed")},
            "scan_usd_per_valid_priority":round(usage["cost_usd"]/valid,6) if complete and valid else None}

def mapping_summary(out,s,tasks):
    """Mapping coverage in brief; the per-file ledger is mapping-coverage.json."""
    try:summary=json.loads((out/"mapping-coverage.json").read_text(encoding="utf-8")).get("summary",{})
    except (OSError,ValueError):summary={}
    phases={stage:dict(Counter(t["state"] for t in tasks if t["stage"]==stage)) for stage in MAPPING_STAGES}
    return {"complete":bool((s.get("mapping") or {}).get("complete")),"step":(s.get("mapping") or {}).get("step"),
        "phases":phases,"ledger":"mapping-coverage.json" if summary else None,
        **{k:summary.get(k) for k in ("files","verdicts","read_depth","audited") if k in summary},
        **({"set_aside":summary.get("out_of_scope",{}).get("files",0)} if "files" in summary else {}),
        **({"open_questions":len(summary["open_questions"])} if summary.get("open_questions") else {})}

def scope_quality(session,mapping):
    """Reconcile the two selection stages without reading the inventory on every report refresh."""
    audit=(session.get("inventory_scope") or {}).get("audit")
    if not audit:return {"available":False}
    result={"available":True,"ledger":"inventory-scope.json",**audit}
    if "files" in mapping:
        result["selection_difference"]=audit["mapping_candidates"]-mapping["files"]-mapping["set_aside"]
        result["read_depth_difference"]=mapping["files"]-sum(mapping.get("read_depth",{}).values())
    return result


def scope_lines(audit):
    if not audit["available"]:
        return ["Inventory audit unavailable for this snapshot.",""]
    missing=audit["omitted"]
    dirs=audit["skipped_directories"]
    return ["### Source inventory","",
        f"The inventory encountered {audit['encountered_files']} files and skipped {sum(dirs.values())} directories. "
        "The contents of skipped directories are unknown.","",
        "| Inventory decision | Files |","|---|---:|",
        f"| Initial mapping candidates | {audit['mapping_candidates']} |",
        f"| Readable outside the initial selection | {audit['readable_outside_initial_scope']} |",
        f"| Excluded after classification | {audit['classified_excluded']} |",
        *[f"| {reason.replace('_',' ').capitalize()} | {count} |" for reason,count in sorted(missing.items())],
        "",f"{audit['confidence'].get('low',0)} classifications have low confidence, including "
        f"{audit['exceptions']} conflicting labels. See `inventory-scope.json` for reasons and `mapping-coverage.json` for final scope.","",
        *([f"**Read errors** affected {missing.get('unreadable',0)} files and {dirs.get('unreadable',0)} directories.",""]
          if missing.get("unreadable") or dirs.get("unreadable") else []),
        *(["**Coverage counts do not reconcile.** See `coverage.json` for the differences.",""]
          if any(audit.get(k) for k in ("unaccounted","selection_difference","read_depth_difference")) else [])]

def manual_verification(f):
    """Raw call and manual steps for an operator to verify a finding by hand; only when the research supplied them."""
    request=f.get("manual_request");steps=[s for s in f.get("manual_steps") or [] if isinstance(s,str) and s.strip()]
    if not request and not steps:return []
    out=["### Manual verification","",
        "_Derived from source and not executed by Comet. Replace the <placeholders>; run only against a system you are authorized to test._",""]
    if request:
        fence="```"
        while fence in request:fence+="`"
        out+=["**Raw request:**","",fence,request.rstrip(),fence,""]
    if steps:out+=["**Steps:**",""]+[f"{i}. {s.strip()}" for i,s in enumerate(steps,1)]+[""]
    return out


def threat_section(profile,ledger,held):
    """Threat policy, out-of-policy surface and the 'Not reported' appendix (after Workflow coverage, so the
    report view treats only the main body as findings)."""
    lines=[]
    if profile:
        lines += ["## Threat policy","",f"Product type: {profile.get('main_type','server')}"+
            (f"; opted in: {', '.join(profile['includes'])}" if profile.get("includes") else ""),""]
        for p,r in sorted(profile.get("types",{}).items()):
            lines.append(f"- {p}: in-scope attackers {', '.join(r['starts'])}; excluded preconditions {', '.join(r['excluded_preconditions']) or 'none'}")
        if profile.get("trust_anchors"):lines.append("- Trust anchors researched as perimeter leads: "+", ".join(a["name"] for a in profile["trust_anchors"]))
        if profile.get("learned"):lines.append("- Learned from your triage: "+", ".join(profile["learned"]))
        lines.append("")
    if ledger.get("total"):
        lines += ["## Out-of-policy surface","",f"{ledger['total']} traced flows were not opened as leads ({ledger['reopened']} reopened by a reachable trust anchor). "
            "Full list: out-of-policy.json.",""]+[f"- {n}: {r}" for r,n in ledger["by_reason"].items()]+[""]
    gate=ledger.get("gate") or {}
    if gate:
        lines += ["### Lead gate","","| Product type | Flows judged | Not researched | Kept: privileged label cited no check | Near the CVSS bar |",
            "|---|---|---|---|---|"]
        for p,c in sorted(gate.items()):
            n=c.get("judged",0);x=c.get("excluded",0)
            lines.append(f"| {p} | {n} | {x} ({round(100*x/n) if n else 0}%) | {c.get('kept_unverified',0)} | {c.get('near_bar',0)} |")
        lines += ["",f"Reopened by a reachable trust anchor: {ledger.get('reopened',0)}. A high 'kept' count means the tracer often "
            "labels flows privileged without citing the check; a high 'not researched' share for a product type is worth a spot check.",""]
    if ledger.get("near_bar"):
        lines += ["### Near the CVSS bar (manual review)","",f"{ledger['near_bar_total']} server-side flows scored 6.0-6.9 and were not researched. "
            "Review these by hand; re-scan with the matching opt-in if one is under-scored.",""]
        lines += [f"- CVSS {x.get('cvss')}: {x.get('name') or 'flow'} ({', '.join((x.get('entrypoints') or [])[:2])}; {x.get('attacker_start')}, "
            f"{x.get('outcome')})" for x in ledger["near_bar"]]+[""]
    if held:
        lines += ["## Not reported","",f"{len(held)} candidates are kept for the record but not reported: refuted, unlikely, or outside the threat policy.",""]
        lines += [f"- {f.get('title','Untitled')} ({f.get('severity','unknown')}, {f.get('file','')}:{f.get('line_start',0)}): {why}" for f,why in held]
        lines.append("")
    return lines


def render(store,sid,full=True):
    """full=False (periodic progress refresh) skips artifacts that re-read every saved prompt; they are
    written on the final render and whenever an artifact is opened."""
    s=store.session(sid); findings=[f for f in store.records("findings",sid) if f.get("status")!="dropped"]; tasks=store.tasks(sid,shared=True)
    out=store.session_dir(sid)
    findings.sort(key=lambda f:report_order(s,f))
    profile=s.get("threat_profile")
    held=[]
    for f in findings:
        why=policy.report_gate(f,profile)
        if why:held.append((f,why))
    held_ids={f["id"] for f,_ in held}
    shown=[f for f in findings if f["id"] not in held_ids]
    ledger=policy.summary(out)
    workflow=store.workflow(sid);tests=store.tests(sid)
    invalid=invalidated_records(workflow)
    atomic(out/"tests.json",tests)
    if full or not (out/"workflow.json").exists():atomic(out/"workflow.json",workflow)
    if full or not (out/"efficiency.json").exists():atomic(out/"efficiency.json",store.efficiency(sid))
    superseded={x["data"].get("supersedes") for x in workflow if x["data"].get("supersedes")}
    runs={}
    usage=store.usage(sid,runs)
    coverage={"tasks":[{"id":t["id"],"stage":t["stage"],"state":t["state"],
        "disposition":t["data"].get("disposition"),"question":t["data"].get("question"),
        "reason":t["data"].get("reason")} for t in tasks],
        "notice":"Indexed is not investigated. Open or incomplete work is not a clean verdict.",
        "inventory":s.get("inventory_count",0),"usage":usage,
        "mapping":mapping_summary(out,s,tasks),
        "boundary_obligations":[{"task":t["id"],"entrypoint":t["data"].get("entrypoint"),"question":t["data"].get("question"),
            "state":t["state"],"disposition":t["data"].get("disposition")} for t in tasks if t["stage"]=="investigate"],
        "blind_benchmark":s.get("options",{}).get("blind_benchmark",False),
        "workflow_records":len(workflow),"host_tests":len(tests),"test_plans":[{
            k:v for k,v in p.items() if k not in ("test_source","fixed_files")} for p in store.test_plans(sid)],
        "skill_manifest":s.get("options",{}).get("skill_manifest"),
        "invalidated_records":sorted(invalid),
        "open_gaps":[r["id"] for r in workflow if r["id"] not in invalid and (r["data"].get("status") in ("gap","OPEN") or r["data"].get("score")=="gap") and r["id"] not in superseded],
        "research_budget":budget_summary(s,tasks,store.task_costs(sid),runs),
        "threat_policy":{"profile":policy.prompt_view(profile),"includes":(profile or {}).get("includes",[]),
            "out_of_policy_flows":ledger,"not_reported":[{"id":f["id"],"title":f.get("title"),"file":f.get("file"),
                "line":f.get("line_start"),"reason":why} for f,why in held]}}
    review=review_summary(s,shown,load_triage(store,sid)["findings"],usage)
    coverage["review"]=review
    coverage["scope_quality"]=scope_quality(s,coverage["mapping"])
    if s.get("arithmetic_review"):coverage["arithmetic_review"]=s["arithmetic_review"]
    coverage["unfinished_by_stage"]=dict(Counter(t["stage"] for t in tasks
        if t["state"]!="done" or t["data"].get("disposition")=="unresolved"))
    coverage["investigation_outcomes"]=dict(Counter(
        (t["disposition"] or "done") if t["state"]=="done" else t["state"] for t in coverage["boundary_obligations"]))
    atomic(out/"findings.json",findings);atomic(out/"coverage.json",coverage)
    atomic(out/"manifest.json",{k:v for k,v in s.items() if k!="note"})
    lines=["# Comet security research","",f"Session: {sid}",f"Generated: {now()}","",
        "Evidence states are explicit. Source traces, observed regression results and independently reviewed impact are distinct.",
        "Local test success rates describe recorded test conditions, not deployment exploitability probabilities.",
        "Proof levels: reproduced = host differential test observed; source_proven = cited entrypoint-to-sink exploit path independently",
        "re-read and judged exploitable by the Classifier, without execution. Exploit score ranks exposure x impact x likelihood x proof; it is not a probability.",
        "",f"Of {len(findings)} candidates, {len(shown)} appear below and {len(held)} are held in the appendix.",
        f"{review['verified']} meet the verification and reporting criteria. "
        f"{review['priority']} also have high or critical severity and realistic likelihood. These appear first.","",coverage["notice"],""]
    for f in shown:
        lines += [f"## {f.get('title','Untitled')}","",
            f"Status: {f.get('status','candidate')} | Severity: {f.get('severity','unknown')} | Likelihood: {f.get('likelihood','unknown')} | Exploit score: {f.get('exploit_score','unscored')}",
            f"Location: {f.get('file','')}:{f.get('line_start',0)}",""]
        for k in ("description","actor","attacker","attacker_control","boundary","exploit_entrypoint","impact","exploit_scenario","missing_control","review_reason","test_plan","recommendation","recovery_notice"):
            if f.get(k):lines += [f"**{k.replace('_',' ').title()}:** {f[k]}",""]
        lines += manual_verification(f)
        observed=reproduction([t for t in tests if t.get("finding_id")==f["id"]],s.get("source_digest"))
        if f.get("related_claims"):lines += ["**Merged duplicate claims:** "+"; ".join(str(c.get("title",c)) if isinstance(c,dict) else str(c) for c in f["related_claims"]),""]
        lines += [f"Host reproduction: {observed['state']}; successful differential attempts: {observed['successful_attempts']}/{observed['attempts']}",
                  f"Observed local success rate: {observed['success_rate_pct'] if observed['attempts'] else 'unmeasured'}",""]
    lines += ["## Workflow coverage","",f"Durable skill records: {len(workflow)}; host tests: {len(tests)}; open gaps: {len(coverage['open_gaps'])}",""]
    if "arithmetic_review" in coverage:
        review_data=coverage["arithmetic_review"]
        lines += ["### Arithmetic rules","",review_data["scope"],""]
        ruled={t["data"].get("rule"):t for t in tasks if t["stage"]=="investigate" and t["data"].get("rule")}
        for i,row in enumerate(review_data["results"],1):
            lines += [f"- Rule {i} for `{row['function']}` was **{row['status']}**. "
                      f"{row['checked']} of {row['cases']} groupings resolved, with {row['mismatches']} mismatches."]
            if row.get("witness"):
                steps=row["witness"]
                groups=", ".join(str(step["chunk"]) for step in steps)
                lines += [f"  Starting at {row['initial']} with chunks [{groups}] gives {steps[-1]['total']}. "
                          f"The {'reference' if 'reference' in row else 'expected'} total is {row['expected']}.",
                          "  Relevant lines include "+", ".join(dict.fromkeys(loc for step in steps for loc in step["source"]))+"."]
            if row.get("reason"):lines += ["  "+row["reason"]+"."]
            if i in ruled:
                t=ruled[i];state=(t["data"].get("disposition") or "done") if t["state"]=="done" else t["state"]
                lines += [f"  Researched on its own code ({row.get('research') or t['data'].get('name')}): **{state}**."]
            elif row.get("research"):lines += [f"  Not researched: {row['research']}."]
        lines += ["","The full sequence of intermediate totals is in `coverage.json` under `arithmetic_review`.",""]
    mapping=coverage["mapping"]
    lines+=scope_lines(coverage["scope_quality"])
    if "files" in mapping:
        depth=mapping.get("read_depth") or {}
        if mapping["set_aside"]:lines+=[f"The survey set aside {mapping['set_aside']} initial candidates.",""]
        lines += [f"Of {coverage['inventory']} indexed files, {mapping['files']} were in mapping scope. "
                  f"{depth.get('full',0)} were read in full, {depth.get('windows',0)} in windows and {depth.get('outline',0)} by outline. "
                  f"{depth.get('none',0)} had no recorded read. {mapping.get('verdicts',{}).get('missing',0)} lack a verdict.",""]
    else:lines += ["File coverage is unavailable until the mapping ledger is saved.",""]
    for key,label in (("investigation_outcomes","Investigation outcomes"),("unfinished_by_stage","Unfinished tasks")):
        if coverage[key]:lines += [f"**{label}**",""]+[f"- {k} ({n})" for k,n in sorted(coverage[key].items())]+[""]
    marks=review["priority_reviews"]
    lines += ["### Cost and reviewer feedback","",
              f"{usage['calls']} model runs and {usage['local_replays']} local batch replays. "
              f"List prices are available for {usage['priced_calls']} runs.",
              (f"Known list price is ${usage['cost_usd']:.6f}." if usage["cost_usd"] is not None else "Cost is unknown."),
              "",f"Among verified high or critical findings with realistic likelihood, reviewers marked {marks['valid']} valid, "
              f"{marks['invalid']} invalid and {marks['low_severity']} low severity. {marks['unreviewed']} await review.",""]
    if review["scan_usd_per_valid_priority"] is not None:
        lines += [f"Total scan list price per reviewer-valid priority finding is ${review['scan_usd_per_valid_priority']:.6f}.",""]
    budget=coverage["research_budget"]
    if budget["screen_calls"] or any(budget["spent_usd"].values()):
        lines += ["## Research budget",""]+[f"- {g}: ${v:.2f} spent"+(f" (target ${budget['budgets_usd'][g]:.2f}, ceiling ${budget['ceiling_usd'][g]:.2f})"
            if budget["budgets_usd"].get(g) is not None else " (unlimited)") for g,v in budget["spent_usd"].items()]
        batching=budget.get("batching") or {}
        for kind,v in sorted((batching.get("batches") or {}).items()):
            lines.append(f"- Batched {'investigation' if kind=='cluster' else 'deep pass'}: {v['calls']} calls carried {v['leads']} leads ({v['leads_per_call']} per call)")
        if batching.get("deep_tiers"):lines.append("- Deep-pass tiers: "+", ".join(f"{k} {n}" for k,n in sorted(batching["deep_tiers"].items())))
        if batching.get("medium_demoted"):lines.append(f"- Medium-impact leads sent to audit instead of the deep pass (target): {batching['medium_demoted']}")
        screened=budget["screened_leads"]
        if screened:lines.append(f"- Screening ({budget['screen_calls']} calls): {screened.get('refuted',0)} refuted, {screened.get('no_impact',0)} no impact, "
            f"{screened.get('investigate',0)+screened.get('unscreened',0)} investigated in full; {budget['screened_out_audited']} closed leads independently audited")
        for key,label in (("deferred","Deferred, not investigated"),("downgraded_to_focused","Deep research downgraded to focused"),("skipped","Skipped")):
            if budget[key]:lines.append(f"- {label}: "+", ".join(f"{n} {stage}" for stage,n in sorted(budget[key].items())))
        if budget["deferred"]:lines.append("- "+budget["notice"])
        lines.append("")
    lines += threat_section(profile,ledger,held)
    atomic(out/"report.md","\n".join(lines))
    sarif={"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
      "runs":[{"tool":{"driver":{"name":"Comet","version":__version__}},"results":[
       {"ruleId":f.get("cwe") or "COMET-CANDIDATE","level":"error" if f.get("severity") in ("critical","high") else "warning",
        "message":{"text":f"[{f.get('status','candidate')}] {f.get('title','')}"},
        "properties":{"severity":f.get("severity"),"proof":f.get("proof"),"exploitScore":f.get("exploit_score"),"likelihood":f.get("likelihood"),
            **({"manualRequest":f["manual_request"]} if f.get("manual_request") else {}),
            **({"manualSteps":f["manual_steps"]} if f.get("manual_steps") else {})},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":f.get("file","")},
          "region":{"startLine":max(1,f.get("line_start",1))}}}]}
       for f in shown if verified(s,f)]}]}
    atomic(out/"report.sarif",sarif)
    return {"findings":shown,"coverage":coverage}
