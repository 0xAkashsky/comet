'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== RUNNING */
page('running', 'Reference', 'Running Comet',
  'Commands and switches. Everything here is local; nothing contacts a target.',
`
<h2>Commands</h2>
${tbl(['Command', 'What it does'], [
  [k('comet doctor'), 'Checks the provider connection and lists models; runs no scan'],
  [k('comet scan --repo PATH'), 'Creates and runs an assessment'],
  [k('comet resume --session ID'), 'Continues a paused or interrupted assessment on its own provider'],
  [k('comet web --port 8770'), 'Starts the local console'],
  [k('comet check-rules --repo P --rules F'), 'Static arithmetic-rule check; no model, no account, no session'],
  [k('comet prompts --output-dir D'), 'Writes every stage prompt with placeholder context; dispatches nothing'],
  [k('comet recover --session ID --dry-run'), 'Inspects saved responses without a model call'],
])}

<h2>Scan options</h2>
${tbl(['Option', 'Effect', 'Cost impact'], [
  [k('--provider'), 'cursor · openai · openai-compatible · anthropic · anthropic-compatible', '—'],
  [k('--model / --expert'), 'Primary model; the expert (ZeroDayEater only) defaults to the primary on non-Cursor providers', '—'],
  [k('--depth adaptive|exhaustive'), 'Triage sets depth per thread, or all 18 lenses and 100 checks everywhere', 'Exhaustive is far higher'],
  [k('--map-scope core|all'), 'Map server-side code only, or also client-only UI files', 'All is higher'],
  [k('--map-only'), 'Stop after mapping; write coverage and boundaries', 'Lowest'],
  [k('--max-calls N'), 'Total model runs across all stages and resumes; 0 = local work only', 'Hard bound on runs'],
  [k('--stage-budget STAGE=$'), 'Dollar target for investigate, tryharder or escalate', 'Shapes depth and deferral'],
  [k('--no-batching'), 'Research each lead in its own calls', 'Several times more'],
  [k('--rules FILE'), 'Arithmetic rules for running totals', 'Python rules are free'],
  [k('--test-image IMG@sha256:…'), 'Opt in to sandboxed regression tests with a local digest-pinned image', 'Docker time, no model cost'],
  [k('--blind-benchmark'), 'Exclude benchmark answer files from the scan', '—'],
])}

<h2>Run in WSL</h2>
${code('cd /path/to/Comet\npython3 -m venv .venv\n.venv/bin/python -m pip install .\n.venv/bin/python -m comet doctor\n.venv/bin/python -m comet web --port 8770', 'bash')}
<p>Source paths must be accessible inside WSL. Credentials: <code>CURSOR_API_KEY</code> (or another provider’s key) in the environment, or <code>~/.config/comet2/credentials.env</code> with owner-only permissions. Never commit credentials.</p>

<h2>Static checks for running totals</h2>
<p>Comet can follow a Python integer calculation through several files and check whether splitting the same inputs into batches changes the result, for example a total that drops a partial group when a job resumes. A rule names a function as <code>module.function</code> (Python, parsed with <code>ast</code> and never imported or run) or <code>path/File.ext:Symbol</code> (any language). Rules the static check cannot settle become one research lead each. The bundled example deliberately returns exit code 1: one implementation keeps all 13 ticks in every grouping, the other drops a partial beat on resume.</p>

<h2>Prompt transparency</h2>
<p><code>comet prompts</code> generates all stage prompts (static and sandbox-enabled) from the production prompt function with clearly marked placeholder context, without a model call or an assessment. The exact prompts of a real scan are stored in its <code>actions.request</code> field next to the answers, so every claim can be traced to what the model saw.</p>
`);

/* ======================================================================== LIMITS */
page('limits', 'Reference', 'Limits and constants',
  'Every bound that shapes behaviour, collected in one place.',
`
${note('info', 'Source of truth', 'Values are read from the constants in <code>comet/skills.py</code>, <code>comet/mapping.py</code>, <code>comet/engine.py</code>, <code>comet/batch.py</code> and <code>comet/sandbox.py</code>. If code and this table disagree, the code wins.')}
<h2>Concurrency and failure</h2>
${tbl(['Control', 'Value'], [
  ['Model calls in flight', 'start 8 · range 3–10 · +1 after 4 clean completions · halve on an interrupted run'],
  ['Local replay lanes', '2'], ['Assessments executing per engine', '1'],
  ['Rejected answers before a task is set aside', '4 consecutive'], ['Transport retries before set aside', '3'],
  ['Host-tool lookups / submits per run', '8 / 6'], ['Lookups per model response', '4'],
  ['Recovery heartbeat', '60 s'],
])}
<h2>Action ceilings per task</h2>
${tbl(['Stage', 'Max actions'], [
  ['survey', '30'], ['outline', '16'], ['trace', '60'], ['sweep', '40'], ['coverage', '30'], ['screen', '8'], ['cluster (batched investigate)', '12'],
  ['investigate', '100'], ['deep (batched)', '12'], ['tryharder', '160'], ['escalate', '240'], ['reproduce', '80'], ['observer', '40'], ['validate (Classifier)', '40'], ['chain', '240'], ['closure', '40'],
], 'num')}
<p>One action is one model response: a lookup, a record batch, a final answer or a malformed reply. A task that hits its ceiling is <em>unresolved</em>, never treated as clean.</p>
<h2>Packets</h2>
${tbl(['Packet', 'Limit'], [
  ['Survey layout / key files', '40,000 / 60,000 chars (14,000 per file)'], ['Outline triage', '160 files / 110,000 chars; whole file ≤ 2,500 chars'],
  ['Outline per file', '12,000–40,000 chars'], ['Tracing', '70,000 source + 10 outlines / 24,000 chars'], ['Sweep', '40 sinks / 60,000 chars; 30 lines of context'],
  ['Coverage audit', '80,000 chars; 10% sample (5–60); ≤ 40 challenges'], ['Batch source packet', '48,000 floor → 112,000 max; ≤ 24 lookups'],
  ['Prompt ceiling', '220,000 chars'], ['Ledger packet', '40 records / 9,000 chars'], ['Source packet per action', '6 windows / 12,000 chars (whole file ≤ 4,000)'],
  ['Related findings', '12 / 6,000 chars'], ['Records per answer', '120 / 60,000 chars'], ['Independent reads per action', '6 / 48,000 chars'], ['Read window', '241 lines'],
  ['Search', '40 hits; pattern ≤ 200 chars'], ['Model-written patterns', '1–80 per survey; 30 hits per file; 4,000 per pattern'], ['Outline action', '1–12 files / 40,000 chars'],
])}
<h2>Depth and review</h2>
${tbl(['Control', 'Value'], [
  ['Critical rung (deep eligible)', '≥ 5'], ['Tier A / B / C lenses', '18 / 10 / 6'], ['Tier B / C dimensions', '6 / 4 (A: all 10)'], ['Gate passes', '1, 2, 9'],
  ['Trace rounds', '3 + 1 audit round'], ['Correction cycles low / medium / high', '0 / 1 / 3'], ['Screen call', '12 leads; ≥ 3 new leads to screen; audit 1 in 6'],
  ['Closed-lead audit batch', '8'], ['Saturation calls for GOAL', '3'], ['Chain groups per drain', 'first 10'], ['Chain members', '2–5; rung climb ≥ 2'], ['Duplicate-lead merge window', '15 lines'],
])}
<h2>Batching and budget</h2>
${tbl(['Control', 'Value'], [
  ['Batch sizes', '4, 6, 8, 10 · default 6 · critical (rung ≥ 6) ≤ 4 · minimum 2'], ['Batched attempts before solo', '2'], ['Needs per lead / lines', '4 / 120'],
  ['Stage targets', '$10 each: investigate, tryharder, escalate'], ['Ceiling / safety margin', '1.5 × target / 0.97'], ['Samples before measured cost replaces prior', '3'],
])}
<h2>Sandbox</h2>
${tbl(['Control', 'Value'], [
  ['Per attempt', '60 s · 1 CPU · 256 MB · 64 PIDs · 32 MB tmpfs noexec/nosuid'], ['Attempts per variant', '1–10'], ['Test source', '≤ 32,000 chars'], ['Overlay', '≤ 10 files · ≤ 100,000 chars each'], ['Network / pulls', 'Disabled'],
])}
`);

/* ======================================================================== TRADE-OFFS */
page('tradeoffs', 'Reference', 'Trade-off register',
  'Every major decision, what it buys, what it costs, and how the cost is contained.',
`
<p>No design choice here is free. This register keeps the bill visible.</p>
${tbl(['Decision', 'Buys', 'Costs', 'Containment'], [
  ['Model proposes, host disposes', 'A wrong model cannot corrupt state or promote findings', 'A large rules surface in Python', 'Corrective feedback; per-record validation'],
  ['Pinned snapshot', 'Valid citations, reproducible evidence', 'Stale if the repo moves', 'Digest in the report; cheap re-scan'],
  ['Route-first mapping', 'Orders of magnitude fewer calls', 'Pattern and verdict misses', 'Contradiction re-reads, seeded 10% sample, sink sweep'],
  ['Model-written search patterns', 'Any language or framework, no per-framework code', 'Incomplete patterns', 'Coverage audit; “too broad” returns'],
  ['Policy filter in code', 'No spend on out-of-scope attackers', 'Wrong exclusions', 'Uncertainty keeps; cited-control rule; reasons logged'],
  ['Screening', 'A dozen leads closed per call', 'Less examination of closed leads', 'Audit sampling; full audit for critical'],
  ['Batching', '~4× per lead investigate; ~10× deep (priors)', 'Larger prompts; shared lookups', 'Per-lead scaling; two attempts then solo'],
  ['Adaptive depth', 'Checklist where impact is', 'Mis-triage under-researches', 'Observer challenges; depth only rises'],
  ['Gated checks', 'Skips unreachable dimensions', 'A wrong na', 'Violation if wrong; return to escalate'],
  ['Source-proven tier (no execution)', 'Fast, safe, no runtime needed', 'Not proof of exploitation', 'Never claims execution; separate reproduced status'],
  ['Independent Classifier', 'No self-confirmation', 'Extra call per candidate', 'Coalesced reviews; scaled corrections'],
  ['Host-run tool loop', 'Checkpoints; provider-agnostic', 'More round trips', 'Caching; batched lookups; code-first packets'],
  ['SQLite per scan', 'Zero infrastructure; full audit trail', 'Single writer; big files', 'Indexes; no token rows; summary checkpoint'],
  ['Journal before dispatch', 'Crash is a pause', 'FULL-sync write per step', 'FULL only for the journal; WAL NORMAL elsewhere'],
  ['Adaptive concurrency 3–10', 'Busy but not flooding', 'Capped throughput', 'Batching; canary gate'],
  ['Conclusions-only records', 'Small ledger, no private thought stored', 'Less narrative', 'Falsifiers and citations kept'],
  ['No final model summary', 'Cheaper; no drift from evidence', 'No generated narrative', 'Deterministic report and rich artifacts'],
  ['Stage targets, not hard caps', 'Work lands near budget without cutting high impact', 'Estimates can be off', 'Measured costs replace priors; 1.5× ceiling'],
])}
`);

/* ======================================================================== LIMITS OF CLAIMS */
page('honest-limits', 'Reference', 'What Comet does not claim',
  'A tool you can trust says where its guarantees stop.',
`
<ul>
  <li><strong>It is not proof of absence.</strong> A scan with no findings says the investigated surface held under the methods applied. It does not say the code is secure. Coverage and open items are reported so you can see what was and was not looked at.</li>
  <li><strong>“source_proven” is not “exploited”.</strong> It is a traced, cited, independently reviewed path. Only a host-recorded test earns “reproduced”, and even that measures local repeatability, not deployment odds.</li>
  <li><strong>Scores are not probabilities.</strong> Yield, confidence tiers and the exploit score rank work; none is calibrated.</li>
  <li><strong>Recall has not been measured.</strong> There is no labelled benchmark in the repository, and workflow fidelity is tested rather than equal real-world effectiveness.</li>
  <li><strong>Provider spend is not guaranteed.</strong> Stage budgets are targets and the run limit counts logical runs. SDK attempts, tokens and dollars can vary inside a run. Cache hits differ from a serial run.</li>
  <li><strong>Private model computation cannot be checkpointed.</strong> A crash can lose the model calls in flight.</li>
  <li><strong>Only Python regression tests execute.</strong> Other runtimes and missing dependencies remain explicit gaps.</li>
  <li><strong>One assessment runs at a time</strong> per engine.</li>
  <li><strong>Models are fallible.</strong> The harness reduces and exposes model error; it does not remove it. Human triage remains part of the process.</li>
</ul>
${note('tip', 'Safe by default', 'No live-target activity, no target execution, no edits to the scanned repository, no credentials in logs, and no keys accepted from a browser.')}
`);

/* ======================================================================== GLOSSARY */
page('glossary', 'Reference', 'Glossary',
  'Terms used throughout this guide.',
`
${tbl(['Term', 'Meaning'], [
  ['Assessment / scan', 'One run of Comet over one pinned snapshot; owns one SQLite file'],
  ['Action', 'One model response: a lookup, a record batch, a final answer or a malformed reply'],
  ['Boundary', 'A traced path from entrypoint(s) to a sink with cited hops, exposure and impact rung'],
  ['Bedrock', 'Record naming the defender’s assumption, the enforcer, the smallest counterexample, blast, fix and test plan'],
  ['Carrier', 'A batched task whose answer is split across member leads’ own tasks'],
  ['Check (CHECK)', 'One ZeroDayEater cell: dimension × pass, scored ok, na, gap or broken-inv'],
  ['Classifier', 'The independent reviewer that re-reads the vulnerable line and assigns severity'],
  ['Contract', 'The versioned execution rules and schemas for a stage (comet-skills-N)'],
  ['Corrective validation', 'Per-record acceptance with exact feedback for rejected items'],
  ['Depth', 'close, focused or deep; derived in Python from triage'],
  ['Dimension', 'One of ten investigation axes: dataflow, parser, sanitizer, authz, state, trust, error, config, dependency, chain'],
  ['Effective view', 'The ledger after applying supersedes and invalidations'],
  ['Entrypoint', 'A way outside input reaches code (http, queue, cron, cli, …)'],
  ['EXPLOIT', 'A cited hop-by-hop path from entrypoint to vulnerable line with the missing control and effect'],
  ['Gap', 'Something that cannot be determined from the snapshot or without a runtime; never treated as clean'],
  ['Gate pass', 'Passes 1, 2 and 9 that decide whether a dimension is worth the deeper passes'],
  ['Harness', 'All deterministic code between the operator and the model'],
  ['Host', 'The Python process; owns scope, state, tools and every decision about what counts'],
  ['Impact rung', '0–7 scale of the worst realistic outcome'],
  ['Journal', 'The actions table: request before dispatch, response before processing'],
  ['Lead', 'A boundary plus an attacker start, awaiting investigation'],
  ['Lens', 'One TryHarder attack angle with hypothesis, falsifier and yield'],
  ['Observer', 'Auditor that checks research honesty and can reopen work'],
  ['OPEN', 'Closure state when only a disabled runtime blocks proof; completed_with_warnings, never GOAL'],
  ['Outline', 'A compressed view of a file: declarations, annotations, imports, literals and called names'],
  ['Primary / expert', 'The two model roles; the expert is used only for ZeroDayEater'],
  ['Reproduced', 'Status earned by a host-recorded differential test the reviewer read'],
  ['Saturation', 'Closure review of whether any new fact remains'],
  ['Screening', 'Batched first pass closing clearly defended or impact-free low-impact leads'],
  ['Sink', 'A dangerous operation an attacker wants to reach'],
  ['Skill', 'A pinned, hashed method document (14 in total)'],
  ['Source-proven', 'Status earned by a saved cited EXPLOIT plus independent Classifier agreement; never claims execution'],
  ['Thread', 'One lead’s research sequence'],
  ['Tier A / B / C', 'Research intensity bands by impact: 18 / 10 / 6 lenses'],
  ['Transport', 'Adapter from the engine’s request to one provider’s API'],
  ['TRIAGE', 'The lead’s self-assessment: exposure, reachability, rung, signal, likelihood, chosen lenses and dimensions'],
])}
`);
})();
