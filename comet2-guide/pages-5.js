'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== COST OVERVIEW */
page('cost-overview', 'Cost engineering', 'Cost engineering: the technique catalogue',
  'A scan’s price is calls × (fixed prompt + variable context + answer). Every technique attacks one of those terms.',
`

${note('warn', 'Scope: built and tested for Cursor and composer-2.5', 'Everything on the cost pages (prices, planning priors, batch-size choices, stage budgets and the model run limit) is based on <strong>Cursor with the composer-2.5 model</strong>. The whole harness was built around and tested against Cursor, and everything works as described there. <strong>Stage budgets do not work with other providers such as Anthropic and OpenAI.</strong> Their transports exist and run scans, but budgets, price tables and cost priors are not supported or validated for them. Treat the other providers, models and connectors as work in progress, to be developed in stages.')}

<h2>Where the money goes</h2>
<p>A model call is billed for input tokens, cached input tokens and output tokens. In a research harness the answer is the small part. Measured on a real scan, average input was about 66,000 tokens per call; in the batched fixture, <strong>87% of prompt characters were instructions and schemas</strong>, and only 13% was task-specific material.</p>
${flow(['Fixed|skills, contracts, schemas, policy|host', '+ Variable|ledger packet, source windows|store', '+ Re-sends|every tool round repeats both|host', '+ Answer|records, findings|model', '= Call cost|× number of calls|'])}
<p>So there are exactly four places to save:</p>
${cards([['Fewer calls', 'Do not ask what you do not need to ask.'], ['Smaller calls', 'Do not send what the model does not need.'], ['Cheaper tokens', 'Order and mark the prompt so the provider can cache it.'], ['No wasted calls', 'Never pay twice; never lose a paid answer.']])}

<h2>The catalogue</h2>
<h3>Lever 1 · Fewer calls</h3>
${tbl(['Technique', 'How it works', 'Trade-off'], [
  ['Route-first mapping', 'Understand the system first; read whole files only where entrypoints exist. Replaced a mapper that took 1,285 calls on one large repository.', 'Model-written patterns may miss surface; audited by a seeded re-read'],
  ['Policy before research', 'Out-of-scope attackers, preconditions and outcomes are excluded in code, with a recorded reason.', 'A wrong exclusion; mitigated by “uncertainty keeps the lead” and cited-control rule'],
  ['Lead screening', 'Low-impact leads (rung ≤ 2) are judged 12 per call; closures are sampled for audit.', 'Closed leads are less examined; audited 100% for critical/high/unauthenticated, 1 in 6 otherwise'],
  ['Batched investigation', '4–10 leads that share code go in one call; each answer is split back to its own task.', 'Batch failures; one lead running alone after two failed attempts'],
  ['Merged deep pass', 'TryHarder and ZeroDayEater for up to 10 leads in one call.', 'Bigger prompts; lookups shared across leads'],
  ['Impact-driven depth', 'close / focused / deep derived in Python from TRIAGE; tiers A/B/C.', 'Under-research of a mis-triaged lead; Observer challenges every triage'],
  ['Gated checks', 'Three gate passes per dimension; a gate scored na closes it, skipping seven deeper passes.', 'A wrong na; the Observer treats it as a violation'],
  ['One deep per root cause', 'If another thread is already deep on the same cause, this one drops to focused or close.', 'Rarely, distinct variants are folded'],
  ['Proven exploit skips deep', 'A candidate with a cited EXPLOIT goes straight to independent review.', 'Review must carry the weight; it is a separate call'],
  ['Coalesced reviews', 'Test completion and Observer completion reuse one Classifier review per candidate.', 'None; keyed by candidate, snapshot, audit and test version'],
  ['No final summary call', 'The report is rendered locally. OPEN closure needs no model call.', 'No prose narrative from a model'],
])}
<h3>Lever 2 · Smaller calls</h3>
${tbl(['Technique', 'How it works', 'Trade-off'], [
  ['Outlines instead of files', 'Declarations, annotations, imports, route/URL/SQL literals and called names; ≥ 12,000 and ≤ 40,000 chars per outline.', 'A truncated outline is flagged and read in full in tracing'],
  ['Only the skills a stage applies', 'Two base skills everywhere; stage skills as needed; host-owned skills pinned by hash but not re-sent.', 'None; the originals are untouched'],
  ['One completion schema per stage', 'The model sees only its own stage’s schema.', 'Cross-stage hints are not available'],
  ['Bounded context packets', '≤ 40 ledger records / 9,000 chars; ≤ 6 windows / 12,000 chars of source; ≤ 12 findings / 6,000 chars.', 'Needs recall tool for older facts'],
  ['Host metadata stripped', 'Repetitive host fields and absolute paths removed from prompts (about 8,400 characters in one fixture).', 'None'],
  ['Compact answers', 'Lenses sent as tiny objects and expanded by the host; records can ride along with <code>done</code>; conclusions only.', 'Less narrative in the ledger'],
  ['Code-first batch packets', 'Every lead’s entry, sink and hop windows are in the packet so lookups are rare.', 'Larger packet'],
  ['Host-fetched needs', 'A lead names code it lacks; the host fetches it with no model call.', 'One extra turn for that lead'],
])}
<h3>Lever 3 · Cheaper tokens</h3>
${tbl(['Technique', 'How it works', 'Trade-off'], [
  ['Stable prefix ordering', 'Scope, common contract, skills, stage contract, schema, then context. Consecutive prompts share a long prefix.', 'Prompt layout is a compatibility surface'],
  ['Provider cache markers', 'On the official Anthropic API the prompt and newest tool results carry up to two markers; reads cost a fraction of normal input.', 'Cache writes cost more; compatible endpoints get no markers'],
  ['Fast-mode awareness', 'Pricing tables carry standard and fast tiers per model.', 'Fast tier costs several times more'],
])}
<h3>Lever 4 · No wasted calls</h3>
${tbl(['Technique', 'How it works', 'Trade-off'], [
  ['Journal and replay', 'A received answer is re-applied locally after a crash. Zero repeat spend.', 'None'],
  ['Corrective validation', '26% of answers in one slow scan were rejected whole; now valid parts are kept and exact feedback returned.', 'Feedback adds a turn'],
  ['Partial application of oversized answers', 'Up to 60 records / 60K chars per answer; an oversized batch keeps the leading records and names the rest, instead of discarding a paid answer.', 'Slightly longer tasks'],
  ['Mandatory fields stated up front', 'Contracts say a done without TRIAGE, or with open lenses, is rejected.', 'Longer contract text'],
  ['Canary gate', 'A stage opens to parallel threads after its first accepted answer, so one contract mistake is not repeated ten times.', 'Slight serialisation at stage start'],
  ['Targeted corrections', 'Audit violations name invalid records; unaffected proof is inherited.', 'More bookkeeping'],
  ['Scaled correction cycles', '0 / 1 / 3 by impact.', 'Low-impact disputes remain open'],
])}

<h2>Spend control on top</h2>
<p>Techniques above change <em>how much a unit of work costs</em>. Three controls change <em>how much work happens</em>: stage dollar targets, an overall model run limit, and the spend meter. They are covered on <a href="#/budgets">Stage budgets and the spend meter</a>.</p>

${note('tip', 'What is not claimed', 'Concurrency changes elapsed time, not required method depth or the number of task turns. Provider cache hits and charges are not guaranteed to match a serial run. Structural fixtures cannot establish provider-token savings or finding quality.')}
`);

/* ======================================================================== BATCHING */
page('batching', 'Cost engineering', 'Batching: pay the fixed cost once',
  'Leads that share code travel together. The expensive part of a call is paid once for 4–10 of them.',
`
<h2>The arithmetic</h2>
<p>A single-lead call pays fixed overhead (skills, policy, bridge prompt and its tool-round re-sends) plus a small variable part. A batch pays the fixed part once:</p>
${code('cost(batch of n)  ≈  fixed + per_lead × n\n\ninvestigate batch   fixed $0.035   per lead $0.009\ndeep batch          fixed $0.045   per lead $0.020', 'text')}
<p>These are planning priors from measured single-lead calls (fixed: prompt plus about four round trips at roughly 80% cached; per lead: compact output). Once at least three of a kind have finished, the scan’s own measured cost replaces the prior.</p>
${bars([['Single lead (prior)', 60, '$0.060', 'bad'], ['Batch of 4', 17.75, '$0.0178'], ['Batch of 6', 14.83, '$0.0148'], ['Batch of 8', 13.4, '$0.0134'], ['Batch of 10', 12.5, '$0.0125']], {max: 60})}
<p class="figcap" style="font-size:13px;color:var(--faint);text-align:center">Expected cost per lead, investigation stage. A batch of 6 is about 4× cheaper per lead than a single call.</p>
${bars([['Deep, single lead (prior)', 650, '$0.650', 'bad'], ['Focused, single lead (prior)', 250, '$0.250', 'mid'], ['Deep batch of 6', 27.5, '$0.0275'], ['Deep batch of 10', 24.5, '$0.0245']], {max: 650})}
<p class="figcap" style="font-size:13px;color:var(--faint);text-align:center">Expected cost per lead, deep pass (TryHarder + ZeroDayEater). Priors, USD; they set expectations for the budget, not the invoice.</p>

<h2>How a batch is formed</h2>
${steps([
  '<strong>Eligibility.</strong> A pending research task joins only if its prerequisites are done, it is not a correction, a scope clarification or a model-blocked task, it has not failed two batched attempts, and (for investigation) it is a thread’s first task or a code follow-up.',
  '<strong>Grouping.</strong> Leads that share source (same site or file) are packed together. Critical leads (rung ≥ 6) batch at most 4; fewer than 2 eligible leads run on their own.',
  '<strong>Sizing.</strong> Size starts at 6 and grows to 8 then 10 if the projected stage cost would exceed its target. If even 10 is over target, the lowest-impact medium (tier C) threads skip the deep pass, lowest rung first, but only once measured batch costs exist; no demotion on a prior alone.',
  '<strong>A carrier task</strong> is created with every lead’s entry, sink and hop windows first. The packet scales with leads: about 16,000 characters and 3 lookups per high-impact lead, 6,000 and 1 for the rest, up to 112,000 and 24 lookups.',
  '<strong>Splitting.</strong> The answer’s per-lead parts are applied to each lead’s <em>own</em> task as a pre-received answer, replayed without a paid call.',
  '<strong>Failure isolation.</strong> A rejected part gets exact feedback and joins a later batch; after two failures it runs alone.',
])}

<h2>Why batching is safe for accuracy</h2>
<ul>
  <li><strong>No cross-contamination.</strong> The contract says a defect or control in one lead settles another only when the model cites the shared code for both.</li>
  <li><strong>Same code path.</strong> Each lead’s part is applied by the same functions that apply a single-lead answer: validation, records, findings, routing, audits.</li>
  <li><strong>Same depth rules.</strong> Depth is still derived per lead from its own triage.</li>
  <li><strong>Resume works.</strong> Batch parts are durable entries; 24 local replays in the batch fixture all kept durable rows.</li>
</ul>
${tradeoff('<p>Roughly 4× cheaper per lead for investigation and an order of magnitude for deep research (planning priors).</p>', '<p>Larger prompts; one malformed part can delay a lead; shared lookups give each lead a smaller allowance.</p>', '<p>Per-lead packets scale with impact; two attempts then solo; exact per-lead feedback; critical leads in small batches.</p>')}
`);

/* ======================================================================== BUDGETS */
page('budgets', 'Cost engineering', 'Stage budgets and the spend meter',
  'Targets that shape work, a meter that tells the truth, and a hard limit on how many runs may start.',
`
${note('warn', 'Scope: built and tested for Cursor and composer-2.5', 'Everything on the cost pages (prices, planning priors, batch-size choices, stage budgets and the model run limit) is based on <strong>Cursor with the composer-2.5 model</strong>. The whole harness was built around and tested against Cursor, and everything works as described there. <strong>Stage budgets do not work with other providers such as Anthropic and OpenAI.</strong> Their transports exist and run scans, but budgets, price tables and cost priors are not supported or validated for them. Treat the other providers, models and connectors as work in progress, to be developed in stages.')}

<h2>Three separate controls</h2>
${tbl(['Control', 'Scope', 'What it does', 'What it cannot do'], [
  ['Stage budgets', 'Per stage group', 'Planning targets in dollars that choose batch size, depth and what is deferred', 'Not a hard ceiling; only beyond 1.5× target is work deferred or skipped'],
  ['Model run limit', 'Whole assessment', 'Counts new dispatches; drains and pauses at the limit; persists across resumes', 'Cannot cap provider-internal retries or guarantee a dollar total'],
  ['Spend meter', 'Per call, stage, lead and scan', 'List price × reported usage', 'Shows spend; changes no decision on its own'],
])}

<h2>Stage budgets</h2>
<p>Three groups have a default target of <strong>$10</strong> each: <code>investigate</code> (screening counts toward it), <code>tryharder</code> (the merged deep pass counts toward it) and <code>escalate</code>. Operators can change or remove them (<code>null</code> = unlimited, up to $10,000).</p>
<h3>Allocation: who gets funded</h3>
<p>Within a group, pending work is funded <strong>highest impact first</strong>. For each item the allocator chooses:</p>
${tbl(['Decision', 'Meaning'], [
  [k('run'), 'Funded. Started work (turn &gt; 0) continues while the group is under budget'],
  [k('downgrade'), 'Deep research is cut to focused when every item behind it, plus expected future arrivals, could not still get focused research'],
  [k('hold'), 'Does not fit now, but other work in the group is in flight and actual costs may come in lower'],
  [k('skip'), 'TryHarder / ZeroDayEater that no longer fits'],
  [k('defer'), 'Screen / investigate that no longer fits. State <code>budget_deferred</code>: reported as <strong>open, not clean</strong>'],
])}
<p>A lead still waiting on its prerequisites reserves its expected cost so a cheap item cannot starve an expensive but more important one.</p>
<ul>
  <li><strong>Targets, not walls.</strong> Batch sizes and the medium tier adapt so each group lands near its target; deferral and skipping happen only beyond <code>BUDGET_CEILING × target</code> (1.5×).</li>
  <li><strong>Safety margin.</strong> A 0.97 factor leaves room for calls already in flight.</li>
  <li><strong>Priors, then measurements.</strong> Until at least three tasks of a kind have finished, an expected cost per task (for example screen $0.10, deep escalate $0.40, focused escalate $0.15) is used; after that the scan’s own average.</li>
</ul>
<p>Deferred leads were <em>not investigated</em>. Raise the stage budget and Resume to continue them. The report keeps these counts beside cost so a cheap partial run cannot masquerade as a thorough one.</p>

<h2>The model run limit</h2>
<p>Optional, applied across the entire assessment (<code>--max-calls N</code> or “Model run limit” in settings). A resumed total of 15 after 10 runs allows five more. Zero allows local work only. It counts <em>logical model runs</em>, including interrupted and uncertain sends. Each new dispatch consumes a slot before the transport runs; saved responses, local batch applications and reconciliations use none.</p>

<h2>The spend meter</h2>
<p>List prices per million tokens are applied to the usage each call reports. Cursor’s standard and fast tiers are built in (for example the default model at $0.50 input, $0.20 cached input and $2.50 output per million at standard). Other providers’ models are priced from a user-supplied file because list prices change and differ by endpoint:</p>
${code('{ "gpt-x": { "input": 1.25, "cached_input": 0.125, "output": 10 } }', 'json')}
<ul>
  <li>A model with <strong>no price</strong> still runs, but only a run limit can stop it, so the scan log warns about it.</li>
  <li><strong>Missing usage is unknown, never zero.</strong> A cost is <code>null</code> when any counter is missing, and totals are marked partial.</li>
  <li>Input includes cached input; cached tokens are not added a second time.</li>
</ul>
<p>The headline metric, <code>scan_usd_per_valid_priority</code>, divides whole-assessment list price by the number of priority findings a person marked valid. It stays null until the scan finishes, every run is priced, every priority finding has a decision and at least one is valid.</p>
${tradeoff('<p>Spend is steered by value (impact first) instead of order of arrival, and every deferral is visible.</p>', '<p>Targets rely on estimates; deferral leaves real leads uninvestigated.</p>', '<p>Measured costs replace priors quickly; the 1.5× ceiling and downgrade-before-skip order keep high-impact work funded; deferred work is reported as open and resumable.</p>')}
`);

/* ======================================================================== CONTEXT DIET */
page('context-diet', 'Cost engineering', 'The context diet',
  'What goes in a prompt, what stays out, and how the model gets the rest when it needs it.',
`
<p>The cheapest token is the one never sent. Comet treats the prompt as a budgeted resource and measures it per stage (<code>efficiency.json</code>).</p>

<h2>What a prompt contains</h2>
${tbl(['Part', 'Typical share', 'Policy'], [
  ['Instructions, skills, schemas', 'About 87% in the batched fixture', 'Stable prefix; stage-relevant only; included once'],
  ['Ledger packet', 'Small', '≤ 40 records / 9,000 chars; scientific content kept, host fields dropped'],
  ['Source windows', 'Variable', '≤ 6 merged windows / 12,000 chars per action; batch packets 48,000–112,000'],
  ['Observations', 'Small', 'Last six; older ones via recall'],
  ['Counts and policy', 'Tiny', 'Global totals so the model knows the shape of the scan'],
])}

<h2>Diet rules</h2>
<ul>
  <li><strong>Windows are merged and pinned</strong> independently of the last-six observation tail. Fully read regression source stays available to the reviewer (latest two).</li>
  <li><strong>Effective view only.</strong> Superseded and invalid proof is excluded. History remains in the database.</li>
  <li><strong>Packets are code-first.</strong> The code that decides a verdict is already in the packet, so lookups answer exceptions, not routine questions.</li>
  <li><strong>Lookups batch.</strong> Up to four independent lookups per response, and six independent reads per action (48,000 characters), deduplicated, with deferred windows named.</li>
  <li><strong>Absolute paths removed.</strong> Host path fields were shortened; about 8,411 characters of path text removed in one fixture.</li>
  <li><strong>Recall instead of resend.</strong> Full ledger history, inventory and findings are available through paged recall of 20 records (100 for the inventory).</li>
  <li><strong>Limits are never evidence of absence.</strong> A bounded view must be labelled as bounded.</li>
</ul>

<h2>Measuring it</h2>
<p><code>efficiency.json</code> reports per-stage prepared actions, exact prompt, policy and context character counts, context field sizes, response action types, <em>repeated exact reads</em> and observed reused slots. Provider input, output and cache tokens appear only when the provider exposes them; absent cache counters stay unknown. The tool never estimates missing usage.</p>
<p>The offline fixture (<code>tools/profile_efficiency.py</code>) measures prepared text and call structure with scripted answers. It deliberately cannot measure provider-token savings or finding quality.</p>
${tradeoff('<p>Predictable prompt size, cheaper calls, and an auditable record of what the model saw.</p>', '<p>A model might need a fact that was not packed; repeating an instruction can improve reliability.</p>', '<p>Recall and the needs loop retrieve missing context; independent reviews deliberately repeat instructions, and the report notes repetition cannot be converted directly into savings.</p>')}
`);

/* ======================================================================== METRICS */
page('metrics', 'Cost engineering', 'Metrics and measurements',
  'Numbers from the repository’s own fixtures and debug sessions. Each is labelled with what it does and does not show.',
`
${note('warn', 'How to read this page', 'Fixture figures come from scripted, offline runs: they measure structure (calls, characters, wall-clock with a scripted latency), not provider tokens, billing or finding quality. The throughput figures are measured on a real saved scan.')}

<h2>Structural efficiency (offline fixtures)</h2>
${tbl(['Fixture', 'Before', 'After'], [
  ['One candidate, full 18-lens / 100-check workflow', '30 logical calls · 2,138,331 prompt characters', '13 model runs · 577,768 prompt characters'],
])}
${bars([['Prompt characters, before', 2138, '2.14 M', 'bad'], ['Prompt characters, after', 578, '0.58 M']], {max: 2138})}
<p>That is about <strong>73% fewer prompt characters</strong> and <strong>57% fewer calls</strong> on the same workflow, with all 18 lenses and 100 checks retained.</p>
${tbl(['Fixture', 'Journal entries', 'Model runs', 'Local replays', 'Prompt characters'], [
  ['One candidate, full checklist', '13', '13', '0', '577,768'],
  ['Eight leads sharing a batch workflow', '33', '9', '24', '416,058'],
], 'num')}
<p>In the batch fixture, 24 of 33 journal entries were applied locally with no model call, and instructions and schemas were 363,291 of 416,058 characters (87%). This is also why counting journal rows once inflated the model-run total; the counter now reports model runs.</p>

<h2>Throughput: one call at a time</h2>
<p>A 12-file repository scan ran 6.2 hours and made 318 calls while the model was idle (the host, not the model, was the bottleneck).</p>
${bars([['Average in-flight calls (before)', 0.86, '0.86 of 25 allowed', 'bad'], ['Offline fixture, before fix', 0.2, '0.20', 'bad'], ['Offline fixture, after fix', 1.87, '1.87']], {max: 2})}
${tbl(['Offline end-to-end fixture (69 calls, 8 deep threads, 1 s scripted latency)', '0.4.0', '0.4.1'], [
  ['Wall time', '394.4 s', '37.7 s (10.5× faster)'], ['Average in-flight calls', '0.20', '1.87'], ['Peak in-flight calls', '2', '8'],
])}

<h2>Local operations on a slow shared drive</h2>
${tbl(['Operation', 'Before', 'After'], [
  ['One step’s local work', '3.5 s', '1.07 s'], ['Read session / tasks / workflow', '162 / 222 / 637 ms', '10 / 68 / 151 ms'], ['Event insert', '160 ms', '15 ms'],
  ['Progress refresh', '16.5 s on the dispatch path', '6.5 s on a background thread, at most every 30 s'], ['Checkpoint', '6.5 s · 49 MB every 60 s', '3 s · summary every 120 s'], ['Event rows per call', '≈ 1,700', '≈ 5'],
])}

<h2>Small seeded pilot</h2>
<p>A pilot against a small seeded fixture completed with 22 of 23 model runs and three path-traced candidates, priced at under US$0.50 at list price. It shows the pipeline runs end to end at small cost. It is a smoke test, not a benchmark.</p>

<h2>Review metrics</h2>
${tbl(['Question', 'Where to look'], [
  ['Where did money go?', '<code>efficiency.json</code> → <code>by_stage</code>: calls, priced calls, input, output, cache reads'],
  ['Was work skipped?', '<code>coverage.json</code> → <code>unfinished_by_stage</code>, <code>research_budget</code>, <code>investigation_outcomes</code>'],
  ['What did the reviewer see?', '<code>coverage.json</code> → <code>mapping</code> and <code>mapping-coverage.json</code>'],
  ['What looks worth fixing?', '<code>coverage.json</code> → <code>review</code>: current, reportable, in-policy proof, high or critical, realistic likelihood'],
  ['What did a person accept?', '<code>review.priority_reviews</code>: valid / invalid / low-severity / unreviewed counts from saved triage marks'],
])}

<h2>What is deliberately not measured here</h2>
<ul>
  <li><strong>Finding precision and recall.</strong> They need a separately labelled benchmark, including issues absent from the report. Reviewer votes on surfaced findings alone cannot measure recall.</li>
  <li><strong>Equal real-world effectiveness</strong> between workflow variants. Workflow fidelity is tested; effectiveness equivalence has not been benchmarked.</li>
  <li><strong>Cache savings.</strong> Absent counters stay unknown; no price or saving is guessed.</li>
</ul>
<p>Compare only like-for-like snapshots, scope, model settings and review criteria, and always keep the unfinished counts beside cost. A cheaper partial run can hide an increase in missed work.</p>
`);

})();
