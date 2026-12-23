'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== INTRODUCTION */
page('introduction', 'Overview', 'Introduction',
  'Comet reads a codebase the way a careful reviewer does, then makes a language model prove every claim against code it was actually shown.',
`
<p>Comet is an <strong>evidence-led security research engine</strong>. You point it at a repository; it builds a pinned snapshot, maps how outside input travels through the code, investigates the places where that travel could cross a privilege boundary, and reports only what survives independent review. It runs on a local machine, reads source from a snapshot, and by default never executes the target.</p>
<p>The language model supplies judgment. A Python <em>harness</em> supplies everything else: scheduling, memory, validation, recovery, cost control and the rules for what counts as a finding. This guide explains both halves, stage by stage, with the trade-offs we accepted.</p>

${stats([['16', 'pipeline stages, inventory to report'], ['14', 'pinned method documents (skills)'], ['3–10', 'concurrent model calls, adaptive'], ['0', 'target executions by default'], ['12', 'SQLite tables, one database per scan'], ['8', 'report artifacts, rendered locally']])}

${note('info', 'Provider status', 'Comet is built around, and fully tested on, <strong>Cursor with the composer-2.5 model</strong>. Other providers (OpenAI, Anthropic, compatible servers) are supported in stages; cost budgets do not work with them yet.')}

<h2>Why a plain "paste the repo into a model" fails</h2>
<p>Every team that tries this meets the same four walls. Comet exists because each one needs engineering, not a better prompt.</p>
${tbl(['Failure mode', 'What happens', 'Comet’s answer'], [
  ['Coverage', 'The model reads what fits and silently ignores the rest. Nobody can say what was looked at.', 'Every file gets a verdict, every entrypoint a boundary or a reasoned dismissal, every sink a reaching flow. Python checks the books balance.'],
  ['Hallucination', 'A plausible exploit story cites code that was never shown, or does not exist.', 'A claim can cite only host-supplied source windows. Citations are verified; unsupported claims are saved as <em>gaps</em>, never as facts.'],
  ['Cost', 'Each question re-sends a giant prompt. Spend scales with repository size times question count.', 'Route-first mapping, depth that follows impact, batching, screening, cache-friendly prompt order and stage budgets.'],
  ['Fragility', 'A crash, a rate limit or a malformed answer throws away hours of paid work.', 'Journal before dispatch, atomic commits, replay without paying again, corrective feedback instead of rejection.'],
])}

<h2>What Comet does</h2>
<ul>
  <li><strong>Maps</strong> a repository in five model-led phases (survey, outline triage, entrypoint tracing, sink sweep, coverage audit) with Python keeping the coverage ledger.</li>
  <li><strong>Screens and batches</strong> leads so cheap, clearly defended ones close early and similar ones share one model call.</li>
  <li><strong>Investigates</strong> each surviving lead along three divergent attack paths, states the defender’s belief and the smallest counterexample, and triages its own impact.</li>
  <li><strong>Digs deeper only where impact justifies it</strong>: 18 attack lenses and up to 100 dimension checks for the highest-impact, reachable leads.</li>
  <li><strong>Proves</strong> each candidate with a cited hop-by-hop exploit path, and optionally with a sandboxed differential test.</li>
  <li><strong>Audits itself</strong> with an Observer that can reopen work and an independent Classifier that re-reads the vulnerable line.</li>
  <li><strong>Composes</strong> chains of lower-impact leads into higher-impact paths.</li>
  <li><strong>Reports</strong> deterministically with SARIF, coverage and cost artifacts. No final model call.</li>
</ul>

<h2>Who is in charge of what</h2>
<p>Throughout this guide, boxes are coloured by who decides.</p>
<div class="legend"><span><i style="background:var(--host)"></i>Host only (Python, deterministic)</span><span><i style="background:var(--both)"></i>Model proposes, host checks</span><span><i style="background:var(--model)"></i>Model-led reasoning</span><span><i style="background:var(--store)"></i>Storage</span></div>
${flow(['Inventory|files, hashes|host', 'Map|five phases|both', 'Screen|close the clear|both', 'Investigate|paths, triage|both', 'Deep research|lenses, checks|model', 'Prove|exploit path|both', 'Review|observer, classifier|both', 'Report|local render|host'])}

${note('info', 'A note on the examples', 'Every example in this guide uses a fictional company, <strong>XYZ Corp</strong>, and a fictional service, <strong>Ledgerline</strong>. Finding names such as <em>F-101 Shared-shelf read</em> are invented labels. Numbers in worked examples are illustrative; numbers in tables marked <em>measured</em> come from the repository’s own fixtures and documentation.')}

<h2>Where to start</h2>
${cards([
  ['The 5-minute tour', 'The whole pipeline on one page.', 'tour'],
  ['A worked example', 'One scan of XYZ Corp’s Ledgerline, end to end.', 'worked-example'],
  ['Harness engineering', 'What the Python host does and why it is the product.', 'harness-engineering'],
  ['LLM engineering', 'How prompts, schemas and roles are built.', 'llm-engineering'],
  ['Cost engineering', 'Every technique that keeps spend predictable.', 'cost-overview'],
  ['State and graphs', 'The database, the three graphs and recovery.', 'state-database'],
])}
`);

/* ======================================================================== TOUR */
page('tour', 'Overview', 'The 5-minute tour',
  'The whole pipeline on a page: what each stage asks, who decides, and what it hands to the next.',
`
<p>A scan is a long chain of small, checkable steps. Each step reads saved results, asks the model one bounded question, validates the answer, and commits. Nothing downstream starts until its explicit prerequisites are committed.</p>

${flow(['1 Inventory|host|host', '2 Survey|1 call|both', '3 Outline|per 110k chars|both', '4 Trace|entrypoints|both', '5 Sweep|sinks|both', '6 Coverage|second reading|both'])}
${flow(['7 Screen|12 leads/call|both', '8 Investigate|batched 4–10|both', 'Depth router|host|host', '9 TryHarder|18 lenses|model', '10 ZeroDayEater|100 checks|model', '11 Exploit proof|cited path|both'])}
${flow(['12 Observer|audit + correct|both', '13 Classifier|independent|both', '14 Chainer|compositions|both', '15 Closure|3 saturation|both', '16 Report|deterministic|host'])}

<h2>One line per stage</h2>
${tbl(['#', 'Stage', 'The question it answers', 'Output'], [
  ['1', 'Inventory', 'What files exist and which are product code?', 'Hashed snapshot, role per file'],
  ['2', 'Survey', 'What is this system and what does its own code look like?', 'Components, trust zones, search patterns'],
  ['3', 'Outline triage', 'Which files touch outside input, dangerous operations or controls?', 'surface / no_surface / uncertain per file'],
  ['4', 'Entrypoint tracing', 'Where does each way in end up?', 'Boundaries with cited hops'],
  ['5', 'Sink sweep', 'Is any dangerous operation reachable that tracing missed?', 'reachable / unreachable / not_a_sink'],
  ['6', 'Coverage audit', 'Did triage miss anything?', 'confirmed / missed per file'],
  ['7', 'Lead screening', 'Which low-impact leads are clearly defended?', 'Closed leads (sampled for audit) and survivors'],
  ['8', 'Investigate', 'Can an in-scope attacker really do this?', 'Three paths, bedrock, TRIAGE, candidate'],
  ['9', 'TryHarder', 'What other attacks apply here?', 'Lens records with yield 0–10'],
  ['10', 'ZeroDayEater', 'Which invariants break across ten dimensions?', 'LAB prediction, CHECK cells'],
  ['11', 'Exploit proof', 'Show the path from entrypoint to vulnerable line.', 'EXPLOIT record, optional test'],
  ['12', 'Observer', 'Is the research honest and complete?', 'OK or VIOLATION with a directive'],
  ['13', 'Classifier', 'Would this be exploitable in production? How severe?', 'REPORT or not, severity'],
  ['14', 'Chainer', 'Do leads combine into something worse?', 'Composition candidates'],
  ['15', 'Closure', 'Is there anything left to find or resolve?', 'Three saturation records, or OPEN'],
  ['16', 'Report', 'What can a human act on?', 'Eight artifacts'],
])}

<h2>Three things happen in parallel to the pipeline</h2>
<ul>
  <li><strong>The journal.</strong> Every request is written to SQLite before it is sent, and every answer before it is processed.</li>
  <li><strong>The budget.</strong> Cost per task is measured; stage targets decide whether work runs, downgrades, holds or defers.</li>
  <li><strong>The policy.</strong> Each flow is judged against which attackers, preconditions and outcomes matter for this product type.</li>
</ul>

<h2>The shape of a lead’s life</h2>
${stack(['Mapping finds a boundary|an entrypoint reaches a dangerous operation|both', 'Policy + screen|out of scope or clearly defended? close with a reason|both', 'Investigate|three paths, defender’s belief, TRIAGE → depth|both', 'Deep research|only if impact × reachability earns it|model', 'Proof + review|exploit path, Observer, Classifier|both', 'Report or stay open|reportable only through host gates|host'])}
<p>Closing a lead is never silent: every exit records a reason, and leads that were deferred or skipped for budget appear in the report as <em>open</em>, not <em>clean</em>.</p>
`);

/* ======================================================================== WORKED EXAMPLE */
page('worked-example', 'Overview', 'A worked example: XYZ Corp’s Ledgerline',
  'One scan of a fictional billing service, followed from folder to report, with illustrative numbers.',
`
<p><strong>Ledgerline</strong> is XYZ Corp’s multi-tenant billing service: a REST API, a background job runner, and a small admin console. Customers (“workspaces”) store invoices, payment methods and ledger entries. A reviewer points Comet at the repository with default settings.</p>
${note('warn', 'Illustrative numbers', 'The counts below are invented to show proportions. They are not a benchmark. Real measured figures appear on the <a href="#/metrics">Metrics</a> page.')}

<h2>Step 1: Inventory (no model call)</h2>
<p>Comet walks the folder and finds 412 supported files. It excludes <code>.env</code> files, symlinks, binary-looking files, lockfiles and vendored libraries, then classifies the rest: 131 <em>core</em>, 64 <em>frontend</em>, 148 <em>test</em>, 52 <em>docs/data</em>. Only the 131 core files will be mapped. Each file is hashed and copied into a content-addressed snapshot, and the scan pins the digest. If any file changes later, Resume refuses.</p>

<h2>Step 2: Mapping (about 14 model calls)</h2>
${steps([
  '<strong>Survey (1 call).</strong> The model sees the layout and a few key files and says: “three components: <em>api</em>, <em>jobs</em>, <em>admin-console</em>; tenant isolation is by a workspace id on every row; queue consumers are declared with a <code>@consumer</code> decorator.” It writes 22 search patterns that match that convention.',
  '<strong>Outline triage (3 calls).</strong> 131 files are classified in three packets. 38 are <em>surface</em>, 79 <em>no_surface</em>, 14 <em>uncertain</em>.',
  '<strong>Tracing (7 calls).</strong> 46 entrypoints are traced to their sinks. 31 become boundaries with cited hops; 15 are dismissed with reasons (“read-only health check, no input”).',
  '<strong>Sweep (2 calls).</strong> Three dangerous operations that tracing never reached are shown with their callers. Two are reachable from an untraced job file (a new round starts); one is not a sink.',
  '<strong>Coverage audit (2 calls).</strong> A second reading re-checks 12 of the 79 <em>no_surface</em> files (all those the model’s own patterns contradicted, plus a seeded sample). One was a miss. Its lines are traced.'
])}
<p>Result: <strong>34 boundaries</strong>, each a lead with an attacker start, a sink, cited hops and an estimated impact rung.</p>

<h2>Step 3: Policy and screening</h2>
<p>The policy declares Ledgerline a <em>multi-tenant SaaS</em>. Attackers who start as anonymous users, signed-in users, tenant users, remote peers or untrusted input are in scope. An “operator with a stolen internal credential” is not, so 4 leads are excluded and logged with that reason.</p>
<p>Of the remaining 30 leads, 14 have an estimated impact of rung 2 or lower. They are screened 12 per call: 10 are closed (<em>refuted</em> or <em>no_impact</em>, each citing the control), 4 go on. Two of the 10 closures are re-read by an independent audit.</p>

<h2>Step 4: Batched investigation</h2>
<p>20 leads now need full investigation. Leads that share code travel together: two batches of six and one of eight, three calls instead of twenty. Each lead returns three divergent attack paths, the defender’s belief and a TRIAGE. Python reads the triages and sets depth:</p>
${bars([['close (audit only)', 11, '11 leads'], ['focused', 6, '6 leads'], ['deep', 3, '3 leads']], {max: 12})}

<h2>Step 5: Deep research, only where earned</h2>
<p>The three deep leads are rung 5 or higher and reachable with a signal. They receive all 18 TryHarder lenses and the full gated ZeroDayEater checks in a batched deep pass. The six focused leads get six lenses and four dimensions each. The eleven closed leads skip both stages.</p>

<h2>Step 6: Proof and review</h2>
<p>Four leads now carry candidate findings. Each needs a cited <code>EXPLOIT</code>: at least two ordered hops from the attacker’s entrypoint to the vulnerable line, each citing source the host supplied. The Observer audits the research; for one lead it finds the triage understated and returns it with a directive. A targeted correction re-opens only the affected checks. The Classifier then re-reads each vulnerable line and decides.</p>
${tbl(['Finding', 'What it is, in plain terms', 'Status', 'Severity'], [
  ['F-101 Shared-shelf read', 'A signed-in customer can read another customer’s records by changing an identifier.', 'source_proven', 'High'],
  ['F-102 Side-door refund', 'A low-privilege role can reach an operation meant for finance staff through a second route.', 'source_proven', 'High'],
  ['F-103 Echo-note render', 'A free-text note is shown back to other users without being neutralised.', 'path_traced', 'Medium (not yet reportable: independent review disagreed)'],
  ['F-104 Quiet-retry', 'A job retry can apply the same credit twice under a race.', 'unresolved', 'Needs a runtime to prove; stays open'],
])}

<h2>Step 7: Chains, closure, report</h2>
<p>Chainer groups F-101 and F-102 (they share a named trust edge, the workspace boundary) but cannot show a rung increase of at least two, so no composition is reported. Closure needs three separate saturation calls with zero new facts; because F-104 awaits a disabled runtime, the host records <strong>OPEN</strong> without a model call. The scan ends <code>completed_with_warnings</code>.</p>
<p>The folder now holds <code>report.md</code>, <code>findings.json</code>, <code>coverage.json</code>, <code>manifest.json</code>, <code>report.sarif</code>, <code>workflow.json</code>, <code>tests.json</code> and <code>efficiency.json</code>. SARIF contains F-101 and F-102 only.</p>

<h2>What if the laptop sleeps in the middle?</h2>
<p>Suppose the process dies during the batched investigation. On Resume, Comet re-plans from saved results. Task identities are deterministic, so no queue is duplicated. Answers already received are replayed locally, without a model call. A request that was sent but never answered is <em>uncertain</em>: it is reconciled by saved run id, never silently re-sent. Mapping (14 calls) is not repeated.</p>

${fig(bars([['Inventory', 0, '0 calls'], ['Mapping', 14, '14'], ['Screening', 2, '2'], ['Investigate (batched)', 3, '3'], ['Deep pass (batched)', 3, '3'], ['Proof + audit + review', 11, '11'], ['Chain + closure', 4, '4']], {max: 14}), 'Illustrative model calls per stage for the Ledgerline scan (about 37 in total).')}
`);

/* ======================================================================== PRINCIPLES */
page('principles', 'Overview', 'Design principles',
  'Ten rules that explain almost every decision in the codebase.',
`
<p>When a design question comes up, these are the tie-breakers. Each has a visible footprint in the code and a price.</p>

<h2>1. The model proposes; the host disposes</h2>
<p>The model never writes to the database, promotes a finding, marks a test as run or decides that a gate is satisfied. It emits structured <em>actions</em> and <em>records</em>. Python parses, validates and commits them. Even the status <code>source_proven</code> is assigned only by host gates.</p>
${tradeoff('<p>A confident but wrong model cannot corrupt the ledger or the report.</p>', '<p>Every rule has to be written and tested as code. The model is sometimes told “no” for a formatting reason.</p>', '<p>Rejections are corrective: the exact missing field is returned so the next turn can fix it (see <a href="#/harness-engineering">Harness engineering</a>).</p>')}

<h2>2. Evidence before assertion</h2>
<p>A claim is supported only by source that the host itself supplied to the model. Citations are <code>file:start-end</code> windows checked against the supplied set. A note without host-supplied citations is saved as a <code>gap</code>. A line the model “remembers” from training data cannot hold a finding up.</p>

<h2>3. Corrective, not terminal</h2>
<p>Early versions threw away a whole answer when one record was malformed, and real scans ended “completed” with zero findings despite real traces. Now each record and finding is judged on its own, valid ones are saved, and each rejected one returns exact feedback. A task is set aside only after four consecutive answers that could not be applied.</p>

<h2>4. Journal before dispatch</h2>
<p>A request is persisted before it is sent; a response before it is processed. “What did we ask, what did we get, what did it cost” always has an answer, and a crash is a pause, not a loss.</p>

<h2>5. Deterministic identity</h2>
<p>Task ids are derived from content (for example a digest of the stage and its input ids). Re-planning after a crash recreates identical ids, so nothing is queued twice and saved results attach to the right task.</p>

<h2>6. Depth follows impact</h2>
<p>A thread’s research depth is derived by code from its own TRIAGE: attacker exposure, reachability, impact rung, signal and likelihood. High-impact, reachable leads get the full checklist; low-signal leads close after an independent audit. Depth never decreases once raised.</p>

<h2>7. Pay fixed costs once</h2>
<p>Most of a model call’s price is instructions, schemas and re-sent context, not the answer. Comet batches leads that share code, orders prompts so shared text is a stable prefix, and sends identical skill content once.</p>

<h2>8. Say what is not known</h2>
<p>Missing runtime, missing source, budget deferral and unresolved disputes all become explicit <em>gaps</em> or <em>open</em> items. No stage may turn an absence of evidence into a clean bill of health, and the report keeps unfinished counts next to cost.</p>

<h2>9. Offline first, bounded paid tests</h2>
<p>The unit tests use scripted transports and local fake servers. A test-only switch refuses every model except the designated one and refuses network calls from provider transports. Paid checks are small, bounded and run on examples only.</p>

<h2>10. Preserve the originals</h2>
<p>The 14 original skill documents ship verbatim, hashed, and pinned per scan. Every runtime adaptation lives in one Python module that rebinds paths and states execution facts. A change to the method needs a deliberate new assessment, never an implicit replay.</p>

${note('tip', 'Why these ten matter together', 'Principles 1–5 make the system <em>trustworthy</em> (what it reports is checked). 6–7 make it <em>affordable</em>. 8 makes it <em>honest</em>. 9–10 make it <em>maintainable</em>.')}
`);
})();
