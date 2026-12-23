'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== STATE / DB */
page('state-database', 'State and graphs', 'The database',
  'One SQLite file per scan. It is the journal, the memory, the task graph and the evidence graph.',
`
<p>Comet has no server database. Each assessment owns a <code>state.sqlite3</code> under <code>&lt;repo&gt;/.comet/scans/&lt;id&gt;/</code>. A small application-level index only records <em>where</em> each assessment lives, so scans from many repositories stay discoverable. Request payloads, events, evidence, findings, tasks and continuation pointers never leave the assessment’s own file.</p>

<h2>Tables</h2>
${stack([
  'sessions|options, scope, pinned skill hashes, provider profile, status|store',
  'tasks|id · stage · state · data (depends_on, thread, plan, observations): the task graph|store',
  'actions|id · task · state · request · response · cost · remote: the journal|store',
  'events|append-only: lifecycle, status, usage, tool, result events|store',
  'evidence|typed ledger records: PATH, TH, CHECK, BEDROCK, TRIAGE, EXPLOIT, OBS, CLS…|store',
  'findings|candidates with status, severity, likelihood, exploit score|store',
  'workflow|append-only workflow records committed with continuations|store',
  'heartbeats · action_usage|minute heartbeat; parsed token counters per answer|store',
  'session_locations · task_locations · action_locations|lookup index: id → directory or session|store',
])}
<p>Rows hold a JSON <code>data</code> column plus the few columns queries need (<code>session</code>, <code>stage</code>, <code>state</code>, <code>task</code>). That keeps schema churn low while contracts evolve, and it is enough because the graphs the engine needs are small and read as a whole.</p>

<h2>The action journal</h2>
<p>An <em>action</em> is one model response, including lookups, final answers and malformed replies. Its state machine is the heart of crash safety.</p>
${flow(['prepared|request saved, nothing sent|store', 'sent|remote id saved|store', 'answered|response saved before processing|store', 'committed|task + evidence + findings in one transaction|store'])}
<p>Side exits: <code>discarded</code> (prepared but never sent, replaced), <code>superseded</code> (an in-flight action made obsolete by a task update).</p>
${tbl(['Crash happens…', 'What resume does'], [
  ['Before “sent”', 'The prepared request is still there. It is sent now; nothing was billed.'],
  ['After “sent”, before an answer', 'The outcome is <em>uncertain</em>. Comet reconciles by saved run id; it never silently re-sends. Operator action may be required if the runtime is gone.'],
  ['After “answered”, before commit', 'The saved answer is re-processed locally. <strong>No new model call.</strong>'],
  ['After commit', 'Nothing to redo.'],
])}

<h2>Durability, with a price tag</h2>
<ul>
  <li><strong>WAL.</strong> Readers do not block the writer.</li>
  <li><strong><code>synchronous=FULL</code> only for the idempotency journal</strong> (prepare, remote id, response, commit, retry). Routine writes use <code>NORMAL</code>, which survives a process crash.</li>
  <li><strong>One long-lived connection per database,</strong> with link checks run once per assessment, not once per access.</li>
  <li><strong>Atomic file writes</strong> for the artifacts and the credentials file.</li>
  <li><strong>Missing state is never replaced with an empty database.</strong> A scan with lost state is an error, not a fresh start.</li>
</ul>
<p>Why the split? The first version reopened SQLite on every access on a slow share and used <code>FULL</code> everywhere: 150–300 ms per call under one global lock. Reuse and selective <code>FULL</code> took the same operations to 10–150 ms.</p>

<h2>What is deliberately not stored</h2>
<ul>
  <li><strong>Token deltas.</strong> Streamed text and thinking deltas used to be JSON-encoded, redacted and inserted (about 1,700 rows per call; 205 MB and 551,361 rows in one slow scan). They are now counted into a <code>stream_summary</code>. Lifecycle, status, usage, tool and result events, and the final answer, are still saved. A batch of up to 128 events or one second is flushed together.</li>
  <li><strong>Prompts in the recovery file.</strong> <code>recovery.json</code> is a summary (action ids, states, sizes). It used to duplicate every prompt and answer (49 MB rewritten every minute).</li>
</ul>

<h2>Isolation of the output directory</h2>
<ul>
  <li>The <code>.comet</code> subtree has an ownership marker and its own ignore file and is excluded from every source inventory.</li>
  <li>Symlink or junction redirection and unrelated pre-existing output directories are rejected.</li>
  <li>A worker lock allows one executing engine per assessment.</li>
</ul>
${tradeoff('<p>Zero infrastructure, one file per scan to copy, inspect or delete, and a perfect audit trail of exact prompts and answers.</p>', '<p>Large scans produce large files; a single writer limits throughput; the JSON-in-column design gives up ad-hoc relational queries.</p>', '<p>Cheap indexes (<code>actions(task)</code>, covering index on action metadata, per-session indexes), no token-delta rows, and a summary checkpoint. The measured fix cut one step’s local work from 3.5 s to 1.07 s.</p>')}
`);

/* ======================================================================== GRAPHS */
page('graphs', 'State and graphs', 'Three graphs, one database',
  'Source graph, task graph, evidence graph. Each answers a different question, and none needs a graph database.',
`
<p>“Graph” appears three times in Comet and means something different each time. All three live in the same SQLite file, and a graph database would add operations without adding capability: the graphs are small, are read whole, and change in well-defined transactions.</p>
${tbl(['Graph', 'Nodes', 'Edges', 'Answers'], [
  ['Source graph', 'Components, files, entrypoints, sinks, controls', '“reaches” (cited hops), “calls”, “covers”', 'What can an attacker reach, and where does it end?'],
  ['Task graph', 'Tasks (stage, thread, state)', '<code>depends_on</code> prerequisite ids', 'What may run next? What did a crash leave behind?'],
  ['Evidence graph', 'Typed records and findings', 'citations, <code>supersedes</code>, invalidations', 'What does a claim depend on? What is still valid?'],
])}

<h2>1 · The source graph: what reaches what</h2>
<p>Mapping builds it from model verdicts and host-verified citations: <em>entrypoint → hops → sink</em>, with controls observed along the way. A boundary is a path in this graph; a lead is a boundary plus an attacker start. The sweep exists to find nodes that have no incoming path and force a verdict.</p>
${flow(['POST /invoices/export|entrypoint · http|host', 'ExportController.run|hop 1|both', 'LedgerRepo.load(id)|hop 2|both', 'SELECT … WHERE id=?|sink|model'])}
<div class="callout bad"><b>Missing control (F-101 Shared-shelf read)</b><div>No edge connects the workspace check to the load. That absence is what the investigation names.</div></div>
<p>Hop citations are <code>file:start-end</code> windows. Citations can span adjacent supplied windows, but not unread holes. Literal-search hits are citable single lines but never count as mapping coverage.</p>

<h2>2 · The task graph: what runs next</h2>
<p>Tasks carry explicit prerequisite ids. The engine runs any task whose prerequisites are committed, with one active action per research thread.</p>
${stack(['Survey|', 'Outline → Trace → Sweep → Coverage|', 'Screen (batched)|', 'Investigate (lead A) · Investigate (lead B) · Investigate (lead C)|parallel', 'TryHarder (A) → ZeroDayEater (A)|A only: deep', 'Exploit proof → Observer → Classifier|per candidate', 'Chain (group)|only when ordinary work drains', 'Closure ×3 → Report|waits for everything'])}
<ul>
  <li><strong>Deterministic keys.</strong> A task’s id is a digest of its stage and input ids, so a re-plan after a crash lands on the same rows.</li>
  <li><strong>Planned from saved results.</strong> Each mapping phase is planned when the previous one finishes, from saved results only.</li>
  <li><strong>No closure while work is in flight.</strong> The final stage waits for every active task.</li>
  <li><strong>Thread = one lead’s research.</strong> Later stages for a lead share its thread id; a batch is a <em>carrier</em> task whose parts are applied to member tasks.</li>
</ul>

<h2>3 · The evidence graph: what claims depend on</h2>
<p>Every record carries an id, a kind, a key, a summary and structured data. Records <em>cite</em> source windows and may <em>supersede</em> earlier records. The engine builds an <strong>effective view</strong> by following supersedes and invalidations; raw history is append-only and never rewritten.</p>
${flow(['TRIAGE v1|rung 3|store', 'PATH ×3|', 'CHECK cells|dimension × pass', 'EXPLOIT|hops', 'OBS audit|VIOLATION: triage understated|both', 'TRIAGE v2|supersedes v1 · rung 5|store'])}
<p>When the Observer names <code>invalidated_records</code>, the host walks the graph: overlapping source windows and transitive dependencies are invalidated, the thread is routed to the earliest affected stage, and the finding loses reportability until a fresh review completes. Everything not downstream stays valid.</p>
${tbl(['Rule', 'Effect'], [
  ['Inheritance guard', 'Unaffected records are reused only within the same assessment, stage, hypothesis, source digest and contract version'],
  ['New relevant facts', 'Invalidate inherited checks'],
  ['Resolved audit markers', 'Keep invalidation seeds; an invalid row can never be revived'],
  ['Unspecified correction', 'Invalidates all of the thread’s proof'],
])}

${tradeoff('<p>Each graph is queryable with plain SQL; there is no second system to run, back up or reconcile.</p>', '<p>Graph traversals (transitive invalidation, effective view) are code, not a query language.</p>', '<p>The graphs are per-scan and small; traversals are bounded by ledger size and covered by tests.</p>')}

${note('tip', 'Minimal visualisation, by design', 'The report presents graphs as cited hop lists, coverage tables and counts rather than node-link pictures. In review, a path you can click through line by line is more useful than a diagram of one.')}
`);

/* ======================================================================== SCHEDULER */
page('scheduler', 'State and graphs', 'Scheduling and concurrency',
  'Keep the provider busy without flooding it, and never start work whose prerequisites are not committed.',
`
<h2>Ordering</h2>
<ol>
  <li><strong>Mapping tasks first</strong>, in phase order: survey, outline, trace, sweep, coverage.</li>
  <li>Then by <strong>potential impact</strong> (triage rung, or mapping rung before triage), highest first.</li>
  <li>Then by <strong>pipeline order</strong> and <strong>queue order</strong>.</li>
</ol>
<p>Within a stage a boundary priority of 1 outranks the default of 5.</p>

<h2>Concurrency: additive increase, multiplicative decrease</h2>
${flow(['Start 8|', 'Clean completion ×4|', '+1 (up to 10)|', 'Run interrupted in transit|', '÷2 (floor 3)|'])}
<p>The scheduler starts with up to <strong>8</strong> concurrent model calls and may range between <strong>3 and 10</strong>. After four clean completions in a row it raises the limit by one. When a run is interrupted in transit it halves the limit, never below the floor. The mechanism is TCP-like: probe upward gently, back off hard when the path misbehaves.</p>
<ul>
  <li><strong>One active action per research thread.</strong> A thread’s checks depend on each other, so splitting them would only add speculation.</li>
  <li><strong>No speculative calls.</strong> The scheduler never creates extra calls to fill unused slots; fewer ready tasks means fewer concurrent calls.</li>
  <li><strong>Docker execution is serialized.</strong> The limit concerns model inference.</li>
  <li><strong>Two local replay lanes.</strong> Applying a lead’s part of a batched answer is local work protected by the step lock. Two lanes keep it moving; more only queue ahead of paid calls.</li>
</ul>

<h2>The canary gate</h2>
<p>A stage proves its protocol on one thread before fanning out: it opens to parallel threads after its <strong>first accepted answer</strong>, not after its first finished task (which used to mean waiting for one thread to finish about 13 turns). This avoids sending 10 identical contract mistakes in parallel.</p>

<h2>Blocking on completions, not polling</h2>
<p>The scheduler waits on futures with a one-second timeout and wakes when one completes. It used to poll the database four times a second while holding the step lock. A background refresher renders progress at most every 30 seconds without the full-prompt efficiency scan.</p>

<h2>Locking</h2>
<ul>
  <li>Preparation and application sections share a reentrant <em>step lock</em>, released only around provider inference. Results are saved immediately on receipt; application then serializes refreshes of shared state.</li>
  <li>Evidence loads once per step, not once per record. The quadratic open-gap scan became a set lookup.</li>
</ul>

<h2>Stopping</h2>
${tbl(['Event', 'What happens'], [
  ['Pause', 'Stops new dispatch, drains in-flight calls and preserves paid answers. An idle pause completes immediately.'],
  ['Cancel / error / quota', 'Stops outstanding dispatch; keeps received answers and uncertain ids.'],
  ['Model run limit reached', 'Drains in-flight runs and pauses; remaining tasks stay pending. Resume with a larger total.'],
  ['SIGTERM / SIGHUP', 'Pause live scans and close the bridge.'],
])}
<p>The model run limit counts each <em>new dispatch</em> as one slot before the transport runs. Saved responses, local batch applications and reconciliation of already counted sends use none. It cannot cap provider-internal retries or guarantee a dollar total.</p>
${tradeoff('<p>Close to the provider’s comfortable parallelism, and fast recovery from a bad stretch.</p>', '<p>Throughput is limited by the one-per-thread rule and by a single writer.</p>', '<p>Batching shares calls across leads, the canary gate saves wasted parallel errors, and replays run on their own lanes.</p>')}
`);

/* ======================================================================== RECOVERY */
page('recovery', 'State and graphs', 'Recovery and resume',
  'Pause, crash, or quota stop: what is kept, what is re-run, and what Comet refuses to do silently.',
`
<h2>What Resume guarantees</h2>
${stats([['0', 'completed actions re-sent'], ['0', 'duplicate tasks from re-planning'], ['100%', 'of evidence and findings preserved'], ['1', 'provider: a scan resumes only on its own']])}
<ul>
  <li><strong>Completed actions are never dispatched again.</strong> Received answers replay locally.</li>
  <li><strong>Exact request reuse.</strong> A received action reuses its exact saved request even if context has since changed.</li>
  <li><strong>Uncertain sends are reconciled,</strong> never replaced silently. An explicit replacement counts as a separate dispatch.</li>
  <li><strong>The run limit persists</strong> across restarts. Resume keeps the saved limit unless a new total is given; a resumed total of 15 after 10 runs allows five more, and zero allows local work only.</li>
</ul>

<h2>What Resume refuses</h2>
${tbl(['Situation', 'Behaviour', 'Why'], [
  ['A pinned file changed', 'Rejected: needs a fresh assessment', 'Citations and digests would lie'],
  ['Skill documents or contract version changed', 'Rejected: needs a fresh assessment', 'Mixing methods in one ledger would corrupt it'],
  ['Provider credentials removed', 'Rejected with the reason', 'Saved run ids belong to that provider'],
  ['Assessment state missing', 'Error; never an empty replacement', 'Silent restarts hide data loss'],
  ['Code on disk differs from loaded code', 'Console refuses to start or resume', 'The old code would keep running'],
])}

<h2>Interruption types</h2>
${tbl(['Type', 'Cost of the interruption', 'Notes'], [
  ['Operator pause', 'None; in-flight calls finish', 'Paid answers preserved'],
  ['Process crash or sleep', 'At most the model calls in flight at that moment', 'Private model computation cannot be checkpointed'],
  ['Quota exhausted', 'None; scan becomes <code>quota_paused</code>', 'Resume after topping up'],
  ['Stalled stream', 'Resumes after the last host-tool checkpoint', 'A run with no saved checkpoint for 3 attempts is stopped'],
  ['Cancelled incomplete action', 'May need explicit retry', 'Completed work remains saved'],
])}

<h2>Recovery tools</h2>
<ul>
  <li><code>python -m comet recover --session ID --dry-run</code> inspects existing responses without a model call. Without <code>--dry-run</code> it restores candidate leads while retaining original requests, answers, usage and proof records. It never marks a lead reproduced or reportable.</li>
  <li><code>tools/replay_assessment.py</code> replays saved answers in disposable copies with a recording transport; it never calls a provider or modifies the repository.</li>
  <li>The minute heartbeat writes a durable summary snapshot with no model call.</li>
</ul>

<h2>Contract failures versus transport failures</h2>
<p>They are handled differently on purpose. A <strong>contract failure</strong> (the answer could not be applied) returns feedback and retries on the next turn; after four in a row the task is set aside as unresolved. A <strong>transport failure</strong> (the run stalled or failed in transit) sends no feedback, because the model did nothing wrong, and retries up to three times before setting the task aside. Resume reopens either.</p>
`);
})();
