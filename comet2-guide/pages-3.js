'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== INVENTORY */
page('inventory', 'Pipeline', 'Stage 1 · Inventory and scope',
  'Before any model is called, Comet decides what exists, what is product code, and freezes it.',
`
<p>Inventory is pure Python. It makes three promises that every later stage leans on: the file set is <em>known</em>, it is <em>classified</em>, and it is <em>frozen</em>.</p>
${io(['A repository directory', 'Scan options: map scope, depth policy, optional rules, test image'], ['<code>inventory.json</code> with a hash per file', 'A content-addressed snapshot under <code>source/</code>', '<code>inventory-scope.json</code> with role counts and exclusions', 'A pinned source digest saved into the scan scope'], ['No <code>.env*</code>, symlinks, binary-looking files, dependency or build trees', 'Prior scan output (<code>.comet</code>) is never indexed', 'A changed file on Resume is rejected'])}

<h2>How files are classified</h2>
${tbl(['Role', 'Mapped by default', 'Readable on demand', 'Examples'], [
  ['core', 'Yes', 'Yes', 'Server code, controllers, server templates, config, README/SECURITY docs, unclassified scripts'],
  ['frontend', 'Only with “also map client-only UI files”', 'Yes', 'Files in a package with a UI framework and no server or database dependency, static HTML'],
  ['test', 'No', 'Yes', '<code>*.test.*</code>, <code>*.spec.*</code>, files under <code>tests/</code>, <code>__tests__/</code>'],
  ['docs', 'No', 'Yes', 'Markdown other than README, SECURITY or a threat model'],
  ['data', 'No', 'Yes', 'JSON/XML/YAML over 200 KB'],
  ['excluded', 'No', 'No', 'Lockfiles, vendored and bundled libraries, generated and minified output'],
])}
<p><strong>When in doubt a file is core.</strong> A package listing a server framework, Electron or a database driver is never treated as browser-only. Mistakes should cost a little extra mapping, never a missed surface.</p>

<h2>Why freeze a snapshot?</h2>
<ul>
  <li><strong>Citations stay valid.</strong> A line number means the same thing at hour 1 and hour 6, and a source digest ties every finding to exact bytes.</li>
  <li><strong>The target is never edited.</strong> Tests, overlays and reads operate on copies or the snapshot.</li>
  <li><strong>Resume is exact.</strong> If the repository moved on, the scan refuses and asks for a new assessment, rather than mixing two versions in one ledger.</li>
</ul>
${tradeoff('<p>Reproducible evidence and a scan that cannot be corrupted by concurrent edits.</p>', '<p>A scan sees the repository as of its start; long scans may review stale code.</p>', '<p>Scans are cheap to restart on a new snapshot, and the digest makes the staleness explicit in the report.</p>')}

<h2>Inventory audit: do the books balance?</h2>
<p>Three reconciliation numbers should be zero when their inputs exist, and are reported in <code>coverage.json</code>:</p>
${tbl(['Field', 'Calculation'], [
  [k('unaccounted'), 'Files encountered minus indexed files, classified exclusions and all other omissions'],
  [k('selection_difference'), 'Initial mapping candidates minus final mapping files and survey exclusions'],
  [k('read_depth_difference'), 'Final mapping files minus the sum of recorded read depths'],
])}
<p>Zero means the counts balance. It does <em>not</em> prove each file was classified correctly or that all product code was read; the report says so.</p>
`);

/* ======================================================================== MAPPING CONCEPT */
page('mapping', 'Pipeline', 'Stages 2–6 · Route-first mapping',
  'Instead of reading every line, ask the model to understand the system first and then follow each way in to where it does damage.',
`
<p>Mapping answers: <em>where can outside input cause harm?</em> It is the most expensive thing to get wrong in either direction. Too shallow and you miss surface; too thorough and you spend the budget before research begins.</p>

<h2>The mapper we replaced</h2>
<p>The first design sent every line of every file to the model in 241-line windows. On one large repository that took <strong>1,285 mapping calls</strong>, and most of each prompt was repeated instructions. It was exhaustive in the same way a phone book is exhaustive: complete, and useless for deciding where to look.</p>

<h2>The route-first design</h2>
${flow(['Survey|understand the system|both', 'Outline triage|every file gets a verdict|both', 'Trace|entrypoint → sink|both', 'Sweep|sinks nobody reached|both', 'Coverage audit|second reading|both'])}
<p>Each phase is planned <em>only from the saved results of the previous one</em>, so re-planning after a crash recreates identical task keys. Accepted boundaries start investigating at once; unrelated mapping need not finish first.</p>

<h2>Who does what</h2>
${tbl(['The model', 'Python'], [
  ['Understands this repository’s architecture and conventions', 'Compresses source into packets and outlines'],
  ['Writes search patterns for how routes, consumers and sinks look here', 'Compiles them safely and runs them over every mapped file'],
  ['Gives each file a verdict and each entrypoint a boundary or dismissal', 'Checks every file, entrypoint and sink was answered; keeps the books'],
  ['Names entrypoints it finds and how they are invoked', 'Plans the next round only from saved results'],
])}
<p>Python never decides what is an entrypoint, a sink or a control.</p>

${stats([['1,285', 'calls the line-by-line mapper needed on one large repository'], ['1', 'survey call in the route-first design'], ['≈ 1 per 110k chars', 'outline triage packets'], ['10%', 'seeded audit sample of no_surface files']])}

<h2>The cost story in one paragraph</h2>
<p>Outlines compress a file to its declarations, attributes, imports, route/URL/SQL literals and the names each region calls. A 40,000-character file becomes a few thousand characters the model can classify. Whole-file reads are reserved for files that hold entrypoints, and even then only after triage. Full reads are where the money goes, so the design spends them only where an entrypoint exists.</p>

${tradeoff('<p>Orders of magnitude fewer calls, and the model’s judgment is used where it is strongest: understanding structure and intent.</p>', '<p>A wrong survey or a wrong verdict can hide surface. Model-written patterns are not guaranteed complete.</p>', '<p>Three independent safeguards: patterns that contradict a <em>no_surface</em> verdict force a re-read; a seeded 10% sample of the rest is re-checked; every sink must be reached or explicitly dismissed.</p>')}

<h2>Scope inside mapping</h2>
<p>The survey labels each component (<code>service</code>, <code>worker</code>, <code>library</code>, <code>cli</code>, <code>infra</code>, <code>tool</code>, <code>client</code>, <code>third_party</code>, <code>generated</code>, <code>test</code>, <code>docs</code>). Vendored libraries under ordinary directory names are caught by the survey’s label, not the path. In the default scope, client and tool components that found no way in are set aside as <em>offline</em>. That label is a model judgement, so the host overrides it: product types whose attackers include remote peers, other apps or web pages (desktop agents, mobile apps, browser extensions, firmware) are never offline, and neither is any client or tool whose own code takes network or IPC input (detected by a pattern scan of the component’s files).</p>
`);

/* ======================================================================== MAPPING PHASES */
page('mapping-phases', 'Pipeline', 'Mapping phases in detail',
  'Packets, duties, validators and limits for survey, outline, trace, sweep and coverage audit.',
`
<h2>Phase 1 · Architecture survey</h2>
${io(['Directory layout: directories, file counts, extensions (≤ 40,000 chars)', 'Key files: startup, routing, manifests, Dockerfiles, one sample per area (≤ 60,000 chars, 14,000 per file)'], ['Components with kind, paths and exposure', 'Auth model, trust zones, critical files', '1–80 search patterns with role entrypoint / sink / control'], ['Components must match mapped files', 'Patterns compile safely and are ≤ 200 chars, with no nested or leading unbounded repeats and no backreferences', 'At least one entrypoint and one sink pattern match, or a reason is given', 'A pattern with over 4,000 matches is returned as too broad'])}
<p>One call, up to 30 actions. The result steers everything else: what “an entry” looks like in this repository, which files are structurally important, and which components are in scope for the product type.</p>

<h2>Phase 2 · Outline triage</h2>
<p>Every mapped file gets exactly one verdict.</p>
${tbl(['Verdict', 'Meaning', 'Requires'], [
  [k('surface'), 'Touches outside input, a dangerous operation or a control', 'Lines for entrypoint, sink and control'],
  [k('no_surface'), 'Nothing here matters to an attacker', 'A reason (≥ 12 characters)'],
  [k('uncertain'), 'Cannot tell from the outline', 'Will be read whole during tracing'],
])}
<ul>
  <li>Packets hold up to 160 files / 110,000 characters. Files of 2,500 characters or less go whole; larger ones go as outlines of 12,000–40,000 characters, each with the model’s own pattern hits.</li>
  <li>Partial answers are progress: valid parts are saved and the next turn lists only what is missing. A malformed item in an otherwise complete answer gets one corrective turn, then the answer is accepted and the loss is recorded.</li>
</ul>

<h2>Phase 3 · Entrypoint tracing</h2>
<p>The model receives whole files that hold entrypoints (split into 70,000-character windows only when larger) plus up to 10 related outlines, same component first. For <strong>every</strong> entrypoint it must give either:</p>
<ul>
  <li>a <strong>boundary</strong>: entrypoint(s) → sink with cited hops, exposure, impact rung 0–7 and an open question; or</li>
  <li>a <strong>reasoned dismissal</strong> of 20 characters or more.</li>
</ul>
${tbl(['Rule', 'Why'], [
  ['A boundary must start at an entrypoint', 'One naming none is not investigated; its sink goes to the sweep instead.'],
  ['A cited point settles only the nearest duty (3 lines of drift allowed)', 'A dense route table cannot hide routes behind one citation.'],
  ['Entrypoint duties inside a boundary’s cited source join that boundary', 'Related routes share one investigation.'],
  ['New entrypoints must name inventory file, line and invocation kind', 'Kinds: http, grpc, rpc, graphql, websocket, soap, queue, event, webhook, cron, job, cli, ipc, service, file_watch, plugin, library_api.'],
  ['A pointer to something not in the inventory is kept as a gap', 'Never retried, never treated as read.'],
])}
<p>The model can read callees, models, middleware and startup wiring itself rather than handing them off. What the snapshot cannot answer (code outside the inventory, the identity provider, deployment) goes into <em>gaps</em>.</p>

<h2>Phase 4 · Sink sweep</h2>
<p>Every candidate sink (from triage or the model’s patterns) not reached by a traced flow is shown with 30 lines either side and the callers of its enclosing function, up to 40 sinks per packet. The model must say one of:</p>
${tbl(['Verdict', 'Needs'], [[k('reachable'), 'A boundary covering it, or an entrypoint in an untraced file (which starts another trace round)'], [k('unreachable'), 'A reason and a citation'], [k('not_a_sink'), 'A reason']])}
<p>Tracing and sweeping repeat while new entrypoints appear in untraced files, up to 3 rounds, plus one extra round if the audit escalates.</p>

<h2>Phase 5 · Coverage audit</h2>
<p>A second, independent reading re-checks triage with Observer and Recon methods. Its sample is chosen by a <em>seeded</em> random draw so a replay picks the same files.</p>
${bars([['Verdicts contradicted by patterns', 100, 'all re-read', ''], ['Truncated outlines', 100, 'all re-read', ''], ['Remaining no_surface files', 10, '10% sample (5–60)', 'mid'], ['Sweep “unreachable” decisions', 100, 'up to 40 challenged', '']], {max: 100})}
<p>A <em>missed</em> verdict turns into tracing duties for its lines and whole-file duties for its unread triage batch-mates. A <em>disagree</em> on a sweep decision re-reads the sink’s file.</p>

<h2>The coverage ledger</h2>
<p><code>mapping-coverage.json</code> records, for every mapped file: component, verdict, entrypoint/sink/control counts, read depth (<em>full</em>, <em>sink windows</em> or <em>outline only</em>), audit result and the boundaries citing it. Its summary lists the open questions. <code>--map-only</code> stops after mapping, to measure a repository’s map without starting investigations.</p>

${note('tip', 'Coverage is a ledger, not a claim', 'The audit proves the model <em>answered every duty</em>. It cannot prove the answers were right, which is why independent re-reads and the seeded sample exist, and why the report states what was read at which depth.')}
`);

/* ======================================================================== POLICY & SCREENING */
page('policy-screening', 'Pipeline', 'Stage 7 · Threat policy and lead screening',
  'Which attackers matter, and which leads are cheap to close? Decide it in code, not in the prompt.',
`
<h2>One rule for every product</h2>
<p>A lead exists only when an <strong>in-scope attacker</strong> can <strong>cross a privilege boundary</strong> and gain a <strong>concrete outcome</strong>. What varies by product is who the attackers are, which preconditions are realistic, and which outcomes matter. That is decided by deterministic host code over structured fields on each traced flow.</p>

<h2>Product types</h2>
${tbl(['Type', 'Attackers that start in scope'], [
  ['Multi-tenant SaaS / web API', 'anonymous, user, tenant user, remote peer, untrusted input'],
  ['Self-hosted server', 'same; non-default configuration penalised'],
  ['Desktop app / endpoint agent', 'anonymous, user, remote peer, untrusted input, local user'],
  ['Mobile application', 'anonymous, user, remote peer, untrusted input, other app'],
  ['Library / SDK', 'untrusted input, anonymous, remote peer'],
  ['CLI / developer tool', 'untrusted input, remote peer'],
  ['Browser extension', 'web page, untrusted input, remote peer, anonymous'],
  ['Infrastructure as code', 'anonymous, low cloud principal, user, tenant user'],
  ['Firmware / IoT', 'anonymous, adjacent, remote peer, untrusted input'],
  ['Smart contract', 'external account, anonymous, user'],
])}
<p>Starts outside this list (administrators, internal services, infrastructure access, build pipelines, physical access) are out of scope by default. Preconditions that are excluded by default include: a prior compromise, a stolen higher secret, an admin action, local or physical access, a non-default configuration, and a dependency failure.</p>

<h2>Operator opt-ins</h2>
<p>Seven switches widen the whole scan: internal attackers, administrators abusing their own scope, local attackers, misconfiguration issues, fail-open behaviour during a backend outage, denial of service by signed-in users, and build or developer tooling.</p>

<h2>Safety valves against wrong exclusions</h2>
<ul>
  <li><strong>Uncertainty keeps a lead.</strong> A wrong exclusion costs more than a wrong inclusion.</li>
  <li><strong>Every exclusion has a recorded reason</strong> and appears in the report.</li>
  <li><strong>A privileged-attacker label must cite a check.</strong> “Only admins can reach this” excludes a flow only if the tracer cites the restricting <code>path:line</code>, verified to exist. An uncited label is a guess and the flow is kept.</li>
  <li><strong>High-impact server-side outcomes stay in scope</strong> whoever the attacker is, when the estimated CVSS 3.1 score is 7.0 or more.</li>
  <li><strong>Learning from the operator.</strong> Triage reasons given in the report UI (for example “needs internal access”) tighten the matching rule for that product type only after being given five times across scans.</li>
</ul>

<h2>Lead screening</h2>
<p>Leads with an estimated impact of rung 2 or lower are not worth a full investigation each. They are <em>screened</em>: up to 12 leads that share source go to one call, which returns a verdict per lead.</p>
${tbl(['Verdict', 'Effect'], [[k('refuted'), 'A cited control blocks every listed pair'], [k('no_impact'), 'Nothing of value can be gained'], [k('out_of_policy'), 'Attacker, precondition or outcome is outside threat policy'], [k('investigate'), 'Goes on to batched investigation']])}
<h3>Closing is audited</h3>
<p>A screen can only be trusted if a sample is double-checked. Every closure of a critical, high or unauthenticated lead is audited; one in six of the rest. The auditor checks the control “really blocks every listed pair”; a wrong closure is a VIOLATION and returns the lead to investigation. Out-of-policy closures are never re-opened to research an out-of-policy attacker.</p>
${tradeoff('<p>A single call closes a dozen leads for a fraction of the cost of investigating each. Most leads in a typical repository are low-impact.</p>', '<p>A closed lead is, by construction, less examined than an investigated one.</p>', '<p>Audit sampling; fewer than 3 new leads skip screening; from rung 3 up, batched investigation costs about what a screen does, so there is no second call for survivors.</p>')}
`);

/* ======================================================================== INVESTIGATION */
page('investigation', 'Pipeline', 'Stage 8 · Investigation',
  'Three divergent attack paths, the defender’s belief, and the lead’s own honest triage.',
`
<p>One investigation exists per <em>sink site</em>: the enclosing declaration. It owes a verdict for every entrypoint that reaches that site, whatever the mapping wording, so a dense route table cannot slip through. A pair discovered after the investigation started gets its own.</p>

${io(['The lead: sink, entry-point pairs, cited hops from mapping', 'A code-first source packet with every entry, sink and hop window', 'Relevant ledger records'], ['3 × PATH (obvious, lateral, unintended) each with hypothesis and falsifier', 'BEDROCK: the defender’s belief and the smallest counterexample', 'TRIAGE: exposure, reachability, impact rung, signal, likelihood', 'Candidate findings, each with an EXPLOIT path'], ['A TRIAGE rung below the mapping estimate needs a cited blocking control', 'Done without TRIAGE is rejected', 'Findings must carry a hop-by-hop exploit'])}

<h2>Three divergent paths</h2>
<p>The model must explore <strong>obvious</strong>, <strong>lateral</strong> and <strong>unintended</strong> attack paths, each with a hypothesis and a falsifier. This is a cheap defence against the commonest LLM review failure, anchoring on the first plausible story. A single enforcer and counterexample are required afterwards.</p>

<h2>Bedrock: what does the defender believe?</h2>
<p>A BEDROCK record states the <em>assumption</em>, the <em>enforcer</em> that is supposed to uphold it, the <em>smallest counterexample</em>, the actual path, the blast radius, the fix and a regression test plan. It forces the model to name the control it expects and show a case it fails to cover, rather than gesture at “missing validation”.</p>

<h2>Triage decides how much more to spend</h2>
${tbl(['Field', 'Values', 'Used for'], [
  ['attacker exposure', 'unauthenticated · any_user · tenant_user · admin · internal', 'Exposure weight in the score'],
  ['reachability', 'traced · plausible · unreachable', 'Unreachable closes'],
  ['impact_rung', '0–7 of the worst realistic outcome', 'Tier and depth'],
  ['signal', 'strong · weak · none', 'Whether deeper research is justified'],
  ['likelihood', 'high · medium · low · none', 'Score and tier C eligibility'],
  ['lenses / dimensions', '≥ 6 ranked TryHarder lenses; 2–10 dimensions', 'Which deeper checks to run'],
])}
<p>The model proposes the triage; <strong>Python derives the depth</strong> (next page). The model cannot lower the mapping’s impact estimate without citing the control that blocks it, and an understated triage is a VIOLATION if the Observer catches it.</p>

<h2>Batched investigation</h2>
<p>Leads that share code travel together in batches of 4, 6, 8 or 10 (4 for critical leads). Each lead gets its own entry in the answer and the host applies each part to that lead’s <em>own</em> task, exactly as a single-lead answer would be applied. Records, findings, routing, audits and resume therefore use the same code paths.</p>
<ul>
  <li>A batch’s source packet starts at 48,000 characters and scales with the leads in it up to 112,000: about 16,000 characters and 3 lookups for each high-impact lead, 6,000 and 1 for the rest.</li>
  <li>A lead whose part is rejected receives its exact feedback and joins a later batch. After two failed batched attempts it runs alone.</li>
  <li>A lead left unresolved only for lack of code names it (<code>needs</code>); the host fetches that code with no model call and it gets one more batched turn.</li>
</ul>

<h2>Findings are merged, not duplicated</h2>
<p>Leads in the same file, in the same weakness family and within 15 lines are one issue; restated leads merge into a single finding as related claims.</p>
${tradeoff('<p>Anchoring is broken by design; every candidate comes with a falsifier and a named control.</p>', '<p>Three paths and a bedrock make each investigation longer than a single guess.</p>', '<p>Triage lets low-signal leads close right after an independent audit, and batching spreads fixed cost over 4–10 leads.</p>')}
`);

/* ======================================================================== DEPTH */
page('depth', 'Pipeline', 'The depth router',
  'Python, not the model, decides how deep each thread goes, from its own triage.',
`
<p>After investigation, a deterministic function (<code>triage_depth</code>) reads the thread’s latest TRIAGE and the candidate state and returns one of three depths.</p>
${tbl(['Depth', 'When', 'What runs'], [
  ['<strong>close</strong>', 'No candidate and no strong signal; or unreachable; or a candidate that <em>already has a cited exploit path</em> (it goes straight to independent review)', 'Independent audit only'],
  ['<strong>focused</strong>', 'A candidate below critical/high; a medium lead (rung 3–4) that is reachable with signal; or an audit-imposed minimum', 'The lenses and dimensions chosen in triage'],
  ['<strong>deep</strong>', 'Reachable lead at rung ≥ 5, signal not none, no proven exploit yet, and no other thread already deep on the same root cause', 'All lenses and gated checks for its tier'],
])}

${flow(['Investigate|TRIAGE saved|both', 'triage_depth|host|host', 'close → audit|', 'focused → proof|light deep pass', 'deep → TryHarder → ZeroDayEater|', 'Proof → review|'])}

<h2>Rules that keep it honest</h2>
<ul>
  <li><strong>Never lowered.</strong> Depth never decreases once raised for a thread.</li>
  <li><strong>Audit floor.</strong> After an audit VIOLATION, depth is floored at <em>focused</em>.</li>
  <li><strong>Missing triage is conservative.</strong> No usable triage and a candidate → focused; no triage and no rung → close with an audit.</li>
  <li><strong>One deep per root cause.</strong> If another thread already researches the same root cause in depth, this one drops to focused (or close).</li>
  <li><strong>Budget cap.</strong> A stage budget can cap depth (never below what an audit imposed) and a cap below deep keeps the light tier.</li>
  <li><strong>Exhaustive policy.</strong> <code>--depth exhaustive</code> restores all 18 lenses and 100 checks on every thread.</li>
</ul>

<h2>Tiers inside deep and focused research</h2>
${tbl(['Tier', 'Earned by', 'Lenses', 'Dimensions', 'Deep passes required for'], [
  ['<strong>A</strong>', 'Rung 6–7, or unauthenticated at rung ≥ 5', '18', 'All 10', 'Every reachable dimension (ok, gap or broken-inv)'],
  ['<strong>B</strong>', 'Rung 5', '10', '6 chosen', 'Dimensions whose gate shows gap or broken-inv'],
  ['<strong>C</strong>', 'Medium impact (rung 3–4), reachable, with signal', '6', '4 chosen', 'Only a broken-inv gate'],
])}
<p>Exposure and impact drive everything. Rungs 6–7 are unauthenticated access and code execution or total compromise; rung 5 is a privilege crossing.</p>

${fig(bars([['close', 11, 'cheapest · audit only', ''], ['focused (tier C)', 6, 'moderate', 'mid'], ['deep (tier B)', 2, 'expensive', 'bad'], ['deep (tier A)', 1, 'most expensive', 'bad']], {max: 12}), 'Illustrative distribution for 20 leads: most close cheaply, a few earn the full checklist.')}

<h2>Corrections scale with impact</h2>
<p>When the Observer finds a violation, the thread is re-run. How many times depends on the auditor’s honest rung:</p>
${tbl(['Impact', 'Correction cycles', 'Why'], [['low', '0', 'A disputed low-impact closure is left open for manual review'], ['medium', '1', 'One re-investigation that does not reopen TryHarder or ZeroDayEater'], ['high', '3', 'Worth another full pass']])}
${tradeoff('<p>The checklist is spent where an attacker gains most. No model call decides how many model calls to make.</p>', '<p>A mis-triaged lead can be under-researched.</p>', '<p>The Observer must challenge every triage, understatement is a VIOLATION, depth only rises, and low-impact disputed closures stay visibly open.</p>')}
`);

/* ======================================================================== DEEP RESEARCH */
page('deep-research', 'Pipeline', 'Stages 9–10 · TryHarder and ZeroDayEater',
  'Eighteen attack lenses and a ten-by-ten grid of invariants. Gated so only reachable ground is covered.',
`
<h2>TryHarder: lenses</h2>
<p>TryHarder asks the model to attack the lead from different, <em>target-specific</em> angles. Eighteen lens documents ship in the original method; tier A uses all 18, B ten, C six.</p>
<p>Each lens produces one TH record:</p>
${tbl(['Field', 'Meaning'], [[k('n'), 'Lens number'], [k('h'), 'Specific hypothesis for this code'], [k('f'), 'What would falsify it'], [k('e'), 'Cited source windows'], [k('m'), 'Method: <code>source_trace</code>, <code>host_test</code> or <code>unrun</code>'], [k('r'), 'Result'], [k('y'), 'Yield 0–10']])}
<ul>
  <li>A lens that does not apply is <code>{n, na: why in ≤ 12 words}</code>, not padding.</li>
  <li>Yield ≥ 4 needs source tracing or execution; yield ≥ 9 or a <code>host_test</code> method needs a completed host test record.</li>
  <li><strong>Promising unrun work blocks completion.</strong> A missing runtime is a gap, never “executed”.</li>
  <li>A duplicate lens (same hypothesis under another key) is rejected as padding.</li>
</ul>

<h2>ZeroDayEater: invariants across dimensions</h2>
<p>ZeroDayEater is a pre-registered experiment. The model first records a <strong>LAB</strong> prediction, then works through a grid:</p>
${tbl(['Dimensions (10)', 'Passes (1–10)'], [['dataflow · parser · sanitizer · authz · state · trust · error · config · dependency · chain', '1 existence · 2 reachability · 3 contract · 4 edge · 5 race · 6 version · 7 config · 8 chain · 9 attacker model · 10 defender belief']])}
<p>Each cell is scored <code>ok</code> (examined and holds), <code>na</code> (does not apply, say why), <code>gap</code> (cannot be determined from the snapshot, say what is missing) or <code>broken-inv</code> (invariant violated). Scores are categories, never numbers.</p>

<h3>The gate: skip what cannot matter</h3>
<p>Every dimension first answers three <strong>gate passes</strong>: 1 (does it exist on the attack path?), 2 (can a low-trust boundary reach it?) and 9 (which in-scope identities reach it?).</p>
${flow(['Gate 1, 2, 9|per dimension|model', 'Any gate = na ?|host|host', 'closed|dimension done', 'Passes 3–8, 10|only for reachable ones|model'])}
<p>A gate scored <code>na</code> closes the dimension. Only dimensions that pass all three gates owe the seven deeper passes. Under exhaustive depth all 100 cells are required. The Observer treats a wrong <code>na</code> as a VIOLATION and returns the thread.</p>
<ul>
  <li>A <code>broken-inv</code> cell forces its BEDROCK record before any further check.</li>
  <li>The expert model, if different, is used here and only here.</li>
</ul>

<h2>Merged deep pass</h2>
<p>For batches, TryHarder and ZeroDayEater are merged into one call per batch of up to 10 leads, with their code and earlier research in the packet and 3 lookups for the whole batch. Each lead’s <code>owes</code> field lists exactly what it needs: lens numbers, dimensions and which deep passes. Submit early and resend only what the report lists as missing or rejected.</p>
${tradeoff('<p>Breadth no single prompt would reach; gates remove the cells that cannot matter; pre-registered LAB reduces after-the-fact rationalisation.</p>', '<p>The deepest stages dominate cost: up to 240 actions per thread in the original single-lead form.</p>', '<p>Tiers, gates, depth routing, batching and a per-stage dollar target (see <a href="#/cost-overview">Cost engineering</a>).</p>')}
`);

/* ======================================================================== EXPLOIT PROOF */
page('exploit-proof', 'Pipeline', 'Stage 11 · Exploit proof and the sandbox',
  'Every candidate must show a path. Optionally, a disposable test shows a difference between the vulnerable and fixed code.',
`
<h2>The EXPLOIT record</h2>
<p>A candidate is only a hypothesis until it carries an <code>EXPLOIT</code>: at least <strong>two ordered hops</strong> from the attacker’s entrypoint to the vulnerable line, each hop citing source the host actually supplied. It must also say which control is missing or bypassable, the preconditions, the concrete effect and the production likelihood.</p>
${stack(['Attacker entrypoint|cited file:line, host-supplied', 'Hop 2…n|each cites host-supplied source', 'Vulnerable line|cited', 'Missing or bypassable control|named', 'Effect and production likelihood|concrete|'])}
<p>This replaced mandatory regression tests as the default proof. A finding that the independent Classifier re-reads and judges exploitable in production becomes <code>source_proven</code> without running anything.</p>
${note('info', 'What “source_proven” does and does not mean', 'It says a traced, cited, independently reviewed path exists in the snapshot. It <strong>never claims execution</strong>. Reproduction is a separate status that only a host-recorded test can earn.')}

<h2>Optional: differential tests in a sandbox</h2>
<p>By default regression proposals are saved as plans. To enable execution, pass a preinstalled, <strong>digest-pinned local Docker image</strong>. The model may then propose a bounded Python test and a fixed-file overlay.</p>
${steps([
  '<strong>Propose.</strong> Test source (≤ 32,000 chars), an assertion naming the security property, 1–10 attempts, and a fix overlay of up to 10 files (≤ 100,000 chars each) that are in the pinned inventory.',
  '<strong>Prepare two copies.</strong> A pinned copy and a fixed copy are made in the assessment sandbox, separate from the application source.',
  '<strong>Run the same assertion on both,</strong> 1–10 attempts each.',
  '<strong>Persist</strong> both exit-code sequences, the test source, overlay hash, assertion, image and source digest.',
])}
${tbl(['Sandbox control', 'Value'], [
  ['Network and image pulls', 'Disabled'],
  ['Container and source mounts', 'Read-only; unprivileged user; no capabilities; no-new-privileges'],
  ['Per attempt', '60 s · 1 CPU · 256 MB · 64 PIDs · 32 MB tmpfs (noexec, nosuid)'],
  ['Docker concurrency', 'Serialized'],
  ['Interrupted test', 'Never silently re-run'],
])}
<h3>What counts as differential evidence</h3>
<p>Exit 1 on the pinned copy and 0 on the fixed copy is <em>observed differential behaviour</em>, not proof by itself. An independent reviewer must inspect the assertion, the real entrypoint and the unauthorised effect. The reproduction rate shown is <code>successful pairs ÷ measured attempts</code>: local repeatability, not the odds of exploitation in deployment. Composition findings require a fully successful 10-attempt record.</p>
${tradeoff('<p>Real, repeatable evidence when a runtime exists; zero risk to the host and the target.</p>', '<p>Only Python regression tests execute today; other runtimes remain gaps.</p>', '<p>Source-proven status gives a fast, execution-free tier, and missing runtimes are explicit gaps in the report.</p>')}
`);

/* ======================================================================== REVIEW */
page('review', 'Pipeline', 'Stages 12–13 · Observer and Classifier',
  'The model that found it does not get to certify it. Two independent audits sit between a candidate and the report.',
`
<h2>Observer: audit, do not investigate</h2>
<p>The Observer is a separate call with its own method. It checks that the cited enforcer is real and on every path, that impact and exposure are honest, that lenses and checks are substantive, and that nothing contradicts. It also reviews <em>closed leads</em> in batches of eight.</p>
${tbl(['Observer finds', 'Result'], [
  ['Understated triage', 'VIOLATION, return to <code>investigate</code>'],
  ['A gate scored <code>na</code> on a dimension that is on the path', 'VIOLATION, return to <code>escalate</code>'],
  ['A closure that does not hold', 'VIOLATION with a directive'],
  ['Substantive, cited work', 'OK; record an <code>audit</code> OBS'],
])}
<h3>Targeted vs whole-thread corrections</h3>
<p>A precise correction names <code>invalidated_records</code> ids. The host then invalidates overlapping proof and its <em>transitive dependencies</em>, routes to the earliest affected stage and revokes reportability. Unaffected records may be inherited, but only within the same assessment, stage, hypothesis, source digest and contract version, and new relevant facts invalidate inherited checks. An unspecified correction invalidates all proof for the thread and restarts the research sequence.</p>
<p>Resolved audit markers keep their invalidation seeds, so an invalid old row can never become valid again.</p>

<h2>Classifier: the independent verdict</h2>
<p>The Classifier receives the candidate, host test metadata, source evidence and the ledger (it can recall pages). It must read the actual regression source if any and re-read the vulnerable line. It records eight checks, each true only when passed:</p>
${tbl(['Check', 'Question'], [
  [k('not_disapproved'), 'Is this a low-value claim on the reject list?'], [k('access_confirmed'), 'Can the attacker reach the entrypoint?'],
  [k('reachable'), 'Is the flow reachable from there?'], [k('no_blocking_control'), 'Does no control stop it?'],
  [k('prerequisites_realistic'), 'Are the preconditions realistic in production?'], [k('impact_shown'), 'Is a concrete impact shown?'],
  [k('test_confirms'), 'If tested, does the assertion prove the property?'], [k('exploit_path_sound'), 'Does every hop hold up?'],
])}
<p>It then assigns a severity with an <strong>impact justification</strong>. There is no automatic severity bump from a weakness class or a chain.</p>

<h3>Reviews coalesce and go stale correctly</h3>
<ul>
  <li>Task identity includes the candidate, snapshot, latest completed audit and test-evidence version. Test completion and Observer completion reuse the same review.</li>
  <li>New evidence supersedes obsolete pending reviews and revokes reportability.</li>
  <li>In-flight actions reconcile normally; their responses stay saved, but a stale version cannot apply a classification.</li>
</ul>
${tradeoff('<p>No self-confirmation; a human sees a finding that two independent reads agreed on.</p>', '<p>Two more calls per candidate, plus correction cycles.</p>', '<p>Reviews coalesce, corrections reuse unaffected proof, and effort scales with impact (0, 1 or 3 cycles).</p>')}
`);

/* ======================================================================== CHAIN, CLOSURE, REPORT */
page('chain-closure', 'Pipeline', 'Stages 14–16 · Chains, closure and the report',
  'Compositions, the end-of-scan saturation check, and what finally reaches a human.',
`
<h2>Chainer: when small things add up</h2>
<p>When ordinary pending work drains, the host groups non-refuted standalone leads that share a <em>named trust edge</em> (for example the same workspace boundary). Groups with at least two distinct candidates get a chain task, the first 10 groups per drain.</p>
${tbl(['Composition requirement', 'Value'], [['Members', '2–5 distinct, host-supplied'], ['Coupling', 'Literal: member A’s output is member B’s input'], ['Rung climb', 'At least 2 above the best member'], ['Counter-chain', 'Forced: the model must try to break its own chain'], ['Research', 'Full 18 lenses, 100 checks, bedrock'], ['Tests', 'Separate component tests do not establish composition; reporting needs a 10-attempt record']])}
<p>The model applies the original ranking, <code>min(100, climb×10 + strength bonus + 2 per component with confidence ≥ 90 − 2×(length−2))</code>; Python does <em>not</em> recompute it, but independently gates member ids, coupling, rungs, the counter-chain, research coverage, tests and review. New composition candidates go through exploit proof, Observer and Classifier like any other.</p>

<h2>Closure: is there anything left?</h2>
<p>Closure runs three <strong>separate</strong> SATURATION calls. The goal state needs zero new facts, no outstanding work, no open gaps, no contradictions, no unresolved findings and no missing proof. A changed research frontier gets another closure task; new supported boundaries can enqueue more research.</p>
<p>If every research thread is resolved and all that remains is a candidate waiting for a disabled runtime, the host records <strong>OPEN</strong> without a model call: <code>completed_with_warnings</code>, never GOAL. A task that hits its action ceiling stays <em>unresolved</em>, not certified safe.</p>

<h2>Reporting gates</h2>
<p>A finding is <code>reportable</code> only through host gates, never by model claim:</p>
${stack(['Path traced|verdict path_traced', 'Research complete + Observer approval|', 'Classifier: all checks true, impact-based severity|', 'security_boundary_crossed and an unauthorised outcome|', 'Reproduced (differential test the reviewer read) · or · Source-proven (cited EXPLOIT + Classifier cites the line, production likelihood realistic or conditional)|'])}
<p>Standalone findings need no chain membership. Unproven hypotheses stay <em>candidates</em> or <em>path_traced</em> leads and remain visible with their evidence state.</p>

<h2>Ranking: the exploit score</h2>
<p>Reports are ordered by severity and an exploit score, <code>round(100 × exposure × (0.3 + 0.7 × rung/7) × likelihood × proof)</code>. Exposure weights are unauthenticated 1.0, any user .85, tenant user .75, admin .35, internal .25; proof weights are reproduced 1.0, source-proven .9, path-traced .6, candidate .45, unresolved .35. It orders triage; it is <strong>not a probability</strong>.</p>
<p>Priority review means a current, reportable, in-policy source proof or reproduction, high or critical severity and realistic likelihood. Everything else in policy stays visible.</p>

<h2>Report artifacts</h2>
${tbl(['File', 'Contents'], [['report.md', 'Priority findings first; policy summary; source inventory'], ['findings.json', 'Every candidate with evidence state, including withheld ones'], ['coverage.json', 'Mapping, unfinished work by stage, budget outcomes, review metrics, scope quality'], ['manifest.json', 'Scope, hashes, versions'], ['report.sarif', 'Only host-gated reproduced or source-proven results'], ['workflow.json', 'Append-only workflow records'], ['tests.json', 'Plans and results'], ['efficiency.json', 'Per-stage calls, prompt characters, tokens, repeated reads']])}
<p>Rendering is local and deterministic. <strong>There is no final model summarisation call</strong>, which saves cost and removes one more place for a claim to drift from the evidence.</p>
`);
})();
