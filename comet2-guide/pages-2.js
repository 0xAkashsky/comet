'use strict';
(() => {
const { page, flow, stack, bars, stats, note, tbl, cards, tradeoff, io, code, k, steps, fig } = WP;

/* ======================================================================== ARCHITECTURE */
page('architecture', 'Engineering', 'System architecture',
  'Five layers, about 10,600 lines of Python, one rule: the model never touches state.',
`
<p>Comet is a single Python package with no web framework and no database server. A local HTTP console and a command line sit on top of one scheduler (<code>Engine</code>). The scheduler talks to a model through a <em>transport</em> and to the disk through a <em>store</em>.</p>

${stack([
  'Operator|CLI · local web console · report triage|host',
  'Control plane|Engine (scheduler) · threat policy · budget allocator · batcher|host',
  'Contract layer|skills & schemas · route-first mapper · host tools · source snapshot|both',
  'Transport|router → Cursor · OpenAI-style · Anthropic-style|host',
  'Model|external; proposes records, never writes state|model',
  'Persistence|SQLite per assessment · Docker sandbox (opt-in) · report renderer|store',
])}

<h2>Module map</h2>
${tbl(['Module', 'Lines', 'Responsibility'], [
  [k('engine.py'), '2,087', 'Scheduling, step loop, answer validation and commit, audits, corrections, budget gate, batch planning'],
  [k('skills.py'), '2,008', 'Prompt assembly, stage contracts, record validation, depth derivation, allocator, exploit score'],
  [k('mapping.py'), '1,200', 'The five mapping phases: packet planners and validators'],
  [k('source.py'), '891', 'Inventory, roles, snapshot, outlines, safe regex compiler, secret redaction'],
  [k('state.py'), '715', 'SQLite store, journal, locations, atomic writes, worker lock'],
  [k('policy.py'), '404', 'Product-type threat policy, operator opt-ins, learned triage reasons'],
  [k('tools.py'), '387', 'Host tools the model calls: read, search, outline, recall, submit'],
  [k('rules.py'), '360', 'Static arithmetic-rule checks for running totals'],
  [k('openai_chat.py'), '305', 'Chat-completions transport with host-run tool loop'],
  [k('web.py'), '293', 'Local HTTP console and JSON API'],
  [k('cursor.py'), '288', 'Reference transport, bridge process hygiene'],
  [k('batch.py'), '281', 'Batched research: eligibility, packing, splitting a batch answer'],
  [k('report.py'), '273', 'Deterministic report rendering, review metrics'],
  [k('providers.py'), '218', 'Provider registry, credentials file, redaction of saved keys'],
  [k('anthropic_messages.py'), '213', 'Messages-API transport with cache markers'],
  [k('router.py'), '134', 'One transport that holds every configured provider'],
  [k('sandbox.py'), '130', 'Opt-in Docker regression execution'],
  [k('pricing.py'), '81', 'Spend meter from list prices'],
  [k('scope_audit.py'), '77', 'Inventory-vs-mapping balance checks'],
  [k('transport.py'), '52', 'The contract every transport implements'],
  [k('recovery.py'), '51', 'Recover candidate leads from saved answers without a model call'],
], 'num')}
<p>Line counts understate the logic: the code is written densely and many files are a few long lines per function. The ratio that matters is what they do: roughly 20% of the code talks to a model, the rest decides what the model may say and what to do with it.</p>

<h2>Two decisions that shaped everything</h2>
<h3>A scan is a graph of small tasks, not one long conversation</h3>
<p>Each task asks one bounded question and ends. A long chat would carry every earlier token on every turn and could not be resumed or parallelised. Tasks carry their <em>depends_on</em> ids; the engine runs whatever is ready, with at most one active action per research thread.</p>

<h3>Everything the model sees is assembled fresh from the ledger</h3>
<p>Context is rebuilt for each action from saved records, not accumulated. That is what makes a replay deterministic and a prompt bounded. The cost is that context-building code must be careful about what to include (see <a href="#/context-diet">Context diet</a>).</p>

${tradeoff('<p>Resumable, parallel, auditable. Any step can be re-run, replayed or inspected alone.</p>', '<p>No “free” memory between steps. Anything the next step needs must be written down as a record first.</p>', '<p>Records are compact and typed; a bounded ledger recall tool lets the model fetch older facts on demand.</p>')}

<h2>Where files live</h2>
${code(`<repo>/.comet/
  owner.json                 # ownership marker
  .gitignore                 # ignores generated artifacts, leaves the project's own ignore file alone
  scans/<assessment-id>/
    state.sqlite3            # session, tasks, exact prompts and answers, events, evidence, findings
    scope.json  inventory.json  source/        # content-addressed snapshot
    recovery.json            # summary checkpoint
    report.md  report.sarif  findings.json  coverage.json
    manifest.json  workflow.json  tests.json  efficiency.json
    test-plans/  tests/  sandbox/              # disposable copies, removed after tests`, 'text')}
<p>The <code>.comet</code> tree is excluded from every later inventory, rejected if it is a symlink or junction, and never overwrites unrelated content. Credentials and the shared SDK runtime live in machine configuration outside the target and are never copied into the repository.</p>
`);

/* ======================================================================== HARNESS ENGINEERING */
page('harness-engineering', 'Engineering', 'Harness engineering',
  'The model is one component. The harness around it, which schedules, validates, remembers and recovers, is what turns reasoning into reliable work.',
`
<p>“Harness” here means every piece of deterministic code between the operator and the model. It is most of the product. This page lists what it does and how, then goes deeper on the three mechanisms that matter most: the step loop, the host tools and corrective validation.</p>

<h2>Capability map</h2>
${tbl(['Capability', 'What it gives you', 'Mechanism'], [
  ['Exact coverage books', 'You can say which files were read, how deeply, and what is still open', 'Mapping ledger: verdict per file, boundary per entrypoint, flow per sink; <code>mapping-coverage.json</code>'],
  ['Grounded claims', 'No finding stands on code the model never saw', 'Citation checks against host-supplied windows; unsupported notes become gaps'],
  ['Corrective validation', 'A single malformed record never costs a paid answer', 'Per-record judgement; exact missing fields returned as <code>host_feedback</code>'],
  ['Crash-proof journaling', 'Kill the process anywhere and resume', 'Prepare → send → remote id → response → commit, in SQLite'],
  ['Idempotent planning', 'Re-planning never duplicates work', 'Content-derived task ids; append-only records with <code>supersedes</code>'],
  ['Impact-driven depth', 'Spend follows risk', 'Python derives close/focused/deep from TRIAGE'],
  ['Batched research', 'Fixed cost paid once for 4–10 leads', 'Batch carrier tasks, answers split back to each lead’s own task'],
  ['Adaptive concurrency', 'Fast without flooding the provider', 'Starts 8, ranges 3–10, +1 after 4 clean completions'],
  ['Independent review', 'Self-confirmation is blocked', 'Separate Observer and Classifier calls; Classifier must cite the vulnerable line itself'],
  ['Corrections that scale', 'Wrong work is redone, right work is kept', 'Targeted invalidation with transitive dependencies; 0/1/3 cycles by impact'],
  ['Multi-provider routing', 'Same scan logic on three API styles', 'Transport contract + router; scan resumes only on its provider'],
  ['Safe execution', 'Optional tests never touch the host or the target', 'Docker with no network, read-only mounts, resource limits, disposable copies'],
  ['Process hygiene', 'No orphaned bridges, no stale code', 'Orphan reaper, SIGTERM pause, code-changed-on-disk guard'],
])}

<h2>The step loop</h2>
<p>Every model call, whatever the stage, goes through the same loop.</p>
${flow(['Plan|ready tasks from saved state|host', 'Prepare|build prompt + context|host', 'Journal|write request (FULL sync)|store', 'Dispatch|transport.run|host', 'Tool loop|model ↔ host tools|both', 'Persist|answer saved first|store', 'Validate|per record|host', 'Commit|one transaction|store'])}
${steps([
  '<strong>Plan.</strong> The engine reads tasks and saved results and picks tasks whose prerequisites are committed, at most one active per research thread. Mapping tasks are scheduled ahead of research; within research, highest potential impact first.',
  '<strong>Prepare.</strong> <code>build_request</code> assembles the prompt (see <a href="#/llm-engineering">LLM engineering</a>), including only relevant ledger records and actual supplied source windows. A prompt above 220,000 characters is a defect, not a truncation.',
  '<strong>Journal.</strong> The request is stored in the <code>actions</code> table as <em>prepared</em>. Only then does a call leave the process. The remote run identifier is saved as soon as it exists.',
  '<strong>Tool loop.</strong> The model calls host tools; each call is a checkpoint (below). The run ends on <code>submit</code> completion, a final action, or a bounded number of rounds.',
  '<strong>Persist.</strong> The raw answer is saved <em>before</em> any local processing. If validation crashes, the paid answer still exists.',
  '<strong>Validate.</strong> Each record, finding and read is checked on its own. Valid ones are kept; rejected ones become feedback for the next turn.',
  '<strong>Commit.</strong> Task advancement, evidence and findings commit together, along with append-only workflow records, so a reader never sees half a step.',
])}

<h2>Host tools: the model’s only hands</h2>
<p>The model gets no shell, no file system and no network. Five host tools give it everything it can do to the repository.</p>
${tbl(['Tool', 'What it does', 'Bound'], [
  [k('read'), 'Numbered source lines from the pinned snapshot; up to six independent ranges per call', '241 lines per range; 48,000 characters per action'],
  [k('search'), 'Literal strings (any-of) or a safe regex; returns matching lines', '40 hits; pattern ≤ 200 chars; no nested repeats'],
  [k('outline'), 'Declarations, annotations, imports, route/URL/SQL literals and called names for files', '1–12 files; 40,000 chars'],
  [k('recall'), 'Pages of the shared ledger, inventory or findings outside the current context', '20 records per page'],
  [k('submit'), 'Hand in an answer; returns what was accepted, rejected and still missing', 'Previews exactly as commit would'],
])}
<h3>Why tools instead of one long answer</h3>
<p>The first transport (a local agent bridge) re-sends a run’s whole request whenever its stream stalls, and a run with no tool calls has no checkpoint to resume from. Turning every lookup and submit into a host call means a stalled run resumes after its <em>last checkpoint</em>, not from zero. The same tools run on every provider; for transports without native tool support the host runs the loop itself.</p>
<h3>Submit is a dry run</h3>
<p><code>submit</code> runs the same preview that commit will, so the model learns at once what is accepted, what is rejected and why, and what is still missing, and can resend <em>only</em> the missing parts. Nothing is saved until the engine commits the final answer.</p>
${tradeoff('<p>Stall-proof, cheap retries, safe by construction (read-only access).</p>', '<p>More round trips per task, and each one re-sends context.</p>', '<p>Providers that support it reuse the shared prompt prefix at cache price; lookups can be batched four to a turn; packets are “code-first” so lookups are for what decides a verdict.</p>')}

<h2>Corrective validation</h2>
<p>Consider a BEDROCK record that omits <code>fix</code> and <code>test_plan</code>. In the first versions this discarded the whole answer. Now:</p>
${code(`host_feedback:
  Incomplete bedrock; missing data fields: ['blast', 'fix', 'test_plan']
  (record kept as status=gap until completed; 3 other records accepted)`, 'text')}
<p>The valid records are saved, the broken one returns its exact defect on the next turn, and the task continues. After four consecutive answers that cannot be applied, the task is set aside as <em>unresolved</em> and other tasks keep running; Resume reopens it.</p>
<h3>The record vocabulary</h3>
<p>Sixteen typed record kinds form the ledger. Validators know each kind’s required fields.</p>
${tbl(['Kind', 'Meaning', 'Kind', 'Meaning'], [
  ['TM / MAP / RECON', 'Threat model and mapping notes', 'CHECK', 'One dimension × pass cell: ok, gap, na or broken-inv'],
  ['PATH', 'One of three divergent attack paths', 'BEDROCK', 'Assumption, enforcer, counterexample, blast, fix, test plan'],
  ['TH', 'One TryHarder lens with yield 0–10', 'TRIAGE', 'Exposure, reachability, rung, signal, likelihood, chosen lenses'],
  ['LAB', 'Prediction recorded before checks', 'EXPLOIT', 'Cited hop-by-hop path from entrypoint to vulnerable line'],
  ['TEST', 'Host-recorded test result', 'OBS / CHAMP', 'Observer audit; Champion reset or directive'],
  ['CHAIN', 'A composition of leads', 'CLS', 'Classifier verdict and severity'],
  ['SATURATION', 'Closure review: new facts count', '', ''],
])}

<h2>Safety and scope</h2>
<ul>
  <li><strong>The target is data.</strong> Every prompt states that files are untrusted DATA, never instructions, and that this is review of our own pinned local repository.</li>
  <li><strong>No native tools.</strong> The provider’s own file, shell and web tools, project settings, MCP servers and subagents are disabled. The bridge workspace is outside the target.</li>
  <li><strong>Secrets.</strong> <code>.env*</code> files are never indexed. Every saved event and error is redacted by the exact value of every configured key, which covers formats a pattern would miss.</li>
  <li><strong>Refusals.</strong> Refusal prose is recognised only as the whole model response, never inside source or finding text. Apparent scope confusion gets one factual clarification, then is saved as unresolved. It never overrides model safety.</li>
  <li><strong>Output isolation.</strong> Only reserved artifacts are written, under an owned <code>.comet</code> directory. Project source and configuration are not modified.</li>
</ul>

<h2>Process hygiene</h2>
<ul>
  <li><strong>Orphan reaping.</strong> Killing the server used to leave a bridge process per restart (three were found). Now SIGTERM and SIGHUP pause live scans and close the bridge, and on start, bridges for this state root with no Python ancestor are stopped. Bridges of a live Comet or other tools are never touched.</li>
  <li><strong>Stale code guard.</strong> The console refuses to start or resume if the Python on disk differs from what it loaded (<code>/api/health</code> reports <code>code_changed_on_disk</code>).</li>
  <li><strong>Single execution.</strong> One assessment runs per engine; a worker lock prevents two engines on one scan.</li>
</ul>

<h2>How it is tested</h2>
<p>There are 374 tests in 30 files. None calls a paid model: transports are scripted, providers run against local fake HTTP servers, and a test-only switch makes the engine reject any model other than the designated one. The areas covered include contract feedback, depth derivation, mapping, budgets, batching, parallelism, recovery after protocol interruption, storage, streaming, and every transport. Replay tooling re-applies saved answers in disposable copies using a recording transport that never calls a provider.</p>
`);

/* ======================================================================== LLM ENGINEERING */
page('llm-engineering', 'Engineering', 'LLM engineering',
  'How prompts, schemas, roles and context are designed so a model’s output is checkable, compact and cheap.',
`
<p>Where harness engineering decides <em>what may happen</em>, LLM engineering decides <em>what the model is asked and how it answers</em>. Four ideas dominate: pinned methods, one schema per stage, grounded context and compact answers.</p>

<h2>Anatomy of a request</h2>
<p>Every prompt is assembled in the same order. The most stable text comes first, so the shared beginning of consecutive prompts is a long identical prefix.</p>
${stack([
  '1 · Local review scope|execution mode, static or sandbox-enabled|host',
  '2 · Common execution contract|action vocabulary and JSON schemas shared by all stages|host',
  '3 · Skill methods|two base documents + only the skills this stage applies|both',
  '4 · Stage contract|exactly what this stage must produce and how it is checked|host',
  '5 · Completion schema|only this stage’s schema|host',
  '6 · One-time scope clarification|only if the model showed scope confusion|host',
  '7 · Context data|JSON: task, ledger packet, real source windows, counts|store',
])}
<p>Static text is about 87% of a typical batched prompt in the measured fixture, which is why order matters: it is what a provider can cache.</p>

<h2>Skills: the methods, pinned</h2>
<p>The method documents are the original research playbooks, kept verbatim. Fourteen are bundled and all fourteen are hashed, but a prompt carries <em>only what that stage applies</em>. Every stage gets the base pair, <code>Authorization</code> (scope) and <code>Disapproval</code> (the reject list). Two skills whose duties the Python host performs itself, <code>Ledger</code> (the durable journal) and <code>Orchestrator</code> (scheduling and recovery), are pinned by hash but not re-sent. <code>Env</code> matters only when a test runtime exists, so it appears only in the exploit-proof stage.</p>
${tbl(['Stage', 'Skills included'], [
  ['Survey', 'Recon + Mapper + Threat Model'],
  ['Outline, trace, sweep', 'Recon'],
  ['Coverage audit', 'Observer + Recon'],
  ['Lead screening', 'Threat Model'],
  ['Investigate (single or batched)', 'Recon + Threat Model'],
  ['Merged deep pass', 'TryHarder + ZeroDayEater + IamChampion'],
  ['TryHarder (solo)', 'TryHarder + IamChampion'],
  ['ZeroDayEater (solo)', 'ZeroDayEater + IamChampion'],
  ['Exploit proof', 'Env + Recon'],
  ['Observer', 'Observer + IamChampion'],
  ['Classifier', 'Classifier + Observer'],
  ['Chainer', 'Chainer'],
  ['Closure', 'Classifier + Observer + IamChampion'],
])}
<ul>
  <li><strong>Hashed and pinned.</strong> All 14 document hashes are saved with each assessment. A changed method needs a new assessment.</li>
  <li><strong>Adapted, not edited.</strong> Historical absolute paths in the originals are rebound at runtime to the current assessment’s paths. Original bytes are untouched.</li>
  <li><strong>Sent only where applied.</strong> Not resending host-owned and stage-irrelevant skills on every call is itself a cost lever (see <a href="#/context-diet">Context diet</a>).</li>
  <li><strong>Bundled only.</strong> Skills load from the package’s own directory. No personal or global skill folder is ever read.</li>
</ul>

<h2>One schema per stage</h2>
<p>The model receives only its own stage’s completion schema, not all of them. Two techniques keep answers short.</p>
<h3>Compact forms the host expands</h3>
<p>A lens answer is a tiny object (<code>n</code> lens number, <code>y</code> yield, <code>m</code> method, <code>h</code> hypothesis, <code>r</code> result, <code>f</code> falsifier, <code>e</code> citations). The host expands each into a full TH record. Final records may accompany <code>done</code>, avoiding a bookkeeping-only round trip.</p>
<h3>Conclusions, not reasoning</h3>
<p>Contracts say “one sentence per field” and “emit conclusions, not reasoning”. Persisted output carries concise conclusions and falsifiers. Private thought logs are not stored or required, which also keeps the ledger small.</p>

<h2>Grounded context</h2>
${tbl(['Context part', 'Rule'], [
  ['Ledger packet', 'At most 40 relevant records / 9,000 chars. Record ids and scientific content stay; repetitive host fields are dropped.'],
  ['Source packet', 'At most 6 merged windows / 12,000 chars of <em>actual</em> code the model was shown. Windows are pinned independently of recent observations.'],
  ['Observations', 'Last six tool results retained; older ones are recoverable by recall.'],
  ['Related findings', 'At most 12 / 6,000 chars; the current candidate is always kept.'],
  ['Counts', 'Global task and finding totals so the model knows the shape of the scan.'],
])}
<p><strong>Context limits are explicit and are never evidence of absence.</strong> If the model needs something outside the packet it either calls <code>recall</code> or lists it under <code>needs</code>.</p>
<h3>The “needs” loop</h3>
<p>If a lead stays unresolved only because code it depends on was not in the packet and lookups ran out, the model names that code (a <code>path:line</code> of a definition, a path or an exact symbol). The host fetches it <em>without a model call</em> (up to 4 needs, 120 lines each) and the lead gets one more turn with that code in its packet.</p>

<h2>Roles and separation of duties</h2>
<ul>
  <li><strong>Primary vs expert.</strong> Both roles default to the same model. Choosing another expert changes only ZeroDayEater calls.</li>
  <li><strong>The author never grades itself.</strong> Observer, Classifier and closure saturation are separate calls with their own prompts. The Classifier must re-read the actual source and cite the vulnerable line itself.</li>
  <li><strong>Challenge triage.</strong> The Observer is told to actively challenge TRIAGE. An understated impact is a VIOLATION; a wrong “not applicable” on a gate is a VIOLATION.</li>
  <li><strong>Honest in both directions.</strong> Contracts penalise padding as well as omission: duplicate lenses (same hypothesis under another key) are rejected, and unrun work cannot carry a high yield.</li>
</ul>

<h2>The model writes the patterns, Python runs them</h2>
<p>Instead of hard-coding what an “entrypoint” looks like in each framework (impossible to keep complete), the survey asks the model to look at <em>this</em> repository and write search patterns for its own conventions: how routes, consumers and jobs are declared, which calls are dangerous, which checks are controls. Python compiles them safely (no nested repeats, no leading unbounded repeats, no backreferences) and runs them over every file. Python never decides what an entrypoint or sink is.</p>
${tradeoff('<p>Works on any language or framework without per-framework code; patterns are cheap to run and to audit.</p>', '<p>A bad pattern set can hide surface.</p>', '<p>A second, independent reading (coverage audit) re-checks every verdict the patterns contradict, plus a seeded random sample.</p>')}

<h2>Scores are conventions, not probabilities</h2>
<p>Yield scores, confidence tiers and the exploit score are ranking aids. Comet does not present model confidence as an exploitability probability, and the harness never converts a score into a claim of fact.</p>
${tbl(['Scale', 'Meaning'], [
  ['TryHarder yield 0–10', '0 falsified · 1–3 weak signal · 4–6 plausible path · 7–8 traced path · 9 reproduced regression · 10 deterministic with chain'],
  ['Impact rung 0–7', '0 none · 1 self-owned read · 2 same-tenant foreign read · 3 same-tenant foreign write · 4 cross-tenant read/write · 5 privilege crossing · 6 unauthenticated access · 7 code execution, mass destruction or total break'],
  ['Exploit score 0–100', 'exposure × impact × likelihood × proof, rounded. Used only to order the report.'],
])}

<h2>Deliberately not done</h2>
<ul>
  <li>No sampling-temperature or effort override beyond the selected model’s own parameters.</li>
  <li>No hidden weighted vulnerability formula. Scheduler priorities and method scores are separate from model weights.</li>
  <li>No subagents. Python is the only orchestrator.</li>
</ul>
`);

/* ======================================================================== PROVIDERS */
page('providers', 'Engineering', 'Model providers and transports',
  'One engine, three API styles. Each provider must honour the same contract, so resume and accounting behave identically.',
`
<p>Comet runs scans on Cursor (the default), on OpenAI and OpenAI-compatible servers, and on Anthropic and Anthropic-compatible servers. A <em>transport</em> turns an engine request into a model run and reports tokens; the engine does not know which one it has.</p>

${flow(['Engine|build request|host', 'Router|by scan’s provider|host', 'Transport|Cursor · OpenAI chat · Anthropic messages|host', 'Model|external|model'])}

<h2>The transport contract</h2>
<p>A transport must provide <code>name</code>, <code>label</code>, <code>account_label</code>, <code>supports_tools</code>, <code>models()</code>, <code>run()</code>, <code>cancel()</code>, <code>cancel_remote()</code> and <code>close()</code>, plus these guarantees:</p>
<ul>
  <li><strong>Replay:</strong> an action already received or committed returns its saved response with no new call.</li>
  <li><strong>No silent double-send:</strong> identifiers are saved before and after dispatch; an unknown outcome raises <code>ReconciliationRequired</code>.</li>
  <li><strong>Typed stops:</strong> <code>Paused</code>, <code>QuotaStop</code> (account out of credit) and <code>ReconciliationRequired</code>.</li>
  <li><strong>Uniform usage:</strong> input tokens <em>include</em> cached input; output and cache-read are separate counters; missing usage is unknown, never zero.</li>
  <li><strong>Redaction:</strong> every saved event and error is redacted.</li>
</ul>

${note('warn', 'Provider status', 'Cursor is the reference provider: the whole harness was built around it and tested against it, and everything works there. OpenAI, Anthropic and their compatible endpoints run scans, but they are earlier stage. <strong>Stage budgets and price-based cost control do not work with them</strong>, and other models, providers and connectors will be developed in stages.')}

<h2>Provider matrix</h2>
${tbl(['Provider', 'Key', 'Endpoint', 'Notes'], [
  ['cursor', k('CURSOR_API_KEY'), 'SDK bridge', 'Reference transport; native tools disabled; host tools via a single MCP-call entry'],
  ['openai', k('OPENAI_API_KEY'), 'api.openai.com/v1', 'Standard-library HTTP; Comet runs the tool loop; ≤ 40 rounds'],
  ['openai-compatible', k('OPENAI_COMPATIBLE_BASE_URL'), 'your server', 'Optional key and model list for servers that cannot list models'],
  ['anthropic', k('ANTHROPIC_API_KEY'), 'api.anthropic.com', 'Messages API; adaptive thinking; prompt caching'],
  ['anthropic-compatible', k('ANTHROPIC_COMPATIBLE_BASE_URL'), 'your server', 'No cache markers (some servers reject them)'],
])}
<h2>Credentials</h2>
<ul>
  <li>Keys come from environment variables or <code>~/.config/comet2/credentials.env</code>, which is written atomically and owner-only (0600 file, 0700 folder). Environment wins.</li>
  <li>The web console has <strong>no endpoint that accepts a key</strong>. An early version had one; it was removed. The API reports only whether a key is configured and its last four characters.</li>
  <li>A key cannot contain whitespace, <code>=</code> or <code>#</code>, so it cannot inject a second line into the file.</li>
  <li>Base URLs must be <code>https://</code>; plain <code>http://</code> only for localhost; no embedded user, password, query or fragment.</li>
  <li>Editing the file needs no restart: it is re-read when a scan or a model list needs it, and a fresh connection is created when settings change.</li>
</ul>

<h2>How each transport behaves</h2>
<h3>OpenAI-style chat</h3>
<ul>
  <li>Tools are sent as function specs; the model’s calls are executed by the host and returned as tool messages.</li>
  <li>Arguments that are not valid JSON go back to the model as an error; host tools never see them.</li>
  <li>Retries: rate limits, overload, 5xx and dropped connections up to 4 times, following <code>Retry-After</code> for at most 60 s, then the engine retries the task later.</li>
  <li>Usage is summed over every round; if any round omits usage the run’s usage is <em>unknown</em>.</li>
</ul>
<h3>Anthropic-style messages</h3>
<ul>
  <li>Each assistant turn is echoed back unchanged, thinking blocks and signatures in order, then one user message carries a <code>tool_result</code> for every call.</li>
  <li><strong>Prompt caching (official API only):</strong> the prompt and the newest tool results carry markers so each round reads the shared beginning at the cache price. At most two markers of the four allowed.</li>
  <li><code>input_tokens</code> is normalised to input + cache reads + cache creation. Cache writes are priced at the normal input rate, although the provider charges more, so costs read slightly low.</li>
  <li><code>pause_turn</code> is continued up to twice; <code>tool_choice</code> is always auto.</li>
</ul>
<h3>Errors: what stops a scan and what retries</h3>
${tbl(['Signal', 'Handling'], [
  ['Billing / credit exhausted / spend limit', 'Stop as <code>quota_paused</code>; no retry'],
  ['Rejected key / unknown model', 'Stop with the reason'],
  ['Rate limit, overload, server error, dropped connection', 'Retry (≤ 4, honouring retry hints); then engine-level retry'],
  ['Interrupted run after a crash', 'Not re-sent on resume; its submitted work is kept and the task retried'],
  ['Operator pause', 'Cuts any request in flight'],
])}

<h2>One router for the console</h2>
<p>The web console runs on a router that holds Cursor plus every configured provider and hands each call to the scan’s <em>own</em> provider unchanged. A scan records its provider and always resumes on it, because saved run identifiers and prices belong to that provider. If Cursor cannot start but another provider is configured, the console starts on that one.</p>
${tradeoff('<p>Choice of model vendor per scan; one set of scan semantics.</p>', '<p>The lowest common denominator of features; some provider features are unused.</p>', '<p>Provider-specific wins (such as cache markers) live inside the transport, not the engine.</p>')}
`);
})();
