# Comet: complete runtime, controls and prompts

Runtime contract: comet-skills-6 (application 0.5.0). This documents the implemented engine, including
the distinction between Python-enforced gates and model-directed skill methods.

## AI route-first mapping (comet-skills-6)

Mapping is done by the model in five phases. Python compresses source, runs the model's own search
patterns, plans packets and checks that every duty was answered. It never decides what is an
entrypoint, a sink or a control. Code: comet/mapping.py (phases, validators, planner) and
comet/source.py (outlines, safe patterns, scan).

| Phase | Packet | The model must | Python checks |
|---|---|---|---|
| survey | layout (directories, file counts, extensions) up to 40,000 characters; key files (startup, routing, manifests, Dockerfiles, one sample per area) up to 60,000 | name components (kind, paths, exposure), auth model, trust zones, critical files, and 1..80 search patterns (role entrypoint/sink/control) in this repository's conventions | components match mapped files; patterns compile safely; at least one entrypoint and one sink pattern matches, or a reason is given; patterns over 4,000 matches are returned as too broad |
| outline | up to 160 files / 110,000 characters: small files (2,500 characters or less) whole, others as outlines, each with the model's pattern hits | a verdict per file: surface (with lines), no_surface (with a reason) or uncertain | every file answered; lines inside the file; partial answers kept |
| trace | whole files (split into 70,000-character windows only when larger) holding the duties, plus up to 10 related outlines (rare shared names, same component first) | every entrypoint duty: a boundary (entrypoints, sink, cited hops, exposure, impact rung, question) or a review with a reason of 20+ characters; every control duty cited; every uncertain or critical file reviewed | every boundary starts at an entrypoint: one naming none is not investigated, its sink goes to the sink sweep instead; a cited point settles only the nearest duty (3 lines of drift allowed); entrypoint duties inside a boundary's cited source join that boundary; new entrypoints (inventory file, line and an invocation kind such as http, queue or cron) in other files become next-round duties; a pointer to something that is not an inventory file is kept as a gap, never retried |
| sweep | up to 40 unreached candidate sinks (triage or patterns) with 30 lines either side, and the callers of each sink's enclosing function | reachable (a boundary covering it, or an entrypoint in an untraced file), unreachable (reason and citation) or not_a_sink (reason) | every sink answered; unreachable needs cited evidence |
| coverage | a second reading of no_surface verdicts: all contradicted by the model's own patterns, all with truncated outlines, and a seeded 10% random sample (5..60) stratified by component; plus up to 40 sweep "unreachable" decisions | per file confirmed (reason) or missed (lines); per challenge agree or disagree (reason) | a miss becomes tracing duties for its lines and whole-file duties for its unread no_surface batch-mates; a disagreement re-reads the sink's file |

Tracing and sweeping repeat while new entrypoints appear in untraced files, up to 3 rounds; the audit's
escalation adds one more round. A file whose triage packet was set aside is read in full during tracing,
never dropped. Every phase is planned only from earlier phases' saved results, so re-planning after a
crash recreates the same task identities. Partial answers are progress: valid parts are saved and the
next turn lists only what is missing. An answer with nothing usable counts toward the 4-answer limit.
Malformed items in an otherwise complete answer get one corrective turn, then the answer is accepted and
the loss is recorded. Accepted boundaries start investigations at once; mapping tasks are scheduled
ahead of research.

At every phase the model can also read, read_batch, search (literal, or a regular expression with
regex=true, checked by the same safe compiler) and outline (1..12 inventory files, 40,000 characters
per action). Up to 4 such lookups sent in one response all run in the same turn. Tracing is told to
read callees, models, middleware and startup wiring itself instead of handing them off; questions the
snapshot cannot answer (code outside the inventory, identity provider, deployment) go in gaps.
mapping-coverage.json records, per mapped file: component, verdict, entrypoint/sink/control counts,
read depth (full, sink windows, outline only), audit result and boundaries citing it; its summary lists
the open questions.
--map-only (CLI) stops after mapping without starting investigations.

## Removed spending controls

Older versions defaulted to a $35 estimate, reserved $0.35 per Composer action or $1.25
for other models, multiplied reservations by six for fast mode, deferred mapping after
20%, limited research to 78%, and stopped after three unpriced calls. Those were local
estimates, not enforceable provider spending caps. All those controls and guessed prices
are removed from the UI, CLI, API dispatch path and model instructions.

Only exposed token counters are aggregated. Input includes cached input; total input and
output must not add cached input again. Missing counters remain unknown; partial totals
are marked partial. Provider charges and account quotas still apply. There is no global
money, token, wall-clock or model-call budget configured by Comet. Per-task and sandbox
resource bounds below remain. Old database columns/status strings exist for compatibility;
completed actions, evidence, findings and historic values are preserved.

## Adaptive, impact-first depth (comet-skills-5)

Depth now follows evidence instead of a fixed checklist on every thread. The goal is accurate
code-level vulnerabilities a real attacker could exploit in production; budget goes where
exposure x impact is highest.

- Mapping boundaries carry sink, impact_rung (0..7, Chainer scale) and exposure
  (unauthenticated|any_user|tenant_user|admin|internal); the host derives priority from them.
- Investigate adds TRIAGE:exploitability: attacker exposure, reachability (traced|plausible|unreachable),
  impact_rung, signal (strong|weak|none), production likelihood, >=6 ranked TryHarder lenses and
  2..10 ZeroDayEater dimensions. Python derives depth deterministically:
  - close: no candidate and no signal (impact <5), unreachable, or negligible impact. The thread goes
    straight to Observer, which must challenge the triage; an understated triage is a VIOLATION and the
    re-run can never close again below focused.
  - focused: the lenses chosen in triage, then LAB + the gated passes of the chosen dimensions. If the
    focused lenses find nothing (no candidate, max yield <=3, signal not strong), ZeroDayEater is skipped.
    Crown-jewel boundaries (impact >=5) with no signal still get focused scrutiny.
  - deep: high impact (rung >=4), reachable, with a candidate or strong signal: all 18 lenses and the
    gated passes of all 10 dimensions.
  - Gated passes: every dimension first answers passes 1 (exists on the attack path), 2 (reachable from a
    low-trust boundary) and 9 (which in-scope attacker identities reach it). Any gate scored na closes the
    dimension; once all three are answered without na, passes 3-8 and 10 are required. Observer treats a
    wrong na gate as a VIOLATION and returns the thread to escalate.
  A revised TRIAGE during TryHarder can deepen a thread; depth never decreases once raised.
  Missing triage is treated conservatively as deep.
- Duplicate lenses (same hypothesis under another key) are rejected as padding.
- Scheduling puts mapping phases first, then the highest potential impact (triage or mapping rung),
  then pipeline order.
- Exploit proof replaces mandatory regression tests: every candidate needs EXPLOIT keyed by its
  finding id with >=2 ordered hops from the attacker entrypoint to the vulnerable line, each citing
  source the host supplied, plus the missing/bypassable control, preconditions, concrete effect and
  production likelihood. Regression tests are proposed only when a test image is configured.
- Restated leads (same file, weakness family, within 15 lines) merge into one finding as related claims.
- --depth exhaustive (UI: "Exhaustive depth") restores 18 lenses and 100 checks on every thread.
  Mapping is the same under both policies. Triage is still recorded for ranking.

## Beginning to end

1. Launch the CLI scan or submit a local UI assessment. The UI checks selected models and
   variants against the Cursor account catalog. CLI defaults both roles to composer-2.5.
   COMET_TEST_ONLY_COMPOSER=1 rejects other models at creation and transport dispatch.
2. Create assessment state at <repo>/.comet/scans/<assessment-id>/, authorization scope and skill-document hash manifest.
   Validate the repository directory and optional local Docker image digest. No model call.
3. Acquire the assessment/worker lock. Inventory supported files locally, excluding .env*,
   symlinks, binary-looking files, dependency/build directories and historical scanner output.
   Hash and snapshot files in the excluded assessment output subtree. Save the inventory digest into scope. No model call.
4. Survey: the primary model receives the common skills plus Recon, the layout and key files, and
   writes the repository's components and search patterns (see AI route-first mapping above).
   Python runs the patterns over every mapped file. Inventory is not investigation.
5. Outline triage, entrypoint tracing, sink sweep and coverage audit (see above). Each
   evidence-backed boundary creates an investigation as soon as its answer is accepted;
   unrelated mapping need not finish first. Boundaries with distinct actors, boundaries,
   questions or entrypoints get separate investigators, and every entrypoint of a broad boundary
   gets its own. Packet delivery and duty counts do not establish finding recall; the seeded
   example in examples/polyglot_fixture with tools/pilot/ measures it.
6. Investigate: primary model receives Recon and IamChampion. Require three divergent PATH
   records and a BEDROCK contract record: assumption, enforcer, smallest counterexample,
   actual path, blast radius, fix and regression plan. Traced findings become candidates.
   The host normalizes them to standalone candidates; the model cannot self-promote them.
   TRIAGE:exploitability sets the thread's depth (see Adaptive depth above).
7. TryHarder: primary model receives all 18 original lenses; focused threads complete the
   lenses chosen in triage, deep threads all 18. Each unique lens has a hypothesis,
   falsifier, evidence, method, result and 0..10 yield. Method distinguishes source tracing,
   actual host testing and unrun work. Promising unrun work prevents completion. This stage
   is skipped only for threads triaged close.
8. ZeroDayEater: expert role receives the full original research skill. Save a LAB prediction
   before checks. Each dimension answers gate passes 1, 2 and 9 first; a gate scored na closes it, and
   reachable dimensions then require all 10 passes (exhaustive depth: 100 cells). A broken-invariant cell forces
   its BEDROCK record before another check. Original step/result methods guide analysis;
   persisted output contains concise conclusions and falsifiers, not private thought logs.
9. Exploit proof / regression: threads with candidates receive a primary-model reproduce task.
   Every candidate needs a cited EXPLOIT path. With a configured image it also needs a saved test
   plan or host test record. The model may propose a Python regression and
   fixed-file overlay. Without a configured runtime these remain plans. With an explicitly
   configured local digest-pinned image, the host executes only in disposable isolated copies.
   No target file is modified. Other runtimes or missing dependencies remain gaps.
10. Observer: separate primary-model requests receive the full Observer, Orchestrator and
    Champion instructions, research progress, evidence and ledger recall. The reviewer audits
    paths, lenses, checks, claims, contradictions and chains. Violations route correction tasks
    to investigate/TryHarder/ZeroDayEater, up to three correction cycles. Original Orchestrator
    is an Observer duplicate and its identical content is sent once under both names;
    Python supplies actual scheduling. No subagents are spawned. Explicit targeted corrections
    can retain unaffected proof records; source overlap and transitive dependencies reopen
    affected checks and route to the earliest owner. Otherwise all thread proof is invalidated.
11. Classifier: primary-model review receives the saved candidate, host test metadata, source
    evidence and research ledger. It must read the actual regression source before REPORT.
    It checks access, reachability, controls, prerequisites, Disapproval, impact and assertion.
    It assigns severity with an impact justification. A crash, source trace, or model claim
    alone cannot establish reproduction. Test completion and audit completion coalesce into
    one review per candidate/snapshot/audit/test version. Evidence changes revoke earlier
    reportability; saved stale responses cannot publish a classification.
12. Chainer: when ordinary pending tasks drain, group non-refuted standalone leads by named
    trust boundary. Groups with at least two distinct candidates get chain tasks. The primary
    model receives Chainer, TryHarder and ZeroDayEater. The host requires the full chain research
    records, literal coupling, 2..5 distinct supplied members, a forced counter-chain and an
    increase of at least two impact rungs above the best member. New composition candidates
    go through regression, Observer and Classifier themselves. Separate component tests do
    not establish composition.
13. Closure: when a disabled runtime is the sole remaining blocker, the host saves OPEN
    without making a closure model call. This is completed_with_warnings, never GOAL. Other
    closure work receives primary-model Classifier/Observer/Champion review and three SATURATION
    records in separate calls. GOAL needs zero new facts and no outstanding work, open gaps,
    contradictions, unresolved findings or missing proof. New supported boundaries can enqueue
    more research; a changed research frontier receives another closure task. A task hitting
    its action ceiling remains unresolved, not certified safe.
14. Report: deterministic local rendering writes report.md, findings.json, coverage.json,
    manifest.json, report.sarif, workflow.json, tests.json and efficiency.json. No final model summarization call.
    SARIF contains only host-gated reproduced/reportable results. Other candidates remain visible
    with their evidence state. Incomplete work gives completed_with_warnings.

## Model routing, ordering and action limits

The learned neural weights of Composer or another Cursor model are not exposed by the SDK.
Comet has no hidden weighted vulnerability formula. The numeric scheduler priorities and
method scores below are separate from model weights.

| Stage | Queue order | Model role | Maximum actions per task | Full static prompt |
|---|---:|---|---:|---|
| Architecture survey | 0 | Primary | 30 | [survey](prompt-reference/survey.static.txt) |
| Outline triage | 1 | Primary | 16 | [outline](prompt-reference/outline.static.txt) |
| Entrypoint tracing | 2 | Primary | 60 | [trace](prompt-reference/trace.static.txt) |
| Sink sweep | 3 | Primary | 40 | [sweep](prompt-reference/sweep.static.txt) |
| Coverage audit | 4 | Primary | 30 | [coverage](prompt-reference/coverage.static.txt) |
| Investigate | 5 | Primary | 100 | [investigate](prompt-reference/investigate.static.txt) |
| TryHarder | 6 | Primary | 160 | [tryharder](prompt-reference/tryharder.static.txt) |
| ZeroDayEater | 7 | Expert | 240 | [escalate](prompt-reference/escalate.static.txt) |
| Regression | 8 | Primary | 80 | [reproduce](prompt-reference/reproduce.static.txt) |
| Observer | 9 | Primary | 40 | [observer](prompt-reference/observer.static.txt) |
| Classifier | 10 | Primary | 40 | [validate](prompt-reference/validate.static.txt) |
| Chainer | 11 | Primary | 240 | [chain](prompt-reference/chain.static.txt) |
| Closure | 12 | Primary | 40 | [closure](prompt-reference/closure.static.txt) |

Within a stage, smaller boundary priority runs first; default priority is 5 and suggested
highest priority is 1. Ties retain queue order. One action is one model response, including
read/search/record requests, final results and malformed responses. A local tool result is
returned on the next model request. One task can therefore make many model calls. Received
answers replay locally on recovery, without another model call.

Both roles default to composer-2.5; choosing another expert changes only ZeroDayEater calls.
Selected model variant parameters are forwarded to Cursor as supplied by the account catalog.
There is no Comet sampling-temperature or effort override beyond those selected parameters.

## Scores, thresholds and evidence tiers

- TryHarder yield: 0 falsified/no signal; 1..3 weak signal/no path; 4..6 plausible path;
  7..8 traced path/no runtime proof; 9 reproduced regression; 10 deterministic 10/10 with chain.
  Host gates require source tracing or execution for yield >=4; yield >=9 and host_test method
  need a completed host test record. The Observer judges substance and rejects padded scores.
- ZeroDayEater: 10 dimensions (dataflow, parser, sanitizer, authz, state, trust, error, config,
  dependency, chain) times passes 1..10 (existence, reachability, contract, edge, race, version,
  config, chain, attacker model, defender belief). Scores are ok, gap or broken-inv, not numbers.
- Original confidence tiers: 0 guess, 50 inferred, 70 source-traced, 90 reproduced, 100
  deterministic 10/10. These are skill conventions, not calibrated probabilities.
- Chainer impact rungs: 0 no impact, 1 self-owned read, 2 same-tenant foreign read,
  3 same-tenant foreign write, 4 cross-tenant read/write, 5 privilege crossing, 6 unauthenticated
  access, 7 code execution/mass destruction/total crypto break/full exfiltration.
- Original Chainer ranking: min(100, climb*10 + strength bonus + 2 per component with
  confidence >=90 - 2*(chain length-2)). Bonuses: weak=0, medium=5, strong=10. Original prompt
  requires score >=30, climb >=2 and at least medium coupling. The model applies this ranking;
  Python does NOT recompute that score. Python independently gates member IDs, literal coupling,
  rungs, counter-held, research coverage, tests and independent review.
- Severity is an independent Classifier judgment with an impact justification. The full
  original severity matrix is embedded in the Classifier prompt. No automatic CWE/chain bump.
- Observed test rate = successful differential attempts / measured differential attempts *100.
  Earlier failed attempts remain in the denominator. A successful differential pair is exit 1
  on pinned source and exit 0 on the fixed copy, with matching snapshot/overlay and assertion.
  Independent review must still establish what the assertion proves. Chain reporting additionally
  requires a fully successful 10-attempt record. This is local repeatability, not deployment odds.

## All remaining operational bounds

| Control | Value |
|---|---:|
| Concurrent assessments executing | 1 |
| Independent model calls per assessment | Up to 25; one per thread, explicit task prerequisites |
| Survey packet | Layout up to 40,000 characters; key files up to 60,000 (14,000 per file) |
| Outline triage packet | Up to 160 files / 110,000 characters; files of 2,500 characters or less whole |
| Outline per file | 30% of the file, at least 12,000 and at most 40,000 characters |
| Tracing packet | Up to 70,000 source characters plus up to 10 related outlines / 24,000 characters |
| Sweep packet | Up to 40 sinks / 60,000 characters (30 lines either side of each sink) |
| Coverage audit packet | Up to 80,000 characters; sample 10% of no_surface files (5..60) |
| Tracing rounds | Up to 3, plus one audit escalation round |
| Model-written patterns | 1..80 per survey; 200 characters; no nested or leading unbounded repeats, no backreferences; 40 hits per file, 4,000 per pattern |
| Outline action | 1..12 files, 40,000 characters per action |
| Source/test read window | 241 lines |
| Search pattern length | 200 characters |
| Literal search results | 40 matches |
| Structured records per model response | 24, at most 24,000 serialized characters |
| Independent source reads per action | 6, at most 48,000 text characters total |
| Relevant ledger packet | At most 40 records / 20,000 serialized characters |
| Actual source packet | At most 6 merged windows / 24,000 text characters |
| Related findings packet | At most 12 / 24,000 serialized characters; current candidate always retained |
| Fully reviewed regression sources pinned in context | Latest 2 |
| Ledger recall page | 20 records |
| Retained task observations | Last 6 |
| Prompt size limit | 220,000 characters |
| Requested model response size | Below 6,000 tokens (prompt instruction, not SDK hard cap) |
| Observer correction cycles | 3 |
| Scope clarifications after apparent model scope confusion | 1 per task |
| Separate saturation review calls for GOAL | 3; environment-only OPEN skips model closure |
| Chain candidate groups examined per queue drain | First 10 |
| Composition candidates per group response | At most 10 |
| Components per chain | 2..5 |
| Minimum rung climb above best component | 2 |
| Regression source size | 32,000 characters |
| Python files in a fix overlay | At most 10 |
| Fixed content per file | At most 100,000 characters |
| Attempts per original/fixed variant | 1..10 each |
| Docker time per attempt | 60 seconds |
| Docker CPU / memory / process limit | 1 CPU / 256 MB / 64 PIDs |
| Docker temporary filesystem | 32 MB, noexec/nosuid |
| Recovery heartbeat | Every 60 seconds and at stop/completion |

No image pulls or networking are enabled for regression tests. The container/source mounts
are read-only; the fixed copy is prepared in the assessment sandbox, separate from application
source, before being mounted. Tests use
an unprivileged user, no capabilities and no-new-privileges. Runtime failures remain explicit.

## Exact prompt construction

Each request.prompt is assembled in this order:

1. LOCAL REVIEW SCOPE, from host execution configuration.
2. The full [common execution contract](prompt-reference/common.txt), including shared JSON action schemas.
3. Full original skill methods: Authorization, Env, Disapproval, Ledger, Threat Model, Mapper,
   followed by stage-specific skills with duplicate names removed. Historical absolute workspace
   paths are rebound to this assessment's host-supplied paths; original files remain untouched.
4. The exact stage contract from [stage-contracts.json](prompt-reference/stage-contracts.json).
5. Only this stage's completion schema from [completion-schemas.json](prompt-reference/completion-schemas.json).
6. If needed, ONE-TIME SCOPE CLARIFICATION with truthful static/sandbox execution facts.
7. CONTEXT DATA, serialized as JSON.

Stage-specific skills are: survey, outline, trace and sweep=Recon; coverage=Observer+Recon;
investigate=Recon+IamChampion;
tryharder=TryHarder+Recon+IamChampion; escalate=ZeroDayEater+TryHarder+IamChampion;
reproduce=Env+Recon; observer=Observer+Orchestrator+IamChampion;
validate=Classifier; chain=Chainer+TryHarder+ZeroDayEater;
closure=Classifier+Observer+IamChampion.

Runtime context contains dynamic scan_root/state_database/source_snapshot/sandbox_root/reports_root/
scope_file paths; task name/files/question/turn/prior observations and concise initial result;
operator focus; stage; pinned scope/digest; configured test mode; related test-plan metadata;
missing/completed slots and reuse count; relevant compact ledger entries and totals; actual
merged source excerpts with hashes; related findings and test metadata; global task/finding
counts; and current thread coverage. Superseded/invalid proof is excluded from the effective
context. Full history, findings and inventory remain available through recall. Searches and
other tool results appear in the last six observations. Fully read regression sources remain
pinned separately; overlays/logs are fetched through read_test. Durable fields retain scope
blockers, read coverage, hypothesis signature, correction provenance and inheritance guards.

The request envelope also saves model ID, exact selected variant params, skill version and
continuation (turn and explicit retry generation). Cursor receives prompt, model ID and
variant params. There are no native model tools, MCP servers, target project settings or
subagents. The bridge runs outside the target.

Available actions are read, read_batch, search (literal, or a safe regular expression with regex=true),
outline (1..12 files), recall, read_test, record, propose_test, blocked and done. Up to 4 independent
lookups (read, read_batch, outline, search, recall) may be sent in one response and all run in that
turn; a lookup that cannot run is explained and the others still run. Any other mix keeps only the
final action.
Records can accompany the final done action, avoiding an extra bookkeeping model call.
Use recall kind=inventory or finding for omitted inventory/findings; ledger queries can use
record kinds. Batch reads are independent, deduplicated and explicitly report deferred windows.
Host reads/searches/journaling/exports do not call a model themselves. A subsequent reasoning
turn does. Refusal prose is recognized only as a whole model response, not inside source or
JSON finding text. Scope uncertainty gets one factual clarification; persistent or unrelated
blockers are retained as unresolved. Model safety requirements remain in effect.

The [prompt index](prompt-reference/index.json) links all 26 full templates: thirteen stages in
static and sandbox-enabled modes. The two scope-clarification files show the optional extra
reminder. These are generated using the production prompt function with clearly marked
placeholder context, without dispatching a model or opening any assessment. They are NOT
claimed as prompts from a real scan. Exact prompts sent by a real assessment are stored in
its repo-local state.sqlite3 actions.request JSON field, paired with durable action IDs and responses.

Regenerate the references after prompt changes:

```bash
COMET_TEST_ONLY_COMPOSER=1 python -m comet prompts --output-dir docs/prompt-reference
```

## Token-efficiency measurement

efficiency.json reports prepared actions, exact prompt/policy/context characters, context field
sizes, response actions, repeated exact read requests and observed reused slots per stage.
Provider input/output/cache counters are shown only when exposed, with missing-call counts;
absent cache counters remain unknown. Observed reused slots sum appearances across requests,
not distinct records. No guessed token prices, token counts or cache savings are introduced.

Run COMET_TEST_ONLY_COMPOSER=1 python tools/profile_efficiency.py for the offline structural
fixture: two source lines, one unexecuted candidate, full 18-lens/100-check workflow, independent
audit/review and OPEN closure. The recorded pre-change baseline used 30 logical calls and
2,138,331 prompt characters. Current output prints exact new totals and reductions. Scripted
answers measure call/text structure and mechanical gates; they do not establish provider-token
savings, finding accuracy or equal real-world effectiveness.

Targeted correction reuse is same-assessment only. It requires the same hypothesis, stage,
snapshot and skill version; overlap, changed dependencies and new relevant facts invalidate
prior proof. Audit resolution never resurrects invalid original rows. Every raw record and
model action remains in SQLite. Earlier contract versions keep their work and require a fresh
assessment to use comet-skills-6.

## Reporting gate and stop conditions

REPORT requires a path_traced verdict, explicit REPORT classification, impact-based severity,
completed research and Observer approval, true Classifier disapproval/access/reachability/controls/
prerequisites/impact checks, security_boundary_crossed and an unauthorized security outcome. Then either:

- reproduced (proof=differential_test): a matching host-recorded differential test the reviewer
  actually read and a true test_assertion check; compositions need a fully successful 10-attempt record; or
- source_proven (proof=source_trace): a saved, non-invalidated EXPLOIT for the finding, the Classifier's
  own citation of the vulnerable line, exploit_path=true, production_exploitable=true, likelihood
  realistic|conditional and EXPLOIT production_likelihood high|medium. No execution is claimed.

Standalone findings need no chain membership. Findings are ranked by severity and an exploit score
(exposure x impact x likelihood x proof, 0..100); it is a ranking heuristic, not a probability.
Unproven hypotheses stay candidates/path_traced leads.

Stops include operator pause, account quota, changed pinned source/skills, uncertain remote
dispatch, explicit model blockers, malformed/oversized context and task action ceilings.
There is no cost-based stop. SQLite commits action continuation, evidence, findings and workflow
records together. A received answer is persisted before processing; uncertain remote requests
are reconciled, never silently duplicated. Skill-version changes require a fresh assessment
while preserving earlier assessment records.

## Output location and source isolation

New assessment databases, requests, answers, logs, evidence, source snapshots, test plans,
results, reports and checkpoints live under <repo>/.comet/scans/<assessment-id>/.
Each assessment has a separate state.sqlite3. The app-level registry retains only location/ID
lookups for new assessments, so sessions from multiple repositories remain discoverable.
Credentials/shared SDK runtime remain machine configuration. Existing assessments stay in place.

The .comet subtree is excluded from every source inventory, including later assessments.
Its own .gitignore ignores generated artifacts without editing project configuration. Existing
unowned output content is not overwritten, links are rejected, and unavailable state is not
silently recreated. Models receive current paths through runtime context; legacy absolute
directory strings are not included in active skill instructions or exported prompt templates.

## Mapping scope

Inventory classifies every file and maps only `core` files:

| Role | Mapped | Indexed / readable | Examples |
|---|---|---|---|
| core | yes | yes | server code, controllers, server templates, config, README/SECURITY docs, unclassified scripts |
| frontend | only with `--map-scope all` | yes | files in a JS package with a UI framework and no server/DB dependency, static HTML, client-only components |
| test | no | yes | `*.test.*`, `*.spec.*`, `test_*.py`, `*Tests.cs`, files under tests/, __tests__/, e2e/, cypress/ |
| docs | no | yes | Markdown other than README/SECURITY/threat model |
| data | no | yes | JSON/XML/YAML over 200 KB |
| excluded | no | no | lockfiles, vendor/ and wwwroot/lib/, bundled libraries, generated and minified output, package-manager trees |

When in doubt a file is core. A package with Next, Nuxt, Express, Electron, a database driver or similar is never
treated as browser-only. The per-role counts and file lists are in `inventory-scope.json` in the session folder.
