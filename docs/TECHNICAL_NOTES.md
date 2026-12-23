# Comet technical notes

Detailed behaviour, limits and release history. For installation and a quick start, see the
[README](../README.md).

## Static checks for running totals

Comet can follow a Python integer calculation through several files and check whether
splitting the same inputs into batches changes the result. The standalone command reads
source without importing the target, opening an account, creating a session or calling a model.

```powershell
python -m comet check-rules --repo examples/beat_totals --rules examples/beat_totals/rules.json
```

The example deliberately returns exit code 1. One implementation keeps all 13 ticks in
every grouping. The other drops a partial beat on resume. In a normal scan, select
**Adjustments → Arithmetic rules** (any language) or supply `scan --rules FILE`. See the
[rule format, example and limits](ARITHMETIC_RULES.md).

## Cost and review quality

The optional **Model run limit** in scan settings applies across the entire assessment.
The CLI uses `--max-calls N` on `scan` and `resume --session ID`. A resumed total of 15
after 10 runs allows five more. Zero allows local work only. Omit the setting on a new
assessment for no overall limit. Resume retains the saved limit unless you supply another total.
The limit counts logical model runs, including interrupted and uncertain sends. SDK attempts,
tokens and dollars can vary within a run. Stage budgets still apply.

The report puts independently verified, in-policy high and critical findings with realistic
likelihood first. Review decisions and unfinished work appear in `coverage.json`. See
[Measuring cost and review quality](REVIEW_METRICS.md) for the fixture results,
metric definitions and limits.

## Release history

Version 0.5.0 (contract comet-skills-6) replaces line-by-line mapping with an AI route-first mapper.
The old mapper sent every line of every file to the model in 241-line windows: one large repository
took 1,285 mapping calls, and most of each prompt was repeated instructions. The new mapper asks the
model to understand the repository first and then follow each way in to where it does damage. Python
only compresses source, runs the patterns the model writes and keeps the coverage books. It never
decides what is an entrypoint, a sink or a control.

1. **Architecture survey (1 call).** The model sees the directory layout and the key files (startup,
   routing, manifests, Dockerfiles, one sample file per area). It names the components, the auth model,
   the security-critical files, and writes search patterns for this repository's own conventions:
   how routes, RPC handlers, queue consumers and jobs are declared, which calls are dangerous, which
   checks are controls. Patterns are compiled safely (no exponential regexes) and run over every file.
2. **Outline triage (about 1 call per 110,000 characters of outline).** Every mapped file gets a
   verdict from the model: `surface`, `no_surface` or `uncertain`, with the entrypoint, sink and control
   lines it saw. Small files are sent whole; larger ones as an outline (declarations, attributes and
   annotations, imports, route/URL/SQL literals and the names each region calls) plus the model's own
   pattern hits.
3. **Entrypoint tracing.** Whole files containing entrypoints, with outlines of the related files, go to
   the model. It must give every listed entrypoint a boundary (entrypoint to sink, with cited hops) or a
   reasoned dismissal. A cited point settles only the entrypoint nearest to it, so a dense route table
   cannot hide routes. Each entrypoint of a broad boundary gets its own investigator. A dangerous
   operation the model cannot connect to any entrypoint is not investigated; it goes to the sink sweep.
4. **Sink sweep.** Every candidate sink (from triage or the model's patterns) not reached by a traced flow
   is shown with its neighbourhood and the callers of its function. The model must show a reaching
   flow, cite why it is unreachable, or say why it is not a sink. A flow found from an untraced
   entrypoint starts another tracing round (up to 3).
5. **Coverage audit.** A second, independent reading re-checks triage: every `no_surface` verdict that
   the model's own patterns contradict, every truncated outline, and a seeded random 10% sample of the
   rest (5 to 60 files). A miss re-traces the missed lines and re-reads its whole triage batch. Sweep
   "unreachable" decisions are challenged.

At any phase the model can `read`, `read_batch`, `search` (literal or a safe regular expression) and
`outline` up to 12 more files, and up to 4 such lookups run together in one turn. Tracing reads the
callees, models and startup code a flow needs instead of handing them off; a new entrypoint must name
how it is invoked (http, queue, cron...), and what the snapshot cannot answer is kept as an open
question. Partial answers are kept: the next turn asks only for what is still missing. Every file's
verdict and how deeply it was read is written to `mapping-coverage.json`.
`--map-only` stops after mapping, for measuring a repository's map without starting investigations.
The line-by-line mapper is removed; assessments created with earlier contracts keep their saved work
but need a new assessment.

Version 0.4.2 narrows research to what an attacker can reach:
- **Gated ZeroDayEater checks (adaptive depth).** Every dimension first answers three gate passes:
  1 (is it on the attack path?), 2 (can a low-trust user reach it?) and 9 (which attacker identities reach it?).
  A gate scored `na` closes that dimension. Only dimensions that pass all three gates get the 7 deeper passes.
  Exhaustive depth keeps all 100 checks.
- **Application-only mapping.** Inventory gives each file a role, and only `core` (server-side application code,
  templates, configuration, README/SECURITY docs) is mapped. Browser-only JS packages (a UI framework and no
  server framework or database driver in `package.json`), tests, other docs and data files over 200 KB stay
  indexed and readable on demand but are not mapped. Lockfiles, vendored or bundled third-party libraries,
  generated and minified files are not indexed at all. The breakdown is written to `inventory-scope.json`.
  `--map-scope all` (UI: "Also map client-only UI files") also maps frontend files. If a repository has no
  core files, everything is mapped.

Version 0.4.1 fixes throughput: the scan used under one parallel model call on average. Root cause and
measurements are in [docs/PERFORMANCE.md](PERFORMANCE.md). Changes:
- SQLite connections are reused and journal fsyncs are limited.
- Token deltas are no longer journaled, and the recovery file no longer duplicates every prompt.
- The scheduler blocks on completions and refreshes progress off the dispatch path.
- Answers carry up to 60 records, and oversized batches are partly applied instead of discarded.
- Orphaned Cursor bridges are stopped.

Paused 0.4.0 assessments resume unchanged.

Version 0.4.0 (contract comet-skills-5) makes research impact-first. Each investigation records a
TRIAGE (attacker exposure, reachability, impact rung, signal, production likelihood). Python uses it to
set depth per thread: low-signal threads close after an independent audit, promising ones get the
triaged lenses and dimensions, and high-impact reachable ones keep all 18 lenses and 100 checks.
Mapping records one attack-surface summary per packet instead of 19 slots. Every candidate needs
a cited hop-by-hop EXPLOIT path from the attacker's entrypoint to the vulnerable line. A finding the
independent Classifier re-reads and judges exploitable in production becomes reportable as
source_proven, without Docker. Restated leads merge into one finding. The highest-impact work runs
first, and results are ranked by severity and an exploit score (a ranking heuristic, not a probability).
`--depth exhaustive` (UI: Exhaustive depth) restores the full checklist on every thread. Assessments
created with comet-skills-4 keep their saved work but need a fresh assessment to use this contract.

Version 0.3.2 made answer validation corrective instead of terminal. In 0.3.0/0.3.1 one
malformed record (typically a BEDROCK missing `fix`/`test_plan`) discarded the whole answer and
blocked the task, and 0.3.1 additionally stopped the entire scan; real scans therefore ended
"completed" with zero findings even though the model had traced real vulnerabilities.

Now every record and finding is judged on its own. Valid records, evidence and source-backed leads
are always saved. Each rejected record, finding or read is returned to the model on the task's
next turn as `host_feedback`, naming the exact missing fields (`Incomplete bedrock; missing data
fields: ['blast', 'fix', 'test_plan']`). A task is set aside as unresolved only after 4
consecutive answers that could not be applied; other tasks keep running and Resume reopens it.
Missing scientific fields are still never invented. Coverage notes (RECON/MAP/TM) without
host-supplied citations are saved as status=gap. A task revising its own record slot is linked
by supersedes automatically. Invalid windows in read_batch are skipped and reported. If an
answer contains a draft action followed by a final one, only the final action is executed.
Literal-search hits are citable single-line evidence but never count as mapping coverage.
Source citations can span adjacent supplied windows but cannot cross unread holes.
Each finished scan logs a result summary (findings by severity) and every unfinished task.

The web server refuses to start or resume a scan when the Python code on disk differs from
the code it loaded (`/api/health` reports `code_changed_on_disk`). Restart the server after
updating Comet; otherwise the old code keeps running.

Each stage proves one complete task's protocol before parallel fan-out.

`python -m comet recover --session <id> --dry-run` inspects existing responses without a
model call. Omit --dry-run to restore candidate leads while retaining original requests,
answers, usage and proof records. Recovery never marks a lead reproduced/reportable.
`tools/replay_assessment.py <assessment-dir> <id>` replays saved answers in disposable copies
with a recorded transport; it never calls a provider or modifies the source repository.

Version 0.3.0 groups related source into packets of at most six windows/24,000 source
characters, retaining complete file-range coverage. The 19 mapping records apply once per
packet rather than once per file/window. Long windows split to fit; oversized single lines
remain explicit unresolved coverage instead of silently disappearing. New scans use packets;
existing v4 scans keep their saved task layout and completed actions.

Independent investigations start as soon as their mapping parent commits, while unrelated
mapping continues. Up to 25 independent calls overlap; dependencies and one-action-per-thread
rules prevent speculative downstream work. Final closure waits for every active task.

Pause stops new dispatch and finishes in-flight calls, preserving paid answers. Cancel stops
in-flight work immediately and may require explicit retry. The UI shows waiting-call age,
active tasks by stage, and separates in-flight calls from completed calls missing token usage.
Unsupported native regression runtimes are saved as unavailable plans; they are not repeatedly
executed or presented as verified results. Python remains the only execution runtime.

The stream journal batches diagnostics (up to 128 events or one second, flushing
at result/done and on exit) instead of committing every token event separately. Final
requests/answers, action continuations, findings and evidence remain durably journaled.
An abrupt process failure may lose only the last unflushed intermediate diagnostics;
saved provider run IDs still support reconciliation. Status queries retrieve indexed recent
log rows instead of decoding all token events. Existing original-Ledger mapping spellings
(TM with RECON:/MAP: keys) count toward the identical exact mapping slots without rewriting
saved responses or evidence. Other stages and evidence gates remain strict.

One action per task/research thread runs at a time; dependent tasks and final closure wait
for prerequisites. Local preparation/application of results is serialized to protect evidence
and findings. Concurrency also applies to independent investigations, lenses/check stages,
regression planning, audits, classifications and chain tasks. It does not split a single
thread's dependent checks or launch extra speculative calls. Fewer than 25 ready independent
tasks means fewer concurrent calls. The UI shows active tasks and the concurrency limit.
The contract remains v4, so saved v4 scans retain their exact received requests and answers.

Concurrency changes elapsed time, not the required method depth or the number of task turns.
Actual provider token totals/caching/charges can still change; equal billing is not guaranteed.
Quota, pause and error paths stop new dispatch and reconcile in-flight actions. Docker
execution remains bounded and serialized; the 25-call limit concerns model inference.

Independent evidence-led security research engine. This repository contains no previous
scanner engine, scan state, reports or findings.

## Storage and credentials

New assessments store their database, exact requests/answers, evidence, snapshots, reports,
test plans/results and checkpoints under <repo>/.comet/scans/<assessment-id>/. The UI and CLI
show that path. The .comet directory is excluded from inventory and has its own ignore rule;
application source and the project's .gitignore are not modified.

~/.local/share/comet2 holds the small application lookup index and shared SDK bridge runtime
(override with COMET_STATE_DIR or --state-dir). Credentials stay in machine configuration and
are never copied into the repository. Existing assessments retain their original storage
locations and saved work.

Keys are read from environment variables or ~/.config/comet2/credentials.env with owner-only
permissions; the web console never asks for them. See docs/providers.md. Never commit credentials.

## Research workflow

Inventory -> Recon/Mapper -> three divergent paths -> TryHarder (18 lenses) ->
ZeroDayEater (100 dimension/pass checks, labs and bedrock) -> sandbox regression plans/tests ->
Observer/Champion audit and correction -> independent Classifier -> Chainer composition lab ->
three saturation reviews (or host OPEN when only a disabled runtime blocks proof) ->
deterministic Markdown, JSON and SARIF exports.

All 14 original skills remain verbatim under skills/. The full relevant methods are
included in every stage prompt, with historical absolute workspace paths replaced at runtime
by the current assessment's paths. Every prompt also includes Authorization, Env, Disapproval,
Ledger, Threat Model and Mapper. Execution contracts live in comet/skills.py.
These skill documents ship inside Comet's own wheel and source checkout. Comet never reads
personal Cursor skill folders or globally installed skill caches. Missing bundled documents
produce an installation error, without external fallback. Cursor SDK/account access remains
the normal model-provider dependency; personal skill files are not required.
The host requires structured evidence records, distinct completed slots and independent
audits before allowing closure. Counts alone do not establish investigation quality.
Missing capabilities and evidence remain explicit gaps. Workflow fidelity is tested;
equal real-world finding effectiveness has not been benchmarked.

Every model prompt declares that this is review of our own pinned local repository, with
no target execution in source-review mode. When local Docker testing is enabled, the prompt
states that explicitly. A model blocker caused by apparent live-target/authorization confusion
receives one factual scope clarification; a repeated or unrelated blocker is saved as unresolved.
Scope clarification does not override model safety requirements or trigger unbounded retries.

Models/variants come from the account catalog. Testing must set COMET_TEST_ONLY_COMPOSER=1.
Both model roles then accept only composer-2.5. No paid calls run during unit tests.

## Recovery and usage

Every request is journaled before dispatch. Stable action IDs, remote identifiers, exposed
events, received answers and continuation pointers are durable. A local recovery snapshot
is written every minute and at pause/completion. Completed actions are not dispatched again.
An uncertain remote action requires reconciliation; it is never silently replaced.

Stage budgets are planning targets. The optional overall model run limit pauses new work
without cancelling in-flight work. The UI distinguishes available list prices from missing
usage. Provider quota stops still apply.
Interrupted private model computation cannot be checkpointed. A cancelled incomplete action
can require explicit retry; completed work remains saved.

The report distinguishes candidates, source-proven findings and host-reproduced results.
Only verified findings that pass the report policy appear in SARIF. The JSON archive
retains withheld candidates. Model claims cannot mark tests run.

By default the engine saves regression proposals. To opt in to local Python test execution,
enter a preinstalled digest-pinned image in the UI Adjustments, or pass
--test-image image@sha256:<64-hex-digest> to the scan command. The model may then propose
bounded tests and a fix overlay applied ONLY to a disposable copy. Each test runs 1..10 times
on pinned and patched copies, with no network, no image pulls and read-only container/source mounts.
Tests have CPU/memory/process bounds and a 60-second timeout per attempt.
Other runtimes and unavailable dependencies remain explicit gaps.

The test CLI also accepts --fixed-files <JSON-path>, --attempts 1..10 and --assertion <property>.
Saved execution queues independent review; resume the assessment to consume the new evidence.
Reviews are coalesced by candidate, snapshot, completed audit and test evidence version;
changed evidence revokes earlier reportability until a fresh review completes.
Reports include workflow.json, tests.json and measured local repeatability when available;
they never present model confidence as an exploitability probability.

Runtime contract comet-skills-4 (kept in comet-skills-5) reduces repeated context and bookkeeping calls. Requests carry
relevant compact ledger entries and actual source windows; full history remains available by
recall. Independent reads can be batched, and final evidence records can accompany done.
Stage prompts carry only their own completion schema, with identical skill content included once.
Precise Observer corrections may reuse unaffected proof records from the same hypothesis and
snapshot; overlapping evidence, replaced dependencies and new relevant facts reopen checks.
Whole-thread corrections restart research. The 18 lenses, 100 checks and reporting gates remain.

Every assessment exports efficiency.json with per-stage prompt/context characters, response
actions, exact repeated reads, observed reused slots and provider token/cache counters when
exposed. Missing cache counters stay unknown. Run the offline structural fixture with
`python tools/profile_efficiency.py`. It checks actual fixture dispatches against the journal,
counts local batch applications separately and measures the host metadata removed.
The fixture cannot measure real token savings, cache behavior or finding accuracy.

The mapping ledger separates full reads, windows, outlines and unread files. Multiple
questions can share an investigation. Unfinished or deferred work remains visible.
Three consecutive schema errors stop the task as unresolved; explicit resume retries format
repair while retaining all received actions. Coverage exports list windows and obligations.
The UI and /api/health expose the loaded contract and runtime build ID; an occupied port
fails before SDK startup.

For a blind benchmark, enable the checkbox in Adjustments or use --blind-benchmark. It
excludes BENCHMARK.md, ops/ground-truth.js and scripts/verify-catalog.js, records the exclusions
in scope, and does not modify those files. Leave it disabled for ordinary repository reviews.

No live exploit verification, application-source modifications, inherited project hooks or imported
historical reports. Cursor runs outside the target with native tools disabled; source is
provided only through bounded host-managed reads/searches.

New output layout:

```text
<repo>/.comet/
  owner.json
  .gitignore                 # ignores assessment artifacts
  scans/<assessment-id>/
    state.sqlite3            # session, tasks, exact prompts/answers, logs, evidence, findings
    scope.json
    inventory.json
    source/                  # content-addressed source snapshot
    recovery.json
    report.md, report.sarif
    findings.json, coverage.json, manifest.json, workflow.json, tests.json, efficiency.json
    test-plans/
    tests/
    sandbox/                 # temporary isolated copies, cleaned after tests
```

The reserved output directory must be Comet-owned and cannot be a symlink/junction. An
existing unrelated .comet directory is not overwritten. Old assessments are not moved or deleted.

## Prompt transparency

The complete workflow, priorities, scores and remaining resource limits are documented in
[docs/WORKFLOW.md](WORKFLOW.md). Generate every full stage prompt without launching
Cursor or reading any assessment state:

```bash
python -m comet prompts --output-dir docs/prompt-reference
```

This produces 18 reference templates (9 model stages, static and sandbox-enabled modes),
common instructions, scope clarifications and a machine-readable controls index. Templates
use placeholder runtime context. Exact prompts actually dispatched during an assessment
remain in its SQLite actions.request records, alongside the selected model and parameters.
