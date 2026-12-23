# Comet research engine

This is an independent implementation. Only the original UI assets and Apache notices
were copied. No prior pipeline implementation, model contexts, scans or reports are imported.

## State and recovery

SQLite WAL + synchronous FULL. Requests are journaled before dispatch, agent identifiers
are recorded before sending, remote run identifiers and exposed stream events are saved,
and a received answer is stored before local processing. Task advancement, evidence and
finding updates commit in one transaction. Deterministic tasks prevent duplicate queues.
Append-only workflow records commit with the same continuation. Corrections reference
supersedes IDs. Received actions reuse their exact saved request across context changes.
A minute heartbeat creates a durable recovery snapshot without a model call.

New assessment databases and artifacts live at <repo>/.comet/scans/<assessment-id>/.
The application database holds only location/ID lookup records for new assessments. Request
payloads, events, evidence, findings, tasks and continuation pointers live in the assessment's
state.sqlite3. Locator rows are persisted before task/action creation; state advancement and
evidence still commit atomically in the assessment database. Restart resolves the same IDs
through the lookup index and reuses saved responses. Missing assessment state is never replaced
with an empty database. Legacy independent assessments retain their original location.

The .comet subtree has an ownership marker and local ignore rule, and is excluded before source
walking. Symlink/junction redirection and unrelated preexisting output directories are rejected.
The host writes only reserved artifacts there; application source/project configuration is unchanged.
Temporary test copies are created within the assessment's sandbox directory and removed afterward.
Credentials and shared Cursor bridge runtime remain application-level configuration outside targets.

Cursor SDK 1.5.0 local agents do NOT support create/send idempotency keys. Recovery uses
persisted agent/run IDs and run-list reconciliation, never cloud-only guarantees.
If a local runtime is gone and a run is detached, reconciliation can require operator
action. Private model computation is not checkpointable. Completed actions remain reusable.

Only one assessment executes at a time per engine. Separate state directories isolate tests.
Within that assessment, up to 25 independent model calls overlap in a thread pool. The
prerequisites are explicit task IDs; one task per research thread may run at a time.
Unrelated stages can overlap once their own prerequisites commit. Mapping (comet/mapping.py) runs as
five model-driven phases: architecture survey, outline triage, entrypoint tracing, sink sweep and
coverage audit. Each phase is planned when the previous one finishes, only from saved results, so
re-planning recreates identical task keys. Every mapped file gets a model verdict; every entrypoint a
boundary or reasoned dismissal; every candidate sink a reaching flow or sweep verdict.
No closure task is created while work is in flight. Prepare/apply sections use a reentrant
lock, released only around provider inference; results are saved immediately on receipt,
then serialized application refreshes shared state and rejects obsolete review versions.
Pause drains in-flight calls without cancelling paid work; Cancel/error/quota stop outstanding
dispatch and preserve received answers/uncertain IDs. Idle pauses complete immediately.
Stream diagnostics are batched in groups of up to 128 or one second, flushing at terminal
events/exit; completed actions remain durable. Indexed status logs avoid decoding token events.
An abrupt crash can lose the latest unflushed intermediate diagnostics. Source snapshot reads
use an 8-million-character cache; changed targets remain rejected on resume.
The scheduler does not create additional calls to fill unused slots. Docker execution stays
serialized. Provider cache hits and charges are not guaranteed to match a serial run.
No source updates are accepted on resume; changed pinned files require a fresh assessment.
Model/skill changes likewise require an explicit new assessment rather than implicit replay.
The skill version and all 14 original-document hashes are pinned per assessment. Existing
older assessments retain all evidence but require a fresh assessment to use a changed contract.

## Investigation

All supported source files are indexed locally, excluding generated/dependency directories,
secrets and prior scan output. Snapshot files are content-addressed. The inventory is not a
claim of investigation coverage. Source reads/searches are bounded and host-managed.
Cursor native tools, project settings, MCP servers and subagents are disabled. The bridge
workspace is outside the target. The model cannot execute shell commands or edit source.

Full original methods are stage inputs, not name-only references. Absolute historical workspace
paths are rebound by comet/skills.py to the host-supplied scan_root and sandbox_root for each
request; original SKILL.md bytes are preserved. Runtime context exposes output/database/scope/
snapshot/sandbox paths. Exported prompt references use the same adapter with placeholder roots.
Skill loading is pinned to the skills directory bundled beside the Comet package. There is no
external personal-skill search path or environment override. Packaging verification extracts the
wheel and, in an isolated Python subprocess with an unrelated working directory, loads all 14
documents and exports all prompts without the source checkout, credentials or account access.
Mapping duties are checked structurally (files, entrypoints, sinks, audits), not by record counts.
Every boundary investigation records at least three divergent
paths and its enforcer/counterexample. TryHarder requires 18 distinct lens records; promising
unrun hypotheses block completion. ZeroDayEater requires a saved lab prediction and all 100
dimension/pass pairs; broken-invariant cells require immediate bedrock before further checks.
Scientific conclusions/falsifiers are logged, not private internal thought transcripts.

Observer audits substance, source/test claims, contradictions and chain work. Violations route
explicit correction tasks to the owner, up to three correction cycles; remaining violations stay
open. Classifier receives host tests and can recall the shared ledger in bounded pages.
Chain groups include leads sharing a named trust edge. Composition requires literal coupling,
2..5 distinct members, a >=2 rung increase, counter-chain, 18 lenses, 100 checks and bedrock.
New chain candidates pass through regression and independent audit/review like other candidates.
Final GOAL needs three separately recorded saturation calls and no outstanding work/gaps.
If all research is resolved and every remaining candidate only awaits a disabled runtime,
a deterministic preflight records OPEN without a model closure call. It never certifies GOAL.
Reports render local state without a final model summary call. Attempt ceilings preserve
unresolved work rather than certifying exhaustion. Original Orchestrator duplicates Observer;
the actual scheduler is Python. Historical skill paths map to the private session state root.

## Context and call efficiency

Contract comet-skills-5 sends a relevant ledger packet, related findings/test metadata,
stage task, global summary counts and actual previously supplied source excerpts. Ledger
packets retain record IDs and scientific content, omitting repetitive host fields. Source
windows are merged and pinned independently of the last-six observation tail; fully read
regression source stays available to the reviewer. Full ledger history, inventory and findings
are recoverable through bounded recall. Context limits are explicit, never evidence of absence.

Common action instructions and full method content precede the stage-specific contract and
completion schema. Identical Observer/Orchestrator text is included once under both names,
and the normal scope notice appears once. Six independent source reads can share an action,
with deduplication and explicit deferred windows under a 48,000-character delivery limit.
Final records can accompany done; each response allows 24 records/24,000 serialized characters.
Bedrock ordering, 18 distinct lenses and 100 checks still apply inside a batch.

Targeted Observer corrections identify invalid record IDs. The host invalidates overlapping
proof and transitive dependencies, routes to the earliest affected research stage and revokes
reportability. Unaffected records can be inherited only within the same assessment, stage,
hypothesis, source digest and contract version. New relevant facts invalidate inherited checks;
the effective view retains original IDs while raw history remains append-only. Resolved audit
markers keep their invalidation seeds, so invalid old rows cannot become valid again. An
unspecified correction invalidates all thread proof and restarts the research sequence.

Classifier task identity includes the candidate, snapshot, latest completed audit and test
evidence version. Test completion and Observer completion reuse the same review. New evidence
supersedes obsolete pending reviews and revokes reportability. In-flight actions reconcile
normally; their responses remain saved, but stale versions cannot apply a classification.

efficiency.json aggregates per-stage prepared actions, exact prompt/policy/context characters,
context-field sizes, response action types, repeated exact reads and observed reused slots.
Provider input/output/cache tokens are included only when exposed; cache absence remains
unknown. No estimator substitutes for missing usage. The offline fixture tool measures
prepared text and call structure with scripted answers, not provider tokens or finding quality.

## Usage without financial dispatch controls

No dollar setting, token-price table, per-request dollar reservation, percentage stage
allocation or unknown-cost pause remains. Requests are durably prepared for recovery only.
The UI displays exposed input/output/cache tokens, model call counts and missing-usage calls.
Cached input is a subset of input, not added to total input a second time. Token totals are
partial when any usage is missing. Missing usage never prevents subsequent dispatch.
Provider quota signals, operator pause, source/skill reconciliation, task action limits and
context-size limits remain independent of accounting. Legacy database reservation/cost
columns and status identifiers remain solely for compatibility and history preservation;
new actions write a zero placeholder in the old required column and do not consult it.
Explicit resume reopens legacy deferred work without asking for a financial setting.

## Validation

The model may classify source evidence as path_traced, refuted or unresolved. REPORT is gated
by completed research, Observer approval, Classifier checks, impact-based severity, host test IDs,
and, for composition findings, chain proof. Standalone findings require no chain membership.
Only host gates assign reproduced or source_proven. source_proven needs a saved EXPLOIT whose every
hop cites host-supplied source including the vulnerable line, an independent Classifier that cites
that line itself and judges the path exploitable in production (realistic/conditional), and the
other REPORT checks; it never claims execution. Research depth per thread is derived in Python from
the thread's TRIAGE record (close/focused/deep), never lowered once raised, and floored at focused
after an audit violation. The regression stage saves test proposals only with a configured runtime;
an explicitly configured local digest-pinned Docker image enables automatic execution.
The same assertion runs against pinned and fixed disposable copies, 1..10 attempts each.
Both exit-code sequences, test source, overlay hash, assertion, image and source digest persist.
Exit 1 on pinned and 0 on fixed is observed differential behavior, not proof by itself: an
independent reviewer must inspect the assertion, real entrypoint and unauthorized effect.
An interrupted test is not silently rerun. Tests disable network and pulls, mount source read-only,
drop capabilities, and bound CPU, memory, PIDs and per-attempt time. Target source stays untouched.
Reproduction percentages describe only observed local attempts. Finding precision/recall and
effectiveness equivalence require a separate labeled benchmark; offline scripted tests do not measure them.
