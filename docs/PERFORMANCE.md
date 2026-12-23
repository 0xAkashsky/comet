# Performance root-cause analysis (Comet 0.4.1)

## Symptom

A 12-file repository (`casa`, assessment `20261207T183935-9ebb56`) ran for 6.2 hours. It made 318 model
calls and was still in ZeroDayEater with 23 of 24 threads pending. Calls left at roughly 3 per 10–20
minutes while the WSL VM and Windows host were CPU-busy.

## Evidence (measured on that assessment's saved state)

| Measure | Value |
|---|---|
| Wall time / model calls | 6.2 h / 318 |
| Sum of model latency | 5.4 h (p50 50 s, p90 125 s per call) |
| **Average in-flight model calls** | **0.86** (limit 25, peak 5) |
| Median gap between dispatches | 35 s (p90 152 s) |
| Database `state.sqlite3` | 328 MB, of which 205 MB / 551,361 rows were streamed token deltas |
| `recovery.json` | 49 MB, rewritten every 60 s (it held every prompt and answer) |
| Rejected answers (contract errors) | 84 of 318 calls (26%) |
| Input tokens | 21.1 M (avg 66 K per call; prompt ~107 K characters) |

The model was not the bottleneck. Comet effectively ran **one call at a time**.

## Root causes

1. **SQLite reopened on every access, on the Windows drive.** Scan state lives in `<repo>/.comet` under
   `/mnt/c` (the 9P file share from WSL). Every `Store` call opened a new connection, set WAL, ran four
   link checks and committed with `synchronous=FULL`. That took 150–300 ms per call (1–15 ms on the
   Linux filesystem), all under one global lock.
2. **Token deltas journaled.** Every streamed text and thinking delta was JSON-encoded, redacted and
   inserted (about 1,700 rows per call, flushed every second per run under the same lock).
3. **The scheduler polled the database 4 times a second** (`wait(timeout=.25)` → `tasks()` while holding
   `step_lock`). It also ran `update()` (a full report render) on the dispatch thread after completions.
   That took **16.5 s** on 9P: it rendered the report and parsed all 36 MB of saved prompts for
   `efficiency.json`, plus an O(n²) open-gap scan. No new call could be dispatched meanwhile.
4. **The heartbeat rewrote a 49 MB `recovery.json`** with fsync every minute, taking 6.5 s under the lock.
5. **Per-step local work was serialized and repeated.** `citations()` re-read the whole evidence table
   for every record and boundary (63 reads in 3 steps). `step_lock` covers all preparation and
   application, so each step's 3–4 s of 9P I/O was a global serial section.
6. **Wasted model calls.**
   - 23 ZeroDayEater answers were rejected outright for sending more than 24 records.
   - 22 Investigate answers said `done` without the mandatory TRIAGE record.
   - 25 TryHarder answers said `done` with lenses still open.
   - Each wasted call costs about 66 K input tokens and about 50 s.
   - With 100 checks per deep thread and 24 records per answer, ZeroDayEater needed 10–13 turns per thread.
7. **Leaked processes.** Killing the server (SIGTERM or closing the terminal) skipped `transport.close()`.
   Each restart left a Cursor node bridge running (three were found).

## Fixes

| Area | Change |
|---|---|
| Store | One long-lived connection per database. Link checks run once per assessment. `synchronous=FULL` only for the idempotency journal (prepare/remote/response/commit/retry); routine writes use WAL `NORMAL`, which survives a process crash. Index on `actions(task)`. Parsed usage cached per received answer. |
| Streaming | Text and thinking deltas are counted (`stream_summary`), not stored. Lifecycle, status, usage, tool and result events are still saved, and the final answer stays on the action. |
| Scheduler | Blocks on future completion (or stop/drain) instead of polling. Re-reads tasks once per completion batch. Progress refresh runs on a background thread at most every 30 s and skips the full-prompt efficiency scan, which is still produced on the final render and when an artifact is opened. |
| Checkpoint | `recovery.json` is a summary (action ids, states, sizes). `state.sqlite3` remains the source of truth. |
| Step | Evidence loads once per step. The O(n²) open-gap scan is replaced by a set. |
| Canary gate | A stage opens to parallel threads after its first *accepted* record or done answer, not after its first fully finished task (previously one escalate thread had to finish ~13 turns first). |
| Model calls | Up to 60 records and 60 K characters per answer (was 24 and 24 K). An oversized batch keeps the leading records and names the rest for resend instead of discarding a paid answer. Contracts state that done without TRIAGE or with open lenses is rejected. |
| Processes | SIGTERM and SIGHUP pause live scans and close the bridge. On start, orphaned bridges for this state root (no Python ancestor) are stopped. Bridges of a live Comet or other tools are never touched. |

Resume compatibility: contract `comet-skills-5` is unchanged, so paused 0.4.0 assessments resume with these
fixes.

## Results

### Offline end-to-end scan, same work, Windows drive from WSL

Scripted model with 1 s latency per call; 8 deep threads; identical output (69 calls, 34 tasks, 1,004 records).

| | 0.4.0 | 0.4.1 |
|---|---|---|
| Wall time | 394.4 s | **37.7 s (10.5x faster)** |
| Average in-flight model calls | 0.20 | 1.87 |
| Peak in-flight model calls | 2 | 8 |

With real model latency (p50 50 s), host overhead is a smaller share of each call. Concurrency then
approaches the number of ready threads, up to 25 (24 in the slow assessment, which averaged 0.86).

### Replayed steps from the slow assessment (its own 328 MB state, on the Windows drive)

| Operation | 0.4.0 | 0.4.1 |
|---|---|---|
| One step's local work | 3.5 s | 1.07 s |
| `session()` / `tasks()` / `workflow()` read | 162 / 222 / 637 ms | 10 / 68 / 151 ms |
| Event insert | 160 ms | 15 ms |
| Progress refresh (`update`) | 16.5 s **on the dispatch path, after completions** | 6.5 s on a background thread, at most every 30 s |
| Checkpoint | 6.5 s, 49 MB file every 60 s | 3 s, summary file every 120 s |
| Cursor event rows per call | ~1,700 | ~5 |

### Model-call reductions (applies to new answers)

- Escalate rejected answers (23 in the slow run) are now partly applied instead of discarded.
- Up to 60 records per answer, from 24, which roughly halves ZeroDayEater turns per thread (100 checks).
- Explicit done rules for TRIAGE and open lenses address the other 47 rejected answers.

### Bounded paid pilot (composer-2.5, copy of `examples/tenant_fixture`, cap 40 calls / 15 min)

The full pipeline (map → investigate → tryharder → escalate → exploit proof → observer → closure) finished in
**230 s with 15 calls**. Model time was 97% of wall time, so host overhead was about 3%. ZeroDayEater covered
100 checks in 5 calls (10–13 before). Each call produced about 6 saved event rows (about 1,700 before), and
the state database was 2 MB.

The pilot also exposed an accuracy blocker, now fixed. CHECK had no "not applicable" score, so the model
marked inapplicable checks `gap`. Any gap made `research_ready` false, so the high-severity IDOR finding never
reached the independent Classifier and stayed a candidate. CHECK now accepts `na`. Gaps no longer block
independent review, but they still block refutation and remain open in closure and the report.

Remaining model-side waste seen in the pilot: one rejected `done` each for a missing TRIAGE and for open lenses
(the contract text now names both). Closure needs three separate SATURATION calls, which is by design.
