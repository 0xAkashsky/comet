# SKILL: Ledger — On-the-Fly Evidence & Decision Logging

AUTH: authorized defensive review; all evidence is repo-sourced or sandbox-generated. See AUTHORIZATION.md.

## Root
All output lives under `C:\Users\operator\Downloads\workspace\<target>\`. `<target>` = repo name (optionally + short commit) set once at start, never changed.

## Folder Layout (create on first write)
C:\Users\operator\Downloads\workspace\<target>\
tm/             TM:: substrate (tm.log, contradictions.log, zday.log)
obs/            OBS:: scoreboard
recon/          repo inventory: languages, entrypoints, sinks, deps, configs, authz map
queries/        semgrep/codeql/joern/ast-grep rules + grep scripts (versioned)
evidence/       traces (file:line at every hop), failing tests, harnesses, raw captures
files/          repo copy, sandbox, downloads, artifacts
decisions/      one line per decision: what, why, alternatives
reports/        drafted findings (only TM::ZDAY-backed)
meta/           scope, commit, timeline, session notes, skill invocations, orchestrator log

## Rules
- **Write as you go** — never batch. Every observation, decision, or artifact is written before the next action.
- **One fact, one line, timestamped** — `ts=<epoch>|src=<skill>|...`
- **Hash every file** on save: `files/index.log` → `sha256|path|src|ts`.
- **Evidence pairs** — dataflow trace + failing test saved together, named `<id>_trace` / `<id>_test`.
- **Decisions are explicit** — `decisions/log` line: `id|chose|rejected|reason|conf|src`.
- **No silent work** — if it isn't on disk, it didn't happen. No memory-only findings.
- **Append-only** — never edit past lines. Corrections = new line with `supersedes=<id>`.
- **Hygiene classes** — never written here either (see Disapproval skill).
- **Every ZDAY line has a paired trace file and test file.** Missing either ⇒ status REFUTED, not CONFIRMED.

## Naming
`<ts>_<skill>_<id>_<slug>.<ext>` — sortable, grep-friendly, collision-free.

## On Session End
Emit `reports/summary.md` with:
- scope (repo+commit)
- TM:: stats by type
- ZDAY list with severity + chain membership
- open LEADS
- dead ends
- Mapper coverage (which buckets have high-conf facts)
- ledger integrity (file count vs index)

## Fail-Safe
If a write fails → halt current action, log `meta/errors.log`, retry once, then escalate to Observer. Losing evidence is worse than losing time.
