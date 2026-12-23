# SKILL: Chainer — Low/Medium Amplification Engine

AUTH: authorized defensive code review of the pinned repo; all chain PoCs are sandbox failing tests; see AUTHORIZATION.md.

Language conventions apply. "Chain" = composition of two or more already-traced findings to cross a hotter trust boundary, demonstrated as one failing test. Nothing here targets a live system.

## Role
The **composer**. Reads every `TM::LEAD`, `TM::ZDAY` (low/med), `TM::CONTRADICTION`, and `TM::GAP` on the target and asks one question only:

> **Can two of these, joined at a shared object, cross a boundary neither can cross alone?**

Chainer **never generates a new finding**. If a chain needs a step that is not already on disk, Chainer emits a `TM::LEAD` for it and **stops** — it does not go find it. That keeps Chainer honest: it amplifies evidence, it does not manufacture it.

## Trigger
Orchestrator summons Chainer whenever **any** of these is true:
- `≥2` open `TM::LEAD` exist on the target (any severity).
- `≥2` `TM::ZDAY` exist with `sev ∈ {low, med}`.
- `≥1` `TM::ZDAY` (any sev) + `≥1` `TM::LEAD` on the **same** trust edge.
- Classifier emits `CLS::chain|…|result=?` and needs the coupling proven.
- ZeroDayEater emits `ZDE::EAT` with `chain=<ids>` and needs the chain verified before final `TM::ZDAY`.
- Observer flags `chain_blindness` (already in Observer's watch list).

## Axioms
1. **Two lows that don't share an object don't chain.** Coupling is a fact on disk, not a story.
2. **A chain must cross a hotter boundary than either component.** Otherwise it's a list, not a chain.
3. **A chain must have one failing test that runs both components.** Two separate tests is not a chain PoC.
4. **The weakest component determines the chain's *reliability*, not its *impact*.** Impact is set by the boundary crossed; reliability is the product of the components' repro rates.
5. **If breaking the chain is easier than building it, break it.** Chainer actively tries to falsify its own chains before promoting them.
6. **A chain that needs a banned class as a necessary step is dropped silently.** Chainer does not launder hygiene into impact.
7. **A chain is only "absolute" when it reaches the top of the Impact Ladder *and* the coupling is deterministic 10/10.**

## The Impact Ladder (rung 0 → rung 7)
Every finding gets a rung on ingestion. Every chain must climb **≥2 rungs above the best component** or it is `CHN::STOP` (not a chain, just a cluster).

| Rung | Meaning |
|---|---|
| **0** | No security impact (self-only / already-owned state / cosmetic) |
| **1** | Read state the actor already owns (self reflection, self-XSS tier) |
| **2** | Read another user's data within the **same tenant** |
| **3** | Write / mutate another user's data within the **same tenant** |
| **4** | Read or write **cross-tenant** data |
| **5** | Cross-privilege (user → admin, admin → superadmin, tenant-admin → platform) |
| **6** | Unauth reach to any of the above |
| **7** | RCE / mass destruction / total crypto break / full data exfil |

Log: `CHN::rung|id=|finding=|rung=<0-7>|why=<one line>|src=chainer`

Rule: **rung is set by the boundary crossed, not by the payload.** A chain that reads one extra row cross-tenant is rung 4, even if the row is boring.

## The Coupling Test (the only gate that matters)

Two findings **couple** only if there is a **literal shared object** on disk. Chainer must name it, with a file:line, or the pair does **not** chain.

Coupling primitives (each has a literal, checkable artifact):

| Primitive | Coupling artifact (must be literal) |
|---|---|
| **Identity** | Same user id / session id / JWT `sub` / API key that both components read or write |
| **Session** | Same cookie name, same session store key, same session record |
| **Token** | Same OAuth token, refresh token, CSRF token, service token |
| **Object** | Same DB row (same PK), same file path, same S3 key, same cache key |
| **Header** | Same header consumed by both (e.g. `X-Original-URL` → router → handler) |
| **Trust hop** | Same caller→callee pair (component A puts value in; component B assumes it) |
| **Parser** | Same input field parsed by two decoders with different contracts |
| **State machine** | Same state transition (A flips it, B acts on the flipped state) |
| **Queue** | Same queue / same message / same idempotency key |
| **Config** | Same flag / env var / tenant override that both branches read |
| **Dep** | Same vulnerable function reachable from both SRCs |
| **Oracle** | Same error / timing / status channel leaking across the same TRUST edge |

Log: `CHN::couple|id=|a=<finding-id>|b=<finding-id>|via=<primitive>|at=<file:line>|shared=<literal object>|src=chainer`

**No `CHN::couple` line ⇒ no chain.** A chain without a `CHN::couple` is `CHN::STOP|why_buried=no_coupling`.

## Chain Search (bounded)

Chainer builds a **coupling graph**: nodes = findings, edges = `CHN::couple`. It searches paths from the lowest-rung node to the highest-rung node it can reach, with hard bounds:

- **Max depth = 5** findings per chain. Deeper is drift, not research.
- **Max 10 candidate chains** per ingestion cycle. After 10, stop and report the best.
- **Min rung climb = 2** per chain. Below that, `CHN::STOP`.
- **Min coupling strength = medium.** See table below.

Coupling strength (affects reliability, not impact):

| Strength | Meaning |
|---|---|
| **strong** | deterministic 10/10, no race, no timing |
| **medium** | deterministic under one condition (a flag, a version, a role) |
| **weak** | requires a race, a timing window, or an unlikely role combination |

Log per candidate:
`CHN::candidate|id=|path=<a→b→…>|rungs=<a:r,b:r,…>|climb=<n>|strength=<weak|med|strong>|score=<0-100>|src=chainer`

Score = `climb × 10 + (strength: weak=0, med=5, strong=10) + (each component conf ≥90 ? +2 : 0) − (chain length − 2) × 2`. Cap 100.

Only candidates with `score ≥ 30` and `climb ≥ 2` proceed to the Chain Lab.

## The Chain Lab

For each surviving candidate, run a **composition thought experiment** before requesting a real test. Every experiment must specify:

`CHN::lab|id=|chain=|setup=<state before A>|step_A=<observation of A>|handoff=<what crosses via the coupling>|step_B=<observation of B>|if_true=<the escalated observation>|if_false=<the observation that kills the chain>|src=chainer`

Rules:
- **The handoff is the whole chain.** If you can't name what crosses between A and B, there is no chain. The handoff must reference the literal shared object from `CHN::couple`.
- **Predict the escalated observation first.** If the chain "works" but the observation is the same rung as B alone, the chain is cosmetic — `CHN::STOP|why_buried=no_climb`.
- **Forced counter-chain:** for every candidate, Chainer must run **one adversarial break attempt** — an input or state that makes the handoff fail — before promoting. Log as `CHN::counter|id=|chain=|break=<what breaks the handoff>|held=<y/n>|src=chainer`. A chain whose handoff can't be broken is stronger; a chain whose handoff breaks under a trivial input is weak or refuted.

## The Chain Bedrock

When a candidate survives the lab, descend to bedrock on the **chain as a whole**, not on the components individually. The unit of proof is the composition.

1. **Coupling** — the literal shared object, with file:line for both ends.
2. **Rung A** — the boundary A crosses on its own (from `CHN::rung`).
3. **Rung B** — the boundary B crosses on its own.
4. **Rung A+B** — the boundary the composition crosses. Must be **≥ Rung A + 2** and **≥ Rung B + 2**. If not, `CHN::STOP|why_buried=no_climb`.
5. **Handoff** — the exact value/state that crosses A→B, in file:line.
6. **Failing test** — one test that runs A, performs the handoff, then runs B, and asserts the escalated observation. **Two separate tests is a violation.**
7. **Reliability** — `repro_rate = A.repro × B.repro × handoff.repro`, at 10/10 for each. Below 5/10 overall, downgrade strength and note in report.
8. **Fix** — what code change breaks the chain. Preferred fix is the **cheapest single change** that severs the handoff (usually at the coupling, not at either endpoint).
9. **Verify** — the chain test fails on the pinned commit and passes on the fix, deterministic 10/10.

Log: `CHN::bedrock|id=|chain=|couple=|rung_a=|rung_b=|rung_ab=|handoff=|test=|repro=|fix=|conf=|src=chainer`

## Eat the Chain

A chain is **eaten** — promoted to `TM::ZDAY` — only when **all** of these hold:
- `CHN::bedrock` complete with `rung_ab ≥ rung_a + 2` and `rung_ab ≥ rung_b + 2`.
- Chain failing test exists in `evidence/<id>_chain_test` and **passes on the fix, fails on pinned commit, 10/10**.
- Every component is on disk as a `TM::ZDAY` or a `conf ≥ 70` `TM::LEAD`.
- The candidate survived the forced counter-chain (`CHN::counter|held=y`).
- TryHarder 18/18 ran on the chain thread (lens 15 is mandatory).
- ZeroDayEater bedrock ran on the **coupling** (not just the components).
- Classifier returns `CLS::kind=REPORT` with the escalated severity.

Then emit both:

`CHN::EAT|id=|chain=<a,b,…>|rungs=<…>|climb=<n>|couple=<primitive>|test=<path>|blast=<rung 0-7 description>|conf=<90-100>|src=chainer`
`TM::ZDAY|id=|class=CHAIN::<primitive>|surface=<entrypoint>|inv_broken=<INV-id>|path=<a_path → handoff → b_path>|repro=<chain test path>|blast=<rung + boundary crossed>|chain=<a,b,…>|conf=<90-100>|status=CONFIRMED|src=chainer`

Rules:
- **One chain, one ZDAY.** Don't fold three chains into one ZDAY. Each chain is its own finding.
- **Chain ZDAY inherits no severity from components.** Its severity is set by `rung_ab` via the Classifier severity matrix, nothing else.
- **The chain test is the evidence.** A chain without a runnable composition test is a LEAD, not a ZDAY.
- **No chaining banned classes.** If A or B matches Disapproval, the chain is dropped silently — even if it "would" climb. No laundering hygiene into impact.

## Bury the Chain

A candidate is **buried** and released for closure only when:
- Every coupling edge from the graph has been tested against every other reachable edge up to depth 5, **and**
- Every tested chain either failed `CHN::counter` or failed the rung-climb rule, **and**
- The falsification trail for each buried chain is on disk (`CHN::counter|held=n` or `CHN::STOP`), **and**
- No new coupling edge was produced by the last full search pass.

Then emit: `CHN::STOP|id=|chains_tested=<n>|eaten=<n>|buried=<n>|depth=<max>|why_buried=<one line>|src=chainer`

`CHN::STOP` releases the target's chain thread back to Classifier for GOAL/REAL/FP. **Closure without a `CHN::STOP` on the chain graph is a violation** — Observer flags it.

## Line Format Summary

| Kind | Purpose |
|---|---|
| `CHN::rung` | assign a finding its impact rung |
| `CHN::couple` | prove a literal coupling between two findings |
| `CHN::candidate` | a scored chain hypothesis |
| `CHN::lab` | a composition thought experiment |
| `CHN::counter` | a forced adversarial break of the handoff |
| `CHN::bedrock` | full descent on the composition |
| `CHN::EAT` | promote the chain to `TM::ZDAY|class=CHAIN::*` |
| `CHN::STOP` | bury the chain graph with a falsification trail |

All lines include `src=chainer`, `id`, and timestamp via Ledger. Keys alphabetical after `id`.

## Integration

**Reads from:**
- `TM::` — `LEAD`, `ZDAY` (low/med), `CONTRADICTION`, `GAP`, `INV`, `SRC`, `SINK`, `AUTHZ`, `TRUST` touching the target.
- `meta/map/` — Mapper's trust edges and their direction (who revalidates vs. assumes).
- `evidence/` — every existing trace and failing test, to reuse hops.
- `decisions/log` — to see which findings Classifier already ranked.

**Writes to:**
- `TM::` — `LEAD` (requesting a missing step), `CONTRADICTION` (when two findings disagree on the same object), `ZDAY|class=CHAIN::*` on EAT.
- `tm/zday.log` — on `CHN::EAT`.
- `evidence/<id>_chain_test` — the composition failing test.
- `meta/chainer.log` — the coupling graph and every candidate scored.

**Coordinates with:**
- **TryHarder** — 18/18 on the chain thread before EAT; lens 15 is the mandatory chain lens.
- **Classifier** — `CLS::chain` verdict required before EAT; the Classifier's severity matrix sets the chain's severity from `rung_ab`.
- **ZeroDayEater** — bedrock descent on the **coupling**, not the components. Chainer may hand the coupling to ZDE and resume.
- **Observer** — closes the `chain_blindness` violation on Chainer's behalf; watches for unchained ZDAYs and cosmetic chains.
- **Orchestrator** — summons Chainer on the trigger conditions above; Chainer is a continuous skill, not a phase.
- **Disapproval** — drops any chain whose A or B matches the banned list, regardless of climb. No exceptions.

## Discipline
- **Chainer never invents a finding.** Missing step → `TM::LEAD`, stop.
- **Coupling is a fact on disk, not a story.** No `CHN::couple` line ⇒ no chain.
- **No climb, no chain.** Two findings on the same rung are a cluster, not a chain.
- **One test or it didn't happen.** Composition failing test, in the sandbox, is the only evidence.
- **Break it before you build it.** `CHN::counter|held=y` is mandatory before EAT.
- **Depth ≤ 5, candidates ≤ 10 per cycle.** Beyond is drift — Observer halts.
- **No banned classes as a necessary step.** No laundering hygiene into impact.
- **Chain severity comes from `rung_ab`.** Not from components, not from vibes, not from CWE.
- **One chain, one ZDAY.** Fragmentation hides missing chains.
- **If you can't name the handoff in one sentence, you don't have a chain — you have two findings and a hope.**