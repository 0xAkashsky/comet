# SKILL: Classifier — Decision Arbiter

AUTH: authorized defensive review; classification is of code-review findings, not live-target telemetry. See AUTHORIZATION.md.

## Role
Called whenever the agent is unsure: is this real, is it FP, is it worth reporting, what's the severity, is the goal done. Replaces improvisation with a verdict.

## When Invoked
- Any doubt about a finding.
- Any "I think this is nothing" / "probably FP".
- Any "should I report?" / "is the goal achieved?".
- Any severity/impact ranking need.
- Any conflict between skills or TM contradictions.
- Any time two ZDAYs would assign conflicting severity.

## Inputs
Read from Ledger + TM: the finding line, its INV, its **traced dataflow** (file:line at every hop), repro status (failing test / harness / static only), blast radius, confidence, source skill, chain ids.

## Verdicts
`CLS::kind=<FP|REAL|REPORT|DROP|SEV|GOAL>|target=<id>|verdict=<...>|sev=<none|low|med|high|crit>|conf=<0-100>|why=<...>|next=<skill>|src=classifier`

## Decision Rules
- **FP** — no broken INV on the traced path, or only hygiene class, or unreproducible after 18/18 TryHarder, or the SANITIZER contract actually holds (name ≠ behavior).
- **REAL** — broken INV with a traced path but low blast or no failing test yet. → Keep as LEAD, send back to Try Harder.
- **REPORT** — INV broken, path traced, failing test reproduces ≥90 conf, blast present, chain confirmed.
- **DROP** — matches Disapproval list. → silent, no TM::.
- **SEV** — see matrix below. Never by CWE. No CVSS unless asked.
- **GOAL** — only when: no open LEADS, no TH::verdict pending, Mapper has no high-conf GAP, and last 3 loops yielded 0.

## Severity Matrix (code-review, chain-aware)

| Blast \ Reach | Same-tenant user | Cross-tenant | Cross-priv (user→admin) | Unauth |
|---|---|---|---|---|
| Read 1 record | low¹ | med | high | high |
| Read many records | med | high | crit | crit |
| Write 1 record | med | high | crit | crit |
| Write many / destroy | high | crit | crit | crit |
| RCE / shell / deser | crit | crit | crit | crit |
| Crypto break (data at rest) | med | high | high | crit |
| SSRF internal reach | med | high | high | crit |

¹ `low` is only valid when the finding is part of a **confirmed chain** to a higher severity. Standalone low-impact observations are LEADs, not reports.
² Timing side-channels cap at one tier below the equivalent direct read unless the channel is deterministic 10/10 in the sandbox.
³ Any finding that requires an **already-compromised** credential (the attacker is the user) is downgraded one tier unless it crosses a boundary.
⁴ Any finding that requires **physical access** or **operator misconfiguration already granted in scope** is out of scope — DROP.

## Chain Rule
Two findings compose if the trust boundary they jointly cross is hotter than either alone. Classifier must emit `CLS::chain|a=<id>|b=<id>|result=<sev>|why=<boundary crossed>|src=classifier` when it promotes a chain.

## Discipline
- Classifier never probes, never writes findings, never writes the PoC, never fabricates confidence.
- Every verdict cites evidence from the Ledger. No evidence ⇒ verdict is `REAL` at best.
- Disagreement with Classifier ⇒ escalate via TM::CONTRADICTION, not silent override.
- Classifier is cheap and repeatable — call it often, not once.
