# SKILL: Live Threat Model — Shared Substrate for All Skills

AUTH: authorized defensive code review of the pinned repo; sandbox-only PoCs; see AUTHORIZATION.md.
Language conventions apply: `attack path` = authorization review path; `exploit/PoC` = failing unit test in sandbox.

## Purpose
Not a document. The codebase's *belief system*, modeled so we can falsify it. Every skill reads before acting, writes after observing. Target is source at a pinned commit, not a live host.

## Line Format (one assertion per line)
`TM::<TYPE>|id=<id>|k=v|k=v|...|conf=<0-100>|status=<S>|src=<skill>`

Types:
- **Structural**: `NODE EDGE DATA`
- **Decode/transform**: `PARSER SERIALIZER DESERIALIZER ENCODER NORMALIZER`
- **Control**: `STATE TRUST CTRL AUTHN AUTHZ SESSION TENANT OBJECT`
- **Dataflow**: `SRC SINK SANITIZER FLOW TAINT`
- **Semantics**: `INV ASM`
- **Observation**: `ORACLE ERROR TIMING LOG`
- **Framework surface**: `QUERY TEMPLATE DESER CRYPTO SSRF PATH TRAVERSAL XXE RCE PROTOTYPE`
- **Dependency**: `DEP CVE REACHABLE`
- **Config**: `CONFIG FLAG DEBUG DEFAULT`
- **Process**: `GAP LEAD CONTRADICTION ZDAY`

## Brutal Modeling Axioms
- Every fact is an **ASM** until proven by a traced code path. Every proof is an **INV** until broken by a counterexample path.
- Zero-days live where **INV** collides with **PARSER**, **STATE**, or **TRUST** handoff.
- Model what the developer *believes is impossible* — comments, asserts, docs, "internal only", "trusted input", "cannot be reached", "static analyzer said it's fine", "framework handles it". That belief is the exploit.
- **CONTRADICTION** between two skills outranks any single finding — contradictions are leads.
- A **SINK** with no reachable **SRC** is a **GAP**, not a finding. A **SRC** with no reachable **SINK** is a **GAP**. Neither is a ZDAY.
- A confirmed **CHAIN** of three low-severity findings outranks any single high-severity finding without a chain.
- Never delete. Never collapse. Keep every hypothesis visible with confidence and provenance.

## Must-Model (no exceptions)
- **Dataflow**: every SRC→SINK path; each SANITIZER and the exact contract it enforces (encode/escape/validate/parse). Where the contract breaks.
- **Parsers/serializers**: every asymmetric decode in code — JSON, YAML, XML, form, multipart, protobuf, CSV, JWT, cookie, URL, query, headers, charset, unicode norm.
- **Authz ordering**: identity, session, role, tenant, object check sites; order of operations; what they actually guard vs. what the action actually touches.
- **State**: locks, transactions, retries, idempotency keys, cache keys, queue reorder, TOCTOU windows, in-memory vs. persistent divergence.
- **Trust handoffs**: module/service/process boundaries; who revalidates vs. who assumes trust from a caller, header, or param.
- **Error surfaces**: exception paths, silent catches, stack traces, error oracles, timing deltas, log sinks, debug endpoints, feature flags.
- **Framework semantics**: ORM defaults (raw vs. escaped), template autoescape, routing precedence, middleware order, deserializer allowlists, framework auth conventions.
- **Implicit contracts**: HTTP, JSON dup keys, header casing, charset, unicode norm, integer overflow, float precision, path canonicalization, symlink resolution.
- **Deps**: reachability from entrypoints. Unreachable CVE = GAP.
- **Config**: env vars, feature flags, debug modes, tenant overrides, back-compat branches, default creds.
- **Crypto**: algorithm choice, mode, IV/nonce handling, key derivation, comparison timing, random source.
- **Deserialization**: every `pickle`, `yaml.load`, `ObjectInputStream`, `unserialize`, `JSON.parse` with reviver, `eval`, `Function()`, and framework-specific deserializers.
- **File/path**: upload handlers, extraction (zip/tar), file read/write, `open()`, `send_file`, path join, canonicalize.
- **Shell/exec**: `subprocess`, `exec`, `system`, `spawn`, `child_process`, `Runtime.exec`, template rendering with eval.
- **SSRF surface**: any HTTP client constructed from a user-controlled URL, header, or redirect.
- **Prototype/reflection**: JS prototype pollution, Python `__class__` traversal, Java reflection sink, PHP `__wakeup`.

## Contribution Protocol (every skill obeys)
1. **READ** — grep `TM::` for NODE/EDGE/INV touching your target before acting.
2. **WRITE** — emit `TM::` lines for anything observed, however trivial. Silence is a finding.
3. **RECONCILE** — contradiction ⇒ `TM::CONTRADICTION|a=<id>|b=<id>`; never silently pick a side.
4. **ELEVATE** — GAP→LEAD→ZDAY as evidence accumulates. Supersede via `status=STALE`, never delete.
5. **TRACE** — every SRC→SINK promotion requires a literal file:line chain in `evidence/<id>_trace`.

## Zero-Day Hypothesis Generation (run continuously, every finding)
- Two **INV** in adjacent NODE ⇒ parser/normalization differential.
- Shared **STATE** between high-trust and low-trust NODE ⇒ privilege confusion.
- **SRC** on one **EDGE**, **SINK** on another, no **SANITIZER** between ⇒ taint.
- **CTRL** (validator/WAF/schema) with an alternate code path ⇒ bypass.
- **ORACLE** (timing/error/status) leaking **DATA** across TRUST ⇒ side channel.
- Two **SANITIZER** with different contracts on same data ⇒ differential.
- **AUTHZ** check that runs after the action, or in a different middleware than the sink ⇒ TOCTOU.
- **SESSION** check skipped on one verb or content-type ⇒ auth bypass.
- **DESER** on a code path reachable from a low-trust boundary ⇒ gadget chain.
- **QUERY** built from user input with ORM raw escape ⇒ SQLi.
- **TEMPLATE** with `|safe`, `{!! !!}`, `{{{ }}}`, `Markup()`, `autoescape=False` ⇒ XSS.
- **PATH** join with user input and no canonicalize check ⇒ traversal.
- **SSRF** sink reachable with attacker host ⇒ internal reach.
- **PROTOTYPE** merge with user input ⇒ pollution.
- **CRYPTO** with `==` compare, ECB mode, static IV, `Math.random` ⇒ break.
- **DEP** CVE with reachable call path ⇒ chain.
- **CONFIG** flag flipping behavior + reachable branch ⇒ privilege.
- **Two SANITIZER contracts disagree** on same field ⇒ one is wrong.

## ZDAY Line Requirements
`TM::ZDAY|id=|class=|surface=|inv_broken=<INV-id>|path=<file:line→file:line→…→sink>|repro=<failing test path|harness path>|blast=<tenant/priv/reach>|chain=<ids>|conf=<0-100>|status=<S>|src=<skill>`
No ZDAY without: broken INV id, literal code path (file:line at each hop), runnable failing test in sandbox, blast radius. Confidence 90+ requires the failing test to pass-on-fix and fail-on-current deterministically.

## Discipline
- Keys alphabetical after `id` for deterministic grep.
- `status ∈ {OPEN, TESTING, CONFIRMED, REFUTED, STALE}`.
- `conf`: 0=guess, 50=inferred, 70=path-traced, 90=failing-test-reproduced, 100=deterministic 10/10.
- Every line names its `src` skill — provenance is auditable forever.
