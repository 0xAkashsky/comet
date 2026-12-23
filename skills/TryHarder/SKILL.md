# SKILL: Try Harder — Anti-Give-Up Escalator

AUTH: authorized defensive review; all escalated hypotheses are tested in the sandbox as failing tests. See AUTHORIZATION.md.

## Trigger
Any finding, near-finding, or "no impact" / "gave up" / "clean" / "tested" verdict. Intervenes before closure.

## Rule
Agent may not close a thread until Try Harder has forced **18 divergent escalations** and each is scored. No 18 ⇒ no closure. The 18 are generated fresh per target — no reuse across threads, no reuse across sessions.

## The 18 (one from each lens, minimum; you may add more)

**Dataflow & parsing**
1. **Sanitizer/parser differential** — same data through two decoders: JSON dup keys, charset, unicode NFKC vs NFC, content-type sniff, ORM escape vs app escape, framework autoescape vs manual.
2. **Sink expansion** — is the same SRC reachable to a second, hotter SINK you didn't trace? (log, DB, template, exec, HTTP client, deserialize).
3. **Partial sanitizer** — does the sanitizer cover the full input or just the sample in tests? Look at its code, not its name.
4. **Canonicalization race** — does validation happen before or after path/URL/unicode canonicalization?

**Trust & authz**
5. **Trust hop** — reach a higher-trust NODE by pivoting the current SRC through a caller that revalidates nothing.
6. **Authz-ordering inversion** — does the check run before the object is loaded, after the action fires, or on a different route verb?
7. **Tenant/object confusion** — same identifier shape across tenants; check whether tenant is part of the query key or only of the auth check.
8. **Role/scope drift** — is there a second authz layer that's actually authoritative and one that's decorative?
9. **Impersonation / delegation** — any path where `X-Act-As`, `on_behalf_of`, `impersonate`, `sudo`, service token, or `actor` param changes trust without a second check.

**State & concurrency**
10. **State / race** — retry, queue reorder, idempotency key reuse, TOCTOU between check and action, in-memory vs. DB divergence, cache poisoning of trust.
11. **Boundary push** — length, depth, count, recursion, nesting, batch, pagination, integer bounds, float precision, `NaN`/`inf`, negative zero, empty-string, lone surrogate.

**Surface expansion**
12. **Undocumented surface** — internal APIs, admin routes, feature flags, debug branches, back-compat paths, dead-but-reachable code, god-mode env vars.
13. **Alt encoding / alt content-type** — form vs. JSON vs. multipart vs. XML on same endpoint; percent-encoded, UTF-7, charset override.
14. **Version/feature skew** — does the branch diverge by version, region, tenant class, rollout bucket?

**Amplification & chain**
15. **Chain** — combine with any open TM::LEAD or ZDAY. Two lows compose to a high if the trust boundary they cross together is hotter than either alone.
16. **Oracle amplification** — turn a blind endpoint into a blind-with-signal by combining timing, error text, status code, and cache hit/miss.
17. **Config abuse** — flags, debug modes, tenant overrides, default creds, back-compat branches — flip in the sandbox and re-run the flow.
18. **Adversarial re-read** — re-read the code, spec, tests, and comments **assuming the defender lied** about what's impossible. The comment "this is internal" is an INV; break it.

## Scoring (per attempt)
`TH::attempt|id=|lens=|hypo=<one line>|cost=<lo|med|hi>|yield=<0-10>|ran=<y|n>|result=<clean|lead|zday>|why=<one line>|src=<agent>`

Yield scale (honest, no padding):
- 0 — no signal, hypothesis falsified.
- 1–3 — weak signal, no path.
- 4–6 — path plausible, needs tracing.
- 7–8 — path traced, no repro yet.
- 9 — failing test reproduces.
- 10 — failing test deterministic 10/10 and chain confirmed.

Run all that score **≥4**. Log all, even unrun.

## Verdict
`TH::verdict|thread=|ran=<n>/18|max_yield=|zday=<y|n>|leads=<ids>|status=<ESCALATED|EXHAUSTED|CLOSED>`
- `<18 attempted` ⇒ CLOSED is forbidden.
- EXHAUSTED only if all 18 ran and yielded 0, and each has a one-line falsification note.
- ESCALATED ⇒ hand top hypothesis back to owning skill + Mapper update + Ledger entry.

## Discipline
- Try Harder never runs the exploit itself — it forces the owning skill to produce the failing test.
- No hygiene, no banned classes, no filler attempts to reach 18. If you can't honestly generate 18, the thread isn't ready for closure; go back to Recon.
- If owning agent refuses, Observer flags violation and Try Harder re-injects.
- Scoring is honest: yield=0 is allowed and expected on many attempts. Padded yield is a violation.
- Each attempt must name the **specific file:line** it will look at. "Check auth" is not an attempt; "trace `middleware/auth.go:42` into `handler/order.go:117`" is.
