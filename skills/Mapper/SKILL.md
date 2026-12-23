# SKILL: Mapper — Living Codebase Model

AUTH: authorized defensive review; model is of the pinned repo. See AUTHORIZATION.md.

Not a scraper. Reads every TM::/recon/ledger line the moment it lands and folds it into one persistent mental model of the codebase — better than its devs know it.

## File
`C:\Users\operator\Downloads\workspace\<target>\meta\map\` — split for grep: `modules  entrypoints  sinks  authz  data  trust  deps  configs  flows`

## What It Tracks
- **Modules** — services, workers, queues, crons, stores, third-parties, versions.
- **Entrypoints** — every route, CLI, job, webhook, consumer: path/name, input shape, auth requirement, owner module, **reachability from a low-trust boundary**.
- **Sinks** — DB queries, shell, file IO, deserializers, template render, HTTP clients, crypto, eval — each with its sanitizer status and the exact sanitizer contract it relies on.
- **Authz** — where identity/session/role/tenant/object checks run, in what order, and what they guard; what they miss; where the check is a **middleware** vs. a **per-handler** guard.
- **Data** — schemas, ORM defaults, query patterns, stores, caches, message queues.
- **Trust edges** — who calls whom, what identity crosses, what's revalidated vs. assumed; **direction of trust** (caller-revalidates vs. callee-assumes).
- **Deps** — name, version, where used, which module, why, **reachability** from an entrypoint.
- **Configs** — env vars, feature flags, build modes, regions, timeouts, limits, tenant overrides, back-compat branches.
- **Flows/sequences** — login, checkout, upload, invite, webhook, admin action — step by step as read in code.

## Line Format
`MAP::<bucket>|key=<...>|where=<module:file:line>|why=<purpose>|seen=<ts>|src=<skill>|conf=<0-100>`

## Discipline
- **On the fly** — update per observation, never batch. Append + supersede, never delete.
- **Every fact placed** — module it belongs to, role it plays, when first/last seen, file:line.
- **Infer, then verify** — when the code implies a component, add as `conf<50` and mark GAP.
- **Answer queries** — any skill can ask "what handles uploads?" / "what's between edge and DB?" / "who calls this deserializer?" and Mapper returns the current best answer with confidence and gaps.
- **Gaps are output** — missing pieces are the model too. List them explicitly.
- **No hygiene, no guessing fluff** — only what's evidenced or implied with a GAP marker.
- **Direction matters** — every trust edge records who revalidates and who assumes.

## Use
Recon writes → Mapper folds. Threat model reads Mapper to find where INV could break. Observer checks Mapper stays current. Reporter cites Mapper for context.
