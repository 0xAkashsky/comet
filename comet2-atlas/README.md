# Comet Atlas

A one-page, interactive map of how Comet is built and how a scan flows. It is rewritten from the source tree
(`comet/*.py`, `docs/*.md`) at **comet 0.5.0, contract comet-skills-7**.

## Open it

Double-click `index.html`. It is plain HTML, CSS and JavaScript, uses no network and calls no model.

## What is in it

| Tab | Shows |
|---|---|
| **Architecture** | 20 components in five lanes: operator, control plane, contract layer, transport, outside the process |
| **Workflow** | The 16 stages, from inventory to report, with the depth router and the feedback loops |
| **Data model** | The SQLite tables, the action journal states and every artifact a scan writes |
| **Limits** | Every packet size, ceiling, retry bound and sandbox limit |

Click a node for its summary, inputs, outputs, **host gates** (what Python enforces) and limits.
Node colour tells you who is in charge: blue is host-only code, purple is *model proposes, host checks*,
amber is model-led work, green is storage.

## Controls

| Action | Input |
|---|---|
| Pan | drag the background, or scroll, or arrow keys |
| Zoom | Ctrl/Cmd + scroll, `+` / `-`, buttons |
| Fit to window | `0` or **Fit** |
| Filter nodes | `/` then type; the legend buttons hide a kind |
| Clear selection | `Esc` |
| Save the diagram | **SVG** |

## Keeping it true

All content lives in `data.js`. When a constant in the code changes (for example `ACTION_LIMITS` in
`comet/skills.py`), edit the matching entry there. The deeper explanation of every stage is in
[`../comet2-guide/`](../comet2-guide/index.html).
