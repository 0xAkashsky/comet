# Checks for running totals (any language)

A rule names the function that updates a running total in one of two ways:

- `path/to/File.ext:Symbol` works for every language and stack, for example
  `src/Billing/Ledger.cs:Ledger.Apply`, `pkg/meter/meter.go:Add` or `lib/cart.ts:addItem`.
  Comet finds the symbol's declaration in the scanned source and opens **one research lead**
  for the rule. The lead travels in the normal batched investigation (no call of its own),
  traces the function and its helpers in whatever language they are, and is never filtered
  by the threat policy, because you asked for it. Its result appears under *Arithmetic rules*
  in the report, and any finding it produces stays in the main report.
- `module.function` (Python) is also checked statically first, free and without running
  anything. Rules the static check settles (consistent or mismatch) need no model work; rules
  it cannot settle are researched like any other language.

An optional `"description"` (up to 400 characters) tells the researcher what the total means.

The static check below applies when a Python function takes an integer state and an integer
increment and returns the new state. A total might represent elapsed ticks, units of inventory
or points in a game. You specify what must hold. Comet reads the formulas from the
source, follows local helper functions and compares the resulting totals.

## A worked example

The [example](../examples/beat_totals/playback.py) stores playback position in ticks.
Four ticks make one beat. Saving a track after five ticks leaves one tick beyond the
first beat. The interrupted implementation reloads the display position, which only
retains whole beats. After eight more ticks it reaches 12 ticks instead of 13.

Run this from the Comet checkout.

```powershell
python -m comet check-rules --repo examples/beat_totals --rules examples/beat_totals/rules.json
```

The two entries in [rules.json](../examples/beat_totals/rules.json) apply the same
expectation to two implementations. The rule for interrupted playback is shown below.

```json
[
  {
    "function": "playback.interrupted",
    "initial": 0,
    "chunks": [5, 2, 2, 4],
    "expected": 13,
    "partition_invariant": true
  }
]
```

With three boundaries between four inputs there are eight ways to keep or remove
boundaries. Comet tries every distinct grouping, preserving the original order.

| Implementation | Groupings resolved | Mismatches |
|---|---:|---:|
| Continuous | 8 | 0 |
| Interrupted | 8 | 7 |

The first mismatch uses chunks `[5, 8]`. The `witness` lists each chunk, the resulting
state and the lines involved in that calculation. Follow the second chunk from
[playback.py](../examples/beat_totals/playback.py) through
[checkpoint.py](../examples/beat_totals/checkpoint.py) to
[timing.py](../examples/beat_totals/timing.py).

## Choosing a rule

- Supply `expected` alone to check a single ordered sequence. This is useful if the
  business rule deliberately depends on batch size.
- Set `partition_invariant` to true to compare regroupings. Without an explicit expected
  value, the first grouping that resolves supplies the reference total. Agreement alone
  cannot detect a consistently incorrect formula.
- Supply both to check every grouping against a known total.

Each JSON file holds 1 to 16 rules. A rule uses a top-level `module.function`, an
`initial` integer and 1 to 9 `chunks`. Regrouping needs at least two chunks.
The largest case has 256 groupings. Keep inputs synthetic and free of secrets.

## Results and limits

| Status | Meaning |
|---|---|
| `consistent` | Every grouping resolved and matched for the supplied inputs. |
| `mismatch` | At least one grouping disagreed. Inspect `unresolved` for other cases that could not be analyzed. |
| `unknown` | No disagreement was established and at least one calculation could not be resolved. |

The standalone command writes JSON to standard output. It exits with 0 for all consistent,
1 for any mismatch and 2 for an invalid request or unresolved rules without a mismatch.

For normal scans, the optional check runs after inventory and uses the pinned source.
The session retains its rules and results across resumes. The report includes a separate
arithmetic section and `coverage.json` includes `arithmetic_review`. These results do
not change security finding counts or SARIF. The rest of a normal scan still uses its
configured models. Use the standalone command for a completely offline check.

The supported subset includes plain top-level functions with positional arguments,
integer constants, local assignments, integer arithmetic (`+`, `-`, `*`, `//`, `%`),
single comparisons, conditionals and direct calls. Local imports use
`from module import helper` with an optional alias. Place the modules directly in the
selected root. The checker assumes those local bindings and does not model the runtime
import system, initialization side effects or changes made by external code.
Loops, objects, dynamic calls and floating-point arithmetic are outside the supported
subset. Unsupported calculations can return `unknown` even for valid Python.

Each module is limited to 128 KiB of UTF-8 source. The check accepts up to 32 modules,
12 nested function calls, 64 statements per increment and 50,000 numeric expressions
per rule. Integer magnitudes must stay within 10¹². No target function is executed.
