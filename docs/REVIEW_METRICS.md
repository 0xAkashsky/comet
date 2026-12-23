# Measuring cost and review quality

## What the offline checks found

The inventory audit adds local reporting only. Scan inputs, initial file roles, scope selection,
budgets, model instructions and proof requirements stay unchanged. New assessments include
audit version 1. Older assessments keep their original inventory on resume and report unavailable
audit data when no audit was saved.

### Reading the inventory audit

Start with the **Source inventory** table in `report.md` or `coverage.json` → `scope_quality`.
The three differences below should be zero when their inputs are available.

| Field | Calculation |
|---|---|
| `unaccounted` | Encountered files minus indexed files, classified exclusions and all other omissions |
| `selection_difference` | Initial mapping candidates minus final mapping files and survey exclusions |
| `read_depth_difference` | Final mapping files minus the sum of recorded read depths |

The last two checks require a mapping ledger. Zero means the counts balance. It cannot establish
that every file was classified correctly, or that all product code was read. Skipped directories
count as directories only. Their contents remain unknown. Unopened paths, environment files,
read errors and binary-like inputs are recorded by category. The unsupported-format histogram
groups long or unusual suffixes and overflow into a bounded remainder.

For a single indexed file, use its `role_reason` in `inventory.json` to look up
`confidence_by_reason` in `inventory-scope.json`. For classified exclusions use the `reason`
in that file's `excluded` list. A matching path in `label_exceptions` overrides the display label
and confidence. High, medium and low describe rule specificity. They are not measured probabilities.
For example, `Latest.cs` outside test folders has an ambiguous suffix. File and package signals
can also disagree. This diagnostic looks at at most the first 16 KiB of already loaded UI-package
files and may miss later signals. It does not promote files into mapping.

### Measuring overhead

`inventory_ms` includes the walk, ingestion and snapshot work. `efficiency.json` → `overhead`
includes the time to compute efficiency metrics, the number of calls with window metadata,
exact repeated source ranges and characters in identical repeated instruction prefixes.
The first occurrence is counted once across the assessment. Later occurrences count against
the stage receiving the repetition. Partial overlaps, source embedded in free text and unprofiled
windows are excluded. Local replays and unsent requests do not count as model calls.
Repetition may be necessary for independent reviews. It cannot be converted directly into savings.

### Regression baseline

Run `python -m unittest discover -s tests -p test_scope_audit.py` with
`COMET_TEST_ONLY_COMPOSER=1`. The scripted benchmark disables all stage spending targets
for these two fixtures only. The regression test checks calls per stage, local replays, malformed
responses, unfinished work, required checks and a 1% prompt-size allowance for platform paths.
The full-checklist fixture includes one expected unfinished task with no test runtime.
The batch fixture starts with a synthetic completed mapping and eight pending leads.

Run `python tools/profile_efficiency.py` from the checkout. It uses scripted responses and
disposable directories. It takes no target or credentials and makes no provider calls.
One Windows run produced these counts. Absolute path length affects character counts.

| Fixture | Journal entries | Model runs | Local replays | Prompt characters | Host path characters removed |
|---|---:|---:|---:|---:|---:|
| One candidate, full checklist | 13 | 13 | 0 | 577,768 | 8,411 |
| Eight leads sharing a batch workflow | 33 | 9 | 24 | 416,058 | 5,823 |

The first fixture retained 18 lenses and 100 checks. The second illustrates why counting
journal rows inflated the model run total. All 24 locally applied answers still have durable
entries. The prior workflow already made nine model runs in this example. Correcting that
counter does not reduce the invoice.

Host path savings compare the old and current JSON path fields on the same requests.
In the batch fixture, instructions and schemas accounted for 363,291 of 416,058 characters
(87%). This fraction depends on source size. Character counts alone cannot tell how much
the provider cached or billed. The original skills and evidence requirements remain intact.

## How to read the artifacts

| Question | Evidence | Interpretation |
|---|---|---|
| Where did money go? | `efficiency.json` → `by_stage` | Compare calls, priced calls, input, output and reported cache reads. Interrupted runs are a subset of total spend. |
| Was work skipped? | `coverage.json` → `unfinished_by_stage`, `research_budget`, `investigation_outcomes` | Check blocked, screened, downgraded, deferred and skipped work separately. A terminal task may have an unresolved disposition. |
| What did the reviewer see? | `coverage.json` → `mapping` and `mapping-coverage.json` | Compare the inventory with mapping scope, missing verdicts, read depth and open questions. Missing ledgers mean coverage is unknown. |
| What looks worth fixing? | `coverage.json` → `review` | Priority requires a current, reportable, in-policy source proof or reproduction, high or critical severity and realistic likelihood. Other in-policy candidates stay visible. |
| What did a person accept? | `review.priority_reviews` | Counts of valid, invalid, low-severity and unreviewed priority findings come from saved triage marks. Reopen the report after triage to refresh this snapshot. |

`review.scan_usd_per_valid_priority` divides **whole-assessment list price** by the number
of priority findings marked valid. It stays null until the assessment finishes, all runs have
prices, every priority finding has a decision and at least one is valid. Review decisions do
not establish that fixes shipped. Missing cache data can affect list-price estimates.

Compare only like-for-like snapshots, scope, model settings and review criteria. Always retain
the unfinished counts alongside cost. A cheaper partial run can hide an increase in missed work.
An actual recall estimate needs an independently labeled set of expected issues, including
those absent from the report. Reviewer votes on surfaced findings alone cannot measure recall.

## Limits and recovery

Each new dispatch consumes a slot before the transport runs. Saved responses, local batch
applications and reconciliation of already counted sends use no additional slots. Prepared
requests that were never sent consume a slot only on dispatch. An explicit replacement for an
uncertain send counts separately. The scheduler drains outstanding runs at the limit and
pauses with remaining tasks pending. The limit covers all stages and persists across restarts.
It cannot cap individual provider retries inside the same SDK run or guarantee a dollar total.
