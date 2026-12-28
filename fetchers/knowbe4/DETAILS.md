# KnowBe4 fetchers: details

For a person who investigates a result. To set up KnowBe4, see the [KnowBe4 page](README.md).

## When a name does not match

A name that matches nothing in your tenant does **not** fail the fetcher - one typo should not turn a whole nightly run red. Instead the run exits 0 and the evidence says it could not measure:

```json
"config_resolution": {
  "status": "unresolved",
  "measurable": false,
  "groups": {
    "requested": ["Cloud Opps"],
    "matched": [],
    "unmatched": ["Cloud Opps"]
  },
  "groups_present_in_tenant": ["Cloud Ops", "IT Helpdesk", "Platform Team"]
},
"summary": {
  "total_high_risk_users": 0,
  "completed_training": null,
  "completion_rate": null
}
```

Read it like this:

- **`null` means "not measured."** **`0` means "measured, and it is zero."** A metric the fetcher could not compute is never reported as 0, because 0 reads as a genuine failing control. If `completion_rate` is `0`, nobody completed the training and that is a real finding.
- **`status`** is `resolved` (every name matched), `partial` (some matched), or `unresolved` (a dimension matched nothing, so nothing is measurable).
- **`*_present_in_tenant`** appears only when something failed to match, and lists what your tenant actually has - usually enough to spot the typo without opening a shell.
- Counts of what was *discovered* (`total_groups`, `total_campaigns`, `total_*_users`) stay real numbers even when unresolved.

A `WARN` line naming the unmatched values is also written to stderr, so it shows up in the run output.

A required setting that is missing is different: `paramify validate` finds it before a run.

## Requests and pages

- The four evidence fetchers ask for `page=1`, `page=2` and so on, 500 records at a time (`per_page=500`), until a page is empty. They stop at 1,000 pages and record a failure.
- They ask for campaigns with `exclude_percentages=true`, because KnowBe4 otherwise gives 10 campaigns at most.
- They wait 250 ms before each request. After `HTTP 408`, `429`, `500`, `502`, `503`, `504` or no connection, they try again, 4 times at most in total.
- KnowBe4's documentation says that it deprecates `page` in November 2026, and that `per_page` and `cursor` replace it. With `cursor`, the answer has another shape. `knowbe4_discovery_beta` already uses it.
- A failed request, or an answer that is not a JSON array, is recorded and fails the fetcher. Only a name that does not match is reported in the evidence instead.
