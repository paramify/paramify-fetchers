# qualys_was_findings

The Qualys Web Application Scanning (WAS) findings in the API user's scope, open vulnerabilities by default, read
with the Search Findings API and written as one JSON in that API's own
`ServiceResponse` shape. It feeds a Paramify VULNERABILITY assessment whose file
intake preset reads `ServiceResponse.data.Finding.*`. Send it with
`paramify issues upload` ([guide](../../../docs/pipelines_guide.md)).
If the assessment has a preset for the CSV you download from the Detections
list, use [`qualys_was_findings_csv`](../was_findings_csv/README.md) instead.

Output: `qualys_was_findings.json`. This is an API-built report: the pages are
merged into one response, sorted by finding id, with `count` set to the total and
`hasMoreRecords` set to `false`. Each `Finding` keeps the values Qualys returned.

## Calls

| Call | Why |
| --- | --- |
| `POST /qps/rest/3.0/count/was/finding` | The number of findings the filters match, so a short read fails instead of writing a partial report. |
| `POST /qps/rest/3.0/search/was/finding` | The findings, `verbose` on, up to 1,000 per page, paged with `id GREATER lastId`. |

Both send `Accept: application/json` and basic auth. The user needs the WAS
module, the API Access permission, and the tags of the web applications in its
scope; findings outside the user's scope are not returned. Pages hold at most 1,000 findings, whatever the platform `page_size`.

The platform's host limits (`host_ids`, `asset_group_ids`, `include_tags`,
`exclude_tags`) select hosts, so they cannot narrow web applications. The run
fails as `bad_config` when one is set; use `webapp_tag_ids` instead.

In a manifest that sets host limits under `platforms.qualys.config` for the
other Qualys fetchers, set each one to `""` on this fetcher's entry. An entry's
value wins over the platform's, so the other fetchers keep their limits and this
one runs without them.
[`examples/qualys_reports.yaml`](../../../examples/qualys_reports.yaml) does
this:

```yaml
    - use: qualys_was_findings
      config:
        host_ids: ""
        asset_group_ids: ""
        include_tags: ""
        exclude_tags: ""
```

## Asset ID

The `pipeline:` block names `ServiceResponse.data.Finding.webApp.id` (scheme
`qualys-webapp-id`) as the asset ID field: the web application, not
`Finding.url`, which carries the path and makes every finding its own asset.
`paramify preset qualys_was_findings` shows it. Pick another `webApp` field in
the preset only to match an inventory pipeline that keys web apps differently.

## Payload content and size

Verbose findings carry the scanner's own evidence: attack payloads such as
`<script>` and `../` strings, and base64 request and response bodies. The
report keeps them as text; Paramify's issue upload accepts them. Show them only
where they are escaped.

A finding runs to about 14 KB, and the run holds every finding in memory
before it writes the file. At the default `max_records` of 500,000 that can
reach several GB. Set a lower `max_records` on this fetcher's entry; the other
Qualys fetchers keep the platform's.

## Lifecycle

The default `statuses` is `NEW,ACTIVE,REOPENED,PROTECTED`: open findings only. A
fixed finding leaves the report, and with `close_cycle: after_run` the cycle
close resolves its issue. Add `FIXED` only when the preset maps a closed date
from a field that is set only on fixed findings.

Keep `close_cycle: after_run` only when this one report covers everything the
assessment tracks. A failed, short or changed-scope read writes no file, so it
never stands in for resolved findings.

## Failure behaviour

- The count and the collected total must match; a scan that finishes mid-run
  fails the run, and the next run retries. Each page's own `count` must match
  the findings it holds, and a full page must say whether more follow.
- Repeated finding ids, a cursor that does not advance, the page cap and the
  record cap all fail the run.
- HTTP 409, 429 and 5xx are retried, honouring `X-RateLimit-ToWait-Sec` and
  `Retry-After` up to 60 seconds. A longer wait fails the run for a later retry.
- No findings fails as `bad_config` unless `allow_empty` is true, because an
  empty report resolves every open issue at the cycle close. A read that
  failed fails with its own code (`auth_failed`, `partial_failure`, …), so an
  empty account never looks like an unreadable one. An API user that cannot
  see the findings also reads as empty: compare with the Qualys UI before
  turning `allow_empty` on.
- Response codes `INVALID_URL`, `INVALID_REQUEST`, `NOT_FOUND` and `OBJECT_NOT_FOUND` fail as
  `bad_config`.
- The report is written to a temporary name and renamed; an existing report is
  never overwritten.

Only synthetic fixtures belong in this repository.
