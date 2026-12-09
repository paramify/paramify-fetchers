# paramify_issues_past_sla

Open Paramify issues measured against the remediation timeline their **detection
date and risk level** imply, not against the due date stored on the issue.

## Why it works this way

A due date is editable. In the audit this fetcher came from, most open issues
had due dates that had been set by hand, so the dashboard read "0 overdue" while
a good number of issues were well past the policy timeline. This fetcher
recomputes the deadline from first principles — detection date plus the SLA days
for the issue's level — and separately reports when the *stored* due date sits
later than that computed deadline (`due_date_mismatch`). A hand-set date can no
longer hide an overdue issue, and the act of pushing one out is itself evidence.

Three rules keep an unreadable issue from reading as a compliant one:

- A level the `level_map` does not name (`CHILL`, say) gets `sla_due: null` and
  `past_sla: null` — never `false` — and is listed in `summary.unmapped_levels`.
- An issue with no usable detection date is the same: `past_sla: null`, counted
  in `summary.sla_not_determined`.
- A read that comes back short of the total the API reports for the program is
  recorded as a failed collection (exit 1, `partial_failure`), not reported as a
  clean count.

So a validator must assert `sla_not_determined == 0` alongside `past_sla == 0`;
the first number is how you know the second one measured anything.

## Accepted deviations

An issue with an **accepted** deviation (`OPERATIONAL_REQUIREMENT`,
`VENDOR_DEPENDENCY` or `RISK_ADJUSTMENT`, with `deviationMetadata.status` of
`ACCEPTED`) is excluded from `past_sla` and counted in `summary.accepted_deviation`.
That is the shared definition in `fetchers/paramify/_shared/ver_common.py`, so
this fetcher and the VER reports agree on what "accepted" means. A *pending* or
rejected deviation is a request, not a decision, and does not excuse anything.

The shared module's second acceptance rule — open for 192 days without full
mitigation (VER-TFR-MAV) — is deliberately **not** applied here: an issue must
not become compliant with its remediation timeline by being very late for it.

## Detection date

`detected_at` is the earliest non-closure observation's `createdAt`. An
observation whose `type` contains `CLOS` records the issue being closed rather
than found, so it is skipped. With no usable observation the issue's own
`createdAt` is used, and `detected_at_source` says which of the two it was
(`observation`, `issue_created_at` or `unavailable`).

## Access

A Paramify API key (Settings → API Keys) with read scope on the program's
issues and deviations. One call: `GET /issues?projectId=<program>`.

## Configuration

| Env var | Default | What it does |
| --- | --- | --- |
| `PARAMIFY_API_TOKEN` | — | API key. `PARAMIFY_UPLOAD_API_TOKEN` is accepted as a fallback. |
| `PARAMIFY_PROJECT_ID` | — | Target: the program UUID. |
| `PARAMIFY_PROGRAM_NAME` | — | Target: readable name, used in the filename. |
| `PARAMIFY_SLA_DAYS_CRITICAL` | `2` | Days from detection allowed for the critical bucket. |
| `PARAMIFY_SLA_DAYS_HIGH` | `30` | …for the high bucket. |
| `PARAMIFY_SLA_DAYS_MODERATE` | `90` | …for the moderate bucket. |
| `PARAMIFY_SLA_DAYS_LOW` | `180` | …for the low bucket. |
| `PARAMIFY_SLA_LEVEL_MAP` | `CRITICAL=critical,HIGH=high,MODERATE=moderate,LOW=low` | Maps the levels the API returns onto the four buckets. |
| `PARAMIFY_SLA_DUE_DATE_SOURCES` | *(empty)* | Values of an issue's `dueDateSource` that mean the policy engine set the date. Empty means every stored due date later than the computed one is a mismatch. |
| `PARAMIFY_SLA_AS_OF` | run time | ISO instant to measure against; set it to reproduce an audit's "as of" date. |

`PARAMIFY_SLA_DUE_DATE_SOURCES` starts empty on purpose: the conservative
reading flags every extension until you have seen what the API actually puts in
`dueDateSource` on a policy-set date and can name it here.

Category-level config (`fetchers/_categories/paramify.yaml`) also applies, and
`cert_package_uri` is required there — a manifest wiring this fetcher must set
it even though this fetcher does not read it.

## Running it

```bash
PARAMIFY_API_TOKEN=... \
PARAMIFY_PROJECT_ID=<program-uuid> \
PARAMIFY_PROGRAM_NAME="<program name>" \
EVIDENCE_DIR=/tmp/paramify-sla \
.venv/bin/python fetchers/paramify/issues_past_sla/fetcher.py
```

Output: `paramify_issues_past_sla_<program>.json`.

## Failure codes

| Code | When |
| --- | --- |
| `bad_config` | A missing token, a non-integer or negative SLA day count, a level map that is not `LEVEL=bucket` pairs, an unparseable `as_of`, or a 404 on the program. |
| `auth_failed` / `not_authorized` | 401 / 403 from the API. |
| `rate_limited` | 429. |
| `target_unreachable` | A connection failure, a timeout, or a 5xx. |
| `partial_failure` | The response returned fewer issues than the total it reports for the program. |
| `internal_error` | A body that is not an issues list, or anything else unclassified. |

A failed run still writes its evidence file, with `summary.collection.status` of
`failed` and the ledger in `summary.collection.apiFailures` and
`metadata.api_failures`, so an empty result is never mistaken for a clean one.
