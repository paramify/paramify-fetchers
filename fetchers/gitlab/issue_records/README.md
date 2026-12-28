# gitlab_issue_records

Lists the GitLab issues that track work with a deadline or a decision: security defects, actions that a security
directive requires, maintenance, and unsupported components. For each issue, the fetcher records when it was due, when
it was closed, and who approved it. Evidence for KSI-SVC-EIS and KSI-CMT-LMC.

The fetcher collects facts. It does not decide pass or fail. A validator reads the summary counts.

Use [`gitlab_incidents`](../incidents/README.md) for incidents and their reviews, and
[`gitlab_access_tickets`](../access_tickets/README.md) for access requests.

## Access

- **Token scope:** `read_api`
- **Project role:** Reporter or higher. GitLab leaves confidential issues out of the list for a role below Planner, and
  security defects are often confidential. The fetcher reads the token's role, and a lower one fails the run.

All calls work on the GitLab Free tier. See [the category README](../README.md) to make a project access token.

## Settings

| Field | Env | Default | Notes |
|---|---|---|---|
| `project_id` | `GITLAB_PROJECT_ID` | (required) | Project path, for example `group/example-project`. One project for each target. |
| `url` | `GITLAB_URL` | (required) | GitLab instance URL. |
| `labels` | `GITLAB_ISSUE_LABELS` | (required) | Comma-separated labels, one for each kind of issue. Each label must exist in the project or its groups, with the same upper and lower case letters. |
| `approval_label` | `GITLAB_ISSUE_APPROVAL_LABEL` | (none) | The label that records an approval. When it is not set, the approval fields are `null`. |
| `severity_label_prefix` | `GITLAB_ISSUE_SEVERITY_LABEL_PREFIX` | (none) | The start of a severity label, for example `severity::`. |
| `days_allowed_by_severity` | `GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY` | (none) | For example `critical=15,high=30`. Needs `severity_label_prefix`. |
| `days_back` | `GITLAB_ISSUE_DAYS_BACK` | `90` | Read the closed issues updated in this number of days. Open issues are always read. |
| `max_results` | `GITLAB_ISSUE_MAX_RESULTS` | `200` | Read at most this number of issues, the most recently updated first. |
| `section_headings` | `GITLAB_ISSUE_SECTION_HEADINGS` | (none) | Comma-separated headings of the description to keep. |
| `section_max_chars` | `GITLAB_ISSUE_SECTION_MAX_CHARS` | `2000` | Maximum characters to keep from each section. |

The token goes in the per-target secret `api_token` (`GITLAB_API_TOKEN`).

```bash
paramify manifest add gitlab_issue_records
paramify manifest add-target gitlab_issue_records \
  project_id=group/example-project \
  url=https://gitlab.example.com \
  labels=security-defect,directive,maintenance,unsupported-component \
  severity_label_prefix=severity:: \
  days_allowed_by_severity=critical=15,high=30,medium=90,low=180 \
  --secret api_token=GITLAB_TOKEN
```

The day counts here are examples. Set the ones that the organization's own policy states.

## When an issue is due

`due_by` is the earlier of two days: the issue's own due date, and the day it was created plus the days its severity
allows. `due_by_source` says which one it was. A due date later than the severity's window does not extend the window.
Days are in UTC, and an issue closed on its `due_by` day is on time. An issue with neither has `due_by: null` and counts
in `without_due_by`. With several severity labels, the one that allows the fewest days counts.

An issue whose severity is missing or is not in `days_allowed_by_severity` has no window, so only its own due date
counts, and a far due date would keep it out of `open_past_due`. It counts in `without_severity_window`.

- `closed_late`: `true` for an issue closed after `due_by`; `null` for an open issue or one with no `due_by`.
- `past_due`: `true` for an open issue whose `due_by` has passed; `null` for a closed issue or one with no `due_by`.

The due date and the severity are the current ones. The evidence does not show whether a due date was moved. For the
severity, `severity_changes` lists each label added or removed, and `severity_lowered` marks an issue that lost a label
with fewer days than its severity now.

## Reading the summary

- **Use `by_kind`.** Each configured label has its own counts there. An approval label that only maintenance issues need
  makes `closed_without_approval` high for security defects, so check `by_kind.maintenance.closed_without_approval`.
- **Check what has no deadline.** `open_past_due: 0` says nothing about an issue in `without_due_by`. Where each issue
  must have a severity, check `without_severity_window` too.
- **Require `truncated: false`.** The cut keeps the most recently updated issues, and an overdue issue that nobody
  touched is the first to be left out.
- **A count of zero can mean no issues.** Check `total`, or `kinds_with_no_issues`, beside a count.
- **A closed issue is not a verified fix.** `closed_as_moved_or_duplicate` counts closes that mean no work was done here.
  `closed_without_merged_merge_request` counts closes with no code change, which is normal for maintenance.
  `missing_sections` counts the closed issues without a section such as `Work done`.

## What is not kept

The title of a confidential issue, the title of any linked issue, the text of comments, and every part of the
description outside the configured sections.

## Failures

- The issues list could not be read: the run fails. `issue_records` and `summary` are `null`.
- A per-issue call failed: that field is `null`, `metadata.api_failures` gives the reason, and the run exits `1`. The
  other evidence is written.
- A configured label does not exist: `metadata.api_failures` has a `LabelNotFound` entry, and the run exits `1`.
- No issue has a configured label: a normal result. `issue_records` is `[]` and the run exits `0`.

The fetcher obeys `Retry-After` on a 429, and stops the per-issue calls 480 seconds after it starts.

## Output

`<EVIDENCE_DIR>/gitlab_issue_records_<sanitized_project_id>.json`
