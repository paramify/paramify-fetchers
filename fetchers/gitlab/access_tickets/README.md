# gitlab_access_tickets

Lists the GitLab issues that record access work: requests, grants, removals, reviews, reconfirmations and exceptions.
For each issue, the fetcher records when the approval label was added, who added it, and if that was before the issue
was closed. Evidence for KSI-IAM-ELP, KSI-IAM-JIT, KSI-IAM-AAM and KSI-IAM-APM.

The fetcher collects facts. It does not decide pass or fail. A validator reads the summary counts.

## Access

- **Token scope:** `read_api`
- **Project role:** Reporter or higher

All calls work on the GitLab Free tier. See [the category README](../README.md) to make a project access token.

## Settings

| Field | Env | Default | Notes |
|---|---|---|---|
| `project_id` | `GITLAB_PROJECT_ID` | (required) | Project path, for example `group/example-project`. One project for each target. |
| `url` | `GITLAB_URL` | (required) | GitLab instance URL. |
| `labels` | `GITLAB_ACCESS_LABELS` | (required) | Comma-separated labels. An issue with one or more of these labels is an access ticket. Each label must exist in the project or its groups. |
| `approval_label` | `GITLAB_ACCESS_APPROVAL_LABEL` | (none) | The label that records an approval. It must exist in the project or its groups. When it is not set, the approval fields are `null`. |
| `days_back` | `GITLAB_ACCESS_DAYS_BACK` | `90` | Read the issues updated in this number of days. |
| `max_results` | `GITLAB_ACCESS_MAX_RESULTS` | `200` | Read at most this number of tickets, the most recently updated first. |
| `section_headings` | `GITLAB_ACCESS_SECTION_HEADINGS` | (none) | Comma-separated headings of the description to keep. |
| `section_max_chars` | `GITLAB_ACCESS_SECTION_MAX_CHARS` | `2000` | Maximum characters to keep from each section. |

The token goes in the per-target secret `api_token` (`GITLAB_API_TOKEN`).

Example target:

```bash
paramify manifest add gitlab_access_tickets
paramify manifest add-target gitlab_access_tickets \
  project_id=group/example-project \
  url=https://gitlab.example.com \
  labels=access-request,access-removal,access-review \
  approval_label=access-approved \
  section_headings="Justification,Access requested" \
  --secret api_token=GITLAB_TOKEN
```

## Calls

| Call | Why |
|---|---|
| `GET /projects/:id/issues` | The issues in the period with a configured label. One call for each label. |
| `GET /projects/:id/labels?include_ancestor_groups=true` | The labels of the project and its groups. The fetcher uses them to find a configured label that does not exist. |
| `GET /projects/:id/issues/:iid/resource_label_events` | Who added or removed each label, and when. |
| `GET /projects/:id/issues/:iid/links` | The linked issues: project, number, title, state, labels and link type. |
| `GET /projects/:id/issues/:iid/closed_by` | The merge requests that close the issue. |

GitLab's `labels` filter returns only the issues that have every label in the filter. So the fetcher makes one list
call for each configured label, and keeps each issue one time. Each issue then needs three more calls.

## Each ticket

- `kinds`: the configured labels that the issue has.
- `label_events`: each label added or removed, with the user and the date, oldest first.
- `confidential`: `true` for a confidential issue. The fetcher keeps its title.
- `approved_at`, `approved_by`: the approval, and the user who added it. The fetcher replays the add and remove
  events of the approval label in order. The approval is the add event that was in place when the issue closed. For
  an open issue, it is the add event in place now. A remove takes back the approval. If the label was not in place
  at the close, the approval is the add after the close that is in place now, or `null`.
- `approved_before_close`: `true` if the approval label was in place when the issue closed. `false` if the issue is
  closed and the label was not in place at the close. `null` if the issue is open, the approval label is not set, the
  label events could not be read, or the approval is unknown.
- The approval is unknown when the issue has the approval label but no event adds it, for example after a label
  rename. Then `unknown` lists `approval_event_missing`, and the issue is not in `closed_without_approval`.
- `self_approved`: `true` if the author of the issue added the approval label. `null` if the approval is unknown.
- `linked_issues`, `closing_merge_requests`: the linked issues and the merge requests that close the issue.
- `sections`: one entry for each configured heading, with `present`, `text`, `selected` (ticked checkboxes),
  `filled_in` and `truncated`. The fetcher finds a section by its heading, as
  [`gitlab_merge_request_summary`](../merge_request_summary/README.md#change-records) does. The text keeps
  task-list lines, and a task with a label is content. A checkbox outside the section does not stand in for it.
- `findings`: `closed_without_approval`, `approved_after_close` or `self_approved`.
- `unknown`: the checks and lists that could not be read.

The fetcher does not keep the rest of the description, the description of a linked issue, or the text of comments.
It keeps only `note_count`, the number of comments.

## Failures

- The issues list could not be read: the run fails. `access_tickets` and `summary` are `null`.
- A per-issue call failed: that field is `null`, `metadata.api_failures` gives the reason, and the run exits `1`. The
  other evidence is written. When the label events of a closed ticket could not be read, `closed_without_approval` and
  `approved_after_close` are `null`.
- A configured label does not exist in the project or its groups: `metadata.api_failures` has a `LabelNotFound`
  entry, and the run exits `1`. The other evidence is written. A spelling mistake in a label gives no tickets, so the
  fetcher checks each label.
- No access tickets in the period: this is a normal result. `access_tickets` is `[]` and the run exits `0`.
- More tickets than `max_results`: `summary.truncated` is `true`. This is not a failure.

The fetcher obeys `Retry-After` on a 429. It stops the per-issue calls 480 seconds after it starts, so that the
runner's 600-second limit does not stop it before it writes the file.

## Output

`<EVIDENCE_DIR>/gitlab_access_tickets_<sanitized_project_id>.json`

## Run it

```bash
GITLAB_URL=https://gitlab.example.com GITLAB_PROJECT_ID=group/example-project GITLAB_API_TOKEN=<token> \
  GITLAB_ACCESS_LABELS=access-request,access-removal GITLAB_ACCESS_APPROVAL_LABEL=access-approved \
  EVIDENCE_DIR=./evidence python fetchers/gitlab/access_tickets/fetcher.py
```
