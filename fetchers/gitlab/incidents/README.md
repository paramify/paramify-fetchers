# gitlab_incidents

Lists the incidents of a GitLab project. For each incident, the fetcher records its severity, when it was closed, the
linked post-incident review, the linked corrective actions and the configured sections of its description. Evidence
for KSI-INR-RIR, KSI-INR-AAR and KSI-INR-RPI.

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
| `labels` | `GITLAB_INCIDENT_LABELS` | (none) | Comma-separated labels. An issue with one or more of these labels is an incident too. Each label must exist in the project or its groups. |
| `review_label` | `GITLAB_INCIDENT_REVIEW_LABEL` | (none) | A linked issue with this label is the post-incident review. |
| `action_label` | `GITLAB_INCIDENT_ACTION_LABEL` | (none) | Linked issues with this label are corrective actions. |
| `severity_label_prefix` | `GITLAB_INCIDENT_SEVERITY_LABEL_PREFIX` | (none) | The start of a severity label, for example `severity::`. |
| `days_back` | `GITLAB_INCIDENT_DAYS_BACK` | `365` | Read the incidents updated in this number of days. |
| `max_results` | `GITLAB_INCIDENT_MAX_RESULTS` | `200` | Read at most this number of incidents, the most recently updated first. |
| `section_headings` | `GITLAB_INCIDENT_SECTION_HEADINGS` | `Root cause,Timeline,Impact,Corrective actions` | Comma-separated headings of the description to keep. Set it to an empty value to keep none. |
| `section_max_chars` | `GITLAB_INCIDENT_SECTION_MAX_CHARS` | `2000` | Maximum characters to keep from each section. |

The token goes in the per-target secret `api_token` (`GITLAB_API_TOKEN`).

Example target:

```bash
paramify manifest add gitlab_incidents
paramify manifest add-target gitlab_incidents \
  project_id=group/example-project \
  url=https://gitlab.example.com \
  review_label=post-incident-review \
  action_label=corrective-action \
  severity_label_prefix=severity:: \
  --secret api_token=GITLAB_TOKEN
```

## Calls

| Call | Why |
|---|---|
| `GET /projects/:id/issues?issue_type=incident` | The incidents updated in the period. |
| `GET /projects/:id/issues?labels=<label>` | The issues with a configured incident label. One call for each label. |
| `GET /projects/:id/labels?include_ancestor_groups=true` | The labels of the project and its groups. The fetcher uses them to find a configured incident label that does not exist. Only when `labels` is set. |
| `GET /projects/:id/issues/:iid/resource_label_events` | When each label on the incident was added, and by whom. Only for an incident with a label. |
| `GET /projects/:id/issues/:iid/links` | The linked issues: state, labels, due date and close date. |

An issue that more than one call returns is kept one time.

## Each incident

- `confidential`: `true` for a confidential incident. The fetcher keeps its title.
- `severity`: the rest of the first label that starts with `severity_label_prefix`. Without such a label, the
  incident's own `severity` field. The value is in lower case, for example `high`. `UNKNOWN` or no value is `null`. `severity_source` is `label`, `field` or `null`.
- `labels_added`: each label on the incident now, with the date and the user of its latest "add" event.
- `linked_issues`: every linked issue.
- `review_issues`: the linked issues with `review_label`.
- `corrective_actions`: the linked issues with `action_label`, each with `state`, `due_date`, `closed_at` and
  `past_due`. `past_due` is `true` when the state is `opened` and the due date is before today (UTC).
- `sections`: one entry for each configured heading, with `present`, `text`, `selected` (ticked checkboxes),
  `filled_in` and `truncated`. `filled_in` is `false` for an absent or empty section, or a placeholder such as `N/A`
  or `TBD`. The fetcher finds a section by its heading, as
  [`gitlab_merge_request_summary`](../merge_request_summary/README.md#change-records) does. A task list is content:
  its lines stay in `text`, and a task with a label makes the section filled in. A checkbox outside the section does
  not stand in for it, so `- [x] Update the status page timeline` is not a `Timeline` section.
- `findings`: `closed_without_review` or `open_corrective_actions_past_due`.
- `unknown`: the lists that could not be read.

When `review_label` is not set, `review_issues` and `closed_without_review` are `null`. When `action_label` is not set,
`corrective_actions` and `open_corrective_actions_past_due` are `null`.

GitLab leaves out a linked issue that the token cannot read, for example in another private project. A review there
is not seen, so `closed_without_review` can be too high. A corrective action there is not counted, so
`open_corrective_actions_past_due` can be too low. Give the token the Reporter role on those projects too.

The fetcher does not keep the rest of the description, the description of a linked issue, or the text of comments.
It keeps only `note_count`, the number of comments.

## Not collected

GitLab gives the incident timeline events only through its GraphQL API. This fetcher uses the REST API, so it does not
read them. To keep a timeline, write it in a `Timeline` section of the incident description.

## Failures

- The issues list could not be read: the run fails. `incidents` and `summary` are `null`.
- A per-incident call failed: that field is `null`, `metadata.api_failures` gives the reason, and the run exits `1`.
  The other evidence is written. When the links of an incident could not be read, `closed_without_review` and
  `open_corrective_actions_past_due` are `null`.
- A configured incident label does not exist in the project or its groups: `metadata.api_failures` has a
  `LabelNotFound` entry, and the run exits `1`. The other evidence is written. The fetcher does not check
  `review_label` or `action_label`, because they are on linked issues, which can be in other projects.
- No incidents in the period: this is a normal result. `incidents` is `[]` and the run exits `0`.
- More incidents than `max_results`: `summary.truncated` is `true`. This is not a failure.

The fetcher obeys `Retry-After` on a 429. It stops the per-incident calls 480 seconds after it starts, so that the
runner's 600-second limit does not stop it before it writes the file.

## Output

`<EVIDENCE_DIR>/gitlab_incidents_<sanitized_project_id>.json`

## Run it

```bash
GITLAB_URL=https://gitlab.example.com GITLAB_PROJECT_ID=group/example-project GITLAB_API_TOKEN=<token> \
  GITLAB_INCIDENT_REVIEW_LABEL=post-incident-review GITLAB_INCIDENT_ACTION_LABEL=corrective-action \
  EVIDENCE_DIR=./evidence python fetchers/gitlab/incidents/fetcher.py
```
