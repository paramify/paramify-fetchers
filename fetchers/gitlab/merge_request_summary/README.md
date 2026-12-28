# gitlab_merge_request_summary

Pulls recent merge requests for a GitLab project with approval, discussion, and timing metadata. Evidence for change-management compliance (KSI-CMT-LMC).

## Fanout-capable

Single-target per invocation; runner fans out across multiple projects via `supports_targets: true`. See [`docs/run_manifest_guide.md`](../../../docs/run_manifest_guide.md#3-fan-out-with-targets) for the manifest shape.

## Required env vars

| Var | Source |
|-----|--------|
| `GITLAB_URL` | `target_schema.url` |
| `GITLAB_API_TOKEN` | per-target secret |
| `GITLAB_PROJECT_ID` | `target_schema.project_id` |
| `GITLAB_MR_STATE` | `target_schema.state` (default `merged`) |
| `GITLAB_MR_DAYS_BACK` | `target_schema.days_back` (default `30`) |
| `GITLAB_MR_MAX_RESULTS` | `target_schema.max_results` (default `50`) |
| `GITLAB_MR_COLLECT_CHANGE_RECORDS` | `target_schema.collect_change_records` (default `true`) |
| `GITLAB_MR_CLASSIFICATION_HEADING` | `target_schema.classification_heading` (optional) |
| `GITLAB_MR_IMPACT_ANALYSIS_HEADING` | `target_schema.impact_analysis_heading` (optional) |
| `GITLAB_MR_EMERGENCY_CHECKBOX` | `target_schema.emergency_checkbox` (optional) |
| `GITLAB_MR_EMERGENCY_JUSTIFICATION_HEADING` | `target_schema.emergency_justification_heading` (optional) |
| `GITLAB_MR_POST_APPROVAL_LABEL` | `target_schema.post_approval_label` (optional) |
| `GITLAB_MR_SECTION_MAX_CHARS` | `target_schema.section_max_chars` (default `2000`) |
| `GITLAB_MR_EMERGENCY_NOTIFICATION_HEADING` | `target_schema.emergency_notification_heading` (optional) |
| `GITLAB_MR_EMERGENCY_NOTIFICATION_LABEL` | `target_schema.emergency_notification_label` (optional) |
| `GITLAB_MR_UNDECIDED_AFTER_DAYS` | `target_schema.undecided_after_days` (default `0`, off) |
| `EVIDENCE_DIR` | runner-set |

## Change records

Each merge request has these fields:

- `linked_issues`: the issues it closes (`closes`) and the issues it only mentions (`references`).
- `label_records`: each label on it now, with the date and the user of its latest "add" event.
- `approval_records`: each approver and the approval date. `approved_at_source` is `approvals_api` (GitLab 18.4 and
  later), `system_note` (earlier versions), or `null` when neither gives a date.
- `approval_after_merge`: if an approval is recorded after the merge, by a GitLab approval or by `post_approval_label`.
- `description_sections`: the configured sections only. Without a configured heading, the fetcher keeps no text.
  - The fetcher finds a section under the heading whose text equals the configured text. Notes such as
    `*(`impactAnalysis`)*` or `**[REQUIRED]**` do not count. If no heading is equal, it uses the first heading that
    contains the text, unless that heading belongs to another configured section. For example, with
    `classification_heading: Impact`, the heading `### Impact and Security Analysis` belongs to the security impact
    analysis and is never read as the classification.
  - A heading or a `---` rule in a code block (between ```` ``` ```` or `~~~` fences) does not start or end a section.
    The text keeps the code block as written.
  - `filled_in` is `false` for an empty section or a placeholder: "N/A", "NA", "TBD", "TBA", "TBC", "TODO",
    "None", "?", "-", "x" or "xxx", a date template such as "YYYY-MM-DD", or an ID template such as "KSI-XXX-XXX".
    For the security impact analysis and the emergency justification, "None" is an answer ("no impact"), and
    `filled_in` is `true`.

`change_records` lists the merged merge requests that lack each part. For emergency changes there are two lists:

- `emergency_without_approval_after_merge`: emergency changes with no approval recorded after the merge, by a GitLab
  approval or by `post_approval_label`. An approval given only before the merge does not count here.
- `emergency_without_any_approval`: emergency changes with no GitLab approval at all, before or after the merge, and
  without `post_approval_label`.

 `count` is `null` while `unknown_iids` is not
empty. `evaluation` is `evaluated`, `incomplete`, `not_configured` or `not_collected`.

For the template in
[`significant_change_notifications`](../significant_change_notifications/templates/significant_change.md), use:

```yaml
classification_heading: Impact
impact_analysis_heading: Impact and Security Analysis
emergency_checkbox: Emergency Change
```

`emergency_without_notification` lists the emergency changes where neither `emergency_notification_heading` nor
`emergency_notification_label` records that the notifications were sent. Prefer the label: it has a
date (`emergency_notification.label.added_at`), and it counts only when it was added after the merge. When that date is
not known, `recorded` and the count are `null`. A section has only text, as it is at collection time, so it does not
show when the notifications were sent. Text such as "No", "Pending" or "Not required" does not count, and other text is
for a person to read. Set the full heading: `Notification` also matches a section named `Advance Notification`.

## Approval routing

- `reviewers`, `assignees`: who was asked to look at each merge request, by username.
- `approval_rules`: each rule with `approvals_required`, `eligible_approvers` and `approved_by`. `status` is
  `not_available` on the Free tier. A rule that includes a private group has `contains_hidden_groups: true`, and its
  members are not all listed.
- `undecided_changes`: set `undecided_after_days` to list the open merge requests, not drafts, that are older than that
  and not approved. The main list reads merge requests by `state` and last update, so an open one that nobody touched is
  not in it; this list has no such limit. `count` is `null` when `evaluation` is `incomplete` or `failed`. The age counts
  from the day the merge request was created.

GitLab sends its notices by e-mail and to-do items, and has no record of them that this token can read. The evidence
shows who was asked, not that a message arrived.

The fetcher collects the change records after all other evidence. It obeys `Retry-After` on a 429. It stops reading
change records 480 seconds after it starts, so that the runner's 600-second limit does not stop it before it writes the
file.

## Output

`<EVIDENCE_DIR>/gitlab_merge_request_summary_<sanitized_project_id>.json`

## Exit codes

- `0` — success
- `1` — required env var missing, API error, or a per-merge-request read that failed (approvals, discussions,
  changes, or a change record). In the last case `status` is still `success`, the other evidence is written, and
  `metadata.api_failures` lists each failed read. When the approvals call fails, that merge request's approval fields
  are `null` and it is left out of `approval_rate` and `compliance_rate`. A 403 or 404 on `approval_state` (a paid-tier
  call) is not a failure.
