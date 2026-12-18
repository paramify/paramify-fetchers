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
| `EVIDENCE_DIR` | runner-set |

## Change records

Each merge request has these fields:

- `linked_issues`: the issues it closes (`closes`) and the issues it only mentions (`references`).
- `label_records`: each label on it now, with the date and the user of its latest "add" event.
- `approval_records`: each approver and the approval date. `approved_at_source` is `approvals_api` (GitLab 18.4 and
  later), `system_note` (earlier versions), or `null` when neither gives a date.
- `approval_after_merge`: if an approval is recorded after the merge, by a GitLab approval or by `post_approval_label`.
- `description_sections`: the configured sections only. `filled_in` is `false` for an empty section or a placeholder
  such as "N/A". Without a configured heading, the fetcher keeps no text.

`change_records` lists the merged merge requests that lack each part. `count` is `null` while `unknown_iids` is not
empty. `evaluation` is `evaluated`, `incomplete`, `not_configured` or `not_collected`.

For the template in
[`significant_change_notifications`](../significant_change_notifications/templates/significant_change.md), use:

```yaml
classification_heading: Impact
impact_analysis_heading: Impact and Security Analysis
emergency_checkbox: Emergency Change
```

The fetcher collects the change records after all other evidence. It obeys `Retry-After` on a 429. It stops reading
change records 480 seconds after it starts, so that the runner's 600-second limit does not stop it before it writes the
file.

## Output

`<EVIDENCE_DIR>/gitlab_merge_request_summary_<sanitized_project_id>.json`

## Exit codes

- `0` — success
- `1` — required env var missing, API error, or a change record that could not be read. In the last case `status` is
  still `success`, the other evidence is complete, and `metadata.api_failures` lists each failed read.
