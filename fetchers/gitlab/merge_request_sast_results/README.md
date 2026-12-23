# gitlab_merge_request_sast_results

Records, for every merged merge request, which SAST and secret-detection job ran on it, whether it finished before the merge, and how many findings it reported. Evidence that source code was scanned before each change merged (KSI-CMT-VTD, KSI-CMT-LMC).

## Why this runs on a cadence

GitLab expires job artifacts — `gl-sast-report.json` included — after 30 days by default. By audit time the reports for most merge requests are gone and only the job logs remain. Running this every few days captures the findings while the report still exists, and falls back to parsing the analyzer's own summary line out of the log once it has expired. `findings_source` on each job says which happened: `sast_report`, `job_log`, or `unavailable`.

## Reporter cannot read every report

The GitLab SAST template publishes `gl-sast-report.json` with `artifacts: access: developer`. A Reporter token that reads the project's pipelines, jobs and traces without trouble is still refused that one file with a 403, and on a private project the artifact zip too. That is a real access gap, not a broken run: the trace returns 200, the analyzer's summary line is in it, and the count is complete. So a forbidden report is treated exactly like an expired one — the log fallback runs and the fetcher exits `0`.

What it costs is `findings_by_severity`, which only the report carries. `artifact_status` on each job records what happened to the report:

| `artifact_status` | Meaning |
|---|---|
| `read` | The report was downloaded and counted; `findings_by_severity` is present |
| `expired` | GitLab has deleted it: a 404, or the job lists no report and its artifacts are past their expiry. The count came from the log |
| `forbidden` | 403 — the artifact's access level is above the token's role; the count came from the log |
| `not_published` | The job lists no SAST or secret-detection report, and its artifacts have not expired |
| `unreadable` | The report responded, but not with a report |
| `null` | The job itself could not be read, so there is nothing to say |

`summary.sast_reports_forbidden` counts the merge requests this happened on. To clear it, give the token the Developer role, or override `artifacts: access:` in the template job.

## Why the findings count, not just the job status

GitLab's SAST template jobs (`semgrep-sast` and the other analyzers) run with `allow_failure: true` and do not fail the job on findings. The job reads `success` while reporting dozens, so a "job passed" check alone is misleading. `sast_passed` therefore treats a successful job that allows failure and reported findings as **not** passed, and reads `null` when that job's findings could not be read at all — unknown is never reported as passed.

## When `max_results` cuts the list

The fetcher examines the most recently merged merge requests first, up to `max_results`. `summary.merged_mrs_in_window` is the number merged in the window, `summary.merged_mrs` is the number examined, and `summary.truncated` is `true` when they differ. A check that every merged change was scanned should also require `truncated` to be `false`.

## Fanout-capable

Single-target per invocation; runner fans out across multiple projects via `supports_targets: true`. See [`docs/run_manifest_guide.md`](../../../docs/run_manifest_guide.md#3-fan-out-with-targets) for the manifest shape.

## Required env vars

| Var | Source |
|-----|--------|
| `GITLAB_URL` | `target_schema.url` |
| `GITLAB_API_TOKEN` | per-target secret (`read_api`, Reporter role) |
| `GITLAB_PROJECT_ID` | `target_schema.project_id` |
| `GITLAB_MR_DAYS_BACK` | `target_schema.days_back` (default `30`) |
| `GITLAB_MR_MAX_RESULTS` | `target_schema.max_results` (default `200`) |
| `GITLAB_MR_TARGET_BRANCH` | `target_schema.target_branch` (default: every branch) |
| `GITLAB_SAST_JOB_PATTERN` | `target_schema.sast_job_pattern` (default `sast\|semgrep`) |
| `GITLAB_SECRET_JOB_PATTERN` | `target_schema.secret_job_pattern` (default `secret`) |
| `EVIDENCE_DIR` | runner-set |

Reporter reads pipelines, jobs and job traces, which is enough for a findings count. It does not read the GitLab SAST template's own report — see above.

## Output

`<EVIDENCE_DIR>/gitlab_merge_request_sast_results_<sanitized_project_id>.json`

No log text, token or finding detail is written — only the parsed counts and each job's identity.

A `403` or `404` on a report is recorded in `artifact_status` and does **not** go into `metadata.api_failures`, because the log fallback is the designed path and the evidence it produces is complete.

## Scope

In scope: SAST and secret-detection results on merged merge requests for one project.

Out of scope, by design:
- approvals and reviewers — `gitlab/merge_request_summary`
- CI configuration content — `gitlab/ci_cd_pipeline_config`
- project merge settings ("Pipelines must succeed", merge method) — not collected by any fetcher yet

## Exit codes

- `0` — success
- `1` — required env var missing (`bad_config`), the token is expired or revoked (`auth_failed`), the token cannot see the project (`not_authorized`), the instance did not answer at all (`target_unreachable`), the merge request list came back unusable, or any other read failed (`partial_failure`)

An unreadable merge request list writes `results: null`, which is not the empty list a project with no merged merge requests writes. A merge request whose pipelines could not be read leaves its own verdicts `null` and is counted in `summary.pipeline_read_failed`.
