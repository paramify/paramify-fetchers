# gitlab_merge_request_sast_results

Records, for every merged merge request, which SAST and secret-detection job ran on it, whether it finished before the merge, and how many findings it reported. Evidence that source code was scanned before each change merged (KSI-CMT-VTD, KSI-CMT-LMC).

## Why this runs on a cadence

GitLab expires job artifacts — `gl-sast-report.json` included — after 30 days by default. By audit time the reports for most merge requests are gone and only the job logs remain. Running this every few days captures the findings while the report still exists, and falls back to parsing the analyzer's own summary line out of the log once it has expired. `findings_source` on each job says which happened: `sast_report`, `job_log`, or `unavailable`.

## Why the findings count, not just the job status

GitLab's SAST template jobs (`semgrep-sast` and the other analyzers) run with `allow_failure: true` and do not fail the job on findings. The job reads `success` while reporting dozens, so a "job passed" check alone is misleading. `sast_passed` therefore treats a successful job that allows failure and reported findings as **not** passed, and reads `null` when that job's findings could not be read at all — unknown is never reported as passed.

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

Reporter is enough: it can read pipelines, jobs, job artifacts and job traces.

## Output

`<EVIDENCE_DIR>/gitlab_merge_request_sast_results_<sanitized_project_id>.json`

No log text, token or finding detail is written — only the parsed counts and each job's identity.

## Scope

In scope: SAST and secret-detection results on merged merge requests for one project.

Out of scope, by design:
- approvals and reviewers — `gitlab/merge_request_summary`
- CI configuration content — `gitlab/ci_cd_pipeline_config`
- project merge settings ("Pipelines must succeed", merge method) — not collected by any fetcher yet

## Exit codes

- `0` — success
- `1` — required env var missing (`bad_config`), the token cannot see the project (`not_authorized`), the merge request list could not be read, or any other read failed (`partial_failure`)

An unreadable merge request list writes `results: null`, which is not the empty list a project with no merged merge requests writes. A merge request whose pipelines could not be read leaves its own verdicts `null` and is counted in `summary.pipeline_read_failed`.
