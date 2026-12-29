# GitLab Terraform drift

Read-only evidence for KSI-SVC-PRR. The fetcher does not run Terraform. A scheduled job in the Terraform repository runs `terraform plan -detailed-exitcode` in each workspace and uploads `drift-summary.json` as a job artifact. This fetcher downloads that artifact from the latest completed pipeline of the configured source.

Until that job has produced an artifact, this fetcher fails collection.

## Job setup

- Name the job `terraform_drift`, or set `job_name` on the target.
- Keep the artifact whether the job succeeds or fails (`artifacts: when: always`), so a job that exits non-zero on drift still leaves its summary.
- Add a pipeline schedule on the branch the target reads.
- Upload only the summary. Never upload a plan file, state, or `terraform show` output.

## Summary format

```json
{
  "schema_version": "1",
  "project": "group/project",
  "commit_sha": "abc123",
  "ref": "main",
  "pipeline_id": "9",
  "job_id": "8",
  "run_at": "2026-01-01T06:00:00Z",
  "workspaces": [
    {
      "name": "prod",
      "exit_code": 2,
      "drift_detected": true,
      "add": 1,
      "change": 0,
      "destroy": 0,
      "error": null,
      "changes": [{"address": "aws_vpc.main", "action": "create"}]
    }
  ]
}
```

`exit_code` is the `terraform plan -detailed-exitcode` result: 0 for no changes, 2 for changes, and anything else for an error. The fetcher rejects a summary that contains plan or state fields such as `before`, `after`, `planned_values`, or `resource_changes`.
