# gitlab_build_provenance

Records how a GitLab project builds and releases software in a look-back window. It reads the pipelines and their
jobs, the security scan jobs, the deployments and their approvals, the container image tags and packages that were
pushed, and the build attestations. It records facts and counts only. A validator decides pass or fail.

KSIs: KSI-CMT-VTD, KSI-SCR-MIT, KSI-CMT-LMC, KSI-SVC-VRI, KSI-SVC-EIS, KSI-CMT-RMV, KSI-CNA-EIS.

## Fanout-capable

The fetcher reads one project for each run. The runner fans out across projects with `supports_targets: true`. Use
the same `project_id`, `url` and `api_token` as the other GitLab fetchers. See
[`docs/run_manifest_guide.md`](../../../docs/run_manifest_guide.md#3-fan-out-with-targets).

## Env vars

| Var | Source |
|-----|--------|
| `GITLAB_URL` | `target_schema.url` |
| `GITLAB_API_TOKEN` | per-target secret |
| `GITLAB_PROJECT_ID` | `target_schema.project_id` |
| `GITLAB_PROVENANCE_DAYS_BACK` | `target_schema.days_back` (default `30`) |
| `GITLAB_PROVENANCE_MAX_PIPELINES` | `target_schema.max_pipelines` (default `100`) |
| `GITLAB_PROVENANCE_MAX_DEPLOYMENTS` | `target_schema.max_deployments` (default `100`) |
| `GITLAB_PROVENANCE_MAX_TAG_DETAILS` | `target_schema.max_tag_details` (default `200`) |
| `GITLAB_PROVENANCE_COLLECT_APPROVALS` | `target_schema.collect_deployment_approvals` (default `true`) |
| `GITLAB_PROVENANCE_COLLECT_ATTESTATIONS` | `target_schema.collect_attestations` (default `true`) |
| `EVIDENCE_DIR` | runner-set |

## The window and the limits

- `days_back` sets the window. The fetcher records the pipelines and deployments that were updated in the window
  (`updated_after`), and the image tags and packages that were created in it.
- `max_pipelines` limits the pipelines, newest first. GitLab leaves child pipelines out of the pipeline list. The
  fetcher lists them in a second call with `source=parent_pipeline`, and the two lists share the limit. Each
  pipeline costs two calls or more: its details and its job list. `summary.pipelines_truncated` is `true` when the
  window holds more pipelines.
- `max_deployments` limits the deployments, most recently updated first. `summary.deployments_truncated` is `true`
  when the window holds more.
- `max_tag_details` limits the tag detail calls for the whole project. The tag list has no dates and no digests, so
  the fetcher must read each tag to know if it is in the window. Tags past the limit are counted in `tags_not_read`.
  The tag list is in name order, so the limit does not keep the newest tags first. A tag that was not read can be in
  the window, so the `container_tags_` counts in the summary are `null` when `tags_not_read` is more than 0. Increase
  `max_tag_details` to get the counts.

The fetcher stops making calls 480 seconds after it starts. Then it records a `TimeBudgetExceeded` failure and
writes the evidence that it has. It obeys `Retry-After` on a 429 answer.

## Token and role

Use a project access token with the `read_api` scope and the **Reporter** role.

- Pipelines, jobs and deployments: Reporter on a private project.
- Container registry and package registry: Reporter on a private project. The REST registry calls need `read_api`.
  The `read_registry` scope is for `docker pull`, and the fetcher does not need it.
- Deployment approvals: GitLab Premium or Ultimate.
- Attestations API: GitLab Ultimate 18.5 or later, with the `slsa_provenance_statement` feature flag on. GitLab marks
  this API as an experiment.

All calls are `GET` calls. The fetcher does not download artifacts, images or packages.

## Evidence

Top-level keys: `metadata`, `project_id`, `window`, `settings`, `project_features`, `summary`,
`attestations_available`, `attestations`, `pipelines`, `deployments`, `container_registry`, `packages`.

- `pipelines`: each pipeline with `ref`, `sha`, `source`, `status`, `user`, and its times. `jobs` lists each job with
  `stage`, `status`, `allow_failure`, its times, `artifact_types`, `is_security_scan`, `scan_report_types` and
  `scan_matched_by`. Retried jobs are not included.
- `deployments`: each deployment with `environment`, `status`, `sha`, `ref`, `user`, `job_id`, `pipeline_id`,
  `approvals_status`, `approvals` and `approval_rules`.
- `container_registry.repositories`: each repository with its tag counts, and `tags`, which lists each image tag
  created in the window with `digest`, `created_at`, `pipeline_ids_by_tag_name`, `cosign` and `gitlab_attestations`.
  A tag with no `created_at` is counted in `tags_date_unknown` and is not in `tags`. GitLab takes the date from the
  image config, and a multi-arch image index has no config. Docker Buildx makes an index for multi-arch images and
  for images with provenance, so these tags usually have no date.
- `packages.items`: each package created in the window with `name`, `version`, `package_type` and `pipelines`.
- `summary`: counts. The evidence set instructions in `fetcher.yaml` define each one.

### Security scan jobs

A job is a scan job when one of these is true:

- It uploaded a security report: `sast`, `dependency_scanning`, `container_scanning`, `secret_detection`, `dast`,
  `api_fuzzing`, `coverage_fuzzing` or `cluster_image_scanning`. `scan_matched_by` holds `artifact_report`.
- Its name holds one of these report types as a whole word, for example `semgrep-sast` or
  `gemnasium-dependency_scanning`. `scan_matched_by` holds `job_name`.

A job whose artifacts expired lists no artifact types, so only its name can match. A failed scan job often uploads
no report.

### Links from images and packages to a pipeline

- **Packages.** GitLab records the pipeline that published a package when a CI/CD job token published it. Then
  `pipelines` has the pipeline id and sha. A package that a person or a different token published has an empty list.
- **Container image tags.** GitLab does not record which pipeline or job pushed a tag. The only link is the tag name.
  `pipeline_ids_by_tag_name` lists the recorded pipelines whose full or 8-character commit sha is the tag name. This
  is the usual `$CI_COMMIT_SHA` or `$CI_COMMIT_SHORT_SHA` tag. Other tags have an empty list.
- **Attestations.** A GitLab attestation names the job (`build_id`) that made it. `gitlab_attestations.job_ids`
  lists these jobs, and `pipeline_ids` lists their pipelines when the pipeline is in the window.

### Attestations

The fetcher looks for attestations in two places. It reads no bundle or signature, and it does not verify one.

1. **GitLab attestations API.** The fetcher calls `GET /projects/:id/attestations/signing_certificates` one time.
   Then it calls `GET /projects/:id/attestations/:subject_digest` for each image digest in the window. It reads
   every page, and it makes one lookup for each digest, also when many tags have the same digest.
   - The attestations list came in GitLab 18.5, and the signing certificates call came in 19.6. Thus a 404 from the
     signing certificates call alone does not prove that the API is missing.
   - When one of the calls answers 200, `attestations_available` is `true`. A 404 for one digest is then recorded
     as `not_found` with a count of 0.
   - When every call answers 404, the fetcher cannot tell if the API is missing (the tier, the version or the
     feature flag) or if no digest has attestations. Then `attestations_available` is `null`,
     `attestations.status` is `not_confirmed`, and each count is `null`.
   - Any other error answer is a failure. When a digest lookup fails, `container_tags_with_gitlab_attestation` is
     `null`.
2. **cosign tags.** cosign keeps a signature, an attestation or an SBOM for an image as a tag named
   `sha256-<digest>.sig`, `.att` or `.sbom` in the same repository. The fetcher finds these tags in the tag list. It
   does not read their details. `cosign` on each image tag lists the kinds found for its digest. cosign can also keep
   these as OCI referrers, which have no tag, and cosign 3 does this by default. The fetcher cannot see referrers.
   Thus a cosign count of 0 does not prove that an image is unsigned.

The GitLab Runner can write SLSA provenance (`artifacts-metadata.json`) into the job artifacts. The fetcher does not
download artifacts, so it does not read this file.

### Left out

- **Base image digest.** GitLab keeps the base image digest only inside the job artifacts (for example, the container
  scanning report) and inside the image manifest. The fetcher does not download either, so it does not record it.
- **Trigger (bridge) jobs.** The job list does not include them. A child pipeline is in `pipelines` with the source
  `parent_pipeline`, from the second pipeline list call. A multi-project downstream pipeline runs in a different
  project, so this run does not record it. Run the fetcher on that project too.
- **Package files.** The fetcher does not read package files, so it does not look up attestations for packages.
- **Text and secrets.** The fetcher keeps no job log, CI/CD variable, approval comment or token.

### Failures

A call that fails is recorded in `metadata.api_failures` as `{operation, type, message}`, and the run exits 1. The
fields that the call fills are `null`. An empty list means that GitLab has none.

- `summary.pipelines_truncated` and `summary.deployments_truncated` are `null` when the list could not be read.
- `container_registry.status` and `packages.status` are `disabled` when the project has the feature off. Then the
  list is empty, and the fetcher makes no call. When the feature is on, a 403 is a failure. GitLab can also answer
  403 when the instance has the registry off, and the project settings do not show this.
- `approvals_status` is `not_returned` when GitLab returns no approval fields. This occurs on GitLab Free, and on
  Premium or Ultimate when the environment has no approval rules. It is not a failure.
- The status code in the status file comes from the first failure: `auth_failed` (401), `not_authorized` (403),
  `rate_limited` (429), `target_unreachable` (no connection), or else `partial_failure`.

## Output

`<EVIDENCE_DIR>/gitlab_build_provenance_<sanitized_project_id>.json`

## Example record

One job from `pipelines[].jobs`:

```json
{
  "id": 102,
  "name": "semgrep-sast",
  "stage": "test",
  "status": "success",
  "allow_failure": false,
  "started_at": "2026-12-19T10:00:00.000Z",
  "finished_at": "2026-12-19T10:02:00.000Z",
  "failure_reason": null,
  "user": "example-user",
  "artifact_types": ["sast"],
  "is_security_scan": true,
  "scan_report_types": ["sast"],
  "scan_matched_by": ["artifact_report", "job_name"]
}
```
