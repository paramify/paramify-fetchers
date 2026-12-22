# gitlab_ci_cd_pipeline_config

Pulls `.gitlab-ci.yml` for a single GitLab project and analyzes it for test
stages, security scanning, deployment jobs, and artifact configuration. Then
reads the merged configuration from the CI lint API, so that jobs from
`include:` are in the evidence.

## Fanout-capable (v0.x)

This fetcher is **single-target per invocation** but declares
`supports_targets: true` in its `fetcher.yaml`. Fanout across multiple
projects happens at the runner layer (when the runner lands) — the runner
reads the manifest's `targets:` list, resolves per-target secrets and config,
sets the corresponding env vars, and exec's this script once per target.

For now (no runner yet), invoke directly with env vars set per project:

```bash
GITLAB_URL=https://gitlab.example.com \
GITLAB_API_TOKEN=glpat-... \
GITLAB_PROJECT_ID=group/project \
python fetchers/gitlab/ci_cd_pipeline_config/fetcher.py
```

To collect evidence for N projects, loop over them externally (cron, CI job,
shell loop), setting the per-target env vars for each invocation.

## Required env vars

| Var | Purpose | Declared in |
|-----|---------|-------------|
| `GITLAB_URL` | GitLab instance URL | `target_schema.url` |
| `GITLAB_API_TOKEN` | API token (project access token recommended) | `secrets` (per-target) |
| `GITLAB_PROJECT_ID` | Project path, e.g. `group/project` | `target_schema.project_id` |
| `GITLAB_BRANCH` | Branch (defaults to `main`) | `target_schema.branch` |
| `GITLAB_CI_COLLECT_MERGED_CONFIG` | Read the merged configuration (defaults to `true`) | `target_schema.collect_merged_config` |
| `GITLAB_CI_REDACT_VARIABLES` | Hide the variable values of `.gitlab-ci.yml` (defaults to `true`) | `target_schema.redact_ci_variables` |
| `EVIDENCE_DIR` | Output directory (defaults to `./evidence`) | runner-set |

The fetcher reads from `os.environ`; how those vars get populated (`.env`,
`export`, secret manager, K8s, CI provider secrets, etc.) is the runner's /
customer's choice.

## Output

`<EVIDENCE_DIR>/gitlab_ci_cd_pipeline_config_<sanitized_project_id>.json`

The project ID is sanitized for filesystem safety: slashes become underscores
and any non-alphanumeric character (except `_-`) is collapsed. So
`group/change-management` produces
`gitlab_ci_cd_pipeline_config_group_change-management.json`.

By default, the fetcher hides the variable values of `.gitlab-ci.yml`
(`GITLAB_CI_REDACT_VARIABLES` defaults to `true`):

- `content_raw` is `null` and `content_raw_status` is `withheld_by_setting`,
  because the raw text cannot be redacted reliably.
- In `content_parsed`, each variable value becomes `[value not shown]` and the
  names stay. This applies to the top-level `variables:` and `services:`, and to
  the `variables:` of each job, hidden job, `default:`, `workflow:`, rule and
  service. Each entry of a variable's `options:` is hidden too, because GitLab
  requires the value to be one of them.
- Then any other string or number in `content_parsed` that equals a hidden
  value is hidden too. This catches a value that a YAML anchor copies from a
  hidden job. A short value, such as `main`, can therefore also hide a branch
  name in a rule.
- Each URL under `include:` loses its user name, password, query and fragment.
- `metadata.ci_variables_redacted` is `true`.

A value written in a `script:` line, in `parallel: matrix:` or in
`include: inputs:` is not hidden. The analysis still reads the full file.

Set `GITLAB_CI_REDACT_VARIABLES=false` to get `.gitlab-ci.yml` as written in
`content_raw` and `content_parsed`. Then `metadata.ci_variables_redacted` is
`false`.

### Merged configuration

`merged_config` comes from `GET /projects/:id/ci/lint?include_jobs=true`. A
`read_api` token with the Reporter role is sufficient. The fetcher does not use
`dry_run`, because a dry run needs the Developer role.

- `read_status`: `read`, `failed`, `not_configured` (the project has no
  configuration) or `not_collected` (turned off, or the file read failed).
- `ref_sent`: the branch sent to the lint call, or `null` when it was not
  called. GitLab before 16.5 ignores it and reads the default branch.
- `valid`, `errors`, `warnings`: the answer from GitLab. `valid` is `null`, and
  `read_status` is `failed`, when GitLab could not read an include: a project or
  component the token cannot read, or a remote file that answered with an error
  or timed out. The pipeline can have access that the token does not have, and
  a fetch can work at another time, so this is not an invalid configuration.
- `includes`: each included file, with its type, location, project and ref.
- `jobs`: each job with `stage`, `when`, `allow_failure`, `environment`,
  `image`, `rules`, `only` and `except`. `when` is the value on the job; a rule
  can change it. The copies of a parallel job are one record with `instances`.
  `jobs` is `null` for an invalid configuration.
- `variable_names`, `global_variable_names`: names only.

The fetcher does not keep variable values, scripts or the merged YAML in
`merged_config`, because they can hold secrets.

If the branch has no `.gitlab-ci.yml`, `status` is `not_found`, but
`merged_config` still shows a configuration that the project keeps at a
different path.

If the configuration includes a file or component from another private
project, the token must be able to read that project too. If it cannot, the run
fails as `partial_failure`, even though it passed before this fetcher read the
merged configuration. Give the token access to the included project (for
example, use a group access token), or set
`GITLAB_CI_COLLECT_MERGED_CONFIG=false`.

GitLab uses the token's own access for the lint call. If the token cannot push
to the branch, an include with a rule that depends on the branch can be absent.

## Exit codes

- `0` — success, or `.gitlab-ci.yml` not found (which is itself meaningful evidence)
- `1` — required env var missing, hard API/network error, or a merged
  configuration that could not be read. In the last case `status` does not
  change, the other evidence is complete, and `metadata.api_failures` has the
  reason.

Structured exit code categories (auth-failure vs. target-unreachable vs.
internal) are deferred to the contract work.

## Known v0.x interim behavior

- Reads env vars directly via `os.environ` (replaced by the framework's secret resolver later).
- Reads `EVIDENCE_DIR` from env (replaced by the runner passing an output path later).
- Output filename includes target identifier via `sanitize_for_filename(project_id)` — this logic moves to the runner when output templating is formalized.
