# gitlab_project_summary

Inventories configuration files (Terraform, Dockerfiles, YAML configs, etc.) in a GitLab project repository. Evidence of information resource inventory (KSI-PIY-GIV).

## Fanout-capable

Single-target per invocation; runner fans out across multiple projects via `supports_targets: true`. See [`docs/run_manifest_guide.md`](../../../docs/run_manifest_guide.md#3-fan-out-with-targets) for the manifest shape.

## Required env vars

| Var | Source |
|-----|--------|
| `GITLAB_URL` | `target_schema.url` |
| `GITLAB_API_TOKEN` | per-target secret |
| `GITLAB_PROJECT_ID` | `target_schema.project_id` |
| `GITLAB_FILE_PATTERNS` | `target_schema.file_patterns` (optional; comma-separated list of extensions/filenames; defaults to compliance-relevant set) |
| `GITLAB_MAX_CONTENT_FILES` | `target_schema.max_content_files` (default `200`; `0` reads no file contents) |
| `EVIDENCE_DIR` | runner-set |

## Output

`<EVIDENCE_DIR>/gitlab_project_summary_<sanitized_project_id>.json`

### Pinned inputs

`pinned_inputs` shows which build inputs are pinned:

- `dockerfiles`: for each Dockerfile and Containerfile (also `Dockerfile.dev`, `Dockerfile-dev`, `Dockerfile_prod` and
  `web.dockerfile`, but not a code or text file such as `dockerfile_lint.py`), the FROM lines (`from`), the ARG lines that they use (`args`),
  and the sources of `COPY --from=` and `RUN --mount=...,from=` (`copy_from`). `source` is `image`, `stage` or `scratch`.
  `pinned_by_digest` is `null` for a stage, for `scratch`, for an image that depends on an ARG with no default, and for a
  `copy_from` value that holds a variable (BuildKit refuses one there). `resolved_from_arg_default` is `true` when the
  image comes from an ARG default. `pinned_by_digest` is then for the default, and a build can replace it with
  `--build-arg`. Only a full `sha256`, `sha384` or `sha512` digest pins an image.
- `external_images`: the counts of all those images, and the list of images that no digest pins. `instruction` is `FROM`,
  `COPY` or `RUN`.
- `dependency_locks`: the lock files by ecosystem, and each manifest with no lock file beside it. Files in
  `node_modules` and `vendor` are ignored. A workspace member can
  have its lock file in a parent directory, so `lock_file_in_parent` shows the nearest one. pip has no separate lock
  file, so `requirements_files` lists those files without a decision.
- `terraform`: for each directory, `required_version`, `required_providers`, and whether `.terraform.lock.hcl` exists.
  `.tf.json` files are not read.

`COPY --from=` and `RUN --mount=...,from=` can also name a build context that the build command supplies
(`--build-context`). The file alone does not show the difference, so such a name is recorded as an image that is not
pinned.

Not covered: the image in a `# syntax=` line, and images in `ONBUILD` instructions.

`contents_status` is `read`, `incomplete` or `not_collected`. When it is `incomplete`, `content_limits` shows if a limit
was reached, and the counts are `null`. A reached limit does not fail the run.

The fetcher keeps no other file content, because it can hold secrets. Of a COPY or RUN line, it keeps only the `from`
value.

### Container users

`container_users` shows the user that the image of each Dockerfile runs as:

- `dockerfiles`: for each Dockerfile, `user`, `runs_as_root`, the `line` and text (`reference`) of the USER
  instruction, and `source`:
  - `user_instruction`: the last USER of the last stage.
  - `earlier_stage`: that stage has no USER, and the stage that it builds on has one.
  - `base_image`: no USER in the file. The base image decides, and the file does not say how, so `runs_as_root` is
    `null`. Images such as `python` and `node` run as root unless a Dockerfile changes it.
  - `scratch`: no USER, and the image is built on `scratch`. `runs_as_root` is `true`.
- `non_root_count`, `root_count`, `user_not_known_count`: the counts. They are `null` when a Dockerfile was not read.
- `root`, `user_not_known`: the paths of those Dockerfiles.

`runs_as_root` is `true` for `root`, uid `0`, an empty user name and `ContainerAdministrator`. It is `null` when the user
is not known: a variable with no value in the file, text that is not a plain account name (such as `{{ app_user }}` in
a template), or an earlier stage with an `ONBUILD USER`. When the user comes from an ARG default,
`resolved_from_arg_default` is `true`, and a build can replace it with `--build-arg`. A validator that needs every image
to run as a non-root user checks that `non_root_count` equals `dockerfiles_count` and is above `0`. Zero `root_count` alone also describes a
project with no Dockerfile. A file such as `Dockerfile.go` or `Dockerfile.sh` is taken for a code file and is not read.

This is the user that the image is built with. A runtime setting (`docker run --user`) or a build of a different stage
(`--target`) can change it.

## Exit codes

- `0` — success
- `1` — required env var missing, API error, or a file that could not be read. In the last case `status` is still
  `success`, the other evidence is complete, and `metadata.api_failures` lists each failed read.
