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

## Exit codes

- `0` — success
- `1` — required env var missing, API error, or a file that could not be read. In the last case `status` is still
  `success`, the other evidence is complete, and `metadata.api_failures` lists each failed read.
