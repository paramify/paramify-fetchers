# Checkov

Checkov fetchers scan Terraform, Kubernetes and Bicep/ARM infrastructure-as-code repositories for security misconfigurations. The fetcher clones the target repo via git, runs the `checkov` CLI against it, and writes a findings report with pass/fail/skipped check counts and per-check details. `checkov_bicep` can also download an Azure DevOps TFVC folder instead of cloning; see [its README](bicep/README.md#tfvc-source).

## Prerequisites

The `checkov` CLI must be on the `PATH` of the environment running the fetcher. Install it in its own environment, not the one paramify runs in: checkov pins exact versions of libraries that other fetchers also use, such as boto3, and would hold them back.

```bash
pipx install checkov
```

`checkov_bicep` also needs `pip install -e '.[checkov]'` (azure-identity) in the paramify environment for its Entra sign-in to TFVC.

Checkov is included in the [Docker image](../../deploy/README.md), in its own virtualenv.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `GIT_CLONE_TOKEN` | Yes (private repos) | Git credentials token for cloning (omit for public repos) |
| `CHECKOV_REPO_URL` | Yes | Clone URL of the repository to scan (e.g. `https://gitlab.example.com/group/project.git`) |
| `CHECKOV_CLONE_BRANCH` | No | Branch/ref to clone (default: repo default branch) |

`GIT_CLONE_TOKEN` is declared `per_target` in the fetcher schema — different repos in a single run can use different tokens.

## Supported git hosts

Checkov fetchers work with any git host that supports HTTPS token authentication — GitLab, GitHub, Bitbucket, Azure DevOps, etc. The token is embedded in the clone URL as basic-auth credentials (`oauth2:<token>` for GitLab/GitHub).

**GitLab:** Create a Project Access Token with `read_repository` scope (see [`../gitlab/README.md`](../gitlab/README.md) for steps). The same token works for both the GitLab fetchers and Checkov.

**GitHub:** Create a Personal Access Token (classic) or a fine-grained PAT with `Contents: Read` permission on the target repository.

**Azure DevOps:** Create a PAT with `Code (Read)` scope. Use the clone URL without the `<org>@` prefix (`checkov_bicep` drops it for you).

## Wiring into a manifest

Checkov fetchers are fanout — each target is one repository. Use `add-target` once per repo:

```bash
paramify manifest add checkov_terraform

# First repo
paramify manifest add-target checkov_terraform \
  repo_url=https://gitlab.example.com/group/terraform.git \
  branch=main \
  --secret clone_token=GITLAB_API_TOKEN

# Second repo (can use a different token)
paramify manifest add-target checkov_terraform \
  repo_url=https://gitlab.example.com/group/infra.git \
  --secret clone_token=INFRA_GITLAB_TOKEN
```

For public repos, omit `--secret clone_token`.

## Smoke test

```bash
# Verify checkov is installed
checkov --version

# Verify git clone works (replace with your actual URL and token)
git clone https://oauth2:$GIT_CLONE_TOKEN@gitlab.example.com/group/terraform.git /tmp/checkov-test
ls /tmp/checkov-test/*.tf
rm -rf /tmp/checkov-test
```

## Notes

- Checkov fetchers have a default 1800-second (30-minute) timeout per invocation — scanning large repos with external modules can be slow. Override with `runtime.timeout` in `fetcher.yaml` if needed.
- A `.checkov.yaml` or `.checkov.yml` in the scanned repo is ignored (the run logs a warning), so the repo cannot change which checks run. Set `skip_checks`, `skip_paths` or `external_checks_dir` in the manifest instead. A Checkov config file in the collector's home directory still applies.
- `CHECKOV_SOFT_FAIL` defaults to `true` — IaC findings are recorded as evidence, not treated as fetcher failures. Set `false` if you want a non-zero exit on any finding.
- See `paramify describe checkov_terraform` for the full list of optional configuration fields (skip lists, check allowlists, deep analysis mode, etc.).
