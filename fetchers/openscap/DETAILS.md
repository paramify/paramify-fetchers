# OpenSCAP fetcher: details

For a person who investigates a result or writes a validator. To set up the fetcher, see the [OpenSCAP page](README.md).

## What it reads

- XCCDF 1.1 and 1.2 results (`--results`) and ARF reports (`--results-arf`), with or without gzip. It ignores OVAL results files (`--oval-results`) and counts them in `files_without_test_results`.
- In a folder, it also reads the subfolders.
- In GitLab, it reads the artifacts of the newest successful run of the job on the branch or tag. It looks through the newest 1,000 successful jobs of the project. Thus it finds a scheduled scan job, even when later pipelines do not run it. The evidence records the job, pipeline and commit.
- It never copies the text of a rule, the content of a check, or a fix.

## How it counts

- Each server counts one time, with its newest result.
- `expected_targets` ignores upper and lower case. While it is not set, `expected_targets_missing` is `null`.
- `max_age_days` is a whole number from 1 to 3650. While it is not set, `targets_scan_older_than_max_age` is `null`. A scan with no date counts as too old.
- `all_targets_pass` is false if a rule has the result `fail`, `error` or `unknown`.
- A file that is not readable fails the run. All the judged fields become `null`, because the file could hold the newest result of a server.

## Limits

| Item | Limit |
|---|---|
| One result file, also after decompression | 256 MiB |
| The GitLab artifacts archive | 512 MiB and 10,000 files |

A larger file fails the run.

## Where credentials go

- The fetcher sends the GitLab token only to `gitlab_url`, never to a host that GitLab redirects to. The address must use https and must not contain a user name or password.
- The fetcher sends the Azure token only to the container.
- For Azure, it uses `DefaultAzureCredential`: the `AZURE_*` variables, a managed identity, or an Azure CLI login. The runner passes the `AZURE_*` variables to this fetcher only when `set-passthrough` names them. Without that, the fetcher finds them only in the `.env` file.
