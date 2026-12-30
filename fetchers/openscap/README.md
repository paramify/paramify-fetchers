# Collect compliance evidence from OpenSCAP

This fetcher reads the result files of your OpenSCAP scans. It shows if your servers follow a security baseline, such as a DISA STIG or a CIS benchmark. It only reads the files. It does not start a scan.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to OpenSCAP.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the source](#test-the-source) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the credential](#change-the-credential)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does each server pass its baseline, and when was it last scanned? | `openscap_benchmark_results` | `EVD-OPENSCAP-BENCHMARK-RESULTS` | None set |

For each server, the evidence gives the profile, the failed rules by severity, the waived rules and the date of its newest scan. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **The person who runs the scans.** Send them the next section.
- **The names of the servers** that must have a result. Use the names that OpenSCAP writes, which are usually the host names.
- **Network access** from the computer that runs the fetcher to the place that keeps the files, port 443. A local folder does not need this.

## Create access

> **For the person who runs OpenSCAP.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need to read the result files of your scans. The fetcher does not change anything.

### 1. Save the results as XML

An HTML report is not sufficient. Add `--results` or `--results-arf` to the scan command, for example:

```bash
oscap xccdf eval --profile <profile> --results-arf /results/$(hostname)-$(date +%F).arf <datastream.xml>
```

The file name must end in `.xml`, `.xml.gz`, `.arf` or `.arf.gz`. You can keep old files. The fetcher uses only the newest result of each server.

### 2. Choose where the fetcher reads them

Use only one of these:

**A folder.** Copy the files to a folder on the computer that runs the fetcher. It needs no credential, so it is the easiest first test.

**GitLab.** Use this if a GitLab CI job runs the scans.

1. Make the job save the files as [job artifacts](https://docs.gitlab.com/ci/jobs/job_artifacts/). Keep them for longer than the time between two evidence runs.
2. In the project, go to **Settings → Access tokens** and make a [project access token](https://docs.gitlab.com/user/project/settings/project_access_tokens/). Give it the role **Reporter** and the scope **read_api** only. On GitLab.com, this needs a Premium or Ultimate subscription.

**Azure Blob Storage.** Use this if the scans write to a storage container.

1. Make an identity for the fetcher. See [Make the identity](../azure/README.md#1-make-the-identity) on the Azure page. You can use the same one.
2. On the container, go to **Access control (IAM) → Add role assignment**. Give the identity the role [Storage Blob Data Reader](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/storage#storage-blob-data-reader). The role Reader is not sufficient.

### 3. Send back

| Source | Send |
|---|---|
| Folder | The path of the folder |
| GitLab | The address of GitLab, the project path, the name of the job, and the token |
| Azure | The address of the container, the tenant ID, the client ID, and the client secret |

Share the token or the client secret through a password manager, not by email or chat.

The person who collects puts the credential in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). For GitLab, the name is `OPENSCAP_GITLAB_TOKEN`. For Azure, the names are `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`.

## Test the source

The first run is the test. The terminal shows a short message. The full reason is in the evidence file, in `metadata.api_failures`:

| Reason | Cause and fix |
|---|---|
| `Set exactly one of` | No source is set, or more than one. |
| `also needs OPENSCAP_GITLAB_TOKEN` | The token is not in `.env`, or its name is different. |
| `HTTP 401` | GitLab did not accept the token. It is wrong, or its end date is in the past. |
| `was not found, or the token cannot see it` | The GitLab project path is wrong, or the token is for a different project. |
| `no successful run of job` | The name of the job or the branch is wrong, or the job did not succeed. |
| `expired on` | GitLab deleted the artifacts. Run the scan job again, and keep them longer. |
| `DefaultAzureCredential failed to retrieve a token` | The Azure values are missing or wrong. |
| `HTTP 403` | The identity or the token does not have the role in step 2. |

If the run is successful but `files_found` is `0`, the source has no file with a correct name.

## Add it and run it

The TUI does not show the settings for the source, so set them with a command.

1. Add the fetcher to a manifest:

   ```bash
   paramify manifest new scans     # skip this if you have the manifest
   paramify manifest add openscap_benchmark_results -f scans
   ```

2. Set the source. Use only one of these groups:

   ```bash
   # A folder
   paramify manifest set-platform-config openscap results_dir=/path/to/results -f scans
   ```

   ```bash
   # GitLab
   paramify manifest set-platform-config openscap gitlab_url=https://gitlab.example.com -f scans
   paramify manifest set-platform-config openscap gitlab_project=example-group/app -f scans
   paramify manifest set-platform-config openscap gitlab_job=openscap-scan -f scans
   paramify manifest set-secret openscap_benchmark_results gitlab_token OPENSCAP_GITLAB_TOKEN -f scans
   ```

   ```bash
   # Azure Blob Storage
   paramify manifest set-platform-config openscap results_container_url=https://account.blob.core.windows.net/scan-results -f scans
   paramify manifest set-passthrough openscap AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET -f scans
   ```

3. Set the servers that must have a result, and the maximum age of a scan in days:

   ```bash
   paramify manifest set-config openscap_benchmark_results expected_targets=web-01,web-02 -f scans
   paramify manifest set-config openscap_benchmark_results max_age_days=35 -f scans
   ```

4. Run it:

   ```bash
   paramify run manifests/scans.yaml
   ```

You can do steps 3 and 4 in the TUI. Press `e` on the fetcher for step 3. Press `2`, then `ctrl+r` for step 4.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Set the two values in step 3.** Without them, the evidence does not show missing servers or old scans. The fields are `null`.
- **GitLab branch.** The fetcher reads the default branch of the project. For a different one, set `gitlab_ref`.
- **Part of a source.** Set `results_prefix`, for example `scans/`, to read only the paths that start with it.
- **Azure Government.** Set `AZURE_AUTHORITY_HOST` to `https://login.microsoftonline.us`, and add its name to the `set-passthrough` command.
- **A failed rule does not fail the run.** The run fails when a file is not readable, because that file could hold a newer result.

For limits and how the counts work, see [the details](DETAILS.md).

## Change the credential

Make a new GitLab token or Azure client secret, change it in `.env`, and run the fetcher. Then delete the old one.
