# Exports in S3

Some tools cannot be reached from the computer that runs the fetchers. A scanner that a partner runs is one example. A system behind another team's network is another. Often the tool, or the partner, writes its exports to an S3 bucket on a schedule. These four fetchers read the newest file under a folder of that bucket and send it to Paramify. They only read.

New to the fetchers? Start with the [README](../README.md#install). This page covers only what is specific to exports in S3.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Set up Paramify](#set-up-paramify) · [Settings and limits](#settings-and-limits)

## What you get

Each fetcher takes **targets**. A target is one folder (a prefix) in a bucket. Each run reads only the newest file in the folder.

| Question | Fetcher | Where it goes |
|---|---|---|
| What is in the newest export, and when did it arrive? | `aws_s3_export` | Its own evidence set for each target, `EVD-S3-EXPORT-<name>` |
| Which assets does the tool know about? | `aws_s3_inventory` | An inventory pipeline, through its own evidence set for each target, `EVD-S3-INVENTORY-<name>` |
| Which vulnerabilities did the scanner find (CSV)? | `aws_s3_vulnerability_report` | A vulnerability assessment for each target |
| Which vulnerabilities did the scanner find (`.nessus`)? | `aws_s3_nessus_report` | A vulnerability assessment for each target |

These fetchers have no KSIs of their own. The file decides what the evidence shows. Map each evidence set to its solution capabilities in Paramify.

Use `aws_s3_export` for files that support a control, such as a risk-acceptance list or a scan schedule. Its evidence has `summary.age_hours`, so a validator can fail when the exports stop arriving. For the exact fields, see each fetcher's page: [aws_s3_export](../fetchers/aws/s3_export/README.md), [aws_s3_inventory](../fetchers/aws/s3_inventory/README.md), [aws_s3_vulnerability_report](../fetchers/aws/s3_vulnerability_report/README.md), [aws_s3_nessus_report](../fetchers/aws/s3_nessus_report/README.md).

## Before you start

- **The person who writes the exports.** This is often a partner. You agree the folders and the files with them. See [Agree the exports](#1-agree-the-exports).
- **A person who can change the bucket's access** or create an IAM role in its AWS account.
- **The AWS login** that the fetchers use. These fetchers use the same login as the other AWS fetchers. That is IAM Identity Center on a computer, an IAM role in AWS, or an access key. They do not need the `aws` and `jq` commands.

## Create access

### 1. Agree the exports

> **For the person who writes the exports.** Someone in your organization wants to send your exports to Paramify. Paramify is their compliance tool. The fetchers read the newest file in each folder. They do not change or delete anything.

Agree these things:

- **One folder for each kind of export.** For example, `scanner/vuln-detail/` and `scanner/accept-risk-rules/`. Do not put two kinds of export in one folder, or set a `pattern` for each target.
- **One complete file for each export.** The fetchers read only the newest file. If one export is split into several files, they read only the last one.
- **The date in the file name.** For example, `2026-12-27.csv`. This makes the history easy to read. The fetchers use the time that S3 records, not the name.
- **No old files under the folder.** The fetchers also read the subfolders of the folder. A dated subfolder for each run, such as `scanner/2026-12-28/`, works. Do not move old exports into a subfolder such as `archive/`. The move gives an old file a new time, and the fetcher then reads it as the newest file.
- **How often a file arrives.** You use this to set `max_age_hours`.
- **For a vulnerability report: all open findings in each file.** Use a cumulative export of everything in scope, not one scan. Paramify can then close the findings that are gone. See [Set up vulnerabilities](#vulnerabilities).
- **The format.** CSV, JSON, JSON Lines, or `.nessus`. The files must be UTF-8 text. The fetchers do not read compressed files.

### 2. Give the fetchers read access

> **For the AWS administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../README.md). They need to read the exports in one folder of a bucket. The fetchers only list and read objects.

Give the login that the fetchers use this policy. Replace `<bucket>` and `<prefix>`. Add one pair of statements for each folder, or use a shorter prefix that covers all of them.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::<bucket>",
      "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::<bucket>/<prefix>*"
    }
  ]
}
```

- `s3:ListBucket` finds the newest file. The condition limits it to the folder.
- `s3:GetObject` reads that file.
- If the bucket uses a KMS key that you manage (SSE-KMS), also give `kms:Decrypt` on that key.
- Is the bucket in a different AWS account from the login? Then the bucket policy must also allow these actions for the login.

Then send back the bucket name, the folders, and the AWS region of the bucket.

## Test the access

Use the same login that the fetchers will use. Replace the profile, bucket and folder:

```bash
aws s3 ls s3://<bucket>/<prefix> --recursive --profile <profile>
```

The command lists the files in the folder and its subfolders. The fetcher reads the newest file that matches the pattern. Make sure that no old export is in a subfolder.

| Result | Cause and fix |
|---|---|
| A list of files | The access works. |
| Nothing | The folder is empty, or the prefix is wrong. A prefix usually ends with `/`. |
| `AccessDenied` on ListObjectsV2 | The policy does not give `s3:ListBucket` on this prefix. |
| `AccessDenied` when the fetcher reads the file | The policy does not give `s3:GetObject`, or the login cannot use the bucket's KMS key. |
| `NoSuchBucket` | The bucket name is wrong. Use the name alone, without `s3://`. |
| `PermanentRedirect` | The bucket is in another region. Set `region` on the target. |

## Add it and run it

Each target needs a `name`, the `bucket` and the `prefix`. The name is permanent, because it sets the evidence set. A new name sends the evidence to a new evidence set. Use lowercase words joined by hyphens, for example `scanner-vulns`.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `aws_s3`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **name**, the **bucket** and the **prefix**. For `aws_s3_inventory`, also enter the **id_field** and the **asset_type** (see [Inventory](#inventory)). Select **Save**.
5. Add one target for each folder. Then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new s3-exports     # skip this if you have the manifest
paramify manifest add aws_s3_export -f s3-exports
paramify manifest add-target aws_s3_export name=scanner-scan-list bucket=partner-exports prefix=scanner/scans/ 'pattern=*.json' -f s3-exports
paramify manifest add aws_s3_vulnerability_report -f s3-exports
paramify manifest add-target aws_s3_vulnerability_report name=scanner-vulns bucket=partner-exports prefix=scanner/vuln-detail/ max_age_hours=96 -f s3-exports
paramify run manifests/s3-exports.yaml
```

To sign in with a named profile, add `profile=<profile>` to each target. Without it, the fetchers use the default login of the computer or server.

A full example manifest is in [examples/aws_s3_export_run.yaml](../examples/aws_s3_export_run.yaml).

## Set up Paramify

### Evidence

Upload the run with `paramify upload -f manifests/s3-exports.yaml`. See [Upload to Paramify](uploader_guide.md#4-upload). Each target of `aws_s3_export` goes to its own evidence set.

To fail when the exports stop arriving, add a validator on `summary.age_hours`. For example, for a file that arrives every three days, require `age_hours` to be less than 96. See [Validators](validators_guide.md).

### Inventory

`aws_s3_inventory` needs two settings on each target:

- **`id_field`**: the column (CSV) or key (JSON) that holds each asset's own ID, such as a host ID. Never use a display name. It becomes `unique_asset_identifier`.
- **`asset_type`**, **`asset_type_field`**, or both: a fixed type such as `endpoint`, or the column that holds each asset's type. With both, the fixed type is used when the column is empty.

If a JSON file holds its list inside an object, set `records_path` to the list, for example `response.computers`.

Then:

1. Run the fetcher once.
2. Run `paramify preset aws_s3_inventory -f manifests/s3-exports.yaml`. It shows the values to enter, and the evidence set of each target.
3. Build one inventory pipeline with those values. See [Set up the pipeline](inventory_fetchers_guide.md#3-set-up-the-pipeline-once).
4. Attach the pipeline to the evidence set of each target.
5. Run `paramify upload -f manifests/s3-exports.yaml`.

> **Caution:** Paramify reads the file as the whole list of assets. An asset that is not in the newest file is archived. A record with no ID, or two records with the same ID, stop the fetcher. It sends no records and the run fails.

### Vulnerabilities

Each target of `aws_s3_vulnerability_report` or `aws_s3_nessus_report` needs its own vulnerability pipeline in Paramify.

1. **For a CSV:** create a preset in **Resources → Pipeline Presets → Vulnerability & Configuration**. Use the CSV from the run's `issue-reports/` folder as the sample. The fetcher sends the scanner's own columns, so map them as the scanner names them. See [Set up vulnerabilities](splunk_data_guide.md#5-set-up-vulnerabilities-in-paramify) for the steps in the app. **For a `.nessus` file:** Paramify reads it with its own Nessus parser.
2. Create a pipeline for each target in **Implementation → Pipelines → Vulnerability**.
3. Point each target at its pipeline:

   ```bash
   paramify assessments select aws_s3_vulnerability_report -f manifests/s3-exports.yaml \
     --target scanner-vulns --assessment "Scanner vulnerabilities" --close-cycle never
   ```

4. Run and send:

   ```bash
   paramify run manifests/s3-exports.yaml
   paramify issues upload -f manifests/s3-exports.yaml
   ```

**Start with `--close-cycle never`.** With `after_run`, Paramify closes each open issue that the file did not have. That is correct only when each file holds all open findings. An export of one scan holds only that scan's hosts, so `after_run` would close the findings of every other host.

**Check `max_age_hours`.** It stops an old scan from going to Paramify again with today's date. The report fetchers use 168 hours (7 days) when you do not set it. Set it to a little more than the time between two exports. For an export every three days, use 96.

## Settings and limits

| Setting | Fetchers | What it does |
|---|---|---|
| `pattern` | all | Takes only files whose name matches, for example `*.json`. The report fetchers use `*.csv` and `*.nessus` when you do not set it. |
| `max_age_hours` | all but `aws_s3_export` | Fails the run when the newest file is older than this. The report fetchers use 168 when you do not set it. |
| `allow_empty` | `aws_s3_inventory`, report fetchers | Accepts a file with no assets or no findings. Be careful: an empty vulnerability report closes every open issue when the cycle closes. |
| `max_mb` | all | The largest file to read. The default is 25 MB for `aws_s3_export`, 100 MB for `aws_s3_inventory` and 256 MB for the report fetchers. |
| `format` | `aws_s3_export`, `aws_s3_inventory` | How to read the file, when its extension does not say. |
| `region`, `profile` | all | The bucket's region, and the AWS profile to sign in with. |

The fetchers send nothing, and the run fails, when:

- no file in the folder matches the pattern;
- the file is too large, too old, empty, cut off, or not in its format;
- the download stops before the end of the file;
- the login cannot list or read the folder.

Limits:

- **One file for each run.** A run reads only the newest file in each folder.
- **A CSV cut at the end of a row looks whole.** The fetchers find a CSV that is cut inside a cell or between two cells. A CSV that is cut exactly at the end of a row reads as a whole file with fewer rows. A `.nessus` file has a closing tag, so a cut is always found.
- **Text only.** The fetchers do not read compressed or binary files.
- **No STIG or configuration assessments.** The report fetchers send to a vulnerability assessment only.
