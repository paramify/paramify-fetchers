# Writing a pipeline fetcher

Most fetchers write evidence that a person reads. A **pipeline fetcher** writes
data that a Paramify pipeline reads and processes. An inventory fetcher feeds an
inventory pipeline, which builds Inventory items. The fetcher declares this in a
`pipeline:` block in its `fetcher.yaml`. The uploader then sends its file the way
a pipeline needs it, and tells you when the pipeline did not run.

Today most pipeline fetchers are inventory fetchers. To run one, see
[Running an inventory fetcher](inventory_fetchers_guide.md). A scan report can
also have the block, to name its asset ID column (`asset_id_field`). It still
goes to an assessment with `paramify issues upload`. The design and its
reasons are in [Pipeline fetchers design](pipeline_fetchers_design.md).

**You need:** [the repo installed](../README.md#install) · a fetcher to write
([copy the template](../fetchers/_template_inventory/)).

---

## 1. Add the `pipeline:` block

```yaml
kind: inventory
pipeline:
  type: inventory
  id_scheme: sophos-endpoint-id
```

| Key | Required | Meaning |
|---|---|---|
| `type` | yes | The Paramify pipeline that reads the file: `inventory`, `vulnerability` or `configuration`. An inventory fetcher uses `inventory`. |
| `id_scheme` | yes | The format of the asset ID, in lowercase words joined by hyphens. Pick one from [the list below](#the-id-scheme-list). |
| `asset_id_field` | not for inventory | Only for a scan report: the column of the scanner's file that holds the asset ID. |
| `preset` | reserved | The schema refuses it. |

An inventory fetcher (`kind: inventory`) must have the block with `type:
inventory`. An evidence fetcher (`kind: evidence`, or no `kind`) and a discovery
fetcher refuse it. You do not declare the data path or the unique ID: they are
always `payload.data` and `unique_asset_identifier`.

`paramify describe <fetcher>` shows the block. When the runner collects, it
copies the block into the output file as `metadata.pipeline`, and the uploader
reads it from there.

## 2. Write the records

Each record under `payload.data` has these fields:

| Field | Rule |
|---|---|
| `unique_asset_identifier` | Required, non-empty, and unique in the file. Use the asset's own stable ID, in the format of your `id_scheme`. Never use a display name. |
| `asset_type` | Required, a non-empty string such as `endpoint`, `s3_bucket` or `repository`. Paramify derives each record's parent component from it. |
| Other fields | Your choice. Keep the same keys on every record, with `null` for a missing value. |

A pipeline preset maps one field at a time, so put what you want mapped at the
top level of the record as plain values. A list or nested object can stay as an
extra, but add a flat copy of any value that a preset should map, such as
`primary_ip_address`.

The output is all or nothing. If any page or record fails, write no records and
exit non-zero. The uploader never sends an incomplete inventory. The
[template](../fetchers/_template_inventory/fetcher.py) does this for you.

`paramify evidence <file>` checks the records and counts them by `asset_type`.

## 3. What the uploader does for you

When `paramify upload` finds a file from a pipeline fetcher, it:

- **Sends it in a batch.** Paramify's inventory pipeline runs only on a file in
  an approved batch. A direct upload is stored and builds nothing. With no
  artifact request on the channel, the upload makes an evidence-level batch on
  the set. A `delivery: direct` or `no_request: direct` inherited from
  `run.paramify` is ignored, and `paramify validate` notes it; on the entry
  itself it is an error. If an earlier upload sent the run's files direct, the
  next upload sends them again in a batch, so the pipeline runs.
- **Sends the whole envelope**, even when your uploader config sets
  `artifact_payload: payload`. The pipeline reads `payload.data`.
- **Approves the batch on submit.** Each new batch takes the entry's
  `approval`, which defaults to `SUBMISSION`, so the pipeline runs even when
  the set itself approves `MANUAL`. The uploader warns when the entry (or a
  batch it resumes) approves `MANUAL`, and says `SUBMITTED: waiting for
  approval; the pipeline has not run` when a batch is not approved. It never
  changes the set's approval rule.
- **Sends the file when the set has validators.** A validator on the set does
  not refuse the upload. The batch still takes the entry's `approval`, which
  defaults to `SUBMISSION`, so it approves on submit. A validator holds the
  batch only when the entry is `SUBMISSION_WITH_PASSING_VALIDATORS`.
  `paramify validate` still refuses a registry validator that targets a
  pipeline set. The uploader never removes a validator.

  The plan gives a warning that names the validators. Validators can FAIL on
  a large pipeline file. A FAIL counts against the solution capability. When
  the batch approves only on passing validators, the plan says
  `→ pipeline runs only if they pass`.
- **Sends direct only when the workspace has no batches**, and says so: `sent
  direct: this workspace has no batches; the pipeline runs the pre-batch way`.
  There is no batch to approve, so `--json` shows `pipeline.approved: null`.
  `approved: false` means a batch is `SUBMITTED` and waits for a person.

A good upload ends with `APPROVED: pipeline runs now; check Monitoring →
Inventory`. The uploader cannot see the pipeline itself, so check Inventory.

## 4. Set up and test

1. Copy the template and fill in the block, the records and the README.
2. Add the fetcher to a manifest and run it ([steps 1 and 2 of the inventory
   guide](inventory_fetchers_guide.md#1-run-it)).
3. Run `paramify preset <fetcher>` for the settings to enter in Paramify
   ([details](cli_guide.md#paramify-preset-fetcher)):
   - `-f manifest.yaml` reads the runs from that manifest's `run.output_dir`.
   - `-o DIR` / `--output-dir DIR` finds the newest run in `DIR` instead.
   - `--json` prints the same settings as data.
   - In the TUI, select the entry in the manifest list on the **Fetchers** tab and press `P` to open the same sheet.
4. Run `paramify validate`, then `paramify upload --plan`.

<details><summary>Copy the commands</summary>

```bash
paramify validate manifest.yaml
paramify preset <fetcher> -f manifest.yaml
paramify upload --plan
```
</details>

## The ID scheme list

An inventory fetcher and a scan fetcher with the same `id_scheme` can be linked
in Paramify. `paramify preset` lists the other fetchers that share a scheme. A
new scheme must be added to this list. A fetcher whose scheme is missing from
this table fails a test (`test_every_id_scheme_is_in_the_guide`), so add the row
in the same change.

| Scheme | ID format | Fetchers |
|---|---|---|
| `github-repository-url` | The repository's REST URL, built from its numeric id. The alert reports carry the same value in their `Asset ID` column | `github_repository_inventory`, `github_dependabot_report`, `github_code_scanning_report`, `github_secret_scanning_report` |
| `sophos-endpoint-id` | The Sophos Central endpoint id | `sophos_endpoint_inventory` |
| `crowdstrike-device-id` | The Falcon host ID: the sensor's agent ID, 32 hex characters, in lowercase. The hosts API calls it `device_id` and Spotlight calls it `aid`. It is the `Host ID` column of `crowdstrike_spotlight_vulnerability_report` | `crowdstrike_host_inventory`, `crowdstrike_spotlight_vulnerability_report` |
| `aws-arn` | The resource's ARN. A Config resource type with no ARN gets `aws-config:<partition>:<account>:<region>:<type>:<resource id>` instead, which matches no other fetcher. A Qualys VMDR finding on an EC2 instance carries the instance's ARN in the `Cloud Resource ID` column of `qualys_vmdr_vulnerability_findings` | `aws_config_inventory`, `aws_inspector_findings_report` (scan report, `Resource ARN` column) |
| `aws-ecr-image` | One image in one private ECR repository: `<account>/<region>/<repository>@<digest>`. The digest is that of the platform image, not of a multi-architecture index. An Inspector finding carries the same value in the `Asset ID` column of `aws_inspector_ecr_report` | `aws_ecr_image_inventory`, `aws_inspector_ecr_report` (scan report, `Asset ID` column) |
| `azure-resource-id` | The Azure resource id in lowercase, because Azure resource ids are case-insensitive and Defender for Cloud, ARM and Resource Graph do not always agree on the casing. A Defender vulnerability finding carries the same lowercase id in the `Asset ID` column of `azure_defender_vulnerability_report` | `azure_asset_inventory`, `azure_defender_vulnerability_report`, `azure_defender_sql_vulnerability_report` (`Asset ID`) |
| `wiz-resource-id` | The Wiz resource id (`cloudResourcesV2` `id`), one format on every cloud. A Wiz vulnerability finding carries the same id as `vulnerableAsset.id`, the `Asset ID` column of `wiz_vulnerability_findings` | `wiz_inventory` |
| `qualys-host-id` | The Qualys host ID (`HOST/ID` in the host list), a number unique in one Qualys subscription. A Qualys VMDR finding carries the same ID in the `Host ID` column of `qualys_vmdr_vulnerability_findings` | `qualys_host_inventory` |
| `tenable-asset-uuid` | The Tenable asset UUID (`asset.uuid`), a stable identifier assigned by Tenable VM to each asset. It is the `asset_uuid` column of `tenable_vuln_export` | `tenable_vuln_export` |
| `qualys-webapp-id` | The Qualys WAS web application ID (`webApp.id` on each finding), a number unique in one Qualys subscription. No inventory fetcher reads web applications yet | `qualys_was_findings` (scan report, `ServiceResponse.data.Finding.webApp.id`) |
| `s3-export-id` | Whatever the target's `id_field` holds: the source tool's own asset ID, read from a file the tool exports to S3. Each target can carry a different tool's ID, so link a scan report to it only when both carry the same tool's ID | `aws_s3_inventory` |
| `splunk-asset-id` | The `unique_asset_id` that the Splunk search returns. A finding carries the same value in the `asset_id` column of `splunk_vulnerability_report` | `splunk_inventory`, `splunk_vulnerability_report` |
| `hostname` | The host's name | no fetcher yet |
| `gcp-full-resource-name` | The full resource name Cloud Asset Inventory returns for the resource, such as `//run.googleapis.com/projects/my-project/locations/us-east4/services/api`, exactly as returned (case is kept). No scan report carries it yet | `gcp_cloud_asset_inventory` |

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `kind: inventory` fails validation | Add the `pipeline:` block with `type: inventory` and an `id_scheme`. |
| `direct is not allowed on a pipeline fetcher` | Remove `delivery: direct` or `no_request: direct` from the entry. A pipeline file never goes direct. |
| `a pipeline file never goes direct` on upload, with no `direct` on the entry | The run was made before pipeline entries ignored a `direct` in `run.paramify`. Set `no_request: evidence` on the entry, or remove `direct` from `run.paramify`, then run again. |
| `has N validator(s) …` (a warning) | The upload still sends the file. The batch approves on submit unless the entry's `approval` waits for validators. Validators can FAIL on a large pipeline file. To keep them off the pipeline file, put them on a different evidence set. |
| `approves MANUAL` | Remove `approval: MANUAL` from the entry (new batches then approve on submit), or approve each batch yourself. |
| `SUBMITTED: waiting for approval` | The batch needs a person to approve it. The pipeline has not run. |
| `paramify evidence` reports a problem with `asset_type` | A record has no `asset_type`, or it is empty. Set one on every record. |
