# aws_rds_pending_maintenance

How far behind the newest available minor version each RDS instance and Aurora
cluster runs, and what maintenance AWS already has queued for it.

This exists because `aws_rds_auto_minor_upgrade` cannot prove currency. In the
audit this came from, automatic minor upgrade was enabled on every resource
while production sat three minor versions behind — none of the newer versions
was marked `AutoUpgrade`, so AWS never applied one. The `no_auto_upgrade_target`
summary field names exactly that case.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "rds:DescribeDBEngineVersions",
        "rds:DescribePendingMaintenanceActions"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `max_minor_versions_behind` | `RDS_MAX_MINOR_VERSIONS_BEHIND` | `1` | Above this, `status` becomes `past_threshold`. A non-numeric value stops the run with `bad_config` rather than falling back to the default. |
| `exclude_identifiers` | `RDS_EXCLUDE_IDENTIFIERS` | (none) | Comma-separated identifiers left out of the summary counts; the row stays with `excluded: true`. |

## Reading the output

`minor_versions_behind` counts the `ValidUpgradeTarget` entries AWS offers from
the running version with `IsMajorVersionUpgrade` false. Major-version targets
are excluded, so a resource on the newest minor of an older major reads as
`current` — major upgrades are a planned change, not patching.

`available_since` and `days_behind` are always `null`. RDS publishes no release
date for an engine version, so there is no honest value to put there; how long
a resource has been behind is carried by the Paramify issue opened on the first
failing run.

`status` is `unavailable`, never `current`, when the upgrade-target lookup
failed *or* when AWS did not recognize the running engine version. The two stay
apart in the evidence: a failed call also lands in `metadata.api_failures` and
fails the run, while an unrecognized version does not.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/rds_pending_maintenance/fetcher.py
```
