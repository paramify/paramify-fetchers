# aws_rds_auto_minor_upgrade

Every RDS DB instance and Aurora / Multi-AZ DB cluster in the region, with its
`AutoMinorVersionUpgrade` flag and `PreferredMaintenanceWindow`.

The claim is the *setting*, nothing more. Whether the engine is actually on a
current minor version is a separate claim and a separate fetcher
(`aws_rds_pending_maintenance`); auto minor upgrade can be enabled for years
while the engine stays several minors behind, because AWS only auto-upgrades to
versions it has marked as auto-upgrade targets.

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
        "rds:DescribeDBClusters"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `exclude_identifiers` | `RDS_EXCLUDE_IDENTIFIERS` | (none) | Comma-separated identifiers left out of the summary counts. An excluded resource keeps its row with `excluded: true`, so the exception stays in the evidence. |

## Reading the output

`auto_minor_version_upgrade` is `null`, not `false`, when the API response
carried no `AutoMinorVersionUpgrade` field. A validator that asserts `== true`
therefore still fails on an unknown, which is the safe direction: an absent
field is not proof of a correct setting.

Aurora cluster members appear twice by design — once as a `cluster` row and once
as an `instance` row carrying `cluster_identifier`. The per-instance setting is
the one AWS actually enforces for Aurora, so both are needed.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/rds_auto_minor_upgrade/fetcher.py
```
