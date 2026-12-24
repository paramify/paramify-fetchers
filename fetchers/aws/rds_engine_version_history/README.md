# aws_rds_engine_version_history

The engine version each RDS instance and Aurora cluster has run over time,
rebuilt from snapshot metadata.

RDS keeps its own event log for 14 days only. Auditors ask for upgrade history
across the whole period, which means it has to be reconstructed — by hand from
snapshot metadata, which is what this replaces. Run it every few days and the
history lives in uploaded evidence for as long as evidence is kept, regardless
of what RDS still remembers.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBClusterSnapshots"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `lookback_days` | `RDS_HISTORY_LOOKBACK_DAYS` | `400` | A full annual period plus the assessment. Longer than any automated-snapshot retention, so the oldest entries come from manual and AWS Backup snapshots. A non-numeric value stops the run with `bad_config`. |

## Reading the output

`timeline` holds one entry per version *change*, not one per snapshot — a daily
automated snapshot would otherwise produce hundreds of identical rows. Each
entry records the version, the creation time of the first snapshot seen on it,
and which snapshot type that was.

Snapshot identifiers are read but never written. Snapshot names routinely carry
internal naming (environment, tenant, reason for the snapshot) and this repo is
public; the claim needs only the version and when it first appeared.

There is no pass/fail validator for this fetcher — it is history, not a gate.
The one useful check is that every resource you expect has at least one snapshot
in the window, because a resource with none has no history to show.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/rds_engine_version_history/fetcher.py
```
