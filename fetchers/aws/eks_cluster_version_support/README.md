# aws_eks_cluster_version_support

Each EKS cluster's Kubernetes version measured against the AWS support
calendar: its support status, when standard support ends, and how many days
remain.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "eks:ListClusters",
        "eks:DescribeCluster",
        "eks:DescribeClusterVersions"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `min_days_before_end_of_standard_support` | `EKS_MIN_DAYS_BEFORE_EOS` | `60` | Below this, `status` becomes `past_threshold` even while the version is still in standard support. |
| `support_calendar` | `EKS_SUPPORT_CALENDAR` | (unset) | JSON object keyed by Kubernetes version. Only used when `eks:DescribeClusterVersions` is unavailable. |

### The calendar fallback

`eks:DescribeClusterVersions` is not available in every partition. **Check it in
your target partition before deciding whether you need the fallback:**

```bash
aws eks describe-cluster-versions --output json
```

If that works, leave `support_calendar` unset and the fetcher uses AWS's own
dates. If it does not, set `support_calendar` to a JSON object like:

```json
{
  "1.31": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2026-11-26"},
  "1.32": {"status": "STANDARD_SUPPORT", "end_of_standard_support": "2027-03-23", "release_date": "2026-01-23"}
}
```

Every row then records `reference_source: config` instead of `api`, because
dates from a hand-maintained map and dates from AWS are not the same evidence,
and an assessor should be able to tell which they are reading.

With neither source available the run fails and every cluster is `unavailable`.
It never reads as `current`.

## Deliberately out of scope

`eks:ListInsights` (category `UPGRADE_READINESS`) is not collected. It answers a
different question — whether an upgrade would break — and this fetcher proves
one claim: the running version is inside standard support with margin left.
Mixing them would need another IAM permission and would make a failure here
ambiguous. It belongs in its own fetcher.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/eks_cluster_version_support/fetcher.py
```
