# aws_eks_addon_currency

Each EKS managed add-on's installed version against the version AWS defaults to
for its cluster's Kubernetes version.

Add-ons drift between cluster upgrades because nothing moves them while the
cluster stays put. A cluster can be comfortably inside standard support
(`aws_eks_cluster_version_support`) while `coredns` and `vpc-cni` sit years back.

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
        "eks:ListAddons",
        "eks:DescribeAddon",
        "eks:DescribeAddonVersions"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `policy` | `EKS_ADDON_POLICY` | `default` | `default` = at or above the version AWS marks default for the cluster's Kubernetes version. `latest` = the newest compatible version. Anything else is `bad_config`. |
| `exclude_addons` | `EKS_EXCLUDE_ADDONS` | (none) | Comma-separated add-on names; the row stays with `excluded: true`. |

## Version comparison

Add-on versions look like `v1.14.7-eksbuild.35`. Compared as text,
`v1.14.7-eksbuild.4` sorts *after* `v1.14.7-eksbuild.35`, which would turn a
current add-on into a finding and a stale one into a pass. The fetcher splits
the semantic version and the eksbuild number and compares every part
numerically. `tests/test_aws_eks_addon_currency.py` pins exactly that case.

## Reading the output

`status` has four values and they are not interchangeable:

| `status` | Means |
|---|---|
| `current` | On the newest compatible version. |
| `behind` | Meets the policy but a newer compatible version exists. Informational. |
| `past_threshold` | Below the version the policy requires. This is the finding. |
| `unavailable` | The compatible-version list could not be read, or carried no default. Never read as a pass. |

`available_since` and `days_behind` are always `null` — EKS publishes no release
date for an add-on version.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/eks_addon_currency/fetcher.py
```
