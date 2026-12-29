# aws_eks_node_ami_currency

Each EKS managed node group's running AMI release against the latest release
AWS publishes for that AMI type and Kubernetes version, and how many days have
passed since that release was published.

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
        "eks:ListNodegroups",
        "eks:DescribeNodegroup"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "ssm:GetParameter",
      "Resource": [
        "arn:aws:ssm:*::parameter/aws/service/bottlerocket/*",
        "arn:aws:ssm:*::parameter/aws/service/eks/optimized-ami/*"
      ]
    }
  ]
}
```

These are AWS public parameters, owned by AWS — note the empty account field in
the ARN. In GovCloud use `arn:aws-us-gov:ssm:*::parameter/...`.

## Before the first run: check the parameter paths exist

The public parameter paths are **not guaranteed to be identical in every
partition**, which is why they are configurable. Check yours before trusting the
output:

```bash
aws ssm get-parameter --name /aws/service/bottlerocket/aws-k8s-1.32-fips/x86_64/latest/image_version
```

If a path is wrong, the run reports every affected node group as `unavailable`
and lists the exact parameter name in `summary.parameters_not_found` — that is
the first thing to look at when a partition reports everything unavailable. Fix
it with `ami_parameter_paths` rather than by editing the fetcher.

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `max_days_behind` | `EKS_AMI_MAX_DAYS_BEHIND` | `30` | Above this, `status` becomes `past_threshold`. The clock runs from the release's own publication date. |
| `ami_parameter_paths` | `EKS_AMI_PARAMETER_PATHS` | (built-in map) | JSON object, `amiType` → SSM path with `{kubernetes_version}` where the version goes. Merged **over** the built-in map, so it can correct one path or add an `amiType` without replacing the rest. |

Built-in `amiType` coverage: Bottlerocket (x86_64 / ARM_64, each plain, FIPS and
NVIDIA), AL2023 (x86_64 standard / nvidia / neuron, ARM_64 standard) and AL2
(x86_64, ARM_64, x86_64 GPU). An `amiType` outside that map is listed in
`summary.ami_types_without_a_parameter_path`.

## Comparing release versions

Two shapes, and the difference decides the verdict:

| Shape | Example | Rule |
|---|---|---|
| Bottlerocket | `1.37.0-6a2d0e4e` | The suffix is a build hash. Two builds of `1.37.0` are the same release. |
| AL2023 / AL2 | `1.32.0-20250301` | The suffix is a date stamp. `20250101` really is older than `20250301`. |

So the dotted part is always compared numerically, and the suffix only when both
sides are numbers. Comparing them the same way would make one of the two wrong.
`tests/test_aws_eks_node_ami_currency.py` pins both.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/eks_node_ami_currency/fetcher.py
```
