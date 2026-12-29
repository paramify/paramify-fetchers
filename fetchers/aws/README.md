# AWS

These fetchers read the configuration of your AWS accounts: IAM, encryption, network, logging, backup, vulnerability scanning and more. They only read. They sign in with your normal AWS login, so you do not create an API token.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to AWS.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

There are more than 100 AWS fetchers. Start with a few for the KSIs that you need. This table shows good first choices:

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do the root account and all IAM users have MFA? | `aws_iam_mfa_status` | `EVD-IAM-MFA` | IAM-APM |
| Who and what can get access through IAM roles? | `aws_iam_roles` | `EVD-IAM-ROLES` | IAM-ELP, IAM-SNU |
| Is each S3 bucket encrypted? | `aws_s3_encryption_status` | `EVD-S3-ENC` | SVC-SIN |
| Is each RDS database encrypted? | `aws_rds_encryption_status` | `EVD-RDS-ENC` | SVC-SIN |
| Is CloudTrail on, and how is it set up? | `aws_cloudtrail_configuration` | `EVD-CLOUDTRAIL-CONFIG` | MLA-OSM, CMT-LMC |
| Is GuardDuty on, and what does it watch? | `aws_guard_duty` | `EVD-GUARD-DUTY` | MLA-RVL |
| What traffic do the security groups let in? | `aws_security_groups` | `EVD-SECURITY-GROUPS` | CNA-RNT, CNA-MAT |
| Are the backups set up, and are they tested? | `aws_backup_validation` | `EVD-BACKUP-VALIDATION` | RPL-ABO |

To see them all, open the [full list](REFERENCE.md), or open `paramify tui`, press `/` and type `aws`. To start from a KSI, see [Find the fetchers for a KSI](../../docs/ksi_mapping_guide.md).

Not sure which services an account uses? `aws_discovery_beta` lists them. It makes no evidence. See [Discovery](../../docs/discovery.md).

## Before you start

- **A person who can create an IAM role or a permission set** in the AWS account.
- **boto3.** The fetchers use it to call AWS. The default install includes it. If a fetcher says that boto3 is not installed, run `pip install -e '.[aws]'` in the clone.
- **The `aws` command**, to sign in on a computer and to test the access. Install [the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), version 2. One fetcher, `aws_backup_recovery_high_availability`, also needs it to collect, together with [jq](https://jqlang.org/download/).
- **The account numbers and regions** that are in scope for your program.

## Create access

> **For the AWS administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need read-only access to the AWS accounts in scope. The fetchers do not change anything in AWS.

Choose where the fetchers run:

| Where | Use | Stored key? |
|---|---|---|
| A person's computer | [Option A: IAM Identity Center](#option-a-iam-identity-center-on-a-computer) | No |
| A server or container in AWS | [Option B: an IAM role](#option-b-an-iam-role-in-aws) | No |
| A server outside AWS | [Option C: an access key](#option-c-an-access-key) | Yes. Avoid it if you can. |

### Required permissions

The AWS managed policy `ReadOnlyAccess` covers the fetchers. It is broader than necessary: it also lets the user read stored data, such as the objects in S3 buckets. For least privilege, make a custom policy with only the read actions of the services that you collect from. To see which AWS commands a fetcher runs, open its `fetcher.sh` or `fetcher.py` in this folder.

Four fetchers need more than a policy in the account:

- `aws_organizations_scp` needs access through the organization's management account. See [Organizations SCPs](organizations_scp/README.md).
- `aws_config_inventory` needs AWS Config and an aggregator. See [AWS Config inventory](config_inventory/README.md).
- `aws_centralized_config_rules` needs AWS Config and an aggregator too. The same [recording and aggregator steps](config_inventory/README.md) apply. `paramify describe aws_centralized_config_rules` lists its permissions.
- `aws_securityhub_standards_findings` needs the Security Hub administrator account and its aggregation Region to cover every account. Add one target for each standard, not for each account.

### Option A: IAM Identity Center, on a computer

**The administrator** gives the person a read-only permission set on each account, then sends them:

- the AWS access portal URL, and the region of IAM Identity Center
- the account numbers, and the name of the permission set

None of these is a secret.

**The person who collects** makes one profile for each account. A profile is a saved name for one AWS login. Run this command and answer the questions:

```bash
aws configure sso --profile commercial
```

AWS docs: [Configure IAM Identity Center authentication with the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sso.html)

The login expires. Sign in again before you collect:

```bash
aws sso login --profile commercial
```

### Option B: an IAM role, in AWS

Attach a read-only role to the place where the fetchers run: an EC2 instance profile, an ECS task role, or an EKS service account (IRSA or Pod Identity). The fetchers find the role automatically. There is nothing to put in `.env`. To run in a container, see the [deployment guide](../../deploy/README.md).

To collect from more accounts, make a read-only role in each one that the first role can assume. Then add a profile with a `role_arn` for each account. AWS docs: [Use an IAM role in the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-role.html)

### Option C: an access key

Create an IAM user with read-only permissions and an access key. Set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_DEFAULT_REGION` in `.env` or in your secret manager. For a temporary key, also set `AWS_SESSION_TOKEN`. Do not put a profile in the targets, because a profile replaces the key.

## Test the access

Run this command on the computer that runs the fetchers. If you use a role or an access key, remove `--profile commercial`.

```bash
aws sts get-caller-identity --profile commercial
```

The answer shows the account number. Make sure that it is the correct account. If the command fails:

| Message | Cause and fix |
|---|---|
| `Your session has expired`, or `Token has expired` | Sign in again with `aws sso login --profile commercial`. |
| `The config profile (…) could not be found` | The profile name is wrong. `aws configure list-profiles` shows the names. |
| `Unable to locate credentials` | You did not sign in, or no role is attached. |
| `InvalidClientTokenId` | The access key is wrong or deleted, or it belongs to a different partition, for example GovCloud. |

A fetcher that lacks a permission fails with `AccessDenied` and gives the action that AWS refused. Add that action to the policy.

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `aws`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **region**, for example `us-east-1`, and the **profile**, for example `commercial`. Select **Save**.
5. Add one target for each account and region that is in scope. Then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new aws     # skip this if you have the manifest
paramify manifest add aws_guard_duty -f aws
paramify manifest add-target aws_guard_duty profile=commercial region=us-east-1 -f aws
paramify manifest add-target aws_guard_duty profile=govcloud region=us-gov-west-1 -f aws
paramify run manifests/aws.yaml
```

> **Caution:** A fetcher reads only the accounts and regions in its targets. With no targets, it reads one: the login and region that your computer or server uses by default. A region that you leave out is not in the evidence, and no message tells you.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

**Targets.** `profile` and `region` are optional on almost all AWS fetchers.

- For a global service, such as IAM, S3 encryption or Route 53, add one target for each account, not for each region. The region only selects the address that the fetcher calls. Set one anyway, because AWS needs it to find the address.
- `aws_ecr_image_inventory` lists the container images that AWS Config does not record. Add one target for each account and region that has private ECR repositories. See [ECR image inventory](ecr_image_inventory/README.md).
- `aws_iam_role_detail` also needs `role`: the name or the ARN of one IAM role. Add one target for each role.
- `paramify describe <fetcher>` shows the settings of a fetcher.

**Changing credentials.** For IAM Identity Center, sign in again. For a role, do nothing. For an access key, create the new key, change it where you store it, test it, then delete the old one.

**Vulnerability findings from Amazon Inspector.** Several fetchers read Inspector:

- [`ecr_image_scanning`](ecr_image_scanning/) reports each repository's scanning configuration and newest image's scan summary, including enhanced continuous and completed manual scans.
- [`inspector_vulnerability_scanning`](inspector_vulnerability_scanning/) reports account enablement and whether active findings exist.
- [`inspector_ecr_findings`](inspector_ecr_findings/README.md) collects detailed active findings, image inventory and coverage as evidence.
- [`inspector_ecr_report`](inspector_ecr_report/README.md) converts the same Inspector APIs to a CSV for a Paramify vulnerability assessment. The existing uploader posts it directly to the intake API. No S3 bucket or KMS key is needed.
- [`inspector_findings_report`](inspector_findings_report/README.md) converts every active Inspector finding (EC2 instances, ECR images, Lambda functions and Lambda code) to a CSV for a Paramify vulnerability assessment. Its `Resource ARN` column matches the `aws_config_inventory` record of each resource, so findings link to Inventory.
