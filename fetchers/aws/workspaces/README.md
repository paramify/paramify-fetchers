# aws_workspaces

This fetcher records Amazon WorkSpaces in one region. It reads the WorkSpaces
directories, the IP access control groups and their rules, and every WorkSpace.

WorkSpaces can be the brokered path for privileged access. Validators join this
evidence with two other fetchers:

- `aws_security_groups`: the rules of each directory's security group
  (`WorkspaceSecurityGroupId` and `WorkspaceCreationProperties.CustomSecurityGroupId`).
- `aws_route53_resolver_dns_security`: DNS Firewall on the VPC of each
  directory (`VpcIds`).

The fetcher keeps the security group IDs and subnet IDs as AWS gives them.
`VpcIds` comes from `ec2 describe-subnets` for the directory's subnets, because
a WorkSpaces directory does not show its VPC.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "workspaces:DescribeWorkspaceDirectories",
        "workspaces:DescribeIpGroups",
        "workspaces:DescribeWorkspaces",
        "workspaces:DescribeClientProperties",
        "ec2:DescribeSubnets",
        "ssm:GetParametersByPath"
      ],
      "Resource": "*"
    }
  ]
}
```

The fetcher calls `ssm:GetParametersByPath` only when it cannot reach the
WorkSpaces endpoint. The call reads the public list of regions that offer
WorkSpaces. Without it, a region that does not offer WorkSpaces fails the run
instead of reading `unsupported`.

## What the evidence holds

| Key | Contents |
|---|---|
| `region_status` | `available`, or `unsupported` when AWS does not offer WorkSpaces in the region. |
| `directories` | One record for each directory: type, state, subnets, VPCs, security group, DNS addresses, IP groups, device access, creation defaults, self-service permissions, SAML and certificate-based authentication, client properties and data transfer settings. |
| `ip_groups` | One record for each IP access control group, with its rules and the directories that use it. |
| `workspaces` | One record for each WorkSpace: directory, user name, state, bundle, subnet, volume encryption, running mode and protocols. |
| `summary` | Counts only. The fetcher gives no pass or fail. |

The fetcher does not collect the directory registration code.

## Clipboard, file transfer and printing

For WorkSpaces Personal, these settings are in Group Policy (Windows
WorkSpaces) or in the agent configuration on the WorkSpace (Linux WorkSpaces).
The WorkSpaces API does not return them. For each such directory, the evidence
shows:

```json
"DataTransferSettings": {
  "Source": "not-available-through-api",
  "ClipboardCopyFromLocalDevice": null,
  "ClipboardCopyToLocalDevice": null,
  "PrintingToLocalDevice": null,
  "FileTransfer": null
}
```

`summary.directories_data_transfer_not_in_api` counts these directories. Show
these settings with other evidence, for example an export of the Group Policy
object that applies to the WorkSpaces OU.

A WorkSpaces Pools directory returns clipboard and printing settings in
`StreamingProperties.UserSettings`. For that directory, `Source` is
`streaming-properties` and the values are `ENABLED` or `DISABLED`.
`FileTransfer` is always null, because no WorkSpaces API returns it.

## Failures

| Situation | What the evidence shows | Exit |
|---|---|---|
| No directories, groups or WorkSpaces | Empty lists, counts of 0 | 0 |
| AWS does not offer WorkSpaces in the region | `region_status: unsupported`, empty lists | 0 |
| A call is denied, throttled or fails | That list (or field) is null, and `metadata.api_failures` names the call | 1 |
| The endpoint cannot be reached in a region that offers WorkSpaces | `directories: null` | 1 |

The fetcher reads every page of each list. A page that fails makes the whole
list null, so a short list never looks complete.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/workspaces/fetcher.py
```

Add one target for each region that you use:

```bash
paramify manifest add aws_workspaces
paramify manifest add-target aws_workspaces profile=<profile> region=us-gov-west-1
```
