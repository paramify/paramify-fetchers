# aws_cloudhsm_clusters

This fetcher records each AWS CloudHSM cluster in one region. For each cluster,
it records the state, the mode, the network settings, the backup settings, each
HSM with its Availability Zone, and the newest backups. It maps to KSI-SVC-ASM.

The fetcher does not give a pass or fail result. A validator does that.

## Use it with aws_kms_key_rotation

`aws_kms_key_rotation` records the KMS custom key stores that CloudHSM keeps,
and the CloudHSM cluster of each store and key (`cloud_hsm_cluster_id`). This
fetcher keeps `cluster_id` exactly as AWS returns it. Thus a validator can
find the cluster of each custom key store in this evidence, and read its state
and its HSMs.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "cloudhsm:DescribeClusters",
        "cloudhsm:DescribeBackups",
        "ssm:GetParametersByPath"
      ],
      "Resource": "*"
    }
  ]
}
```

The CloudHSM API is `cloudhsmv2` in the AWS CLI, but the IAM actions use the
prefix `cloudhsm`. The fetcher uses `ssm:GetParametersByPath` only to find out
if AWS offers CloudHSM in a region (see below). Without it, a region without
CloudHSM is a failure.

## What the evidence holds

| Field | What it holds |
|---|---|
| `service_status` | `available` (the fetcher read the clusters), `unsupported` (CloudHSM is not in this region) or `read_failed`. |
| `service_status_detail` | The message from AWS when the status is `unsupported`. Otherwise `null`. |
| `results` | One record for each cluster, sorted by `cluster_id`. An empty list when the region has no clusters. `null` when the fetcher could not read the clusters. |
| `results[].hsms` | Each HSM in any state: id, Availability Zone, subnet, ENI id, ENI IPv4 and IPv6 address, state and state message. |
| `results[].hsm_availability_zones` | The different Availability Zones of the HSMs in the state `ACTIVE`. |
| `results[].certificates_present` | For each cluster certificate, `true` when AWS returned it. |
| `results[].backups` | `total` (all backups), `ready` (backups in the state `READY`) and `latest` (the 10 newest backups, newest first). `null` when the fetcher could not read the backups. |
| `summary` | `clusters`, `hsms` (all HSMs, in any state) and `clusters_with_hsms_in_multiple_azs` (clusters with `ACTIVE` HSMs in 2 or more Availability Zones). Each is `null` when the fetcher could not read the clusters. |

Only an HSM in the state `ACTIVE` counts for `hsm_availability_zones` and
`clusters_with_hsms_in_multiple_azs`. An HSM in another state, for example
`DEGRADED`, `DELETE_IN_PROGRESS` or `DELETED`, does not work. Thus a cluster
with one working HSM does not count as a cluster in 2 zones. The fetcher keeps
every HSM in `hsms`, so a validator can see the HSMs that do not work.

The fetcher does not keep the cluster certificates (`ClusterCsr`,
`HsmCertificate`, `AwsHardwareCertificate`, `ManufacturerHardwareCertificate`,
`ClusterCertificate`), the PRECO password or the tags.

## Backups

The fetcher reads all the backups of the clusters that it found, in one call
for all clusters. It counts every backup, but it keeps only the 10 newest
backups of each cluster. A cluster can have hundreds of backups, because
CloudHSM makes a backup each day and keeps it for the retention period.
`backups_per_cluster_limit` in the evidence shows the limit. The fetcher does
not read the backups of deleted clusters.

## Regions without CloudHSM

CloudHSM is not in every region. In such a region, the fetcher cannot connect
to the CloudHSM endpoint. A network failure gives the same message, so the
fetcher then reads the regions where AWS offers CloudHSM. These are in the
public SSM parameter
`/aws/service/global-infrastructure/services/<service>/regions`, which
`aws_discovery_beta` also reads. AWS does not document if the service name in
that path is `cloudhsmv2` or `cloudhsm`, so the fetcher reads both lists.

The fetcher records `service_status: unsupported` and an empty `results` list,
and the run succeeds, only when all of these are true:

- The first `describe-clusters` call failed with `Could not connect to the
  endpoint URL` for a CloudHSM endpoint of the region. The fetcher knows the
  standard endpoint `cloudhsmv2.<region>.amazonaws.com`, the FIPS endpoint
  `cloudhsmv2-fips.<region>.amazonaws.com` and the dual-stack endpoints
  `cloudhsmv2.<region>.api.aws` and `cloudhsmv2-fips.<region>.api.aws`.
- The fetcher could read at least one of the two lists, and no list includes
  the region.

In all other cases, for example a connect timeout or a region that a list
includes, the error is a failure: `results` is `null` and the run fails.

## Failures

A call that fails makes its field `null`, not an empty list. The run then
exits 1. `metadata.partial_failure` and `metadata.api_failures` record each
failed call. If the backups call fails, the fetcher still writes the clusters.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/cloudhsm_clusters/fetcher.py
```
