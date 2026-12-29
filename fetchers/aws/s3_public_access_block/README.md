# aws_s3_public_access_block

Account-level S3 Block Public Access, and for every bucket its own block
settings plus whether its policy makes it public — measured against an
allowlist of buckets that are public on purpose.

This exists because account-level BPA had been switched off to host a public
site from S3, and that only surfaced during a GuardDuty finding review. The
point is not to forbid a public bucket; it is to make each one an explicit,
recorded exception rather than something nobody remembers deciding.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "s3control:GetPublicAccessBlock",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `public_bucket_allowlist` | `S3_PUBLIC_BUCKET_ALLOWLIST` | (empty) | Comma-separated bucket names that are public on purpose. An allowlisted bucket is **still reported as public** — it only leaves `public_not_allowlisted`. |

## Three distinctions that matter

| Situation | What the evidence says |
|---|---|
| No BPA configuration at all | `bucket_bpa: null`, `bucket_bpa_configured: false`. Not the same as four flags set to `false`, and neither is a collection failure. |
| No bucket policy at all | `policy_is_public: false`, `status: not-public`. A bucket with no policy cannot be made public by one. |
| Policy status could not be read | `status: unknown`, counted in `buckets_unreadable`, **not** in `public_not_allowlisted`. A lookup that failed is not a bucket that passed. |

So a validator should check `account_bpa_full` is true **or** both
`public_not_allowlisted` and `buckets_unreadable` are zero. Checking only
`public_not_allowlisted` would pass an account whose buckets could not be read.

## Scope

Bucket naming is global, so the evidence file is named per profile with no
region (`aws_s3_public_access_block_<profile>.json`) and one run covers every
bucket in the account, however many regional targets a manifest fans out to.
The per-bucket calls follow AWS's cross-region redirect, so a bucket outside
the run's region is still read.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/s3_public_access_block/fetcher.py
```
