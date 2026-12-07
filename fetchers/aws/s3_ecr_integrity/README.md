# S3 and ECR integrity

Reports SHA-256 digest compliance and tag immutability for every ECR repository,
and versioning, Object Lock, and event notification configuration for every S3
bucket in the account.

It never modifies ECR or S3 configuration.

## ECR

For each repository the fetcher records `imageTagMutability` and inspects the
most recently pushed image's digest. A `sha256_compliant: true` result confirms
the image was stored with a `sha256:` digest; `immutable_tags_compliant: true`
confirms the repository is set to `IMMUTABLE`, preventing tags from being
overwritten.

`collection_status: empty_repository` means the repository exists but contains
no images. `collection_status: error` means the image list could not be read;
the run exits non-zero.

## S3

S3 is a global service. All buckets in the account are returned regardless of
the `region` target parameter, which only controls the API endpoint. Each
bucket's actual region is reported in the `region` field.

For each bucket:

- **`versioning_status`** — `Enabled`, `Suspended`, or `Disabled` (never
  enabled). Versioning preserves every object version as a baseline integrity
  control.
- **`object_lock_enabled`** — whether Object Lock was enabled at bucket
  creation. Object Lock cannot be enabled after bucket creation without AWS
  Support involvement.
- **`object_lock_configuration`** — the default retention mode (`GOVERNANCE` or
  `COMPLIANCE`) and period if configured. `null` when Object Lock is disabled or
  no default retention rule is set.
- **`event_notifications.configured`** — `true` when at least one SNS topic,
  SQS queue, Lambda function, or EventBridge rule is registered. Use this as
  evidence that object event telemetry is forwarded (e.g. to Splunk). The
  specific destinations are listed under `topic_configurations`,
  `queue_configurations`, `lambda_function_configurations`, and
  `event_bridge_enabled`.

Per-object checksums (CRC32, SHA-256, etc.) are set at upload time and are not
a bucket-level configuration. They cannot be verified in aggregate without
scanning every object; that is out of scope for this fetcher.

## Permissions

- `sts:GetCallerIdentity`
- `ecr:DescribeRepositories`
- `ecr:DescribeImages`
- `s3:ListAllMyBuckets`
- `s3:GetBucketLocation`
- `s3:GetBucketVersioning`
- `s3:GetObjectLockConfiguration`
- `s3:GetBucketNotificationConfiguration`
