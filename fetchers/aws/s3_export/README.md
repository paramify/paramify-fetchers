# aws_s3_export

Reads the newest file under an S3 prefix and writes it as evidence. Each
target is one prefix, and each target has its own evidence set,
`EVD-S3-EXPORT-<name>`.

For the steps from access to upload, see [Exports in S3](../../../docs/s3_exports_guide.md).

Use it when the runner cannot reach a tool, but the tool (or a
partner who runs it) writes exports to a bucket on a schedule. For example, a
scanner that a partner runs writes its rule list and its scan list as JSON
every three days.

## What the evidence holds

- `content`: the file. JSON stays JSON. JSON Lines and CSV become a list of
  records. Other files (XML, `.nessus`, plain text) stay as text.
- `source`: the bucket, the key, the last-modified time, the size and the
  SHA-256 of the file.
- `summary.age_hours`: the hours since the file was last modified. A validator
  can fail when the exports stop arriving, for example
  `age_hours LESS_THAN 96` for a file written every three days.

## When the run fails

The fetcher does not write empty evidence that passes. The run fails, with
`bad_config`, when:

- No file under the prefix matches the pattern.
- The file is larger than `max_mb` (default 25).
- The file is empty (0 bytes).
- The file is not UTF-8 text, or it does not read as its format.
- A CSV is cut off: inside a quoted cell, or a row has fewer cells than the header.

An access error is `not_authorized`. A throttled call is `rate_limited`. A
download that stops before the end of the file is `target_unreachable`.

## Minimal IAM policy

Give the role read access to the export prefixes only:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::<bucket>",
      "Condition": {"StringLike": {"s3:prefix": ["<prefix>*"]}}
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::<bucket>/<prefix>*"
    }
  ]
}
```

If the bucket uses SSE-KMS, the role also needs `kms:Decrypt` on the key.

## Targets

See `examples/aws_s3_export_run.yaml`. The fields are in `fetcher.yaml`.

## What this fetcher is not for

- **Vulnerability and inventory files for Paramify pipelines.** A scanner's
  findings go to an assessment through a pipeline, not to an evidence set.
- **Files that a validator can only use after parsing.** A large `.nessus`
  file or a compliance export with one row per check needs a fetcher that
  counts the results. This fetcher gives the file as it is.
