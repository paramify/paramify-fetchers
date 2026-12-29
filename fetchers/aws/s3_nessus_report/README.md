# aws_s3_nessus_report

Sends the newest `.nessus` scan file under an S3 prefix to a Paramify
vulnerability assessment. The file goes byte for byte as it is in S3, with the
`.nessus` extension, so Paramify reads it with its own Nessus parser.

For the steps from access to upload, see [Exports in S3](../../../docs/s3_exports_guide.md).

This is an **issue report** fetcher (`kind: issue_report`). See
[docs/issue_report_fetchers_guide.md](../../../docs/issue_report_fetchers_guide.md).

Use it when Nessus or Tenable.sc, or a partner who runs it, writes `.nessus`
exports to a bucket. It is a different fetcher from
`aws_s3_vulnerability_report` because the uploader sends each fetcher's files
with one content type, and Paramify picks the parser from the extension.

## Targets

Each target is one prefix. Give each target its assessment:

```bash
paramify assessments select aws_s3_nessus_report --target <name>
```

`pattern` defaults to `*.nessus`.

## When the report is not sent

The fetcher does not parse the file. It checks that the file starts with a
`NessusClientData_v2` element, ends with its closing tag, and has at least one
`ReportHost`. The run fails, and sends nothing, when:

- No file under the prefix matches the pattern.
- The file is not a `.nessus` document, or it is cut off.
- The file has no hosts, and `allow_empty` is not true.
- The download stops before the end of the file (`target_unreachable`).
- The file is older than `max_age_hours` (default 168 hours).
- The file is larger than `max_mb` (default 256).

## Not covered

STIG and other audit results for a CONFIGURATION assessment. This fetcher
sends to a VULNERABILITY assessment only.

## Minimal IAM policy

The same as for `aws_s3_export`. See
[aws_s3_export](../s3_export/README.md#minimal-iam-policy).
