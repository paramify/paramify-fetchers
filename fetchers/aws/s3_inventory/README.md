# aws_s3_inventory

Reads the newest asset file under an S3 prefix and writes one inventory record
per asset, for a Paramify inventory pipeline. Each target is one prefix, and
each target has its own evidence set, `EVD-S3-INVENTORY-<name>`.

For the steps from access to upload, see [Exports in S3](../../../docs/s3_exports_guide.md).

This is an **inventory** fetcher (`kind: inventory`). See
[docs/inventory_fetchers_guide.md](../../../docs/inventory_fetchers_guide.md).

Use it when the runner cannot reach a tool, but the tool writes its asset list
to a bucket. For example, an endpoint-protection console exports its computer
list as CSV every day.

## Records

Each record under `payload.data` keeps every field of the file's record, and
gets two more:

| Field | Inventory field | Source |
|---|---|---|
| `unique_asset_identifier` | Unique ID (required) | The value of the target's `id_field` |
| `asset_type` | Parent component (required) | The value of `asset_type_field`, else `asset_type` |

`payload.source` holds the bucket, the key, the last-modified time, the
SHA-256 of the file and its age in hours.

The file can be CSV, JSON Lines, or JSON. For a JSON file whose list is inside
an object, set `records_path`, for example `response.computers`.

## Failure behavior

The pipeline reads the file as the whole estate, so a record that is missing
reads as an asset that is gone. The fetcher withholds every record
(`records_included: false`) and the run fails when:

- No file under the prefix matches the pattern.
- A record has no ID, or two records have the same ID.
- The file has no records and `allow_empty` is not true.
- The file is older than `max_age_hours`, when it is set.
- The file is empty, does not read as its format, or a read fails.
- A CSV row has fewer cells than the header, so the file is cut off.
- The download stops before the end of the file (`target_unreachable`).

## ID scheme

`s3-export-id`: the source tool's own asset ID. Each target can hold a
different tool's ID. Link a scan report to it only when both hold the same
tool's ID.

## Minimal IAM policy

The same as for `aws_s3_export`: `s3:ListBucket` on the bucket, limited to the
prefix, and `s3:GetObject` on the objects under it. See
[aws_s3_export](../s3_export/README.md#minimal-iam-policy).
