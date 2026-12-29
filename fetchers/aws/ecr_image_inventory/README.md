# aws_ecr_image_inventory

Lists every container image in the private ECR repositories of one AWS account
and region, one record each, for a Paramify inventory pipeline. AWS Config does
not record images, so [`aws_config_inventory`](../config_inventory/README.md)
cannot list them.

This is an **inventory** fetcher (`kind: inventory`). To run it and to set up
the pipeline, follow
[Running an inventory fetcher](../../../docs/inventory_fetchers_guide.md).

It reads **private ECR only**. It does not read ECR Public (`public.ecr.aws`).

## Access

`ecr:DescribeRepositories`, `ecr:ListTagsForResource`, `ecr:DescribeImages` and
`ecr:BatchGetImage`. The AWS managed policy `AmazonEC2ContainerRegistryReadOnly`
has all four.

Each account and region has its own registry. Add one target for each:

```yaml
run:
  fetchers:
    - use: aws_ecr_image_inventory
      targets:
        - profile: prod-reader
          region: us-east-1
        - profile: prod-reader
          region: us-west-2
```

### Reading an index counts as a pull

The fetcher reads the manifest of each multi-architecture index with
`BatchGetImage`. ECR records that read as a pull of the index. It does not
change the pull time of any image in the inventory.

If a lifecycle policy expires images by their last pull (`sinceImagePulled`),
each run makes the indexes look used, so ECR keeps them and their images. The
same is true if the policy archives images by their last pull. To
prevent this, add the fetcher's IAM role to the registry's
[pull-time update exclusions](https://docs.aws.amazon.com/AmazonECR/latest/userguide/pull-time-update-exclusions.html).

## What gets a record

One record for each image digest in each repository.

| In the repository | Record? | Why |
|---|---|---|
| Image with a tag | Yes | |
| Image without a tag | Yes | It can still be pulled by its digest, and scanners report on it. The platform images of a multi-architecture image usually have no tag. |
| Platform image of a multi-architecture image | Yes, one for each platform | Inspector reports findings on this digest. |
| Multi-architecture index (manifest list) | No | It only points to the platform images. Each platform record has the index's tags in `index_tags` and its digest in `index_digests`. |
| The same digest in two repositories | Yes, one for each repository | Each copy has its own repository, tags and findings. `image_digest` is the same on both. |
| Archived image | Yes | It is still stored. `image_status` is `ARCHIVED`. |
| Attestation, signature, SBOM, Helm chart or other artifact | No | It is not software that runs. |

Every digest without a record is in `payload.left_out`, with its `kind`.
`payload.summary.left_out` has the number for each kind.

The fetcher cannot always recognize an attestation or a signature, because
these tools give them the same media types as an image. In two cases, one gets a
record as an image without a tag:

- **`docker buildx`:** only the index tells an attestation from an image. An
  attestation gets a record if its index was deleted or is in the ECR archive.
  `summary.indexes_not_read` has the number of indexes in the archive.
- **cosign:** only the tag tells a signature, attestation or SBOM from an image.
  When you sign or attest an image again, cosign moves the tag to the new one.
  The one it replaced has no tag, so it gets a record.

## Records

Each record under `payload.data` has the same keys, with `null` for a missing
value.

| Field | Source |
|---|---|
| `unique_asset_identifier` | `<account>/<region>/<repository>@<digest>`. Map it to Unique ID |
| `asset_type` | Always `container_image`. Map it to the parent component |
| `name` | The repository and the first 12 characters of the digest |
| `account_id`, `region` | The registry's account and region, from the repository's ARN |
| `repository`, `repository_arn` | The repository |
| `repository_tags` | The AWS tags of the repository, as an object |
| `image_digest` | The digest of the image manifest |
| `image_uri` | The address to pull the image by digest |
| `image_arn` | The ID that Inspector gives the image: the repository's ARN and the digest |
| `image_tags` | The image's own tags |
| `index_tags`, `index_digests` | The tags and digests of the indexes that point to the image |
| `pull_tags` | `image_tags` and `index_tags` in one line of text |
| `platform` | Such as `linux/arm64/v8`, from the index. If the indexes give more than one, all of them in one line of text. `null` when no index gives one |
| `media_type` | The media type of the manifest |
| `size_bytes` | The compressed size in ECR |
| `pushed_at` | When the image was pushed |
| `last_pulled_at` | The last pull that ECR recorded, or `null`. ECR can be up to 24 hours behind |
| `image_status` | `ACTIVE`, `ARCHIVED` or `ACTIVATING` |

A record changes only when one of these changes in ECR:

- The image's tags, status or last pull time.
- The AWS tags of its repository.
- An index that points to it. When an index is archived or deleted, its images
  lose `index_tags`, `index_digests` and `platform`, and its attestations get
  records.

Times are in UTC, and lists are sorted.

There is no filter: every repository in the registry is in the inventory.

## The asset ID

The `aws-ecr-image` ID scheme. The `Asset ID` column of
[`aws_inspector_ecr_report`](../inspector_ecr_report/README.md) has the same
value, so Paramify can link each finding to its image. The account and region
are part of the ID because the same repository and digest can be in more than
one registry.

[`aws_inspector_findings_report`](../inspector_findings_report/README.md) links
its image findings to the repository, not to the image.

## Failure behavior

The output is all or nothing. If a call fails for one repository, or on one
page, the run fails, names the repository and writes no records
(`records_included: false`). The uploader does not send the file. The fetcher
still reads the other repositories. The error shows the first three that failed,
and `payload.metadata.api_failures` in the file names all of them.

- **A repository deleted during the run** is not a failure. Its name is in
  `summary.repositories_deleted_during_run`.
- **No images** is not a failure: the run exits 0 with a warning. The uploader
  does not send an empty inventory.
