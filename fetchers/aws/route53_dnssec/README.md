# aws_route53_dnssec

This fetcher shows the DNSSEC signing status of each public Route 53 hosted
zone. For each zone, it also lists the key-signing keys (KSKs). The fetcher
records facts and counts. It does not give a pass or fail result.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "route53:ListHostedZones",
        "route53:GetDNSSEC"
      ],
      "Resource": "*"
    }
  ]
}
```

The AWS managed policy `ReadOnlyAccess` also gives these actions.

## What the fetcher reads

1. `aws route53 list-hosted-zones` gives all hosted zones. The fetcher reads
   every page.
2. The fetcher skips private hosted zones, because DNSSEC signing applies only
   to public zones. The summary counts the private zones in
   `private_zones_skipped`.
3. For each public zone, `aws route53 get-dnssec` gives the signing status and
   the KSKs.

## Evidence

Each record in `results` is one public zone:

| Field | Meaning |
|---|---|
| `id`, `name`, `record_count` | The zone ID (without `/hostedzone/`), the zone name and the number of record sets. |
| `dnssec_readable` | `false` when the `get-dnssec` call failed. |
| `serve_signature` | `SIGNING`, `NOT_SIGNING`, `DELETING`, `ACTION_NEEDED` or `INTERNAL_FAILURE`. Only `SIGNING` shows that Route 53 signs the zone. |
| `status_message` | The message from Route 53 about the signing status, if there is one. |
| `key_signing_keys` | One entry for each KSK: `name`, `status`, `status_message`, `flag`, `signing_algorithm`, `signing_algorithm_type`, `digest_algorithm`, `digest_algorithm_type`, `key_tag`, `ds_record`, `kms_arn`, `created_date`, `last_modified_date`. |

A zone where DNSSEC signing was never turned on has `serve_signature:
NOT_SIGNING` and an empty `key_signing_keys` list. This is a normal result, not
a failure.

The fetcher keeps `ds_record`, because it is public and it is the record that
the parent zone must publish. The fetcher does not keep the public key or the
DNSKEY record.

The summary has these counts: `public_zones`, `private_zones_skipped`,
`zones_signing`, `zones_not_signing` and `zones_unreadable`, and the names of
the zones that are not signing or could not be read.

## Failures

| Situation | What the evidence shows |
|---|---|
| The `get-dnssec` call fails for a zone | That zone has `dnssec_readable: false`, and `serve_signature` and `key_signing_keys` are `null`. The zone is counted in `zones_unreadable`, not in `zones_signing` or `zones_not_signing`. The run fails. |
| A page of `list-hosted-zones` fails | `results` and all summary counts are `null`. The run fails. |
| The account has no public zones | `results` is an empty list and the counts are `0`. The run succeeds. |

`metadata.api_failures` lists each failed call.

## What the fetcher does not read

The fetcher does not read whether the parent zone publishes the DS record.
Route 53 cannot show this when the domain is at an external registrar. Thus the
evidence shows that Route 53 signs the zone, but it does not show the full
chain of trust. To check the parent DS record, use a DNS query such as
`dig DS example.com` and compare the result with `ds_record`.

## Region and partition

Route 53 is a global service, so the output file name has the profile and no
region: `aws_route53_dnssec_<profile>.json`. The region only selects the API
endpoint of the partition. The fetcher uses the region from the target or the
environment. If neither sets a region, boto3 uses the region of the profile.
If there is no profile either, the fetcher uses `us-east-1`. In AWS GovCloud
(US), set the region to `us-gov-west-1`. The Route 53 control plane
for GovCloud is in that region.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/route53_dnssec/fetcher.py
```
