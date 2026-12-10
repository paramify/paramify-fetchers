# aws_eks_update_events

Cluster, node group and add-on update events for EKS, read out of CloudTrail
event history before it expires.

CloudTrail event history holds 90 days. An audit covering a year can only be
proved from evidence captured along the way, which is why this fetcher exists:
run it at least every 30 days and the change history lives in uploaded evidence
for as long as evidence is kept. Every row carries its CloudTrail event ID, so
overlapping windows deduplicate cleanly.

It is also the input side of the change-management trace — pair it with
`gitlab_merge_request_summary` or `jira_change_requests` to show every
infrastructure change had an approved record.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "cloudtrail:LookupEvents"
      ],
      "Resource": "*"
    }
  ]
}
```

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `lookback_days` | `EKS_EVENTS_LOOKBACK_DAYS` | `35` | 1–90. Above 90 is `bad_config`, not a silent clamp — CloudTrail event history simply does not go back further. The default gives a monthly run a few days of overlap. |
| `cluster_names` | `EKS_EVENTS_CLUSTER_NAMES` | (all) | Comma-separated. Dropped events are counted in `filtered_out`, not silently discarded. |
| `max_pages_per_event` | `EKS_EVENTS_MAX_PAGES` | `40` | 50 events a page. Hitting the cap **fails the run** and names the event name in `truncated_event_names`. |

## What is deliberately not collected

- **The source IP address.** Only `source_ip_type` is kept: `aws-internal` when
  the call came from an AWS service principal, `public` otherwise.
- **The full principal ARN.** The principal is recorded as `role-name/session-name`
  for an assumed role, or the user name for an IAM user, so the account ID does
  not travel with every row.

## Rate limiting

`LookupEvents` allows two requests a second. The fetcher pages by hand —
`--page-size 50 --max-items 50` plus `--starting-token` — and sleeps half a
second between pages, which is the only place that rate can be held to. Letting
the CLI auto-paginate would hand that control to the CLI's retry logic.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence bash fetchers/aws/eks_update_events/fetcher.sh
```
