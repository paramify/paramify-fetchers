# aws_cloudwatch_detections

This fetcher shows which detections for suspicious activity are on the audit
trail, and where their alerts go. It follows each CloudTrail trail to the
CloudWatch Logs log group that the trail delivers to. For each log group, it
records:

- The metric filters, with the filter pattern and the metric that each filter writes.
- The CloudWatch alarms on those metrics, with the state, the threshold and the actions.
- The anomaly detectors on the log group, with the status and the evaluation frequency.

The fetcher does not give a verdict. It records facts and counts. A validator
decides if the detections are sufficient. A SIEM fetcher shows that the alerts
arrive.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "cloudtrail:ListTrails",
        "cloudtrail:GetTrail",
        "logs:DescribeMetricFilters",
        "logs:ListLogAnomalyDetectors",
        "cloudwatch:DescribeAlarms"
      ],
      "Resource": "*"
    }
  ]
}
```

All calls are read-only.

## Config

| Field | Env | Default | Notes |
|---|---|---|---|
| `extra_log_groups` | `CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS` | (empty) | Comma-separated log groups to read in addition to the CloudTrail log groups. Give each log group as an ARN. A name without an ARN stops the run with `bad_config`, because the evidence file name has no region. |

## Regions

`list-trails` returns the trails of every region. The fetcher reads each trail
by its ARN, so a trail in a different region is also read.

A trail delivers to a log group in the trail's home region. The fetcher takes
the region from the log group ARN. It reads the metric filters, the alarms and
the anomaly detectors in that region, because alarms are regional and an alarm
must be in the same region as its metric. Thus one run covers the account. The
evidence file is named per profile with no region:
`aws_cloudwatch_detections_<profile>.json`.

The fetcher identifies a log group by its region, account and name. A member
account can see an organization trail and also have its own trail. If both
trails deliver to a log group with the same name, the evidence has two records.
The fetcher reads the group in this account.

## How alarms are matched

- A metric alarm matches a metric filter when the alarm uses the filter's
  metric namespace and metric name in the same region. A metric in a metric
  math alarm also matches. Dimensions are recorded, but are not compared.
- A composite alarm is included when its alarm rule names a matched metric
  alarm by name or ARN. A quoted name in the rule can hold spaces and
  parentheses. The fetcher follows one level of composite alarms.
- `alarms_with_actions` counts the alarms that have `actions_enabled` true and
  at least one alarm action.

## What the evidence tells apart

| Situation | What the evidence says |
|---|---|
| Trail with no CloudWatch Logs log group | `delivers_to_cloudwatch_logs: false`, and the trail is in `trails_without_cloudwatch_logs`. This is a fact, not a failure. |
| Log group does not exist | `status: not_found`, `metric_filters: []`. |
| Log group in another account (an organization trail seen from a member account) | `status: other_account`, `metric_filters: null`. The fetcher does not read it, and the run does not fail. The summary counts of metric filters, alarms and anomaly detectors are `null`, and so are `results.alarms`, `results.anomaly_detectors` and `results.metric_filters_without_alarm`. |
| Metric filter with no alarm | `alarm_names: []`, and the filter is in `metric_filters_without_alarm`. |
| A call failed | The field it fills is `null`, not empty. `metadata.api_failures` records the call, and the run exits 1. Summary counts that need the data are `null`. Each list in `results` is `null` when its summary count is `null`. `results.trails` is the exception: it lists a trail that `get-trail` could not read, with `read: false`. |

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence python fetchers/aws/cloudwatch_detections/fetcher.py
```
