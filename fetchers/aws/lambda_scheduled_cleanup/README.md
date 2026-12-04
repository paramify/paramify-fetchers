# aws_lambda_scheduled_cleanup

Proves a scheduled Lambda-based inactive-user cleanup job exists and is wired to an EventBridge rule, capturing the rule schedule, enabled state, Lambda targets, and function configuration.

## What it speaks to

- **KSI-IAM-AAM** — scheduled 60-day inactive-user account cleanup

## Required env vars

| Var | Purpose |
|-----|---------|
| `AWS_PROFILE` | AWS named profile (optional; falls back to ambient identity) |
| `AWS_DEFAULT_REGION` | AWS region (optional; falls back to ambient region) |
| `LAMBDA_CLEANUP_RULE_NAME` | EventBridge rule name (default: `TTGS-DisableAccount60Days`) |
| `LAMBDA_CLEANUP_FUNCTION_NAME` | Lambda function name (default: `TTGS-DisableAccount60Day`) |
| `EVIDENCE_DIR` | Output directory (defaults to `./evidence`) |

## How to run

```bash
# From repo root, with env vars set:
bash fetchers/aws/lambda_scheduled_cleanup/fetcher.sh
```

## Output

Writes `aws_lambda_scheduled_cleanup_<profile>-<region>.json` to `EVIDENCE_DIR` containing the EventBridge rule config, its Lambda targets, and the function configuration.

## Known v0.x interim behavior

- Rule name and function name are configurable via env vars; defaults target the TTGS cleanup job.
- Reads `EVIDENCE_DIR` from env (replaced by the runner passing an output path later).
