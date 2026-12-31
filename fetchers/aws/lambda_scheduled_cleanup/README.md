# aws_lambda_scheduled_cleanup

Proves a scheduled Lambda-based inactive-user cleanup job exists and is wired to an EventBridge rule, capturing the rule schedule, enabled state, Lambda targets, and function configuration.

## What it speaks to

- **KSI-IAM-AAM** — scheduled 60-day inactive-user account cleanup

## Required env vars

| Var | Purpose |
|-----|---------|
| `AWS_PROFILE` | AWS named profile (optional; falls back to ambient identity) |
| `AWS_DEFAULT_REGION` | AWS region (optional; falls back to ambient region) |
| `LAMBDA_CLEANUP_RULE_NAME` | EventBridge rule name (required) |
| `LAMBDA_CLEANUP_FUNCTION_NAME` | Lambda function name (required) |
| `EVIDENCE_DIR` | Output directory (defaults to `./evidence`) |

## How to run

```bash
# From repo root, with env vars set:
python fetchers/aws/lambda_scheduled_cleanup/fetcher.py
```

## Output

Writes `aws_lambda_scheduled_cleanup_<profile>-<region>.json` to `EVIDENCE_DIR` containing the EventBridge rule config, its Lambda targets, and the function configuration.

## Known v0.x interim behavior

- The rule name and the function name have no default. Without them the run fails and writes no evidence.
- Reads `EVIDENCE_DIR` from env (replaced by the runner passing an output path later).
