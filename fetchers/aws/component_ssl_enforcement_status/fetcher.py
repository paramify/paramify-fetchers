#!/usr/bin/env python3
"""AWS component TLS enforcement: S3 buckets and RDS instances.

An S3 bucket enforces TLS when its policy denies requests with
aws:SecureTransport "false". An RDS instance enforces it when one of its
parameter groups sets rds.force_ssl=1 or require_secure_transport on.

Output: $EVIDENCE_DIR/aws_component_ssl_enforcement_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def tls_denials(policy: str) -> List[Dict[str, Any]]:
    """The statements of a bucket policy that deny plain HTTP. Only a list of
    statements is read, and only the text "false" counts as the condition's value."""
    statements = json.loads(policy).get("Statement")
    return [s for s in (statements if isinstance(statements, list) else [])
            if s.get("Effect") == "Deny"
            and ((s.get("Condition") or {}).get("Bool") or {}).get("aws:SecureTransport") == "false"]


def bucket_record(run: aws.Run, name: str) -> Dict[str, Any]:
    # A bucket with no policy answers NoSuchBucketPolicy. That is evidence (TLS is not
    # enforced), so an error here is not a failure.
    answer = run.call("s3", "get_bucket_policy", Bucket=name, label=False) or {}
    denials = tls_denials(answer["Policy"]) if "Policy" in answer else []
    return {"bucket": name, "ssl_enforced": bool(denials), "policy_snippet": denials[0] if len(denials) == 1 else None}


def enforces_tls(parameter: Dict[str, Any]) -> bool:
    # MySQL (including 8.4+) uses require_secure_transport; other engines, such as
    # PostgreSQL and SQL Server, use rds.force_ssl.
    name, value = parameter.get("ParameterName"), parameter.get("ParameterValue") or ""
    return (name == "rds.force_ssl" and value == "1") or (
        name == "require_secure_transport" and value.lower() in ("on", "1", "true"))


def database_records(run: aws.Run, instances: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Instances share parameter groups, so each group is asked for once, and only
    # until one that enforces TLS is found.
    enforcing: Dict[str, bool] = {}

    def enforces(group: str) -> bool:
        if group not in enforcing:
            answer = run.call("rds", "describe_db_parameters", DBParameterGroupName=group,
                              label=f"aws rds describe-db-parameters ({group}) failed") or {}
            enforcing[group] = any(enforces_tls(p) for p in answer.get("Parameters") or [])
        return enforcing[group]

    rows = []
    for instance in instances:
        groups = [g["DBParameterGroupName"] for g in instance.get("DBParameterGroups") or []]
        rows.append({"db_instance": instance["DBInstanceIdentifier"], "ssl_enforced": any(enforces(g) for g in groups),
                     "parameter_groups": groups})
    return rows


def collect(run: aws.Run) -> None:
    run.evidence = {"metadata": run.metadata, "results": {"s3": [], "rds": []}, "summary": {}}
    listed = run.call("s3", "list_buckets", label="aws s3api list-buckets failed") or {}
    s3 = [bucket_record(run, b["Name"]) for b in listed.get("Buckets") or []]
    listed = run.call("rds", "describe_db_instances") or {}
    rds = database_records(run, listed.get("DBInstances") or [])

    s3_enforced, rds_enforced = (sum(r["ssl_enforced"] for r in rows) for rows in (s3, rds))
    text = (f"S3 Buckets: {len(s3)}, SSL Enforced: {s3_enforced}\n"
            f"RDS Instances: {len(rds)}, SSL Enforced: {rds_enforced}\n")
    run.logger.info(text)
    run.evidence["results"] = {"s3": s3, "rds": rds}
    run.evidence["summary"] = {
        "s3_total": len(s3),
        "s3_ssl_enforced": s3_enforced,
        "rds_total": len(rds),
        "rds_ssl_enforced": rds_enforced,
        "formatted_summary": text,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_component_ssl_enforcement_status", collect, results={}))
