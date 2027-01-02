#!/usr/bin/env python3
"""AWS component TLS enforcement: S3 buckets and RDS instances.

An S3 bucket enforces TLS when its policy denies every plain HTTP request: from
everyone, for every action, on the bucket and on all its objects. The rule may
leave out AWS's own services, as AWS advises. An RDS instance
enforces it when one of its parameter groups sets rds.force_ssl=1 or
require_secure_transport on. What could not be read is null.

Output: $EVIDENCE_DIR/aws_component_ssl_enforcement_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def listed(value: Any) -> List[Any]:
    """A policy gives one value or a list of them."""
    return value if isinstance(value, list) else [] if value is None else [value]


def denies_http(statement: Dict[str, Any]) -> bool:
    """The statement denies every action to everyone over plain HTTP. The one other
    condition that may stand beside it leaves out AWS's own services. Any other would
    let more plain HTTP requests through.

    An anonymous request has no aws:PrincipalIsAWSService, so with Bool that condition
    leaves it out too. With BoolIfExists it is still denied."""
    principal = statement.get("Principal")
    principals = listed(principal.get("AWS") if isinstance(principal, dict) else principal)
    conditions = [(operator, key.lower(), [str(v).lower() for v in listed(value)])
                  for operator, keys in (statement.get("Condition") or {}).items() for key, value in keys.items()]
    return (statement.get("Effect") == "Deny" and "*" in principals
            and any(str(action).lower() in ("*", "s3:*") for action in listed(statement.get("Action")))
            and all(operator in ("Bool", "BoolIfExists") and value == ["false"] for operator, _, value in conditions)
            and {key for _, key, _ in conditions} in (
                {"aws:securetransport"}, {"aws:securetransport", "aws:principalisawsservice"}))


def bucket_record(run: aws.Run, name: str) -> Dict[str, Any]:
    answer = run.call("s3", "get_bucket_policy", Bucket=name, absent="NoSuchBucketPolicy",
                      label=f"aws s3api get-bucket-policy ({name}) failed")
    if answer is None:
        return {"bucket": name, "ssl_enforced": None, "policy_snippet": None}
    statements = listed(json.loads(answer.get("Policy") or "{}").get("Statement"))
    denials = [statement for statement in statements if denies_http(statement)]
    # The names after "arn:aws:s3:::". AWS refuses a policy with a wildcard in the bucket's name.
    resources = {str(resource).split(":::", 1)[-1] for denial in denials for resource in listed(denial.get("Resource"))}
    return {"bucket": name, "ssl_enforced": {name, name + "/*"} <= resources, "policy_snippet": denials[0] if len(denials) == 1 else None}


def enforces_tls(parameter: Dict[str, Any]) -> bool:
    # MySQL (including 8.4+) uses require_secure_transport; other engines, such as
    # PostgreSQL and SQL Server, use rds.force_ssl.
    name, value = parameter.get("ParameterName"), parameter.get("ParameterValue") or ""
    return (name == "rds.force_ssl" and value == "1") or (
        name == "require_secure_transport" and value.lower() in ("on", "1", "true"))


def database_records(run: aws.Run, instances: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    # Instances share parameter groups, so each group is asked for once, and only
    # until one that enforces TLS is found.
    enforcing: Dict[str, Optional[bool]] = {}

    def enforces(group: str) -> Optional[bool]:
        if group not in enforcing:
            answer = run.call("rds", "describe_db_parameters", DBParameterGroupName=group,
                              label=f"aws rds describe-db-parameters ({group}) failed")
            enforcing[group] = None if answer is None else any(enforces_tls(p) for p in answer.get("Parameters") or [])
        return enforcing[group]

    rows = []
    for instance in instances:
        groups = [g["DBParameterGroupName"] for g in instance.get("DBParameterGroups") or []]
        enforced: Optional[bool] = any(enforces(g) for g in groups)
        if not enforced and any(enforces(g) is None for g in groups):
            enforced = None
        rows.append({"db_instance": instance["DBInstanceIdentifier"], "ssl_enforced": enforced,
                     "parameter_groups": groups})
    return rows


def totals(listing: Any, rows: List[Dict[str, Any]]) -> List[Optional[int]]:
    """How many there are and how many enforce TLS. Null is a number that was not read."""
    flags = [row["ssl_enforced"] for row in rows]
    return [None, None] if listing is None else [len(rows), None if None in flags else sum(flags)]


def collect(run: aws.Run) -> None:
    run.evidence = {"metadata": run.metadata, "results": {"s3": [], "rds": []}, "summary": {}}
    buckets = run.call("s3", "list_buckets", label="aws s3api list-buckets failed")
    s3 = [bucket_record(run, b["Name"]) for b in (buckets or {}).get("Buckets") or []]
    instances = run.call("rds", "describe_db_instances")
    rds = database_records(run, (instances or {}).get("DBInstances") or [])

    counts = totals(buckets, s3) + totals(instances, rds)
    shown = ["unknown" if count is None else count for count in counts]
    text = (f"S3 Buckets: {shown[0]}, SSL Enforced: {shown[1]}\n"
            f"RDS Instances: {shown[2]}, SSL Enforced: {shown[3]}\n")
    run.logger.info(text)
    run.evidence["results"] = {"s3": None if buckets is None else s3, "rds": None if instances is None else rds}
    run.evidence["summary"] = {
        "s3_total": counts[0],
        "s3_ssl_enforced": counts[1],
        "rds_total": counts[2],
        "rds_ssl_enforced": counts[3],
        "formatted_summary": text,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_component_ssl_enforcement_status", collect, results={}))
