#!/usr/bin/env python3
"""AWS OpenSearch encryption.

For each OpenSearch or Elasticsearch domain in the account and region:
encryption at rest, node-to-node encryption and enforced HTTPS (KSI-SVC-SIN).
What could not be read is null.

Output: $EVIDENCE_DIR/aws_opensearch_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# describe-domains takes at most five names per call.
BATCH = 5


def domain_record(domain: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": domain["DomainName"],
        "arn": domain.get("ARN"),
        "engine_version": domain.get("EngineVersion"),
        "encryption_at_rest": domain.get("EncryptionAtRestOptions", {}).get("Enabled", False),
        "node_to_node_encryption": domain.get("NodeToNodeEncryptionOptions", {}).get("Enabled", False),
        "enforce_https": domain.get("DomainEndpointOptions", {}).get("EnforceHTTPS", False),
    }


def collect(run: aws.Run) -> None:
    listed = run.call("opensearch", "list_domain_names", label="aws opensearch list-domain-names (list) failed")
    if listed is None:
        run.results = None
        return
    names = [item["DomainName"] for item in listed.get("DomainNames", [])]
    by_name: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(names), BATCH):
        batch = names[start:start + BATCH]
        answer = run.call("opensearch", "describe_domains", DomainNames=batch,
                          label=f"aws opensearch describe-domains ({' '.join(batch)}) failed")
        if answer is None:
            continue
        by_name.update({domain["DomainName"]: domain for domain in answer.get("DomainStatusList", [])})
        if missing := [name for name in batch if name not in by_name]:
            run.fail(f"aws opensearch describe-domains did not return {' '.join(missing)}")
    # Rows follow the list's order, whatever order each batch came back in.
    run.results += [domain_record(by_name[name]) if name in by_name
                    else {**dict.fromkeys(domain_record({"DomainName": name})), "name": name} for name in names]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_opensearch_encryption_status", collect, results=[]))
