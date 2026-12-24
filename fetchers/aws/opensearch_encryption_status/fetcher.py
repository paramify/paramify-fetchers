#!/usr/bin/env python3
"""AWS OpenSearch encryption.

For each OpenSearch or Elasticsearch domain in the account and region:
encryption at rest, node-to-node encryption and enforced HTTPS (KSI-SVC-SIN).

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


def collect(run: aws.Run) -> None:
    listed = run.call("opensearch", "list_domain_names", label="aws opensearch list-domain-names (list) failed") or {}
    names = [item["DomainName"] for item in listed.get("DomainNames", [])]
    by_name: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(names), BATCH):
        batch = names[start:start + BATCH]
        # A failed batch leaves its domains out.
        answer = run.call("opensearch", "describe_domains", DomainNames=batch,
                          label=f"aws opensearch describe-domains ({' '.join(batch)}) failed") or {}
        by_name.update({domain["DomainName"]: domain for domain in answer.get("DomainStatusList", [])})
    # Rows follow the list's order, whatever order each batch came back in.
    run.results += [{
        "name": domain["DomainName"],
        "arn": domain.get("ARN"),
        "engine_version": domain.get("EngineVersion"),
        "encryption_at_rest": domain.get("EncryptionAtRestOptions", {}).get("Enabled", False),
        "node_to_node_encryption": domain.get("NodeToNodeEncryptionOptions", {}).get("Enabled", False),
        "enforce_https": domain.get("DomainEndpointOptions", {}).get("EnforceHTTPS", False),
    } for domain in (by_name[name] for name in names if name in by_name)]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_opensearch_encryption_status", collect, results=[]))
