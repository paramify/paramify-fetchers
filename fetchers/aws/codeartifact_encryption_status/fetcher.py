#!/usr/bin/env python3
"""AWS CodeArtifact domain encryption at rest.

For each CodeArtifact domain in the account and region: the KMS key that encrypts
its assets.

Output: $EVIDENCE_DIR/aws_codeartifact_encryption_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

NOT_ENABLED = {"name": "None", "arn": "None", "owner": "None", "encrypted": False, "kms_key_arn": "None",
               "status": "not-enabled"}


def domain_record(domain: Dict[str, Any]) -> Dict[str, Any]:
    key = domain.get("encryptionKey", "None")
    return {
        "name": domain.get("name", "null"),
        "arn": domain.get("arn", "None"),
        "owner": domain.get("owner", "None"),
        "encrypted": key not in ("None", ""),
        "kms_key_arn": key,
    }


def collect(run: aws.Run) -> None:
    # The list already has each domain's encryptionKey: no describe per domain.
    listed = run.call("codeartifact", "list_domains", label=False)
    if listed is not None:
        run.results = [domain_record(domain) for domain in listed.get("domains") or []]
    elif run.service_unavailable:
        run.results = [NOT_ENABLED]
    else:
        run.fail("aws codeartifact list-domains (list) failed")
        run.results = None


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_codeartifact_encryption_status", collect, results=[]))
