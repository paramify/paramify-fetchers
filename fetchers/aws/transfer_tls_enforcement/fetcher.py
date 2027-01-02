#!/usr/bin/env python3
"""AWS Transfer Family TLS enforcement.

For each Transfer Family server in the account and region: its protocols
(SFTP, FTPS, FTP, AS2) and the security policy that sets its TLS versions and
ciphers.

Output: $EVIDENCE_DIR/aws_transfer_tls_enforcement_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def collect(run: aws.Run) -> None:
    listed = aws.listed(run.call("transfer", "list_servers"), "Servers")
    if listed is None:
        run.results = None
    for summary in listed or []:
        server_id = summary["ServerId"]
        # The list has neither the protocols nor the security policy.
        answer = run.call("transfer", "describe_server", ServerId=server_id,
                          label=f"aws transfer describe-server ({server_id}) failed")
        server = summary if answer is None else answer["Server"]
        run.results.append({
            "arn": server.get("Arn"),
            "id": server.get("ServerId"),
            "protocols": server.get("Protocols"),
            "security_policy_name": server.get("SecurityPolicyName"),
            "endpoint_type": server.get("EndpointType"),
            "state": server.get("State"),
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_transfer_tls_enforcement", collect, results=[]))
