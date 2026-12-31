#!/usr/bin/env python3
"""AWS ACM certificate status.

For each ACM certificate in the region: validation status, expiry (NotAfter), key
algorithm, renewal eligibility and the resources that use it. Maps to KSI-SVC-ASM.

Output: $EVIDENCE_DIR/aws_acm_certificate_status_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Without this filter list-certificates returns RSA_1024 and RSA_2048 certificates
# only, and leaves the EC and larger RSA ones out without a word.
KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]


def certificate_record(cert: Dict[str, Any], read: bool = True) -> Dict[str, Any]:
    """`cert` is only the entry of the list when the details were not `read`. It does not say who uses the certificate."""
    in_use_by = cert.get("InUseBy") or [] if read else None
    return {
        "certificate_arn": cert.get("CertificateArn"),
        "domain_name": cert.get("DomainName"),
        "type": cert.get("Type"),
        "status": cert.get("Status"),
        "key_algorithm": cert.get("KeyAlgorithm"),
        "not_after": cert.get("NotAfter"),
        "renewal_eligibility": cert.get("RenewalEligibility"),
        "in_use": None if in_use_by is None else len(in_use_by) > 0,
        "in_use_by": in_use_by,
    }


def collect(run: aws.Run) -> None:
    listed = run.call("acm", "list_certificates", Includes={"keyTypes": KEY_TYPES})
    if listed is None:
        run.results = None
    for summary in aws.listed(listed, "CertificateSummaryList") or []:
        arn = summary.get("CertificateArn")
        if not arn:
            continue
        # The list has no InUseBy, so this is one call per certificate.
        details = run.call("acm", "describe_certificate", CertificateArn=arn, label=False)
        if details:
            run.results.append(certificate_record(details.get("Certificate") or {}))
        else:
            run.fail(f"aws acm describe-certificate ({arn}) failed")  # An empty answer says nothing about it either.
            run.results.append(certificate_record(summary, read=False))


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_acm_certificate_status", collect, results=[]))
