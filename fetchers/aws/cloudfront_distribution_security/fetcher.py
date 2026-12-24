#!/usr/bin/env python3
"""AWS CloudFront distribution security.

For each CloudFront distribution: the viewer protocol policy (HTTPS
enforcement), minimum TLS version, WAF (web ACL) association and access logging
state. Maps to KSI-SVC-SIN.

Output: $EVIDENCE_DIR/aws_cloudfront_distribution_security_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# CloudFront is a global service: its API lives in us-east-1 whatever the target's region.
REGION = "us-east-1"


def collect(run: aws.Run) -> None:
    listed = run.call("cloudfront", "list_distributions", region=REGION)
    if listed is None:
        return
    for dist in (listed.get("DistributionList") or {}).get("Items") or []:
        # The list carries everything but the logging flag.
        config = run.call("cloudfront", "get_distribution_config", region=REGION, Id=dist["Id"],
                          label=f"aws cloudfront get-distribution-config ({dist['Id']}) failed") or {}
        logging = (config.get("DistributionConfig") or {}).get("Logging") or {}
        certificate = dist.get("ViewerCertificate") or {}
        web_acl = dist.get("WebACLId") or ""
        run.results.append({
            "Id": dist["Id"],
            "ARN": dist.get("ARN"),
            "DomainName": dist.get("DomainName"),
            "Enabled": dist.get("Enabled"),
            "ViewerProtocolPolicy": (dist.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy"),
            "MinimumProtocolVersion": certificate.get("MinimumProtocolVersion"),
            # false reads as null, as this evidence always has.
            "CloudFrontDefaultCertificate": certificate.get("CloudFrontDefaultCertificate") or None,
            "WebACLId": web_acl,
            "WafEnabled": web_acl != "",
            "LoggingEnabled": logging.get("Enabled") or None,
        })


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_cloudfront_distribution_security", collect, results=[], regional=False))
