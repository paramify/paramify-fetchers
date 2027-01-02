#!/usr/bin/env python3
"""AWS S3 Block Public Access.

The account-level Block Public Access settings and, for each bucket, its own
settings, whether its policy makes it public, and whether it is on the allowlist
of buckets that are public on purpose.

Output: $EVIDENCE_DIR/aws_s3_public_access_block_<target>.json. Bucket naming is
global, so one file per profile covers the account and its name has no region.
Optional env: S3_PUBLIC_BUCKET_ALLOWLIST, bucket names separated by commas.
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

#: What AWS answers when Block Public Access was never configured: a fact, not a failure.
UNSET = "nosuchpublicaccessblockconfiguration"


def flags(answer: Optional[Dict[str, Any]]) -> Optional[Dict[str, bool]]:
    """The four settings, or None when there is no configuration. A setting AWS leaves out is off."""
    if answer is None:
        return None
    config = answer["PublicAccessBlockConfiguration"]
    return {
        "block_public_acls": config.get("BlockPublicAcls", False),
        "ignore_public_acls": config.get("IgnorePublicAcls", False),
        "block_public_policy": config.get("BlockPublicPolicy", False),
        "restrict_public_buckets": config.get("RestrictPublicBuckets", False),
    }


def full(settings: Optional[Dict[str, bool]]) -> bool:
    return settings is not None and all(settings.values())


def account_settings(run: aws.Run) -> Optional[Dict[str, bool]]:
    if run.account_id == "unknown":
        run.logger.error("Account ID unknown; the account-level Block Public Access call cannot be made")
        return None
    answer = run.call("s3control", "get_public_access_block", AccountId=run.account_id, label=False,
                      named="s3control:GetPublicAccessBlock")
    if answer is None and UNSET not in run.error.lower():
        run.fail("aws s3control get-public-access-block failed")
    return flags(answer)


def bucket_record(run: aws.Run, name: str, allowlist: List[str]) -> Dict[str, Any]:
    answer = run.call("s3", "get_public_access_block", Bucket=name, label=False, named="s3:GetBucketPublicAccessBlock")
    readable = answer is not None or UNSET in run.error.lower()
    if not readable:
        run.fail(f"aws s3api get-public-access-block ({name}) failed")
    settings = flags(answer)

    public: Optional[bool] = None
    status = run.call("s3", "get_bucket_policy_status", Bucket=name, label=False)
    if status is not None:
        public = (status.get("PolicyStatus") or {}).get("IsPublic", False)
    elif "nosuchbucketpolicy" in run.error.lower():
        # No policy at all cannot make a bucket public: "not public", not "unknown".
        public = False
    else:
        run.fail(f"aws s3api get-bucket-policy-status ({name}) failed")

    return {
        "name": name,
        "bucket_bpa": settings,
        "bucket_bpa_configured": settings is not None,
        "bucket_bpa_readable": readable,
        "policy_is_public": public,
        "allowlisted": name in allowlist,
        "bucket_bpa_full": full(settings),
        "status": "unknown" if public is None or not readable else "public" if public else "not-public",
    }


def collect(run: aws.Run) -> None:
    names = [name.strip(" ") for name in os.environ.get("S3_PUBLIC_BUCKET_ALLOWLIST", "").split(",")]
    account = account_settings(run)
    listed = run.call("s3", "list_buckets", label="aws s3api list-buckets failed", named="s3:ListAllMyBuckets")
    buckets = [bucket_record(run, b["Name"], names) for b in aws.listed(listed, "Buckets") or []]

    unlisted = [b["name"] for b in buckets if b["status"] == "public" and not b["allowlisted"]]
    unreadable = [b["name"] for b in buckets if b["status"] == "unknown"]
    counts = {
        "buckets": len(buckets),
        "public_buckets": sum(b["status"] == "public" for b in buckets),
        "public_not_allowlisted": len(unlisted),
        "public_not_allowlisted_buckets": unlisted,
        "buckets_without_full_bpa": sum(not b["bucket_bpa_full"] for b in buckets),
        "buckets_unreadable": len(unreadable),
        "buckets_unreadable_names": unreadable,
        "allowlisted_buckets": [b["name"] for b in buckets if b["allowlisted"]],
    }
    run.evidence = {
        "metadata": run.metadata | run.failed_calls(),
        "account_bpa": account,
        "summary": {
            "account_bpa_configured": account is not None,
            "account_bpa_full": full(account),
            **(dict.fromkeys(counts) if listed is None else counts),
        },
        "results": None if listed is None else sorted(buckets, key=lambda b: b["name"]),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_s3_public_access_block", collect, results=[], regional=False))
