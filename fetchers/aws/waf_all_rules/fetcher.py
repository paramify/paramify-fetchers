#!/usr/bin/env python3
"""AWS WAF rules.

Each WAFv2 REGIONAL web ACL in the account and region, whole: every rule with its
full statement, the default action, the visibility configuration and the capacity.

Output: $EVIDENCE_DIR/aws_waf_all_rules_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def web_acls(run: aws.Run) -> Iterator[Dict[str, Any]]:
    """The full record of each REGIONAL web ACL. The list returns summaries only, so
    this is one call per web ACL; one that cannot be read is recorded and left out."""
    listed = run.call("wafv2", "list_web_acls", Scope="REGIONAL") or {}
    for summary in listed.get("WebACLs") or []:
        # The ID is the last segment when AWS gives an ARN in its place.
        name, ident = summary.get("Name"), (summary.get("Id") or "").rsplit("/", 1)[-1]
        if not name or not ident:
            run.logger.info("Skipping a web ACL without a name or an ID: %s", summary)
            continue
        answer = run.call("wafv2", "get_web_acl", Scope="REGIONAL", Name=name, Id=ident, label=False)
        if answer:
            yield answer["WebACL"]
        else:
            run.fail(f"aws wafv2 get-web-acl failed for {name} ({ident})")  # An empty answer says nothing about it either.


def collect(run: aws.Run) -> None:
    run.results += web_acls(run)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_waf_all_rules", collect, results=[]))
