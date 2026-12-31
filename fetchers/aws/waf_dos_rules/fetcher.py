#!/usr/bin/env python3
"""AWS WAF denial-of-service rules.

Each WAFv2 REGIONAL web ACL in the account and region, with only the rules that
limit denial of service: rate-based rules, and managed rule groups named for it.

Output: $EVIDENCE_DIR/aws_waf_dos_rules_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Part of the name of a managed rule group, in this case only.
DOS_GROUP = re.compile("DDoS|DoS|RateLimit|AWSManagedRulesATPRuleSet|AWSManagedRulesBotControlRuleSet")


def limits_dos(rule: Dict[str, Any]) -> bool:
    """Top-level statements only: a rate-based statement cannot be nested."""
    statement = rule.get("Statement") or {}
    group = statement.get("ManagedRuleGroupStatement") or {}
    return "RateBasedStatement" in statement or bool(DOS_GROUP.search(group.get("Name") or ""))


def web_acls(run: aws.Run) -> Optional[List[Dict[str, Any]]]:
    """The full record of each REGIONAL web ACL, None when they could not be listed. The list
    returns summaries only, so this is one call per web ACL; one that cannot be read has null rules."""
    listed = aws.listed(run.call("wafv2", "list_web_acls", Scope="REGIONAL"), "WebACLs")
    if listed is None:
        return None
    acls = []
    for summary in listed:
        # The ID is the last segment when AWS gives an ARN in its place.
        name, ident = summary.get("Name"), (summary.get("Id") or "").rsplit("/", 1)[-1]
        if not name or not ident:
            run.logger.info("Skipping a web ACL without a name or an ID: %s", summary)
            continue
        answer = run.call("wafv2", "get_web_acl", Scope="REGIONAL", Name=name, Id=ident, label=False)
        if answer:
            acls.append(answer["WebACL"])
        else:
            run.fail(f"aws wafv2 get-web-acl failed for {name} ({ident})")  # An empty answer says nothing about it either.
            acls.append({"Name": name, "Id": ident, "ARN": summary.get("ARN"), "DefaultAction": None, "Rules": None})
    return acls


def collect(run: aws.Run) -> None:
    run.results = web_acls(run)
    for acl in run.results or []:
        # A web ACL without rules is kept as AWS returned it.
        if acl.get("Rules"):
            acl["Rules"] = [rule for rule in acl["Rules"] if limits_dos(rule)]


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_waf_dos_rules", collect, results=[]))
