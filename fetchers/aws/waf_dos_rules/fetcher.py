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
from typing import Any, Dict, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# Part of the name of a managed rule group, in this case only.
DOS_GROUP = re.compile("DDoS|DoS|RateLimit|AWSManagedRulesATPRuleSet|AWSManagedRulesBotControlRuleSet")


def limits_dos(rule: Dict[str, Any]) -> bool:
    """Top-level statements only: a rate-based statement cannot be nested."""
    statement = rule.get("Statement") or {}
    group = statement.get("ManagedRuleGroupStatement") or {}
    return "RateBasedStatement" in statement or bool(DOS_GROUP.search(group.get("Name") or ""))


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
    for acl in web_acls(run):
        # A web ACL without rules is kept as AWS returned it.
        if acl.get("Rules"):
            acl["Rules"] = [rule for rule in acl["Rules"] if limits_dos(rule)]
        run.results.append(acl)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_waf_dos_rules", collect, results=[]))
