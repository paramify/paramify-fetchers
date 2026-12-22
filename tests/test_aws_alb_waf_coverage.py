"""aws_alb_waf_coverage reports which ALBs have a WAFv2 Web ACL, from both sides, and each attached Web ACL's rules.

The fetcher runs against a fake `aws` on PATH that answers with raw ELBv2 and
WAFv2 responses and applies the fetcher's own `--query` with jmespath, so a
query naming a field the response lacks reads null here as it would against AWS.
"""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "alb_waf_coverage" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq") and importlib.util.find_spec("jmespath")),
    reason="requires bash, jq and jmespath",
)]

# Keyed by service, operation and the ALB ARN or Web ACL name the call is for.
FAKE_AWS = r"""#!@PYTHON@
import json, os, sys
import jmespath

args = sys.argv[1:]
key = " ".join(args[:2])
for flag in ("--resource-arn", "--name", "--web-acl-arn"):
    if flag in args:
        key += " " + args[args.index(flag) + 1]
if key.startswith("wafv2 get-web-acl ") and args[args.index("--scope") + 1] != "REGIONAL":
    sys.exit("wrong scope")
if key.startswith("wafv2 list-resources-for-web-acl ") and args[args.index("--resource-type") + 1] != "APPLICATION_LOAD_BALANCER":
    sys.exit("wrong resource type")

responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("An error occurred (AccessDeniedException): not authorized to perform " + key + "\n")
    sys.exit(254)

result = responses[key]
if "--query" in args:
    result = jmespath.search(args[args.index("--query") + 1], result)
print(json.dumps(result))
"""

ACCOUNT = "111122223333"


def _alb_arn(name):
    return f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/{name}/abc"


def _lb(name, scheme, lb_type="application"):
    return {
        "LoadBalancerArn": _alb_arn(name) if lb_type == "application"
        else f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/net/{name}/abc",
        "DNSName": f"{name}.elb.amazonaws.com",
        "LoadBalancerName": name,
        "Scheme": scheme,
        "VpcId": "vpc-1",
        "State": {"Code": "active"},
        "Type": lb_type,
    }


ACL_ARN = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:regional/webacl/edge-acl/acl-1"

WEB_ACL = {
    "Name": "edge-acl",
    "Id": "acl-1",
    "ARN": ACL_ARN,
    "DefaultAction": {"Allow": {}},
    "Description": "",
    "Rules": [
        {"Name": "AWS-Common", "Priority": 0,
         "Statement": {"ManagedRuleGroupStatement": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet"}},
         "OverrideAction": {"None": {}},
         "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "c"}},
        {"Name": "rate-limit", "Priority": 1,
         "Statement": {"RateBasedStatement": {"Limit": 2000, "AggregateKeyType": "IP"}},
         "Action": {"Block": {}},
         "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "r"}},
    ],
    "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "edge"},
    "Capacity": 750,
    "ManagedByFirewallManager": False,
}

RESPONSES = {
    "sts get-caller-identity": {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/test"},
    "elbv2 describe-load-balancers": {"LoadBalancers": [
        _lb("public-web", "internet-facing"),
        _lb("public-api", "internet-facing"),
        _lb("public-bare", "internet-facing"),
        _lb("internal-app", "internal"),
        _lb("nlb", "internet-facing", lb_type="network"),
    ]},
    f"wafv2 get-web-acl-for-resource {_alb_arn('public-web')}": {"WebACL": WEB_ACL},
    f"wafv2 get-web-acl-for-resource {_alb_arn('public-api')}": {"WebACL": WEB_ACL},
    f"wafv2 get-web-acl-for-resource {_alb_arn('public-bare')}": {},
    f"wafv2 get-web-acl-for-resource {_alb_arn('internal-app')}": {},
    "wafv2 get-web-acl edge-acl": {"WebACL": WEB_ACL, "LockToken": "t"},
    f"wafv2 list-resources-for-web-acl {ACL_ARN}": {"ResourceArns": [_alb_arn("public-web"), _alb_arn("public-api")]},
}
LISTED = f"wafv2 list-resources-for-web-acl {ACL_ARN}"


def _run(tmp_path: Path, responses: dict) -> tuple[subprocess.CompletedProcess, dict]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS.replace("@PYTHON@", sys.executable))
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    assert out.name == "aws_alb_waf_coverage_ambient_us-east-1.json"
    return r, json.loads(out.read_text())


def test_each_alb_says_whether_it_has_a_web_acl(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r.returncode == 0, r.stderr
    by_name = {lb["Name"]: lb for lb in doc["results"]["load_balancers"]}
    assert set(by_name) == {"public-web", "public-api", "public-bare", "internal-app"}  # no NLB
    assert by_name["public-web"] == {
        "LoadBalancerArn": _alb_arn("public-web"), "Name": "public-web", "Scheme": "internet-facing",
        "State": "active", "VpcId": "vpc-1", "DNSName": "public-web.elb.amazonaws.com",
        "HasWebAcl": True, "WebAclArn": ACL_ARN, "WebAclName": "edge-acl", "ListedByWebAcl": True,
    }
    assert by_name["public-bare"]["HasWebAcl"] is False
    assert by_name["public-bare"]["WebAclArn"] is None
    assert by_name["public-bare"]["ListedByWebAcl"] is None


def test_a_shared_web_acl_is_read_once_with_its_rules(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r.returncode == 0, r.stderr
    (acl,) = doc["results"]["web_acls"]
    assert acl["ARN"] == ACL_ARN and acl["DefaultAction"] == "Allow"
    assert acl["CloudWatchMetricsEnabled"] is True and acl["Capacity"] == 750
    managed, rate = acl["Rules"]
    assert managed == {
        "Name": "AWS-Common", "Priority": 0, "Action": None, "OverrideAction": "None",
        "ManagedRuleGroup": {"VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet", "Version": None,
                             "ExcludedRules": [], "RuleActionOverrides": []},
        "RuleGroup": None, "RateLimit": None,
    }
    assert rate["Action"] == "Block" and rate["RateLimit"] == 2000 and rate["ManagedRuleGroup"] is None
    assert rate["RuleGroup"] is None
    assert acl["PreProcessFirewallManagerRuleGroups"] == [] and acl["PostProcessFirewallManagerRuleGroups"] == []


def test_summary_counts_coverage(tmp_path):
    r, doc = _run(tmp_path, RESPONSES)
    assert r.returncode == 0, r.stderr
    assert doc["results"]["summary"] == {
        "total_albs": 4,
        "internet_facing_albs": 3,
        "albs_with_web_acl": 2,
        "albs_without_web_acl": 2,
        "internet_facing_albs_without_web_acl": 1,
        "albs_unread": 0,
        "total_web_acls": 1,
        "albs_confirmed_both_ways": 2,
        "internet_facing_albs_confirmed_both_ways": 2,
        "all_internet_facing_albs_confirmed_both_ways": False,
        "albs_not_listed_by_their_web_acl": 0,
        "web_acl_listings_not_matched": 0,
        "web_acl_listings_unread": 0,
    }


def _all_public_protected() -> dict:
    return RESPONSES | {
        f"wafv2 get-web-acl-for-resource {_alb_arn('public-bare')}": {"WebACL": WEB_ACL},
        LISTED: {"ResourceArns": [_alb_arn(n) for n in ("public-web", "public-api", "public-bare")]},
    }


def test_every_internet_facing_alb_is_confirmed_from_both_sides(tmp_path):
    r, doc = _run(tmp_path, _all_public_protected())
    assert r.returncode == 0, r.stderr
    summary = doc["results"]["summary"]
    assert summary["internet_facing_albs"] == 3
    assert summary["internet_facing_albs_confirmed_both_ways"] == 3
    assert summary["all_internet_facing_albs_confirmed_both_ways"] is True
    (acl,) = doc["results"]["web_acls"]
    assert acl["LoadBalancers"] == [
        {"LoadBalancerArn": _alb_arn(n), "Name": n, "Scheme": "internet-facing"}
        for n in ("public-web", "public-api", "public-bare")
    ]


def test_an_alb_its_web_acl_does_not_list_is_not_confirmed(tmp_path):
    responses = _all_public_protected() | {LISTED: {"ResourceArns": [_alb_arn("public-web"), _alb_arn("public-api")]}}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 0, r.stderr
    by_name = {lb["Name"]: lb for lb in doc["results"]["load_balancers"]}
    assert by_name["public-bare"]["HasWebAcl"] is True and by_name["public-bare"]["ListedByWebAcl"] is False
    summary = doc["results"]["summary"]
    assert summary["internet_facing_albs_confirmed_both_ways"] == 2
    assert summary["all_internet_facing_albs_confirmed_both_ways"] is False
    assert summary["albs_not_listed_by_their_web_acl"] == 1


def test_a_listing_the_alb_side_does_not_report_is_counted(tmp_path):
    responses = RESPONSES | {LISTED: {"ResourceArns": [_alb_arn(n) for n in ("public-web", "public-api", "internal-app")]}}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 0, r.stderr
    summary = doc["results"]["summary"]
    assert summary["web_acl_listings_not_matched"] == 1
    assert summary["albs_confirmed_both_ways"] == 2
    listed = {lb["Name"] for lb in doc["results"]["web_acls"][0]["LoadBalancers"]}
    assert listed == {"public-web", "public-api", "internal-app"}


def test_an_unread_web_acl_listing_is_null_not_unconfirmed(tmp_path):
    responses = {k: v for k, v in _all_public_protected().items() if k != LISTED}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    assert all(lb["ListedByWebAcl"] is None for lb in doc["results"]["load_balancers"])
    assert doc["results"]["web_acls"][0]["LoadBalancers"] is None
    summary = doc["results"]["summary"]
    assert summary["internet_facing_albs_confirmed_both_ways"] is None
    assert summary["all_internet_facing_albs_confirmed_both_ways"] is None
    assert summary["albs_not_listed_by_their_web_acl"] is None
    assert summary["web_acl_listings_not_matched"] is None
    assert summary["web_acl_listings_unread"] == 1
    assert "list-resources-for-web-acl (edge-acl) failed" in r.stderr


def test_no_albs_is_a_successful_empty_result(tmp_path):
    responses = {
        "sts get-caller-identity": RESPONSES["sts get-caller-identity"],
        "elbv2 describe-load-balancers": {"LoadBalancers": []},
    }
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 0, r.stderr
    assert doc["results"]["load_balancers"] == [] and doc["results"]["web_acls"] == []
    assert doc["results"]["summary"]["internet_facing_albs_without_web_acl"] == 0
    assert doc["results"]["summary"]["all_internet_facing_albs_confirmed_both_ways"] is None


def test_an_unread_association_is_null_not_unprotected(tmp_path):
    responses = {k: v for k, v in RESPONSES.items()
                 if k != f"wafv2 get-web-acl-for-resource {_alb_arn('public-bare')}"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    by_name = {lb["Name"]: lb for lb in doc["results"]["load_balancers"]}
    assert by_name["public-bare"]["HasWebAcl"] is None
    summary = doc["results"]["summary"]
    assert summary["albs_without_web_acl"] is None
    assert summary["internet_facing_albs_without_web_acl"] is None
    assert summary["albs_unread"] == 1
    assert summary["albs_not_listed_by_their_web_acl"] is None
    assert summary["web_acl_listings_not_matched"] is None
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized" and "public-bare" in status["error"]


def test_an_unread_association_its_web_acl_lists_is_not_a_mismatch(tmp_path):
    responses = {k: v for k, v in _all_public_protected().items()
                 if k != f"wafv2 get-web-acl-for-resource {_alb_arn('public-bare')}"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    summary = doc["results"]["summary"]
    assert summary["web_acl_listings_not_matched"] is None
    assert summary["albs_not_listed_by_their_web_acl"] is None


def test_only_internal_albs_confirm_nothing(tmp_path):
    responses = {
        "sts get-caller-identity": RESPONSES["sts get-caller-identity"],
        "elbv2 describe-load-balancers": {"LoadBalancers": [_lb("internal-app", "internal")]},
        f"wafv2 get-web-acl-for-resource {_alb_arn('internal-app')}": {},
    }
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 0, r.stderr
    summary = doc["results"]["summary"]
    assert summary["internet_facing_albs"] == 0
    assert summary["internet_facing_albs_confirmed_both_ways"] == 0
    assert summary["all_internet_facing_albs_confirmed_both_ways"] is None


def test_an_unread_web_acl_is_kept_with_null_details(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "wafv2 get-web-acl edge-acl"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    (acl,) = doc["results"]["web_acls"]
    assert acl["ARN"] == ACL_ARN and acl["Rules"] is None and acl["DefaultAction"] is None
    assert acl["PreProcessFirewallManagerRuleGroups"] is None and acl["PostProcessFirewallManagerRuleGroups"] is None
    assert doc["results"]["summary"]["albs_with_web_acl"] == 2


def test_a_failed_load_balancer_list_does_not_look_like_no_albs(tmp_path):
    responses = {k: v for k, v in RESPONSES.items() if k != "elbv2 describe-load-balancers"}
    r, doc = _run(tmp_path, responses)
    assert r.returncode == 1
    assert doc["results"]["load_balancers"] is None and doc["results"]["web_acls"] is None
    assert doc["results"]["summary"]["total_albs"] is None
    assert doc["results"]["summary"]["all_internet_facing_albs_confirmed_both_ways"] is None
    assert "describe-load-balancers failed" in r.stderr


def _with_acl(acl: dict) -> dict:
    return RESPONSES | {
        f"wafv2 get-web-acl-for-resource {_alb_arn('public-web')}": {"WebACL": acl},
        f"wafv2 get-web-acl-for-resource {_alb_arn('public-api')}": {"WebACL": acl},
        "wafv2 get-web-acl edge-acl": {"WebACL": acl, "LockToken": "t"},
    }


GROUP_ARN = f"arn:aws:wafv2:us-east-1:{ACCOUNT}:regional/rulegroup/custom/rg-1"


def test_managed_group_overrides_and_exclusions_are_recorded(tmp_path):
    acl = json.loads(json.dumps(WEB_ACL))
    acl["Rules"][0]["Statement"]["ManagedRuleGroupStatement"] |= {
        "Version": "Version_1.10",
        "ExcludedRules": [{"Name": "SizeRestrictions_BODY"}],
        "RuleActionOverrides": [{"Name": "CrossSiteScripting_BODY", "ActionToUse": {"Count": {}}},
                                {"Name": "NoUserAgent_HEADER", "ActionToUse": {"Block": {}}}],
    }
    r, doc = _run(tmp_path, _with_acl(acl))
    assert r.returncode == 0, r.stderr
    managed = doc["results"]["web_acls"][0]["Rules"][0]["ManagedRuleGroup"]
    assert managed == {
        "VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet", "Version": "Version_1.10",
        "ExcludedRules": ["SizeRestrictions_BODY"],
        "RuleActionOverrides": [{"Name": "CrossSiteScripting_BODY", "Action": "Count"},
                                {"Name": "NoUserAgent_HEADER", "Action": "Block"}],
    }


def test_rule_group_reference_overrides_and_exclusions_are_recorded(tmp_path):
    acl = json.loads(json.dumps(WEB_ACL))
    acl["Rules"].append({
        "Name": "custom", "Priority": 2, "OverrideAction": {"Count": {}},
        "Statement": {"RuleGroupReferenceStatement": {
            "ARN": GROUP_ARN,
            "ExcludedRules": [{"Name": "allow-health"}],
            "RuleActionOverrides": [{"Name": "block-bad-ips", "ActionToUse": {"Allow": {}}}],
        }},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "g"},
    })
    r, doc = _run(tmp_path, _with_acl(acl))
    assert r.returncode == 0, r.stderr
    rule = doc["results"]["web_acls"][0]["Rules"][2]
    assert rule["OverrideAction"] == "Count" and rule["ManagedRuleGroup"] is None
    assert rule["RuleGroup"] == {
        "ARN": GROUP_ARN, "ExcludedRules": ["allow-health"],
        "RuleActionOverrides": [{"Name": "block-bad-ips", "Action": "Allow"}],
    }


def test_firewall_manager_rule_groups_are_recorded(tmp_path):
    acl = json.loads(json.dumps(WEB_ACL)) | {
        "ManagedByFirewallManager": True,
        "PreProcessFirewallManagerRuleGroups": [{
            "Name": "PREFMManagedWebACLV2-policy-AWSManagedRulesKnownBadInputsRuleSet", "Priority": 1,
            "FirewallManagerStatement": {"ManagedRuleGroupStatement": {
                "VendorName": "AWS", "Name": "AWSManagedRulesKnownBadInputsRuleSet",
                "RuleActionOverrides": [{"Name": "Log4JRCE_HEADER", "ActionToUse": {"Count": {}}}],
            }},
            "OverrideAction": {"None": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "p"},
        }],
        "PostProcessFirewallManagerRuleGroups": [{
            "Name": "POSTFMManagedWebACLV2-policy-custom", "Priority": 9,
            "FirewallManagerStatement": {"RuleGroupReferenceStatement": {"ARN": GROUP_ARN}},
            "OverrideAction": {"Count": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "q"},
        }],
    }
    r, doc = _run(tmp_path, _with_acl(acl))
    assert r.returncode == 0, r.stderr
    web_acl = doc["results"]["web_acls"][0]
    assert web_acl["ManagedByFirewallManager"] is True
    assert web_acl["PreProcessFirewallManagerRuleGroups"] == [{
        "Name": "PREFMManagedWebACLV2-policy-AWSManagedRulesKnownBadInputsRuleSet", "Priority": 1,
        "OverrideAction": "None",
        "ManagedRuleGroup": {"VendorName": "AWS", "Name": "AWSManagedRulesKnownBadInputsRuleSet", "Version": None,
                             "ExcludedRules": [],
                             "RuleActionOverrides": [{"Name": "Log4JRCE_HEADER", "Action": "Count"}]},
        "RuleGroup": None,
    }]
    assert web_acl["PostProcessFirewallManagerRuleGroups"] == [{
        "Name": "POSTFMManagedWebACLV2-policy-custom", "Priority": 9, "OverrideAction": "Count",
        "ManagedRuleGroup": None,
        "RuleGroup": {"ARN": GROUP_ARN, "ExcludedRules": [], "RuleActionOverrides": []},
    }]
