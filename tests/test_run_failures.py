"""framework.run_failures: a raw error becomes what happened and the likely fix."""

from __future__ import annotations

import pytest

from framework.run_failures import classify

DENIED = ("An error occurred (AccessDeniedException) when calling the ListDetectors operation: User: "
          "arn:aws:sts::1:assumed-role/Reader/x is not authorized to perform: guardduty:ListDetectors")


def test_aws_access_denied_names_the_action_region_and_role():
    d = classify(DENIED, tool="AWS", target={"region": "us-west-2"})
    assert d.kind == "aws_access_denied" and "ListDetectors in us-west-2" in d.what
    assert d.fix == "Add guardduty:ListDetectors to the Reader role for us-west-2, then run again."


@pytest.mark.parametrize("error, kwargs, kind, says", [
    (DENIED + " with an explicit deny in a service control policy", {"tool": "AWS"}, "aws_access_denied", "SCP"),
    ("GET /api/v1/logs returned 403 Forbidden: missing scope 'okta.logs.read'", {"tool": "Okta"}, "auth_scope",
     "okta.logs.read"),
    ("GET /orgs/acme/members returned 403 Forbidden", {"tool": "GitHub"}, "auth_denied", "read access"),
    ("GET https://x returned 401 Unauthorized", {"tool": "Okta"}, "auth_failed", "Create a new one"),
    ("login refused", {"error_code": "auth_failed"}, "auth_failed", "Create a new one"),
    ("cannot establish the AWS identity: Your session has expired.", {"tool": "AWS", "target": {"profile": "dev"}},
     "login_expired", "`aws login --profile dev`"),
    ("Error when retrieving token from sso: ExpiredToken", {"tool": "AWS"}, "login_expired", "`aws login`"),
    ("The config profile (dev) could not be found", {"tool": "AWS"}, "bad_config", "no AWS profile called dev"),
    ("[Errno 2] No such file or directory: 'aws'", {"tool": "AWS"}, "not_installed", "Install aws"),
    ("fetcher.sh: line 9: jq: command not found", {"tool": "AWS"}, "not_installed", "Install jq"),
    ("env var 'OKTA_API_TOKEN' is unset or empty in the runner's environment", {}, "missing_credentials", "Set up tab"),
    ("Unable to locate credentials", {"tool": "AWS"}, "missing_credentials", "profile / role"),
    ("HTTPSConnectionPool(host='a.test', port=443): Read timed out.", {}, "timeout", "Run again"),
    ("", {"exit_code": 124}, "timeout", "Run again"),
    ("Max retries exceeded: nodename nor servname provided", {}, "network", "VPN"),
    ("SSLError: certificate verify failed", {}, "network", "REQUESTS_CA_BUNDLE"),
    ("HTTP 429 Too Many Requests", {}, "rate_limited", "Wait"),
    ("unexpected value", {"error_code": "bad_config"}, "bad_config", "settings"),
    ("HTTP 403: Insufficient scope for this resource", {"tool": "Okta"}, "auth_denied", "read access"),
    ("Read 403 users, then: KeyError 'id'", {}, "unknown", "full log"),
    ("[Errno 2] No such file or directory: 'report.json'", {}, "unknown", "full log"),
    ("403 Client Error: Forbidden for url: https://x", {"tool": "Okta"}, "auth_denied", "read access"),
    ("segfault in libfoo", {}, "unknown", "full log"),
    (None, {}, "unknown", "full log"),
])
def test_each_kind_has_a_fix(error, kwargs, kind, says):
    d = classify(error, **kwargs)
    assert d.kind == kind and says in d.fix + d.what
    assert len(d.what) < 200 and len(d.fix) < 180
