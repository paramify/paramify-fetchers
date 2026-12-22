"""aws_iam_role_detail: one named role, deep enough to argue about.

The fetcher exists because aws_iam_roles lists every role but resolves no
permissions: it records the NAME of each attached policy, never the statements
behind it. An assessor asking "what can the Wiz role actually do, and who may
assume it" cannot answer from that. These tests run the real fetcher against a
fake `aws` on PATH and assert what the evidence SAYS: a full read, a role named
by ARN, a role that is gone, a policy document that would not load, and a role
IAM has never seen used.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "iam_role_detail" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# Keyed on "service operation" plus the policy the call names, so each policy
# can answer differently. A dict with "error" is a failed call; responses are
# already shaped the way the fetcher's --query asks.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
key = " ".join(args[:2])
for flag in ("--policy-arn", "--policy-name"):
    if flag in args:
        key += " " + args[args.index(flag) + 1]
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    key = " ".join(args[:2])
if key not in responses:
    sys.stderr.write("fake aws: no response for " + key + "\n")
    sys.exit(254)
r = responses[key]
if isinstance(r, dict) and "error" in r:
    sys.stderr.write("\nAn error occurred (" + r["error"] + ") when calling the operation: " + r.get("message", "") + "\n")
    sys.exit(254)
print(r if isinstance(r, str) else json.dumps(r))
"""

ACCOUNT = "111111111111"
ROLE_ARN = f"arn:aws-us-gov:iam::{ACCOUNT}:role/example-Role"
DELEGATOR = "arn:aws-us-gov:iam::222222222222:role/example-AssumeRoleDelegator"
IDENTITY = {"Account": ACCOUNT, "Arn": f"arn:aws-us-gov:iam::{ACCOUNT}:user/reader"}

TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": DELEGATOR},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": "wiz-external-id"}},
    }],
}
SECURITY_AUDIT = "arn:aws-us-gov:iam::aws:policy/SecurityAudit"
CUSTOM_ARN = f"arn:aws-us-gov:iam::{ACCOUNT}:policy/WizExtra"
BOUNDARY_ARN = f"arn:aws-us-gov:iam::{ACCOUNT}:policy/WizBoundary"

DENIED = {"error": "AccessDenied", "message": "not authorized to perform iam:GetPolicy"}
NO_SUCH_ENTITY = {"error": "NoSuchEntity", "message": "The role with name example-Role cannot be found."}


def _role(**over) -> dict:
    role = {
        "Path": "/",
        "RoleName": "example-Role",
        "RoleId": "AROAEXAMPLEWIZ",
        "Arn": ROLE_ARN,
        "CreateDate": "2026-05-20T17:32:00+00:00",
        "AssumeRolePolicyDocument": TRUST,
        "Description": "Wiz cloud scanner access",
        "MaxSessionDuration": 3600,
        "RoleLastUsed": {"LastUsedDate": "2026-12-03T22:20:00+00:00", "Region": "us-gov-west-1"},
        "Tags": [{"Key": "ManagedBy", "Value": "terraform"}],
    }
    return role | over


def _policy_doc(action: str) -> dict:
    return {"Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]}


def _managed(arn: str, name: str) -> dict:
    return {"PolicyName": name, "Arn": arn, "PolicyId": "ANPA" + name.upper(),
            "DefaultVersionId": "v3", "AttachmentCount": 1,
            "CreateDate": "2026-05-20T17:30:00+00:00", "UpdateDate": "2026-05-20T17:31:00+00:00",
            "Description": f"{name} policy"}


def _full(**over) -> dict:
    """A role read that answers every call."""
    responses = {
        "iam get-role": _role(),
        "iam list-attached-role-policies": [SECURITY_AUDIT, CUSTOM_ARN],
        "iam list-role-policies": ["WizInlineExtras"],
        "iam get-role-policy WizInlineExtras": _policy_doc("s3:GetBucketPolicy"),
        f"iam get-policy {SECURITY_AUDIT}": _managed(SECURITY_AUDIT, "SecurityAudit"),
        f"iam get-policy-version {SECURITY_AUDIT}": _policy_doc("ec2:Describe*"),
        f"iam get-policy {CUSTOM_ARN}": _managed(CUSTOM_ARN, "WizExtra"),
        f"iam get-policy-version {CUSTOM_ARN}": _policy_doc("lambda:GetFunction"),
    }
    return responses | over


def _run(tmp_path: Path, responses: dict, **env_extra: str):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps({"sts get-caller-identity": IDENTITY, **responses}))
    log = tmp_path / "calls.log"
    log.write_text("")
    evidence = tmp_path / "evidence"
    env = {
        k: v for k, v in os.environ.items() if not k.startswith("AWS_") and k != "IAM_ROLE"
    } | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_LOG": str(log),
        "FAKE_AWS_RESPONSES": str(resp_file),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-gov-west-1",
        "IAM_ROLE": "example-Role",
        **env_extra,
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    return r, evidence, log.read_text().splitlines()


def _record(evidence: Path) -> dict:
    (out,) = evidence.glob("*.json")
    results = json.loads(out.read_text())["results"]
    assert len(results) == 1
    return results[0]


def _status(tmp_path: Path) -> dict:
    return json.loads((tmp_path / "status.json").read_text())


def test_a_full_read_answers_every_question_asked_of_the_role(tmp_path):
    r, evidence, _ = _run(tmp_path, _full())
    assert r.returncode == 0, r.stderr
    rec = _record(evidence)

    assert rec["Arn"] == ROLE_ARN
    assert rec["CreateDate"] == "2026-05-20T17:32:00+00:00"
    assert rec["MaxSessionDuration"] == 3600
    assert rec["LastActivity"]["LastUsedDate"] == "2026-12-03T22:20:00+00:00"
    assert rec["LastActivity"]["Region"] == "us-gov-west-1"
    assert isinstance(rec["LastActivity"]["DaysSinceLastUsed"], int)
    assert rec["Tags"] == [{"Key": "ManagedBy", "Value": "terraform"}]
    # Who may assume it — the question the trust tab on the console answers.
    assert rec["TrustPolicy"]["Statement"][0]["Principal"]["AWS"] == DELEGATOR
    assert rec["TrustPolicy"]["Statement"][0]["Condition"]["StringEquals"]["sts:ExternalId"] == "wiz-external-id"


def test_attached_policies_carry_their_statements_not_just_their_names(tmp_path):
    """The whole reason this fetcher exists next to aws_iam_roles."""
    r, evidence, _ = _run(tmp_path, _full())
    assert r.returncode == 0, r.stderr
    attached = {p["PolicyName"]: p for p in _record(evidence)["AttachedPolicies"]}

    assert set(attached) == {"SecurityAudit", "WizExtra"}
    assert attached["SecurityAudit"]["PolicyDocument"]["Statement"][0]["Action"] == "ec2:Describe*"
    assert attached["SecurityAudit"]["AwsManaged"] is True
    assert attached["SecurityAudit"]["Resolved"] is True
    assert attached["WizExtra"]["AwsManaged"] is False, "a customer policy is not AWS-managed"


def test_inline_policies_are_collected_with_their_documents(tmp_path):
    r, evidence, _ = _run(tmp_path, _full())
    assert r.returncode == 0, r.stderr
    (inline,) = _record(evidence)["InlinePolicies"]
    assert inline["PolicyName"] == "WizInlineExtras"
    assert inline["PolicyDocument"]["Statement"][0]["Action"] == "s3:GetBucketPolicy"
    assert inline["Resolved"] is True


def test_a_permissions_boundary_is_resolved_because_it_caps_everything_above_it(tmp_path):
    r, evidence, _ = _run(tmp_path, _full(**{
        "iam get-role": _role(PermissionsBoundary={
            "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}),
        f"iam get-policy {BOUNDARY_ARN}": _managed(BOUNDARY_ARN, "WizBoundary"),
        f"iam get-policy-version {BOUNDARY_ARN}": _policy_doc("s3:Get*"),
    }))
    assert r.returncode == 0, r.stderr
    boundary = _record(evidence)["PermissionsBoundary"]
    assert boundary["PolicyName"] == "WizBoundary"
    assert boundary["PolicyDocument"]["Statement"][0]["Action"] == "s3:Get*"


def test_no_boundary_reads_as_null_not_as_a_missing_key(tmp_path):
    r, evidence, _ = _run(tmp_path, _full())
    assert r.returncode == 0, r.stderr
    rec = _record(evidence)
    assert "PermissionsBoundary" in rec and rec["PermissionsBoundary"] is None


def test_a_role_given_as_an_arn_is_looked_up_by_its_name(tmp_path):
    """The manifest may carry either form; IAM only takes the bare name."""
    r, evidence, calls = _run(tmp_path, _full(), IAM_ROLE=ROLE_ARN)
    assert r.returncode == 0, r.stderr
    get_role = [c for c in calls if c.startswith("iam get-role ")]
    assert get_role and "--role-name example-Role" in get_role[0], get_role
    assert ROLE_ARN not in get_role[0], "the ARN must not be passed as a role name"
    assert _record(evidence)["RoleName"] == "example-Role"


def test_a_path_in_the_arn_does_not_become_part_of_the_name(tmp_path):
    pathed = f"arn:aws-us-gov:iam::{ACCOUNT}:role/service-role/example-Role"
    r, _, calls = _run(tmp_path, _full(), IAM_ROLE=pathed)
    assert r.returncode == 0, r.stderr
    (get_role,) = [c for c in calls if c.startswith("iam get-role ")]
    assert "--role-name example-Role" in get_role
    assert "service-role" not in get_role


def test_a_role_that_is_gone_is_bad_config_not_a_flaky_api(tmp_path):
    """A manifest pointing at a deleted role is the operator's to fix."""
    r, _, _ = _run(tmp_path, {"iam get-role": NO_SUCH_ENTITY})
    assert r.returncode == 1
    status = _status(tmp_path)
    assert status["code"] == "bad_config"
    assert "example-Role" in status["error"]


def test_an_unreadable_policy_document_keeps_the_rest_and_still_fails_the_run(tmp_path):
    """Silence here would read as a role with one fewer permission than it has."""
    r, evidence, _ = _run(tmp_path, _full(**{f"iam get-policy {CUSTOM_ARN}": DENIED}))
    assert r.returncode == 1
    assert _status(tmp_path)["code"] == "not_authorized"

    rec = _record(evidence)
    attached = {p.get("PolicyName") or p["PolicyArn"]: p for p in rec["AttachedPolicies"]}
    assert attached["SecurityAudit"]["Resolved"] is True, "the readable policy is still collected"
    assert attached[CUSTOM_ARN]["Resolved"] is False
    assert attached[CUSTOM_ARN]["PolicyDocument"] is None
    # and the payload itself says so, for whoever opens the file
    (out,) = evidence.glob("*.json")
    meta = json.loads(out.read_text())["metadata"]
    assert meta["partial_failure"] is True
    assert any("get-policy" in f["operation"] for f in meta["api_failures"])


def test_a_policy_list_that_would_not_load_is_null_not_an_empty_list(tmp_path):
    """[] is a role with no policies; null is a read that failed. An assessor
    reading the first for the second concludes least privilege from silence."""
    r, evidence, _ = _run(tmp_path, _full(**{
        "iam list-attached-role-policies": DENIED,
        "iam list-role-policies": DENIED,
    }))
    assert r.returncode == 1
    assert _status(tmp_path)["code"] == "not_authorized"

    rec = _record(evidence)
    assert rec["AttachedPolicies"] is None
    assert rec["InlinePolicies"] is None
    # the role itself still read fine, so none of it is thrown away
    assert rec["Arn"] == ROLE_ARN
    assert rec["TrustPolicy"]["Statement"][0]["Principal"]["AWS"] == DELEGATOR


def test_a_role_iam_has_never_seen_used_reads_as_null(tmp_path):
    """Never used and "not used lately" both land here; neither may read as a date."""
    r, evidence, _ = _run(tmp_path, _full(**{"iam get-role": _role(RoleLastUsed={})}))
    assert r.returncode == 0, r.stderr
    assert _record(evidence)["LastActivity"] == {
        "LastUsedDate": None, "Region": None, "DaysSinceLastUsed": None}


def test_days_since_last_used_is_computed_against_the_collection_time(tmp_path):
    """A validator regex has no concept of "now", so the age is computed here.
    100 days is past any window we assert on, which is the point of measuring it."""
    from datetime import datetime, timedelta, timezone
    then = (datetime.now(timezone.utc) - timedelta(days=100)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    r, evidence, _ = _run(tmp_path, _full(**{
        "iam get-role": _role(RoleLastUsed={"LastUsedDate": then, "Region": "us-gov-west-1"})}))
    assert r.returncode == 0, r.stderr
    assert _record(evidence)["LastActivity"]["DaysSinceLastUsed"] == 100


def test_a_role_used_moments_ago_is_zero_days_not_a_negative_number(tmp_path):
    """Clock skew between the caller and IAM must not produce a negative age,
    which would fall outside any 0-N window and read as a dormant role."""
    from datetime import datetime, timedelta, timezone
    ahead = (datetime.now(timezone.utc) + timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    r, evidence, _ = _run(tmp_path, _full(**{
        "iam get-role": _role(RoleLastUsed={"LastUsedDate": ahead, "Region": "us-gov-west-1"})}))
    assert r.returncode == 0, r.stderr
    assert _record(evidence)["LastActivity"]["DaysSinceLastUsed"] == 0


def test_a_role_with_no_policies_at_all_is_empty_not_absent(tmp_path):
    r, evidence, _ = _run(tmp_path, _full(**{
        "iam list-attached-role-policies": [], "iam list-role-policies": []}))
    assert r.returncode == 0, r.stderr
    rec = _record(evidence)
    assert rec["AttachedPolicies"] == []
    assert rec["InlinePolicies"] == []
    assert rec["AttachedPolicies"] is not None, "empty must not collapse into unread"


def test_each_role_writes_its_own_file_so_a_fanout_cannot_overwrite_itself(tmp_path):
    """Two roles in one account share a profile; only the role tells the files apart."""
    evidence = tmp_path / "evidence"
    _run(tmp_path, _full())
    _run(tmp_path, _full(**{"iam get-role": _role(RoleName="OtherRole")}), IAM_ROLE="OtherRole")
    assert sorted(p.name for p in evidence.glob("*.json")) == [
        "aws_iam_role_detail_ambient_OtherRole.json",
        "aws_iam_role_detail_ambient_example-Role.json",
    ]


def test_no_role_named_is_bad_config_before_any_api_call(tmp_path):
    r, evidence, calls = _run(tmp_path, _full(), IAM_ROLE="")
    assert r.returncode == 1
    assert _status(tmp_path)["code"] == "bad_config"
    assert calls == [], "nothing should be asked of AWS without a role to ask about"
    assert not list(evidence.glob("*.json")) if evidence.exists() else True
