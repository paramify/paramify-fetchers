"""aws_iam_roles keeps each role's inline policies and permissions boundary.

Before 0.3.0 the evidence named only the attached managed policies, so a role
that could read a secret or stop a trail through an inline policy looked the
same as one that could not. The tests run the real fetcher against a fake `aws`.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "iam_roles" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# Answers with the raw API shape and applies the name:path pairs of --query itself,
# so a field the query does not ask for does not reach the fetcher. Each list is
# stored as pages. The CLI joins the pages unless a paging option stops it.
FAKE_AWS = r"""
import json, os, re, sys
args = sys.argv[1:]
op = " ".join(args[:2])
with open(os.environ["FAKE_AWS_LOG"], "a") as f:
    f.write(" ".join(args) + "\n")
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
if op in state["denied"]:
    sys.stderr.write("An error occurred (AccessDenied) when calling the " + op + " operation: not authorized\n")
    sys.exit(254)
def joined(name):
    pages = state[name]
    if {"--no-paginate", "--max-items"} & set(args):
        pages = pages[:1]
    return [item for page in pages for item in page]
query = args[args.index("--query") + 1] if "--query" in args else ""
def project(name):
    fields = re.search(name + r"\[\*\]\.\{([^}]*)\}", query).group(1)
    pairs = [pair.split(":") for pair in fields.split(",")]
    return [{key: item.get(path) for key, path in pairs} for item in joined(name)]
if op == "sts get-caller-identity":
    out = {"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:role/example-reader"}
elif op == "iam list-roles":
    out = joined("Roles")
elif op == "iam get-account-authorization-details":
    out = project("RoleDetailList")
elif op == "iam get-account-password-policy":
    out = {"MinimumPasswordLength": 14}
else:
    sys.exit("fake aws: no response for " + op)
print(json.dumps(out))
"""

TRUST = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
READ_SECRET = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
CHANGE_TRAIL = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail"], "Resource": "*"}]}
ATTACHED = [{"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"}]
OLD_KEYS = ["RoleName", "Arn", "CreateDate", "Description", "MaxSessionDuration", "TrustPolicy",
            "AttachedPolicies", "InstanceProfiles", "Tags"]
NEW_KEYS = ["InlinePolicies", "HasPermissionsBoundary", "PermissionsBoundary"]
BOUNDARY_ARN = "arn:aws-us-gov:iam::111111111111:policy/example-boundary"


def _role(name: str) -> dict:
    return {"RoleName": name, "Arn": f"arn:aws-us-gov:iam::111111111111:role/{name}",
            "CreateDate": "2026-01-01T00:00:00+00:00", "Description": "example", "MaxSessionDuration": 3600,
            "AssumeRolePolicyDocument": TRUST}


def _detail(name: str, **inline: dict) -> dict:
    return {"RoleName": name, "AttachedManagedPolicies": ATTACHED,
            "RolePolicyList": [{"PolicyName": k, "PolicyDocument": v} for k, v in inline.items()],
            "InstanceProfileList": [{"InstanceProfileName": name, "InstanceProfileId": "AIPAEXAMPLE"}],
            "Tags": [{"Key": "env", "Value": "example"}]}


def _new(role: dict) -> list:
    return [role[k] for k in NEW_KEYS]


def _run(tmp_path: Path, state: dict) -> tuple[int, dict, list[str], dict | None]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(f"#!{sys.executable}{FAKE_AWS}")
    exe.chmod(0o755)
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({"denied": []} | state))
    log, status, evidence = tmp_path / "calls.log", tmp_path / "status.json", tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_STATE": str(state_file),
        "FAKE_AWS_LOG": str(log),
        "FETCHER_STATUS_FILE": str(status),
        "EVIDENCE_DIR": str(evidence),
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    reported = json.loads(status.read_text()) if status.exists() else None
    return r.returncode, json.loads(out.read_text())["results"], log.read_text().splitlines(), reported


def test_inline_policies_and_boundary_are_kept_from_every_page(tmp_path):
    code, results, calls, _ = _run(tmp_path, {
        "Roles": [[_role("example-app"), _role("example-plain")], [_role("example-ops")]],
        "RoleDetailList": [[_detail("example-app", read=READ_SECRET), _detail("example-plain")],
                           [_detail("example-ops", trail=CHANGE_TRAIL, read=READ_SECRET) | {"PermissionsBoundary": {
                               "PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}}]],
    })
    assert code == 0
    roles = {r["RoleName"]: r for r in results[:-1]}
    assert roles["example-app"]["InlinePolicies"] == [{"PolicyName": "read", "PolicyDocument": READ_SECRET}]
    # IAM leaves PermissionsBoundary out for a role that has none.
    assert _new(roles["example-plain"]) == [[], False, None]
    assert _new(roles["example-ops"])[1:] == [True, {"PolicyArn": BOUNDARY_ARN}]
    assert roles["example-ops"]["InlinePolicies"] == [
        {"PolicyName": "trail", "PolicyDocument": CHANGE_TRAIL},
        {"PolicyName": "read", "PolicyDocument": READ_SECRET},
    ]
    # The new keys are appended, so patterns that read the existing order still match.
    assert all(list(r) == OLD_KEYS + NEW_KEYS for r in roles.values())
    assert roles["example-app"]["AttachedPolicies"] == [
        ["ReadOnlyAccess", "arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess"]]
    assert roles["example-app"]["InstanceProfiles"] == [["example-app", "AIPAEXAMPLE"]]
    assert results[-1] == {"Type": "PasswordPolicy", "Policy": {"MinimumPasswordLength": 14}}
    assert len(calls) == 4


def test_denied_details_read_as_null_and_fail_the_run(tmp_path):
    code, results, _, reported = _run(tmp_path, {
        "denied": ["iam get-account-authorization-details"],
        "Roles": [[_role("example-app")]],
        "RoleDetailList": [[_detail("example-app", read=READ_SECRET)]],
    })
    assert code == 1
    assert reported["code"] == "not_authorized"
    assert "get-account-authorization-details (roles) failed" in reported["error"]
    role, password_policy = results
    assert _new(role) == [None, None, None]
    # The evidence from the other calls is still written, as before.
    assert role["TrustPolicy"] == TRUST
    assert (role["AttachedPolicies"], role["InstanceProfiles"], role["Tags"]) == ([], [], [])
    assert password_policy["Policy"] == {"MinimumPasswordLength": 14}


def test_role_absent_from_the_details_reads_as_null(tmp_path):
    # A role created between the two calls: its details were never read.
    code, results, _, _ = _run(tmp_path, {
        "Roles": [[_role("example-app"), _role("example-new")]],
        "RoleDetailList": [[_detail("example-app")]],
    })
    assert code == 0
    assert [_new(r) for r in results[:-1]] == [[[], False, None], [None, None, None]]


def test_large_inline_policies_do_not_pass_through_argv(tmp_path):
    # About 3 MB of documents: over the argument limit of macOS and of Linux.
    document = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": [f"arn:aws:s3:::example-{i:04}/*" for i in range(300)]}]}
    names = [f"example-{i}" for i in range(300)]
    code, results, calls, _ = _run(tmp_path, {
        "Roles": [[_role(n) for n in names]],
        "RoleDetailList": [[_detail(n, big=document) for n in names]],
    })
    assert code == 0
    assert len(results) == 301
    assert all(r["InlinePolicies"][0]["PolicyDocument"] == document for r in results[:-1])
    assert len(calls) == 4
