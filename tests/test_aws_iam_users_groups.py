"""aws_iam_users_groups keeps the policies set on the user itself and group inline policies.

Before 0.3.0 the evidence held only each user's groups and each group's
attached policies, so a user with AdministratorAccess attached directly looked the same
as a user with no privilege. The tests run the real fetcher against a fake `aws`.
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
FETCHER = REPO_ROOT / "fetchers" / "aws" / "iam_users_groups" / "fetcher.sh"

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
elif op == "iam list-users":
    out = project("Users")
elif op == "iam list-groups":
    out = project("Groups")
elif op == "iam get-account-authorization-details":
    out = {"Users": project("UserDetailList"), "Groups": project("GroupDetailList")}
elif op == "iam list-access-keys":
    out = [["AKIAEXAMPLE", "Active", "2026-01-01T00:00:00+00:00"]]
elif op == "iam list-mfa-devices":
    out = []
elif op == "iam get-login-profile":
    sys.stderr.write("An error occurred (NoSuchEntity) when calling the GetLoginProfile operation: none\n")
    sys.exit(254)
else:
    sys.exit("fake aws: no response for " + op)
print(json.dumps(out))
"""

DOCUMENT = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}]}
ADMIN = {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws-us-gov:iam::aws:policy/AdministratorAccess"}
BOUNDARY_ARN = "arn:aws-us-gov:iam::111111111111:policy/example-boundary"
OLD_KEYS = ["UserName", "CreateDate", "PasswordLastUsed", "Groups", "AccessKeys", "MFADevices", "HasLoginProfile"]
NEW_KEYS = ["AttachedPolicies", "InlinePolicies", "HasPermissionsBoundary", "PermissionsBoundary"]
GROUPS = {
    "Groups": [[{"GroupName": "example-admins", "CreateDate": "2026-01-01T00:00:00+00:00"}],
               [{"GroupName": "example-readers", "CreateDate": "2026-01-01T00:00:00+00:00"}]],
    "GroupDetailList": [[{"GroupName": "example-admins", "AttachedManagedPolicies": [ADMIN], "GroupPolicyList": []}],
                        [{"GroupName": "example-readers", "AttachedManagedPolicies": [],
                          "GroupPolicyList": [{"PolicyName": "read", "PolicyDocument": DOCUMENT}]}]],
}


def _user(name: str) -> dict:
    return {"UserName": name, "CreateDate": "2026-01-01T00:00:00+00:00"}


def _new(user: dict) -> list:
    return [user[k] for k in NEW_KEYS]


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


def test_direct_policies_and_boundary_are_kept_from_every_page(tmp_path):
    code, results, calls, _ = _run(tmp_path, GROUPS | {
        "Users": [[_user("example-direct"), _user("example-grouped")], [_user("example-inline")]],
        "UserDetailList": [
            [{"UserName": "example-direct", "GroupList": [], "AttachedManagedPolicies": [ADMIN]},
             # IAM leaves UserPolicyList and PermissionsBoundary out for a user that has none.
             {"UserName": "example-grouped", "GroupList": ["example-admins"], "AttachedManagedPolicies": []}],
            [{"UserName": "example-inline", "GroupList": [], "AttachedManagedPolicies": [],
              "UserPolicyList": [{"PolicyName": "read", "PolicyDocument": DOCUMENT}],
              "PermissionsBoundary": {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": BOUNDARY_ARN}}],
        ],
    })
    assert code == 0
    users = {u["UserName"]: u for u in results["users"]}
    # The new keys are appended, so patterns that read the existing order still match.
    assert all(list(u) == OLD_KEYS + NEW_KEYS for u in users.values())
    assert _new(users["example-direct"]) == [[["AdministratorAccess", ADMIN["PolicyArn"]]], [], False, None]
    assert _new(users["example-grouped"]) == [[], [], False, None]
    assert _new(users["example-inline"]) == [
        [], [{"PolicyName": "read", "PolicyDocument": DOCUMENT}], True, {"PolicyArn": BOUNDARY_ARN}]
    assert users["example-grouped"]["Groups"] == ["example-admins"]
    admins, readers = results["groups"]
    assert list(admins) == list(readers) == ["GroupName", "CreateDate", "Policies", "InlinePolicies"]
    assert (admins["Policies"], admins["InlinePolicies"]) == ([["AdministratorAccess", ADMIN["PolicyArn"]]], [])
    assert (readers["Policies"], readers["InlinePolicies"]) == (
        [], [{"PolicyName": "read", "PolicyDocument": DOCUMENT}])
    # Four calls for the account and three for each user, as before.
    assert len(calls) == 4 + 3 * 3


def test_denied_details_read_as_null_and_fail_the_run(tmp_path):
    code, results, _, reported = _run(tmp_path, GROUPS | {
        "denied": ["iam get-account-authorization-details"],
        "Users": [[_user("example-direct")]],
        "UserDetailList": [[]],
    })
    assert code == 1
    assert reported["code"] == "not_authorized"
    assert "get-account-authorization-details (users, groups) failed" in reported["error"]
    (user,) = results["users"]
    assert _new(user) == [None, None, None, None]
    # The evidence from the other calls is still written, as before.
    assert user["AccessKeys"] == [["AKIAEXAMPLE", "Active", "2026-01-01T00:00:00+00:00"]]
    assert user["Groups"] == []
    assert [(g["Policies"], g["InlinePolicies"]) for g in results["groups"]] == [([], None), ([], None)]


def test_user_or_group_absent_from_the_details_reads_as_null(tmp_path):
    # Created between the two calls: its policies were never read.
    code, results, _, _ = _run(tmp_path, GROUPS | {
        "GroupDetailList": GROUPS["GroupDetailList"][:1],
        "Users": [[_user("example-known"), _user("example-new")]],
        "UserDetailList": [[{"UserName": "example-known", "GroupList": [], "AttachedManagedPolicies": []}]],
    })
    assert code == 0
    assert [_new(u) for u in results["users"]] == [[[], [], False, None], [None, None, None, None]]
    assert [g["InlinePolicies"] for g in results["groups"]] == [[], None]
