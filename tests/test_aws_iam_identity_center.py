"""aws_iam_identity_center reads an Identity Center instance without failing.

Before 0.2.0 the fetcher ran `aws sso-admin list-identity-providers` for each
instance. The AWS CLI has no such command, so on every account with Identity
Center the call failed and the run was a partial failure. The fake `aws` below
rejects any command it does not know, as the real CLI does, and the test runs
the real fetcher against it. It also answers each read of one resource only for
that resource's exact ARN: the fetcher used to pass the permission set ARN with
its JSON quotes, so AWS rejected every `describe-permission-set`.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "iam_identity_center" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

INSTANCE = "arn:aws:sso:::instance/ssoins-1111111111111111"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-2222222222222222"
SAML_PROVIDER = "arn:aws:iam::111122223333:saml-provider/Okta"
OIDC_PROVIDER = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"

# The ARN each read must be given, exactly.
REQUIRED_ARGS = {
    "iam get-saml-provider": {"--saml-provider-arn": SAML_PROVIDER},
    "iam get-open-id-connect-provider": {"--open-id-connect-provider-arn": OIDC_PROVIDER},
    "sso-admin list-permission-sets": {"--instance-arn": INSTANCE},
    "sso-admin describe-permission-set": {
        "--instance-arn": INSTANCE, "--permission-set-arn": PERMISSION_SET,
    },
}

# Keyed on "service operation". The responses are already in the shape the
# fetcher's --query asks for. An unknown operation fails as the CLI does, and a
# wrong ARN fails as the API does.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
key = " ".join(args[:2])
with open(os.environ["FAKE_AWS_CALLS"], "a") as log:
    log.write(key + "\n")
responses = json.load(open(os.environ["FAKE_AWS_RESPONSES"]))
if key not in responses:
    sys.stderr.write("aws: [ERROR]: argument operation: Found invalid choice '" + args[1] + "'\n")
    sys.exit(252)
for flag, want in json.loads(os.environ["FAKE_AWS_REQUIRED_ARGS"]).get(key, {}).items():
    got = args[args.index(flag) + 1] if flag in args else None
    if got != want:
        sys.stderr.write("An error occurred (ValidationException): " + flag + " was " + repr(got) + "\n")
        sys.exit(254)
print(json.dumps(responses[key]))
"""


def test_providers_instance_and_permission_sets_are_read_without_failure(tmp_path):
    responses = {
        "sts get-caller-identity": {"Account": "111122223333", "Arn": "arn:aws:iam::111122223333:role/test"},
        "iam list-saml-providers": [{"Arn": SAML_PROVIDER}],
        "iam get-saml-provider": "<EntityDescriptor/>",
        "iam list-open-id-connect-providers": [{"Arn": OIDC_PROVIDER}],
        "iam get-open-id-connect-provider": {"Url": "token.actions.githubusercontent.com"},
        "sso-admin list-instances": [{
            "InstanceArn": INSTANCE, "InstanceId": "ssoins-1111111111111111",
            "IdentityStoreId": "d-1111111111", "OwnerAccountId": "111122223333", "Status": "ACTIVE",
        }],
        "sso-admin list-permission-sets": [PERMISSION_SET],
        "sso-admin describe-permission-set": {
            "Name": "ReadOnly", "PermissionSetArn": PERMISSION_SET, "SessionDuration": "PT1H",
        },
    }

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    resp_file = tmp_path / "responses.json"
    resp_file.write_text(json.dumps(responses))
    calls = tmp_path / "calls.log"
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_RESPONSES": str(resp_file),
        "FAKE_AWS_CALLS": str(calls),
        "FAKE_AWS_REQUIRED_ARGS": json.dumps(REQUIRED_ARGS),
        "EVIDENCE_DIR": str(evidence),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr

    (out,) = evidence.glob("*.json")
    results = json.loads(out.read_text())["results"]
    assert results["iam_providers"] == {
        "saml": [{"Arn": SAML_PROVIDER, "Details": responses["iam get-saml-provider"]}],
        "oidc": [{"Arn": OIDC_PROVIDER, "Details": responses["iam get-open-id-connect-provider"]}],
    }
    identity_center = results["identity_center"]
    assert [i["Status"] for i in identity_center["instances"]] == ["ACTIVE"]
    assert [p["Name"] for p in identity_center["permission_sets"]] == ["ReadOnly"]
    assert set(identity_center) == {"instances", "permission_sets"}
    # Every command the fetcher runs exists, and the test reaches every one of them.
    assert set(calls.read_text().split("\n")) - {""} == set(responses)
