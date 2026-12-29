#!/usr/bin/env python3
"""AWS federated identity providers and IAM Identity Center.

The SAML and OIDC providers in IAM, and the Identity Center instances with their
permission sets.

Output: $EVIDENCE_DIR/aws_iam_identity_center_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# How AWS answers list-permission-sets for an instance of one account, which can have none.
ACCOUNT_INSTANCE = "not supported for account instances"


def collect_providers(run: aws.Run) -> None:
    providers = run.results["iam_providers"]
    for provider in (run.call("iam", "list_saml_providers") or {}).get("SAMLProviderList") or []:
        arn = provider["Arn"]
        details = run.call("iam", "get_saml_provider", SAMLProviderArn=arn,
                           label=f"aws iam get-saml-provider ({arn}) failed")
        providers["saml"].append({"Arn": arn, "Details": details})

    for provider in (run.call("iam", "list_open_id_connect_providers") or {}).get("OpenIDConnectProviderList") or []:
        arn = provider["Arn"]
        details = run.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=arn,
                           label=f"aws iam get-open-id-connect-provider ({arn}) failed")
        providers["oidc"].append({"Arn": arn, "Details": details})


def collect_identity_center(run: aws.Run) -> None:
    center = run.results["identity_center"]
    # No instance is valid evidence: Identity Center is not configured.
    for instance in (run.call("sso-admin", "list_instances") or {}).get("Instances") or []:
        center["instances"].append(instance)
        arn = instance["InstanceArn"]
        listed = run.call("sso-admin", "list_permission_sets", InstanceArn=arn, label=False)
        if listed is None and ACCOUNT_INSTANCE not in run.error:
            run.fail(f"aws sso-admin list-permission-sets ({arn}) failed")
        for permission_set in (listed or {}).get("PermissionSets") or []:
            answer = run.call("sso-admin", "describe_permission_set", InstanceArn=arn, PermissionSetArn=permission_set,
                              label=f"aws sso-admin describe-permission-set ({permission_set}) failed")
            if answer is not None:
                center["permission_sets"].append(answer.get("PermissionSet"))


def collect(run: aws.Run) -> None:
    collect_providers(run)
    collect_identity_center(run)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_identity_center", collect, results={
        "iam_providers": {"saml": [], "oidc": []},
        "identity_center": {"instances": [], "permission_sets": []},
    }))
