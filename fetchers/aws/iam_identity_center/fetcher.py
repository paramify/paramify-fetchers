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
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

# How AWS answers list-permission-sets for an instance of one account, which can have none.
ACCOUNT_INSTANCE = "not supported for account instances"


def collect_providers(run: aws.Run) -> None:
    providers = run.results["iam_providers"]
    listed = aws.listed(run.call("iam", "list_saml_providers"), "SAMLProviderList")
    if listed is None:
        providers["saml"] = None
    for provider in listed or []:
        arn = provider["Arn"]
        details = run.call("iam", "get_saml_provider", SAMLProviderArn=arn,
                           label=f"aws iam get-saml-provider ({arn}) failed")
        providers["saml"].append({"Arn": arn, "Details": details})

    listed = aws.listed(run.call("iam", "list_open_id_connect_providers"), "OpenIDConnectProviderList")
    if listed is None:
        providers["oidc"] = None
    for provider in listed or []:
        arn = provider["Arn"]
        details = run.call("iam", "get_open_id_connect_provider", OpenIDConnectProviderArn=arn,
                           label=f"aws iam get-open-id-connect-provider ({arn}) failed")
        providers["oidc"].append({"Arn": arn, "Details": details})


def read_permission_sets(run: aws.Run, instance: Dict[str, Any]) -> Tuple[Optional[List[str]], Optional[str]]:
    """The ARNs of the instance's permission sets, or None and the reason they were not read."""
    before = len(run.errors)
    arn, owner = instance["InstanceArn"], instance.get("OwnerAccountId")
    listed = run.call("sso-admin", "list_permission_sets", InstanceArn=arn, label=False)
    if listed is not None:
        return listed.get("PermissionSets") or [], None
    error = run.error
    if ACCOUNT_INSTANCE in error:
        # Its error must not name the cause of another call's failure.
        del run.errors[before:]
        return [], None
    # A member account can see the organization's instance. A delegated administrator can
    # read its permission sets, so only a refusal shows that this account cannot.
    if owner and owner != run.account_id and aws.classify([error]) == "not_authorized":
        del run.errors[before:]
        reason = f"Not readable from account {run.account_id}: account {owner} owns the instance. AWS answered: {error}"
        run.logger.warning("Permission sets of %s: %s", arn, reason)
        return None, reason
    run.fail(f"aws sso-admin list-permission-sets ({arn}) failed")
    return None, error


def collect_identity_center(run: aws.Run) -> None:
    center = run.results["identity_center"]
    # No instance is valid evidence: Identity Center is not configured.
    listed = aws.listed(run.call("sso-admin", "list_instances"), "Instances")
    unread = listed is None
    if listed is None:
        center["instances"] = None
    for instance in listed or []:
        arns, reason = read_permission_sets(run, instance)
        center["instances"].append({**instance, "PermissionSetsError": reason})
        unread = unread or arns is None
        for permission_set in arns or []:
            answer = run.call("sso-admin", "describe_permission_set", InstanceArn=instance["InstanceArn"],
                              PermissionSetArn=permission_set,
                              label=f"aws sso-admin describe-permission-set ({permission_set}) failed")
            center["permission_sets"].append(
                {"PermissionSetArn": permission_set, "Name": None} if answer is None else answer.get("PermissionSet"))
    if unread:
        center["permission_sets"] = None  # not known, which is not "none"


def collect(run: aws.Run) -> None:
    collect_providers(run)
    collect_identity_center(run)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_iam_identity_center", collect, results={
        "iam_providers": {"saml": [], "oidc": []},
        "identity_center": {"instances": [], "permission_sets": []},
    }))
