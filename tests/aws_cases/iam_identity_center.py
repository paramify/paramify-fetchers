from tests.aws_parity import case, on

SINCE_BASH = "the provider details, the instances and the permission sets are read; what was not read is null, not empty"

SAML, SAML_ONE = ("iam", "list_saml_providers"), ("iam", "get_saml_provider")
OIDC, OIDC_ONE = ("iam", "list_open_id_connect_providers"), ("iam", "get_open_id_connect_provider")
INSTANCES, SETS = ("sso-admin", "list_instances"), ("sso-admin", "list_permission_sets")
SET = "arn:aws-us-gov:sso:::permissionSet/ssoins-1/ps-"
PREFIX = "arn:aws-us-gov:iam::111122223333:"
NO_SAML, NO_OIDC = on(*SAML, {"SAMLProviderList": []}), on(*OIDC, {"OpenIDConnectProviderList": []})
NO_INSTANCES = on(*INSTANCES, {"Instances": []})
TWO_SAML = on(*SAML, {"SAMLProviderList": [{"Arn": PREFIX + "saml-provider/Okta", "CreateDate": "2026-01-01T00:00:00+00:00"},
                                           {"Arn": PREFIX + "saml-provider/Entra"}]})
TWO_OIDC = on(*OIDC, {"OpenIDConnectProviderList": [{"Arn": PREFIX + "oidc-provider/github"}, {"Arn": PREFIX + "oidc-provider/eks"}]})
SAML_DOC = on(*SAML_ONE, {"SAMLMetadataDocument": "<EntityDescriptor/>", "ValidUntil": "2027-01-01T00:00:00+00:00"})
OIDC_DOC = on(*OIDC_ONE, {"Url": "token.actions.githubusercontent.com", "ClientIDList": ["sts.amazonaws.com"]})


def instance(name: str, owner: str = "111122223333") -> dict:
    return {"InstanceArn": "arn:aws-us-gov:sso:::instance/" + name, "IdentityStoreId": "d-1", "Status": "ACTIVE",
            "OwnerAccountId": owner}


# The organization's instance, seen from a member account.
ORGANIZATION = on(*INSTANCES, {"Instances": [instance("ssoins-1", owner="999988887777")]})


CASES = {
    "empty": case(NO_SAML, NO_OIDC, NO_INSTANCES),
    "populated": case(TWO_SAML, SAML_DOC, TWO_OIDC, OIDC_DOC,
                      on(*INSTANCES, {"Instances": [instance("ssoins-1")]}, {"Instances": [instance("ssoins-2")]}),
                      on(*SETS, {"PermissionSets": [SET + "1"]}, {"PermissionSets": [SET + "2"]}, when={"InstanceArn": instance("ssoins-1")["InstanceArn"]}),
                      on(*SETS, {"PermissionSets": []}),
                      *(on("sso-admin", "describe_permission_set", {"PermissionSet": {
                          "Name": name, "PermissionSetArn": SET + n, "SessionDuration": "PT1H", "CreatedDate": "2026-01-01T00:00:00+00:00"}},
                          when={"PermissionSetArn": SET + n}) for n, name in (("1", "Admin"), ("2", "ReadOnly")))),
    "account_instance": case(NO_SAML, NO_OIDC, on(*INSTANCES, {"Instances": [instance("ssoins-1")]}), on(
        *SETS, error="ValidationException", message="This operation is not supported for account instances of IAM Identity Center.")),
    "organization_instance_refused": case(NO_SAML, NO_OIDC, ORGANIZATION, on(*SETS, error="AccessDeniedException")),
    "organization_instance_throttled": case(NO_SAML, NO_OIDC, ORGANIZATION, on(*SETS, error="ThrottlingException")),
    "delegated_administrator": case(
        NO_SAML, NO_OIDC, ORGANIZATION, on(*SETS, {"PermissionSets": [SET + "1"]}),
        on("sso-admin", "describe_permission_set", {"PermissionSet": {"Name": "Admin", "PermissionSetArn": SET + "1"}})),
    "own_instance_refused": case(NO_SAML, NO_OIDC, on(*INSTANCES, {"Instances": [instance("ssoins-1")]}),
                                 on(*SETS, error="AccessDeniedException")),
    "lists_denied": case(on(*SAML, error="AccessDenied"), on(*OIDC, error="AccessDenied"), on(*INSTANCES, error="AccessDenied")),
    "saml_denied": case(on(*SAML, error="AccessDenied"), TWO_OIDC, OIDC_DOC, NO_INSTANCES),
    "oidc_denied": case(TWO_SAML, SAML_DOC, on(*OIDC, error="Throttling"), NO_INSTANCES),
    "one_provider_denied": case(
        TWO_SAML, on(*SAML_ONE, error="AccessDenied", when={"SAMLProviderArn": PREFIX + "saml-provider/Okta"}), SAML_DOC,
        TWO_OIDC, on(*OIDC_ONE, error="AccessDenied", when={"OpenIDConnectProviderArn": PREFIX + "oidc-provider/eks"}), OIDC_DOC,
        NO_INSTANCES),
    "no_region": case(NO_SAML, NO_OIDC, region=""),
}
