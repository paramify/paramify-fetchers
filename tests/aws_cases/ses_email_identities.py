"""Cases for aws_ses_email_identities. See tests/aws_parity.py."""
from tests.aws_parity import case, on

ACCOUNT = {"SendingEnabled": True, "ProductionAccessEnabled": True, "EnforcementStatus": "HEALTHY",
           "DedicatedIpAutoWarmupEnabled": True,
           "SuppressionAttributes": {"SuppressedReasons": ["BOUNCE", "COMPLAINT"]},
           "SendQuota": {"Max24HourSend": 50000.0, "MaxSendRate": 14.5, "SentLast24Hours": 0.0}}
SANDBOX = {"SendingEnabled": False, "ProductionAccessEnabled": False, "EnforcementStatus": "PROBATION",
           "SuppressionAttributes": {"SuppressedReasons": ["COMPLAINT"]},
           "SendQuota": {"Max24HourSend": 200.0, "MaxSendRate": 1.0, "SentLast24Hours": 12.0}}


def listed(name, kind="DOMAIN", **more):
    return {"IdentityName": name, "IdentityType": kind, "SendingEnabled": True} | more


def detail(name, kind="DOMAIN", dkim=None, mail_from=None, **more):
    return on("sesv2", "get_email_identity", {
        "IdentityType": kind, "VerificationStatus": "SUCCESS", "VerifiedForSendingStatus": True,
        "FeedbackForwardingStatus": True,
        "DkimAttributes": {"SigningEnabled": True, "Status": "SUCCESS", "Tokens": ["one", "two"],
                           "SigningAttributesOrigin": "AWS_SES", "CurrentSigningKeyLength": "RSA_2048_BIT",
                           "NextSigningKeyLength": "RSA_2048_BIT"} | (dkim or {}),
        "MailFromAttributes": {"BehaviorOnMxFailure": "USE_DEFAULT_VALUE"} | (mail_from or {})} | more,
        when={"EmailIdentity": name})


GOOD = on("sesv2", "get_account", ACCOUNT)
MAIL_FROM = {"MailFromDomain": "mail.example.com", "MailFromDomainStatus": "SUCCESS",
             "BehaviorOnMxFailure": "REJECT_MESSAGE"}
# Out of order, in upper case and not ASCII: the rows are sorted by name.
MANY = [listed("example.com"), listed("Zeta.example.com"), listed("münchen.example"),
        listed("alerts@example.net", "EMAIL_ADDRESS", SendingEnabled=False)]
DETAILS = [
    detail("example.com", mail_from=MAIL_FROM),
    detail("Zeta.example.com", dkim={"Status": "PENDING", "CurrentSigningKeyLength": "RSA_1024_BIT"},
           mail_from={"MailFromDomain": "mail.zeta.example.com", "MailFromDomainStatus": "PENDING"}),
    detail("münchen.example", "MANAGED_DOMAIN", dkim={"SigningEnabled": False, "Status": "NOT_STARTED"}),
    detail("alerts@example.net", "EMAIL_ADDRESS", mail_from=MAIL_FROM, VerificationStatus="FAILED",
           VerifiedForSendingStatus=False, FeedbackForwardingStatus=False)]
LIST = on("sesv2", "list_email_identities", {"EmailIdentities": MANY})

CASES = {
    "empty": case(GOOD, on("sesv2", "list_email_identities", {"EmailIdentities": []})),
    "no_list_in_the_answer": case(GOOD, on("sesv2", "list_email_identities", {})),
    "populated": case(GOOD, LIST, *DETAILS),
    "sandbox_account": case(on("sesv2", "get_account", SANDBOX), LIST, *DETAILS),
    "account_with_few_fields": case(on("sesv2", "get_account", {"SendingEnabled": False}), LIST, *DETAILS),
    "account_suppresses_nothing": case(
        on("sesv2", "get_account", ACCOUNT | {"SuppressionAttributes": {"SuppressedReasons": []}}), LIST, *DETAILS),
    "detail_with_few_fields": case(
        GOOD, on("sesv2", "list_email_identities", {"EmailIdentities": [
            {"IdentityName": "bare.example", "IdentityType": "DOMAIN"}]}),
        on("sesv2", "get_email_identity", {"VerifiedForSendingStatus": False})),
    "three_pages": case(GOOD, on("sesv2", "list_email_identities", {"EmailIdentities": MANY[:1]},
                                 {"EmailIdentities": []}, {"EmailIdentities": MANY[1:]}), *DETAILS),
    "page_2_fails": case(GOOD, on("sesv2", "list_email_identities", {"EmailIdentities": MANY[:1]},
                                  {"EmailIdentities": MANY[1:]}, error="ThrottlingException", on_page=1), *DETAILS),
    "list_denied": case(GOOD, on("sesv2", "list_email_identities", error="AccessDenied")),
    "account_denied": case(on("sesv2", "get_account", error="AccessDenied"), LIST, *DETAILS),
    "one_identity_denied": case(GOOD, LIST, on("sesv2", "get_email_identity", error="AccessDenied",
                                               when={"EmailIdentity": "example.com"}), *DETAILS[1:]),
    "every_identity_fails": case(GOOD, LIST, on("sesv2", "get_email_identity", error="NotFoundException")),
    "all_denied": case(on("sesv2", "get_account", error="AccessDenied"),
                       on("sesv2", "list_email_identities", error="AccessDenied")),
    "not_offered_in_the_region": case(on("sesv2", "get_account", error="EndpointConnectionError"),
                                      on("sesv2", "list_email_identities", error="EndpointConnectionError")),
    "no_credentials": case(on("sts", "get_caller_identity", error="NoCredentialsError"),
                           on("sesv2", "get_account", error="NoCredentialsError"),
                           on("sesv2", "list_email_identities", error="NoCredentialsError")),
    "no_identity": case(on("sts", "get_caller_identity", error="ExpiredToken"), GOOD, LIST, *DETAILS),
    "no_region": case(GOOD, LIST, *DETAILS, region=""),
}
