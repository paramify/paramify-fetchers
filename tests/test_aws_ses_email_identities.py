"""aws_ses_email_identities reports SES identity authentication and account sending posture."""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FETCHER = "ses_email_identities"
DENIED = (
    "An error occurred (AccessDeniedException) when calling the GetEmailIdentity "
    "operation: not authorized to perform: ses:GetEmailIdentity"
)

ACCOUNT = {
    "SendingEnabled": True,
    "ProductionAccessEnabled": True,
    "EnforcementStatus": "HEALTHY",
    "SuppressionAttributes": {"SuppressedReasons": ["BOUNCE", "COMPLAINT"]},
    "SendQuota": {"Max24HourSend": 50000.0, "MaxSendRate": 14.0, "SentLast24Hours": 0.0},
}


def _identity(name, kind="DOMAIN", *, mail_from=None, dkim_status="SUCCESS", key="RSA_2048_BIT"):
    detail = {
        "IdentityType": kind,
        "VerificationStatus": "SUCCESS",
        "VerifiedForSendingStatus": True,
        "FeedbackForwardingStatus": True,
        "DkimAttributes": {
            "SigningEnabled": True,
            "Status": dkim_status,
            "Tokens": ["token-one"],
            "SigningAttributesOrigin": "AWS_SES",
            "CurrentSigningKeyLength": key,
            "NextSigningKeyLength": key,
        },
        "MailFromAttributes": {"BehaviorOnMxFailure": "USE_DEFAULT_VALUE"},
    }
    if mail_from:
        detail["MailFromAttributes"]["MailFromDomain"] = mail_from
        detail["MailFromAttributes"]["MailFromDomainStatus"] = "SUCCESS"
    listed = {
        "IdentityType": kind,
        "IdentityName": name,
        "SendingEnabled": True,
        "VerificationStatus": "SUCCESS",
    }
    return listed, detail


def _rules(pairs, account=ACCOUNT, detail_error=None):
    rules = [
        IDENTITY_RULE,
        {"match": ["sesv2 get-account"], "body": account},
        {"match": ["sesv2 list-email-identities"], "body": {"EmailIdentities": [listed for listed, _ in pairs]}},
    ]
    for listed, detail in pairs:
        rule = {"match": ["sesv2 get-email-identity", f"--email-identity {listed['IdentityName']}"]}
        if detail_error and listed["IdentityName"] == detail_error:
            rule["error"] = DENIED
        else:
            rule["body"] = detail
        rules.append(rule)
    return rules


def test_records_dkim_and_missing_domain_mail_from(tmp_path, assert_summary_documented):
    domain = _identity("example.com")
    mailbox = _identity("alerts@example.com", "EMAIL_ADDRESS", mail_from="mail.example.com")
    run = run_fetcher(FETCHER, tmp_path, _rules([domain, mailbox]))
    assert run.proc.returncode == 0, run.proc.stderr
    assert_summary_documented("aws/ses_email_identities", run.summary)
    summary = run.summary
    assert summary["identities"] == 2
    assert summary["dkim_status_success"] == 2
    assert summary["dkim_rsa_2048"] == 2
    assert summary["domain_identities"] == 1
    assert summary["domain_identities_custom_mail_from"] == 0
    assert summary["account_sending_enabled"] is True
    assert summary["production_access_enabled"] is True
    assert summary["enforcement_status"] == "HEALTHY"
    assert summary["suppression_bounce"] is True
    assert summary["suppression_complaint"] is True
    by_name = {row["identity_name"]: row for row in run.evidence["results"]}
    assert by_name["example.com"]["mail_from_domain"] is None
    assert by_name["alerts@example.com"]["mail_from_domain"] == "mail.example.com"
    assert run.metadata["partial_failure"] is False


def test_unreadable_identity_fails_the_run(tmp_path):
    domain = _identity("example.com")
    run = run_fetcher(FETCHER, tmp_path, _rules([domain], detail_error="example.com"))
    assert run.proc.returncode == 1
    assert run.summary["identities_unreadable"] == 1
    assert run.summary["dkim_status_success"] == 0
    assert run.metadata["partial_failure"] is True
    assert run.status["code"] == "not_authorized"


def test_failed_account_call_leaves_account_summary_null(tmp_path):
    domain = _identity("example.com", mail_from="mail.example.com")
    rules = _rules([domain])
    rules[1] = {
        "match": ["sesv2 get-account"],
        "error": "An error occurred (AccessDeniedException) when calling the GetAccount operation: denied",
    }
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.summary["account_sending_enabled"] is None
    assert run.summary["suppression_bounce"] is None
    assert run.evidence["account"] is None
    assert run.summary["domain_identities_custom_mail_from"] == 1
