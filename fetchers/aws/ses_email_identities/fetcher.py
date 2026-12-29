#!/usr/bin/env python3
"""AWS SES email identities.

Each identity's verification, DKIM signing and custom MAIL FROM, and the account's
sending posture, in one region. When the identity list could not be read, the results
and every identity count are null: an unread region is not one with no identities.

Output: $EVIDENCE_DIR/aws_ses_email_identities_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]


def list_identities(run: aws.Run) -> Optional[List[Row]]:
    """Every page of the list, or None when a page failed. boto3 has no paginator for it."""
    rows: List[Row] = []
    token = ""
    while True:
        page = run.call("sesv2", "list_email_identities", named="ses:ListEmailIdentities", PageSize=100,
                        **({"NextToken": token} if token else {}))
        if page is None:
            return None
        rows += page.get("EmailIdentities") or []
        token = page.get("NextToken") or ""
        if not token:
            return rows


def identity_record(run: aws.Run, listed: Row) -> Row:
    name = listed.get("IdentityName")
    detail = run.call("sesv2", "get_email_identity", named="ses:GetEmailIdentity",
                      label=f"aws sesv2 get-email-identity failed for {name}", EmailIdentity=name)
    if detail is None:
        return {"identity_name": name, "identity_type": listed.get("IdentityType"), "readable": False}
    dkim = detail.get("DkimAttributes") or {}
    mail_from = detail.get("MailFromAttributes") or {}
    return {
        "identity_name": name,
        "identity_type": detail.get("IdentityType") or listed.get("IdentityType"),
        "readable": True,
        "verification_status": detail.get("VerificationStatus"),
        "verified_for_sending": detail.get("VerifiedForSendingStatus"),
        "sending_enabled": listed.get("SendingEnabled"),
        "feedback_forwarding": detail.get("FeedbackForwardingStatus"),
        "dkim_signing_enabled": dkim.get("SigningEnabled"),
        "dkim_status": dkim.get("Status"),
        "dkim_signing_origin": dkim.get("SigningAttributesOrigin"),
        "dkim_current_key_length": dkim.get("CurrentSigningKeyLength"),
        "dkim_next_key_length": dkim.get("NextSigningKeyLength"),
        "dkim_tokens": dkim.get("Tokens") or [],
        "mail_from_domain": mail_from.get("MailFromDomain"),
        "mail_from_domain_status": mail_from.get("MailFromDomainStatus"),
        "mail_from_behavior_on_mx_failure": mail_from.get("BehaviorOnMxFailure"),
    }


def account_record(account: Row) -> Row:
    quota = account.get("SendQuota") or {}
    return {
        "sending_enabled": account.get("SendingEnabled"),
        "production_access_enabled": account.get("ProductionAccessEnabled"),
        "enforcement_status": account.get("EnforcementStatus"),
        "suppressed_reasons": (account.get("SuppressionAttributes") or {}).get("SuppressedReasons") or [],
        "max_24_hour_send": quota.get("Max24HourSend"),
        "max_send_rate": quota.get("MaxSendRate"),
        "sent_last_24_hours": quota.get("SentLast24Hours"),
    }


def summarize(identities: Optional[List[Row]], account: Optional[Row]) -> Row:
    def count(matches: Callable[[Row], bool]) -> Optional[int]:
        return None if identities is None else sum(matches(row) for row in identities)

    def posture(read: Callable[[Row], Any]) -> Any:
        return None if account is None else read(account)

    def domain(row: Row) -> bool:
        return row["identity_type"] == "DOMAIN"

    return {
        "identities": count(lambda row: True),
        "identities_readable": count(lambda row: row["readable"]),
        "identities_unreadable": count(lambda row: not row["readable"]),
        "verified_for_sending": count(lambda row: row.get("verified_for_sending") is True),
        "sending_enabled": count(lambda row: row.get("sending_enabled") is True),
        "dkim_signing_enabled": count(lambda row: row.get("dkim_signing_enabled") is True),
        "dkim_status_success": count(lambda row: row.get("dkim_status") == "SUCCESS"),
        "dkim_rsa_2048": count(lambda row: row.get("dkim_current_key_length") == "RSA_2048_BIT"),
        "domain_identities": count(domain),
        "domain_identities_custom_mail_from": count(
            lambda row: domain(row) and row.get("mail_from_domain") is not None
            and row.get("mail_from_domain_status") == "SUCCESS"),
        "account_sending_enabled": posture(lambda a: a["sending_enabled"]),
        "production_access_enabled": posture(lambda a: a["production_access_enabled"]),
        "enforcement_status": posture(lambda a: a["enforcement_status"]),
        "suppression_bounce": posture(lambda a: "BOUNCE" in a["suppressed_reasons"]),
        "suppression_complaint": posture(lambda a: "COMPLAINT" in a["suppressed_reasons"]),
    }


def collect(run: aws.Run) -> None:
    answer = run.call("sesv2", "get_account", named="ses:GetAccount")
    account = None if answer is None else account_record(answer)
    listed = list_identities(run)
    identities = None if listed is None else sorted(
        (identity_record(run, row) for row in listed), key=lambda row: row["identity_name"])
    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "account": account,
        "results": identities,
        "summary": summarize(identities, account),
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_ses_email_identities", collect, results=None))
