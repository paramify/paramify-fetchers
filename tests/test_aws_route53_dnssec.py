"""aws_route53_dnssec records the DNSSEC signing state of every public hosted zone.

The test holds the fetcher to the cases a validator cannot tell apart on its
own: a zone that does not sign is a fact, not a failure; a zone whose DNSSEC
status could not be read is neither signing nor not signing; a zone list that
failed is null, not an account with no zones; and every page of the list is read.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FETCHER = "route53_dnssec"
KMS_ARN = "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/example-key"
DENIED_DNSSEC = ("An error occurred (AccessDenied) when calling the GetDNSSEC operation: "
                 "User is not authorized to perform: route53:GetDNSSEC")
DENIED_LIST = ("An error occurred (AccessDenied) when calling the ListHostedZones operation: "
               "User is not authorized to perform: route53:ListHostedZones")


def _zone(zone_id, name, private=False, count=4):
    return {"Id": f"/hostedzone/{zone_id}", "Name": name, "CallerReference": "example",
            "Config": {"PrivateZone": private}, "ResourceRecordSetCount": count}


def _ksk(name="example-ksk", status="ACTIVE"):
    return {
        "Name": name, "KmsArn": KMS_ARN, "Flag": 257,
        "SigningAlgorithmMnemonic": "ECDSAP256SHA256", "SigningAlgorithmType": 13,
        "DigestAlgorithmMnemonic": "SHA-256", "DigestAlgorithmType": 2,
        "KeyTag": 12345, "DigestValue": "ABCDEF",
        "PublicKey": "PUBLIC-KEY-MATERIAL", "DNSKEYRecord": "257 3 13 PUBLIC-KEY-MATERIAL",
        "DSRecord": "12345 13 2 ABCDEF", "Status": status, "StatusMessage": "",
        "CreatedDate": "2026-12-01T00:00:00Z", "LastModifiedDate": "2026-12-02T00:00:00Z",
    }


def _signing(*ksks):
    return {"Status": {"ServeSignature": "SIGNING"}, "KeySigningKeys": list(ksks) or [_ksk()]}


NOT_SIGNING = {"Status": {"ServeSignature": "NOT_SIGNING"}, "KeySigningKeys": []}


def _rules(pages, dnssec):
    """pages: a list of zone lists; dnssec: {zone id: response body, or "denied"}."""
    rules = [IDENTITY_RULE]
    # Later pages first: the first-page rule's match is a substring of theirs.
    for i in range(len(pages) - 1, 0, -1):
        body = {"HostedZones": pages[i]}
        if i + 1 < len(pages):
            body["NextToken"] = f"page-{i + 1}"
        rules.append({"match": ["route53 list-hosted-zones", f"--starting-token page-{i}"], "body": body})
    first = {"HostedZones": pages[0]}
    if len(pages) > 1:
        first["NextToken"] = "page-1"
    rules.append({"match": ["route53 list-hosted-zones"], "body": first})
    for zone_id, body in dnssec.items():
        if body == "denied":
            rules.append({"match": [f"route53 get-dnssec --hosted-zone-id {zone_id} "], "error": DENIED_DNSSEC})
        else:
            rules.append({"match": [f"route53 get-dnssec --hosted-zone-id {zone_id} "], "body": body})
    return rules


def test_signing_and_not_signing_zones_are_counted_and_private_zones_skipped(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org."),
              _zone("Z3EXAMPLE", "internal.example.", private=True)]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": NOT_SIGNING}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.path.name == "aws_route53_dnssec_ambient.json", "hosted zones are global, so no region"
    assert run.summary == {
        "public_zones": 2, "private_zones_skipped": 1,
        "zones_signing": 1, "zones_not_signing": 1, "zones_not_signing_names": ["example.org."],
        "zones_unreadable": 0, "zones_unreadable_names": [],
    }
    assert not run.called("Z3EXAMPLE"), "a private zone's DNSSEC is not read"
    signed, unsigned = run.evidence["results"]
    assert signed["id"] == "Z1EXAMPLE" and signed["name"] == "example.com." and signed["record_count"] == 4
    assert signed["serve_signature"] == "SIGNING" and signed["dnssec_readable"] is True
    assert signed["key_signing_keys"] == [{
        "name": "example-ksk", "status": "ACTIVE", "status_message": "", "flag": 257,
        "signing_algorithm": "ECDSAP256SHA256", "signing_algorithm_type": 13,
        "digest_algorithm": "SHA-256", "digest_algorithm_type": 2, "key_tag": 12345,
        "ds_record": "12345 13 2 ABCDEF", "kms_arn": KMS_ARN,
        "created_date": "2026-12-01T00:00:00Z", "last_modified_date": "2026-12-02T00:00:00Z",
    }]
    assert "PUBLIC-KEY-MATERIAL" not in run.path.read_text(), "the public key is not kept"
    assert unsigned["serve_signature"] == "NOT_SIGNING" and unsigned["key_signing_keys"] == []
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.metadata["region"] == "us-gov-west-1"


def test_an_account_with_no_public_zones_is_empty_not_failed(tmp_path):
    pages = [[_zone("Z3EXAMPLE", "internal.example.", private=True)]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {}))
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == []
    assert run.summary["public_zones"] == 0 and run.summary["private_zones_skipped"] == 1
    assert run.summary["zones_signing"] == 0 and run.summary["zones_not_signing"] == 0
    assert not run.called("get-dnssec")


def test_every_page_of_the_zone_list_is_read(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "a.example.com.")],
             [_zone("Z2EXAMPLE", "b.example.com."), _zone("Z9EXAMPLE", "c.internal.", private=True)],
             [_zone("Z3EXAMPLE", "c.example.com.")]]
    dnssec = {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": _signing(), "Z3EXAMPLE": NOT_SIGNING}
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, dnssec))
    assert run.proc.returncode == 0, run.proc.stderr
    assert [z["id"] for z in run.evidence["results"]] == ["Z1EXAMPLE", "Z2EXAMPLE", "Z3EXAMPLE"]
    assert run.summary["public_zones"] == 3 and run.summary["private_zones_skipped"] == 1
    assert run.summary["zones_signing"] == 2 and run.summary["zones_not_signing_names"] == ["c.example.com."]
    assert run.called("--starting-token page-1") and run.called("--starting-token page-2")


def test_a_denied_dnssec_call_is_unreadable_not_unsigned(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org.")]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": "denied"}))
    assert run.proc.returncode == 1
    rows = {z["id"]: z for z in run.evidence["results"]}
    denied = rows["Z2EXAMPLE"]
    assert denied["dnssec_readable"] is False
    assert denied["serve_signature"] is None and denied["key_signing_keys"] is None
    assert denied["name"] == "example.org.", "what the zone list gave is still written"
    assert run.summary["zones_signing"] == 1 and run.summary["zones_not_signing"] == 0
    assert run.summary["zones_unreadable"] == 1 and run.summary["zones_unreadable_names"] == ["example.org."]
    assert run.metadata["partial_failure"] is True
    assert run.metadata["api_failures"][0]["operation"] == "route53:GetDNSSEC"
    assert run.metadata["api_failures"][0]["type"] == "not_authorized"
    assert run.status["code"] == "not_authorized"


def test_a_denied_zone_list_is_null_not_an_empty_account(tmp_path):
    rules = [IDENTITY_RULE, {"match": ["route53 list-hosted-zones"], "error": DENIED_LIST}]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"] is None
    assert all(v is None for v in run.summary.values()), run.summary
    assert run.metadata["api_failures"][0]["operation"] == "route53:ListHostedZones"
    assert run.status["code"] == "not_authorized"
    assert not run.called("get-dnssec")


def test_a_failed_later_page_fails_the_whole_zone_list(tmp_path):
    rules = [IDENTITY_RULE,
             {"match": ["route53 list-hosted-zones", "--starting-token page-1"],
              "error": "An error occurred (Throttling) when calling the ListHostedZones operation: Rate exceeded"},
             {"match": ["route53 list-hosted-zones"],
              "body": {"HostedZones": [_zone("Z1EXAMPLE", "example.com.")], "NextToken": "page-1"}}]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["results"] is None and run.summary["public_zones"] is None
    assert run.status["code"] == "rate_limited"


def test_without_any_region_the_global_endpoint_region_is_used(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com.")]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {"Z1EXAMPLE": _signing()}), region="")
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.metadata["region"] == "us-east-1"


def test_a_profile_without_a_region_keeps_the_profile_region(tmp_path):
    """The CLI reads the profile's own region (us-gov-west-1 in GovCloud), so none is forced."""
    pages = [[_zone("Z1EXAMPLE", "example.com.")]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {"Z1EXAMPLE": _signing()}), region="",
                      env={"AWS_PROFILE": "example-govcloud"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.metadata["region"] == ""
    assert run.path.name == "aws_route53_dnssec_example-govcloud.json"


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org.")]]
    run = run_fetcher(FETCHER, tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": "denied"}))
    assert_summary_documented("aws/route53_dnssec", run.summary)
