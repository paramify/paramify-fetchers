"""aws_route53_dnssec records the DNSSEC signing state of every public hosted zone.

The test holds the fetcher to the cases a validator cannot tell apart on its
own: a zone that does not sign is a fact, not a failure; a zone whose DNSSEC
status could not be read is neither signing nor not signing; a zone list that
failed is null, not an account with no zones; and every page of the list is read.
"""
from __future__ import annotations

import importlib
import json
import os
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

pytest.importorskip("boto3")

import botocore.client  # noqa: E402

from tests import aws_parity  # noqa: E402
from tests.aws_fake import FakeAws, on  # noqa: E402

LIST, GET = ("route53", "list_hosted_zones"), ("route53", "get_dnssec")
KMS_ARN = "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/example-key"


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
    return [on(*LIST, *({"HostedZones": page} for page in pages))] + [
        on(*GET, error="AccessDenied", when={"HostedZoneId": zone_id})
        if body == "denied" else on(*GET, body, when={"HostedZoneId": zone_id})
        for zone_id, body in dnssec.items()]


def _run(tmp_path: Path, rules: list, region: str = "us-gov-west-1", env: dict | None = None) -> SimpleNamespace:
    run = aws_parity.run_python("route53_dnssec", aws_parity.case(*rules, region=region, env=env), tmp_path)
    ((name, evidence),) = run["files"].items()
    return SimpleNamespace(
        code=run["exit"], stderr=run["stderr"], status=run["failure"], requests=run["requests"], evidence=evidence,
        path=tmp_path / "evidence" / name, summary=evidence["summary"], metadata=evidence["metadata"],
        dnssec_calls=[r[3]["HostedZoneId"] for r in run["requests"] if r[1] == "get_dnssec"])


def test_signing_and_not_signing_zones_are_counted_and_private_zones_skipped(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org."),
              _zone("Z3EXAMPLE", "internal.example.", private=True)]]
    run = _run(tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": NOT_SIGNING}))
    assert run.code == 0, run.stderr
    assert run.path.name == "aws_route53_dnssec_ambient.json", "hosted zones are global, so no region"
    assert run.summary == {
        "public_zones": 2, "private_zones_skipped": 1,
        "zones_signing": 1, "zones_not_signing": 1, "zones_not_signing_names": ["example.org."],
        "zones_unreadable": 0, "zones_unreadable_names": [],
    }
    assert "Z3EXAMPLE" not in run.dnssec_calls, "a private zone's DNSSEC is not read"
    signed, unsigned = run.evidence["results"]
    assert signed["id"] == "Z1EXAMPLE" and signed["name"] == "example.com." and signed["record_count"] == 4
    assert signed["serve_signature"] == "SIGNING" and signed["dnssec_readable"] is True
    assert signed["key_signing_keys"] == [{
        "name": "example-ksk", "status": "ACTIVE", "status_message": "", "flag": 257,
        "signing_algorithm": "ECDSAP256SHA256", "signing_algorithm_type": 13,
        "digest_algorithm": "SHA-256", "digest_algorithm_type": 2, "key_tag": 12345,
        "ds_record": "12345 13 2 ABCDEF", "kms_arn": KMS_ARN,
        "created_date": "2026-12-01T00:00:00+00:00", "last_modified_date": "2026-12-02T00:00:00+00:00",
    }]
    assert "PUBLIC-KEY-MATERIAL" not in run.path.read_text(), "the public key is not kept"
    assert unsigned["serve_signature"] == "NOT_SIGNING" and unsigned["key_signing_keys"] == []
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    assert run.metadata["region"] == "us-gov-west-1"


def test_an_account_with_no_public_zones_is_empty_not_failed(tmp_path):
    pages = [[_zone("Z3EXAMPLE", "internal.example.", private=True)]]
    run = _run(tmp_path, _rules(pages, {}))
    assert run.code == 0, run.stderr
    assert run.evidence["results"] == []
    assert run.summary["public_zones"] == 0 and run.summary["private_zones_skipped"] == 1
    assert run.summary["zones_signing"] == 0 and run.summary["zones_not_signing"] == 0
    assert not run.dnssec_calls


def test_every_page_of_the_zone_list_is_read(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "a.example.com.")],
             [_zone("Z2EXAMPLE", "b.example.com."), _zone("Z9EXAMPLE", "c.internal.", private=True)],
             [_zone("Z3EXAMPLE", "c.example.com.")]]
    dnssec = {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": _signing(), "Z3EXAMPLE": NOT_SIGNING}
    run = _run(tmp_path, _rules(pages, dnssec))
    assert run.code == 0, run.stderr
    assert [z["id"] for z in run.evidence["results"]] == ["Z1EXAMPLE", "Z2EXAMPLE", "Z3EXAMPLE"]
    assert run.summary["public_zones"] == 3 and run.summary["private_zones_skipped"] == 1
    assert run.summary["zones_signing"] == 2 and run.summary["zones_not_signing_names"] == ["c.example.com."]


def test_a_denied_dnssec_call_is_unreadable_not_unsigned(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org.")]]
    run = _run(tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": "denied"}))
    assert run.code == 1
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
    rules = [on(*LIST, error="AccessDenied")]
    run = _run(tmp_path, rules)
    assert run.code == 1
    assert run.evidence["results"] is None
    assert all(v is None for v in run.summary.values()), run.summary
    assert run.metadata["api_failures"][0]["operation"] == "route53:ListHostedZones"
    assert run.status["code"] == "not_authorized"
    assert not run.dnssec_calls


def test_a_failed_later_page_fails_the_whole_zone_list(tmp_path):
    rules = [on(*LIST, {"HostedZones": [_zone("Z1EXAMPLE", "example.com.")]}, error="Throttling", on_page=1)]
    run = _run(tmp_path, rules)
    assert run.code == 1
    assert run.evidence["results"] is None and run.summary["public_zones"] is None
    assert run.status["code"] == "rate_limited"


def test_without_any_region_the_global_endpoint_region_is_used(tmp_path):
    pages = [[_zone("Z1EXAMPLE", "example.com.")]]
    run = _run(tmp_path, _rules(pages, {"Z1EXAMPLE": _signing()}), region="")
    assert run.code == 0, run.stderr
    assert run.metadata["region"] == "us-east-1"


def test_a_profile_without_a_region_keeps_the_profile_region(tmp_path):
    """boto3 reads the profile's own region (us-gov-west-1 in GovCloud), so none is forced."""
    config = tmp_path / "aws-config"
    config.write_text("[profile example-govcloud]\nregion = us-gov-west-1\n")
    pages = [[_zone("Z1EXAMPLE", "example.com.")]]
    run = _run(tmp_path, _rules(pages, {"Z1EXAMPLE": _signing()}), region="",
               env={"AWS_PROFILE": "example-govcloud", "AWS_CONFIG_FILE": str(config)})
    assert run.code == 0, run.stderr
    assert run.metadata["region"] == ""
    assert run.path.name == "aws_route53_dnssec_example-govcloud.json"
    # GovCloud's own Route 53 endpoint, not the one that us-east-1 gives.
    assert {request[2] for request in run.requests if request[0] == "route53"} == {"aws-us-gov-global"}


def test_a_profile_in_the_env_file_keeps_the_profile_region(tmp_path, monkeypatch):
    """The .env is read before the region is chosen, so us-east-1 is not forced on its profile."""
    monkeypatch.syspath_prepend(str(aws_parity.REPO_ROOT / "fetchers" / "aws" / "_shared"))
    monkeypatch.delitem(sys.modules, "aws_common", raising=False)
    common = importlib.import_module("aws_common")
    (tmp_path / ".env").write_text("AWS_PROFILE=example-govcloud\n")
    (tmp_path / "config").write_text("[profile example-govcloud]\nregion = us-gov-west-1\n")
    monkeypatch.setattr(common, "dotenv_path", lambda: tmp_path / ".env")
    api = FakeAws(_rules([[]], {}))
    monkeypatch.setattr(botocore.client.BaseClient, "_make_api_call", lambda c, n, p: api.answer(c, n, p))
    with mock.patch.dict(os.environ):
        for name in ("AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "PYTHON_DOTENV_DISABLED"):
            os.environ.pop(name, None)
        os.environ.update(AWS_CONFIG_FILE=str(tmp_path / "config"), EVIDENCE_DIR=str(tmp_path / "evidence"))
        with pytest.raises(SystemExit) as stopped:
            runpy.run_path(str(aws_parity.REPO_ROOT / "fetchers" / "aws" / "route53_dnssec" / "fetcher.py"),
                           run_name="__main__")
    monkeypatch.delitem(sys.modules, "aws_common")
    assert stopped.value.code == 0
    (evidence,) = (tmp_path / "evidence").iterdir()
    assert evidence.name == "aws_route53_dnssec_example-govcloud.json"
    assert json.loads(evidence.read_text())["metadata"]["region"] == ""


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    pages = [[_zone("Z1EXAMPLE", "example.com."), _zone("Z2EXAMPLE", "example.org.")]]
    run = _run(tmp_path, _rules(pages, {"Z1EXAMPLE": _signing(), "Z2EXAMPLE": "denied"}))
    assert_summary_documented("aws/route53_dnssec", run.summary)
