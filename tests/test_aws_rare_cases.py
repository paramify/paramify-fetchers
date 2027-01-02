"""Rare answers: a cut list, a later page that fails, a resource named None, an empty answer, and one cause for one failure."""
from __future__ import annotations

import pytest

from tests import aws_parity
from tests.aws_fake import FakeAws, on

TABLE = {"TransitGatewayRouteTableId": "rtb"}
ROUTES = [{"DestinationCidrBlock": f"10.{n}.0.0/16", "State": "active", "Type": "static"} for n in range(3)]


def outcome(tmp_path, fetcher: str, *rules: dict) -> tuple[dict, dict]:
    run = aws_parity.run_python(fetcher, aws_parity.case(*rules), tmp_path)
    (evidence,) = run["files"].values()
    return run, evidence


def searched(tmp_path, *pages: dict, **failure) -> tuple[int, dict]:
    run, evidence = outcome(
        tmp_path, "transit_gateway_routes",
        on("ec2", "describe_transit_gateways", {"TransitGateways": [{"TransitGatewayId": "tgw"}]}),
        on("ec2", "describe_transit_gateway_route_tables", {"TransitGatewayRouteTables": [TABLE]}),
        on("ec2", "describe_transit_gateway_attachments"), on("ec2", "get_transit_gateway_route_table_associations"),
        on("ec2", "search_transit_gateway_routes", *pages, **failure))
    return run["exit"], evidence["results"]["transit_gateways"][0]["route_tables"][0]


def test_routes_that_aws_left_out_without_a_token_are_reported(tmp_path):
    """boto3 drops AdditionalRoutesAvailable from an answer that it pages, so the cut list read as whole."""
    code, table = searched(tmp_path, {"Routes": ROUTES, "AdditionalRoutesAvailable": True})
    assert (code, table["routes_truncated"], len(table["routes"])) == (1, True, 3)


def test_every_page_of_routes_is_read(tmp_path):
    code, table = searched(tmp_path, {"Routes": ROUTES[:2], "AdditionalRoutesAvailable": True}, {"Routes": ROUTES[2:]})
    assert (code, table["routes_truncated"], len(table["routes"])) == (0, False, 3)


def test_a_page_token_that_comes_back_ends_the_search(tmp_path, monkeypatch):
    answer = FakeAws.answer

    def repeated(fake, client, name, params):
        if name != "SearchTransitGatewayRoutes":
            return answer(fake, client, name, params)
        return answer(fake, client, name, {k: v for k, v in params.items() if k != "NextToken"}) | {"NextToken": "same"}

    monkeypatch.setattr(FakeAws, "answer", repeated)
    code, table = searched(tmp_path, {"Routes": ROUTES})
    assert (code, table["routes_truncated"]) == (1, True)


def test_part_of_the_routes_is_not_the_routes(tmp_path):
    code, table = searched(tmp_path, {"Routes": ROUTES}, error="RequestLimitExceeded", on_page=1)
    assert (code, table["routes"]) == (1, None)


def test_only_the_first_page_can_say_that_firehose_is_not_in_use(tmp_path):
    run, evidence = outcome(
        tmp_path, "firehose_encryption_status",
        on("firehose", "list_delivery_streams", when={"ExclusiveStartDeliveryStreamName": "a"}, error="SubscriptionRequiredException"),
        on("firehose", "list_delivery_streams", {"DeliveryStreamNames": ["a"], "HasMoreDeliveryStreams": True}))
    assert (run["exit"], evidence["results"]) == (1, None)


NAMED_NONE = [
    ("athena_encryption_status", lambda r: [g["name"] for g in r],
     [on("athena", "list_work_groups", {"WorkGroups": [{"Name": "None"}]}), on("athena", "get_work_group", {"WorkGroup": {"Name": "None"}})]),
    ("dynamodb_encryption_status", lambda r: [t["name"] for t in r["tables"]],
     [on("dynamodb", "list_tables", {"TableNames": ["None"]}), on("dynamodb", "describe_table", {"Table": {"TableName": "None"}})]),
    ("dynamodb_pitr_status", lambda r: [t["TableName"] for t in r],
     [on("dynamodb", "list_tables", {"TableNames": ["None"]}),
      on("dynamodb", "describe_continuous_backups", {"ContinuousBackupsDescription": {"ContinuousBackupsStatus": "ENABLED"}})]),
    ("kinesis_encryption_status", lambda r: [s["name"] for s in r],
     [on("kinesis", "list_streams", {"StreamNames": ["None"], "HasMoreStreams": False}),
      on("kinesis", "describe_stream_summary", {"StreamDescriptionSummary": {"StreamName": "None"}})]),
    ("glacier_encryption_status", lambda r: [v["name"] for v in r],
     [on("glacier", "list_vaults", {"VaultList": [{"VaultName": "None"}]}), on("glacier", "get_vault_access_policy", error="ResourceNotFoundException"),
      on("glacier", "get_vault_lock", error="ResourceNotFoundException")]),
]


@pytest.mark.parametrize("fetcher, names, rules", NAMED_NONE, ids=[row[0] for row in NAMED_NONE])
def test_a_resource_named_none_is_a_resource(tmp_path, fetcher, names, rules):
    run, evidence = outcome(tmp_path, fetcher, *rules)
    assert (run["exit"], names(evidence["results"])) == (0, ["None"])


ACL = [on("wafv2", "list_web_acls", {"WebACLs": [{"Name": "a", "Id": "1"}]}), on("wafv2", "get_web_acl")]
EMPTY = [
    ("athena_encryption_status", [on("athena", "list_work_groups", {"WorkGroups": [{"Name": "a"}]}), on("athena", "get_work_group")]),
    ("acm_certificate_status", [on("acm", "list_certificates", {"CertificateSummaryList": [{"CertificateArn": "arn:aws:acm:x:1:certificate/a"}]}),
                                on("acm", "describe_certificate")]),
    ("firehose_encryption_status", [on("firehose", "list_delivery_streams", {"DeliveryStreamNames": ["a"], "HasMoreDeliveryStreams": False}),
                                    on("firehose", "describe_delivery_stream")]),
    ("dynamodb_encryption_status", [on("dynamodb", "list_tables", {"TableNames": ["abc"]}), on("dynamodb", "describe_table")]),
    ("kinesis_encryption_status", [on("kinesis", "list_streams", {"StreamNames": ["a"], "HasMoreStreams": False}),
                                   on("kinesis", "describe_stream_summary")]),
    ("waf_all_rules", ACL), ("waf_dos_rules", ACL),
]


@pytest.mark.parametrize("fetcher, rules", EMPTY, ids=[row[0] for row in EMPTY])
def test_an_empty_answer_is_a_failure(tmp_path, fetcher, rules):
    """The resource is in the list, so an answer without its details says nothing about it."""
    run, evidence = outcome(tmp_path, fetcher, *rules)
    assert run["exit"] == 1
    rows = evidence["results"]["tables"] if isinstance(evidence["results"], dict) else evidence["results"]
    assert all(None in row.values() for row in rows), "a row without its details has null for them"


def test_one_unread_security_configuration_is_one_failure(tmp_path):
    run, evidence = outcome(
        tmp_path, "emr_encryption_status", on("emr", "list_clusters", {"Clusters": [{"Id": i} for i in ("j-1", "j-2", "j-3")]}),
        on("emr", "describe_cluster", {"Cluster": {"SecurityConfiguration": "locked"}}),
        on("emr", "describe_security_configuration", error="AccessDenied"))
    assert run["failure"]["error"] == "1 AWS API failure(s); first: aws emr describe-security-configuration (locked) failed"
    assert [c["at_rest_encryption"] for c in evidence["results"]] == [None] * 3


def test_a_repository_whose_key_is_denied_names_the_cause(tmp_path):
    run, evidence = outcome(
        tmp_path, "codecommit_repositories", on("codecommit", "list_repositories", {"repositories": [{"repositoryName": "a"}]}),
        on("codecommit", "batch_get_repositories", {"errors": [
            {"repositoryName": "a", "errorCode": "EncryptionKeyAccessDeniedException", "errorMessage": "The key cannot be used."}]}))
    assert run["failure"]["code"] == "not_authorized"
    assert evidence["metadata"]["api_failures"][0]["message"] == "EncryptionKeyAccessDeniedException: The key cannot be used."
