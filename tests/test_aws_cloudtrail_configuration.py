"""aws_cloudtrail_configuration reads every trail and what each one records.

`list-trails` returns the trails of every region. By name, CloudTrail finds a
trail only in its home region; by ARN, from any region. Before 0.1.1 the fetcher
used the name, so a trail homed elsewhere was left out. Before 0.2.0 it read the
event selectors from the get-trail response, which never holds them, so
`read_write_type` was always "All". Each test runs the real fetcher against a
fake CloudTrail that answers for a trail by its ARN only.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402


def _trail(name: str, region: str = "us-east-1") -> dict:
    return {
        "Name": name,
        "TrailARN": f"arn:aws:cloudtrail:{region}:111111111111:trail/{name}",
        "HomeRegion": region,
        "S3BucketName": f"{name}-logs",
        "IsMultiRegionTrail": False,
        "LogFileValidationEnabled": True,
    }


def _basic(read_write: str = "All", management: bool = True, data: list | None = None,
           exclude: list | None = None) -> dict:
    return {"ReadWriteType": read_write, "IncludeManagementEvents": management,
            "DataResources": data or [], "ExcludeManagementEventSources": exclude or []}


def _advanced(name: str, category: str, *fields: dict) -> dict:
    return {"Name": name, "FieldSelectors": [{"Field": "eventCategory", "Equals": [category]}, *fields]}


# What CloudTrail returns for a trail whose selectors nobody changed.
DEFAULT = {"EventSelectors": [_basic()]}
S3_DATA = {"Type": "AWS::S3::Object", "Values": ["arn:aws:s3"]}


def _run(tmp_path: Path, selectors: dict, trails: list | None = None, denied: str = "") -> tuple[dict, dict]:
    """Run the fetcher; `selectors` maps a trail name to its get-event-selectors response."""
    trails = trails or [_trail(name) for name in selectors]
    rules = [on("cloudtrail", denied, error="AccessDeniedException")] if denied else []
    # One trail on each page: every page has to be read.
    rules.append(on("cloudtrail", "list_trails", *({"Trails": [{k: t[k] for k in ("Name", "TrailARN", "HomeRegion")}]} for t in trails)))
    for t in trails:
        arn = t["TrailARN"]
        rules += [on("cloudtrail", "get_event_selectors", {"TrailARN": arn, **selectors.get(t["Name"], {})}, when={"TrailName": arn}),
                  on("cloudtrail", "get_trail", {"Trail": t}, when={"Name": arn}),
                  on("cloudtrail", "get_trail_status", {"IsLogging": True}, when={"Name": arn})]
    run = aws_parity.run_python("cloudtrail_configuration", aws_parity.case(*rules, region="us-east-1"), tmp_path)
    assert run["unexpected"] == []
    (evidence,) = run["files"].values()
    return run, evidence


def _record(evidence: dict, name: str) -> dict:
    (record,) = [s for s in evidence["results"]["trail_event_selectors"] if s["trail_name"] == name]
    return record


def test_trail_homed_in_another_region_is_read(tmp_path):
    run, evidence = _run(tmp_path, {"local": DEFAULT, "remote": DEFAULT},
                       trails=[_trail("local", "us-east-1"), _trail("remote", "us-east-2")])
    assert run["exit"] == 0, run["stderr"]
    results = evidence["results"]
    assert set(results["trail_details"]) == {"local", "remote"}
    assert results["trail_details"]["remote"]["HomeRegion"] == "us-east-2"
    assert set(results["trail_status"]) == {"local", "remote"}
    assert results["summary"]["trail_count"] == 2
    assert results["summary"]["enabled_trails"] == 2
    assert set(results["summary"]["trails"]) == {"local", "remote"}
    assert _record(evidence, "remote")["trail_arn"] == _trail("remote", "us-east-2")["TrailARN"]
    assert _record(evidence, "remote")["event_selectors"] == DEFAULT["EventSelectors"]
    assert evidence["metadata"]["partial_failure"] is False
    assert evidence["metadata"]["api_failures"] == []


def test_basic_selectors_are_kept_and_summarized(tmp_path):
    selectors = [_basic("WriteOnly", data=[S3_DATA], exclude=["kms.amazonaws.com"])]
    run, evidence = _run(tmp_path, {"main": {"EventSelectors": selectors}})
    assert run["exit"] == 0, run["stderr"]
    assert _record(evidence, "main") == {
        "trail_name": "main",
        "trail_arn": _trail("main")["TrailARN"],
        "event_selectors": selectors,
        "advanced_event_selectors": [],
        "management_read_write_type": "WriteOnly",
        "excluded_management_event_sources": ["kms.amazonaws.com"],
        "data_event_resource_types": ["AWS::S3::Object"],
    }
    assert evidence["results"]["summary"]["trails"]["main"]["read_write_type"] == "WriteOnly"


def test_advanced_selectors_are_kept_and_summarized(tmp_path):
    selectors = [
        _advanced("management", "Management", {"Field": "readOnly", "Equals": ["false"]},
                  {"Field": "eventSource", "NotEquals": ["rdsdata.amazonaws.com", "kms.amazonaws.com"]}),
        _advanced("tables", "Data", {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]}),
        _advanced("objects", "Data", {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                  {"Field": "readOnly", "Equals": ["true"]}),
        _advanced("endpoints", "NetworkActivity", {"Field": "eventSource", "Equals": ["ec2.amazonaws.com"]}),
    ]
    run, evidence = _run(tmp_path, {"main": {"AdvancedEventSelectors": selectors}})
    assert run["exit"] == 0, run["stderr"]
    record = _record(evidence, "main")
    assert record["event_selectors"] == []
    assert record["advanced_event_selectors"] == selectors
    assert record["management_read_write_type"] == "WriteOnly"
    assert record["excluded_management_event_sources"] == ["kms.amazonaws.com", "rdsdata.amazonaws.com"]
    assert record["data_event_resource_types"] == ["AWS::DynamoDB::Table", "AWS::S3::Object"]
    assert evidence["results"]["summary"]["trails"]["main"]["read_write_type"] == "WriteOnly"


@pytest.mark.parametrize("response, expected", [
    (DEFAULT, "All"),
    ({"EventSelectors": [_basic("ReadOnly")]}, "ReadOnly"),
    # A trail records what any of its selectors matches, so these two record everything between them.
    ({"EventSelectors": [_basic("ReadOnly"), _basic("WriteOnly")]}, "All"),
    ({"EventSelectors": [_basic("WriteOnly"), _basic("WriteOnly", data=[S3_DATA])]}, "WriteOnly"),
    # The data events of the first selector say nothing about management events.
    ({"EventSelectors": [_basic("All", management=False, data=[S3_DATA]), _basic("WriteOnly")]}, "WriteOnly"),
    ({"EventSelectors": [_basic("All", management=False, data=[S3_DATA])]}, "None"),
    ({"AdvancedEventSelectors": [_advanced("m", "Management")]}, "All"),
    ({"AdvancedEventSelectors": [_advanced("m", "Management", {"Field": "readOnly", "Equals": ["true"]})]}, "ReadOnly"),
    ({"AdvancedEventSelectors": [_advanced("d", "Data", {"Field": "resources.type", "Equals": ["AWS::S3::Object"]})]},
     "None"),
    ({}, "None"),
], ids=["default", "read", "read+write", "write+write", "data-then-write", "data-only", "advanced-all",
        "advanced-read", "advanced-data-only", "no-selectors"])
def test_read_write_type_covers_the_management_events_the_trail_records(tmp_path, response, expected):
    run, evidence = _run(tmp_path, {"main": response})
    assert run["exit"] == 0, run["stderr"]
    assert evidence["results"]["summary"]["trails"]["main"]["read_write_type"] == expected
    assert _record(evidence, "main")["management_read_write_type"] == expected


def test_denied_selectors_are_null_and_fail_the_run_but_keep_the_other_evidence(tmp_path):
    run, evidence = _run(tmp_path, {"main": DEFAULT}, denied="get_event_selectors")
    assert run["exit"] == 1
    record = _record(evidence, "main")
    assert record.pop("trail_name") == "main"
    assert record.pop("trail_arn") == _trail("main")["TrailARN"]
    assert record == dict.fromkeys([
        "event_selectors", "advanced_event_selectors", "management_read_write_type",
        "excluded_management_event_sources", "data_event_resource_types"])
    results = evidence["results"]
    assert results["summary"]["trails"]["main"]["read_write_type"] == "Unknown"
    assert results["summary"]["trails"]["main"]["is_logging"] is True
    assert results["trail_details"]["main"]["S3BucketName"] == "main-logs"
    assert evidence["metadata"]["partial_failure"] is True
    (failure,) = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "cloudtrail:GetEventSelectors"
    assert failure["type"] == "not_authorized"
    assert "AccessDeniedException" in failure["message"]
    assert run["failure"]["code"] == "not_authorized"
    assert "get-event-selectors failed for main" in run["failure"]["error"]


def test_selectors_are_kept_when_get_trail_is_denied(tmp_path):
    run, evidence = _run(tmp_path, {"main": DEFAULT}, denied="get_trail")
    assert run["exit"] == 1
    assert evidence["results"]["trail_details"] == {}
    assert _record(evidence, "main")["management_read_write_type"] == "All"


def test_an_unread_trail_list_is_null_and_an_empty_one_is_not(tmp_path):
    for name in ("denied", "empty"):
        (tmp_path / name).mkdir()
    run, evidence = _run(tmp_path / "denied", {}, denied="list_trails")
    assert run["exit"] == 1
    assert evidence["results"]["trail_event_selectors"] is None
    assert evidence["metadata"]["api_failures"][0]["operation"] == "cloudtrail:ListTrails"
    run, evidence = _run(tmp_path / "empty", {})
    assert run["exit"] == 0, run["stderr"]
    assert evidence["results"]["trail_event_selectors"] == []
    assert evidence["results"]["summary"]["issues"] == ["no_trails_configured"]


def test_same_named_trails_in_two_regions_each_keep_their_selectors(tmp_path):
    run, evidence = _run(tmp_path, {"main": DEFAULT}, trails=[_trail("main", "us-east-1"), _trail("main", "us-west-2")])
    assert run["exit"] == 0, run["stderr"]
    assert [s["trail_arn"].split(":")[3] for s in evidence["results"]["trail_event_selectors"]] == [
        "us-east-1", "us-west-2"]


def test_selectors_larger_than_the_command_line_limit_are_kept(tmp_path):
    values = [f"arn:aws:s3:::example-bucket-{i:04}/" + "prefix/" * 140 for i in range(250)]
    selectors = {f"trail-{n}": {"EventSelectors": [_basic(data=[{"Type": "AWS::S3::Object", "Values": values}])]}
                 for n in range(5)}
    assert len(json.dumps(selectors)) > 1_100_000
    run, evidence = _run(tmp_path, selectors)
    assert run["exit"] == 0, run["stderr"]
    assert len(evidence["results"]["trail_event_selectors"]) == 5
    assert _record(evidence, "trail-4")["event_selectors"][0]["DataResources"][0]["Values"] == values
