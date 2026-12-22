"""aws_cloudtrail_configuration reads every trail and what each one records.

`list-trails` returns the trails of every region. By name, CloudTrail finds a
trail only in its home region; by ARN, from any region. Before 0.1.1 the fetcher
used the name, so a trail homed elsewhere was left out. Before 0.2.0 it read the
event selectors from the get-trail response, which never holds them, so
`read_write_type` was always "All". The fake `aws` below answers the way
CloudTrail does, and each test runs the real fetcher against it.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "cloudtrail_configuration" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# A trail is found by its ARN from any region, and by its name only in its home region.
# list-trails prints every page at once, as the CLI does unless a paging option limits it.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
op = " ".join(args[:2])
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
region = os.environ["AWS_DEFAULT_REGION"]
if op in state.get("denied", []):
    sys.stderr.write("An error occurred (AccessDeniedException) when calling the operation: "
                     "User is not authorized to perform: " + op + "\n")
    sys.exit(254)
if op == "sts get-caller-identity":
    print(json.dumps({"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:role/test"}))
    sys.exit(0)
if op == "cloudtrail list-trails":
    trails = state["trails"]
    if {"--no-paginate", "--max-items", "--page-size"} & set(args):
        trails = trails[:1]
    print(json.dumps([[t["Name"], t["TrailARN"]] for t in trails]))
    sys.exit(0)
if op in ("cloudtrail get-trail", "cloudtrail get-trail-status", "cloudtrail get-event-selectors"):
    flag = "--trail-name" if op.endswith("get-event-selectors") else "--name"
    name = args[args.index(flag) + 1]
    for t in state["trails"]:
        if name == t["TrailARN"] or (name == t["Name"] and t["HomeRegion"] == region):
            if op.endswith("get-event-selectors"):
                print(json.dumps({"TrailARN": t["TrailARN"], **state["selectors"].get(t["Name"], {})}))
            else:
                print(json.dumps({"Trail": t} if op.endswith("get-trail") else {"IsLogging": True}))
            sys.exit(0)
    sys.stderr.write("An error occurred (TrailNotFoundException) when calling the GetTrail operation: "
                     "Unknown trail: " + name + "\n")
    sys.exit(254)
sys.stderr.write("fake aws: no response for " + op + "\n")
sys.exit(254)
"""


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


def _run(tmp_path: Path, selectors: dict, trails: list | None = None, denied: list | None = None):
    """Run the fetcher; `selectors` maps a trail name to its get-event-selectors response."""
    trails = trails or [_trail(name) for name in selectors]
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps({"trails": trails, "selectors": selectors, "denied": denied or []}))
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_STATE": str(state_file),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    (out,) = evidence.glob("*.json")
    return r, json.loads(out.read_text())


def _record(evidence: dict, name: str) -> dict:
    (record,) = [s for s in evidence["results"]["trail_event_selectors"] if s["trail_name"] == name]
    return record


def test_trail_homed_in_another_region_is_read(tmp_path):
    r, evidence = _run(tmp_path, {"local": DEFAULT, "remote": DEFAULT},
                       trails=[_trail("local", "us-east-1"), _trail("remote", "us-east-2")])
    assert r.returncode == 0, r.stderr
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
    r, evidence = _run(tmp_path, {"main": {"EventSelectors": selectors}})
    assert r.returncode == 0, r.stderr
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
    r, evidence = _run(tmp_path, {"main": {"AdvancedEventSelectors": selectors}})
    assert r.returncode == 0, r.stderr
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
    r, evidence = _run(tmp_path, {"main": response})
    assert r.returncode == 0, r.stderr
    assert evidence["results"]["summary"]["trails"]["main"]["read_write_type"] == expected
    assert _record(evidence, "main")["management_read_write_type"] == expected


def test_denied_selectors_are_null_and_fail_the_run_but_keep_the_other_evidence(tmp_path):
    r, evidence = _run(tmp_path, {"main": DEFAULT}, denied=["cloudtrail get-event-selectors"])
    assert r.returncode == 1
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
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized"
    assert "get-event-selectors failed for main" in status["error"]


def test_selectors_are_kept_when_get_trail_is_denied(tmp_path):
    r, evidence = _run(tmp_path, {"main": DEFAULT}, denied=["cloudtrail get-trail"])
    assert r.returncode == 1
    assert evidence["results"]["trail_details"] == {}
    assert _record(evidence, "main")["management_read_write_type"] == "All"


def test_an_unread_trail_list_is_null_and_an_empty_one_is_not(tmp_path):
    for name in ("denied", "empty"):
        (tmp_path / name).mkdir()
    r, evidence = _run(tmp_path / "denied", {}, denied=["cloudtrail list-trails"])
    assert r.returncode == 1
    assert evidence["results"]["trail_event_selectors"] is None
    assert evidence["metadata"]["api_failures"][0]["operation"] == "cloudtrail:ListTrails"
    r, evidence = _run(tmp_path / "empty", {})
    assert r.returncode == 0, r.stderr
    assert evidence["results"]["trail_event_selectors"] == []
    assert evidence["results"]["summary"]["issues"] == ["no_trails_configured"]


def test_same_named_trails_in_two_regions_each_keep_their_selectors(tmp_path):
    r, evidence = _run(tmp_path, {"main": DEFAULT}, trails=[_trail("main", "us-east-1"), _trail("main", "us-west-2")])
    assert r.returncode == 0, r.stderr
    assert [s["trail_arn"].split(":")[3] for s in evidence["results"]["trail_event_selectors"]] == [
        "us-east-1", "us-west-2"]


def test_selectors_larger_than_the_command_line_limit_are_kept(tmp_path):
    values = [f"arn:aws:s3:::example-bucket-{i:04}/" + "prefix/" * 140 for i in range(250)]
    selectors = {f"trail-{n}": {"EventSelectors": [_basic(data=[{"Type": "AWS::S3::Object", "Values": values}])]}
                 for n in range(5)}
    assert len(json.dumps(selectors)) > 1_100_000
    r, evidence = _run(tmp_path, selectors)
    assert r.returncode == 0, r.stderr
    assert len(evidence["results"]["trail_event_selectors"]) == 5
    assert _record(evidence, "trail-4")["event_selectors"][0]["DataResources"][0]["Values"] == values
