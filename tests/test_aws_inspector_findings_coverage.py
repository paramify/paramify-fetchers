"""aws_inspector_findings_coverage keeps the account and resource ID on every coverage record, finding and package.

Offline. Findings come from the synthetic Inspector2 fixtures that
aws_inspector_findings_report uses. A stand-in boto3 client answers the shared
Aws class, so the real pagination, query and publication code runs.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FETCHER = ROOT / "fetchers/aws/inspector_findings_coverage/fetcher.py"
FIXTURE = json.loads((ROOT / "fetchers/aws/inspector_findings_report/tests/fixtures/findings.json").read_text())
ACCOUNT, REGION = FIXTURE["account"], FIXTURE["region"]
MEMBER = "444455556666"


def _load():
    spec = importlib.util.spec_from_file_location("inspector_findings_coverage_test_module", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fetcher = _load()
common = sys.modules["inspector_common"]

EC2_ID = "i-0123456789abcdef0"
IMAGE_ID = FIXTURE["findings"]["ecr_image"]["resources"][0]["id"]


def finding(key, **changes):
    record = copy.deepcopy(FIXTURE["findings"][key])
    record.update(changes)
    return record


def member_ec2_finding():
    """An EC2 package finding in a member account, with two vulnerable packages."""
    record = finding("ec2_package", awsAccountId=MEMBER,
                     findingArn=f"arn:aws:inspector2:{REGION}:{MEMBER}:finding/member-ec2")
    record["resources"][0]["id"] = "i-0fedcba9876543210"
    record["packageVulnerabilityDetails"]["vulnerablePackages"].append(
        {"name": "requests", "version": "2.0.0", "packageManager": "PIP", "filePath": "/app/requirements.txt"}
    )
    return record


def coverage_record(account, rid, rtype, status="ACTIVE"):
    record = {
        "accountId": account, "resourceId": rid, "resourceType": rtype,
        "scanType": "PACKAGE", "scanStatus": {"statusCode": status, "reason": "SUCCESSFUL"},
        "lastScannedAt": "2026-12-01T00:00:00+00:00",
    }
    if rtype == fetcher.EC2:
        record["scanMode"] = "EC2_SSM_AGENT_BASED"
        record["resourceMetadata"] = {"ec2": {"amiId": "ami-0123456789abcdef0", "platform": "LINUX",
                                              "tags": {"Name": "web-1"}}}
    else:
        record["resourceMetadata"] = {"ecrRepository": {"name": "example-service"},
                                      "ecrImage": {"tags": ["latest"], "inUseCount": 2}}
    return record


COVERAGE = [
    coverage_record(ACCOUNT, EC2_ID, fetcher.EC2),
    coverage_record(ACCOUNT, IMAGE_ID, fetcher.ECR_IMAGE),
    coverage_record(MEMBER, "i-0aaaaaaaaaaaaaaaa", fetcher.EC2, status="INACTIVE"),
]


def account_state(account, inspector="ENABLED", ec2="ENABLED", ecr="ENABLED"):
    return {"accountId": account, "state": {"status": inspector},
            "resourceState": {"ec2": {"status": ec2}, "ecr": {"status": ecr}, "lambda": {"status": "DISABLED"}}}


def responses():
    return {
        "inspector2 batch-get-account-status": {"_by_account": {
            ACCOUNT: account_state(ACCOUNT), MEMBER: account_state(MEMBER),
        }},
        "sts get-caller-identity": {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/reader"},
        # The caller is the delegated administrator; its one member is associated.
        "inspector2 list-members": {"members": [{"accountId": MEMBER, "relationshipStatus": "ENABLED"}]},
        "inspector2 list-coverage": {"coveredResources": COVERAGE[:2], "nextToken": "p2"},
        "inspector2 list-coverage:p2": {"coveredResources": COVERAGE[2:]},
        "inspector2 list-findings": {"_by_type": {
            fetcher.EC2: {"findings": [finding("ec2_package"), finding("ec2_network"), member_ec2_finding()]},
            fetcher.ECR_IMAGE: {"findings": [finding("ecr_image")]},
        }},
    }


class FakeClient:
    def __init__(self, aws, service):
        self.aws, self.service = aws, service

    def __getattr__(self, method):
        operation = method.replace("_", "-")

        def call(**params):
            self.aws.calls.append({"operation": f"{self.service} {operation}", "params": params})
            key = f"{self.service} {operation}"
            if params.get("nextToken"):
                key += ":" + params["nextToken"]
            if key not in self.aws.responses:
                raise RuntimeError(f"AccessDeniedException: not authorized to perform {key}")
            response = copy.deepcopy(self.aws.responses[key])
            if "_by_account" in response:
                known = response["_by_account"]
                response = {"accounts": [known[a] for a in params["accountIds"] if a in known],
                            "failedAccounts": [{"accountId": a, "errorCode": "ACCESS_DENIED"}
                                               for a in params["accountIds"] if a not in known]}
            if "_by_type" in response:
                response = response["_by_type"][params["filterCriteria"]["resourceType"][0]["value"]]
            return dict(response, ResponseMetadata={"HTTPStatusCode": 200})

        return call


class FakeAws(common.Aws):
    def __init__(self, data):
        self.responses, self.region, self.calls, self.clients = data, REGION, [], {}

    def client(self, service):
        return FakeClient(self, service)


def _run(monkeypatch, tmp_path, data, account_ids="[]"):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv("AWS_INSPECTOR_ACCOUNT_IDS", account_ids)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    aws = FakeAws(data)
    monkeypatch.setattr(fetcher, "Aws", lambda: aws)
    code = fetcher.main()
    (out,) = (tmp_path / "evidence").glob("*.json")
    assert out.name == f"aws_inspector_findings_coverage_ambient_{REGION}.json"
    return code, json.loads(out.read_text()), aws


def test_coverage_keeps_account_and_resource_ids(monkeypatch, tmp_path):
    code, doc, _ = _run(monkeypatch, tmp_path, responses())
    assert code == 0
    coverage = {c["resourceId"]: c for c in doc["results"]["coverage"]}
    assert coverage[EC2_ID] == {
        "accountId": ACCOUNT, "resourceId": EC2_ID, "resourceType": "AWS_EC2_INSTANCE",
        "scanType": "PACKAGE", "scanMode": "EC2_SSM_AGENT_BASED", "statusCode": "ACTIVE",
        "statusReason": "SUCCESSFUL", "lastScannedAt": "2026-12-01T00:00:00+00:00",
        "ec2": {"amiId": "ami-0123456789abcdef0", "platform": "LINUX", "name": "web-1"},
    }
    assert coverage[IMAGE_ID]["ecrImage"]["repositoryName"] == "example-service"
    assert coverage["i-0aaaaaaaaaaaaaaaa"]["accountId"] == MEMBER


def test_findings_keep_account_and_resource_ids(monkeypatch, tmp_path):
    code, doc, _ = _run(monkeypatch, tmp_path, responses())
    assert code == 0
    by_resource = {(f["accountId"], f["resources"][0]["resourceId"], f["type"]): f for f in doc["results"]["findings"]}
    ec2 = by_resource[(ACCOUNT, EC2_ID, "PACKAGE_VULNERABILITY")]
    assert ec2["resources"][0]["ec2"]["imageId"] == "ami-0123456789abcdef0"
    assert ec2["vulnerablePackageCount"] == 1
    image = by_resource[(ACCOUNT, IMAGE_ID, "PACKAGE_VULNERABILITY")]
    assert image["resources"][0]["ecrImage"]["repositoryName"] == "example-service"
    assert image["resources"][0]["ecrImage"]["imageHash"].startswith("sha256:")
    assert (MEMBER, "i-0fedcba9876543210", "PACKAGE_VULNERABILITY") in by_resource
    network = by_resource[(ACCOUNT, EC2_ID, "NETWORK_REACHABILITY")]
    assert network["vulnerabilityId"] is None and network["vulnerablePackageCount"] == 0


def test_each_package_row_carries_its_account_and_resource(monkeypatch, tmp_path):
    code, doc, _ = _run(monkeypatch, tmp_path, responses())
    assert code == 0
    rows = {(p["accountId"], p["resourceId"], p["name"]): p for p in doc["results"]["packages"]}
    assert set(rows) == {
        (ACCOUNT, EC2_ID, "openssl"),
        (ACCOUNT, IMAGE_ID, "zlib"),
        (MEMBER, "i-0fedcba9876543210", "openssl"),
        (MEMBER, "i-0fedcba9876543210", "requests"),
    }
    openssl = rows[(ACCOUNT, EC2_ID, "openssl")]
    assert openssl["resourceType"] == "AWS_EC2_INSTANCE" and openssl["packageManager"] == "OS"
    assert openssl["fixedInVersion"] == "1.0.1"
    assert openssl["findingArn"] == FIXTURE["findings"]["ec2_package"]["findingArn"]
    assert rows[(MEMBER, "i-0fedcba9876543210", "requests")]["packageManager"] == "PIP"


def test_summary(monkeypatch, tmp_path, assert_summary_documented):
    code, doc, _ = _run(monkeypatch, tmp_path, responses())
    assert code == 0
    summary = doc["results"]["summary"]
    assert summary["covered_resources"] == 3
    assert summary["covered_resources_by_type"] == {"AWS_EC2_INSTANCE": 2, "AWS_ECR_CONTAINER_IMAGE": 1}
    assert summary["not_actively_scanned"] == 1
    assert summary["findings"] == 4
    assert summary["findings_by_resource_type"] == {"AWS_EC2_INSTANCE": 3, "AWS_ECR_CONTAINER_IMAGE": 1}
    assert summary["resources_with_findings"] == 3
    assert summary["findings_on_uncovered_resources"] == 1  # the member instance Inspector reports but does not cover
    assert summary["vulnerable_package_rows"] == 4 and summary["os_package_rows"] == 3
    assert summary["accounts"] == [ACCOUNT, MEMBER]
    assert sum(summary["findings_by_severity"].values()) == 4
    assert_summary_documented("aws/inspector_findings_coverage", summary)


def test_queries_ask_for_active_ec2_and_ecr_findings(monkeypatch, tmp_path):
    _, _, aws = _run(monkeypatch, tmp_path, responses(), account_ids=json.dumps([ACCOUNT, MEMBER]))
    finding_queries = [c["params"]["filterCriteria"] for c in aws.calls if c["operation"] == "inspector2 list-findings"]
    assert sorted(q["resourceType"][0]["value"] for q in finding_queries) == ["AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE"]
    for q in finding_queries:
        assert q["findingStatus"] == [{"comparison": "EQUALS", "value": "ACTIVE"}]
        assert [v["value"] for v in q["awsAccountId"]] == [ACCOUNT, MEMBER]
    (coverage_query,) = {json.dumps(c["params"]["filterCriteria"], sort_keys=True)
                         for c in aws.calls if c["operation"] == "inspector2 list-coverage"}
    assert [v["value"] for v in json.loads(coverage_query)["resourceType"]] == ["AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE"]


def test_a_failed_findings_read_is_null_and_fails_the_run(monkeypatch, tmp_path):
    data = responses()
    del data["inspector2 list-findings"]
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 1
    results = doc["results"]
    assert results["findings"] is None and results["packages"] is None
    assert results["summary"]["findings"] is None and results["summary"]["findings_on_uncovered_resources"] is None
    assert results["summary"]["covered_resources"] == 3
    assert doc["metadata"]["partial_failure"] is True
    assert doc["metadata"]["api_failures"][0]["operation"] == "inspector2 list-findings"
    assert set(doc["metadata"]["api_failures"][0]) == {"operation", "type", "message"}
    status = json.loads((tmp_path / "status.json").read_text())
    assert status["code"] == "not_authorized"


def test_a_failed_coverage_page_is_null_not_partial(monkeypatch, tmp_path):
    data = responses()
    del data["inspector2 list-coverage:p2"]
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 1
    assert doc["results"]["coverage"] is None
    assert doc["results"]["summary"]["covered_resources"] is None
    assert doc["results"]["summary"]["findings"] == 4


def test_a_finding_without_an_account_is_rejected(monkeypatch, tmp_path):
    data = responses()
    data["inspector2 list-findings"]["_by_type"][fetcher.ECR_IMAGE]["findings"][0].pop("awsAccountId")
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 1
    assert doc["results"]["findings"] is None


@pytest.mark.parametrize("value", ['["123"]', '"x"'])
def test_bad_account_ids_are_bad_config(monkeypatch, tmp_path, value):
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv("AWS_INSPECTOR_ACCOUNT_IDS", value)
    assert fetcher.main() == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"


def test_account_status_is_read_for_every_account_in_scope(monkeypatch, tmp_path, assert_summary_documented):
    code, doc, aws = _run(monkeypatch, tmp_path, responses())
    assert code == 0
    (call,) = [c for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    # The caller, and the member account the coverage and findings name.
    assert call["params"]["accountIds"] == [ACCOUNT, MEMBER]
    assert doc["results"]["account_status"] == [
        {"accountId": ACCOUNT, "inspector": "ENABLED", "ec2": "ENABLED", "ecr": "ENABLED", "relationshipStatus": None},
        {"accountId": MEMBER, "inspector": "ENABLED", "ec2": "ENABLED", "ecr": "ENABLED",
         "relationshipStatus": "ENABLED"},
    ]
    summary = doc["results"]["summary"]
    assert summary["scanning_enabled"] == {"AWS_EC2_INSTANCE": True, "AWS_ECR_CONTAINER_IMAGE": True}
    assert summary["accounts_not_scanning"] == []
    assert_summary_documented("aws/inspector_findings_coverage", summary)


def test_account_ids_are_asked_about_even_without_coverage(monkeypatch, tmp_path):
    third = "777788889999"
    data = responses()
    data["inspector2 batch-get-account-status"]["_by_account"][third] = account_state(third, "DISABLED", "DISABLED", "DISABLED")
    code, doc, aws = _run(monkeypatch, tmp_path, data, account_ids=json.dumps([ACCOUNT, MEMBER, third]))
    assert code == 0
    (call,) = [c for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    assert call["params"]["accountIds"] == [ACCOUNT, MEMBER, third]
    assert doc["results"]["summary"]["accounts_not_scanning"] == [third]
    assert doc["results"]["summary"]["findings"] is None


def test_ecr_scanning_off_nulls_ecr_and_total_counts(monkeypatch, tmp_path, assert_summary_documented):
    data = responses()
    data["inspector2 batch-get-account-status"]["_by_account"][MEMBER] = account_state(MEMBER, ecr="DISABLED")
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 0
    summary = doc["results"]["summary"]
    assert summary["scanning_enabled"] == {"AWS_EC2_INSTANCE": True, "AWS_ECR_CONTAINER_IMAGE": False}
    assert summary["accounts_not_scanning"] == [MEMBER]
    assert summary["covered_resources_by_type"] == {"AWS_EC2_INSTANCE": 2, "AWS_ECR_CONTAINER_IMAGE": None}
    assert summary["findings_by_resource_type"] == {"AWS_EC2_INSTANCE": 3, "AWS_ECR_CONTAINER_IMAGE": None}
    for key in ("covered_resources", "not_actively_scanned", "findings", "findings_by_severity",
                "resources_with_findings", "findings_on_uncovered_resources", "vulnerable_package_rows",
                "os_package_rows"):
        assert summary[key] is None, key
    # The records themselves are kept.
    assert len(doc["results"]["findings"]) == 4
    assert {"accountId": MEMBER, "inspector": "ENABLED", "ec2": "ENABLED", "ecr": "DISABLED",
            "relationshipStatus": "ENABLED"} in doc["results"]["account_status"]
    assert_summary_documented("aws/inspector_findings_coverage", summary)


def test_inspector_off_reads_as_not_scanning_not_clean(monkeypatch, tmp_path):
    data = responses()
    for key in ("inspector2 list-coverage", "inspector2 list-coverage:p2"):
        data[key]["coveredResources"] = []
    data["inspector2 list-coverage"].pop("nextToken")
    del data["inspector2 list-coverage:p2"]
    data["inspector2 list-findings"]["_by_type"] = {t: {"findings": []} for t in fetcher.RESOURCE_TYPES}
    data["inspector2 batch-get-account-status"]["_by_account"] = {
        ACCOUNT: {"accountId": ACCOUNT, "state": {"status": "DISABLED"}, "resourceState": {}},
    }
    data["inspector2 list-members"]["members"] = []  # a standalone account
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 0
    summary = doc["results"]["summary"]
    assert doc["results"]["account_status"] == [
        {"accountId": ACCOUNT, "inspector": "DISABLED", "ec2": "DISABLED", "ecr": "DISABLED",
         "relationshipStatus": None}]
    assert summary["scanning_enabled"] == {"AWS_EC2_INSTANCE": False, "AWS_ECR_CONTAINER_IMAGE": False}
    assert summary["accounts_not_scanning"] == [ACCOUNT]
    assert summary["findings"] is None and summary["covered_resources"] is None
    assert summary["findings_by_resource_type"] == {"AWS_EC2_INSTANCE": None, "AWS_ECR_CONTAINER_IMAGE": None}
    assert doc["results"]["coverage"] == [] and doc["results"]["findings"] == []


@pytest.mark.parametrize("break_it", ["denied", "failed_account"])
def test_an_unread_account_status_nulls_every_count_and_fails(monkeypatch, tmp_path, break_it):
    data = responses()
    if break_it == "denied":
        del data["inspector2 batch-get-account-status"]
    else:
        del data["inspector2 batch-get-account-status"]["_by_account"][MEMBER]
    code, doc, _ = _run(monkeypatch, tmp_path, data)
    assert code == 1
    results = doc["results"]
    assert results["account_status"] is None
    assert results["summary"]["scanning_enabled"] == {"AWS_EC2_INSTANCE": None, "AWS_ECR_CONTAINER_IMAGE": None}
    assert results["summary"]["accounts_not_scanning"] is None
    assert results["summary"]["findings"] is None and results["summary"]["covered_resources"] is None
    assert doc["metadata"]["api_failures"][0]["operation"] == "inspector2 batch-get-account-status"


def test_account_status_is_asked_in_batches_of_ten(monkeypatch, tmp_path):
    # Without account_ids, a delegated administrator's coverage can name more than ten accounts.
    ids = [f"1000000000{i:02d}" for i in range(12)]
    data = responses()
    data["inspector2 list-coverage:p2"]["coveredResources"] += [
        coverage_record(a, f"i-{i:017x}", fetcher.EC2) for i, a in enumerate(ids)]
    data["inspector2 batch-get-account-status"]["_by_account"].update({a: account_state(a) for a in ids})
    code, doc, aws = _run(monkeypatch, tmp_path, data)
    assert code == 0
    calls = [c["params"]["accountIds"] for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    assert [len(c) for c in calls] == [10, 4]
    assert len(doc["results"]["account_status"]) == 14


THIRD = "777788889999"


def _member_without_records(relationship):
    """A delegated administrator run with a third member that has no coverage and no findings."""
    data = responses()
    data["inspector2 list-members"]["members"].append({"accountId": THIRD, "relationshipStatus": relationship})
    data["inspector2 batch-get-account-status"]["_by_account"][THIRD] = account_state(
        THIRD, "DISABLED", "DISABLED", "DISABLED")
    return data


def test_an_associated_member_with_inspector_off_and_no_records_is_not_clean(monkeypatch, tmp_path):
    code, doc, aws = _run(monkeypatch, tmp_path, _member_without_records("ENABLED"))
    assert code == 0
    (call,) = [c for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    assert call["params"]["accountIds"] == [ACCOUNT, MEMBER, THIRD]
    summary = doc["results"]["summary"]
    assert summary["scanning_enabled"] == {"AWS_EC2_INSTANCE": False, "AWS_ECR_CONTAINER_IMAGE": False}
    assert summary["accounts_not_scanning"] == [THIRD]
    assert summary["findings"] is None and summary["covered_resources"] is None
    assert {"accountId": THIRD, "inspector": "DISABLED", "ec2": "DISABLED", "ecr": "DISABLED",
            "relationshipStatus": "ENABLED"} in doc["results"]["account_status"]


@pytest.mark.parametrize("relationship", ["CREATED", "DISABLED", "REMOVED", "ACCOUNT_SUSPENDED"])
def test_a_member_not_associated_counts_as_not_scanning(monkeypatch, tmp_path, relationship):
    code, doc, aws = _run(monkeypatch, tmp_path, _member_without_records(relationship))
    assert code == 0
    # Its status cannot be read, so it is not asked about; its row says why.
    (call,) = [c for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    assert call["params"]["accountIds"] == [ACCOUNT, MEMBER]
    rows = {r["accountId"]: r for r in doc["results"]["account_status"]}
    assert rows[THIRD] == {"accountId": THIRD, "inspector": None, "ec2": None, "ecr": None,
                           "relationshipStatus": relationship}
    summary = doc["results"]["summary"]
    assert summary["scanning_enabled"] == {"AWS_EC2_INSTANCE": False, "AWS_ECR_CONTAINER_IMAGE": False}
    assert summary["accounts_not_scanning"] == [THIRD]
    assert summary["findings"] is None and summary["findings_by_severity"] is None


def test_members_are_listed_on_every_page_associated_or_not(monkeypatch, tmp_path):
    data = responses()
    data["inspector2 list-members"]["nextToken"] = "m2"
    data["inspector2 list-members:m2"] = {"members": [{"accountId": THIRD, "relationshipStatus": "ENABLED"}]}
    data["inspector2 batch-get-account-status"]["_by_account"][THIRD] = account_state(THIRD)
    code, doc, aws = _run(monkeypatch, tmp_path, data)
    assert code == 0
    member_calls = [c["params"] for c in aws.calls if c["operation"] == "inspector2 list-members"]
    assert len(member_calls) == 2 and all(p["onlyAssociated"] is False for p in member_calls)
    assert [r["accountId"] for r in doc["results"]["account_status"]] == [ACCOUNT, MEMBER, THIRD]
    assert doc["results"]["summary"]["accounts_not_scanning"] == []


def test_an_unread_member_list_nulls_every_count_and_fails(monkeypatch, tmp_path):
    data = responses()
    del data["inspector2 list-members"]
    code, doc, aws = _run(monkeypatch, tmp_path, data)
    assert code == 1
    assert not [c for c in aws.calls if c["operation"] == "inspector2 batch-get-account-status"]
    results = doc["results"]
    assert results["account_status"] is None and results["summary"]["accounts_not_scanning"] is None
    assert results["summary"]["findings"] is None and results["summary"]["covered_resources"] is None
    assert [f["operation"] for f in doc["metadata"]["api_failures"]] == ["inspector2 list-members"]


def test_account_ids_set_the_scope_without_listing_members(monkeypatch, tmp_path):
    code, doc, aws = _run(monkeypatch, tmp_path, _member_without_records("CREATED"),
                          account_ids=json.dumps([ACCOUNT, MEMBER]))
    assert code == 0
    assert not [c for c in aws.calls if c["operation"] == "inspector2 list-members"]
    assert [r["relationshipStatus"] for r in doc["results"]["account_status"]] == [None, None]
