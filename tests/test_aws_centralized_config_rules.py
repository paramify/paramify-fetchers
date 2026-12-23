import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "centralized_config_rules", ROOT / "fetchers/aws/centralized_config_rules/fetcher.py"
)
fetcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetcher)

CT = "aws-controltower-ConfigAggregatorForOrganization"
ORG_AGGREGATOR = {
    "ConfigurationAggregatorName": CT,
    "ConfigurationAggregatorArn": f"arn:aws:config:us-east-1:111111111111:config-aggregator/{CT}",
    "OrganizationAggregationSource": {"RoleArn": "arn:aws:iam::111111111111:role/r", "AllAwsRegions": True},
}
ACCOUNT_AGGREGATOR = {
    "ConfigurationAggregatorName": "team-aggregator",
    "ConfigurationAggregatorArn": "arn:aws:config:us-east-1:111111111111:config-aggregator/team",
    "AccountAggregationSources": [{"AccountIds": ["222222222222"], "AwsRegions": ["us-east-1"]}],
}


def rule(name, account, region, kind, count=None):
    compliance = {"ComplianceType": kind}
    if count is not None:
        compliance["ComplianceContributorCount"] = {"CappedCount": count, "CapExceeded": False}
    return {"ConfigRuleName": name, "AccountId": account, "AwsRegion": region, "Compliance": compliance}


def evaluation(name, account, region, resource):
    return {
        "EvaluationResultIdentifier": {"EvaluationResultQualifier": {
            "ConfigRuleName": name, "ResourceType": "AWS::S3::Bucket", "ResourceId": resource}},
        "ComplianceType": "NON_COMPLIANT",
        "ResultRecordedTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
        "ConfigRuleInvokedTime": datetime(2026, 12, 1, tzinfo=timezone.utc),
        "Annotation": "Bucket is not encrypted",
        "AccountId": account,
        "AwsRegion": region,
    }


class FakeConfig:
    def __init__(self, aggregators=(ORG_AGGREGATOR,), rule_pages=None, details=None, fail_details=()):
        self.calls = []
        self._aggregators = list(aggregators)
        self._rule_pages = rule_pages if rule_pages is not None else [[
            rule("s3-encrypted", "222222222222", "us-east-1", "NON_COMPLIANT", 2),
            rule("s3-encrypted", "222222222222", "us-west-2", "NON_COMPLIANT", 1),
        ], [
            rule("iam-mfa", "222222222222", "us-east-1", "COMPLIANT"),
            rule("iam-mfa", "333333333333", "us-east-1", "INSUFFICIENT_DATA"),
            rule("cloudtrail-on", "333333333333", "us-east-1", "NOT_APPLICABLE"),
        ]]
        self._details = details if details is not None else {
            ("s3-encrypted", "222222222222", "us-east-1"): [[evaluation("s3-encrypted", "222222222222", "us-east-1", "a")],
                                                            [evaluation("s3-encrypted", "222222222222", "us-east-1", "b")]],
            ("s3-encrypted", "222222222222", "us-west-2"): [[evaluation("s3-encrypted", "222222222222", "us-west-2", "c")]],
        }
        self._fail_details = set(fail_details)

    def describe_configuration_aggregators(self, **params):
        self.calls.append(("describe_configuration_aggregators", params))
        names = params.get("ConfigurationAggregatorNames")
        if names:
            match = [a for a in self._aggregators if a["ConfigurationAggregatorName"] in names]
            if not match:
                raise RuntimeError("NoSuchConfigurationAggregatorException: The configuration aggregator does not exist")
            return {"ConfigurationAggregators": match}
        return {"ConfigurationAggregators": self._aggregators}

    def describe_aggregate_compliance_by_config_rules(self, **params):
        self.calls.append(("describe_aggregate_compliance_by_config_rules", params))
        page = int(params.get("NextToken") or 0)
        items = self._rule_pages[page] if self._rule_pages else []
        account = (params.get("Filters") or {}).get("AccountId")
        response = {"AggregateComplianceByConfigRules": [i for i in items if not account or i["AccountId"] == account]}
        if page + 1 < len(self._rule_pages):
            response["NextToken"] = str(page + 1)
        return response

    def get_aggregate_config_rule_compliance_summary(self, **params):
        self.calls.append(("get_aggregate_config_rule_compliance_summary", params))
        return {"GroupByKey": "ACCOUNT_ID", "AggregateComplianceCounts": [{
            "GroupName": "222222222222",
            "ComplianceSummary": {
                "CompliantResourceCount": {"CappedCount": 1, "CapExceeded": False},
                "NonCompliantResourceCount": {"CappedCount": 1, "CapExceeded": False},
                "ComplianceSummaryTimestamp": datetime(2026, 12, 2, tzinfo=timezone.utc),
            },
        }]}

    def get_aggregate_compliance_details_by_config_rule(self, **params):
        self.calls.append(("get_aggregate_compliance_details_by_config_rule", params))
        key = (params["ConfigRuleName"], params["AccountId"], params["AwsRegion"])
        if key in self._fail_details:
            raise RuntimeError("An error occurred (ThrottlingException): Rate exceeded")
        pages = self._details.get(key, [[]])
        page = int(params.get("NextToken") or 0)
        response = {"AggregateEvaluationResults": pages[page]}
        if page + 1 < len(pages):
            response["NextToken"] = str(page + 1)
        return response


class FakeSts:
    def get_caller_identity(self):
        return {"Account": "111111111111", "Arn": "arn:aws:sts::111111111111:assumed-role/audit/x"}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(client, **env):
        for name in ("AWS_PROFILE", "AWS_REGION", "CENTRAL_CONFIG_RULES_AGGREGATOR", "CENTRAL_CONFIG_RULES_ACCOUNT_ID"):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(fetcher, "load_dotenv", lambda: None)
        monkeypatch.setattr(fetcher, "session_and_clients", lambda profile, region: (region, FakeSts(), client))
        code = fetcher.main()
        evidence = json.loads((tmp_path / "aws_centralized_config_rules.json").read_text())
        status_file = tmp_path / "status.json"
        status = json.loads(status_file.read_text()) if status_file.exists() else None
        return code, evidence, status
    return _run


def test_collects_every_rule_and_each_failing_resource_in_its_own_region(run, assert_summary_documented):
    client = FakeConfig(aggregators=(ACCOUNT_AGGREGATOR, ORG_AGGREGATOR))
    code, evidence, status = run(client)

    assert code == 0 and status is None
    assert evidence["scope"] == {
        "aggregator_name": CT,
        "aggregator_arn": ORG_AGGREGATOR["ConfigurationAggregatorArn"],
        "aggregator_selection": "discovered",
        "aggregator_region": "us-east-1",
        "caller_account_id": "111111111111",
        "target_account_id": None,
        "account_scope": "all_accounts",
        "aggregator_type": "organization",
        "aggregator_account_ids": None,
        "aggregator_all_regions": True,
        "aggregator_regions": [],
    }
    detail_calls = [p for op, p in client.calls if op == "get_aggregate_compliance_details_by_config_rule"]
    assert {(p["AccountId"], p["AwsRegion"]) for p in detail_calls} == {
        ("222222222222", "us-east-1"), ("222222222222", "us-west-2")}
    assert all(p["ComplianceType"] == "NON_COMPLIANT" for p in detail_calls)
    assert sorted(r["resource_id"] for r in evidence["non_compliant_resources"]) == ["a", "b", "c"]
    assert evidence["non_compliant_resources"][0]["result_recorded_time"] == "2026-12-01T00:00:00+00:00"
    assert [r["account_id"] for r in evidence["insufficient_data_rules"]] == ["333333333333"]

    summary = evidence["summary"]
    assert summary["total_rule_results"] == 5
    assert summary["distinct_rules"] == 3
    assert summary["accounts_evaluated"] == 2
    assert summary["regions_evaluated"] == 2
    assert summary["rule_results_by_compliance"] == {
        "COMPLIANT": 1, "NON_COMPLIANT": 2, "INSUFFICIENT_DATA": 1, "NOT_APPLICABLE": 1}
    assert summary["rule_compliance_percentage"] == 33.33
    assert summary["accounts_with_non_compliant_rules"] == 1
    assert summary["non_compliant_resources"] == 3
    assert summary["collection_complete"] is True
    assert evidence["metadata"]["partial_failure"] is False
    assert_summary_documented("aws/centralized_config_rules", summary)

    accounts = {a["account_id"]: a for a in evidence["account_summaries"]}
    assert accounts["222222222222"]["rule_results_by_compliance"]["NON_COMPLIANT"] == 2
    assert accounts["222222222222"]["aws_summary"]["non_compliant_rules"] == 1
    assert accounts["333333333333"]["aws_summary"] is None


def test_target_account_filters_every_call(run):
    client = FakeConfig()
    code, evidence, _ = run(client, CENTRAL_CONFIG_RULES_ACCOUNT_ID="333333333333",
                            CENTRAL_CONFIG_RULES_AGGREGATOR=CT)

    assert code == 0
    assert evidence["scope"]["aggregator_selection"] == "configured"
    assert evidence["scope"]["account_scope"] == "single_account"
    filtered = [p for op, p in client.calls if op in (
        "describe_aggregate_compliance_by_config_rules", "get_aggregate_config_rule_compliance_summary")]
    assert filtered and all(p["Filters"] == {"AccountId": "333333333333"} for p in filtered)
    assert {r["account_id"] for r in evidence["rules"]} == {"333333333333"}
    assert evidence["non_compliant_resources"] == []


def test_one_failed_detail_call_keeps_the_rest_and_fails_the_run(run):
    client = FakeConfig(fail_details={("s3-encrypted", "222222222222", "us-west-2")})
    code, evidence, status = run(client)

    assert code == 1
    assert status["code"] == "rate_limited"
    assert [r["resource_id"] for r in evidence["non_compliant_resources"]] == ["a", "b"]
    assert evidence["summary"]["collection_complete"] is False
    assert evidence["metadata"]["partial_failure"] is True
    [failure] = evidence["metadata"]["api_failures"]
    assert set(failure) == {"operation", "type", "message"}
    assert "us-west-2" in failure["operation"]


@pytest.mark.parametrize("aggregators, env, message", [
    ((), {}, "No Config aggregator"),
    ((ACCOUNT_AGGREGATOR, dict(ACCOUNT_AGGREGATOR, ConfigurationAggregatorName="other")), {},
     "other, team-aggregator"),
    ((ORG_AGGREGATOR,), {"CENTRAL_CONFIG_RULES_AGGREGATOR": "missing"}, "NoSuchConfigurationAggregator"),
    ((ACCOUNT_AGGREGATOR,), {"CENTRAL_CONFIG_RULES_ACCOUNT_ID": "999999999999"}, "is not a source"),
    ((ORG_AGGREGATOR,), {"CENTRAL_CONFIG_RULES_ACCOUNT_ID": "12345"}, "12-digit"),
])
def test_unusable_aggregator_or_account_is_bad_config(run, aggregators, env, message):
    code, evidence, status = run(FakeConfig(aggregators=aggregators), **env)

    assert code == 1
    assert status["code"] == "bad_config"
    assert message in status["error"] or any(message in f["message"] for f in evidence["metadata"]["api_failures"])
    assert evidence["rules"] == []
    assert evidence["summary"]["collection_complete"] is False


def test_no_rule_results_fails_the_run(run):
    code, evidence, status = run(FakeConfig(rule_pages=[]))

    assert code == 1
    assert status["code"] == "bad_config"
    assert "no Config rule results" in status["error"]
