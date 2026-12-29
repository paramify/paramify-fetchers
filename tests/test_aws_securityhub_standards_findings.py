import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from framework.config_loader import discover_fetchers

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "securityhub_standards_findings", ROOT / "fetchers/aws/securityhub_standards_findings/fetcher.py"
)
fetcher = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetcher)

FSBP = "standards/aws-foundational-security-best-practices/v/1.0.0"
FSBP_ALT = "standards/aws-foundation-best-practices/v/1.0.0"
NIST = "standards/nist-800-53/v/5.0.0"
CIS3 = "standards/cis-aws-foundations-benchmark/v/3.0.0"
CIS5 = "standards/cis-aws-foundations-benchmark/v/5.0.0"
ADMIN, MEMBER, QUIET = "111111111111", "222222222222", "333333333333"
_ids = iter(range(10**6))


def finding(control, status, standards, account=MEMBER, workflow=None, note=None, region="us-east-1", requirements=()):
    # As Security Hub does: a passed finding is RESOLVED and INFORMATIONAL.
    item = {
        "Id": f"finding-{next(_ids)}", "AwsAccountId": account, "Region": region, "Title": f"{control} title",
        "GeneratorId": f"security-control/{control}", "RecordState": "ACTIVE",
        "Severity": {"Label": "HIGH" if status == "FAILED" else "INFORMATIONAL"},
        "Workflow": {"Status": workflow or ("RESOLVED" if status == "PASSED" else "NEW")},
        "Compliance": {"Status": status, "SecurityControlId": control,
                       "AssociatedStandards": [{"StandardsId": s} for s in standards],
                       "RelatedRequirements": list(requirements)},
        "Resources": [{"Id": f"arn:aws:iam::{account}:root"}],
    }
    if note is not None:
        item["Note"] = {"Text": note, "UpdatedBy": "admin", "UpdatedAt": datetime(2026, 12, 1, tzinfo=timezone.utc)}
    return item


def estate():
    iam28 = ["CIS AWS Foundations Benchmark v3.0.0/1.20", "CIS AWS Foundations Benchmark v5.0.0/1.19"]
    return [
        finding("S3.1", "PASSED", [FSBP, NIST], requirements=["NIST.800-53.r5 AC-3"]),
        finding("S3.1", "FAILED", [FSBP, NIST], region="us-west-2", requirements=["NIST.800-53.r5 AC-3"]),
        finding("S3.1", "PASSED", [FSBP], account=ADMIN),
        finding("EC2.7", "WARNING", [FSBP_ALT]),
        finding("IAM.28", "FAILED", [CIS3, CIS5], workflow="SUPPRESSED", requirements=iam28,
                note="Covered by the organization analyzer in the audit account"),
        finding("IAM.28", "FAILED", [CIS3], account=QUIET, workflow="SUPPRESSED", requirements=iam28, note="  "),
        finding("IAM.28", "PASSED", [CIS3], account=ADMIN, requirements=iam28),
    ]


class FakeHub:
    def __init__(self, findings=None, fail=(), aggregator="us-east-1", mode="ALL_REGIONS", page=2, repeat=False,
                 members=(MEMBER, QUIET)):
        self.findings = estate() if findings is None else findings
        self.fail, self.aggregator, self.mode, self.page, self.repeat = set(fail), aggregator, mode, page, repeat
        self.members = members
        self.calls = []

    def _call(self, name, params):
        self.calls.append((name, params))
        page = int(params.get("NextToken") or 0)
        if name in self.fail or f"{name}:{page}" in self.fail:
            raise RuntimeError(f"An error occurred (AccessDeniedException): not authorized to perform {name}")
        return page

    def _paged(self, items, key, page):
        response = {key: items[page * self.page:(page + 1) * self.page]}
        if (page + 1) * self.page < len(items):
            response["NextToken"] = "1" if self.repeat else str(page + 1)
        return response

    def describe_hub(self, **params):
        self._call("describe_hub", params)
        return {"ControlFindingGenerator": "SECURITY_CONTROL"}

    def list_finding_aggregators(self, **params):
        self._call("list_finding_aggregators", params)
        return {"FindingAggregators": [{"FindingAggregatorArn": "arn:agg"}] if self.aggregator else []}

    def get_finding_aggregator(self, **params):
        self._call("get_finding_aggregator", params)
        return {"FindingAggregationRegion": self.aggregator, "RegionLinkingMode": self.mode}

    def list_members(self, **params):
        page = self._call("list_members", params)
        return self._paged([{"AccountId": a, "MemberStatus": "Enabled"} for a in self.members], "Members", page)

    def list_security_control_definitions(self, **params):
        page = self._call("list_security_control_definitions", params)
        return self._paged([{"SecurityControlId": c, "Title": f"{c} name", "SeverityRating": s} for c, s in
                            (("S3.1", "CRITICAL"), ("IAM.28", "HIGH"), ("X.1", "LOW"))],
                           "SecurityControlDefinitions", page)

    def get_findings(self, **params):
        page = self._call("get_findings", params)
        wanted = {f["Value"] for f in params["Filters"]["ComplianceAssociatedStandardsId"]}
        match = [f for f in self.findings
                 if wanted & {s["StandardsId"] for s in f["Compliance"]["AssociatedStandards"]}]
        return self._paged(match, "Findings", page)


class FakeSts:
    def __init__(self, error=None):
        self.error = error

    def get_caller_identity(self):
        if self.error:
            raise self.error
        return {"Account": ADMIN, "Arn": f"arn:aws:sts::{ADMIN}:assumed-role/audit/x"}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(hub, standard="fsbp", sts=None, region="us-east-1", single=None):
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.delenv("SECURITYHUB_ALLOW_SINGLE_ACCOUNT", raising=False)
        if single:
            monkeypatch.setenv("SECURITYHUB_ALLOW_SINGLE_ACCOUNT", single)
        monkeypatch.setenv("AWS_DEFAULT_REGION", region)
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        monkeypatch.setenv("SECURITYHUB_STANDARD", standard)
        monkeypatch.setattr(fetcher, "load_dotenv", lambda: None)
        monkeypatch.setattr(fetcher, "session_and_clients", lambda profile, region: (region, sts or FakeSts(), hub))
        (tmp_path / "status.json").unlink(missing_ok=True)
        code = fetcher.main()
        path, = [p for p in tmp_path.glob("*.json") if p.name != "status.json"]
        evidence = json.loads(path.read_text())
        path.unlink()
        status = tmp_path / "status.json"
        return code, evidence, json.loads(status.read_text()) if status.exists() else None, path.name
    return _run


def test_counts_passed_findings_whatever_their_workflow_status_or_label(run, assert_summary_documented):
    hub = FakeHub()
    code, evidence, status, _ = run(hub)
    summary = evidence["summary"]

    assert code == 0 and status is None
    assert (summary["passed_findings"], summary["failed_findings"], summary["other_findings"]) == (2, 1, 1)
    assert summary["pass_percentage"] == 66.67
    assert summary["passed_by_severity"]["CRITICAL"] == 2, "severity is the control's, not INFORMATIONAL"
    assert summary["regions_with_findings"] == 2 and summary["collection_complete"] is True
    filters = next(p["Filters"] for n, p in hub.calls if n == "get_findings")
    assert set(filters) == {"ComplianceAssociatedStandardsId", "RecordState"}
    assert_summary_documented("aws/securityhub_standards_findings", summary)


def test_each_standard_reads_only_its_own_findings(run):
    controls = {s: [c["control_id"] for c in run(FakeHub(), s)[1]["controls"]]
                for s in ("fsbp", "nist-800-53", "cis-3.0.0", "cis-5.0.0")}
    assert controls == {"fsbp": ["EC2.7", "S3.1"], "nist-800-53": ["S3.1"], "cis-3.0.0": ["IAM.28"],
                        "cis-5.0.0": ["IAM.28"]}


def test_a_standard_shows_only_its_own_requirement_numbers(run):
    assert run(FakeHub(), "cis-3.0.0")[1]["controls"][0]["requirements"] == ["1.20"]
    assert run(FakeHub(), "cis-5.0.0")[1]["controls"][0]["requirements"] == ["1.19"]
    assert run(FakeHub(), "nist-800-53")[1]["controls"][0]["requirements"] == ["AC-3"]


def test_suppressed_findings_are_listed_with_their_note_and_never_counted_as_failed(run):
    _, evidence, _, _ = run(FakeHub(), "cis-3.0.0")
    summary = evidence["summary"]

    assert (summary["passed_findings"], summary["failed_findings"], summary["suppressed_findings"]) == (1, 0, 2)
    assert summary["suppressed_without_note"] == 1, "a blank note is no note"
    assert summary["suppressed_by_severity"]["HIGH"] == 2 and summary["controls_with_suppressions"] == 1
    first = evidence["suppressed_findings"][0]
    assert (first["control_id"], first["account_id"], first["requirements"], first["compliance_status"]) == (
        "IAM.28", MEMBER, ["1.20"], "FAILED")
    assert first["note"].startswith("Covered by") and first["note_updated_at"].startswith("2026-12-01")


def test_accounts_and_failing_accounts_are_broken_out(run):
    _, evidence, _, _ = run(FakeHub())
    assert evidence["accounts"] == [
        {"account_id": ADMIN, "passed": 1, "failed": 0, "other": 0, "suppressed": 0},
        {"account_id": MEMBER, "passed": 1, "failed": 1, "other": 1, "suppressed": 0}]
    assert {c["control_id"]: c["failed_accounts"] for c in evidence["controls"]} == {"EC2.7": [], "S3.1": [MEMBER]}
    assert evidence["accounts_without_findings"] == [QUIET]


def test_a_finding_repeated_across_pages_counts_once(run):
    repeated = finding("S3.1", "FAILED", [FSBP])
    assert run(FakeHub([repeated, repeated, repeated]))[1]["summary"]["failed_findings"] == 1


@pytest.mark.parametrize("hub, region, expected", [
    ({}, "us-east-1", True), ({}, "us-west-2", False), ({"aggregator": None}, "us-east-1", False),
    ({"mode": "NO_REGIONS"}, "us-east-1", False)])
def test_says_whether_linked_regions_are_covered(run, hub, region, expected):
    assert run(FakeHub(**hub), region=region)[1]["summary"]["reads_linked_regions"] is expected


@pytest.mark.parametrize("hub", [{"fail": ["get_findings:1"]}, {"repeat": True, "page": 1}])
def test_findings_read_in_part_give_null_counts_not_low_ones(run, hub):
    code, evidence, status, _ = run(FakeHub(**hub))
    summary = evidence["summary"]
    assert code == 1 and status["code"] in ("not_authorized", "partial_failure")
    assert summary["failed_findings"] is None and summary["passed_by_severity"] is None
    assert evidence["accounts"] is None and evidence["suppressed_findings"] is None
    assert summary["collection_complete"] is False and evidence["metadata"]["partial_failure"] is True


@pytest.mark.parametrize("call, field", [
    ("list_members", "accounts_without_findings"), ("list_finding_aggregators", "reads_linked_regions"),
    ("get_finding_aggregator", "reads_linked_regions")])
def test_a_failed_side_call_fails_the_run_but_keeps_the_counts(run, call, field):
    code, evidence, status, _ = run(FakeHub(fail=[call]))
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["summary"][field] is None and evidence["summary"]["failed_findings"] == 1
    assert evidence["summary"]["collection_complete"] is False


def test_unreadable_control_severities_read_unknown(run):
    code, evidence, _, _ = run(FakeHub(fail=["list_security_control_definitions"]))
    assert code == 1 and evidence["summary"]["failed_by_severity"]["UNKNOWN"] == 1


def test_a_failed_sts_call_does_not_stop_collection(run):
    code, evidence, _, _ = run(FakeHub(), sts=FakeSts(RuntimeError("ExpiredToken")))
    assert code == 1 and evidence["summary"]["failed_findings"] == 1


def test_no_findings_is_a_failure_not_a_clean_result(run):
    code, evidence, status, _ = run(FakeHub([]))
    assert code == 1 and status["code"] == "bad_config" and "no active findings" in status["error"]
    assert evidence["summary"]["pass_percentage"] is None and evidence["summary"]["collection_complete"] is False


def test_a_region_other_than_the_aggregation_region_fails_and_names_it(run):
    code, evidence, status, _ = run(FakeHub(), region="us-west-2", single="true")
    assert code == 1 and status["code"] == "bad_config" and "set region to us-east-1" in status["error"]
    assert evidence["summary"]["failed_findings"] == 1 and evidence["summary"]["collection_complete"] is False


def test_the_aggregation_region_is_named_even_when_this_region_has_no_findings(run):
    assert "set region to us-east-1" in run(FakeHub([]), region="us-west-2")[2]["error"]


@pytest.mark.parametrize("hub, region", [
    ({}, "us-east-1"), ({"mode": "NO_REGIONS"}, "us-west-2"), ({"aggregator": None}, "us-west-2")])
def test_a_region_with_no_other_region_aggregating_it_passes(run, hub, region):
    code, evidence, _, _ = run(FakeHub(**hub), region=region)
    assert code == 0 and evidence["summary"]["collection_complete"] is True


def test_the_administrator_account_is_named_when_it_has_no_findings(run):
    _, evidence, _, _ = run(FakeHub(), "nist-800-53")
    assert evidence["accounts_without_findings"] == [ADMIN, QUIET]
    assert evidence["summary"]["accounts_without_findings"] == 2


def test_accounts_without_findings_is_unknown_when_the_collecting_account_is(run):
    _, evidence, _, _ = run(FakeHub(), sts=FakeSts(RuntimeError("ExpiredToken")))
    assert evidence["accounts_without_findings"] is None


def test_an_account_without_members_fails_but_keeps_its_counts(run):
    code, evidence, status, _ = run(FakeHub(members=()))
    assert code == 1 and status["code"] == "bad_config" and f"Account {ADMIN} administers no" in status["error"]
    assert evidence["summary"]["failed_findings"] == 1 and evidence["scope"]["member_accounts"] == 0
    assert evidence["summary"]["collection_complete"] is False and evidence["metadata"]["partial_failure"] is True


@pytest.mark.parametrize("value, expected", [("true", 0), ("True", 0), ("false", 1)])
def test_allow_single_account_accepts_an_account_without_members(run, value, expected):
    code, evidence, _, _ = run(FakeHub(members=()), single=value)
    assert code == expected and evidence["summary"]["collection_complete"] is (expected == 0)
    assert evidence["scope"]["allow_single_account"] is (expected == 0)


def test_unreadable_members_are_not_reported_as_no_members(run):
    _, _, status, _ = run(FakeHub(fail=["list_members"]))
    assert status["code"] == "not_authorized" and "administers no" not in status["error"]


def test_an_unknown_standard_is_refused_without_calling_aws(run):
    hub = FakeHub()
    code, _, status, _ = run(hub, "cis")
    assert code == 1 and status["code"] == "bad_config" and hub.calls == []


def test_security_hub_off_reads_as_a_setup_problem():
    assert fetcher.classify(["InvalidAccessException: Account 1 is not subscribed to AWS Security Hub"]) == "bad_config"


def test_every_standard_gets_the_file_and_set_the_framework_expects(run):
    contract = discover_fetchers(ROOT)["aws_securityhub_standards_findings"]
    sets = set()
    for standard in fetcher.STANDARDS:
        assert run(FakeHub([]), standard)[3] == contract.output_file_for({"standard": standard})
        sets.add(contract.evidence_set_for({"standard": standard}).reference_id)
    assert len(sets) == len(fetcher.STANDARDS) and "EVD-AWS-SECURITYHUB-CIS-3-0-0" in sets
