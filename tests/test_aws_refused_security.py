"""The AWS security, messaging and analytics fetchers: what AWS refused to show is null, not [] or 0."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("fetcher, call, found, expected", [
    ("access_analyzer_findings", ("accessanalyzer", "list_findings"),
     lambda r: {(a["findings_status"], str(a["findings"])) for a in r if a["findings_status"] == "read_failed"}, {("read_failed", "None")}),
    ("config_monitoring", ("config", "describe_delivery_channels"),
     lambda r: [bool(r["configuration_recorders"]), r["delivery_channels"], r["summary"]["basic_status"]["recording_enabled"] is None,
                r["summary"]["basic_status"]["delivery_channels_configured"], *r["summary"]["health_assessment"].values()],
     [True, None, False, None, None, None]),
    ("guard_duty_findings", ("guardduty", "get_findings"),
     lambda r: [bool(r["detectors"]), r["findings"], r["summary"]["total"], set(r["summary"]["by_severity"].values())], [True, None, None, {None}]),
    ("iam_identity_center", ("iam", "list_saml_providers"), lambda r: [r["iam_providers"]["saml"], bool(r["iam_providers"]["oidc"])], [None, True]),
    ("macie_data_discovery", ("macie2", "list_classification_jobs"), lambda r: [bool(r["session"]), r["classification_jobs"]], [True, None]),
    ("securityhub_status", ("securityhub", "get_enabled_standards"), lambda r: [r["status"], r["standards"], bool(r["integrations"])], ["ACTIVE", None, True]),
    # Each listed resource keeps its record.
    ("iam_identity_center", ("sso-admin", "describe_permission_set"),
     lambda r: [bool(p["PermissionSetArn"]) and p["Name"] is None for p in r["identity_center"]["permission_sets"]][:1], [True]),
    ("resource_inventory", ("resource-explorer-2", "get_view"), lambda r: [all(v["ViewArn"] for v in r["views"]), {str(v["Filters"]) for v in r["views"]}], [True, {"None"}]),
    ("athena_encryption_status", ("athena", "get_work_group"), lambda r: [all(g["name"] for g in r), {g["encrypted"] for g in r}], [True, {None}]),
    ("firehose_encryption_status", ("firehose", "describe_delivery_stream"),
     lambda r: [all(s["name"] for s in r), {s["encryption_status"] for s in r}], [True, {None}]),
    ("kinesis_encryption_status", ("kinesis", "describe_stream_summary"),
     lambda r: [all(s["name"] for s in r), {s["encrypted_at_rest"] for s in r}], [True, {None}]),
    *((f"{service}_encryption_status", (service, call),
       lambda r, name=name: [{row["encrypted"] for row in r[name]}, r["summary"][f"total_{name}"] == len(r[name]), r["summary"][f"encrypted_{name}"],
                             r["summary"]["encryption_percentage"]], [{None}, True, None, None])
      for service, call, name in (("sns", "get_topic_attributes", "topics"), ("sqs", "get_queue_attributes", "queues"))),
])
def test_one_denied_call_leaves_null_and_not_none(fetcher, call, found, expected, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path, call)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert found(evidence["results"]) == expected
