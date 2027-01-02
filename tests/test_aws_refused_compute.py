"""The AWS compute and code fetchers: what AWS refused to show is null, not [] or 0."""
from __future__ import annotations

import pytest

from tests import aws_parity

FETCHERS = (
    "auto_scaling_high_availability", "cloudwatch_high_availability", "codeartifact_encryption_status",
    "codecommit_repositories", "ec2_public_exposure", "eks_addon_currency", "eks_cluster_version_support",
    "eks_high_availability", "eks_node_ami_currency", "eks_update_events", "emr_encryption_status",
    "lambda_scheduled_cleanup", "sagemaker_encryption_status", "ssm_patch_compliance",
)


@pytest.mark.parametrize("fetcher", FETCHERS)
def test_nothing_reads_as_none_when_every_call_is_denied(fetcher, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert aws_parity.reads_as_none({k: v for k, v in evidence.items() if k != "metadata"}) == []


@pytest.mark.parametrize("fetcher, call, found, expected", [
    ("auto_scaling_high_availability", ("autoscaling", "describe_auto_scaling_instances"), lambda r: {str(g["Instances"]) for g in r}, {"None"}),
    ("lambda_scheduled_cleanup", ("events", "list_targets_by_rule"), lambda r: [bool(r["eventbridge_rule"]), r["rule_targets"]], [True, None]),
    ("ssm_patch_compliance", ("ssm", "describe_instance_information"),
     lambda r: [r["managed_instances"], r["summary"]["managed_instance_count"], bool(r["patch_compliance"])], [None, None, True]),
    # The list that was read stays.
    ("cloudwatch_high_availability", ("autoscaling", "describe_policies"), lambda r: {row["Type"] for row in r}, {"CloudWatch_Alarm"}),
    # Each listed resource keeps its record.
    ("eks_high_availability", ("eks", "describe_cluster"), lambda r: [all(row["ClusterName"] for row in r), {str(row["ClusterInfo"]) for row in r}], [True, {"None"}]),
    ("emr_encryption_status", ("emr", "describe_cluster"),
     lambda r: [all(row["id"] for row in r), {(row["security_configuration"], row["at_rest_encryption"]) for row in r}], [True, {(None, None)}]),
    *((("sagemaker_encryption_status", ("sagemaker", f"describe_{kind}"),
        lambda r, kind=kind: [all(row["name"] for row in r[f"{kind}s"]), {row["volume_encrypted"] for row in r[f"{kind}s"]}], [True, {None}])
       for kind in ("notebook_instance", "training_job", "endpoint_config"))),
])
def test_one_denied_call_leaves_null_and_not_none(fetcher, call, found, expected, tmp_path):
    run = aws_parity.refused(fetcher, tmp_path, call)
    (evidence,) = run["files"].values()
    assert run["exit"] == 1
    assert found(evidence["results"]) == expected


@pytest.mark.parametrize("fetcher, call, kept", [
    ("eks_addon_currency", ("eks", "list_addons"), {"policy"}),
    ("eks_node_ami_currency", ("eks", "list_nodegroups"), {"max_days_behind"}),
    ("eks_update_events", ("cloudtrail", "lookup_events"), {"lookback_days", "window_start", "window_end", "events_by_name"})])
def test_no_total_is_made_from_a_part_of_the_list(fetcher, call, kept, tmp_path):
    (evidence,) = aws_parity.refused(fetcher, tmp_path, call)["files"].values()
    assert {k for k, v in evidence["summary"].items() if v is not None} == kept
