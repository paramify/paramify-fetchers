"""aws_eks_node_ami_currency measures node group AMI releases against the published latest.

Release versions come in two shapes and the difference decides the verdict.
Bottlerocket's 1.37.0-6a2d0e4e ends in a build hash, so two builds of one
release are the same release; AL2023's 1.32.0-20250301 ends in a date stamp,
where that suffix is the whole point. Comparing them the same way makes one of
the two wrong, so the test pins both.

The other thing it pins is the partition question the spec flagged: a public SSM
parameter that does not exist here must leave the node group unavailable and say
which parameter was missing, not quietly report it as current.
"""
from __future__ import annotations

import json
from datetime import timedelta

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "eks_node_ami_currency"
BR_FIPS = "/aws/service/bottlerocket/aws-k8s-1.32-fips/x86_64/latest/image_version"
AL2023 = "/aws/service/eks/optimized-ami/1.32/amazon-linux-2023/x86_64/standard/recommended/release_version"


def _fetch(tmp_path, rules, **env):
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


def _ago(days: int) -> str:
    return (aws_parity.NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _run(tmp_path, nodegroups, *, parameters=None, errors=(), **env):
    """nodegroups: {cluster: {ng: {"ami_type":..., "version":..., "release":...}}}.

    parameters: {ssm name: (value, published_days_ago)}; with None the parameter does not exist.
    """
    rules = [*errors, on("eks", "list_clusters", {"clusters": list(nodegroups)})]
    for cluster, groups in nodegroups.items():
        rules.append(on("eks", "list_nodegroups", {"nodegroups": list(groups)}, when={"clusterName": cluster}))
        for ng, spec in groups.items():
            rules.append(on("eks", "describe_nodegroup", {"nodegroup": {
                "nodegroupName": ng, "amiType": spec["ami_type"], "version": spec["version"], "releaseVersion": spec["release"],
                "status": "ACTIVE", "modifiedAt": _ago(10)}}, when={"clusterName": cluster, "nodegroupName": ng}))
    for name, value in (parameters or {}).items():
        if value is None:
            rules.append(on("ssm", "get_parameter", when={"Name": name}, error="ParameterNotFound"))
        else:
            text, published = value
            rules.append(on("ssm", "get_parameter", {"Parameter": {"Name": name, "Value": text, "LastModifiedDate": _ago(published)}},
                            when={"Name": name}))
    return _fetch(tmp_path, rules, **env)


def test_a_bottlerocket_build_hash_does_not_make_a_release_look_old(tmp_path):
    """1.37.0-6a2d0e4e and 1.37.0-7c0e7b6a are the same release, differently built."""
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32",
                                "release": "1.37.0-6a2d0e4e"}}},
               parameters={BR_FIPS: ("1.37.0-7c0e7b6a", 40)})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "current" and row["days_behind"] == 0
    assert row["reference_source"] == BR_FIPS


def test_a_newer_bottlerocket_release_is_measured_from_its_publication_date(tmp_path):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32",
                                "release": "1.36.0-aaaaaaa"}}},
               parameters={BR_FIPS: ("1.37.0-7c0e7b6a", 45)})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["observed"] == "1.36.0-aaaaaaa" and row["latest_available"] == "1.37.0-7c0e7b6a"
    assert row["days_behind"] == 45, "the clock runs from when the release was published"
    assert row["status"] == "past_threshold"
    assert run["evidence"]["summary"]["node_groups_past_threshold"] == ["c1/ng-a"]


def test_an_al2023_date_stamp_is_compared_as_a_number(tmp_path):
    """Here the suffix IS the release; treating it as a hash would call this current."""
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "AL2023_x86_64_STANDARD", "version": "1.32",
                                "release": "1.32.0-20250101"}}},
               parameters={AL2023: ("1.32.0-20250301", 12)})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "behind" and row["days_behind"] == 12
    assert run["evidence"]["summary"]["behind"] == 1 and run["evidence"]["summary"]["current"] == 0


def test_an_al2023_node_group_on_the_published_release_is_current(tmp_path):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "AL2023_x86_64_STANDARD", "version": "1.32",
                                "release": "1.32.0-20250301"}}},
               parameters={AL2023: ("1.32.0-20250301", 12)})
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["status"] == "current"


def test_a_node_group_ahead_of_the_published_release_is_not_a_finding(tmp_path):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "AL2023_x86_64_STANDARD", "version": "1.32",
                                "release": "1.32.0-20250401"}}},
               parameters={AL2023: ("1.32.0-20250301", 12)})
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["status"] == "current"


def test_the_allowance_is_configurable(tmp_path):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "AL2023_x86_64_STANDARD", "version": "1.32",
                                "release": "1.32.0-20250101"}}},
               parameters={AL2023: ("1.32.0-20250301", 12)},
               EKS_AMI_MAX_DAYS_BEHIND="7")
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["status"] == "past_threshold"
    assert run["evidence"]["summary"]["max_days_behind"] == 7


def test_a_parameter_missing_from_this_partition_is_named_not_passed(tmp_path):
    """The spec's open question: verify the parameter paths exist in the target partition."""
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32",
                                "release": "1.37.0-6a2d0e4e"}}},
               parameters={BR_FIPS: None})
    assert run["exit"] == 1
    (row,) = run["evidence"]["results"]
    assert row["status"] == "unavailable" and row["latest_available"] is None
    assert run["evidence"]["summary"]["parameters_not_found"] == [BR_FIPS]
    assert run["evidence"]["summary"]["unavailable"] == 1 and run["evidence"]["summary"]["current"] == 0
    assert run["evidence"]["metadata"]["api_failures"][0]["operation"] == "ssm:GetParameter"


def test_an_unmapped_ami_type_is_named_so_the_mapping_can_be_fixed(tmp_path):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "CUSTOM", "version": "1.32", "release": "whatever"}}})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["status"] == "unavailable" and row["reference_source"] == "ssm:GetParameter"
    assert run["evidence"]["summary"]["ami_types_without_a_parameter_path"] == ["CUSTOM"]
    assert not [r for r in run["requests"] if r[1] == "get_parameter"]


def test_a_configured_path_fills_in_an_ami_type_the_built_in_map_misses(tmp_path):
    custom = "/aws/service/custom/1.32/release_version"
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "CUSTOM", "version": "1.32", "release": "1.0.0-20250301"}}},
               parameters={custom: ("1.0.0-20250301", 5)},
               EKS_AMI_PARAMETER_PATHS=json.dumps(
                   {"CUSTOM": "/aws/service/custom/{kubernetes_version}/release_version"}))
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["reference_source"] == custom and row["status"] == "current"
    assert run["evidence"]["summary"]["ami_types_without_a_parameter_path"] == []


def test_a_configured_path_overrides_a_built_in_one(tmp_path):
    override = "/gov/bottlerocket/1.32/image_version"
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32",
                                "release": "1.37.0-6a2d0e4e"}}},
               parameters={override: ("1.37.0-6a2d0e4e", 5)},
               EKS_AMI_PARAMETER_PATHS=json.dumps(
                   {"BOTTLEROCKET_x86_64_FIPS": "/gov/bottlerocket/{kubernetes_version}/image_version"}))
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"][0]["reference_source"] == override
    assert BR_FIPS not in str(run["requests"])


def test_one_ssm_read_per_parameter_not_per_node_group(tmp_path):
    spec = {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32", "release": "1.37.0-6a2d0e4e"}
    run = _run(tmp_path,
               {"c1": {"ng-a": spec, "ng-b": spec}, "c2": {"ng-a": spec}},
               parameters={BR_FIPS: ("1.37.0-6a2d0e4e", 5)})
    assert run["exit"] == 0, run["stderr"]
    assert len([r for r in run["requests"] if r[1] == "get_parameter"]) == 1
    assert run["calls"] == 8
    assert [r["resource"] for r in run["evidence"]["results"]] == ["c1/ng-a", "c1/ng-b", "c2/ng-a"]


def test_a_denied_describe_nodegroup_keeps_the_row_and_fails_the_run(tmp_path):
    denied = on("eks", "describe_nodegroup", when={"clusterName": "c1", "nodegroupName": "ng-a"},
                error="AccessDeniedException", message="not authorized to perform: eks:DescribeNodegroup")
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "BOTTLEROCKET_x86_64_FIPS", "version": "1.32",
                                "release": "1.37.0-6a2d0e4e"}}},
               errors=[denied])
    assert run["exit"] == 1
    (row,) = run["evidence"]["results"]
    assert row["observed"] is None and row["status"] == "unavailable"
    assert run["failure"]["code"] == "not_authorized"


def test_a_malformed_parameter_path_map_is_bad_config(tmp_path):
    run = _fetch(tmp_path, [],
                      EKS_AMI_PARAMETER_PATHS="BOTTLEROCKET=/some/path")
    assert run["exit"] == 1
    assert run["failure"]["code"] == "bad_config"
    assert "EKS_AMI_PARAMETER_PATHS" in run["failure"]["error"]


def test_a_parameter_path_that_is_not_text_is_bad_config(tmp_path):
    """The bash left the node group out of the evidence and still exited 0."""
    run = _run(tmp_path, {"c1": {"ng-a": {"ami_type": "CUSTOM", "version": "1.32", "release": "1.0.0"}}},
               EKS_AMI_PARAMETER_PATHS='{"CUSTOM": 5}')
    assert run["exit"] == 1 and run["evidence"] is None
    assert run["failure"]["code"] == "bad_config"
    assert "CUSTOM" in run["failure"]["error"]


def test_a_cluster_with_no_node_groups_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {"c1": {}})
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"] == [] and run["evidence"]["summary"]["node_groups"] == 0


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path,
               {"c1": {"ng-a": {"ami_type": "AL2023_x86_64_STANDARD", "version": "1.32",
                                "release": "1.32.0-20250101"},
                       "ng-b": {"ami_type": "CUSTOM", "version": "1.32", "release": "x"}}},
               parameters={AL2023: ("1.32.0-20250301", 90)})
    assert_summary_documented("aws/eks_node_ami_currency", run["evidence"]["summary"])
