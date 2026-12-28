"""aws_eks_addon_currency holds each EKS managed add-on to its cluster's default version.

Add-ons drift between cluster upgrades: nothing moves them when the cluster
stays put. The test's central case is the one the spec calls out — eksbuild
numbers compare numerically, so v1.14.7-eksbuild.35 is newer than
v1.14.7-eksbuild.4 rather than sorting before it as text, which would turn a
current add-on into a finding and a stale one into a pass.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FETCHER = "eks_addon_currency"


def _available(versions, default):
    """One describe-addon-versions body: `versions` newest-last, `default` marked."""
    return {"addons": [{"addonVersions": [
        {"addonVersion": v,
         "compatibilities": [{"clusterVersion": "1.32", "defaultVersion": v == default}]}
        for v in versions]}]}


def _run(tmp_path, clusters, *, available=None, errors=(), env=None):
    """clusters: {name: {"version": k8s, "addons": {addon: installed_version}}}.

    available: {(k8s, addon): body-or-None}; None means the lookup is denied.
    """
    rules = [IDENTITY_RULE, *errors,
             {"match": ["eks list-clusters"], "body": {"clusters": list(clusters)}}]
    for name, spec in clusters.items():
        rules.append({"match": [f"eks describe-cluster --name {name}"],
                      "body": {"cluster": {"name": name, "version": spec["version"]}}})
        rules.append({"match": [f"eks list-addons --cluster-name {name}"],
                      "body": {"addons": list(spec["addons"])}})
        for addon, installed in spec["addons"].items():
            rules.append({"match": [f"eks describe-addon --cluster-name {name} --addon-name {addon}"],
                          "body": {"addon": {"addonName": addon, "addonVersion": installed,
                                             "status": "ACTIVE", "modifiedAt": "2026-06-01T00:00:00+00:00"}}})
    for (k8s, addon), body in (available or {}).items():
        match = [f"eks describe-addon-versions --kubernetes-version {k8s} --addon-name {addon}"]
        if body is None:
            rules.append({"match": match,
                          "error": "An error occurred (AccessDeniedException) when calling the "
                                   "DescribeAddonVersions operation: not authorized"})
        else:
            rules.append({"match": match, "body": body})
    return run_fetcher(FETCHER, tmp_path, rules, env=env)


def test_eksbuild_numbers_compare_numerically_not_as_text(tmp_path):
    """v1.14.7-eksbuild.4 sorts after .35 as text; as a number it does not."""
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.14.7-eksbuild.35"}}},
               available={("1.32", "vpc-cni"): _available(
                   ["v1.14.7-eksbuild.4", "v1.14.7-eksbuild.35"], "v1.14.7-eksbuild.35")})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["latest_available"] == "v1.14.7-eksbuild.35"
    assert row["meets_policy"] is True and row["status"] == "current"


def test_an_addon_below_its_default_is_past_threshold_and_named(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}}},
               available={("1.32", "coredns"): _available(
                   ["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2")})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["default_version"] == "v1.11.4-eksbuild.2"
    assert row["meets_policy"] is False and row["status"] == "past_threshold"
    assert row["available_since"] is None and row["days_behind"] is None
    assert run.summary["addons_past_threshold"] == ["c1/coredns"]
    assert run.summary["meets_policy"] == 0


def test_above_the_default_but_below_the_newest_is_behind_not_a_failure(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"kube-proxy": "v1.32.0-eksbuild.2"}}},
               available={("1.32", "kube-proxy"): _available(
                   ["v1.32.0-eksbuild.1", "v1.32.0-eksbuild.2", "v1.32.0-eksbuild.9"],
                   "v1.32.0-eksbuild.1")})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["meets_policy"] is True and row["status"] == "behind"
    assert run.summary["behind"] == 1 and run.summary["past_threshold"] == 0


def test_the_latest_policy_holds_the_same_addon_to_the_newest_version(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"kube-proxy": "v1.32.0-eksbuild.2"}}},
               available={("1.32", "kube-proxy"): _available(
                   ["v1.32.0-eksbuild.1", "v1.32.0-eksbuild.2", "v1.32.0-eksbuild.9"],
                   "v1.32.0-eksbuild.1")},
               env={"EKS_ADDON_POLICY": "latest"})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["policy"] == "latest" and row["meets_policy"] is False
    assert row["status"] == "past_threshold"
    assert run.summary["policy"] == "latest"


def test_an_unknown_policy_is_bad_config(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, [IDENTITY_RULE],
                      env={"EKS_ADDON_POLICY": "newest"}, expect_evidence=False)
    assert run.proc.returncode == 1
    assert run.status["code"] == "bad_config"
    assert "EKS_ADDON_POLICY" in run.status["error"]


def test_a_version_list_with_no_default_is_unavailable_not_current(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.0-eksbuild.1"}}},
               available={("1.32", "vpc-cni"): _available(["v1.19.0-eksbuild.1"], default="none")})
    assert run.proc.returncode == 0, run.proc.stderr
    (row,) = run.evidence["results"]
    assert row["default_version"] is None
    assert row["meets_policy"] is None and row["status"] == "unavailable"
    assert run.summary["unavailable"] == 1


def test_a_denied_version_lookup_is_unavailable_and_fails_the_run(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.0-eksbuild.1"}}},
               available={("1.32", "vpc-cni"): None})
    assert run.proc.returncode == 1
    (row,) = run.evidence["results"]
    assert row["status"] == "unavailable" and row["latest_available"] is None
    assert run.status["code"] == "not_authorized"
    assert run.metadata["api_failures"][0]["operation"] == "eks:DescribeAddonVersions"


def test_one_version_lookup_per_kubernetes_version_and_addon_pair(tmp_path):
    run = _run(tmp_path, {
        "c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.2-eksbuild.1"}},
        "c2": {"version": "1.32", "addons": {"vpc-cni": "v1.19.2-eksbuild.1"}},
    }, available={("1.32", "vpc-cni"): _available(["v1.19.2-eksbuild.1"], "v1.19.2-eksbuild.1")})
    assert run.proc.returncode == 0, run.proc.stderr
    lookups = [c for c in run.calls if "describe-addon-versions" in c]
    assert len(lookups) == 1, lookups
    assert [r["resource"] for r in run.evidence["results"]] == ["c1/vpc-cni", "c2/vpc-cni"]


def test_clusters_on_different_versions_each_get_their_own_reference(tmp_path):
    run = _run(tmp_path, {
        "old": {"version": "1.30", "addons": {"coredns": "v1.11.1-eksbuild.4"}},
        "new": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}},
    }, available={
        ("1.30", "coredns"): _available(["v1.11.1-eksbuild.4"], "v1.11.1-eksbuild.4"),
        ("1.32", "coredns"): _available(["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2"),
    })
    assert run.proc.returncode == 0, run.proc.stderr
    rows = {r["resource"]: r for r in run.evidence["results"]}
    assert rows["old/coredns"]["status"] == "current"
    assert rows["new/coredns"]["status"] == "past_threshold"


def test_an_excluded_addon_keeps_its_row_but_leaves_the_counts(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4",
                                                     "aws-ebs-csi-driver": "v1.0.0-eksbuild.1"}}},
               available={
                   ("1.32", "coredns"): _available(["v1.11.1-eksbuild.4"], "v1.11.1-eksbuild.4"),
                   ("1.32", "aws-ebs-csi-driver"): _available(
                       ["v1.0.0-eksbuild.1", "v1.40.0-eksbuild.1"], "v1.40.0-eksbuild.1"),
               },
               env={"EKS_EXCLUDE_ADDONS": "aws-ebs-csi-driver"})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["addons"] == 1 and run.summary["past_threshold"] == 0
    assert run.summary["excluded_addons"] == ["c1/aws-ebs-csi-driver"]


def test_a_denied_list_addons_fails_the_run_and_leaves_the_cluster_out(tmp_path):
    denied = ("An error occurred (AccessDeniedException) when calling the ListAddons operation: "
              "not authorized to perform: eks:ListAddons")
    run = _run(tmp_path, {"c1": {"version": "1.32", "addons": {}}},
               errors=[{"match": ["eks list-addons --cluster-name c1"], "error": denied}])
    assert run.proc.returncode == 1
    assert run.evidence["results"] == []
    assert run.metadata["api_failures"][0]["operation"] == "eks:ListAddons"
    assert run.status["code"] == "not_authorized"


def test_a_cluster_with_no_addons_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {"c1": {"version": "1.32", "addons": {}}})
    assert run.proc.returncode == 0, run.proc.stderr
    assert run.evidence["results"] == [] and run.summary["addons"] == 0
    assert not run.called("describe-addon-versions")


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}}},
               available={("1.32", "coredns"): _available(
                   ["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2")})
    assert_summary_documented("aws/eks_addon_currency", run.summary)
