"""aws_eks_addon_currency holds each EKS managed add-on to its cluster's default version.

Add-ons drift between cluster upgrades: nothing moves them when the cluster
stays put. The test's central case is the one the spec calls out — eksbuild
numbers compare numerically, so v1.14.7-eksbuild.35 is newer than
v1.14.7-eksbuild.4 rather than sorting before it as text, which would turn a
current add-on into a finding and a stale one into a pass.
"""
from __future__ import annotations

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import on  # noqa: E402

FETCHER = "eks_addon_currency"


def _fetch(tmp_path, rules, **env):
    run = aws_parity.run_python(FETCHER, aws_parity.case(*rules, env=env), tmp_path)
    assert run["unexpected"] == []
    # A run that stops before it collects anything writes no evidence.
    return run | {"evidence": next(iter(run["files"].values()), None)}


def _available(versions, default):
    """One describe-addon-versions body: `versions` newest-last, `default` marked."""
    return {"addons": [{"addonVersions": [
        {"addonVersion": v,
         "compatibilities": [{"clusterVersion": "1.32", "defaultVersion": v == default}]}
        for v in versions]}]}


def _run(tmp_path, clusters, *, available=None, errors=(), **env):
    """clusters: {name: {"version": k8s, "addons": {addon: installed_version}}}.

    available: {(k8s, addon): body-or-None}; None means the lookup is denied.
    """
    rules = [*errors, on("eks", "list_clusters", {"clusters": list(clusters)})]
    for name, spec in clusters.items():
        rules.append(on("eks", "describe_cluster", {"cluster": {"name": name, "version": spec["version"]}}, when={"name": name}))
        rules.append(on("eks", "list_addons", {"addons": list(spec["addons"])}, when={"clusterName": name}))
        for addon, installed in spec["addons"].items():
            rules.append(on("eks", "describe_addon", {"addon": {"addonName": addon, "addonVersion": installed, "status": "ACTIVE",
                                                                "modifiedAt": "2026-06-01T00:00:00+00:00"}},
                            when={"clusterName": name, "addonName": addon}))
    for (k8s, addon), body in (available or {}).items():
        rules.append(on("eks", "describe_addon_versions", body or {}, error="" if body else "AccessDeniedException",
                        when={"kubernetesVersion": k8s, "addonName": addon}))
    return _fetch(tmp_path, rules, **env)


def test_eksbuild_numbers_compare_numerically_not_as_text(tmp_path):
    """v1.14.7-eksbuild.4 sorts after .35 as text; as a number it does not."""
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.14.7-eksbuild.35"}}},
               available={("1.32", "vpc-cni"): _available(
                   ["v1.14.7-eksbuild.4", "v1.14.7-eksbuild.35"], "v1.14.7-eksbuild.35")})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["latest_available"] == "v1.14.7-eksbuild.35"
    assert row["meets_policy"] is True and row["status"] == "current"


def test_an_addon_below_its_default_is_past_threshold_and_named(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}}},
               available={("1.32", "coredns"): _available(
                   ["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2")})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["default_version"] == "v1.11.4-eksbuild.2"
    assert row["meets_policy"] is False and row["status"] == "past_threshold"
    assert row["available_since"] is None and row["days_behind"] is None
    assert run["evidence"]["summary"]["addons_past_threshold"] == ["c1/coredns"]
    assert run["evidence"]["summary"]["meets_policy"] == 0


def test_above_the_default_but_below_the_newest_is_behind_not_a_failure(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"kube-proxy": "v1.32.0-eksbuild.2"}}},
               available={("1.32", "kube-proxy"): _available(
                   ["v1.32.0-eksbuild.1", "v1.32.0-eksbuild.2", "v1.32.0-eksbuild.9"],
                   "v1.32.0-eksbuild.1")})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["meets_policy"] is True and row["status"] == "behind"
    assert run["evidence"]["summary"]["behind"] == 1 and run["evidence"]["summary"]["past_threshold"] == 0


def test_the_latest_policy_holds_the_same_addon_to_the_newest_version(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"kube-proxy": "v1.32.0-eksbuild.2"}}},
               available={("1.32", "kube-proxy"): _available(
                   ["v1.32.0-eksbuild.1", "v1.32.0-eksbuild.2", "v1.32.0-eksbuild.9"],
                   "v1.32.0-eksbuild.1")},
               EKS_ADDON_POLICY="latest")
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["policy"] == "latest" and row["meets_policy"] is False
    assert row["status"] == "past_threshold"
    assert run["evidence"]["summary"]["policy"] == "latest"


def test_an_unknown_policy_is_bad_config(tmp_path):
    run = _fetch(tmp_path, [],
                      EKS_ADDON_POLICY="newest")
    assert run["exit"] == 1
    assert run["failure"]["code"] == "bad_config"
    assert "EKS_ADDON_POLICY" in run["failure"]["error"]


def test_a_version_list_with_no_default_is_unavailable_not_current(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.0-eksbuild.1"}}},
               available={("1.32", "vpc-cni"): _available(["v1.19.0-eksbuild.1"], default="none")})
    assert run["exit"] == 0, run["stderr"]
    (row,) = run["evidence"]["results"]
    assert row["default_version"] is None
    assert row["meets_policy"] is None and row["status"] == "unavailable"
    assert run["evidence"]["summary"]["unavailable"] == 1


def test_a_denied_version_lookup_is_unavailable_and_fails_the_run(tmp_path):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.0-eksbuild.1"}}},
               available={("1.32", "vpc-cni"): None})
    assert run["exit"] == 1
    (row,) = run["evidence"]["results"]
    assert row["status"] == "unavailable" and row["latest_available"] is None
    assert run["failure"]["code"] == "not_authorized"
    assert run["evidence"]["metadata"]["api_failures"][0]["operation"] == "eks:DescribeAddonVersions"


def test_one_version_lookup_per_kubernetes_version_and_addon_pair(tmp_path):
    run = _run(tmp_path, {
        "c1": {"version": "1.32", "addons": {"vpc-cni": "v1.19.2-eksbuild.1"}},
        "c2": {"version": "1.32", "addons": {"vpc-cni": "v1.19.2-eksbuild.1"}},
    }, available={("1.32", "vpc-cni"): _available(["v1.19.2-eksbuild.1"], "v1.19.2-eksbuild.1")})
    assert run["exit"] == 0, run["stderr"]
    lookups = [r for r in run["requests"] if r[1] == "describe_addon_versions"]
    assert len(lookups) == 1, lookups
    assert run["calls"] == 9
    assert [r["resource"] for r in run["evidence"]["results"]] == ["c1/vpc-cni", "c2/vpc-cni"]


def test_clusters_on_different_versions_each_get_their_own_reference(tmp_path):
    run = _run(tmp_path, {
        "old": {"version": "1.30", "addons": {"coredns": "v1.11.1-eksbuild.4"}},
        "new": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}},
    }, available={
        ("1.30", "coredns"): _available(["v1.11.1-eksbuild.4"], "v1.11.1-eksbuild.4"),
        ("1.32", "coredns"): _available(["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2"),
    })
    assert run["exit"] == 0, run["stderr"]
    rows = {r["resource"]: r for r in run["evidence"]["results"]}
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
               EKS_EXCLUDE_ADDONS="aws-ebs-csi-driver")
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["summary"]["addons"] == 1 and run["evidence"]["summary"]["past_threshold"] == 0
    assert run["evidence"]["summary"]["excluded_addons"] == ["c1/aws-ebs-csi-driver"]


def test_a_denied_list_addons_fails_the_run_and_leaves_the_cluster_out(tmp_path):
    denied = on("eks", "list_addons", when={"clusterName": "c1"}, error="AccessDeniedException",
                message="not authorized to perform: eks:ListAddons")
    run = _run(tmp_path, {"c1": {"version": "1.32", "addons": {}}},
               errors=[denied])
    assert run["exit"] == 1
    assert run["evidence"]["results"] == []
    assert run["evidence"]["metadata"]["api_failures"][0]["operation"] == "eks:ListAddons"
    assert run["failure"]["code"] == "not_authorized"


def test_a_cluster_with_no_addons_is_empty_not_failed(tmp_path):
    run = _run(tmp_path, {"c1": {"version": "1.32", "addons": {}}})
    assert run["exit"] == 0, run["stderr"]
    assert run["evidence"]["results"] == [] and run["evidence"]["summary"]["addons"] == 0
    assert not [r for r in run["requests"] if r[1] == "describe_addon_versions"]


def test_summary_fields_match_the_instructions(tmp_path, assert_summary_documented):
    run = _run(tmp_path,
               {"c1": {"version": "1.32", "addons": {"coredns": "v1.11.1-eksbuild.4"}}},
               available={("1.32", "coredns"): _available(
                   ["v1.11.1-eksbuild.4", "v1.11.4-eksbuild.2"], "v1.11.4-eksbuild.2")})
    assert_summary_documented("aws/eks_addon_currency", run["evidence"]["summary"])
