"""aws_eks_high_availability has a record for every cluster, under the name of the cluster."""
from __future__ import annotations

import pytest

from tests import aws_parity


@pytest.mark.parametrize("case, records", [
    ("populated", [("prod", "z"), ("prod", "a"), ("prod", "m"), ("bare", None), ("dev-é", "d")]),
    ("no_nodegroups", [("prod", None)]),
    ("nodegroups_denied", [("prod", None)]),
])
def test_every_cluster_has_a_record(tmp_path, case, records):
    run = aws_parity.run_python("eks_high_availability", aws_parity.cases("eks_high_availability")[case], tmp_path)
    (evidence,) = run["files"].values()
    assert [(r["ClusterName"], r.get("NodeGroupName")) for r in evidence["results"]] == records


@pytest.mark.parametrize("case, subnets, group", [
    ("no_nodegroups", 2, {}), ("nodegroups_denied", 2, None), ("nodegroup_denied", 2, None), ("subnets_denied", None, "a")])
def test_what_was_not_read_is_null(tmp_path, case, subnets, group):
    run = aws_parity.run_python("eks_high_availability", aws_parity.cases("eks_high_availability")[case], tmp_path)
    (evidence,) = run["files"].values()
    record = evidence["results"][0]
    assert (record["SubnetDetails"] and len(record["SubnetDetails"])) == subnets
    found = record["NodeGroupInfo"]
    assert (found["nodegroupName"] if found else found) == group
    assert run["exit"] == int("denied" in case)
