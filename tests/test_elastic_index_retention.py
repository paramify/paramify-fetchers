"""elastic_index_retention: what deletes data and when, snapshots, and reads that fail."""

from __future__ import annotations

import pytest
from tests.elastic_fake import REFUSED, FakeClient, cluster, load

fetcher = load("index_retention")


def ilm(delete=None, action="delete", rollover=True):
    phases = {"hot": {"actions": {"rollover": {"max_age": "30d"}} if rollover else {}}}
    if delete:
        phases["delete"] = {"min_age": delete, "actions": {action: {}}}
    return {"policy": {"phases": phases}}


def stream(name, by="Index Lifecycle Management", policy=None, lifecycle=None, hidden=False, backing=None):
    index = {"index_name": f".ds-{name}-000001", "managed_by": by, "ilm_policy": policy}
    return {"name": name, "hidden": hidden, "next_generation_managed_by": by, "ilm_policy": policy, "lifecycle": lifecycle,
            "indices": [{**index, **(backing or {})}]}


DSL = "Data stream lifecycle"
STREAMS = [
    stream("logs-good", policy="year"),
    stream("logs-short", policy="week"),
    stream("logs-dsl", DSL, lifecycle={"enabled": True, "data_retention": "400d", "effective_retention": "90d"}),
    stream("logs-dsl-forever", DSL, lifecycle={"enabled": True}),
    stream("logs-unmanaged", "Unmanaged"),
    stream(".hidden", policy="week", hidden=True),
]
POLICIES = {"year": ilm("365d"), "week": ilm("7d"), "forever": ilm(), "waits": ilm("30d", "wait_for_snapshot"),
            "fixed": ilm("400d", rollover=False)}
INDICES = {
    "app-unmanaged": {"managed": False},
    "app-fixed": {"managed": True, "policy": "fixed", "phase": "hot"},
    "app-waits": {"managed": True, "policy": "waits", "phase": "hot"},
    "app-retrying": {"managed": True, "policy": "forever", "phase": "hot", "step": "check-rollover-ready",
                     "failed_step_retry_count": 3, "previous_step_info": {"reason": "no alias"}},
    "app-no-policy": {"managed": True, "policy": "gone", "step": "ERROR", "step_info": {"reason": "does not exist"}},
}
SLM = {
    "good": {"policy": {"repository": "r", "retention": {"expire_after": "400d"}}, "last_success": {"time": 2000},
             "last_failure": {"time": 1000, "details": '{"type": "old"}'}},
    "failing": {"policy": {}, "last_success": {"time": 1000}, "last_failure": {"time": 2000, "details": '{"type": "x", "reason": "s3://b"}'}},
    "new": {"policy": {}},
}


SETTINGS = "/*/_settings/index.lifecycle.skip"


def skip(*indices):
    return {SETTINGS: {i: {"settings": {"index.lifecycle.skip": "true"}} for i in indices}}


def routes(**changes):
    explained = {**{f".ds-{s['name']}-000001": {"managed": bool(s["ilm_policy"]), "policy": s["ilm_policy"]} for s in STREAMS}, **INDICES}
    return {
        "/_cluster/state/metadata": cluster([*INDICES, ".security-7"], [s["name"] for s in STREAMS], system=[".security-7"]),
        "/*/_ilm/explain": {"indices": explained},
        "/_ilm/policy": POLICIES,
        SETTINGS: {},
        "/_ilm/status": {"operation_mode": "RUNNING"},
        "/_slm/policy": SLM,
        "/_slm/status": {"operation_mode": "RUNNING"},
        "/_data_stream/*": {"data_streams": STREAMS},
        **changes,
    }


def collect(required=None, serverless=False, **changes):
    client = FakeClient(routes(**changes), serverless)
    return client, fetcher.collect(client, {"required_days": required})


def test_a_full_run(assert_summary_documented):
    client, result = collect(required=365)
    summary = result["summary"]
    assert not client.failures
    assert summary["data_streams_total"] == 5 and summary["standalone_indices_total"] == 5 and summary["hidden_total"] == 1
    assert summary["with_unmanaged_indices"] == ["app-unmanaged", "logs-unmanaged"]
    assert summary["never_deleted"] == ["app-retrying", "app-unmanaged", "app-waits", "logs-dsl-forever", "logs-unmanaged"]
    assert summary["deletion_unknown"] == ["app-no-policy"]
    assert summary["shortest_delete_after_days"] == 7
    assert summary["kept_required_days"] == 1 and summary["required_days_counted_from_creation"] == ["app-fixed"]
    assert summary["deleted_before_required_days"] == ["logs-dsl", "logs-short"]
    assert summary["with_ilm_errors"] == ["app-no-policy", "app-retrying"]
    assert summary["snapshot_policies_last_run_failed"] == ["failing"] and summary["snapshot_policies_never_run"] == ["new"]
    assert_summary_documented("elastic/index_retention", summary)


def test_the_age_starts_at_rollover_only_when_the_policy_rolls_over():
    rows = {r["name"]: r for r in collect()[1]["log_stores"]}
    assert rows["logs-good"]["age_counted_from"] == "rollover"
    assert rows["app-fixed"]["age_counted_from"] == "index creation"


def test_without_required_days_nothing_is_judged():
    result = collect()[1]
    assert result["summary"]["kept_required_days"] is None and result["summary"]["deleted_before_required_days"] is None
    assert {r["required_days_result"] for r in result["log_stores"]} == {None}


def test_an_older_backing_index_with_a_shorter_policy_decides_the_result():
    mixed = stream("logs-mixed", policy="year", backing={"ilm_policy": "week"})
    mixed["indices"].append({"index_name": ".ds-logs-mixed-000002", "managed_by": "Index Lifecycle Management", "ilm_policy": "year"})
    row = fetcher.stream_row(mixed, {}, POLICIES, set(), 365)
    assert (row["delete_after_days"], row["shortest_delete_after_days"], row["required_days_result"]) == (365, 7, "shorter")
    assert row["backing_indices_with_other_rule"] == 1


def one(stream_):
    """The summary and the rows when the cluster has this data stream only."""
    explained = {i["index_name"]: {"managed": bool(i["ilm_policy"]), "policy": i["ilm_policy"]} for i in stream_["indices"]}
    client, result = collect(required=365, **{"/_data_stream/*": {"data_streams": [stream_]}, "/*/_ilm/explain": {"indices": explained},
                                              "/_cluster/state/metadata": cluster([], [stream_["name"]])})
    assert not client.failures
    return result["summary"], {r["name"]: r for r in result["log_stores"]}


def test_a_policy_in_the_template_does_not_manage_an_index_made_before_it():
    summary, rows = one(stream("s", policy="year", backing={"managed_by": "Unmanaged", "ilm_policy": None}))
    assert summary["with_unmanaged_indices"] == summary["never_deleted"] == ["s"] and summary["kept_required_days"] == 0
    row = rows["s"]
    assert (row["managed_by"], row["next_index_managed_by"], row["required_days_result"]) == ("none", "ilm", "never_deleted")
    assert row["unmanaged_indices"] == [".ds-s-000001"] and row["shortest_delete_after_days"] is None


def test_an_older_index_or_a_next_index_without_a_rule_is_listed():
    older = stream("s", policy="year", backing={"managed_by": "Unmanaged", "ilm_policy": None})
    older["indices"].append({"index_name": ".ds-s-000002", "managed_by": "Index Lifecycle Management", "ilm_policy": "year"})
    assert one(older)[0]["with_unmanaged_indices"] == ["s"]
    coming = {**stream("s", policy="year"), "next_generation_managed_by": "Unmanaged", "ilm_policy": None}
    assert one(coming)[0]["with_unmanaged_indices"] == ["s"]


def test_an_older_index_with_a_missing_policy_makes_the_deletion_unknown():
    older = stream("s", policy="year", backing={"ilm_policy": "gone"})
    older["indices"].append({"index_name": ".ds-s-000002", "managed_by": "Index Lifecycle Management", "ilm_policy": "year"})
    assert one(older)[0]["deletion_unknown"] == ["s"]


def test_a_retention_that_cannot_be_read_is_unknown():
    assert fetcher.stream_rule({"effective_retention": "soon"})["deletion"] == "unknown"
    assert fetcher.policy_rule("p", {"p": ilm("soon")})["deletion"] == "unknown"


def test_a_failure_store_is_judged_by_its_own_retention():
    s = stream("s", policy="year")
    s["failure_store"] = {"enabled": True, "lifecycle": {"enabled": True, "effective_retention": "30d"},
                          "indices": [{"index_name": ".fs-s-000002", "managed_by": DSL, "ilm_policy": None}]}
    client, result = collect(required=365, **{
        "/_data_stream/*": {"data_streams": [s]}, "/_cluster/state/metadata": cluster([], ["s"]),
        "/*/_ilm/explain": {"indices": {".ds-s-000001": {"managed": True, "policy": "year"}, ".fs-s-000002": {"managed": False}}}})
    summary = result["summary"]
    assert not client.failures and summary["data_streams_total"] == summary["failure_stores_total"] == 1
    assert summary["deleted_before_required_days"] == ["s::failures"] and summary["with_unmanaged_indices"] == []


def test_a_version_without_managed_by_falls_back_to_the_lifecycle_explain():
    old = {"name": "s", "ilm_policy": "year", "indices": [{"index_name": "i"}]}
    assert fetcher.stream_row(old, {"i": {"managed": True}}, POLICIES, set(), None)["managed_by"] == "ilm"


def test_the_failure_text_of_a_snapshot_is_not_copied():
    rows = {r["name"]: r for r in collect()[1]["snapshot_policies"]}
    assert rows["failing"]["last_failure_type"] == "x" and "s3://b" not in str(rows)


@pytest.mark.parametrize("path", ["/_ilm/policy", SETTINGS, "/*/_ilm/explain", "/_data_stream/*", "/_cluster/state/metadata"])
def test_a_refused_read_gives_null_and_a_failure(path):
    client, result = collect(required=365, **{path: REFUSED})
    summary = result["summary"]
    assert client.failures and result["log_stores"] is None
    assert all(summary[k] is None for k in ("data_streams_total", "with_unmanaged_indices", "never_deleted", "kept_required_days", "with_ilm_errors"))
    assert summary["snapshot_policies_total"] == 3


def test_an_index_ilm_skips_is_unmanaged_never_deleted_and_not_kept_by_a_rule():
    client, result = collect(required=365, **skip("app-fixed", ".ds-logs-good-000001"))
    summary, rows = result["summary"], {r["name"]: r for r in result["log_stores"]}
    assert not client.failures and summary["ilm_skipped"] == ["app-fixed", "logs-good"] and summary["kept_required_days"] == 0
    for name in summary["ilm_skipped"]:
        assert name in summary["with_unmanaged_indices"] and name in summary["never_deleted"]
        assert (rows[name]["delete_after_days"], rows[name]["required_days_result"]) == (None, "ilm_skipped")
    assert rows["app-fixed"]["ilm_policy"] == "fixed" and rows["logs-good"]["ilm_policy"] == "year"


def test_an_older_backing_index_that_ilm_skips_makes_the_deletion_partial():
    two = stream("s", policy="year")
    two["indices"].append({**two["indices"][0], "index_name": ".ds-s-000002"})
    row = fetcher.stream_row(two, {}, POLICIES, {".ds-s-000001"}, 365)
    assert (row["managed_by"], row["deletion"], row["required_days_result"]) == ("ilm", "partly_skipped", "ilm_skipped")
    assert row["ilm_skipped_indices"] == [".ds-s-000001"]


def test_the_skip_setting_means_nothing_without_ilm():
    assert collect(**skip("app-unmanaged", ".ds-logs-dsl-000001"))[1]["summary"]["ilm_skipped"] == []


def test_refused_snapshot_policies_leave_the_retention_readable():
    client, result = collect(**{"/_slm/policy": REFUSED})
    assert client.failures and result["summary"]["snapshot_policies_total"] is None and result["summary"]["data_streams_total"] == 5


def test_an_index_the_credential_cannot_see_fails_the_run():
    state = cluster([*INDICES, "app-hidden-from-us"], [s["name"] for s in STREAMS])
    client, result = collect(**{"/_cluster/state/metadata": state})
    assert "app-hidden-from-us" in client.failures[0]["message"] and result["summary"]["with_unmanaged_indices"] is None


def test_serverless_reads_data_streams_only_and_says_so():
    client, result = collect(serverless=True)
    assert not client.failures and len(client.not_available) == 3
    assert [p for p, _ in client.asked] == ["/_data_stream/*"]
    assert result["summary"]["snapshot_policies_total"] is None and result["summary"]["data_streams_total"] == 5
