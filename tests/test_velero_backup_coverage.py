"""velero_backup_coverage, and the shared reading of Velero's records."""

import json

import pytest

from tests.velero_fake import (
    NOW,
    Api,
    ago,
    backup,
    claim,
    copy,
    load,
    location,
    namespace,
    reader,
    schedule,
    velero,
)

coverage = load("backup_coverage")


def cover(limit=None, **data):
    return coverage.collect(reader(**data), {"kube-system"}, limit, NOW)


def good(**extra):
    return {"schedules": [schedule()], "backups": [backup()], "namespaces": [namespace(), namespace("kube-system")],
            "claims": [claim(), claim("kube-system", "u0"), claim(uid="u9", phase="Pending")],
            "podvolumebackups": [copy()], **extra}


def test_a_covered_cluster(assert_summary_documented):
    s = cover(26, **good())["summary"]
    assert_summary_documented("velero/backup_coverage", s)
    assert (s["namespaces"], s["namespaces_scheduled"], s["volumes"], s["volumes_with_data_copy"]) == (1, 1, 1, 1)
    assert s["shortest_retention_hours"] == 720
    assert not any(s[k] for k in s if k.endswith(("not_scheduled", "_over_max_age", "without_completed_backup", "data_copy"))
                   and k != "volumes_with_data_copy")


@pytest.mark.parametrize("spec, held", [
    ({}, True), ({"includedNamespaces": ["*"]}, True), ({"includedNamespaces": ["team-*"]}, True),
    ({"includedNamespaces": ["team-?"]}, True), ({"includedNamespaces": ["team"]}, False),
    ({"includedNamespaces": ["other"]}, False), ({"excludedNamespaces": ["team-a"]}, False),
    ({"includedNamespaces": ["*"], "excludedNamespaces": ["team-*"]}, False),
])
def test_which_namespaces_a_backup_selects(spec, held):
    assert velero.selects(spec, "team-a") is held


@pytest.mark.parametrize("spec, found", [
    ({"labelSelector": {}}, []), ({"includedResources": ["*"]}, []),
    ({"excludedNamespaceScopedResources": ["volumesnapshots.snapshot.storage.k8s.io"]}, []),  # Velero adds this itself
    ({"labelSelector": {"matchLabels": {"a": "b"}}}, ['label selector [{"matchLabels": {"a": "b"}}]']),
    ({"orLabelSelectors": [{"matchExpressions": [{"key": "a", "operator": "Exists"}]}]},
     ['label selector [{"matchExpressions": [{"key": "a", "operator": "Exists"}]}]']),
    ({"includedResources": ["secrets"]}, ["only secrets"]), ({"excludedResources": ["pods"]}, ["not pods"]),
    ({"resourcePolicy": {"kind": "configmap", "name": "p"}}, ["resource policy p"]),
])
def test_filters(spec, found):
    assert velero.filters(spec) == found


@pytest.mark.parametrize("bad", [schedule(paused=True), schedule(phase=None), schedule(phase="FailedValidation", errors=["x"])])
def test_a_schedule_that_does_not_run_covers_nothing(bad):
    out = cover(**good(schedules=[bad]))
    assert out["summary"]["namespaces_not_scheduled"] == ["team-a"] and out["summary"]["schedules_running"] == 0
    assert out["results"]["namespaces"][0]["schedules_not_running"] == ["daily"]


def test_a_filtered_schedule_is_not_full_coverage():
    s = cover(**good(schedules=[schedule(labelSelector={"matchLabels": {"a": "b"}})]))["summary"]
    assert (s["namespaces_scheduled"], s["namespaces_scheduled_with_filters_only"], s["namespaces_not_scheduled"]) \
        == (0, ["team-a"], [])


def test_a_label_excludes_a_namespace_from_every_schedule():
    labelled = namespace("team-x", labels={"velero.io/exclude-from-backup": "true"})
    kept = namespace("team-y", labels={"velero.io/exclude-from-backup": "false"})  # Velero matches only "true"
    s = cover(**good(namespaces=[namespace(), labelled, kept], backups=[backup(excludedNamespaces=["team-x"])]))["summary"]
    assert (s["namespaces_scheduled"], s["namespaces_excluded_by_label"], s["namespaces_not_scheduled"]) \
        == (2, ["team-x"], ["team-x"])
    assert s["namespaces_without_completed_backup"] == ["team-x"]


@pytest.mark.parametrize("part", [{"includedResources": ["secrets"]}, {"labelSelector": {"matchLabels": {"no": "match"}}}])
def test_a_filtered_backup_is_not_a_recovery_point(part):
    s = cover(26, **good(backups=[backup(**part)]))["summary"]
    for field in ("namespaces_over_max_age", "namespaces_without_completed_backup", "namespaces_with_filtered_backups_only"):
        assert s[field] == ["team-a"]
    assert s["schedules_over_max_age"] == s["schedules_without_completed_backup"] == ["daily"]


def test_a_filtered_schedule_is_judged_on_its_own_backups_and_named():
    part = {"includedResources": ["secrets"]}
    s = cover(26, **good(schedules=[schedule(**part)], backups=[backup(**part)]))["summary"]
    assert (s["schedules_running_with_filters"], s["schedules_without_completed_backup"]) == (["daily"], [])
    assert s["namespaces_over_max_age"] == ["team-a"]


@pytest.mark.parametrize("hours, late", [(25.99, []), (26.04, ["team-a"]), (-1, ["team-a"])])
def test_the_limit_is_compared_with_the_exact_age(hours, late):
    assert cover(26, **good(backups=[backup(hours=hours)]))["summary"]["namespaces_over_max_age"] == late


def test_ages():
    assert velero.hours_since(ago(-0.05), NOW) == 0  # a few minutes of clock difference
    assert velero.hours_since(ago(-1), NOW) is None and velero.hours_since(None, NOW) is None


def test_a_newer_filtered_backup_does_not_hide_an_old_full_one():
    items = [backup("full", 100), backup("part", 1, includedResources=["secrets"])]
    out = cover(26, **good(backups=items, podvolumebackups=[copy("full")]))
    assert out["results"]["namespaces"][0]["last_completed_backup"]["name"] == "full"
    assert out["summary"]["namespaces_over_max_age"] == ["team-a"]
    assert out["summary"]["volumes_copy_over_max_age"] == ["team-a/data"]


@pytest.mark.parametrize("bad", [
    backup(phase="PartiallyFailed"), backup(phase="InProgress"), backup(synced=True), backup(hours=30, keep=24)])
def test_only_a_completed_unexpired_backup_of_this_cluster_counts(bad):
    s = cover(**good(backups=[bad]))["summary"]
    assert s["schedules_without_completed_backup"] == ["daily"]
    assert s["namespaces_without_completed_backup"] == ["team-a"]
    assert s["volumes_without_data_copy"] == ["team-a/data"]


def test_volume_copy_is_found_for_a_name_that_velero_shortens_in_the_label():
    name = "a-schedule-with-quite-a-long-name-for-one-team-in-production-20261231020000"
    s = cover(**good(backups=[backup(name)], podvolumebackups=[copy(name)]))["summary"]
    assert (s["volumes_with_data_copy"], s["volumes_without_data_copy"]) == (1, [])


def test_a_backup_from_before_the_namespace_or_volume_was_made_does_not_hold_it():
    s = cover(**good(namespaces=[namespace(hours=1)], claims=[claim(uid="new", hours=1)]))["summary"]
    assert s["namespaces_without_completed_backup"] == ["team-a"] and s["volumes_without_data_copy"] == ["team-a/data"]


@pytest.mark.parametrize("extra, state", [
    ({}, "file_copy"),
    ({"podvolumebackups": [], "datauploads": [copy()]}, "snapshot_moved"),
    ({"podvolumebackups": [copy(phase="Failed")]}, "none"),
    ({"podvolumebackups": []}, "none"),
    ({"podvolumebackups": [], "backups": [backup(status={"csiVolumeSnapshotsCompleted": 1})]}, "unknown"),
    ({"podvolumebackups": [], "backups": [backup(status={"volumeSnapshotsCompleted": 1})]}, "unknown"),
    ({"datauploads": 404}, "file_copy"),  # Velero before 1.12 has no data mover
])
def test_volume_data(extra, state):
    out = cover(**good(**extra))
    assert out["status"] == "success" and out["results"]["volumes"][0]["data_copy"] == state


def test_every_page_is_read():
    api = Api(page=2, **good(namespaces=[namespace(f"team-{i}") for i in range(5)]))
    out = coverage.collect(velero.ClusterReader(api, api), set(), None, NOW)
    assert out["summary"]["namespaces"] == 5 and api.calls.count("namespaces") == 3


@pytest.mark.parametrize("refused, nulls, kept", [
    ("schedules", ("schedules", "namespaces_scheduled", "namespaces_not_scheduled", "schedules_without_completed_backup"),
     ("namespaces", "volumes")),
    ("backups", ("schedules_without_completed_backup", "namespaces_without_completed_backup", "volumes",
                 "backups_from_storage_not_counted", "shortest_retention_hours"), ("schedules", "namespaces_scheduled")),
    ("namespaces", ("namespaces", "namespaces_not_scheduled", "namespaces_without_completed_backup"), ("schedules", "volumes")),
    ("claims", ("volumes", "volumes_without_data_copy"), ("schedules", "namespaces")),
    ("podvolumebackups", ("volumes", "volumes_with_data_copy", "volumes_without_data_copy"), ("schedules", "namespaces")),
    ("datauploads", ("volumes", "volumes_without_data_copy"), ("schedules", "namespaces")),
])
def test_a_refused_read_is_null_and_fails(refused, nulls, kept):
    out = cover(26, **good(**{refused: 403}))
    assert (out["status"], out["error_code"], out["metadata"]["partial_failure"]) == ("error", "not_authorized", True)
    assert [k for k in nulls if out["summary"][k] is not None] == [] and None not in [out["summary"][k] for k in kept]


def test_a_namespace_without_storage_locations_is_not_velero():
    out = cover(**good(backupstoragelocations=[]))
    assert out["error_code"] == "bad_config" and set(out["summary"].values()) == {None}


def test_a_missing_kubeconfig_fails_with_nulls(monkeypatch, tmp_path):
    monkeypatch.setenv("KUBECONFIG", str(tmp_path / "missing"))
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    out = coverage.collect(velero.connect(), set(), None, NOW)
    assert (out["status"], out["error_code"]) == ("error", "bad_config") and set(out["summary"].values()) == {None}


def test_a_bad_limit_fails_the_run(monkeypatch):
    monkeypatch.setenv("VELERO_MAX_BACKUP_AGE_HOURS", "a day")
    r = reader()
    assert velero.limit_setting(r, "VELERO_MAX_BACKUP_AGE_HOURS", "max_backup_age_hours") is None and r.codes == ["bad_config"]


def test_main_writes_the_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(velero, "connect", lambda: reader(**good()))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    assert coverage.run_fetcher("velero_backup_coverage.json", coverage.run, coverage.logger) == 0
    assert json.loads((tmp_path / "velero_backup_coverage.json").read_text())["summary"]["schedules"] == 1


def test_values():
    assert velero.duration_hours("720h0m0s") == 720 and velero.duration_hours("1h30m") == 1.5
    assert velero.duration_hours("0s") is None and velero.duration_hours(None) is None
    assert velero.messages(location(phase="Unavailable") | {"status": {"message": "get https://u:p@s3.example.com"}}) \
        == ["get https://s3.example.com"]


def test_messages_hold_no_login_or_signature():
    raw = 'Get "https://u:a/b@s3.example.com/x?sv=1&sig=SECRET": 403, then https://u:p?s@b.example.com/y?X-Amz-Signature=K done'
    assert velero.messages({"status": {"message": raw}}) == [
        'Get "https://s3.example.com/x": 403, then https://b.example.com/y done']
