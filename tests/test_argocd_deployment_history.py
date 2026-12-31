"""argocd_deployment_history over application records shaped like Argo CD's own: no Argo CD, no network."""

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for shared in ("fetchers/argocd/_shared", "fetchers/_lib"):
    sys.path.insert(0, str(ROOT / shared))
spec = importlib.util.spec_from_file_location("argocd_deployment_history_under_test", ROOT / "fetchers/argocd/deployment_history/fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

GIT = "https://git.example.com/apps.git"


def entry(n, revision, **over):
    return {"id": n, "revision": revision, "source": {"repoURL": GIT, "targetRevision": revision}, "deployStartedAt": f"2026-01-0{n + 1}T00:00:00Z",
            "deployedAt": f"2026-01-0{n + 1}T00:00:30Z", "initiatedBy": {"automated": True}, **over}


def app(name, history=None, state=None, **over):
    return {"metadata": {"name": name, "namespace": "argocd"}, "spec": {"project": "a", **over}, "status": {"history": history, "operationState": state}}


APPS = [
    app("rolled-back", [entry(2, "a", initiatedBy={"username": "deployer"}), entry(0, "a"), entry(1, "b")], revisionHistoryLimit=3, state={
        "phase": "Succeeded", "startedAt": "2026-01-03T00:00:00Z", "finishedAt": "2026-01-03T00:01:00Z", "message": "SECRET-MESSAGE",
        "operation": {"initiatedBy": {"username": "deployer"}, "sync": {"revision": "a"}}}),
    app("same-again", [entry(0, "a"), entry(1, "a")], state={"phase": "Succeeded", "operation": {
        "initiatedBy": {"automated": True}, "sync": {"autoHealAttemptsCount": 1, "resources": [{"kind": "ConfigMap", "name": "web"}]}}}),
    app("multi", [entry(0, None, revisions=["a", "b"], source={"repoURL": ""}, sources=[
        {"repoURL": "https://u:SECRET@git.example.com/x.git", "targetRevision": "v1"}, {"repoURL": GIT}])]),
    app("local", [entry(0, None, initiatedBy={"username": "deployer"})],
        state={"phase": "Failed", "operation": {"sync": {"manifests": ["SECRET-MANIFEST"], "dryRun": True}}}),
    app("old-version", [entry(0, "a", initiatedBy={}, deployStartedAt=None)]),
    app("keeps-nothing", revisionHistoryLimit=0),
]


class Client:
    def __init__(self, apps):
        self.applications = lambda: apps


def test_history_shows_who_what_and_the_way_back(assert_summary_documented):
    ev = fx.build(Client(APPS))
    s, by = ev["summary"], {a["name"]: a for a in ev["results"]["applications"]}
    assert (s["deployments_retained"], s["automated_deployments"], s["user_deployments"], s["unattributed_deployments"]) == (8, 5, 2, 1)
    assert (s["earliest_deployment_at"], s["latest_deployment_at"]) == ("2026-01-01T00:00:30Z", "2026-01-03T00:00:30Z")
    assert [d["returns_to_earlier_revision"] for d in by["rolled-back"]["deployments"]] == [False, False, True]
    assert by["rolled-back"]["deployments"][2]["user"] == "deployer" and by["rolled-back"]["last_operation"]["duration_seconds"] == 60
    # Deploying the same revision twice in a row is not a way back.
    assert (s["deployments_returning_to_earlier_revision"], s["deploying_users"]) == (1, 1)
    assert by["multi"]["deployments"][0]["revisions"] == ["a", "b"] and len(by["multi"]["deployments"][0]["sources"]) == 2
    assert (s["deployments_without_revision"], s["last_operations_from_local_manifests"]) == (1, 1)
    assert (s["applications_with_full_history"], s["applications_keeping_no_history"], s["applications_with_history"]) == (1, 1, 5)
    assert (s["last_operations_self_heal"], s["last_operations_partial"]) == (1, 1)
    assert s["last_operations_by_result"] == {"Succeeded": 2, "Failed": 1, "Error": 0, "Running": 0, "Terminating": 0}
    assert "SECRET" not in json.dumps(ev)
    assert_summary_documented("argocd/deployment_history", s)


def test_an_unread_list_is_null_and_an_empty_one_is_zero():
    ev = fx.build(Client(None))
    assert ev["results"]["applications"] is None and set(ev["summary"].values()) == {None}
    empty = fx.build(Client([]))["summary"]
    assert (empty["total_applications"], empty["deployments_retained"], empty["latest_deployment_at"]) == (0, 0, None)
