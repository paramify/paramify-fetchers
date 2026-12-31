"""argocd_application_sync and the shared Argo CD client, against a fake session: no Argo CD, no network."""

import copy
import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
import requests

ROOT = Path(__file__).resolve().parent.parent
for shared in ("fetchers/argocd/_shared", "fetchers/_lib"):
    sys.path.insert(0, str(ROOT / shared))
spec = importlib.util.spec_from_file_location("argocd_application_sync_under_test", ROOT / "fetchers/argocd/application_sync/fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)
import argocd_client as ac  # noqa: E402

GIT, SERVER = "https://git.example.com/apps.git", "https://kubernetes.default.svc"
COMMIT = "a" * 40


def app(name, sync="Synced", rev="main", policy=None, project="team-a", **over):
    status = {"sync": {"status": sync, "revision": COMMIT}, "health": {"status": "Healthy"}, "reconciledAt": "2026-01-01T00:00:00Z",
              "operationState": {"phase": "Succeeded", "finishedAt": "2026-01-01T00:00:00Z"}, "history": [{"id": 0}]}
    status.update(over.pop("status", {}))
    return {"metadata": {"name": name, "namespace": "argocd"},
            "spec": {"project": project, "destination": {"server": SERVER, "namespace": "x"},
                     "source": {"repoURL": GIT, "path": "web", "targetRevision": rev},
                     **({"syncPolicy": policy} if policy is not None else {}), **over}, "status": status}


AUTO = {"automated": {"prune": True, "selfHeal": True}}


def answers():
    return {
        "/api/v1/account/can-i/applications/get/*/*": {"value": "yes"}, "/api/v1/account/can-i/clusters/get/*": {"value": "yes"},
        "/api/v1/account/can-i/projects/get/*": {"value": "yes"}, "/api/version": {"Version": "v3.6.7"},
        "/api/v1/applications": {"metadata": {}, "items": [
            app("good", rev=COMMIT, policy=AUTO),
            app("manual-drifted", "OutOfSync", policy={}),
            app("switched-off", "OutOfSync", rev="v1", policy={"automated": {"enabled": False, "selfHeal": True}}),
            app("auto-drifted", "OutOfSync", rev="v1", policy={"automated": {}},
                status={"operationState": {"phase": "Failed", "operation": {"sync": {"manifests": ["SECRET-MANIFEST"]}}}},
                ignoreDifferences=[{"kind": "ConfigMap", "jsonPointers": ["/data"]}]),
            app("unknown", "Unknown", project="gone", status={"reconciledAt": None, "history": None, "operationState": None, "health": {},
                "conditions": [{"type": "ComparisonError", "message": "SECRET-MESSAGE"}, {"type": "OrphanedResourceWarning"}]}),
            app("multi", source=None, sources=[{"repoURL": "https://u:SECRET-PASSWORD@git.example.com/apps.git?x=SECRET", "targetRevision": COMMIT},
                                               {"repoURL": "https://charts.example.com", "chart": "web", "targetRevision": "1.2.3",
                                                "helm": {"values": "SECRET-VALUES"}}])]},
        "/api/v1/projects": {"metadata": {}, "items": [{"metadata": {"name": "team-a"}}]},
        "/api/v1/clusters": {"metadata": {}, "items": [{"name": "in-cluster", "server": SERVER, "info": {"applicationsCount": 5}}]},
        f"/api/v1/repositories/{GIT}/refs": {"branches": ["main"], "tags": ["v1"]},
        "/api/v1/settings": {"resourceOverrides": {"*/*": {"ignoreDifferences": "jsonPointers: [/status]\n"},
                                                   "apps/ReplicaSet": {"ignoreDifferences": "jsonPointers: null\n"}}},
    }


class Session:
    """Answers GETs from a path -> body map; an int is a status, an exception is raised, a list is used up in turn."""

    def __init__(self, bodies):
        self.bodies, self.calls = bodies, []

    def get(self, url, **kwargs):
        assert kwargs["allow_redirects"] is False and kwargs["timeout"] and kwargs["verify"]
        path = unquote(urlsplit(url).path)
        self.calls.append(path)
        body = self.bodies.get(path, 404)
        if isinstance(body, list):
            body = body.pop(0) if len(body) > 1 else body[0]
        if isinstance(body, Exception):
            raise body
        response = requests.Response()
        response.status_code = body if isinstance(body, int) else 200
        response._content = b"<html>" if isinstance(body, int) else body if isinstance(body, bytes) else json.dumps(body).encode()
        return response


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(bodies, **env):
        session = Session(bodies)
        settings = {"ARGOCD_BASE_URL": "https://argocd.example.com/", "ARGOCD_TOKEN": "t0ken-value", **env}
        for key in ("ARGOCD_BASE_URL", "ARGOCD_TOKEN", "ARGOCD_CA_BUNDLE", "ARGOCD_MAX_COMPARISON_AGE_MINUTES"):
            monkeypatch.delenv(key, raising=False)
            if settings.get(key):
                monkeypatch.setenv(key, settings[key])
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        monkeypatch.setattr(ac.time, "sleep", lambda s: None)
        monkeypatch.setattr(ac.requests, "Session", lambda: session)
        code = fx.run_fetcher("out.json", lambda: ac.collect_with(fx.build), fx.logger)
        status = tmp_path / "status.json"
        return code, json.loads((tmp_path / "out.json").read_text()), json.loads(status.read_text()) if code else None, session
    return go


def test_drift_policy_and_revisions(run, assert_summary_documented):
    code, ev, _, _ = run(answers())
    s = ev["summary"]
    assert code == 0 and s["total_applications"] == 6
    assert s["applications_by_sync_status"] == {"Synced": 2, "OutOfSync": 3, "Unknown": 1}
    assert (s["out_of_sync_automated_applications"], s["out_of_sync_manual_applications"]) == (1, 2)
    # enabled: false makes the application manual, and its selfHeal does nothing.
    assert (s["automated_sync_applications"], s["self_heal_applications"], s["automation_switched_off_applications"]) == (2, 1, 1)
    assert s["applications_by_revision_reference"] == {"fixed": 4, "moving": 2, "unresolved": 0}
    assert (s["multi_source_applications"], s["last_sync_failed_applications"], s["never_synced_applications"]) == (1, 1, 1)
    assert (s["applications_with_errors"], s["applications_ignoring_differences"], s["instance_ignore_rules"]) == (1, 1, 1)
    assert s["applications_compared_with_local_manifests"] == 1
    assert (s["never_compared_applications"], s["stale_comparison_applications"]) == (1, None)
    assert_summary_documented("argocd/application_sync", s)


def test_no_secret_reaches_the_evidence(run):
    _, ev, _, _ = run(answers())
    assert "SECRET" not in json.dumps(ev) and "t0ken-value" not in json.dumps(ev)


def test_a_maximum_age_counts_old_and_missing_comparisons(run):
    assert run(answers(), ARGOCD_MAX_COMPARISON_AGE_MINUTES="60")[1]["summary"]["stale_comparison_applications"] == 6
    code, ev, status, _ = run(answers(), ARGOCD_MAX_COMPARISON_AGE_MINUTES="-1")
    assert (code, status["code"], ev["summary"]) == (1, "bad_config", None)


@pytest.mark.parametrize("source,kind", [
    ({"targetRevision": "HEAD"}, "branch"), ({}, "branch"), ({"targetRevision": "main"}, "branch"), ({"targetRevision": "refs/tags/v1"}, "tag"),
    ({"targetRevision": "v1.*"}, "version_range"), ({"targetRevision": "abcdef1"}, "commit"), ({"targetRevision": "nothing"}, "unresolved"),
    ({"chart": "c", "targetRevision": "1.2.3-rc.1"}, "chart_version"), ({"chart": "c", "targetRevision": "1.2"}, "version_range"),
    ({"chart": "c", "targetRevision": "*"}, "version_range"), ({"repoURL": "oci://r.example.com/x", "targetRevision": "sha256:ab"}, "digest"),
    ({"repoURL": "https://gone.example.com/x.git", "targetRevision": "v1"}, "unresolved"),
])
def test_reference_type(source, kind):
    client = ac.ArgoClient("https://argocd.example.com", "t", session=Session(answers()))
    assert fx.reference_type({"repoURL": GIT, **source}, client) == kind


def test_a_hydrated_application_follows_its_dry_source_and_its_branch():
    hydrated = {"sourceHydrator": {"drySource": {"repoURL": GIT, "targetRevision": COMMIT, "path": "a"},
                                   "syncSource": {"targetBranch": "env/prod", "path": "b"}}}
    assert [s["targetRevision"] for s in ac.sources_of(hydrated)] == [COMMIT, "env/prod"]


def test_a_limited_account_fails_instead_of_showing_a_short_list(run):
    bodies = answers()
    bodies["/api/v1/account/can-i/applications/get/*/*"] = {"value": "no"}
    code, ev, status, _ = run(bodies)
    assert (code, status["code"]) == (1, "not_authorized") and "applications, get" in status["error"]
    assert ev["results"]["applications"] is None and ev["summary"]["total_applications"] is None
    assert ev["summary"]["applications_by_sync_status"] is None and ev["metadata"]["partial_failure"] is True


def test_applications_hidden_by_a_deny_rule_are_noticed(run):
    bodies = answers()
    bodies["/api/v1/applications"]["items"].pop(0)
    code, ev, status, _ = run(bodies)
    assert (code, status["code"]) == (1, "not_authorized") and "in-cluster has 5, the list shows 4" in status["error"]
    assert ev["summary"]["total_applications"] is None


def test_an_application_deleted_during_the_run_is_counted_again(run):
    bodies = answers()
    stale = copy.deepcopy(bodies["/api/v1/clusters"])
    stale["items"][0]["info"]["applicationsCount"] = 6
    bodies["/api/v1/clusters"] = [stale, bodies["/api/v1/clusters"]]
    code, ev, _, _ = run(bodies)
    assert code == 0 and ev["metadata"]["applications_counted_by_controller"] == 5


@pytest.mark.parametrize("answer,code", [(401, "auth_failed"), (302, "partial_failure"), (b"<html>", "partial_failure"),
                                         ({"error": "x"}, "partial_failure"), (503, "partial_failure"),
                                         (requests.ConnectionError("refused"), "target_unreachable")])
def test_an_unreadable_list_is_null_not_zero(run, answer, code):
    exit_code, ev, status, session = run({**answers(), "/api/v1/applications": answer})
    assert (exit_code, status["code"]) == (1, code)
    assert all(v is None for k, v in ev["summary"].items() if k not in ("instance_ignore_rules",))
    if code in ("auth_failed", "target_unreachable"):
        assert session.calls[-1] == "/api/v1/applications"  # nothing is sent after a refused token or a dead server


def test_no_applications_is_a_real_zero(run):
    bodies = {**answers(), "/api/v1/applications": {"metadata": {}, "items": None}}
    bodies["/api/v1/clusters"]["items"][0]["info"]["applicationsCount"] = 0
    code, ev, _, _ = run(bodies)
    assert code == 0 and ev["summary"]["total_applications"] == 0 and ev["results"]["applications"] == []


def test_refused_branch_names_make_the_revision_counts_null(run):
    code, ev, status, _ = run({**answers(), f"/api/v1/repositories/{GIT}/refs": 403})
    assert (code, status["code"]) == (1, "not_authorized") and "repositories, get" in status["error"]
    assert ev["summary"]["applications_by_revision_reference"] is None and ev["summary"]["total_applications"] == 6


@pytest.mark.parametrize("env", [{"ARGOCD_BASE_URL": None}, {"ARGOCD_TOKEN": None}, {"ARGOCD_BASE_URL": "https://u:hidden@argocd.example.com"},
                                 {"ARGOCD_BASE_URL": "argocd.example.com"}, {"ARGOCD_CA_BUNDLE": "/no/such/file"}])
def test_a_bad_setting_is_bad_config_and_never_quoted(run, env):
    code, ev, status, session = run(answers(), **env)
    assert (code, status["code"], ev["summary"], session.calls) == (1, "bad_config", None, [])
    assert "hidden" not in json.dumps(ev)


def test_a_netrc_entry_cannot_replace_the_token(monkeypatch, tmp_path):
    (tmp_path / "netrc").write_text("machine argocd.example.com login a password b\n")
    monkeypatch.setenv("NETRC", str(tmp_path / "netrc"))
    client = ac.ArgoClient("https://argocd.example.com", "t0ken-value")
    prepared = client.session.prepare_request(requests.Request("GET", "https://argocd.example.com/api/version"))
    assert prepared.headers["Authorization"] == "Bearer t0ken-value"
