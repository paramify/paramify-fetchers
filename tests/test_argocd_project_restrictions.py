"""argocd_project_restrictions against a fake session: no Argo CD, no network."""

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
spec = importlib.util.spec_from_file_location("argocd_project_restrictions_under_test", ROOT / "fetchers/argocd/project_restrictions/fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)
import argocd_client as ac  # noqa: E402

GIT, SERVER = "https://git.example.com/apps.git", "https://kubernetes.default.svc"
# What the controller reports for a cluster, without the count.
COUNTED = {"connectionState": {"status": "Successful", "attemptedAt": "2026-01-01T00:00:00Z"}, "cacheInfo": {"lastCacheSyncTime": "2026-01-01T00:00:00Z"}}
EVERYTHING = {"group": "*", "kind": "*"}


def project(name, **spec):
    return {"metadata": {"name": name}, "spec": spec, "status": {}}


def answers():
    strict = project("strict", sourceRepos=["https://u:SECRET@git.example.com/apps.git"], destinations=[{"server": SERVER, "namespace": "a"}],
                     namespaceResourceWhitelist=[{"group": "", "kind": "ConfigMap"}], orphanedResources={},
                     syncWindows=[{"kind": "deny", "schedule": "0 0 * * *", "duration": "1h", "applications": ["*"]}],
                     signatureKeys=[{"keyID": "ABCD"}], roles=[{"name": "ci", "policies": ["p, proj:strict:ci, applications, sync, strict/*, allow"]}])
    strict["status"] = {"jwtTokensByRole": {"ci": {"items": [{"iat": 1700000000, "exp": 1800000000, "id": "x"}, {"iat": 1700000000, "id": "y"}]}}}
    default = project("default", sourceRepos=["*"], destinations=[{"server": "*", "namespace": "*"}], clusterResourceWhitelist=[EVERYTHING])
    child = project("child", sourceRepos=[GIT], destinations=[{"name": "in-cluster", "namespace": "*"}])
    baseline = project("baseline", clusterResourceWhitelist=[EVERYTHING])
    out = {f"/api/v1/projects/{n}/globalprojects": {} for n in ("strict", "default", "baseline")}
    return {
        **out, "/api/v1/projects/child/globalprojects": {"items": [baseline]}, "/api/version": {"Version": "v3.6.7"},
        "/api/v1/account/can-i/applications/get/*/*": {"value": "yes"}, "/api/v1/account/can-i/clusters/get/*": {"value": "yes"},
        "/api/v1/account/can-i/projects/get/*": {"value": "yes"},
        "/api/v1/projects": {"metadata": {}, "items": [strict, default, child, baseline]},
        "/api/v1/applications": {"metadata": {}, "items": [
            {"metadata": {"name": n}, "spec": {"project": p, "destination": {"server": SERVER}}} for n, p in
            (("a", "strict"), ("b", "default"), ("c", ""), ("d", "gone"))]},
        "/api/v1/clusters": {"metadata": {}, "items": [{"name": "in-cluster", "server": SERVER, "info": {**COUNTED, "applicationsCount": 3}}]},
    }


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(bodies):
        def get(url, **_):
            body = bodies.get(unquote(urlsplit(url).path), 404)
            response = requests.Response()
            response.status_code = body if isinstance(body, int) else 200
            response._content = json.dumps(body).encode()
            return response
        monkeypatch.setenv("ARGOCD_BASE_URL", "https://argocd.example.com")
        monkeypatch.setenv("ARGOCD_TOKEN", "t")
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        monkeypatch.setattr(ac.time, "sleep", lambda s: None)
        monkeypatch.setattr(ac.requests.Session, "get", lambda self, url, **k: get(url, **k))
        code = fx.run_fetcher("out.json", lambda: ac.collect_with(fx.build), fx.logger)
        return code, json.loads((tmp_path / "out.json").read_text()), json.loads((tmp_path / "status.json").read_text()) if code else None
    return go


def test_strict_open_and_inherited(run, assert_summary_documented):
    code, ev, _ = run(answers())
    s, by = ev["summary"], {p["name"]: p for p in ev["results"]["projects"]}
    assert code == 0 and (s["total_projects"], s["unrestricted_projects"]) == (4, 1)
    # An application without a project name is in default.
    assert (s["applications_in_default_project"], s["applications_in_unrestricted_projects"], s["applications_with_missing_project"]) == (2, 2, 1)
    assert by["child"]["allows_any_cluster_resource"] is True and by["child"]["inherits_from"] == ["baseline"]
    # A named cluster with any namespace is not any destination.
    assert by["child"]["allows_any_destination"] is False and by["strict"]["limits_namespace_resources"] is True
    # orphanedResources: {} turns the monitoring on.
    assert (s["projects_monitoring_orphaned_resources"], s["projects_checking_signatures_for_every_repository"], s["projects_with_sync_windows"]) == (1, 1, 1)
    assert (s["project_roles"], s["project_role_tokens"], s["project_role_tokens_without_expiry"]) == (1, 2, 1)
    assert "SECRET" not in json.dumps(ev)
    assert_summary_documented("argocd/project_restrictions", s)


def record(**spec):
    return fx.project_record(project("p", **spec), [])


@pytest.mark.parametrize("repos,server,unrestricted", [
    (["https://**"], "https://*", True), (["*"], "**", True), (["https://*/**"], "http*", True), (["git@*:**"], "*", True),
    (["*", "!https://bad.example.com/**"], "*", True), (["!https://bad.example.com/**"], "*", True), (["https://**.git"], "*", True),
    (["https://*"], "*", False), (["https://git.example.com/**"], "*", False), (["*", "!**"], "*", False),
    (["*"], "https://10.*", False), (["*"], "!*", False)])
def test_a_pattern_for_a_whole_scheme_is_any(repos, server, unrestricted):
    assert record(sourceRepos=repos, destinations=[{"server": server, "namespace": "*"}])["unrestricted"] is unrestricted


def test_a_denied_namespace_still_leaves_any_destination():
    everywhere = {"server": "*", "namespace": "*"}
    assert record(destinations=[everywhere, {"server": "*", "namespace": "!kube-system"}])["allows_any_destination"] is True
    assert record(destinations=[everywhere, {"server": "*", "namespace": "!*"}])["allows_any_destination"] is False


def test_an_allow_list_of_every_kind_limits_nothing():
    assert record(namespaceResourceWhitelist=[EVERYTHING])["limits_namespace_resources"] is False
    assert record(namespaceResourceWhitelist=[EVERYTHING], namespaceResourceBlacklist=[{"kind": "Secret"}])["limits_namespace_resources"] is True


def policy(mode, *repos):
    return {"repos": [{"url": r} for r in repos], "gpg": {"mode": mode, "keys": ["ABCD"]}}


@pytest.mark.parametrize("repos,policies,keys,checked", [
    ([GIT], None, True, True), ([GIT], [policy("strict", "*")], False, True), (["*"], [policy("head", "*")], False, True),
    # sourceIntegrity.git replaces signatureKeys.
    ([GIT], [policy("none", "*")], True, False), ([GIT], [], True, False), ([GIT], [policy("strict", "https://other.example.com/*")], True, False),
    # Two policies for one repository, and a repository that a policy leaves out.
    ([GIT], [policy("strict", "*"), policy("none", GIT)], False, False), (["*"], [policy("strict", "*", "!" + GIT)], False, False),
    (["https://git.example.com/*"], [policy("strict", "https://git.example.com/pay*")], False, False), ([], [policy("strict", "*")], False, False)])
def test_signatures_follow_the_policy_in_force(repos, policies, keys, checked):
    spec = {"sourceRepos": repos, **({"signatureKeys": [{"keyID": "ABCD"}]} if keys else {}),
            **({"sourceIntegrity": {"git": {"policies": policies}}} if policies is not None else {})}
    assert record(**spec)["checks_signatures_for_every_repository"] is checked


def test_hidden_applications_null_only_the_application_figures(run):
    code, ev, status = run({**answers(), "/api/v1/account/can-i/applications/get/*/*": {"value": "no"}})
    s = ev["summary"]
    assert (code, status["code"]) == (1, "not_authorized") and s["total_projects"] == 4
    assert all(s[k] is None for k in fx.APPLICATION_FIELDS) and ev["results"]["projects"][0]["applications"] is None


@pytest.mark.parametrize("path,answer", [("/api/v1/account/can-i/projects/get/*", {"value": "no"}), ("/api/v1/projects", 403),
                                         ("/api/v1/projects/gone", 403), ("/api/v1/projects/child/globalprojects", 500)])
def test_an_incomplete_project_list_is_null(run, path, answer):
    code, ev, _ = run({**answers(), path: answer})
    assert code == 1 and ev["results"]["projects"] is None and set(ev["summary"].values()) == {None}
