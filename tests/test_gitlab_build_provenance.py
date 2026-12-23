"""gitlab_build_provenance records pipelines, jobs, deployments, pushed images and packages, and attestations.

FakeGitLab stands in for requests.get. It serves each project path from a dict, and pages every list by per_page and
page with an X-Next-Page header, as GitLab does.
"""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "build_provenance" / "fetcher.py"
TOKEN = "glpat-do-not-keep"
PREFIX = "/api/v4/projects/group/example-project"
SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST_HEX = "a" * 64
OLD_DIGEST_HEX = "b" * 64


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_build_provenance_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bp = _module()


def ago(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class FakeGitLab:
    """routes: path under the project -> body (a list is paged), or (status, body). Unknown paths answer 404."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, headers=None, params=None, timeout=None):
        assert headers == {"PRIVATE-TOKEN": TOKEN}
        path = unquote(urlparse(url).path)
        assert path.startswith(PREFIX), path
        path = path[len(PREFIX):]
        self.calls.append((path, dict(params or {})))
        answer = self.routes.get(path, (404, {"message": "404 Not Found"}))
        if callable(answer):
            answer = answer(params or {})
        status, body = answer if isinstance(answer, tuple) else (200, answer)
        headers = {}
        if status == 200 and isinstance(body, list) and params and "page" in params:
            page, per_page = int(params["page"]), int(params["per_page"])
            more = page * per_page < len(body)
            headers["X-Next-Page"] = str(page + 1) if more else ""
            body = body[(page - 1) * per_page: page * per_page]
        response = requests.Response()
        response.status_code, response._content_consumed = status, True
        response._content = json.dumps(body).encode()
        response.headers.update(headers)
        return response

    def count(self, path):
        return sum(1 for p, _ in self.calls if p == path)


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(routes, env=None):
        fake = FakeGitLab(routes)
        for name in ("GITLAB_PROVENANCE_DAYS_BACK", "GITLAB_PROVENANCE_MAX_PIPELINES",
                     "GITLAB_PROVENANCE_MAX_DEPLOYMENTS", "GITLAB_PROVENANCE_MAX_TAG_DETAILS",
                     "GITLAB_PROVENANCE_COLLECT_APPROVALS", "GITLAB_PROVENANCE_COLLECT_ATTESTATIONS"):
            monkeypatch.delenv(name, raising=False)
        for name, value in {
            "GITLAB_URL": "https://gitlab.example.com", "GITLAB_API_TOKEN": TOKEN,
            "GITLAB_PROJECT_ID": "group/example-project", "EVIDENCE_DIR": str(tmp_path),
            "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **(env or {}),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(bp, "load_dotenv", lambda: None)
        monkeypatch.setattr(bp.requests, "get", fake.get)
        code = bp.main()
        found = list(tmp_path.glob("*.json"))
        return code, json.loads(found[0].read_text()) if found else None, fake
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


PROJECT = {"id": 7, "builds_access_level": "enabled", "container_registry_access_level": "enabled",
           "packages_enabled": True}


def pipeline(pid, status="success", source="push", sha=SHA):
    return {"id": pid, "iid": pid, "ref": "main", "sha": sha, "source": source, "status": status,
            "created_at": ago(2), "updated_at": ago(2), "web_url": f"https://gitlab.example.com/p/{pid}"}


def job(jid, name, stage="test", status="success", artifacts=(), allow_failure=False):
    return {"id": jid, "name": name, "stage": stage, "status": status, "allow_failure": allow_failure,
            "started_at": ago(2), "finished_at": ago(2), "user": {"username": "example-user"},
            "artifacts": [{"file_type": t, "filename": f"{t}.json"} for t in artifacts]}


def full_routes():
    return {
        "": PROJECT,
        "/pipelines": [pipeline(11), pipeline(10, status="failed", source="merge_request_event", sha="f" * 40)],
        "/pipelines/11": {**pipeline(11), "user": {"username": "example-user"}, "tag": False,
                          "started_at": ago(2), "finished_at": ago(2), "duration": 120},
        "/pipelines/10": {**pipeline(10), "user": {"username": "example-bot"}, "tag": False,
                          "started_at": ago(3), "finished_at": None, "duration": None},
        "/pipelines/11/jobs": [
            job(101, "build-image", stage="build", artifacts=("archive", "metadata", "trace", "cyclonedx")),
            job(102, "semgrep-sast", artifacts=("sast",)),
            job(103, "gemnasium-dependency_scanning", status="failed", allow_failure=True),
            job(104, "deploy-production", stage="deploy"),
            job(105, "forecast"),
        ],
        "/pipelines/10/jobs": [job(201, "secret-detection", artifacts=("secret_detection",))],
        "/deployments": [
            {"id": 31, "iid": 3, "ref": "main", "sha": SHA, "status": "success", "created_at": ago(2),
             "updated_at": ago(2), "user": {"username": "example-user"}, "environment": {"name": "production"},
             "deployable": {"id": 104, "name": "deploy-production", "status": "success", "finished_at": ago(2),
                            "pipeline": {"id": 11}}},
            {"id": 32, "iid": 4, "ref": "main", "sha": SHA, "status": "failed", "created_at": ago(1),
             "updated_at": ago(1), "user": {"username": "example-user"}, "environment": {"name": "staging"},
             "deployable": None},
        ],
        "/deployments/31": {"id": 31, "approval_summary": {"rules": [{
            "user_id": None, "group_id": 5, "access_level": None, "access_level_description": "example-approvers",
            "required_approvals": 1, "deployment_approvals": [
                {"user": {"username": "example-approver"}, "status": "approved", "created_at": ago(2),
                 "comment": "looks fine"}]}]}},
        "/deployments/32": {"id": 32},
        "/registry/repositories": [{"id": 3, "name": "app", "path": "group/example-project/app",
                                    "location": "registry.example.com/group/example-project/app",
                                    "created_at": ago(100)}],
        "/registry/repositories/3/tags": [
            {"name": SHA[:8]}, {"name": "v0.9.0"}, {"name": f"sha256-{DIGEST_HEX}.att"},
            {"name": f"sha256-{DIGEST_HEX}.sig"}],
        f"/registry/repositories/3/tags/{SHA[:8]}": {"name": SHA[:8], "digest": f"sha256:{DIGEST_HEX}",
                                                     "created_at": ago(2), "total_size": 1000},
        "/registry/repositories/3/tags/v0.9.0": {"name": "v0.9.0", "digest": f"sha256:{OLD_DIGEST_HEX}",
                                                 "created_at": ago(90), "total_size": 900},
        "/packages": [
            {"id": 41, "name": "example-lib", "version": "1.2.0", "package_type": "generic", "status": "default",
             "created_at": ago(2), "pipeline": {"id": 11, "sha": SHA, "ref": "main", "status": "success",
                                                "user": {"name": "Example", "username": "example-user"}},
             "pipelines": []},
            {"id": 40, "name": "example-lib", "version": "1.1.0", "package_type": "generic", "status": "default",
             "created_at": ago(5)},
            {"id": 39, "name": "example-lib", "version": "1.0.0", "package_type": "generic", "status": "default",
             "created_at": ago(60)},
        ],
        "/attestations/signing_certificates": [],
        f"/attestations/{DIGEST_HEX}": [{"id": 1, "iid": 1, "build_id": 101, "status": "success",
                                         "predicate_type": "https://slsa.dev/provenance/v1",
                                         "subject_digest": DIGEST_HEX}],
    }


def test_records_provenance(run, assert_summary_documented, tmp_path):
    code, evidence, fake = run(full_routes())
    assert code == 0, evidence["metadata"]["api_failures"]
    assert evidence["metadata"]["partial_failure"] is False
    assert TOKEN not in json.dumps(evidence) and "looks fine" not in json.dumps(evidence)

    p11 = evidence["pipelines"][0]
    assert (p11["id"], p11["user"], p11["duration"], p11["jobs_status"]) == (11, "example-user", 120, "read")
    jobs = {j["name"]: j for j in p11["jobs"]}
    assert jobs["build-image"]["artifact_types"] == ["cyclonedx"] and not jobs["build-image"]["is_security_scan"]
    assert jobs["semgrep-sast"]["scan_report_types"] == ["sast"]
    assert jobs["semgrep-sast"]["scan_matched_by"] == ["artifact_report", "job_name"]
    dep = jobs["gemnasium-dependency_scanning"]
    assert (dep["scan_matched_by"], dep["allow_failure"], dep["status"]) == (["job_name"], True, "failed")
    assert not jobs["forecast"]["is_security_scan"]
    assert ("/pipelines/11/jobs", {"include_retried": "false", "per_page": 100, "page": 1}) in fake.calls

    d31, d32 = evidence["deployments"]
    assert (d31["environment"], d31["job_id"], d31["pipeline_id"], d31["approvals_status"]) == \
        ("production", 104, 11, "read")
    assert d31["approval_rules"][0]["approvals"] == [
        {"user": "example-approver", "status": "approved", "created_at": d31["approval_rules"][0]["approvals"][0]
         ["created_at"]}]
    assert (d32["job_id"], d32["approvals_status"], d32["approval_rules"]) == (None, "not_returned", None)
    (deploy_call,) = [p for path, p in fake.calls if path == "/deployments"]
    assert deploy_call["order_by"] == "updated_at" and "updated_after" in deploy_call

    (repo,) = evidence["container_registry"]["repositories"]
    assert (repo["tags_listed"], repo["tags_before_window"], repo["cosign_tags"]) == (2, 1, 2)
    (tag,) = repo["tags"]
    assert tag["pipeline_ids_by_tag_name"] == [11] and tag["cosign"] == ["att", "sig"]
    assert tag["gitlab_attestations"] == {"status": "read", "count": 1,
                                          "predicate_types": ["https://slsa.dev/provenance/v1"],
                                          "job_ids": [101], "pipeline_ids": [11]}
    assert fake.count(f"/registry/repositories/3/tags/sha256-{DIGEST_HEX}.att") == 0

    # Newest first: the list stops at the first package created before the window.
    assert [p["version"] for p in evidence["packages"]["items"]] == ["1.2.0", "1.1.0"]
    assert evidence["packages"]["items"][0]["pipelines"] == [
        {"id": 11, "sha": SHA, "ref": "main", "status": "success", "user": "example-user"}]
    assert evidence["packages"]["items"][1]["pipelines"] == []
    assert evidence["attestations_available"] is True

    summary = evidence["summary"]
    assert summary == {
        "pipelines_total": 2, "pipelines_truncated": False,
        "pipelines_by_status": {"failed": 1, "success": 1},
        "pipelines_by_source": {"merge_request_event": 1, "push": 1},
        "pipelines_jobs_not_read": 0, "jobs_total": 6, "scan_jobs_total": 3,
        "scan_jobs_by_status": {"failed": 1, "success": 2},
        "scan_jobs_by_report_type": {"dependency_scanning": 1, "sast": 1, "secret_detection": 1},
        "pipelines_with_scan_jobs": 2,
        "deployments_total": 2, "deployments_truncated": False,
        "deployments_by_environment": {"production": {"success": 1}, "staging": {"failed": 1}},
        "deployments_without_job": 1,
        "deployment_approvals_status": {"read": 1, "not_returned": 1, "failed": 0, "not_collected": 0},
        "container_registry_status": "read", "container_repositories": 1, "container_tags_in_window": 1,
        "container_tags_not_read": 0, "container_tags_date_unknown": 0, "container_tags_with_pipeline_by_name": 1,
        "container_tags_with_cosign_attestation": 1, "container_tags_with_cosign_signature": 1,
        "container_tags_with_gitlab_attestation": 1,
        "package_registry_status": "read", "packages_in_window": 2, "packages_with_pipeline": 1,
        "attestations_api_status": "read",
    }
    assert_summary_documented("gitlab/build_provenance", summary)


def test_none_found_and_features_off(run):
    routes = {
        "": {**PROJECT, "container_registry_access_level": "disabled", "packages_enabled": False},
        "/pipelines": [], "/deployments": [],
    }
    code, evidence, fake = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    assert evidence["pipelines"] == [] and evidence["deployments"] == []
    assert evidence["container_registry"] == {"status": "disabled", "repositories": []}
    assert evidence["packages"] == {"status": "disabled", "items": []}
    # The signing certificates call answers 404 and no digest is in the window: GitLab 18.5 to 19.5 has the
    # attestations list without this call, so the fetcher cannot tell if the API is there.
    assert evidence["attestations_available"] is None
    assert evidence["attestations"]["status"] == "not_confirmed"
    assert fake.count("/registry/repositories") == 0 and fake.count("/packages") == 0
    summary = evidence["summary"]
    assert summary["pipelines_total"] == 0 and summary["scan_jobs_total"] == 0
    assert summary["container_tags_in_window"] == 0 and summary["packages_in_window"] == 0
    assert summary["container_tags_with_gitlab_attestation"] is None


def test_denied_registry_is_recorded_and_fails_the_run(run, tmp_path):
    routes = full_routes()
    routes["/registry/repositories"] = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(routes)
    assert code == 1
    assert evidence["container_registry"] == {"status": "failed", "repositories": None}
    assert evidence["summary"]["container_repositories"] is None
    assert evidence["summary"]["container_tags_in_window"] is None
    # The rest is still written.
    assert evidence["summary"]["pipelines_total"] == 2 and evidence["summary"]["packages_in_window"] == 2
    assert evidence["metadata"]["partial_failure"] is True
    (failure,) = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "list container repositories" and failure["type"] == "PermissionDenied"
    assert status_file(tmp_path)["code"] == "not_authorized"


def test_failed_job_list_nulls_the_job_counts(run, tmp_path):
    routes = full_routes()
    routes["/pipelines/10/jobs"] = (500, {"message": "boom"})
    code, evidence, _ = run(routes)
    assert code == 1
    p10 = evidence["pipelines"][1]
    assert (p10["jobs"], p10["jobs_status"]) == (None, "failed")
    summary = evidence["summary"]
    assert summary["pipelines_jobs_not_read"] == 1
    assert summary["jobs_total"] is None and summary["scan_jobs_total"] is None
    assert summary["scan_jobs_by_status"] is None
    assert status_file(tmp_path)["code"] == "partial_failure"


def test_unauthorized_token(run, tmp_path):
    routes = {path: (401, {"message": "401 Unauthorized"}) for path in
              ("", "/pipelines", "/deployments", "/registry/repositories", "/packages",
               "/attestations/signing_certificates")}
    code, evidence, _ = run(routes)
    assert code == 1
    assert evidence["pipelines"] is None and evidence["deployments"] is None
    assert evidence["project_features"] is None and evidence["attestations_available"] is None
    assert evidence["packages"]["items"] is None
    assert status_file(tmp_path)["code"] == "auth_failed"


def test_reads_every_page_and_marks_truncation(run):
    many = [pipeline(1000 - i) for i in range(130)]
    routes = {"": PROJECT, "/pipelines": by_source(many, []), "/deployments": [], "/registry/repositories": [],
              "/packages": []}
    for p in many:
        routes[f"/pipelines/{p['id']}"] = {**p, "user": {"username": "example-user"}}
        routes[f"/pipelines/{p['id']}/jobs"] = []
    routes["/pipelines/1000/jobs"] = [job(i, f"job-{i}") for i in range(150)]

    code, evidence, fake = run(routes, env={"GITLAB_PROVENANCE_MAX_PIPELINES": "200"})
    assert code == 0
    assert evidence["summary"]["pipelines_total"] == 130 and evidence["summary"]["pipelines_truncated"] is False
    assert evidence["summary"]["jobs_total"] == 150
    assert fake.count("/pipelines") == 3 and fake.count("/pipelines/1000/jobs") == 2

    code, evidence, fake = run(routes, env={"GITLAB_PROVENANCE_MAX_PIPELINES": "110"})
    assert code == 0
    assert evidence["summary"]["pipelines_total"] == 110 and evidence["summary"]["pipelines_truncated"] is True
    assert [p["id"] for p in evidence["pipelines"]][:2] == [1000, 999]


def test_tag_detail_limit_is_counted(run):
    routes = full_routes()
    code, evidence, fake = run(routes, env={"GITLAB_PROVENANCE_MAX_TAG_DETAILS": "1",
                                            "GITLAB_PROVENANCE_COLLECT_APPROVALS": "false",
                                            "GITLAB_PROVENANCE_COLLECT_ATTESTATIONS": "false"})
    assert code == 0
    (repo,) = evidence["container_registry"]["repositories"]
    assert (repo["tags_listed"], repo["tags_not_read"], len(repo["tags"])) == (2, 1, 1)
    assert evidence["summary"]["container_tags_not_read"] == 1
    assert evidence["summary"]["container_tags_in_window"] is None
    assert evidence["summary"]["deployment_approvals_status"]["not_collected"] == 2
    assert evidence["attestations_available"] is None
    assert fake.count("/deployments/31") == 0 and fake.count("/attestations/signing_certificates") == 0


def test_bad_config(run, tmp_path):
    code, evidence, _ = run({}, env={"GITLAB_PROVENANCE_DAYS_BACK": "zero"})
    assert code == 1 and evidence is None
    assert status_file(tmp_path)["code"] == "bad_config"


def by_source(parents, children):
    """A /pipelines route: GitLab leaves child pipelines out unless source=parent_pipeline is sent."""
    return lambda params: children if params.get("source") == "parent_pipeline" else parents


def test_child_pipelines_are_read(run):
    routes = full_routes()
    child = pipeline(12, source="parent_pipeline")
    routes["/pipelines"] = by_source([pipeline(11), pipeline(10, status="failed", sha="f" * 40)], [child])
    routes["/pipelines/12"] = {**child, "user": {"username": "example-user"}}
    routes["/pipelines/12/jobs"] = [job(301, "container_scanning", artifacts=("container_scanning",))]
    routes["/pipelines/11/jobs"] = [job(101, "build-image", stage="build")]
    routes["/pipelines/10/jobs"] = []
    code, evidence, fake = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    assert [p["id"] for p in evidence["pipelines"]] == [12, 11, 10]
    summary = evidence["summary"]
    assert summary["pipelines_by_source"] == {"parent_pipeline": 1, "push": 2}
    assert summary["scan_jobs_total"] == 1 and summary["pipelines_with_scan_jobs"] == 1
    sources = [p.get("source") for path, p in fake.calls if path == "/pipelines"]
    assert sources == [None, "parent_pipeline"]

    # Both lists share max_pipelines, newest first.
    code, evidence, _ = run(routes, env={"GITLAB_PROVENANCE_MAX_PIPELINES": "2"})
    assert code == 0
    assert [p["id"] for p in evidence["pipelines"]] == [12, 11]
    assert evidence["summary"]["pipelines_truncated"] is True


def test_failed_child_pipeline_list_nulls_the_pipelines(run):
    routes = full_routes()
    parents = routes["/pipelines"]
    routes["/pipelines"] = lambda params: (500, {"message": "boom"}) \
        if params.get("source") == "parent_pipeline" else parents
    code, evidence, _ = run(routes)
    assert code == 1
    assert evidence["pipelines"] is None
    assert evidence["summary"]["pipelines_total"] is None and evidence["summary"]["scan_jobs_total"] is None
    assert evidence["summary"]["pipelines_truncated"] is None


def test_unread_tags_null_the_tag_counts(run):
    """The tag list is in name order, so a tag past max_tag_details can be in the window."""
    routes = full_routes()
    names = [f"a-old-{i:03d}" for i in range(3)] + ["z-new"]
    routes["/registry/repositories/3/tags"] = [{"name": n} for n in names]
    for n in names[:3]:
        routes[f"/registry/repositories/3/tags/{n}"] = {"name": n, "digest": f"sha256:{OLD_DIGEST_HEX}",
                                                         "created_at": ago(90)}
    routes["/registry/repositories/3/tags/z-new"] = {"name": "z-new", "digest": f"sha256:{DIGEST_HEX}",
                                                      "created_at": ago(1)}
    code, evidence, _ = run(routes, env={"GITLAB_PROVENANCE_MAX_TAG_DETAILS": "3"})
    assert code == 0
    summary = evidence["summary"]
    assert summary["container_tags_not_read"] == 1
    for key in ("container_tags_in_window", "container_tags_with_pipeline_by_name",
                "container_tags_with_cosign_attestation", "container_tags_with_cosign_signature",
                "container_tags_with_gitlab_attestation", "container_tags_date_unknown"):
        assert summary[key] is None, key

    code, evidence, _ = run(routes, env={"GITLAB_PROVENANCE_MAX_TAG_DETAILS": "4"})
    assert evidence["summary"]["container_tags_in_window"] == 1


def test_tag_without_a_date_is_counted_apart(run):
    """A multi-arch image index has no config, so GitLab gives its tag no created_at."""
    routes = full_routes()
    routes["/registry/repositories/3/tags"].append({"name": "multiarch"})
    routes["/registry/repositories/3/tags/multiarch"] = {"name": "multiarch", "digest": "sha256:" + "c" * 64,
                                                         "created_at": None}
    code, evidence, fake = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    (repo,) = evidence["container_registry"]["repositories"]
    assert [t["name"] for t in repo["tags"]] == [SHA[:8]]
    assert repo["tags_date_unknown"] == 1
    summary = evidence["summary"]
    assert summary["container_tags_in_window"] == 1 and summary["container_tags_date_unknown"] == 1
    assert fake.count("/attestations/" + "c" * 64) == 0


def test_failed_attestation_lookup_nulls_the_count(run, tmp_path):
    routes = full_routes()
    routes[f"/attestations/{DIGEST_HEX}"] = (500, {"message": "boom"})
    code, evidence, _ = run(routes)
    assert code == 1
    (tag,) = evidence["container_registry"]["repositories"][0]["tags"]
    assert tag["gitlab_attestations"]["status"] == "failed"
    assert evidence["summary"]["container_tags_with_gitlab_attestation"] is None


def test_attestations_found_when_certificates_call_is_missing(run):
    """GitLab 18.5 to 19.5 has the attestations list but not the signing certificates call (19.6)."""
    routes = full_routes()
    del routes["/attestations/signing_certificates"]
    code, evidence, _ = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    assert evidence["attestations_available"] is True
    assert evidence["attestations"]["status"] == "read"
    assert evidence["summary"]["container_tags_with_gitlab_attestation"] == 1


def test_every_attestation_call_missing_is_unknown(run):
    routes = full_routes()
    del routes["/attestations/signing_certificates"]
    del routes[f"/attestations/{DIGEST_HEX}"]
    code, evidence, _ = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    assert evidence["attestations_available"] is None
    assert evidence["attestations"]["status"] == "not_confirmed"
    (tag,) = evidence["container_registry"]["repositories"][0]["tags"]
    assert tag["gitlab_attestations"]["status"] == "not_found" and tag["gitlab_attestations"]["count"] is None
    assert evidence["summary"]["container_tags_with_gitlab_attestation"] is None


def test_attestations_read_every_page_once_per_digest(run):
    routes = full_routes()
    routes["/registry/repositories/3/tags"].append({"name": "latest"})
    routes["/registry/repositories/3/tags/latest"] = {"name": "latest", "digest": f"sha256:{DIGEST_HEX}",
                                                      "created_at": ago(2)}
    routes[f"/attestations/{DIGEST_HEX}"] = [
        {"id": i, "build_id": 101, "predicate_type": "https://slsa.dev/provenance/v1"} for i in range(130)]
    code, evidence, fake = run(routes)
    assert code == 0, evidence["metadata"]["api_failures"]
    tags = evidence["container_registry"]["repositories"][0]["tags"]
    assert [t["gitlab_attestations"]["count"] for t in tags] == [130, 130]
    assert fake.count(f"/attestations/{DIGEST_HEX}") == 2  # two pages, one digest
    assert evidence["attestations"]["digests_checked"] == 1
    assert evidence["summary"]["container_tags_with_gitlab_attestation"] == 2


def test_truncated_flags_are_null_when_the_list_failed(run):
    routes = full_routes()
    routes["/pipelines"] = (500, {"message": "boom"})
    routes["/deployments"] = (500, {"message": "boom"})
    code, evidence, _ = run(routes)
    assert code == 1
    assert evidence["summary"]["pipelines_truncated"] is None
    assert evidence["summary"]["deployments_truncated"] is None
