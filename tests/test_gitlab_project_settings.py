"""gitlab_project_settings records a project's change controls, tells a tier without a feature from a token without
the role, and never keeps a CI/CD variable value.

FakeGitLab stands in for requests.get. Its answers copy the shapes in GitLab's API docs: GET /projects/:id has
approvals_before_merge and allow_pipeline_trigger_approve_deployment only when the tier has the licensed feature, and
a Free tier's protected branch has no user_id, group_id or unprotect_access_levels.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "project_settings" / "fetcher.py"
BASE = "https://gitlab.example.com"
PROJECT = "group/example-project"
SECRET = "s3cr3t-value-that-must-never-be-kept"
OTHER_SECRET = "another-secret-in-a-file-variable"


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_project_settings_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ps = _module()


class FakeGitLab:
    """routes: path after /api/v4/projects/ -> a list (paged), a dict, or (status, body[, headers]), or a list of
    those wrapped in Sequence. An unknown path answers 404, as GitLab does."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def get(self, url, headers=None, params=None, timeout=None):
        assert headers == {"PRIVATE-TOKEN": "fake"}
        path = unquote(urlparse(url).path).split("/api/v4/projects/", 1)[1]
        page, per_page = int((params or {}).get("page", 1)), int((params or {}).get("per_page", 20))
        self.calls.append((path, page))
        route = self.routes.get(path, (404, {"message": "404 Not Found"}))
        if isinstance(route, Exception):
            raise route
        if isinstance(route, Sequence):
            route = route.next()
        status, body, extra = (*route, {})[:3] if isinstance(route, tuple) else (200, route, {})
        if isinstance(body, list) and status == 200:
            more = page * per_page < len(body)
            extra = {"X-Next-Page": str(page + 1) if more else "", **extra}
            body = body[(page - 1) * per_page: page * per_page]
        response = requests.Response()
        response.status_code = status
        response._content = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        response.headers.update(extra)
        return response

    def count(self, suffix):
        return sum(1 for path, _ in self.calls if path.endswith(suffix))


class Sequence:
    """One answer per call; the last repeats."""

    def __init__(self, *answers):
        self.answers = list(answers)

    def next(self):
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def project(premium=True, access_level=40, group_level=None, builds="enabled", repository="enabled"):
    body = {
        "id": 1, "path_with_namespace": PROJECT, "default_branch": "main", "visibility": "private",
        "only_allow_merge_if_pipeline_succeeds": True, "allow_merge_on_skipped_pipeline": False,
        "only_allow_merge_if_all_discussions_are_resolved": True, "merge_method": "ff", "squash_option": "default_off",
        "remove_source_branch_after_merge": True, "builds_access_level": builds,
        "repository_access_level": repository,
        "permissions": {
            "project_access": {"access_level": access_level, "notification_level": 3} if access_level else None,
            "group_access": {"access_level": group_level, "notification_level": 3} if group_level else None,
        },
    }
    if premium:
        body |= {"approvals_before_merge": 0, "allow_pipeline_trigger_approve_deployment": False}
    return body


def access(level, description, **ids):
    return {"id": 1, "access_level": level, "access_level_description": description, **ids}


def branch(name, force=False, code_owners=False, premium=True):
    record = {
        "id": 1, "name": name, "allow_force_push": force, "code_owner_approval_required": code_owners,
        "push_access_levels": [access(40, "Maintainers", deploy_key_id=None)],
        "merge_access_levels": [access(30, "Developers + Maintainers", deploy_key_id=None)],
    }
    if premium:
        record["push_access_levels"][0] |= {"user_id": None, "group_id": None}
        record["merge_access_levels"].append(access(None, "release-team", user_id=None, group_id=7))
        record["unprotect_access_levels"] = [access(40, "Maintainers", user_id=None, group_id=None)]
        record["inherited"] = False
    return record


def user(name):
    return {"id": 1, "name": name.title(), "username": name, "state": "active"}


def rule(name, required, rule_type="regular", branches=()):
    return {
        "id": 1, "name": name, "rule_type": rule_type, "report_type": None, "approvals_required": required,
        "eligible_approvers": [user("reviewer"), user("lead")], "users": [user("reviewer")],
        "groups": [{"id": 7, "name": "Release", "full_path": "group/release"}],
        "contains_hidden_groups": False, "applies_to_all_protected_branches": not branches,
        "protected_branches": [{"id": 1, "name": b} for b in branches],
    }


def variable(key, value, **flags):
    return {"key": key, "value": value, "description": f"holds {value}", "variable_type": "env_var",
            "protected": False, "masked": False, "hidden": False, "raw": False, "environment_scope": "*", **flags}


APPROVALS = {
    "approvers": [], "approver_groups": [], "approvals_before_merge": 0, "reset_approvals_on_push": True,
    "selective_code_owner_removals": False, "disable_overriding_approvers_per_merge_request": True,
    "merge_requests_author_approval": False, "merge_requests_disable_committers_approval": True,
    "require_password_to_approve": False, "require_reauthentication_to_approve": True,
}
APPROVAL_SETTING = {
    "allow_author_approval": {"value": False, "locked": False, "inherited_from": None},
    "retain_approvals_on_push": {"value": False, "locked": True, "inherited_from": "group"},
}
ENVIRONMENT = {
    "name": "production",
    "deploy_access_levels": [{"id": 1, "access_level": 40, "access_level_description": "Maintainers",
                              "user_id": None, "group_id": None, "group_inheritance_type": 0}],
    "required_approval_count": 0,
    "approval_rules": [{"id": 1, "user_id": None, "group_id": 7, "access_level": None,
                        "access_level_description": "release-team", "required_approvals": 2,
                        "group_inheritance_type": 0}],
}


def routes(project_body=None, **overrides):
    base = {
        PROJECT: project_body or project(),
        f"{PROJECT}/protected_branches": [branch("main", code_owners=True), branch("release/*", force=True)],
        f"{PROJECT}/approvals": APPROVALS,
        f"{PROJECT}/approval_rules": [rule("All Members", 0, "any_approver"), rule("Security", 2, branches=["main"])],
        f"{PROJECT}/merge_request_approval_setting": APPROVAL_SETTING,
        f"{PROJECT}/protected_environments": [ENVIRONMENT, {**ENVIRONMENT, "name": "staging", "approval_rules": []}],
        f"{PROJECT}/variables": [
            variable("DEPLOY_TOKEN", SECRET, protected=True, masked=True, hidden=True),
            variable("KUBECONFIG", OTHER_SECRET, variable_type="file", protected=True, environment_scope="production"),
        ],
    }
    return base | {f"{PROJECT}/{name}" if name != "project" else PROJECT: value for name, value in overrides.items()}


FREE_REFUSALS = {
    "approvals": (404, {"message": "404 Not Found"}),
    "approval_rules": (403, {"message": "403 Forbidden"}),
    "merge_request_approval_setting": (403, {"message": "403 Forbidden"}),
    "protected_environments": (403, {"message": "403 Forbidden"}),
}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(route_map, env=None):
        fake = FakeGitLab(route_map)
        for name, value in {
            "GITLAB_URL": BASE, "GITLAB_API_TOKEN": "fake", "GITLAB_PROJECT_ID": PROJECT,
            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **(env or {}),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(ps, "load_dotenv", lambda: None)
        monkeypatch.setattr(ps.requests, "get", fake.get)
        monkeypatch.setattr(ps, "PER_PAGE", 2)
        code = ps.main()
        files = list(tmp_path.glob("*.json"))
        return code, json.loads(files[0].read_text()) if files else None, fake
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


def test_premium_project_is_recorded_in_full(run, assert_summary_documented):
    code, evidence, _ = run(routes())
    assert code == 0
    assert evidence["metadata"]["partial_failure"] is False and evidence["metadata"]["api_failures"] == []
    assert evidence["metadata"]["tier_signals"] == {"merge_request_approvers": True, "protected_environments": True}
    assert evidence["metadata"]["token_is_maintainer"] is True
    assert evidence["merge_settings"] == {"read_status": "read", "reason": None, "settings": {
        "only_allow_merge_if_pipeline_succeeds": True, "allow_merge_on_skipped_pipeline": False,
        "only_allow_merge_if_all_discussions_are_resolved": True, "merge_method": "ff", "squash_option": "default_off",
        "remove_source_branch_after_merge": True, "default_branch": "main", "visibility": "private"}}
    main = evidence["protected_branches"]["items"][0]
    assert main["name"] == "main" and main["code_owner_approval_required"] is True
    assert main["merge_access_levels"][1] == {"access_level": None, "access_level_description": "release-team",
                                             "user_id": None, "group_id": 7, "deploy_key_id": None}
    assert main["unprotect_access_levels"][0]["access_level"] == 40
    assert evidence["approval_settings"]["settings"] == {k: v for k, v in APPROVALS.items() if not k.startswith("approver")}
    security = evidence["approval_rules"]["items"][1]
    assert security == {
        "name": "Security", "rule_type": "regular", "report_type": None, "approvals_required": 2,
        "eligible_approvers": ["reviewer", "lead"], "users": ["reviewer"], "groups": ["group/release"],
        "contains_hidden_groups": False, "applies_to_all_protected_branches": False, "protected_branches": ["main"]}
    assert evidence["merge_request_approval_setting"]["settings"] == APPROVAL_SETTING
    production = evidence["protected_environments"]["items"][0]
    assert production["approval_rules"][0]["required_approvals"] == 2
    assert production["deploy_access_levels"][0]["access_level_description"] == "Maintainers"
    assert evidence["ci_variables"]["items"][1] == {
        "key": "KUBECONFIG", "variable_type": "file", "protected": True, "masked": False, "hidden": False,
        "raw": False, "environment_scope": "production"}
    summary = evidence["summary"]
    assert summary == {
        "protected_branches": 2, "protected_branches_allowing_force_push": 1,
        "protected_branches_requiring_code_owner_approval": 1, "default_branch_protected": True,
        "approval_rules": 2, "approval_rules_requiring_approvals": 1,
        "protected_environments": 2, "protected_environments_requiring_approval": 1,
        "ci_variables": 2, "ci_variables_protected": 2, "ci_variables_masked": 1, "ci_variables_hidden": 1,
        "sections_not_available": [], "sections_failed": []}
    assert_summary_documented("gitlab/project_settings", summary)


def test_variable_values_never_reach_the_evidence_the_log_or_the_status(run, tmp_path, capsys, caplog):
    code, evidence, _ = run(routes())
    assert code == 0
    text = json.dumps(evidence)
    assert SECRET not in text and OTHER_SECRET not in text
    assert '"value"' not in json.dumps(evidence["ci_variables"])
    assert all(set(v) == set(ps.VARIABLE_FIELDS) for v in evidence["ci_variables"]["items"])
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err + caplog.text


def test_a_failed_variables_call_does_not_quote_an_answer_that_holds_a_value(run, tmp_path, capsys, caplog):
    body = f"<html>error near DEPLOY_TOKEN={SECRET}</html>"
    code, evidence, _ = run(routes(variables=(500, body)))
    assert code == 1
    assert evidence["ci_variables"] == {"read_status": "failed", "reason": "500", "items": None}
    assert SECRET not in json.dumps(evidence)
    assert SECRET not in json.dumps(status_file(tmp_path))
    captured = capsys.readouterr()
    assert SECRET not in captured.out + captured.err + caplog.text


def test_a_variables_page_that_is_not_json_is_recorded_without_its_text(run, tmp_path):
    code, evidence, _ = run(routes(variables=(200, f"KEY={SECRET}")))
    assert code == 1
    assert evidence["ci_variables"]["read_status"] == "failed"
    assert evidence["ci_variables"]["reason"] == "the answer is not JSON"
    assert status_file(tmp_path)["code"] == "partial_failure"
    assert SECRET not in json.dumps(evidence) and SECRET not in json.dumps(status_file(tmp_path))


def test_a_project_with_none_of_each_is_not_a_failure(run, assert_summary_documented):
    code, evidence, _ = run(routes(protected_branches=[], approval_rules=[], protected_environments=[], variables=[]))
    assert code == 0
    for name in ("protected_branches", "approval_rules", "protected_environments", "ci_variables"):
        assert evidence[name] == {"read_status": "read", "reason": None, "items": []}
    summary = evidence["summary"]
    assert summary["protected_branches"] == 0 and summary["ci_variables"] == 0 and summary["approval_rules"] == 0
    assert summary["protected_environments_requiring_approval"] == 0
    assert summary["default_branch_protected"] is False
    assert_summary_documented("gitlab/project_settings", summary)


def test_free_tier_with_a_maintainer_token_reads_not_available(run):
    code, evidence, _ = run(routes(project(premium=False), **FREE_REFUSALS))
    assert code == 0
    assert evidence["metadata"]["api_failures"] == []
    assert evidence["metadata"]["tier_signals"] == {"merge_request_approvers": False, "protected_environments": False}
    for name in ("approval_settings", "approval_rules", "merge_request_approval_setting", "protected_environments"):
        assert evidence[name]["read_status"] == "not_available_on_tier"
        assert "Premium" in evidence[name]["reason"]
    assert evidence["approval_settings"]["settings"] is None and evidence["approval_rules"]["items"] is None
    assert evidence["summary"]["approval_rules"] is None and evidence["summary"]["protected_environments"] is None
    assert evidence["summary"]["sections_not_available"] == [
        "approval_settings", "approval_rules", "merge_request_approval_setting", "protected_environments"]
    assert evidence["summary"]["protected_branches"] == 2 and evidence["summary"]["ci_variables"] == 2


def test_a_free_tier_branch_without_premium_fields_reads_null_for_them(run):
    code, evidence, _ = run(routes(project(premium=False), protected_branches=[branch("main", premium=False)],
                                   **FREE_REFUSALS))
    assert code == 0
    (main,) = evidence["protected_branches"]["items"]
    assert main["unprotect_access_levels"] is None and main["inherited"] is None
    assert main["push_access_levels"] == [{"access_level": 40, "access_level_description": "Maintainers",
                                           "user_id": None, "group_id": None, "deploy_key_id": None}]


def test_a_maintainer_role_from_the_group_counts(run):
    code, evidence, _ = run(routes(project(premium=False, access_level=None, group_level=50), **FREE_REFUSALS))
    assert code == 0
    assert evidence["metadata"]["token_is_maintainer"] is True
    assert evidence["approval_rules"]["read_status"] == "not_available_on_tier"


def test_free_tier_with_a_developer_token_cannot_tell_and_fails(run, tmp_path):
    code, evidence, _ = run(routes(project(premium=False, access_level=30), variables=(403, {"message": "403 Forbidden"}),
                                   **FREE_REFUSALS))
    assert code == 1
    assert evidence["metadata"]["token_is_maintainer"] is False
    assert evidence["approval_rules"]["read_status"] == "failed" and evidence["approval_rules"]["items"] is None
    assert "cannot tell which" in evidence["approval_rules"]["reason"]
    assert evidence["ci_variables"]["read_status"] == "failed" and evidence["ci_variables"]["items"] is None
    assert evidence["summary"]["ci_variables"] is None
    assert evidence["summary"]["sections_failed"] == [
        "approval_settings", "approval_rules", "merge_request_approval_setting", "protected_environments",
        "ci_variables"]
    assert evidence["metadata"]["partial_failure"] is True and len(evidence["metadata"]["api_failures"]) == 5
    assert evidence["protected_branches"]["read_status"] == "read"  # what could be read is still written
    status = status_file(tmp_path)
    assert status["code"] == "not_authorized" and "4 more in metadata.api_failures" in status["error"]


def test_premium_tier_with_a_developer_token_is_a_permission_failure(run, tmp_path):
    refused = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(routes(project(access_level=30), merge_request_approval_setting=refused,
                                   protected_environments=refused, variables=refused))
    assert code == 1
    assert evidence["approval_rules"]["read_status"] == "read"  # a Developer can read the rules
    for name in ("merge_request_approval_setting", "protected_environments"):
        assert evidence[name]["read_status"] == "failed"
        assert "token lacks permission" in evidence[name]["reason"]
    assert status_file(tmp_path)["code"] == "not_authorized"


def test_an_unknown_role_cannot_be_read_as_a_tier_limit(run):
    body = project(premium=False)
    del body["permissions"]
    code, evidence, _ = run(routes(body, **FREE_REFUSALS))
    assert code == 1
    assert evidence["metadata"]["token_is_maintainer"] is None
    assert "did not give the token's role" in evidence["protected_environments"]["reason"]


def test_an_old_gitlab_without_the_approval_setting_endpoint(run):
    code, evidence, _ = run(routes(merge_request_approval_setting=(404, {"error": "404 Not Found"})))
    assert code == 0
    assert evidence["merge_request_approval_setting"]["read_status"] == "not_in_this_gitlab_version"
    assert evidence["summary"]["sections_not_available"] == ["merge_request_approval_setting"]


def test_a_refusal_on_a_licensed_tier_with_a_maintainer_token_fails(run):
    code, evidence, _ = run(routes(approval_rules=(403, {"message": "403 Forbidden"})))
    assert code == 1
    assert "read_api scope" in evidence["approval_rules"]["reason"]


def test_ci_cd_turned_off_is_not_a_failure(run):
    refused = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(routes(project(builds="disabled"), protected_environments=refused, variables=refused))
    assert code == 0
    assert evidence["protected_environments"]["read_status"] == "ci_cd_disabled"
    assert evidence["ci_variables"]["read_status"] == "ci_cd_disabled"
    assert evidence["summary"]["protected_environments"] is None and evidence["summary"]["ci_variables"] is None
    assert evidence["summary"]["sections_not_available"] == ["protected_environments", "ci_variables"]


def test_a_refused_variables_call_with_ci_cd_on_is_a_permission_failure(run, tmp_path):
    code, evidence, _ = run(routes(variables=(403, {"message": "403 Forbidden"})))
    assert code == 1
    assert evidence["ci_variables"]["read_status"] == "failed"
    assert "Maintainer" in evidence["ci_variables"]["reason"]
    assert status_file(tmp_path)["code"] == "not_authorized"


def test_every_page_is_read(run):
    branches = [branch(f"release/{i}") for i in range(5)]
    variables = [variable(f"VAR_{i}", f"{SECRET}-{i}", protected=i % 2 == 0) for i in range(7)]
    code, evidence, fake = run(routes(protected_branches=branches, variables=variables))
    assert code == 0
    assert [b["name"] for b in evidence["protected_branches"]["items"]] == [f"release/{i}" for i in range(5)]
    assert evidence["summary"]["ci_variables"] == 7 and evidence["summary"]["ci_variables_protected"] == 4
    assert fake.count("/protected_branches") == 3 and fake.count("/variables") == 4
    assert evidence["summary"]["default_branch_protected"] is False
    assert SECRET not in json.dumps(evidence)


def test_a_failed_second_page_makes_the_section_null(run):
    pages = Sequence((200, [branch("a"), branch("b")], {"X-Next-Page": "2"}), (502, "Bad Gateway"))
    code, evidence, _ = run(routes(protected_branches=pages))
    assert code == 1
    assert evidence["protected_branches"]["items"] is None
    assert evidence["summary"]["protected_branches"] is None
    assert evidence["summary"]["default_branch_protected"] is None


def test_a_wildcard_protects_the_default_branch(run):
    code, evidence, _ = run(routes(protected_branches=[branch("ma*")]))
    assert code == 0 and evidence["summary"]["default_branch_protected"] is True


def test_an_unreadable_project_still_writes_evidence(run, tmp_path):
    code, evidence, _ = run({PROJECT: (401, {"message": "401 Unauthorized"})})
    assert code == 1
    assert evidence["merge_settings"] == {"read_status": "failed", "reason": '401 {"message": "401 Unauthorized"}',
                                          "settings": None}
    assert evidence["metadata"]["tier_signals"] == {"merge_request_approvers": None, "protected_environments": None}
    assert status_file(tmp_path)["code"] == "auth_failed"


def test_a_network_error_is_target_unreachable(run, tmp_path):
    code, evidence, _ = run({PROJECT: requests.exceptions.ConnectionError("no route")})
    assert code == 1
    assert len(evidence["summary"]["sections_failed"]) == 7
    assert status_file(tmp_path)["code"] == "target_unreachable"


def test_rate_limit_waits_for_retry_after(run, monkeypatch):
    waits = []
    monkeypatch.setattr(ps.time, "sleep", waits.append)
    limited = (429, {"message": "429"}, {"Retry-After": "3"})
    code, evidence, _ = run(routes(variables=Sequence(limited, (200, [variable("A", SECRET)]))))
    assert code == 0 and waits == [3.0]
    assert evidence["summary"]["ci_variables"] == 1


def test_missing_config_is_bad_config(run, tmp_path, monkeypatch):
    monkeypatch.delenv("GITLAB_URL", raising=False)
    code, evidence, _ = run(routes(), env={"GITLAB_URL": ""})
    assert code == 1 and evidence is None
    assert status_file(tmp_path)["code"] == "bad_config"


def test_approval_rules_on_a_tier_without_approvals_are_not_counted(run, assert_summary_documented):
    # A project that moved from Premium to Free can keep its old rules, and GitLab.com can still return them.
    free = {**FREE_REFUSALS}
    del free["approval_rules"]
    code, evidence, _ = run(routes(project(premium=False), approval_rules=[rule("Security", 2, branches=["main"])],
                                   **free))
    assert code == 0
    assert evidence["metadata"]["tier_signals"]["merge_request_approvers"] is False
    assert evidence["approval_rules"]["read_status"] == "not_available_on_tier"
    assert evidence["approval_rules"]["items"] is None
    assert "1 approval rule" in evidence["approval_rules"]["reason"]
    assert "does not enforce" in evidence["approval_rules"]["reason"]
    summary = evidence["summary"]
    assert summary["approval_rules"] is None and summary["approval_rules_requiring_approvals"] is None
    assert "approval_rules" in summary["sections_not_available"]
    assert evidence["metadata"]["api_failures"] == []
    assert_summary_documented("gitlab/project_settings", summary)


def test_a_role_that_gitlab_does_not_give_is_not_known(run):
    # A role from a group shared with the project, or an administrator token, leaves both access fields null.
    code, evidence, _ = run(routes(project(premium=False, access_level=None, group_level=None), **FREE_REFUSALS))
    assert code == 1
    assert evidence["metadata"]["token_is_maintainer"] is None
    assert "did not give the token's role" in evidence["approval_settings"]["reason"]
    assert "below Maintainer" not in json.dumps(evidence)


def test_the_repository_turned_off_is_not_a_failure(run):
    refused = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(routes(project(repository="disabled"), protected_branches=refused,
                                   protected_environments=refused, variables=refused))
    assert code == 0
    assert evidence["protected_branches"]["read_status"] == "repository_disabled"
    assert "the repository is turned off" in evidence["protected_branches"]["reason"]
    assert evidence["ci_variables"]["read_status"] == "ci_cd_disabled"
    summary = evidence["summary"]
    assert summary["protected_branches"] is None and summary["default_branch_protected"] is None
    assert summary["sections_not_available"] == ["protected_branches", "protected_environments", "ci_variables"]


def test_a_refused_protected_branches_call_with_the_repository_on_is_a_permission_failure(run, tmp_path):
    code, evidence, _ = run(routes(protected_branches=(403, {"message": "403 Forbidden"})))
    assert code == 1
    assert evidence["protected_branches"]["read_status"] == "failed"
    assert status_file(tmp_path)["code"] == "not_authorized"


@pytest.mark.parametrize("name", ["mai?", "[m]ain", "m[a-z]in"])
def test_only_a_star_is_a_branch_wildcard(run, name):
    code, evidence, _ = run(routes(protected_branches=[branch(name)]))
    assert code == 0 and evidence["summary"]["default_branch_protected"] is False


@pytest.mark.parametrize("name, expected", [("*", True), ("m*n", True), ("*ai*", True), ("main", True),
                                            ("mai", False), ("main*x", False)])
def test_branch_matches(name, expected):
    assert ps.branch_matches(name, "main") is expected


class Clock:
    """time.monotonic and time.sleep for a run. Each GitLab call takes `per_call` seconds."""

    def __init__(self, monkeypatch, per_call=0.0):
        self.now, self.per_call, self.waits = 1000.0, per_call, []
        monkeypatch.setattr(ps.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(ps.time, "sleep", self.sleep)
        get = FakeGitLab.get

        def timed_get(fake, *args, **kwargs):
            self.now += self.per_call
            return get(fake, *args, **kwargs)
        monkeypatch.setattr(FakeGitLab, "get", timed_get)

    def sleep(self, seconds):
        self.waits.append(seconds)
        self.now += seconds


def test_no_call_starts_after_the_run_deadline(run, monkeypatch, tmp_path):
    Clock(monkeypatch, per_call=ps.COLLECTION_BUDGET_SECONDS / 4)
    code, evidence, fake = run(routes())
    assert code == 1
    assert [path for path, _ in fake.calls] == [
        PROJECT, f"{PROJECT}/protected_branches", f"{PROJECT}/approvals", f"{PROJECT}/approval_rules"]
    assert evidence["approval_rules"]["read_status"] == "read"
    for name in ("merge_request_approval_setting", "protected_environments", "ci_variables"):
        assert evidence[name]["read_status"] == "failed"
        assert f"after {ps.COLLECTION_BUDGET_SECONDS} seconds" in evidence[name]["reason"]
    (failure,) = evidence["metadata"]["api_failures"]  # one entry covers every call that was not made
    assert failure["type"] == "TimeBudgetExceeded" and failure["operation"] == "get merge request approval setting"
    assert status_file(tmp_path)["code"] == "partial_failure"


def test_rate_limit_waits_share_one_deadline(run, monkeypatch, tmp_path):
    clock = Clock(monkeypatch)
    limited = (429, {"message": "429"}, {"Retry-After": "200"})
    code, evidence, _ = run(routes(protected_branches=Sequence(limited, (200, [branch("main")])),
                                   approval_rules=Sequence(limited, (200, [])),
                                   variables=Sequence(limited, (200, [variable("A", SECRET)]))))
    # Two waits of 200 seconds end before the 480-second deadline. A third would end after it, so it is not taken.
    assert clock.waits == [200.0, 200.0]
    assert evidence["protected_branches"]["read_status"] == "read"
    assert evidence["approval_rules"]["read_status"] == "read"
    assert evidence["ci_variables"]["read_status"] == "failed"
    assert code == 1 and status_file(tmp_path)["code"] == "rate_limited"
