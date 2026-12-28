"""gitlab_ci_cd_pipeline_config records the merged configuration, with no variable values or scripts.

FakeGitLab stands in for requests.get. Its lint answers copy the shape in GitLab's CI Lint API docs and source
(GET /projects/:id/ci/lint with include_jobs).
"""

from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "ci_cd_pipeline_config" / "fetcher.py"
FILE = "repository/files/.gitlab-ci.yml"
LINT = "ci/lint"
NOT_FOUND = (404, {"message": "404 File Not Found"})
SECRET = "hunter2-do-not-keep"

TOP_FILE = "stages: [build, test]\ninclude:\n  - local: ci/scan.yml\nbuild:\n  stage: build\n  script: [make]\n"
MERGED = {
    "stages": ["build", "test", "deploy"],
    "variables": {"REGISTRY_PASSWORD": SECRET, "REGION": {"value": SECRET, "description": "where"}},
    "default": {"image": "registry.example.com/base:1.2"},
    "build": {"stage": "build", "script": [f"login {SECRET}"], "image": {"name": "golang:1.22", "entrypoint": [SECRET]}},
    "scan": {"stage": "test", "script": ["scan"], "variables": {"SCAN_TOKEN": SECRET}, "allow_failure": True,
             "rules": [{"if": '$CI_COMMIT_BRANCH == "main"', "when": "always", "variables": {"DEEP": SECRET}},
                       {"changes": ["src/**/*"], "allow_failure": True}]},
    "deploy": {"stage": "deploy", "script": ["deploy"], "inherit": {"default": False}, "when": "manual",
               "parallel": {"matrix": [{"KEY": [SECRET, "b"]}]}},
    "downstream": {"stage": "deploy", "trigger": {"project": "example-group/ops"}},
    ".hidden": {"script": [SECRET]},
}


def lint_job(name, stage, **fields):
    return {"name": name, "stage": stage, "before_script": [f"export T={SECRET}"], "script": [SECRET],
            "after_script": [], "tag_list": [], "only": None, "except": None, "environment": None,
            "when": "on_success", "allow_failure": False, "needs": None, **fields}


VALID = {
    "valid": True, "errors": [], "warnings": ["jobs:scan may allow multiple pipelines to run"],
    "merged_yaml": yaml.safe_dump(MERGED),
    "includes": [
        {"type": "local", "location": "ci/scan.yml", "blob": "https://gitlab.example.com/b", "raw": "x", "extra": {},
         "context_project": "example-group/app", "context_sha": "a" * 40},
        {"type": "file", "location": "deploy.yml", "blob": "b", "raw": "r",
         "extra": {"project": "example-group/templates", "ref": "v1.4"}, "context_project": "example-group/app",
         "context_sha": "a" * 40},
        {"type": "remote", "location": f"https://bot:{SECRET}@files.example.com/ci.yml?token={SECRET}", "blob": None,
         "raw": f"https://files.example.com/ci.yml?token={SECRET}", "extra": {}, "context_project": "example-group/app",
         "context_sha": "a" * 40},
    ],
    "jobs": [
        lint_job("build", "build", only={"refs": ["branches", "tags"]}), lint_job("scan", "test", allow_failure=True),
        lint_job(f"deploy: [{SECRET}]", "deploy", when="manual", environment="production"),
        lint_job("deploy: [b]", "deploy", when="manual", environment="production"), lint_job("downstream", "deploy"),
    ],
}


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_ci_cd_pipeline_config_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci = _module()


def ci_file(text):
    return {"file_name": ".gitlab-ci.yml", "file_path": ".gitlab-ci.yml", "last_commit_id": "c" * 40,
            "content": base64.b64encode(text.encode()).decode()}


class FakeGitLab:
    """routes: path under the project -> a body, (status, body[, headers]), an exception, or a list of those, used
    one per call."""

    def __init__(self, routes):
        self.routes, self.calls = {k: list(v) if isinstance(v, list) else [v] for k, v in routes.items()}, []

    def get(self, url, headers=None, params=None, timeout=None):
        path = unquote(urlparse(url).path).split("/api/v4/projects/example-group/app/", 1)[1]
        self.calls.append((path, params))
        answers = self.routes[path]
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        status, body, extra = (*answer, {})[:3] if isinstance(answer, tuple) else (200, answer, {})
        response = requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        response.headers.update(extra)
        return response


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(routes, env=None):
        fake = FakeGitLab(routes)
        monkeypatch.delenv("GITLAB_CI_COLLECT_MERGED_CONFIG", raising=False)
        monkeypatch.delenv("GITLAB_BRANCH", raising=False)
        monkeypatch.delenv("GITLAB_CI_REDACT_VARIABLES", raising=False)
        for name, value in {
            "GITLAB_URL": "https://gitlab.example.com", "GITLAB_API_TOKEN": "fake",
            "GITLAB_PROJECT_ID": "example-group/app", "EVIDENCE_DIR": str(tmp_path),
            "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **(env or {}),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(ci, "load_dotenv", lambda: None)
        monkeypatch.setattr(ci.requests, "get", fake.get)
        code = ci.main()
        files = list(tmp_path.glob("*.json"))
        return code, json.loads(files[0].read_text()) if files else None, fake
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


def test_jobs_from_an_include_are_recorded(run):
    code, evidence, fake = run({FILE: ci_file(TOP_FILE), LINT: VALID}, {"GITLAB_BRANCH": "release"})
    assert code == 0 and evidence["metadata"]["partial_failure"] is False
    assert fake.calls[1] == (LINT, {"include_jobs": "true", "sha": "release"})
    assert evidence["analysis"]["jobs_count"] == 1  # the old field still reads the top file only
    merged = evidence["merged_config"]
    assert merged["read_status"] == "read" and merged["valid"] is True and merged["errors"] == []
    assert merged["ref_sent"] == "release"  # GitLab before 16.5 ignores it and reads the default branch
    assert merged["warnings"] == VALID["warnings"]
    assert merged["merged_jobs_count"] == 4
    jobs = {job["name"]: job for job in merged["jobs"]}
    assert jobs["build"] == {
        "name": "build", "instances": 1, "stage": "build", "when": "on_success", "allow_failure": False,
        "environment": None, "only": {"refs": ["branches", "tags"]}, "except": None, "image": "golang:1.22",
        "image_source": "job", "rules": None, "variable_names": [], "triggers_pipeline": False}
    assert jobs["scan"]["allow_failure"] is True
    assert (jobs["scan"]["image"], jobs["scan"]["image_source"]) == ("registry.example.com/base:1.2", "default")
    assert jobs["scan"]["variable_names"] == ["SCAN_TOKEN"]
    assert jobs["scan"]["rules"] == [
        {"if": '$CI_COMMIT_BRANCH == "main"', "when": "always", "variable_names": ["DEEP"]},
        {"changes": ["src/**/*"], "allow_failure": True, "variable_names": []}]
    # One record for the matrix, without its values in the name, and no image: it does not inherit the default.
    assert jobs["deploy"]["instances"] == 2 and jobs["deploy"]["environment"] == "production"
    assert jobs["deploy"]["image"] is None and jobs["deploy"]["when"] == "manual"
    assert jobs["downstream"]["triggers_pipeline"] is True and jobs["downstream"]["image"] is None
    assert merged["global_variable_names"] == ["REGION", "REGISTRY_PASSWORD"]


def test_includes_show_their_source_without_a_token(run):
    _, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: VALID})
    local, project, remote = evidence["merged_config"]["includes"]
    assert local == {"type": "local", "location": "ci/scan.yml", "project": None, "ref": None,
                     "included_from_project": "example-group/app", "included_from_sha": "a" * 40}
    assert (project["project"], project["ref"]) == ("example-group/templates", "v1.4")
    assert remote["location"] == "https://files.example.com/ci.yml"


def test_no_value_or_script_is_kept(run):
    _, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: VALID})
    assert SECRET not in json.dumps(evidence)


def test_invalid_configuration_is_evidence_not_a_failure(run):
    lint = {"valid": False, "errors": [f"jobs:build config contains unknown keys: {SECRET}?",
                                       "jobs config should contain at least one visible job"],
            "warnings": [], "merged_yaml": None, "includes": [], "jobs": []}
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: lint})
    assert code == 0
    merged = evidence["merged_config"]
    assert merged["valid"] is False and merged["jobs"] is None and merged["merged_jobs_count"] is None
    assert merged["errors"][1] == "jobs config should contain at least one visible job"
    assert merged["includes"] == []


@pytest.mark.parametrize("error, recorded", [
    ("Project `example-group/private` not found or access denied! Make sure any includes are correctly defined.",
     None),
    ("Component 'gitlab.example.com/a/b@1' - project does not exist or you don't have sufficient permissions", None),
    # A remote file that answers 403, or times out, may work for the pipeline or later: unknown, not invalid.
    (f"Remote file `https://bot:{SECRET}@x.example.com/a.yml?token={SECRET}` could not be fetched because of HTTP "
     "code `403`", "Remote file `https://x.example.com/a.yml` could not be fetched because of HTTP code `403`"),
    ("Remote file could not be fetched because of a timeout error!", None),
])
def test_an_include_the_token_cannot_read_is_not_an_invalid_configuration(run, tmp_path, error, recorded):
    lint = {"valid": False, "errors": [error], "warnings": [], "merged_yaml": None, "includes": [], "jobs": []}
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: lint})
    assert code == 1 and evidence["status"] == "success" and status_file(tmp_path)["code"] == "partial_failure"
    merged = evidence["merged_config"]
    assert (merged["read_status"], merged["valid"], merged["jobs"]) == ("failed", None, None)
    assert merged["errors"] == [recorded or error]
    failure = evidence["metadata"]["api_failures"][0]
    assert failure["type"] == "IncludeNotReadable" and failure["message"] == (recorded or error)
    assert SECRET not in json.dumps(evidence)


@pytest.mark.parametrize("answer, kind", [
    ((403, {"message": "403 Forbidden"}), "HTTPError"), ((401, {"message": "401 Unauthorized"}), "HTTPError"),
    (requests.exceptions.ReadTimeout("slow"), "ReadTimeout"), ({"unexpected": 1}, "TypeError"),
])
def test_refused_lint_is_recorded_and_keeps_the_old_output(run, tmp_path, answer, kind):
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: answer})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["analysis"]["stages"] == ["build", "test"]
    assert evidence["metadata"]["partial_failure"] is True
    (failure,) = evidence["metadata"]["api_failures"]
    assert failure["operation"] == "lint CI/CD configuration" and failure["type"] == kind
    merged = evidence["merged_config"]
    assert merged.pop("read_status") == "failed" and merged.pop("ref_sent") == "main"
    assert set(merged.values()) == {None}


def test_a_refused_lint_message_has_no_url_secret(run):
    body = {"message": f"403 Forbidden for https://bot:{SECRET}@gitlab.example.com/x?private_token={SECRET}"}
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: (403, body)})
    assert code == 1 and SECRET not in json.dumps(evidence)
    assert "https://gitlab.example.com/x" in evidence["metadata"]["api_failures"][0]["message"]


def test_no_configuration_is_not_a_failure(run):
    lint = {"valid": False, "errors": ["Please provide content of .gitlab-ci.yml"], "warnings": [],
            "merged_yaml": None, "includes": None, "jobs": []}
    code, evidence, _ = run({FILE: NOT_FOUND, LINT: lint})
    assert code == 0 and evidence["status"] == "not_found"
    assert evidence["merged_config"]["read_status"] == "not_configured" and evidence["merged_config"]["valid"] is None


def test_empty_repository_is_not_a_failure(run):
    code, evidence, _ = run({FILE: NOT_FOUND, LINT: (404, {"message": "404 Repository Not Found"})})
    assert code == 0 and evidence["merged_config"]["read_status"] == "not_configured"


def test_missing_branch_is_recorded(run):
    code, evidence, _ = run({FILE: NOT_FOUND, LINT: (404, {"message": "404 Commit Not Found"})})
    assert code == 1 and evidence["status"] == "not_found"
    assert "Commit Not Found" in evidence["metadata"]["api_failures"][0]["message"]


def test_configuration_at_another_path_is_read(run):
    code, evidence, _ = run({FILE: NOT_FOUND, LINT: VALID})
    assert code == 0 and evidence["status"] == "not_found" and evidence["merged_config"]["merged_jobs_count"] == 4


@pytest.mark.parametrize("text", [f"a: [{SECRET}", "[" * 5000])
def test_merged_yaml_that_does_not_parse_is_recorded_without_its_text(run, text):
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: {**VALID, "merged_yaml": text}})
    assert code == 1 and SECRET not in json.dumps(evidence)
    assert evidence["merged_config"]["merged_jobs_count"] == 4
    assert evidence["merged_config"]["jobs"][0]["rules"] is None
    assert evidence["merged_config"]["jobs"][0]["variable_names"] is None


def test_symbol_keys_of_an_older_gitlab_are_read(run):
    text = "---\n:build:\n  :stage: build\n  :image: golang:1.22\n  :script: make\n"
    _, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: {
        "valid": True, "errors": [], "warnings": [], "merged_yaml": text, "jobs": [lint_job("build", "build")]}})
    assert evidence["merged_config"]["jobs"][0]["image"] == "golang:1.22"
    assert evidence["merged_config"]["includes"] is None  # that version sends no include list


def test_rate_limit_waits_for_retry_after(run, monkeypatch):
    waits = []
    monkeypatch.setattr(ci.time, "sleep", waits.append)
    limited = (429, {"error": "rate limit"}, {"Retry-After": "9"})
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: [limited, VALID]})
    assert code == 0 and waits == [9.0] and evidence["merged_config"]["valid"] is True


def test_long_rate_limit_is_recorded_without_waiting(run, monkeypatch):
    monkeypatch.setattr(ci.time, "sleep", lambda s: pytest.fail("waited too long"))
    code, evidence, _ = run({FILE: ci_file(TOP_FILE), LINT: (429, {"error": "x"}, {"Retry-After": "3600"})})
    assert code == 1 and evidence["metadata"]["api_failures"][0]["message"].startswith("429")


def test_turned_off_makes_only_the_old_call(run):
    code, evidence, fake = run({FILE: ci_file(TOP_FILE)}, {"GITLAB_CI_COLLECT_MERGED_CONFIG": "false"})
    assert code == 0 and [path for path, _ in fake.calls] == [FILE]
    assert evidence["merged_config"]["read_status"] == "not_collected"
    assert evidence["merged_config"]["ref_sent"] is None


def test_unusable_setting_is_bad_config(run, tmp_path):
    code, evidence, fake = run({}, {"GITLAB_CI_COLLECT_MERGED_CONFIG": "maybe"})
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config"


# --- GITLAB_CI_REDACT_VARIABLES ------------------------------------------------------------------------------------- #

VALUE = "not-a-real-secret-0000"
FILE_WITH_VALUES = f"""\
stages: [build, deploy]
variables:
  DB_PASSWORD: {VALUE}
  REGION:
    value: {VALUE}
    description: where to deploy
    options: [{VALUE}, other]
    expand: false
workflow:
  rules:
    - if: '$CI_COMMIT_BRANCH == "main"'
      variables:
        WORKFLOW_KEY: {VALUE}
.base:
  variables:
    HIDDEN_KEY: {VALUE}
build:
  stage: build
  script: [make]
  variables:
    JOB_TOKEN:
      value: {VALUE}
      expand: true
deploy:
  stage: deploy
  script: [deploy]
  environment: production
  variables:
    PLAIN: {VALUE}
  rules:
    - if: '$CI_COMMIT_TAG'
      variables:
        RULE_KEY: {VALUE}
    - when: manual
"""
HIDDEN = "[value not shown]"


def test_redaction_is_on_by_default(run):
    _, default, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID})
    _, on, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    for evidence in (default, on):
        evidence["metadata"].pop("scan_timestamp"), evidence.pop("retrieved_at")
    assert default == on
    assert default["content_raw"] is None and default["metadata"]["ci_variables_redacted"] is True
    assert VALUE not in json.dumps(default)


def test_redaction_off_keeps_the_file_as_written(run):
    _, off, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "false"})
    assert off["content_raw"] == FILE_WITH_VALUES
    assert off["content_parsed"] == yaml.safe_load(FILE_WITH_VALUES)
    assert "content_raw_status" not in off and off["metadata"]["ci_variables_redacted"] is False


def test_redaction_hides_every_variable_value_and_keeps_the_names(run):
    code, evidence, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    assert code == 0
    assert evidence["content_raw"] is None and evidence["content_raw_status"] == "withheld_by_setting"
    assert evidence["metadata"]["ci_variables_redacted"] is True
    parsed = evidence["content_parsed"]
    assert parsed["variables"] == {
        "DB_PASSWORD": HIDDEN,
        "REGION": {"value": HIDDEN, "description": "where to deploy", "options": [HIDDEN, HIDDEN], "expand": False}}
    assert parsed["workflow"]["rules"] == [{"if": '$CI_COMMIT_BRANCH == "main"', "variables": {"WORKFLOW_KEY": HIDDEN}}]
    assert parsed[".base"] == {"variables": {"HIDDEN_KEY": HIDDEN}}
    assert parsed["build"] == {"stage": "build", "script": ["make"],
                               "variables": {"JOB_TOKEN": {"value": HIDDEN, "expand": True}}}
    assert parsed["deploy"] == {"stage": "deploy", "script": ["deploy"], "environment": "production",
                                "variables": {"PLAIN": HIDDEN},
                                "rules": [{"if": "$CI_COMMIT_TAG", "variables": {"RULE_KEY": HIDDEN}},
                                          {"when": "manual"}]}
    assert parsed["stages"] == ["build", "deploy"]


def test_redaction_keeps_the_analysis_of_the_full_file(run):
    _, off, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "false"})
    _, on, _ = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    assert on["analysis"] == off["analysis"] and on["merged_config"] == off["merged_config"]


ANCHOR_VALUE = "not-a-real-anchor-value-0000"
SERVICE_VALUE = "not-a-real-service-value-0000"
URL_TOKEN = "not-a-real-url-token-0000"
FILE_WITH_HIDDEN_PLACES = FILE_WITH_VALUES + f"""\
.shared_vars: &shared
  DEPLOY_TOKEN: {ANCHOR_VALUE}
release:
  stage: deploy
  script: [release]
  variables:
    <<: *shared
  services:
    - name: postgres:16
      variables:
        POSTGRES_PASSWORD: {SERVICE_VALUE}
include:
  - remote: "https://bot:{URL_TOKEN}@files.example.com/ci.yml?private_token={URL_TOKEN}"
  - local: ci/scan.yml
"""


def test_no_variable_value_is_written_or_logged_when_redaction_is_on(run, capsys):
    # Every place a value can hide: an option (GitLab requires the value to be one of them), a hidden job used only
    # as an anchor, a service's variables, and a token in a remote include's URL.
    _, evidence, _ = run({FILE: ci_file(FILE_WITH_HIDDEN_PLACES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    captured = capsys.readouterr()
    written = json.dumps(evidence)
    for value in (VALUE, ANCHOR_VALUE, SERVICE_VALUE, URL_TOKEN):
        assert value not in written
        assert value not in captured.err and value not in captured.out
    parsed = evidence["content_parsed"]
    assert parsed["variables"]["REGION"]["options"] == [HIDDEN, HIDDEN]
    assert parsed[".shared_vars"] == {"DEPLOY_TOKEN": HIDDEN}
    assert parsed["release"]["variables"] == {"DEPLOY_TOKEN": HIDDEN}
    assert parsed["release"]["services"] == [{"name": "postgres:16", "variables": {"POSTGRES_PASSWORD": HIDDEN}}]
    assert parsed["include"] == [{"remote": "https://files.example.com/ci.yml"}, {"local": "ci/scan.yml"}]


def test_redaction_withholds_a_file_that_does_not_parse(run):
    text = f"variables:\n  KEY: {VALUE}\nbroken: [unclosed\n"
    _, evidence, _ = run({FILE: ci_file(text), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    assert evidence["content_parsed"] == {"parse_error": True, "raw": None}
    assert VALUE not in json.dumps(evidence)


def test_a_variables_block_that_is_not_a_mapping_is_hidden_whole(run):
    text = f"variables: {VALUE}\nbuild:\n  script: [make]\n  variables: [{VALUE}]\n"
    _, evidence, _ = run({FILE: ci_file(text), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "true"})
    assert evidence["content_parsed"] == {"variables": HIDDEN, "build": {"script": ["make"], "variables": HIDDEN}}


def test_a_bad_redaction_setting_fails_before_any_call(run, tmp_path):
    code, evidence, fake = run({FILE: ci_file(FILE_WITH_VALUES), LINT: VALID}, {"GITLAB_CI_REDACT_VARIABLES": "yes"})
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config"
