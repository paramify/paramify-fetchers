"""gcp_cloud_build: trigger, build and repository verdicts, and main() against fake Cloud Build and Artifact Registry APIs."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from tests.gcp_fake import (
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("cloud_build")

SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "ab" * 32
IMAGE = "us-east4-docker.pkg.dev/proj-a/app/api"
CONNECTION_REPO = "projects/proj-a/locations/us-east4/connections/gitlab/repositories/example-app"
DEPLOYER = "projects/proj-a/serviceAccounts/deployer@proj-a.iam.gserviceaccount.com"
SECRETS = ("hunter2", "s3cr3t-token-value", "glpat-SECRETTOKEN")

GITLAB_TRIGGER = {
    "id": "1111-aaaa",
    "name": "deploy-prod",
    "resourceName": "projects/proj-a/locations/us-east4/triggers/1111-aaaa",
    "description": "Deploy to production",
    "createTime": "2026-05-01T00:00:00Z",
    "repositoryEventConfig": {"repository": CONNECTION_REPO, "repositoryType": "GITLAB_ENTERPRISE",
                              "push": {"branch": "^main$"}},
    "filename": "cloudbuild.yaml",
    "includedFiles": ["src/**", "Dockerfile"],
    "serviceAccount": DEPLOYER,
    "approvalConfig": {"approvalRequired": True},
    "substitutions": {"_API_TOKEN": "s3cr3t-token-value", "_ENV": "prod"},
    "tags": ["prod"],
}
INLINE_TRIGGER = {
    "id": "2222-bbbb",
    "name": "staging-inline",
    "resourceName": "projects/proj-a/locations/global/triggers/2222-bbbb",
    "eventType": "MANUAL",
    "disabled": True,
    "sourceToBuild": {"uri": "https://oauth2:glpat-SECRETTOKEN@gitlab.com/example/app.git", "ref": "refs/heads/main",
                      "repoType": "GITLAB"},
    "build": {
        "steps": [
            {"name": "gcr.io/cloud-builders/docker",
             "args": ["build", "-t", f"{IMAGE}:$SHORT_SHA", "--build-arg", "NPM_TOKEN=hunter2", "."]},
            {"name": "gcr.io/google.com/cloudsdktool/cloud-sdk:slim", "entrypoint": "gcloud",
             "args": ["run", "deploy", "api", "--image", f"{IMAGE}:$SHORT_SHA", "--project", "staging-proj"],
             "env": ["DB_PASSWORD=hunter2"]},
        ],
        "images": [f"{IMAGE}:$SHORT_SHA"],
        "substitutions": {"_TOKEN": "hunter2"},
    },
}
GITHUB_TRIGGER = {
    "id": "3333-cccc",
    "name": "test-pull-requests",
    "resourceName": "projects/proj-a/locations/global/triggers/3333-cccc",
    "github": {"owner": "example", "name": "app",
               "pullRequest": {"branch": "^main$", "commentControl": "COMMENTS_ENABLED", "invertRegex": True}},
    "gitFileSource": {"path": "ci/test.yaml", "uri": "https://github.com/example/ci.git", "revision": "refs/heads/main",
                      "repoType": "GITHUB"},
    "ignoredFiles": ["docs/**"],
}
WEBHOOK_TRIGGER = {
    "id": "4444-dddd",
    "name": "nightly",
    "webhookConfig": {"secret": "projects/proj-a/secrets/hook/versions/1", "state": "OK"},
    "filter": "_ACTION == 'run'",
    "autodetect": True,
}
SOURCE_REPO_TRIGGER = {
    "id": "5555-eeee",
    "name": "legacy",
    "triggerTemplate": {"projectId": "proj-a", "repoName": "legacy", "tagName": "^v.*$"},
    "filename": "cloudbuild.yaml",
    "pubsubConfig": {"topic": "projects/proj-a/topics/unused"},
}

APPROVED_BUILD = {
    "id": "b-3",
    "name": "projects/123456789012/locations/us-east4/builds/b-3",
    "projectId": "proj-a",
    "status": "SUCCESS",
    "createTime": "2026-12-20T10:00:00.5Z",
    "startTime": "2026-12-20T10:05:00Z",
    "finishTime": "2026-12-20T10:09:00Z",
    "buildTriggerId": "1111-aaaa",
    "source": {"connectedRepository": {"repository": CONNECTION_REPO, "revision": "main"}},
    "sourceProvenance": {"resolvedConnectedRepository": {"repository": CONNECTION_REPO, "revision": SHA}},
    "steps": [
        {"name": f"gcr.io/cloud-builders/docker@{DIGEST}", "args": ["build", "-t", f"{IMAGE}:prod", "."],
         "env": ["NPM_TOKEN=hunter2"]},
        {"name": "gcr.io/google.com/cloudsdktool/cloud-sdk:slim", "entrypoint": "bash",
         "args": ["-c", f"gcloud run deploy api --image={IMAGE}@{DIGEST} --project=prod-proj "
                        "--set-env-vars=API_KEY=hunter2"]},
    ],
    "images": [f"{IMAGE}:prod"],
    "results": {"images": [{"name": f"{IMAGE}:prod", "digest": DIGEST}],
                "buildStepImages": ["sha256:" + "11" * 32, "sha256:" + "22" * 32]},
    "substitutions": {"COMMIT_SHA": SHA, "SHORT_SHA": SHA[:7], "REPO_NAME": "example-app", "BRANCH_NAME": "main",
                      "TRIGGER_NAME": "deploy-prod", "_API_TOKEN": "s3cr3t-token-value"},
    "approval": {
        "state": "APPROVED",
        "config": {"approvalRequired": True},
        "result": {"decision": "APPROVED", "approverAccount": "lead@example.example",
                   "approvalTime": "2026-12-20T10:04:00Z", "comment": "CHG-42",
                   "url": "https://gitlab.com/example/app/-/issues/42"},
    },
    "options": {"env": ["GLOBAL_TOKEN=hunter2"], "requestedVerifyOption": "VERIFIED",
                "pool": {"name": "projects/proj-a/locations/us-east4/workerPools/private"}},
    "serviceAccount": DEPLOYER,
}
MANUAL_BUILD = {
    "id": "b-1",
    "name": "projects/123456789012/locations/global/builds/b-1",
    "projectId": "proj-a",
    "status": "FAILURE",
    "createTime": "2026-12-19T08:00:00Z",
    "startTime": "2026-12-19T08:00:05Z",
    "finishTime": "2026-12-19T08:01:00Z",
    "source": {"storageSource": {"bucket": "proj-a_cloudbuild", "object": "source/1.tgz", "generation": "17"}},
    "steps": [{"name": "gcr.io/cloud-builders/gcloud", "args": ["functions", "deploy", "fn", "--region", "us-east4"]}],
    "failureInfo": {"type": "USER_BUILD_STEP", "detail": "step exited with non-zero status"},
}
TEST_BUILD = {
    "id": "b-2",
    "name": "projects/123456789012/locations/global/builds/b-2",
    "projectId": "proj-a",
    "status": "SUCCESS",
    "createTime": "2026-12-20T10:00:00Z",
    "startTime": "2026-12-20T10:00:10Z",
    "finishTime": "2026-12-20T10:03:00Z",
    "buildTriggerId": "3333-cccc",
    "steps": [{"name": "node:20", "entrypoint": "npm", "args": ["run", "deploy-docs-preview-check"]},
              {"name": "node:20", "entrypoint": "npm", "args": ["test"]}],
    "artifacts": {"images": [f"{IMAGE}-test:pr"]},
    "results": {"images": [{"name": f"{IMAGE}-test:pr"}]},
    "substitutions": {"COMMIT_SHA": SHA, "REPO_FULL_NAME": "example/app", "REF_NAME": "feature", "_HEAD_BRANCH": "feature"},
}

IMMUTABLE_REPO = {
    "name": "projects/proj-a/locations/us-east4/repositories/app",
    "format": "DOCKER",
    "mode": "STANDARD_REPOSITORY",
    "description": "Application images",
    "registryUri": "us-east4-docker.pkg.dev/proj-a/app",
    "dockerConfig": {"immutableTags": True},
    "kmsKeyName": "projects/keys/locations/us-east4/keyRings/r/cryptoKeys/artifacts",
    "cleanupPolicies": {"keep-recent": {"id": "keep-recent", "action": "KEEP", "mostRecentVersions": {"keepCount": 10}}},
    "vulnerabilityScanningConfig": {"enablementState": "SCANNING_ACTIVE"},
    "createTime": "2026-01-01T00:00:00Z",
    "updateTime": "2026-06-01T00:00:00Z",
}
MUTABLE_REPO = {"name": "projects/proj-a/locations/us/repositories/gcr.io", "format": "DOCKER", "dockerConfig": {}}
REMOTE_REPO = {
    "name": "projects/proj-a/locations/us-east4/repositories/dockerhub",
    "format": "DOCKER",
    "mode": "REMOTE_REPOSITORY",
    "remoteRepositoryConfig": {"dockerRepository": {"publicRepository": "DOCKER_HUB"},
                               "upstreamCredentials": {"usernamePasswordCredentials": {
                                   "username": "example", "passwordSecretVersion": "projects/proj-a/secrets/hub/versions/1"}}},
}
NPM_REPO = {"name": "projects/proj-a/locations/us-east4/repositories/npm", "format": "NPM", "mode": "STANDARD_REPOSITORY",
            "cleanupPolicyDryRun": True}


def _builds(*raw):
    return [fetcher.build_record(b) for b in raw]


def _no_secrets(value) -> None:
    text = json.dumps(value)
    for secret in SECRETS:
        assert secret not in text, secret


# --- pure transforms: settings and time (no SDK) ---

def test_settings_are_checked_and_the_window_starts_at_midnight_utc():
    assert fetcher.whole_number("X", None, 30) == 30 and fetcher.whole_number("X", " ", 30) == 30
    assert fetcher.whole_number("X", "7", 30) == 7
    for bad in ("0", "-3", "abc", "1.5"):
        with pytest.raises(fetcher.InvalidArgument):
            fetcher.whole_number("GCP_CLOUD_BUILD_DAYS_BACK", bad, 30)
    assert fetcher.region_list(None) == [] and fetcher.region_list("us-east4, us-central1 us-east4") == ["us-east4", "us-central1"]
    now = datetime(2026, 12, 28, 15, 30, 12, tzinfo=timezone.utc)
    assert fetcher.window_start(now, 30) == "2026-11-28T00:00:00+00:00"
    assert fetcher.window_start(now.replace(hour=0, minute=0, second=1), 1) == "2026-12-27T00:00:00+00:00"


def test_repository_urls_lose_their_credentials():
    assert fetcher.without_credentials("https://oauth2:tok@gitlab.com/g/p.git") == "https://gitlab.com/g/p.git"
    assert fetcher.without_credentials("https://gitlab.com/g/p.git") == "https://gitlab.com/g/p.git"
    assert fetcher.without_credentials(None) is None


# --- pure transforms: triggers ---

def test_a_gitlab_trigger_that_requires_approval():
    record = fetcher.trigger_record(GITLAB_TRIGGER, "us-east4")
    assert (record["name"], record["id"], record["location"]) == ("deploy-prod", "1111-aaaa", "us-east4")
    assert (record["source_kind"], record["repository_type"]) == ("repository_connection", "GITLAB_ENTERPRISE")
    assert record["repository"] == CONNECTION_REPO
    assert (record["source_event"], record["branch_filter"], record["tag_filter"]) == ("push", "^main$", None)
    assert (record["build_config_kind"], record["build_config_path"]) == ("file", "cloudbuild.yaml")
    assert record["inline_step_count"] is None and record["inline_step_images"] == []
    assert record["approval_required"] is True and record["disabled"] is False
    assert record["service_account"] == DEPLOYER
    assert record["service_account_email"] == "deployer@proj-a.iam.gserviceaccount.com"
    assert record["uses_default_service_account"] is False
    assert record["substitution_names"] == ["_API_TOKEN", "_ENV"]
    assert record["included_files"] == ["Dockerfile", "src/**"] and record["tags"] == ["prod"]
    assert record["deploys"] is None and record["recent_build_count"] == 0
    _no_secrets(record)


def test_an_inline_trigger_keeps_step_images_and_drops_arguments():
    record = fetcher.trigger_record(INLINE_TRIGGER, "global")
    assert (record["source_kind"], record["event_type"], record["repository_type"]) == ("manual", "MANUAL", "GITLAB")
    assert record["repository"] == "https://gitlab.com/example/app.git"
    assert record["source_to_build_ref"] == "refs/heads/main"
    assert (record["build_config_kind"], record["inline_step_count"]) == ("inline", 2)
    assert record["inline_step_images"] == ["gcr.io/cloud-builders/docker", "gcr.io/google.com/cloudsdktool/cloud-sdk:slim"]
    assert record["inline_images"] == [f"{IMAGE}:$SHORT_SHA"]
    assert record["inline_deploy_kinds"] == ["cloud_run"]
    assert record["approval_required"] is False and record["disabled"] is True
    assert record["uses_default_service_account"] is True and record["service_account"] is None
    assert record["substitution_names"] == ["_TOKEN"]
    _no_secrets(record)
    assert "NPM_TOKEN" not in json.dumps(record) and "DB_PASSWORD" not in json.dumps(record)


def test_other_trigger_sources():
    github = fetcher.trigger_record(GITHUB_TRIGGER)
    assert (github["source_kind"], github["repository"], github["repository_type"]) == ("github", "example/app", "GITHUB")
    assert (github["source_event"], github["branch_filter"], github["invert_regex"]) == ("pull_request", "^main$", True)
    assert github["pull_request_comment_control"] == "COMMENTS_ENABLED"
    assert (github["build_config_kind"], github["build_config_path"]) == ("file", "ci/test.yaml")
    assert github["build_config_repository"] == "https://github.com/example/ci.git"
    assert github["build_config_revision"] == "refs/heads/main"
    assert github["location"] == "global" and github["ignored_files"] == ["docs/**"]

    webhook = fetcher.trigger_record(WEBHOOK_TRIGGER, "us-east4")
    assert (webhook["source_kind"], webhook["build_config_kind"], webhook["has_filter"]) == ("webhook", "autodetect", True)
    assert webhook["webhook_secret_version"] == "projects/proj-a/secrets/hook/versions/1"
    assert webhook["location"] == "us-east4" and webhook["repository"] is None

    legacy = fetcher.trigger_record(SOURCE_REPO_TRIGGER)
    assert (legacy["source_kind"], legacy["repository"]) == ("cloud_source_repository", "proj-a/legacy")
    assert (legacy["source_event"], legacy["tag_filter"], legacy["branch_filter"]) == ("push", "^v.*$", None)
    assert legacy["pubsub_topic"] == "projects/proj-a/topics/unused"

    assert fetcher.trigger_record({"id": "x", "pubsubConfig": {}})["source_kind"] == "pubsub"
    bare = fetcher.trigger_record({"id": "x"})
    assert (bare["source_kind"], bare["build_config_kind"], bare["approval_required"]) == ("unknown", "unknown", False)


def test_whether_a_trigger_deploys_comes_from_its_inline_config_or_its_recent_builds():
    triggers = [fetcher.trigger_record(t) for t in (GITLAB_TRIGGER, INLINE_TRIGGER, GITHUB_TRIGGER, SOURCE_REPO_TRIGGER)]
    builds = _builds(APPROVED_BUILD, MANUAL_BUILD, TEST_BUILD)
    by_name = {t["name"]: t for t in fetcher.with_build_activity(triggers, builds)}
    assert (by_name["deploy-prod"]["deploys"], by_name["deploy-prod"]["recent_build_count"]) == (True, 1)
    assert by_name["deploy-prod"]["recent_deploying_build_count"] == 1
    assert (by_name["staging-inline"]["deploys"], by_name["staging-inline"]["recent_build_count"]) == (True, 0)
    assert (by_name["test-pull-requests"]["deploys"], by_name["test-pull-requests"]["recent_build_count"]) == (False, 1)
    assert by_name["legacy"]["deploys"] is None
    inline_no_deploy = fetcher.trigger_record({"id": "i", "build": {"steps": [{"name": "node:20", "args": ["test"]}]}})
    assert fetcher.with_build_activity([inline_no_deploy], [])[0]["deploys"] is False


# --- pure transforms: builds ---

def test_an_approved_triggered_build_records_commit_digests_and_approver():
    record = fetcher.build_record(APPROVED_BUILD, "us-east4")
    assert (record["id"], record["location"], record["project_id"], record["status"]) == ("b-3", "us-east4", "proj-a", "SUCCESS")
    assert (record["trigger_id"], record["triggered"], record["trigger_name"]) == ("1111-aaaa", True, "deploy-prod")
    assert (record["source_kind"], record["source_repository"]) == ("repository_connection", CONNECTION_REPO)
    assert (record["source_commit"], record["source_commit_origin"], record["has_source_commit"]) == (SHA, "source_provenance", True)
    assert record["source_ref"] == "main"
    assert record["source_substitutions"] == {"BRANCH_NAME": "main", "COMMIT_SHA": SHA, "REPO_NAME": "example-app",
                                              "SHORT_SHA": SHA[:7], "TRIGGER_NAME": "deploy-prod"}
    assert record["substitution_names"] == ["BRANCH_NAME", "COMMIT_SHA", "REPO_NAME", "SHORT_SHA", "TRIGGER_NAME", "_API_TOKEN"]
    assert record["env_names"] == ["GLOBAL_TOKEN", "NPM_TOKEN"]
    assert record["images_requested"] == [f"{IMAGE}:prod"]
    assert record["pushed_images"] == [{"name": f"{IMAGE}:prod", "digest": DIGEST}]
    assert (record["pushed_image_count"], record["pushed_images_without_digest"]) == (1, 0)
    assert record["step_count"] == 2
    assert record["step_images"] == [
        {"image": f"gcr.io/cloud-builders/docker@{DIGEST}", "pinned_by_digest": True, "resolved_digest": "sha256:" + "11" * 32},
        {"image": "gcr.io/google.com/cloudsdktool/cloud-sdk:slim", "pinned_by_digest": False,
         "resolved_digest": "sha256:" + "22" * 32},
    ]
    assert record["unpinned_step_images"] == ["gcr.io/google.com/cloudsdktool/cloud-sdk:slim"]
    assert (record["deploys"], record["deploy_kinds"], record["deploy_target_projects"]) == (True, ["cloud_run"], ["prod-proj"])
    assert record["deploy_images"] == [f"{IMAGE}@{DIGEST}"] and record["deploy_images_by_digest"] is True
    assert (record["approval_required"], record["approval_state"], record["approval_decision"]) == (True, "APPROVED", "APPROVED")
    assert (record["approver"], record["approval_time"]) == ("lead@example.example", "2026-12-20T10:04:00Z")
    assert (record["approval_comment"], record["approval_url"]) == ("CHG-42", "https://gitlab.com/example/app/-/issues/42")
    assert record["service_account"] == DEPLOYER and record["requested_verify_option"] == "VERIFIED"
    assert record["worker_pool"] == "projects/proj-a/locations/us-east4/workerPools/private"


def test_step_arguments_environment_values_and_substitution_values_are_dropped():
    for record in _builds(APPROVED_BUILD, MANUAL_BUILD, TEST_BUILD):
        _no_secrets(record)
        assert "set-env-vars" not in json.dumps(record)
    custom = fetcher.build_record({"id": "b", "substitutions": {"_HEAD_BRANCH": "x", "_DB_URL": "postgres://u:hunter2@db"}})
    assert custom["source_substitutions"] == {} and custom["substitution_names"] == ["_DB_URL", "_HEAD_BRANCH"]
    _no_secrets(custom)


def test_a_manual_build_from_an_uploaded_archive_has_no_commit():
    record = fetcher.build_record(MANUAL_BUILD)
    assert (record["triggered"], record["trigger_id"], record["location"]) == (False, None, "global")
    assert (record["source_kind"], record["source_storage_object"]) == ("storage_object", "gs://proj-a_cloudbuild/source/1.tgz#17")
    assert (record["has_source_commit"], record["source_commit"], record["source_commit_origin"]) == (False, None, None)
    assert (record["status"], record["failure_type"]) == ("FAILURE", "USER_BUILD_STEP")
    assert (record["deploys"], record["deploy_kinds"]) == (True, ["cloud_functions"])
    # No --project on the step: gcloud deploys to the build's own project.
    assert record["deploy_target_projects"] == ["proj-a"]
    assert record["deploy_images"] == [] and record["deploy_images_by_digest"] is None
    assert (record["approval_required"], record["approval_state"], record["approver"]) == (False, None, None)
    assert record["pushed_images"] == [] and record["step_images"][0]["resolved_digest"] is None


def test_the_commit_falls_back_to_the_builtin_substitution_and_a_missing_digest_is_counted():
    record = fetcher.build_record(TEST_BUILD)
    assert (record["source_kind"], record["source_repository"], record["source_ref"]) == ("none", "example/app", "feature")
    assert (record["source_commit"], record["source_commit_origin"]) == (SHA, "substitutions")
    assert record["images_requested"] == [f"{IMAGE}-test:pr"]
    assert record["pushed_images"] == [{"name": f"{IMAGE}-test:pr", "digest": None}]
    assert (record["pushed_image_count"], record["pushed_images_without_digest"]) == (1, 1)
    # "npm run deploy-..." is not a gcloud run deploy.
    assert record["deploys"] is False and record["deploy_kinds"] == [] and record["deploy_target_projects"] == []
    assert record["unpinned_step_images"] == ["node:20"]


def test_a_branch_name_is_not_a_commit():
    unresolved = fetcher.build_record({"id": "b", "source": {"gitSource": {
        "url": "https://oauth2:glpat-SECRETTOKEN@gitlab.com/example/app.git", "revision": "main"}}})
    assert (unresolved["source_kind"], unresolved["source_repository"]) == ("git", "https://gitlab.com/example/app.git")
    assert (unresolved["has_source_commit"], unresolved["source_ref"]) == (False, "main")
    asked = fetcher.build_record({"id": "b", "source": {"repoSource": {"repoName": "legacy", "commitSha": SHA,
                                                                    "branchName": "main"}}})
    assert (asked["source_kind"], asked["source_commit"], asked["source_commit_origin"]) == ("cloud_source_repository", SHA, "source")
    assert asked["source_repository"] == "legacy" and asked["source_ref"] == "main"


def test_deploy_steps_are_recognised_by_their_command():
    def kinds(*steps, project="p"):
        return fetcher.deploy_facts(list(steps), project)

    assert kinds({"name": "gcr.io/cloud-builders/kubectl", "args": ["apply", "-f", "k8s/"]})["deploy_kinds"] == ["kubernetes"]
    terraform = kinds({"name": "hashicorp/terraform:1.9", "args": ["-chdir=infra", "apply", "-auto-approve"]})
    # Terraform's target is in its configuration, so the build's own project is not assumed.
    assert (terraform["deploy_kinds"], terraform["deploy_target_projects"]) == (["terraform"], [])
    assert kinds({"name": "alpine", "script": "echo gcloud is nice; npm run deploy"})["deploys"] is False
    assert kinds({"name": "hashicorp/terraform:1.9", "args": ["plan"]})["deploys"] is False
    assert kinds({"name": "gcr.io/cloud-builders/gke-deploy", "args": ["run", "--filename=k8s"]})["deploys"] is True
    script = kinds({"name": "gcr.io/google.com/cloudsdktool/cloud-sdk", "script":
                    "#!/bin/bash\ngcloud beta run deploy api --image $IMG --project ${PROJECT_ID}\n"
                    "gcloud deploy releases create r1 --project=other-proj\n"})
    assert script["deploy_kinds"] == ["cloud_deploy", "cloud_run"]
    assert script["deploy_target_projects"] == ["other-proj", "p"]
    assert script["deploy_images"] == ["$IMG"] and script["deploy_images_by_digest"] is False
    assert kinds({"name": "gcr.io/cloud-builders/docker", "args": ["build", "."]}) == {
        "deploys": False, "deploy_kinds": [], "deploy_target_projects": [], "deploy_images": [],
        "deploy_images_by_digest": None}
    assert kinds({"name": "gcr.io/cloud-builders/gcloud", "args": ["run", "services", "list"]})["deploys"] is False


def test_the_newest_builds_are_kept_once_each():
    builds = _builds(MANUAL_BUILD, TEST_BUILD, APPROVED_BUILD, TEST_BUILD)
    kept, cut = fetcher.newest_builds(builds, 10)
    # 10:00:00.5 is after 10:00:00 although it sorts before it as text.
    assert ([b["id"] for b in kept], cut) == (["b-3", "b-2", "b-1"], False)
    kept, cut = fetcher.newest_builds(builds, 2)
    assert ([b["id"] for b in kept], cut) == (["b-3", "b-2"], True)


# --- pure transforms: Artifact Registry ---

def test_repository_records_say_whether_tags_are_immutable():
    immutable = fetcher.repository_record(IMMUTABLE_REPO)
    assert (immutable["name"], immutable["location"], immutable["format"]) == ("app", "us-east4", "DOCKER")
    assert immutable["standard_docker_repository"] is True and immutable["immutable_tags"] is True
    assert immutable["cmek"] is True and immutable["kms_key_name"].endswith("cryptoKeys/artifacts")
    assert (immutable["cleanup_policy_count"], immutable["cleanup_policy_dry_run"]) == (1, False)
    assert immutable["vulnerability_scanning_state"] == "SCANNING_ACTIVE"
    assert immutable["registry_uri"] == "us-east4-docker.pkg.dev/proj-a/app"

    mutable = fetcher.repository_record(MUTABLE_REPO)
    assert (mutable["name"], mutable["location"], mutable["mode"]) == ("gcr.io", "us", None)
    assert mutable["standard_docker_repository"] is True and mutable["immutable_tags"] is False
    assert mutable["cmek"] is False and mutable["cleanup_policy_count"] == 0

    remote = fetcher.repository_record(REMOTE_REPO)
    assert remote["standard_docker_repository"] is False and remote["immutable_tags"] is False
    assert "passwordSecretVersion" not in json.dumps(remote) and "example" not in json.dumps(remote)

    npm = fetcher.repository_record(NPM_REPO)
    assert npm["standard_docker_repository"] is False and npm["immutable_tags"] is None
    assert npm["cleanup_policy_dry_run"] is True


# --- pure transforms: summary ---

def test_summary_counts_and_is_documented(assert_summary_documented):
    builds, cut = fetcher.newest_builds(_builds(APPROVED_BUILD, MANUAL_BUILD, TEST_BUILD), 500)
    triggers = fetcher.with_build_activity(
        [fetcher.trigger_record(t) for t in (GITLAB_TRIGGER, INLINE_TRIGGER, GITHUB_TRIGGER, SOURCE_REPO_TRIGGER)], builds)
    repositories = [fetcher.repository_record(r) for r in (IMMUTABLE_REPO, MUTABLE_REPO, REMOTE_REPO, NPM_REPO)]
    summary = fetcher.summarize(
        triggers, builds, repositories, days_back=30, builds_since="2026-11-28T00:00:00+00:00", max_builds=500,
        cap_reached=cut, locations=["global", "us-east4"], registry_locations=2)
    assert summary == {
        "cloud_build_api_readable": True,
        "cloud_build_locations_read": ["global", "us-east4"],
        "artifact_registry_api_readable": True,
        "artifact_registry_locations_read": 2,
        "total_triggers": 4,
        "disabled_triggers": 1,
        "triggers_requiring_approval": 1,
        "triggers_without_approval": ["legacy", "staging-inline", "test-pull-requests"],
        "deploying_triggers": 2,
        "deploying_triggers_without_approval": ["staging-inline"],
        "all_deploying_triggers_require_approval": False,
        "triggers_with_unknown_deploy": 1,
        "unknown_deploy_triggers_without_approval": ["legacy"],
        "builds_window_days": 30,
        "builds_window_start": "2026-11-28T00:00:00+00:00",
        "max_builds": 500,
        "builds_read": 3,
        "builds_cap_reached": False,
        "builds_by_status": {"STATUS_UNKNOWN": 0, "PENDING": 0, "QUEUED": 0, "WORKING": 0, "SUCCESS": 2, "FAILURE": 1,
                             "INTERNAL_ERROR": 0, "TIMEOUT": 0, "CANCELLED": 0, "EXPIRED": 0},
        "triggered_builds": 2,
        "manual_builds": 1,
        "all_builds_triggered": False,
        "builds_with_source_commit": 2,
        "builds_without_source_commit": 1,
        "all_builds_have_source_commit": False,
        "builds_with_pushed_images": 2,
        "successful_builds_without_pushed_images": 0,
        "pushed_images": 2,
        "pushed_images_without_digest": 1,
        "all_pushed_images_have_digest": False,
        "builds_with_unpinned_step_images": 3,
        "all_step_images_pinned": False,
        "deploying_builds": 2,
        "deploying_builds_approved": 1,
        "deploying_builds_started_without_approval": 1,
        "all_started_deploying_builds_approved": False,
        "deploy_target_projects": ["prod-proj", "proj-a"],
        "deploying_builds_with_image_not_by_digest": 0,
        "total_repositories": 4,
        "docker_repositories": 2,
        "docker_repositories_with_immutable_tags": 1,
        "docker_repositories_with_mutable_tags": ["us/gcr.io"],
        "all_docker_repositories_immutable": False,
        "other_mode_docker_repositories": 1,
        "cmek_repositories": 1,
        "repositories_with_cleanup_policy": 1,
    }
    assert_summary_documented("gcp/cloud_build", summary)


def test_a_hardened_project_reads_true_and_an_empty_or_unread_one_reads_null():
    builds = _builds(APPROVED_BUILD)
    triggers = fetcher.with_build_activity([fetcher.trigger_record(GITLAB_TRIGGER)], builds)
    hardened = fetcher.summarize(triggers, builds, [fetcher.repository_record(IMMUTABLE_REPO)])
    for field in ("all_deploying_triggers_require_approval", "all_builds_triggered", "all_builds_have_source_commit",
                  "all_pushed_images_have_digest", "all_started_deploying_builds_approved",
                  "all_docker_repositories_immutable"):
        assert hardened[field] is True, field
    assert hardened["all_step_images_pinned"] is False

    verdicts = ("all_deploying_triggers_require_approval", "all_builds_triggered", "all_builds_have_source_commit",
                "all_pushed_images_have_digest", "all_step_images_pinned", "all_started_deploying_builds_approved",
                "all_docker_repositories_immutable")
    empty = fetcher.summarize([], [], [])
    unread = fetcher.summarize([], [], [], cloud_build_readable=False, registry_readable=False)
    for field in verdicts:
        assert empty[field] is None and unread[field] is None, field
    assert unread["cloud_build_api_readable"] is False and unread["artifact_registry_api_readable"] is False
    odd = fetcher.summarize([], [{**fetcher.build_record(MANUAL_BUILD), "status": "SOMETHING_NEW"}], [])
    assert odd["builds_by_status"]["STATUS_UNKNOWN"] == 1 and sum(odd["builds_by_status"].values()) == 1


# --- main() through the discovery client (needs the gcp extra) ---

CB = r"cloudbuild\.googleapis\.com"
AR = r"artifactregistry\.googleapis\.com"


def _route_registry(fake, *east4):
    fake.on(AR + r"/v1/projects/proj-a/locations\?", {"locations": [{"locationId": "us"}, {"locationId": "us-east4"}]})
    fake.on(AR + r"/v1/projects/proj-a/locations/us-east4/repositories", *(east4 or ({"repositories": [IMMUTABLE_REPO]},)))
    fake.on(AR + r"/v1/projects/proj-a/locations/us/repositories", {"repositories": [MUTABLE_REPO]})


def _route_cloud_build(fake):
    fake.on(CB + r"/v2/projects/proj-a/locations\?", {"locations": [{"locationId": "us-east4"}]})
    fake.on(CB + r"/v1/projects/proj-a/locations/global/triggers",
            {"triggers": [INLINE_TRIGGER], "nextPageToken": "page2"}, {"triggers": [GITHUB_TRIGGER]})
    fake.on(CB + r"/v1/projects/proj-a/locations/us-east4/triggers", {"triggers": [GITLAB_TRIGGER]})
    fake.on(CB + r"/v1/projects/proj-a/locations/global/builds", {"builds": [TEST_BUILD, MANUAL_BUILD]})
    fake.on(CB + r"/v1/projects/proj-a/locations/us-east4/builds", {"builds": [APPROVED_BUILD]})


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for trigger in (GITLAB_TRIGGER, INLINE_TRIGGER, GITHUB_TRIGGER, WEBHOOK_TRIGGER, SOURCE_REPO_TRIGGER):
        assert unknown_fields("cloudbuild", "v1", "BuildTrigger", trigger) == []
    for build in (APPROVED_BUILD, MANUAL_BUILD, TEST_BUILD):
        assert unknown_fields("cloudbuild", "v1", "Build", build) == []
    for repository in (IMMUTABLE_REPO, MUTABLE_REPO, REMOTE_REPO, NPM_REPO):
        assert unknown_fields("artifactregistry", "v1", "Repository", repository) == []
    assert unknown_fields("cloudbuild", "v2", "Location", {"locationId": "us-east4"}) == []
    assert unknown_fields("artifactregistry", "v1", "Location", {"locationId": "us-east4"}) == []


def test_main_reads_every_location_and_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    _route_cloud_build(gcp_fake)
    _route_registry(gcp_fake)
    for name in ("GCP_CLOUD_BUILD_DAYS_BACK", "GCP_CLOUD_BUILD_MAX_BUILDS", "GCP_CLOUD_BUILD_REGIONS"):
        monkeypatch.delenv(name, raising=False)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    calls = [c.split("googleapis.com")[1].split("?")[0] for c in gcp_fake.calls]
    assert calls == [
        "/v1/projects/proj-a/locations/global/triggers",
        "/v1/projects/proj-a/locations/global/triggers",
        "/v2/projects/proj-a/locations",
        "/v1/projects/proj-a/locations/global/builds",
        "/v1/projects/proj-a/locations/us-east4/triggers",
        "/v1/projects/proj-a/locations/us-east4/builds",
        "/v1/projects/proj-a/locations",
        "/v1/projects/proj-a/locations/us/repositories",
        "/v1/projects/proj-a/locations/us-east4/repositories",
    ]
    assert "pageToken=page2" in gcp_fake.calls[1]
    assert "filter=create_time%3E%22" in gcp_fake.calls[3] and "T00%3A00%3A00%2B00%3A00%22" in gcp_fake.calls[3]
    assert "pageSize=100" in gcp_fake.calls[3]

    results = evidence["results"]
    assert [(t["location"], t["name"], t["deploys"]) for t in results["triggers"]] == [
        ("global", "staging-inline", True), ("global", "test-pull-requests", False), ("us-east4", "deploy-prod", True)]
    assert [b["id"] for b in results["builds"]] == ["b-3", "b-2", "b-1"]
    assert [r["name"] for r in results["repositories"]] == ["app", "gcr.io"]
    summary = evidence["summary"]
    assert summary["cloud_build_api_readable"] is True and summary["artifact_registry_api_readable"] is True
    assert summary["cloud_build_locations_read"] == ["global", "us-east4"]
    assert summary["artifact_registry_locations_read"] == 2
    assert (summary["total_triggers"], summary["builds_read"], summary["total_repositories"]) == (3, 3, 2)
    assert summary["builds_cap_reached"] is False and summary["max_builds"] == 500 and summary["builds_window_days"] == 30
    assert summary["builds_window_start"].endswith("T00:00:00+00:00")
    assert summary["deploying_triggers_without_approval"] == ["staging-inline"]
    _no_secrets(evidence)
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_cloud_build_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_configured_regions_replace_the_location_list_and_the_cap_keeps_the_newest(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/global/triggers", {})
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/us-east4/triggers", {"triggers": [GITLAB_TRIGGER]})
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/global/builds",
                {"builds": [TEST_BUILD, MANUAL_BUILD], "nextPageToken": "older"}, {"builds": [{"id": "never-read"}]})
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/us-east4/builds", {"builds": [APPROVED_BUILD]})
    _route_registry(gcp_fake)
    monkeypatch.setenv("GCP_CLOUD_BUILD_REGIONS", "us-east4")
    monkeypatch.setenv("GCP_CLOUD_BUILD_MAX_BUILDS", "1")
    monkeypatch.setenv("GCP_CLOUD_BUILD_DAYS_BACK", "7")
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert not any("/v2/" in call for call in gcp_fake.calls)
    assert not any("pageToken=older" in call for call in gcp_fake.calls)
    summary = evidence["summary"]
    assert [b["id"] for b in evidence["results"]["builds"]] == ["b-3"]
    assert (summary["builds_read"], summary["builds_cap_reached"], summary["max_builds"]) == (1, True, 1)
    assert summary["builds_window_days"] == 7 and summary["cloud_build_locations_read"] == ["global", "us-east4"]
    gcp_fake.assert_clean(capped=("locations/global/builds",))  # the cap stops this list early


def test_apis_that_were_never_enabled_are_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB, service_disabled("cloudbuild.googleapis.com"))
    gcp_fake.on(AR, service_disabled("artifactregistry.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 2
    summary = evidence["summary"]
    assert summary["cloud_build_api_readable"] is False and summary["artifact_registry_api_readable"] is False
    assert summary["total_triggers"] == 0 and summary["all_docker_repositories_immutable"] is None
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "cloudbuild.projects.locations.triggers.list (global)", "artifactregistry.projects.locations.list"]


def test_cloud_build_off_still_reads_the_repositories(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB, service_disabled("cloudbuild.googleapis.com"))
    _route_registry(gcp_fake)
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["summary"]["cloud_build_api_readable"] is False
    assert evidence["summary"]["artifact_registry_api_readable"] is True and evidence["summary"]["total_repositories"] == 2


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB, permission_denied("cloudbuild.builds.list"))
    gcp_fake.on(AR, permission_denied("artifactregistry.locations.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "cloudbuild.projects.locations.triggers.list (global)" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "cloudbuild.projects.locations.triggers.list (global)", "artifactregistry.projects.locations.list"]
    assert evidence["summary"]["cloud_build_api_readable"] is False
    assert evidence["summary"]["artifact_registry_api_readable"] is False


def test_a_region_that_fails_part_way_keeps_no_partial_cloud_build_data(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/us-east4/builds", permission_denied("cloudbuild.builds.list"))
    _route_cloud_build(gcp_fake)
    _route_registry(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"]["triggers"] == [] and evidence["results"]["builds"] == []
    assert evidence["summary"]["cloud_build_api_readable"] is False and evidence["summary"]["builds_read"] == 0
    assert evidence["summary"]["all_builds_triggered"] is None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "cloudbuild.projects.locations.builds.list (us-east4)"]
    # Artifact Registry was read to the end, so its list stands.
    assert evidence["summary"]["artifact_registry_api_readable"] is True and len(evidence["results"]["repositories"]) == 2


def test_a_repository_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    _route_cloud_build(gcp_fake)
    _route_registry(gcp_fake, {"repositories": [IMMUTABLE_REPO], "nextPageToken": "page2"},
                    permission_denied("artifactregistry.repositories.list"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["repositories"] == []
    assert evidence["summary"]["artifact_registry_api_readable"] is False
    assert evidence["summary"]["all_docker_repositories_immutable"] is None
    assert evidence["summary"]["cloud_build_api_readable"] is True and evidence["summary"]["total_triggers"] == 3


def test_an_unusable_setting_fails_before_any_call(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setenv("GCP_CLOUD_BUILD_DAYS_BACK", "soon")
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and gcp_fake.calls == []
    assert status["code"] == "bad_config" and "GCP_CLOUD_BUILD_DAYS_BACK" in status["error"]
    assert evidence["summary"]["cloud_build_api_readable"] is False


# --- review r2: states that made a verdict read true or a deploy go unseen ---

def test_an_unapproved_trigger_that_may_deploy_keeps_the_approval_verdict_from_reading_true():
    # deploy-prod is known to deploy and requires approval. legacy keeps its build config in the repository, started
    # no build in the window and requires no approval: whether it deploys is unknown, so "all" is unknown too.
    builds = _builds(APPROVED_BUILD)
    triggers = fetcher.with_build_activity(
        [fetcher.trigger_record(GITLAB_TRIGGER), fetcher.trigger_record(SOURCE_REPO_TRIGGER)], builds)
    summary = fetcher.summarize(triggers, builds, [])
    assert summary["deploying_triggers_without_approval"] == []
    assert summary["unknown_deploy_triggers_without_approval"] == ["legacy"]
    assert summary["all_deploying_triggers_require_approval"] is None
    # The same unknown trigger with approval on no longer stands in the way.
    gated = fetcher.with_build_activity(
        [fetcher.trigger_record(GITLAB_TRIGGER),
         fetcher.trigger_record({**SOURCE_REPO_TRIGGER, "approvalConfig": {"approvalRequired": True}})], builds)
    summary = fetcher.summarize(gated, builds, [])
    assert summary["unknown_deploy_triggers_without_approval"] == []
    assert summary["all_deploying_triggers_require_approval"] is True
    # A known unapproved deploy is still a plain false.
    open_deploy = fetcher.with_build_activity(
        [fetcher.trigger_record(INLINE_TRIGGER), fetcher.trigger_record(SOURCE_REPO_TRIGGER)], [])
    assert fetcher.summarize(open_deploy, [], [])["all_deploying_triggers_require_approval"] is False


def test_kubectl_and_helm_deploys_are_seen_with_flags_before_the_command():
    def kinds(*steps):
        return fetcher.deploy_facts(list(steps), "p")["deploy_kinds"]

    assert kinds({"name": "gcr.io/cloud-builders/kubectl", "args": ["-n", "prod", "apply", "-f", "k8s/"]}) == ["kubernetes"]
    assert kinds({"name": "bitnami/kubectl:1.31", "args": ["--namespace=prod", "set", "image", "deploy/api", "api=img"]}) == [
        "kubernetes"]
    assert kinds({"name": "alpine", "script": "kubectl --context c --namespace n rollout restart deploy/api"}) == ["kubernetes"]
    assert kinds({"name": "alpine/helm:3", "args": ["--namespace", "prod", "upgrade", "--install", "api", "./chart"]}) == [
        "kubernetes"]
    assert kinds({"name": "alpine/helm:3", "args": ["-n", "prod", "--kube-insecure-skip-tls-verify", "install", "api", "."]}) == [
        "kubernetes"]
    # Commands that read, or that install something other than a release, are still not deploys.
    assert kinds({"name": "gcr.io/cloud-builders/kubectl", "args": ["-n", "prod", "get", "pods"]}) == []
    assert kinds({"name": "alpine/helm:3", "args": ["plugin", "install", "https://example.com/helm-diff"]}) == []
    assert kinds({"name": "alpine/helm:3", "args": ["repo", "add", "stable", "https://charts.example.com"]}) == []
    assert kinds({"name": "alpine", "script": "kubectl get deploy -n prod; echo apply later"}) == []


def test_a_reached_cap_does_not_let_the_builds_read_speak_for_the_ones_left_out():
    builds = _builds({**APPROVED_BUILD, "steps": [APPROVED_BUILD["steps"][1] | {
        "name": f"gcr.io/google.com/cloudsdktool/cloud-sdk@{DIGEST}"}]})
    triggers = fetcher.with_build_activity([fetcher.trigger_record(GITLAB_TRIGGER)], builds)
    verdicts = ("all_builds_triggered", "all_builds_have_source_commit", "all_pushed_images_have_digest",
                "all_step_images_pinned", "all_started_deploying_builds_approved")
    whole = fetcher.summarize(triggers, builds, [], cap_reached=False)
    cut = fetcher.summarize(triggers, builds, [], cap_reached=True)
    for field in verdicts:
        assert whole[field] is True, field
        assert cut[field] is None, field
    # A failure among the builds read is a failure whatever was left out.
    bad = fetcher.summarize([], _builds(MANUAL_BUILD), [], cap_reached=True)
    assert bad["all_builds_triggered"] is False and bad["all_builds_have_source_commit"] is False
    assert bad["all_started_deploying_builds_approved"] is False


def test_a_reached_cap_leaves_a_trigger_with_no_deploying_build_unknown_not_cleared():
    triggers = [fetcher.trigger_record(GITHUB_TRIGGER), fetcher.trigger_record(INLINE_TRIGGER)]
    builds = _builds(TEST_BUILD)
    whole = {t["name"]: t["deploys"] for t in fetcher.with_build_activity(triggers, builds)}
    cut = {t["name"]: t["deploys"] for t in fetcher.with_build_activity(triggers, builds, builds_complete=False)}
    assert whole == {"test-pull-requests": False, "staging-inline": True}
    # The builds left out may hold the one that deploys; a config written on the trigger is known either way.
    assert cut == {"test-pull-requests": None, "staging-inline": True}


def test_a_repository_the_api_sends_in_an_unexpected_shape_fails_the_run_and_still_writes_evidence(
        gcp_fake, monkeypatch, tmp_path):
    _route_cloud_build(gcp_fake)
    _route_registry(gcp_fake, {"repositories": [{"name": 7, "format": "DOCKER"}]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert evidence["results"]["repositories"] == []
    assert evidence["summary"]["artifact_registry_api_readable"] is False


def test_main_says_when_the_cap_was_reached_and_holds_back_the_build_verdicts(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/global/triggers", {"triggers": [GITHUB_TRIGGER]})
    gcp_fake.on(CB + r"/v1/projects/proj-a/locations/global/builds",
                {"builds": [TEST_BUILD, {**TEST_BUILD, "id": "b-0", "createTime": "2026-12-01T00:00:00Z"}]})
    _route_registry(gcp_fake)
    monkeypatch.setenv("GCP_CLOUD_BUILD_REGIONS", "global")
    monkeypatch.setenv("GCP_CLOUD_BUILD_MAX_BUILDS", "1")
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    summary = evidence["summary"]
    assert (summary["builds_read"], summary["builds_cap_reached"]) == (1, True)
    assert summary["all_builds_triggered"] is None and summary["all_builds_have_source_commit"] is None
    assert [t["deploys"] for t in evidence["results"]["triggers"]] == [None]
    assert summary["triggers_with_unknown_deploy"] == 1


def test_no_secret_bearing_field_of_a_build_or_trigger_reaches_the_records():
    leaky_build = {
        **APPROVED_BUILD,
        "statusDetail": "step 2 failed: curl -H 'Authorization: Bearer hunter2'",
        "failureInfo": {"type": "USER_BUILD_STEP", "detail": "token glpat-SECRETTOKEN was rejected"},
        "secrets": [{"kmsKeyName": "projects/p/locations/l/keyRings/r/cryptoKeys/k", "secretEnv": {"TOKEN": "aHVudGVyMg=="}}],
        "availableSecrets": {"inline": [{"kmsKeyName": "k", "envMap": {"TOKEN": "aHVudGVyMg=="}}],
                             "secretManager": [{"env": "TOKEN", "versionName": "projects/p/secrets/s3cr3t-token-value/versions/1"}]},
        "steps": [{"name": "gcr.io/google.com/cloudsdktool/cloud-sdk", "entrypoint": "bash", "secretEnv": ["TOKEN"],
                   "script": "echo hunter2 | docker login -u _ --password-stdin\n"
                             "gcloud run deploy api --image \"us-docker.pkg.dev/p/r/api:1\" --project='prod-proj' "
                             "--set-secrets=TOKEN=hunter2:latest --update-env-vars KEY=s3cr3t-token-value",
                   "env": ["PLAIN=hunter2"]}],
        "logUrl": "https://console.cloud.google.com/cloud-build/builds/b-3?token=hunter2",
        "source": {"gitSource": {"url": "https://oauth2:glpat-SECRETTOKEN@gitlab.com/example/app.git", "revision": SHA}},
        "sourceProvenance": {},
    }
    assert unknown_fields("cloudbuild", "v1", "Build", leaky_build) == []
    record = fetcher.build_record(leaky_build)
    _no_secrets(record)
    assert "aHVudGVyMg" not in json.dumps(record)
    assert record["source_repository"] == "https://gitlab.com/example/app.git" and record["source_commit"] == SHA
    assert (record["deploy_target_projects"], record["deploy_images"]) == (["prod-proj"], ["us-docker.pkg.dev/p/r/api:1"])
    assert record["failure_type"] == "USER_BUILD_STEP" and record["env_names"] == ["GLOBAL_TOKEN", "PLAIN"]

    leaky_trigger = {
        **INLINE_TRIGGER,
        "build": {**INLINE_TRIGGER["build"], "secrets": leaky_build["secrets"],
                  "availableSecrets": leaky_build["availableSecrets"],
                  "options": {"env": ["TOKEN=hunter2"], "secretEnv": ["TOKEN"]}},
        "webhookConfig": {"secret": "projects/proj-a/secrets/hook/versions/1"},
        "gitFileSource": {"path": "ci.yaml", "uri": "https://oauth2:glpat-SECRETTOKEN@gitlab.com/example/ci.git"},
    }
    assert unknown_fields("cloudbuild", "v1", "BuildTrigger", leaky_trigger) == []
    record = fetcher.trigger_record(leaky_trigger)
    _no_secrets(record)
    assert "aHVudGVyMg" not in json.dumps(record)
    assert record["build_config_repository"] == "https://gitlab.com/example/ci.git"
