#!/usr/bin/env python3
"""Cloud Build triggers and recent builds in one project, and its Artifact Registry repositories."""

import logging
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    dig,
    first,
    list_all,
    location_ids,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_build")

# Cloud Build accepts only cloud-platform, which Artifact Registry's list methods accept too.
SCOPES = [CLOUD_PLATFORM_SCOPE]

DEFAULT_DAYS_BACK = 30
DEFAULT_MAX_BUILDS = 500
BUILD_PAGE_SIZE = 100
GLOBAL = "global"

BUILD_STATUSES = ("STATUS_UNKNOWN", "PENDING", "QUEUED", "WORKING", "SUCCESS", "FAILURE", "INTERNAL_ERROR", "TIMEOUT",
                  "CANCELLED", "EXPIRED")

# Google's built-in substitutions that identify the source. Only these keep their value; every other one is a name.
SOURCE_SUBSTITUTIONS = ("BRANCH_NAME", "COMMIT_SHA", "REF_NAME", "REPO_FULL_NAME", "REPO_NAME", "REVISION_ID", "SHORT_SHA",
                        "TAG_NAME", "TRIGGER_BUILD_CONFIG_PATH", "TRIGGER_NAME")

_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_GCLOUD = r"\bgcloud\b[^\n;|&]*?\b"
# Flags between a tool and its command, as in kubectl -n prod apply. A flag's value may be the next word.
_FLAGS = r"(?:\s+-{1,2}[A-Za-z][\w-]*(?:=\S+|\s+[^-\s]\S*)?)*?\s+"
# What counts as a deploy step: the command a step runs, read from its image, entrypoint, arguments and script.
DEPLOY_KINDS = (
    ("cloud_run", re.compile(_GCLOUD + r"run\s+(?:deploy|(?:services|jobs)\s+(?:deploy|update|replace))\b")),
    ("cloud_functions", re.compile(_GCLOUD + r"functions\s+deploy\b")),
    ("app_engine", re.compile(_GCLOUD + r"app\s+deploy\b")),
    ("cloud_deploy", re.compile(_GCLOUD + r"deploy\s+releases\s+(?:create|promote)\b")),
    ("kubernetes", re.compile(
        r"\b(?:kubectl" + _FLAGS + r"(?:apply|replace|patch|set\s+image|rollout\s+restart)|gke-deploy\s+(?:run|apply)"
        r"|helm" + _FLAGS + r"(?:upgrade|install))\b")),
    ("terraform", re.compile(r"\b(?:terraform|tofu|terragrunt)\s+(?:-chdir=\S+\s+)?apply\b")),
    ("firebase", re.compile(r"\bfirebase\s+deploy\b")),
)
# gcloud deploys to the build's own project unless the step names another.
GCLOUD_DEPLOY_KINDS = {"cloud_run", "cloud_functions", "app_engine", "cloud_deploy"}
_PROJECT_FLAG = re.compile(r"""--project(?:=|\s+)["']?([A-Za-z0-9${}_:.\-]+)""")
_IMAGE_FLAG = re.compile(r"""--image(?:=|\s+)["']?([A-Za-z0-9${}_:.\-/@]+)""")
_PROJECT_ID_REFERENCE = re.compile(r"\$\{?PROJECT_ID\}?")


class InvalidArgument(ValueError):
    """A setting the fetcher cannot use; the name maps the failure to bad_config."""


# --- pure transforms: settings and time ---

def whole_number(name: str, raw, default: int) -> int:
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        value = 0
    if value < 1:
        raise InvalidArgument(f"{name} must be a whole number of 1 or more, got {raw!r}")
    return value


def region_list(raw) -> list[str]:
    """The regions named in GCP_CLOUD_BUILD_REGIONS, in order, each once; empty when unset."""
    return list(dict.fromkeys(str(raw or "").replace(",", " ").split()))


def window_start(now: datetime, days_back: int) -> str:
    """Midnight UTC `days_back` days before `now`, so runs on the same day read the same window."""
    start = (now.astimezone(timezone.utc) - timedelta(days=days_back)).replace(hour=0, minute=0, second=0, microsecond=0)
    return start.strftime("%Y-%m-%dT%H:%M:%S+00:00")


def _time_key(timestamp) -> tuple[str, str]:
    """Sort key for an RFC 3339 UTC timestamp whatever its fraction length."""
    whole, _, fraction = str(timestamp or "").rstrip("Z").partition(".")
    return whole, fraction.ljust(9, "0")


def without_credentials(url):
    """A repository URL with any user:password@ part removed; anything else unchanged."""
    return re.sub(r"^([A-Za-z][A-Za-z0-9+.\-]*://)[^/@]*@", r"\1", url) if isinstance(url, str) else url


def _location(resource_name, fallback) -> str | None:
    parts = str(resource_name or "").split("/")
    return parts[3] if len(parts) > 3 and parts[2] == "locations" else fallback


# --- pure transforms: build steps ---

def _step_text(step: dict) -> str:
    tool = str(step.get("name") or "").rsplit("/", 1)[-1].split("@")[0].split(":")[0]
    parts = [tool, step.get("entrypoint"), *(step.get("args") or []), step.get("script")]
    return " ".join(str(p) for p in parts if p)


def deploy_facts(steps: list[dict], project_id=None) -> dict:
    """Which steps deploy, where to and which images, read from the step text. The text itself is never returned."""
    kinds, projects, images = set(), set(), set()
    for step in steps or []:
        text = _step_text(step)
        matched = {kind for kind, pattern in DEPLOY_KINDS if pattern.search(text)}
        if not matched:
            continue
        kinds |= matched
        flags = [_PROJECT_ID_REFERENCE.sub(project_id, f) if project_id else f for f in _PROJECT_FLAG.findall(text)]
        projects |= set(flags) if flags else ({project_id} if project_id and matched & GCLOUD_DEPLOY_KINDS else set())
        images |= set(_IMAGE_FLAG.findall(text))
    return {
        "deploys": bool(kinds),
        "deploy_kinds": sorted(kinds),
        "deploy_target_projects": sorted(projects),
        "deploy_images": sorted(images),
        "deploy_images_by_digest": all("@sha256:" in i for i in images) if images else None,
    }


def step_images(steps: list[dict], resolved: list | None = None) -> list[dict]:
    """The builder image of each step, in step order, with whether the build config pins it by digest."""
    resolved = resolved or []
    return [
        {
            "image": step.get("name"),
            "pinned_by_digest": "@sha256:" in str(step.get("name") or ""),
            "resolved_digest": (resolved[i] or None) if i < len(resolved) else None,
        }
        for i, step in enumerate(steps or [])
    ]


def env_names(build: dict) -> list[str]:
    """Names of the environment variables the build sets. Values can hold secrets and are dropped."""
    entries = list(dig(build, "options", "env") or [])
    for step in first(build, "steps") or []:
        entries += step.get("env") or []
    return sorted({str(e).split("=", 1)[0] for e in entries if e})


# --- pure transforms: triggers ---

def _trigger_source(trigger: dict) -> dict:
    """Where a trigger listens: the kind of connection, the repository and the branch, tag or pull request filter."""
    github = first(trigger, "github")
    repo_event = first(trigger, "repositoryEventConfig")
    dev_connect = first(trigger, "developerConnectEventConfig")
    template = first(trigger, "triggerTemplate")
    bitbucket = first(trigger, "bitbucketServerTriggerConfig")
    to_build = first(trigger, "sourceToBuild") or {}
    event = github or repo_event or dev_connect or bitbucket or {}
    push, pull = event.get("push"), event.get("pullRequest")
    filters = push or pull or template or {}

    if github is not None:
        kind, repo_type = "github", "GITHUB"
        repository = "/".join(p for p in (github.get("owner"), github.get("name")) if p) or None
    elif repo_event is not None:
        kind, repo_type, repository = "repository_connection", repo_event.get("repositoryType"), repo_event.get("repository")
    elif dev_connect is not None:
        kind, repo_type = "developer_connect", dev_connect.get("gitRepositoryLinkType")
        repository = dev_connect.get("gitRepositoryLink")
    elif template is not None:
        kind, repo_type = "cloud_source_repository", "CLOUD_SOURCE_REPOSITORIES"
        repository = "/".join(p for p in (template.get("projectId"), template.get("repoName")) if p) or None
    elif bitbucket is not None:
        kind, repo_type = "bitbucket_server", "BITBUCKET_SERVER"
        repository = "/".join(p for p in (bitbucket.get("projectKey"), bitbucket.get("repoSlug")) if p) or None
    else:
        kind = ("pubsub" if first(trigger, "pubsubConfig") is not None
                else "webhook" if first(trigger, "webhookConfig") is not None
                else "manual" if to_build or first(trigger, "eventType") == "MANUAL" else "unknown")
        repo_type = to_build.get("repoType")
        repository = without_credentials(to_build.get("uri")) or to_build.get("repository")
    return {
        "source_kind": kind,
        "repository": repository,
        "repository_type": repo_type,
        "source_event": "push" if push or template else "pull_request" if pull else None,
        "branch_filter": filters.get("branch") or filters.get("branchName"),
        "tag_filter": filters.get("tag") or filters.get("tagName"),
        "invert_regex": bool(filters.get("invertRegex")),
        "pull_request_comment_control": (pull or {}).get("commentControl"),
        "source_to_build_ref": to_build.get("ref"),
    }


def _trigger_build_config(trigger: dict) -> dict:
    """Where the build steps come from. An inline build keeps its step images and count, never its arguments."""
    inline = first(trigger, "build")
    git_file = first(trigger, "gitFileSource") or {}
    filename = first(trigger, "filename")
    if inline is not None:
        kind = "inline"
    elif filename or git_file.get("path"):
        kind = "file"
    elif first(trigger, "autodetect"):
        kind = "autodetect"
    else:
        kind = "unknown"
    steps = (inline or {}).get("steps") or []
    facts = deploy_facts(steps)
    return {
        "build_config_kind": kind,
        "build_config_path": filename or git_file.get("path"),
        "build_config_repository": without_credentials(git_file.get("uri")) or git_file.get("repository"),
        "build_config_revision": git_file.get("revision"),
        "inline_step_count": len(steps) if inline is not None else None,
        "inline_step_images": [s.get("name") for s in steps],
        "inline_images": sorted(set((inline or {}).get("images") or []) | set(dig(inline, "artifacts", "images") or [])),
        "inline_deploy_kinds": facts["deploy_kinds"],
    }


def trigger_record(trigger: dict, location: str | None = None) -> dict:
    """Normalize one BuildTrigger. Substitutions keep their names only."""
    account = first(trigger, "serviceAccount")
    return {
        "name": first(trigger, "name"),
        "id": first(trigger, "id"),
        "resource_name": first(trigger, "resourceName"),
        "location": _location(first(trigger, "resourceName"), location),
        "description": first(trigger, "description"),
        "disabled": bool(first(trigger, "disabled")),
        "create_time": first(trigger, "createTime"),
        "tags": sorted(first(trigger, "tags") or []),
        "event_type": first(trigger, "eventType"),
        **_trigger_source(trigger),
        "included_files": sorted(first(trigger, "includedFiles") or []),
        "ignored_files": sorted(first(trigger, "ignoredFiles") or []),
        "has_filter": bool(first(trigger, "filter")),
        **_trigger_build_config(trigger),
        "service_account": account,
        "service_account_email": basename(account),
        "uses_default_service_account": not account,
        "approval_required": bool(dig(trigger, "approvalConfig", "approvalRequired")),
        "substitution_names": sorted({*(first(trigger, "substitutions") or {}), *(dig(trigger, "build", "substitutions") or {})}),
        "webhook_secret_version": dig(trigger, "webhookConfig", "secret"),
        "pubsub_topic": dig(trigger, "pubsubConfig", "topic"),
        "recent_build_count": 0,
        "recent_deploying_build_count": 0,
        "deploys": None,
    }


def with_build_activity(triggers: list[dict], builds: list[dict], *, builds_complete: bool = True) -> list[dict]:
    """Each trigger with its recent builds counted, and whether it deploys: True, False, or None when nothing shows it.

    `builds_complete` is False when the cap left builds of the window out: builds that show no deploy then prove nothing.
    """
    out = []
    for trigger in triggers:
        mine = [b for b in builds if trigger["id"] and b["trigger_id"] == trigger["id"]]
        deploying = sum(1 for b in mine if b["deploys"])
        if trigger["inline_deploy_kinds"] or deploying:
            deploys = True
        elif trigger["build_config_kind"] == "inline" or (mine and builds_complete):
            deploys = False
        else:
            deploys = None
        out.append({**trigger, "recent_build_count": len(mine), "recent_deploying_build_count": deploying,
                    "deploys": deploys})
    return out


# --- pure transforms: builds ---

def _build_source(build: dict) -> dict:
    """The repository and commit a build was made from, preferring what Cloud Build resolved over what was asked for."""
    source = first(build, "source") or {}
    provenance = first(build, "sourceProvenance") or {}
    subs = first(build, "substitutions") or {}
    repo = provenance.get("resolvedRepoSource") or source.get("repoSource")
    git = provenance.get("resolvedGitSource") or source.get("gitSource")
    connected = provenance.get("resolvedConnectedRepository") or source.get("connectedRepository")
    dev_connect = source.get("developerConnectConfig")
    storage = provenance.get("resolvedStorageSource") or source.get("storageSource")
    manifest = provenance.get("resolvedStorageSourceManifest") or source.get("storageSourceManifest")

    kind, repository, revision, ref, storage_object = "none", None, None, None, None
    if repo:
        kind, revision = "cloud_source_repository", repo.get("commitSha")
        repository = "/".join(p for p in (repo.get("projectId"), repo.get("repoName")) if p) or None
        ref = repo.get("branchName") or repo.get("tagName")
    elif git:
        kind, repository, revision = "git", without_credentials(git.get("url")), git.get("revision")
    elif connected:
        kind, repository, revision = "repository_connection", connected.get("repository"), connected.get("revision")
    elif dev_connect:
        kind, repository, revision = "developer_connect", dev_connect.get("gitRepositoryLink"), dev_connect.get("revision")
    elif storage or manifest:
        found = storage or manifest
        kind = "storage_object" if storage else "storage_manifest"
        generation = f"#{found['generation']}" if found.get("generation") else ""
        storage_object = f"gs://{found.get('bucket')}/{found.get('object')}{generation}"

    resolved = bool(provenance.get("resolvedRepoSource") or provenance.get("resolvedGitSource")
                    or provenance.get("resolvedConnectedRepository"))
    candidates = (
        ("source_provenance" if resolved else "source", revision),
        ("substitutions", subs.get("COMMIT_SHA") or subs.get("REVISION_ID")),
    )
    origin, commit = next(((o, c) for o, c in candidates if c and _COMMIT.match(str(c))), (None, None))
    if revision and not _COMMIT.match(str(revision)):
        ref = ref or revision
    return {
        "source_kind": kind,
        "source_repository": repository or subs.get("REPO_FULL_NAME") or subs.get("REPO_NAME"),
        "source_ref": ref or subs.get("REF_NAME") or subs.get("BRANCH_NAME") or subs.get("TAG_NAME"),
        "source_storage_object": storage_object,
        "source_commit": commit,
        "source_commit_origin": origin,
        "has_source_commit": commit is not None,
    }


def build_record(build: dict, location: str | None = None) -> dict:
    """Normalize one Build. Step arguments, scripts, environment values and substitution values are dropped."""
    steps = first(build, "steps") or []
    results = first(build, "results") or {}
    subs = first(build, "substitutions") or {}
    approval = first(build, "approval") or {}
    decision = approval.get("result") or {}
    pushed = sorted(
        ({"name": i.get("name"), "digest": i.get("digest") or None} for i in results.get("images") or []),
        key=lambda i: (i["name"] or "", i["digest"] or ""),
    )
    images = step_images(steps, results.get("buildStepImages"))
    trigger_id = first(build, "buildTriggerId")
    return {
        "id": first(build, "id"),
        "resource_name": first(build, "name"),
        "location": _location(first(build, "name"), location),
        "project_id": first(build, "projectId"),
        "status": first(build, "status"),
        "failure_type": dig(build, "failureInfo", "type"),
        "create_time": first(build, "createTime"),
        "start_time": first(build, "startTime"),
        "finish_time": first(build, "finishTime"),
        "trigger_id": trigger_id,
        "triggered": bool(trigger_id),
        "trigger_name": subs.get("TRIGGER_NAME"),
        **_build_source(build),
        "source_substitutions": {k: subs[k] for k in SOURCE_SUBSTITUTIONS if k in subs},
        "substitution_names": sorted(subs),
        "env_names": env_names(build),
        "images_requested": sorted(set(first(build, "images") or []) | set(dig(build, "artifacts", "images") or [])),
        "pushed_images": pushed,
        "pushed_image_count": len(pushed),
        "pushed_images_without_digest": sum(1 for i in pushed if not i["digest"]),
        "step_count": len(steps),
        "step_images": images,
        "unpinned_step_images": sorted({i["image"] for i in images if i["image"] and not i["pinned_by_digest"]}),
        **deploy_facts(steps, first(build, "projectId")),
        "approval_required": bool(dig(approval, "config", "approvalRequired")),
        "approval_state": approval.get("state"),
        "approval_decision": decision.get("decision"),
        "approver": decision.get("approverAccount"),
        "approval_time": decision.get("approvalTime"),
        "approval_comment": decision.get("comment"),
        "approval_url": decision.get("url"),
        "service_account": first(build, "serviceAccount"),
        "requested_verify_option": dig(build, "options", "requestedVerifyOption"),
        "worker_pool": dig(build, "options", "pool", "name"),
    }


def newest_builds(builds: list[dict], limit: int) -> tuple[list[dict], bool]:
    """The newest `limit` builds, each once, newest first, and whether any were left out."""
    unique = list({b.get("id") or b.get("resource_name"): b for b in builds}.values())
    ordered = sorted(unique, key=lambda b: (_time_key(b.get("create_time")), b.get("id") or ""), reverse=True)
    return ordered[:limit], len(ordered) > limit


# --- pure transforms: Artifact Registry ---

def repository_record(repository: dict) -> dict:
    """Normalize one Repository. Immutable tags apply to a Docker repository that stores images itself (standard mode)."""
    name = first(repository, "name")
    fmt, mode = first(repository, "format"), first(repository, "mode")
    docker = fmt == "DOCKER"
    kms = first(repository, "kmsKeyName")
    return {
        "name": basename(name),
        "resource_name": name,
        "location": _location(name, None),
        "format": fmt,
        "mode": mode,
        "description": first(repository, "description"),
        "registry_uri": first(repository, "registryUri"),
        "standard_docker_repository": docker and mode in (None, "MODE_UNSPECIFIED", "STANDARD_REPOSITORY"),
        "immutable_tags": bool(dig(repository, "dockerConfig", "immutableTags")) if docker else None,
        "cmek": kms is not None,
        "kms_key_name": kms,
        "cleanup_policy_count": len(first(repository, "cleanupPolicies") or {}),
        "cleanup_policy_dry_run": bool(first(repository, "cleanupPolicyDryRun")),
        "vulnerability_scanning_state": dig(repository, "vulnerabilityScanningConfig", "enablementState"),
        "create_time": first(repository, "createTime"),
        "update_time": first(repository, "updateTime"),
    }


# --- pure transforms: summary ---

def _verdict(readable: bool, total: int, bad: int, partial: bool = False) -> bool | None:
    """True when all of a non-empty set pass, False when any fails, None when there is nothing to judge.

    `partial`: the set is only part of what exists, so one failure still decides it and no failure decides nothing.
    """
    if not readable or not total:
        return None
    if bad:
        return False
    return None if partial else True


def summarize(
    triggers: list[dict],
    builds: list[dict],
    repositories: list[dict],
    *,
    days_back: int = DEFAULT_DAYS_BACK,
    builds_since: str | None = None,
    max_builds: int = DEFAULT_MAX_BUILDS,
    cap_reached: bool = False,
    locations: list[str] | None = None,
    registry_locations: int = 0,
    cloud_build_readable: bool = True,
    registry_readable: bool = True,
) -> dict:
    deploying_triggers = [t for t in triggers if t["deploys"]]
    unapproved_deploying = sorted(t["name"] or t["id"] or "" for t in deploying_triggers if not t["approval_required"])
    # A trigger that starts builds without approval and may deploy: nothing read says it does not.
    unapproved_unknown = sorted(
        t["name"] or t["id"] or "" for t in triggers if t["deploys"] is None and not t["approval_required"])
    statuses = {status: 0 for status in BUILD_STATUSES}
    for build in builds:
        statuses[build["status"] if build["status"] in statuses else "STATUS_UNKNOWN"] += 1
    triggered = sum(1 for b in builds if b["triggered"])
    with_commit = sum(1 for b in builds if b["has_source_commit"])
    pushed = sum(b["pushed_image_count"] for b in builds)
    undigested = sum(b["pushed_images_without_digest"] for b in builds)
    unpinned = sum(1 for b in builds if b["unpinned_step_images"])
    deploying = [b for b in builds if b["deploys"]]
    started_unapproved = sum(1 for b in deploying if b["start_time"] and b["approval_state"] != "APPROVED")
    loose_deploys = sum(1 for b in deploying if b["deploy_images_by_digest"] is False)
    docker = [r for r in repositories if r["standard_docker_repository"]]
    mutable = sorted(f"{r['location']}/{r['name']}" for r in docker if not r["immutable_tags"])
    return {
        "cloud_build_api_readable": cloud_build_readable,
        "cloud_build_locations_read": list(locations or []),
        "artifact_registry_api_readable": registry_readable,
        "artifact_registry_locations_read": registry_locations,
        "total_triggers": len(triggers),
        "disabled_triggers": sum(1 for t in triggers if t["disabled"]),
        "triggers_requiring_approval": sum(1 for t in triggers if t["approval_required"]),
        "triggers_without_approval": sorted(t["name"] or t["id"] or "" for t in triggers if not t["approval_required"]),
        "deploying_triggers": len(deploying_triggers),
        "deploying_triggers_without_approval": unapproved_deploying,
        "all_deploying_triggers_require_approval": _verdict(
            cloud_build_readable, len(deploying_triggers) + len(unapproved_unknown), len(unapproved_deploying),
            partial=bool(unapproved_unknown)),
        "triggers_with_unknown_deploy": sum(1 for t in triggers if t["deploys"] is None),
        "unknown_deploy_triggers_without_approval": unapproved_unknown,
        "builds_window_days": days_back,
        "builds_window_start": builds_since,
        "max_builds": max_builds,
        "builds_read": len(builds),
        "builds_cap_reached": cap_reached,
        "builds_by_status": statuses,
        "triggered_builds": triggered,
        "manual_builds": len(builds) - triggered,
        "all_builds_triggered": _verdict(cloud_build_readable, len(builds), len(builds) - triggered, cap_reached),
        "builds_with_source_commit": with_commit,
        "builds_without_source_commit": len(builds) - with_commit,
        "all_builds_have_source_commit": _verdict(
            cloud_build_readable, len(builds), len(builds) - with_commit, cap_reached),
        "builds_with_pushed_images": sum(1 for b in builds if b["pushed_image_count"]),
        "successful_builds_without_pushed_images": sum(
            1 for b in builds if b["status"] == "SUCCESS" and not b["pushed_image_count"]),
        "pushed_images": pushed,
        "pushed_images_without_digest": undigested,
        "all_pushed_images_have_digest": _verdict(cloud_build_readable, pushed, undigested, cap_reached),
        "builds_with_unpinned_step_images": unpinned,
        "all_step_images_pinned": _verdict(
            cloud_build_readable, sum(1 for b in builds if b["step_count"]), unpinned, cap_reached),
        "deploying_builds": len(deploying),
        "deploying_builds_approved": sum(1 for b in deploying if b["approval_state"] == "APPROVED"),
        "deploying_builds_started_without_approval": started_unapproved,
        "all_started_deploying_builds_approved": _verdict(
            cloud_build_readable, sum(1 for b in deploying if b["start_time"]), started_unapproved, cap_reached),
        "deploy_target_projects": sorted({p for b in deploying for p in b["deploy_target_projects"]}),
        "deploying_builds_with_image_not_by_digest": loose_deploys,
        "total_repositories": len(repositories),
        "docker_repositories": len(docker),
        "docker_repositories_with_immutable_tags": len(docker) - len(mutable),
        "docker_repositories_with_mutable_tags": mutable,
        "all_docker_repositories_immutable": _verdict(registry_readable, len(docker), len(mutable)),
        "other_mode_docker_repositories": sum(
            1 for r in repositories if r["format"] == "DOCKER" and not r["standard_docker_repository"]),
        "cmek_repositories": sum(1 for r in repositories if r["cmek"]),
        "repositories_with_cleanup_policy": sum(1 for r in repositories if r["cleanup_policy_count"]),
    }


# --- collection ---

def _list_up_to(request_for_page, items_key: str, limit: int) -> list[dict]:
    """Pages of a newest-first list until it ends or holds more than `limit` items."""
    items: list[dict] = []
    token = None
    while True:
        response = gcp_common.execute(request_for_page(token)) or {}
        items.extend(response.get(items_key) or [])
        token = response.get("nextPageToken")
        if not token or len(items) > limit:
            return items


def collect_cloud_build(project, creds, collector: Collector, *, regions: list[str], builds_since: str,
                        max_builds: int) -> dict | None:
    """Triggers and recent builds of the global location and every region, or None when any list could not be read."""
    state: dict = {}

    def _triggers(location):
        if "v1" not in state:
            state["v1"] = rest_service("cloudbuild", "v1", creds).projects().locations()
        parent = f"projects/{project}/locations/{location}"
        found = list_all(lambda token: state["v1"].triggers().list(parent=parent, pageToken=token), "triggers")
        return [trigger_record(t, location) for t in found]

    def _builds(location):
        parent = f"projects/{project}/locations/{location}"
        found = _list_up_to(
            lambda token: state["v1"].builds().list(
                parent=parent, filter=f'create_time>"{builds_since}"', pageSize=BUILD_PAGE_SIZE, pageToken=token),
            "builds", max_builds)
        return [build_record(b, location) for b in found]

    # The global location is read first: a project that never enabled Cloud Build answers it with SERVICE_DISABLED.
    triggers = collector.guard(f"cloudbuild.projects.locations.triggers.list ({GLOBAL})", lambda: _triggers(GLOBAL),
                               tolerate=service_disabled)
    if triggers is None:
        return None
    if not regions:
        regions = collector.guard(
            "cloudbuild.projects.locations.list",
            lambda: location_ids(rest_service("cloudbuild", "v2", creds).projects().locations(), project))
        if regions is None:
            return None
    locations = [GLOBAL, *(r for r in regions if r != GLOBAL)]

    builds: list[dict] = []
    for location in locations:
        if location != GLOBAL:
            found = collector.guard(f"cloudbuild.projects.locations.triggers.list ({location})",
                                    lambda location=location: _triggers(location))
            if found is None:
                return None
            triggers += found
        found = collector.guard(f"cloudbuild.projects.locations.builds.list ({location})",
                                lambda location=location: _builds(location))
        if found is None:
            return None
        builds += found

    builds, cap_reached = newest_builds(builds, max_builds)
    unique = {t["resource_name"] or (t["location"], t["id"], t["name"]): t for t in triggers}.values()
    triggers = sorted(with_build_activity(list(unique), builds, builds_complete=not cap_reached),
                      key=lambda t: (t["location"] or "", t["name"] or "", t["id"] or ""))
    return {"triggers": triggers, "builds": builds, "cap_reached": cap_reached, "locations": locations}


def collect_repositories(project, creds, collector: Collector) -> tuple[list[dict], int] | None:
    """(repositories, locations read) from Artifact Registry, or None when any list could not be read."""
    state: dict = {}

    def _locations():
        state["api"] = rest_service("artifactregistry", "v1", creds).projects().locations()
        return location_ids(state["api"], project)

    locations = collector.guard("artifactregistry.projects.locations.list", _locations, tolerate=service_disabled)
    if locations is None:
        return None
    records: list[dict] = []
    for location in locations:
        parent = f"projects/{project}/locations/{location}"
        found = collector.guard(
            f"artifactregistry.projects.locations.repositories.list ({location})",
            lambda parent=parent: [repository_record(r) for r in list_all(
                lambda token: state["api"].repositories().list(parent=parent, pageToken=token), "repositories")],
        )
        if found is None:
            return None
        records += found
    return sorted(records, key=lambda r: r.get("resource_name") or ""), len(locations)


def read_settings(collector: Collector) -> dict | None:
    """The look-back window, build cap and region list from the environment, or None when one is unusable."""

    def _read():
        return {
            "days_back": whole_number("GCP_CLOUD_BUILD_DAYS_BACK", os.environ.get("GCP_CLOUD_BUILD_DAYS_BACK"),
                                      DEFAULT_DAYS_BACK),
            "max_builds": whole_number("GCP_CLOUD_BUILD_MAX_BUILDS", os.environ.get("GCP_CLOUD_BUILD_MAX_BUILDS"),
                                       DEFAULT_MAX_BUILDS),
            "regions": region_list(os.environ.get("GCP_CLOUD_BUILD_REGIONS")),
        }

    return collector.guard("read settings", _read)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    settings = read_settings(collector)
    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    days_back = (settings or {}).get("days_back", DEFAULT_DAYS_BACK)
    max_builds = (settings or {}).get("max_builds", DEFAULT_MAX_BUILDS)
    builds_since = window_start(datetime.now(timezone.utc), days_back)

    cloud_build = registry = None
    if project and creds is not None and settings is not None:
        cloud_build = collect_cloud_build(project, creds, collector, regions=settings["regions"],
                                          builds_since=builds_since, max_builds=max_builds)
        registry = collect_repositories(project, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )
    found = cloud_build or {"triggers": [], "builds": [], "cap_reached": False, "locations": []}
    repositories, registry_locations = registry or ([], 0)

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"triggers": found["triggers"], "builds": found["builds"], "repositories": repositories},
        summary=summarize(
            found["triggers"], found["builds"], repositories,
            days_back=days_back, builds_since=builds_since, max_builds=max_builds, cap_reached=found["cap_reached"],
            locations=found["locations"], registry_locations=registry_locations,
            cloud_build_readable=cloud_build is not None, registry_readable=registry is not None,
        ),
    )

    filename = f"gcp_cloud_build_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
