#!/usr/bin/env python3
"""Reads the latest scheduled GitLab Terraform drift summary for one project."""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import error_text, report_failure  # noqa: E402

NAME = "gitlab_terraform_drift"
VERSION = "0.1.0"
logger = logging.getLogger(NAME)

REQUEST_TIMEOUT = 30
DEFAULT_JOB_NAME = "terraform_drift"
DEFAULT_ARTIFACT_PATH = "drift-summary.json"
DEFAULT_PIPELINE_SOURCE = "schedule"
DEFAULT_BRANCH = "main"
DEFAULT_FRESHNESS_WINDOW_DAYS = 2
COMPLETED_STATUSES = {"success", "failed"}
FORBIDDEN_KEYS = {
    "before",
    "after",
    "planned_values",
    "resource_changes",
    "prior_state",
    "values",
    "stdout",
    "stderr",
    "plan",
    "tfplan",
}
HTTP_CODES = {401: "auth_failed", 403: "not_authorized", 404: "bad_config", 429: "rate_limited"}


class CollectionError(Exception):
    def __init__(self, message: str, kind: str, code: str = "target_unreachable") -> None:
        super().__init__(message)
        self.kind = kind
        self.code = code


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise CollectionError(f"Missing required env var: {name}", "bad_config", "bad_config")
    return value


def parse_positive_int(raw: str, default: int, name: str) -> int:
    text = (raw or "").strip()
    if not text:
        return default
    try:
        value = int(text)
    except ValueError as exc:
        raise CollectionError(f"{name} must be a positive integer", "bad_config", "bad_config") from exc
    if value < 1:
        raise CollectionError(f"{name} must be a positive integer", "bad_config", "bad_config")
    return value


def parse_workspaces(raw: str) -> List[str]:
    return [part.strip() for part in (raw or "").split(",") if part.strip()]


def parse_time(value: str) -> datetime:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise CollectionError("drift summary run_at is not an ISO 8601 time", "bad_payload", "partial_failure") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def days_since(when: datetime, now: datetime) -> int:
    return max(0, (now.date() - when.date()).days)


def gitlab_get(session: requests.Session, url: str, headers: Dict[str, str]) -> requests.Response:
    try:
        response = session.get(url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.RequestException as exc:
        raise CollectionError(f"GitLab request failed: {error_text(exc)}", "network", "target_unreachable") from exc
    if response.status_code >= 400:
        code = HTTP_CODES.get(response.status_code, "target_unreachable")
        raise CollectionError(
            f"GitLab returned HTTP {response.status_code} for {url}",
            "http_error",
            code,
        )
    return response


def paged_json(session: requests.Session, url: str, headers: Dict[str, str]) -> List[Any]:
    items: List[Any] = []
    page = 1
    while page <= 20:
        sep = "&" if "?" in url else "?"
        response = gitlab_get(session, f"{url}{sep}per_page=100&page={page}", headers)
        try:
            batch = response.json()
        except ValueError as exc:
            raise CollectionError("GitLab list response was not JSON", "bad_payload", "partial_failure") from exc
        if not isinstance(batch, list):
            raise CollectionError("GitLab list response was not a JSON array", "bad_payload", "partial_failure")
        items.extend(batch)
        next_page = response.headers.get("x-next-page")
        if not next_page:
            break
        if not next_page.isdigit() or int(next_page) <= page:
            raise CollectionError("GitLab sent an invalid next page", "bad_payload", "partial_failure")
        page = int(next_page)
    return items


def forbidden_key(node: Any) -> Optional[str]:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).lower() in FORBIDDEN_KEYS:
                return str(key)
            found = forbidden_key(value)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = forbidden_key(item)
            if found:
                return found
    return None


def as_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CollectionError(f"drift summary field {field} is not an integer", "bad_payload", "partial_failure")
    if value < 0:
        raise CollectionError(f"drift summary field {field} is negative", "bad_payload", "partial_failure")
    return value


def sanitize_workspace(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise CollectionError("drift summary workspace is not an object", "bad_payload", "partial_failure")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise CollectionError("drift summary workspace is missing a name", "bad_payload", "partial_failure")
    exit_code = raw.get("exit_code")
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        raise CollectionError(f"workspace {name} exit_code is not an integer", "bad_payload", "partial_failure")
    drift = raw.get("drift_detected")
    if not isinstance(drift, bool):
        raise CollectionError(f"workspace {name} drift_detected is not a boolean", "bad_payload", "partial_failure")
    error = raw.get("error")
    if error is not None and not isinstance(error, str):
        raise CollectionError(f"workspace {name} error is not a string or null", "bad_payload", "partial_failure")
    changes_in = raw.get("changes") or []
    if not isinstance(changes_in, list):
        raise CollectionError(f"workspace {name} changes is not a list", "bad_payload", "partial_failure")
    changes = []
    for change in changes_in:
        if not isinstance(change, dict):
            raise CollectionError(f"workspace {name} change is not an object", "bad_payload", "partial_failure")
        address = change.get("address")
        action = change.get("action")
        if not isinstance(address, str) or not isinstance(action, str):
            raise CollectionError(
                f"workspace {name} change must contain only address and action",
                "bad_payload",
                "partial_failure",
            )
        changes.append({"address": address, "action": action})
    return {
        "name": name.strip(),
        "exit_code": exit_code,
        "drift_detected": drift,
        "add": as_int(raw.get("add"), "add"),
        "change": as_int(raw.get("change"), "change"),
        "destroy": as_int(raw.get("destroy"), "destroy"),
        "error": error,
        "changes": changes,
    }


def sanitize_summary(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise CollectionError("drift summary is not a JSON object", "bad_payload", "partial_failure")
    leaked = forbidden_key(raw)
    if leaked:
        raise CollectionError(
            f"drift summary contains forbidden field {leaked}; refusing to store plan or state data",
            "bad_payload",
            "partial_failure",
        )
    workspaces_in = raw.get("workspaces")
    if not isinstance(workspaces_in, list):
        raise CollectionError("drift summary workspaces is not a list", "bad_payload", "partial_failure")
    run_at = raw.get("run_at")
    if not isinstance(run_at, str) or not run_at.strip():
        raise CollectionError("drift summary run_at is missing", "bad_payload", "partial_failure")
    parse_time(run_at)
    commit_sha = raw.get("commit_sha")
    if commit_sha is not None and not isinstance(commit_sha, str):
        raise CollectionError("drift summary commit_sha is not a string", "bad_payload", "partial_failure")
    return {
        "schema_version": raw.get("schema_version"),
        "project": raw.get("project"),
        "commit_sha": commit_sha,
        "ref": raw.get("ref"),
        "pipeline_id": raw.get("pipeline_id"),
        "job_id": raw.get("job_id"),
        "run_at": run_at,
        "workspaces": [sanitize_workspace(item) for item in workspaces_in],
    }


def empty_summary(freshness_window_days: int) -> Dict[str, Any]:
    return {
        "freshness_window_days": freshness_window_days,
        "pipeline_found": False,
        "artifact_found": False,
        "workspaces_checked": None,
        "workspaces_with_drift": None,
        "workspaces_errored": None,
        "resources_to_add": None,
        "resources_to_change": None,
        "resources_to_destroy": None,
        "days_since_run": None,
    }


def score_workspaces(
    workspaces: List[Dict[str, Any]], expected: List[str]
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    by_name = {item["name"]: item for item in workspaces}
    scored = list(workspaces)
    for name in expected:
        if name not in by_name:
            scored.append(
                {
                    "name": name,
                    "exit_code": 1,
                    "drift_detected": False,
                    "add": 0,
                    "change": 0,
                    "destroy": 0,
                    "error": "workspace missing from drift summary",
                    "changes": [],
                }
            )
    checked = len(scored)
    drifted = sum(1 for item in scored if item["drift_detected"] and not item["error"])
    errored = sum(1 for item in scored if item["error"] or item["exit_code"] not in (0, 2))
    return scored, {
        "workspaces_checked": checked,
        "workspaces_with_drift": drifted,
        "workspaces_errored": errored,
        "resources_to_add": sum(item["add"] for item in scored),
        "resources_to_change": sum(item["change"] for item in scored),
        "resources_to_destroy": sum(item["destroy"] for item in scored),
    }


def collect(
    gitlab_url: str,
    api_token: str,
    project_id: str,
    branch: str,
    job_name: str,
    artifact_path: str,
    pipeline_source: str,
    expected_workspaces: List[str],
    freshness_window_days: int,
    now: Optional[datetime] = None,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    session = session or requests.Session()
    base = gitlab_url.rstrip("/")
    encoded = quote(project_id, safe="")
    headers = {"PRIVATE-TOKEN": api_token, "Accept": "application/json"}
    pipelines_url = (
        f"{base}/api/v4/projects/{encoded}/pipelines"
        f"?ref={quote(branch, safe='')}&source={quote(pipeline_source, safe='')}"
        f"&order_by=updated_at&sort=desc"
    )
    pipelines = paged_json(session, pipelines_url, headers)
    chosen = None
    for pipeline in pipelines:
        if not isinstance(pipeline, dict):
            continue
        if pipeline.get("status") not in COMPLETED_STATUSES:
            continue
        if pipeline.get("source") != pipeline_source:
            continue
        if pipeline.get("ref") != branch:
            continue
        chosen = pipeline
        break
    if chosen is None:
        raise CollectionError(
            f"No completed {pipeline_source} pipeline found on {branch}",
            "not_found",
            "bad_config",
        )

    pipeline_id = chosen.get("id")
    if not isinstance(pipeline_id, int):
        raise CollectionError("GitLab pipeline has no id", "bad_payload", "partial_failure")
    jobs = paged_json(
        session,
        f"{base}/api/v4/projects/{encoded}/pipelines/{pipeline_id}/jobs",
        headers,
    )
    job = next((item for item in jobs if isinstance(item, dict) and item.get("name") == job_name), None)
    if job is None:
        raise CollectionError(
            f"Pipeline {pipeline_id} has no job named {job_name}",
            "not_found",
            "bad_config",
        )

    if not isinstance(job.get("id"), int):
        raise CollectionError("GitLab job has no id", "bad_payload", "partial_failure")
    artifact_url = (
        f"{base}/api/v4/projects/{encoded}/jobs/{job['id']}/artifacts/"
        f"{quote(artifact_path, safe='/')}"
    )
    artifact_response = gitlab_get(session, artifact_url, headers)
    try:
        raw_summary = artifact_response.json()
    except ValueError as exc:
        raise CollectionError("Drift artifact is not JSON", "bad_payload", "partial_failure") from exc
    summary_doc = sanitize_summary(raw_summary)
    scored, counts = score_workspaces(summary_doc["workspaces"], expected_workspaces)
    run_at = parse_time(summary_doc["run_at"])
    payload = {
        "project_id": project_id,
        "gitlab_url": base,
        "branch": branch,
        "pipeline_source": pipeline_source,
        "job_name": job_name,
        "artifact_path": artifact_path,
        "pipeline": {
            "id": pipeline_id,
            "status": chosen.get("status"),
            "source": chosen.get("source"),
            "ref": chosen.get("ref"),
            "sha": chosen.get("sha"),
            "web_url": chosen.get("web_url"),
            "updated_at": chosen.get("updated_at"),
        },
        "job": {
            "id": job.get("id"),
            "name": job.get("name"),
            "status": job.get("status"),
            "web_url": job.get("web_url"),
            "finished_at": job.get("finished_at"),
        },
        "drift_summary": {
            **summary_doc,
            "workspaces": scored,
        },
        "collected_at": current_timestamp(),
        "summary": {
            "freshness_window_days": freshness_window_days,
            "pipeline_found": True,
            "artifact_found": True,
            **counts,
            "days_since_run": days_since(run_at, now),
        },
        "metadata": {"partial_failure": False, "api_failures": []},
    }
    return payload


def failure_payload(
    project_id: str,
    gitlab_url: str,
    branch: str,
    freshness_window_days: int,
    failure: Dict[str, str],
) -> Dict[str, Any]:
    return {
        "project_id": project_id,
        "gitlab_url": gitlab_url,
        "branch": branch,
        "pipeline": None,
        "job": None,
        "drift_summary": None,
        "collected_at": current_timestamp(),
        "summary": empty_summary(freshness_window_days),
        "metadata": {"partial_failure": True, "api_failures": [failure]},
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "gitlab_terraform_drift.json"

    freshness_window_days = DEFAULT_FRESHNESS_WINDOW_DAYS
    project_id = ""
    gitlab_url = ""
    branch = DEFAULT_BRANCH
    try:
        project_id = get_env("GITLAB_PROJECT_ID")
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        branch = os.environ.get("GITLAB_BRANCH", DEFAULT_BRANCH).strip() or DEFAULT_BRANCH
        job_name = os.environ.get("GITLAB_DRIFT_JOB_NAME", DEFAULT_JOB_NAME).strip() or DEFAULT_JOB_NAME
        artifact_path = (
            os.environ.get("GITLAB_DRIFT_ARTIFACT_PATH", DEFAULT_ARTIFACT_PATH).strip() or DEFAULT_ARTIFACT_PATH
        )
        pipeline_source = (
            os.environ.get("GITLAB_DRIFT_PIPELINE_SOURCE", DEFAULT_PIPELINE_SOURCE).strip()
            or DEFAULT_PIPELINE_SOURCE
        )
        expected = parse_workspaces(os.environ.get("GITLAB_DRIFT_EXPECTED_WORKSPACES", ""))
        freshness_window_days = parse_positive_int(
            os.environ.get("GITLAB_DRIFT_FRESHNESS_WINDOW_DAYS", ""),
            DEFAULT_FRESHNESS_WINDOW_DAYS,
            "GITLAB_DRIFT_FRESHNESS_WINDOW_DAYS",
        )
        payload = collect(
            gitlab_url=gitlab_url,
            api_token=api_token,
            project_id=project_id,
            branch=branch,
            job_name=job_name,
            artifact_path=artifact_path,
            pipeline_source=pipeline_source,
            expected_workspaces=expected,
            freshness_window_days=freshness_window_days,
        )
    except CollectionError as exc:
        payload = failure_payload(project_id, gitlab_url, branch, freshness_window_days, {
            "operation": "collect_terraform_drift",
            "type": exc.kind,
            "message": str(exc),
        })
        output_path.write_text(json.dumps(payload, indent=2))
        logger.info("Evidence saved to %s", output_path)
        report_failure(str(exc), exc.code)
        return 1

    output_path.write_text(json.dumps(payload, indent=2))
    logger.info("Evidence saved to %s", output_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
