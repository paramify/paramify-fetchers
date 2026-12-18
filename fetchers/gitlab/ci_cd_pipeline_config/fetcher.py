#!/usr/bin/env python3
"""
KSI-CMT-VTD: GitLab CI/CD Pipeline Configuration

Pulls .gitlab-ci.yml for a single GitLab project and analyzes for test stages,
security scanning, deployment jobs, and artifact configuration. Then reads the
merged configuration from the CI lint API, so jobs that come from `include:` are
in the evidence too.

Single-target per invocation; fanout across multiple projects happens at the
runner layer (see fetcher.yaml: supports_targets: true).
"""

import base64
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlsplit, urlunsplit

import requests
import yaml
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("gitlab_ci_cd_pipeline_config")

RATE_LIMIT_RETRIES = 3
MAX_RATE_LIMIT_WAIT_SECONDS = 120
MAX_MESSAGE_CHARS = 500
# GitLab's words for an included project or component that this token can't read. The pipeline itself runs as a user
# who may have access, so such an answer doesn't say that the configuration is invalid.
NO_ACCESS = re.compile(r"not found or access denied|don't have sufficient permissions|cannot be accessed by", re.I)
RULE_KEYS = ("if", "changes", "exists", "when", "allow_failure")
HTTP_URL = re.compile(r"https?://[^\s`'\"<>]+", re.IGNORECASE)
# GitLab names the copies of a parallel job "job 1/3", or "job: [value, value]" from its matrix's variable values.
PARALLEL_SUFFIX = re.compile(r"(?: \d+/\d+|: \[.*\])$", re.DOTALL)
# Put in place of each variable value when GITLAB_CI_REDACT_VARIABLES is true.
HIDDEN_VALUE = "[value not shown]"


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def yaml_parse(content: str) -> Any:
    try:
        return yaml.safe_load(content) or {}
    except yaml.YAMLError:
        return {"parse_error": True, "raw": content}


def extract_stages(ci: Any) -> Any:
    return ci.get("stages") if isinstance(ci, dict) else None


def has_stage(ci: Any, stage_name: str) -> bool:
    stages = extract_stages(ci)
    if isinstance(stages, list) and stage_name in stages:
        return True
    if isinstance(ci, dict):
        for job_name, job in ci.items():
            if job_name.startswith(".") or not isinstance(job, dict):
                continue
            if job.get("stage") == stage_name:
                return True
    return False


def check_for_security_scanning(ci: Any) -> bool:
    if not isinstance(ci, dict):
        return False
    blob = json.dumps(ci, sort_keys=True).lower()
    return any(k in blob for k in [
        "sast", "dependency_scanning", "container_scanning",
        "secret_detection", "dast", "license_scanning", "code_quality",
    ])


def count_jobs(ci: Any) -> int:
    if not isinstance(ci, dict):
        return 0
    return sum(
        1 for name, body in ci.items()
        if not name.startswith(".")
        and isinstance(body, dict)
        and ("script" in body or "stage" in body)
    )


def check_for_includes(ci: Any) -> bool:
    return isinstance(ci, dict) and "include" in ci


def extract_deployment_jobs(ci: Any) -> list:
    if not isinstance(ci, dict):
        return []
    return [
        name for name, job in ci.items()
        if not name.startswith(".")
        and isinstance(job, dict)
        and (job.get("environment") or job.get("when") in {"manual", "delayed"})
    ]


def check_artifacts(ci: Any) -> bool:
    if not isinstance(ci, dict):
        return False
    return any(
        isinstance(job, dict) and "artifacts" in job
        for name, job in ci.items()
        if not name.startswith(".")
    )


def hide_values(variables: Any) -> Any:
    """`variables:` with each value replaced and each name kept. A value is a string, or a mapping whose `value` is
    the value. A `variables:` that is not a mapping is not valid GitLab, and can hold a value, so all of it goes."""
    if not isinstance(variables, dict):
        return HIDDEN_VALUE
    return {
        name: ({**value, "value": HIDDEN_VALUE} if "value" in value else value) if isinstance(value, dict)
        else HIDDEN_VALUE
        for name, value in variables.items()
    }


def hide_block_values(block: Any) -> Any:
    """A job, a hidden job or `workflow:`, with the values of its `variables:` and of its rules' `variables:` hidden."""
    if not isinstance(block, dict):
        return block
    hidden = dict(block)
    if "variables" in hidden:
        hidden["variables"] = hide_values(hidden["variables"])
    if isinstance(hidden.get("rules"), list):
        hidden["rules"] = [
            {**rule, "variables": hide_values(rule["variables"])} if isinstance(rule, dict) and "variables" in rule
            else rule
            for rule in hidden["rules"]
        ]
    return hidden


def hide_variable_values(ci: Any) -> Any:
    """content_parsed with every variable value hidden: the top-level `variables:`, and the `variables:` of each job,
    hidden job, `workflow:` and rule. All else is unchanged. When the file did not parse, its raw text goes too."""
    if not isinstance(ci, dict):
        return ci
    if ci.get("parse_error") is True and "raw" in ci:
        return {**ci, "raw": None}
    return {
        key: hide_values(value) if key == "variables" else hide_block_values(value)
        for key, value in ci.items()
    }


def get_gitlab_ci_config(
    gitlab_url: str, api_token: str, project_id: str, branch: str, redact: bool = False
) -> Dict[str, Any]:
    api_endpoint = f"{gitlab_url.rstrip('/')}/api/v4"
    headers = {
        "PRIVATE-TOKEN": api_token,
        "Content-Type": "application/json",
    }

    encoded_path = quote(".gitlab-ci.yml", safe="")
    encoded_project = quote(project_id, safe="")
    file_url = f"{api_endpoint}/projects/{encoded_project}/repository/files/{encoded_path}"
    params = {"ref": branch}

    try:
        response = requests.get(file_url, headers=headers, params=params, timeout=30)
        if response.status_code == 404:
            return {
                "status": "not_found",
                "message": "No .gitlab-ci.yml file found in project",
                "project_id": project_id,
                "branch": branch,
                "retrieved_at": current_timestamp(),
            }
        if response.status_code != 200:
            raise RuntimeError(f"API Error: {response.status_code} {response.text}")

        file_data = response.json()
        content = base64.b64decode(file_data.get("content", "")).decode("utf-8")
        ci = yaml_parse(content)
        # The raw text can't be redacted reliably, so redaction leaves it out. The analysis still reads the full file.
        content_fields: Dict[str, Any] = {"content_raw": content, "content_parsed": ci}
        if redact:
            content_fields = {"content_raw": None, "content_raw_status": "withheld_by_setting",
                              "content_parsed": hide_variable_values(ci)}

        return {
            "status": "success",
            "project_id": project_id,
            "branch": branch,
            "file_name": file_data.get("file_name"),
            "file_path": file_data.get("file_path"),
            "last_commit_id": file_data.get("last_commit_id"),
            **content_fields,
            "analysis": {
                "stages": extract_stages(ci),
                "has_test_stage": has_stage(ci, "test"),
                "has_security_scan": check_for_security_scanning(ci),
                "jobs_count": count_jobs(ci),
                "uses_templates": check_for_includes(ci),
                "deployment_jobs": extract_deployment_jobs(ci),
                "artifacts_configured": check_artifacts(ci),
            },
            "retrieved_at": current_timestamp(),
        }
    except Exception as e:
        return {
            "status": "error",
            "message": str(e),
            "project_id": project_id,
            "retrieved_at": current_timestamp(),
        }


def strip_url_secrets(text: str) -> str:
    """Drop the user info, query and fragment of every URL in `text`: a remote include's URL can carry a token."""
    def clean(match: "re.Match[str]") -> str:
        try:
            parts = urlsplit(match.group(0))
        except ValueError:
            return "[URL not shown]"
        return urlunsplit((parts.scheme, parts.netloc.rpartition("@")[2], parts.path, "", ""))

    return HTTP_URL.sub(clean, text)


def clean_messages(messages: Any) -> List[str]:
    return [strip_url_secrets(str(m))[:MAX_MESSAGE_CHARS] for m in messages or []]


def plain_keys(value: Any) -> Any:
    """Older GitLab versions write the merged YAML's keys as Ruby symbols (`:script:`)."""
    if isinstance(value, dict):
        return {str(k).removeprefix(":"): plain_keys(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain_keys(v) for v in value]
    return value


def variable_names(block: Any) -> List[str]:
    """Names only. A value in `variables:` can be a secret."""
    variables = block.get("variables") if isinstance(block, dict) else None
    return sorted(str(name) for name in variables) if isinstance(variables, dict) else []


def image_name(block: Any) -> Optional[str]:
    image = block.get("image") if isinstance(block, dict) else None
    name = image.get("name") if isinstance(image, dict) else image
    return str(name) if name else None


def job_image(body: Dict[str, Any], merged: Dict[str, Any]) -> Tuple[Optional[str], Optional[str]]:
    """(image, "job"), or (image, "default") when the job inherits it, or (None, None): the runner's default."""
    if image_name(body):
        return image_name(body), "job"
    inherit = (body.get("inherit") or {}).get("default", True) if isinstance(body.get("inherit"), dict) else True
    inherits = "image" in inherit if isinstance(inherit, list) else bool(inherit)
    default = image_name(merged.get("default")) or image_name(merged)
    return (default, "default") if inherits and default and not body.get("trigger") else (None, None)


def job_rules(body: Dict[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """The job's rules as written, with the names of a rule's variables in place of their values."""
    rules = body.get("rules")
    if not isinstance(rules, list):
        return None
    return [
        {**{k: rule[k] for k in RULE_KEYS if k in rule}, "variable_names": variable_names(rule)}
        for rule in rules if isinstance(rule, dict)
    ]


def describe_jobs(jobs: List[Dict[str, Any]], merged: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One record for each job. The copies of a parallel job are one record, named without its matrix's values."""
    described: Dict[str, Dict[str, Any]] = {}
    for job in jobs:
        name = str(job.get("name"))
        if merged is None or name not in merged:
            name = PARALLEL_SUFFIX.sub("", name)
        if name in described:
            described[name]["instances"] += 1
            continue
        record = {
            "name": name,
            "instances": 1,
            "stage": job.get("stage"),
            "when": job.get("when"),
            "allow_failure": job.get("allow_failure"),
            "environment": job.get("environment"),
            "only": job.get("only"),
            "except": job.get("except"),
            # The lint API's job list has none of these: they come from the merged YAML.
            "image": None, "image_source": None, "rules": None, "variable_names": None, "triggers_pipeline": None,
        }
        body = merged.get(name) if merged else None
        if isinstance(body, dict):
            record["image"], record["image_source"] = job_image(body, merged or {})
            record["rules"] = job_rules(body)
            record["variable_names"] = variable_names(body)
            record["triggers_pipeline"] = "trigger" in body
        described[name] = record
    return list(described.values())


def describe_include(include: Dict[str, Any]) -> Dict[str, Any]:
    extra = include.get("extra") if isinstance(include.get("extra"), dict) else {}
    return {
        "type": include.get("type"),
        "location": strip_url_secrets(str(include.get("location") or "")) or None,
        "project": extra.get("project"),
        "ref": extra.get("ref"),
        "included_from_project": include.get("context_project"),
        "included_from_sha": include.get("context_sha"),
    }


def unread_merged_config(read_status: str) -> Dict[str, Any]:
    return {
        "read_status": read_status, "valid": None, "errors": None, "warnings": None, "includes": None,
        "merged_jobs_count": None, "jobs": None, "global_variable_names": None,
    }


def parse_merged_yaml(text: Any) -> Optional[Dict[str, Any]]:
    """The merged YAML as a dict, or None. The parser's message quotes the YAML, so the caller never sees it."""
    try:
        merged = plain_keys(yaml.safe_load(text or ""))
    except (yaml.YAMLError, AttributeError, TypeError, ValueError, RecursionError):
        return None
    return merged if isinstance(merged, dict) else None


def lint_request(url: str, headers: Dict[str, str], params: Dict[str, Any]) -> requests.Response:
    """GET, waiting out a 429 for at most MAX_RATE_LIMIT_WAIT_SECONDS in all. The last 429 is returned."""
    waited = 0.0
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        response = requests.get(url, headers=headers, params=params, timeout=60)
        if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES:
            break
        try:
            wait = max(0.0, float(response.headers.get("Retry-After", "")))
        except ValueError:
            wait = 5.0 * 2 ** attempt
        waited += wait
        if waited > MAX_RATE_LIMIT_WAIT_SECONDS:
            break
        logger.warning("GitLab rate limit reached; retrying in %.0fs", wait)
        time.sleep(wait)
    return response


def get_merged_config(
    gitlab_url: str, api_token: str, project_id: str, branch: str, file_found: bool
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """(the merged configuration, the failures). `file_found` is False when the branch has no .gitlab-ci.yml: the
    project can still have a configuration at another path (Settings > CI/CD), which the lint API reads."""
    operation = "lint CI/CD configuration"
    url = f"{gitlab_url.rstrip('/')}/api/v4/projects/{quote(project_id, safe='')}/ci/lint"
    # `sha` takes a branch name, and GitLab 16.5 and later has it. `content_ref` replaced it later, in fewer versions.
    # No dry_run: it simulates a pipeline, which needs the Developer role.
    params = {"include_jobs": "true", "sha": branch}

    def failed(kind: str, message: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
        return unread_merged_config("failed"), [{"operation": operation, "type": kind, "message": message}]

    try:
        response = lint_request(url, {"PRIVATE-TOKEN": api_token}, params)
        if response.status_code == 404 and not file_found and "Repository Not Found" in response.text:
            return unread_merged_config("not_configured"), []  # an empty repository
        if response.status_code != 200:
            return failed("HTTPError", f"{response.status_code} {response.text[:200]}")
        lint = response.json()
    except (requests.exceptions.RequestException, ValueError) as e:
        return failed(type(e).__name__, str(e))
    if not isinstance(lint, dict) or not isinstance(lint.get("valid"), bool):
        return failed("TypeError", "the answer is not a lint result")

    errors = clean_messages(lint.get("errors"))
    if not file_found and any("please provide content" in e.lower() for e in errors):
        return unread_merged_config("not_configured"), []

    merged = parse_merged_yaml(lint.get("merged_yaml"))
    includes, jobs = lint.get("includes"), lint.get("jobs")
    result = {
        "read_status": "read",
        "valid": lint["valid"],
        "errors": errors,
        "warnings": clean_messages(lint.get("warnings")),
        "includes": [describe_include(i) for i in includes if isinstance(i, dict)] if isinstance(includes, list) else None,
        "merged_jobs_count": None,
        "jobs": None,
        "global_variable_names": variable_names(merged) if merged else None,
    }
    failures: List[Dict[str, Any]] = []
    unreadable = [e for e in errors if NO_ACCESS.search(e)]
    if unreadable:
        result["read_status"], result["valid"] = "failed", None
        failures.append({"operation": operation, "type": "IncludeNotReadable", "message": unreadable[0]})
    elif lint["valid"]:  # GitLab lists no jobs for an invalid configuration, which isn't the same as having none
        if isinstance(jobs, list):
            result["jobs"] = describe_jobs([j for j in jobs if isinstance(j, dict)], merged)
            result["merged_jobs_count"] = len(result["jobs"])
        else:
            failures.append({"operation": operation, "type": "TypeError", "message": "the answer has no job list"})
        if merged is None:
            failures.append({"operation": operation, "type": "YAMLError",
                             "message": "could not parse the merged YAML, so images, rules and variable names are null"})
    return result, failures


def sanitize_for_filename(value: str) -> str:
    sanitized = value.replace("/", "_").replace(" ", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", sanitized)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Interim v0.x: fetcher loads .env itself. The framework's runner +
    # secret resolver will pass resolved values in and this block goes away.
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    branch = os.environ.get("GITLAB_BRANCH", "main")
    collect_merged = os.environ.get("GITLAB_CI_COLLECT_MERGED_CONFIG", "").strip().lower() or "true"
    if collect_merged not in ("true", "false"):
        report_failure(f"GITLAB_CI_COLLECT_MERGED_CONFIG must be true or false, not {collect_merged!r}", "bad_config")
        return 1

    redact = os.environ.get("GITLAB_CI_REDACT_VARIABLES", "").strip().lower() or "false"
    if redact not in ("true", "false"):
        report_failure(f"GITLAB_CI_REDACT_VARIABLES must be true or false, not {redact!r}", "bad_config")
        return 1

    result = get_gitlab_ci_config(gitlab_url, api_token, project_id, branch, redact=redact == "true")
    api_failures: List[Dict[str, Any]] = []
    if collect_merged == "true" and result["status"] in {"success", "not_found"}:
        result["merged_config"], api_failures = get_merged_config(
            gitlab_url, api_token, project_id, branch, file_found=result["status"] == "success")
    else:
        result["merged_config"] = unread_merged_config("not_collected")

    result_with_metadata = {
        "metadata": {
            "project_id": project_id,
            "project_name": project_id.split("/")[-1] if "/" in project_id else project_id,
            "project_group": project_id.split("/")[0] if "/" in project_id else "unknown",
            "gitlab_url": gitlab_url,
            "branch": branch,
            "scan_timestamp": current_timestamp(),
            "partial_failure": bool(api_failures),
            "api_failures": api_failures,
            # Only when on, so that the default evidence is the same as before the setting.
            **({"ci_variables_redacted": True} if redact == "true" else {}),
        },
        **result,
    }

    output_path = output_dir / f"gitlab_ci_cd_pipeline_config_{sanitize_for_filename(project_id)}.json"
    with open(output_path, "w") as f:
        json.dump(result_with_metadata, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_path)
    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if result.get("status") not in {"success", "not_found"}:
        reason = result.get("message", "unknown error")
        report_failure(reason)
        return 1
    if api_failures:
        report_failure(f"{api_failures[0]['operation']} failed: {api_failures[0]['message']}", "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
