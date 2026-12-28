#!/usr/bin/env python3
"""GitLab project settings that control a change: merge checks, protected branches, approvals, environments, CI/CD variables."""

import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_project_settings")

# The runner kills a fetcher at 600 seconds and its evidence is lost, so no call or wait starts after this.
COLLECTION_BUDGET_SECONDS = 480
RATE_LIMIT_RETRIES = 3
MAX_PAGES = 50
PER_PAGE = 100
MAINTAINER = 40

MERGE_SETTING_FIELDS = (
    "only_allow_merge_if_pipeline_succeeds", "allow_merge_on_skipped_pipeline",
    "only_allow_merge_if_all_discussions_are_resolved", "merge_method", "squash_option",
    "remove_source_branch_after_merge", "default_branch", "visibility",
)
APPROVAL_SETTING_FIELDS = (
    "approvals_before_merge", "reset_approvals_on_push", "selective_code_owner_removals",
    "disable_overriding_approvers_per_merge_request", "merge_requests_author_approval",
    "merge_requests_disable_committers_approval", "require_password_to_approve", "require_reauthentication_to_approve",
)
BRANCH_ACCESS_FIELDS = ("access_level", "access_level_description", "user_id", "group_id", "deploy_key_id")
DEPLOY_ACCESS_FIELDS = ("access_level", "access_level_description", "user_id", "group_id", "group_inheritance_type")
ENV_RULE_FIELDS = (
    "access_level", "access_level_description", "user_id", "group_id", "required_approvals", "group_inheritance_type")
# Only these keys of a CI/CD variable are kept. The value is never read into the evidence.
VARIABLE_FIELDS = ("key", "variable_type", "protected", "masked", "hidden", "raw", "environment_scope")

# GitLab adds these keys to GET /projects/:id only when the project's tier has the licensed feature.
TIER_SIGNALS = {
    "merge_request_approvers": "approvals_before_merge",
    "protected_environments": "allow_pipeline_trigger_approve_deployment",
}
# The project access levels that GitLab's policy checks before it answers a call that needs the feature.
NEEDED_ACCESS_LEVELS = {
    "ci_cd": ("builds_access_level", "repository_access_level"),
    "repository": ("repository_access_level",),
}
STATUS_CODES = {401: "auth_failed", 403: "not_authorized", 404: "not_authorized", 429: "rate_limited"}


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def sanitize_for_filename(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", value.replace("/", "_").replace(" ", "_"))


class Refused(Exception):
    """GitLab answered 403 or 404 for a call on a project that the token can read."""

    def __init__(self, status: int) -> None:
        super().__init__(status)
        self.status = status


class OutOfTime(Exception):
    """The run's deadline passed before this call. The ledger has one entry for all such calls."""


class Client:
    """GETs against one project, with a ledger of the calls that failed. No call or wait starts after the deadline,
    COLLECTION_BUDGET_SECONDS after the client is made."""

    def __init__(self, gitlab_url: str, token: str, project_id: str) -> None:
        self.base = f"{gitlab_url.rstrip('/')}/api/v4/projects/{quote(project_id, safe='')}"
        self.headers = {"PRIVATE-TOKEN": token}
        self.failures: List[Dict[str, Any]] = []
        self.codes: List[Optional[str]] = []
        self.deadline = time.monotonic() + COLLECTION_BUDGET_SECONDS
        self.out_of_time: Optional[str] = None

    def fail(self, operation: str, kind: str, message: str, code: Optional[str]) -> None:
        self.failures.append({"operation": operation, "type": kind, "message": message})
        self.codes.append(code)

    def request(self, url: str, params: Optional[Dict[str, Any]]) -> requests.Response:
        """GET, waiting out a 429 while the wait ends before the deadline. The last 429 is returned."""
        for attempt in range(RATE_LIMIT_RETRIES + 1):
            response = requests.get(url, headers=self.headers, params=params, timeout=30)
            if response.status_code != 429 or attempt == RATE_LIMIT_RETRIES:
                break
            try:
                wait = max(0.0, float(response.headers.get("Retry-After", "")))
            except ValueError:
                wait = 5.0 * 2 ** attempt
            if time.monotonic() + wait >= self.deadline:
                break
            logger.warning("GitLab rate limit reached; retrying in %.0fs", wait)
            time.sleep(wait)
        return response

    def get(self, path: str, operation: str, quote_body: bool = True, refusable: bool = False,
            paged: bool = False) -> Any:
        """The answer of GET <project>/<path>, every page joined for a `paged` list. None when the call failed, and the
        ledger has the reason. Raises Refused on a 403 or 404 when `refusable`: the caller decides what it means.
        `quote_body` False keeps GitLab's answer out of the ledger, for a call whose answer can hold a secret."""
        url = f"{self.base}/{path}" if path else self.base
        items: List[Any] = []
        page = 1
        while True:
            if time.monotonic() >= self.deadline:
                if self.out_of_time is None:  # one ledger entry covers every call skipped from here on
                    self.out_of_time = f"stopped before {operation} after {COLLECTION_BUDGET_SECONDS} seconds; " \
                                       "the later calls were not made"
                    self.fail(operation, "TimeBudgetExceeded", self.out_of_time, "partial_failure")
                raise OutOfTime(self.out_of_time)
            if page > MAX_PAGES:
                self.fail(operation, "PageLimitExceeded", f"more than {MAX_PAGES} pages of {PER_PAGE}", "partial_failure")
                return None
            try:
                response = self.request(url, {"per_page": PER_PAGE, "page": page} if paged else None)
                if refusable and response.status_code in (403, 404):
                    raise Refused(response.status_code)
                if response.status_code != 200:
                    body = f" {response.text[:200]}" if quote_body else ""
                    self.fail(operation, "HTTPError", f"{response.status_code}{body}",
                              STATUS_CODES.get(response.status_code, "partial_failure"))
                    return None
                answer = response.json()
            except (requests.exceptions.RequestException, ValueError) as e:
                # requests' JSONDecodeError is a RequestException and a ValueError: it is a bad answer, not the network.
                network = isinstance(e, requests.exceptions.RequestException) and not isinstance(e, ValueError)
                message = error_text(e) if quote_body or network else "the answer is not JSON"
                self.fail(operation, type(e).__name__, message, "target_unreachable" if network else "partial_failure")
                return None
            if not paged:
                if not isinstance(answer, dict):
                    self.fail(operation, "TypeError", "expected an object", "partial_failure")
                    return None
                return answer
            if not isinstance(answer, list) or not all(isinstance(item, dict) for item in answer):
                self.fail(operation, "TypeError", "expected a list of objects", "partial_failure")
                return None
            items += answer
            next_page = response.headers.get("X-Next-Page") or ""
            if not next_page:
                return items
            if not next_page.isdigit():
                self.fail(operation, "ValueError", f"X-Next-Page is not a page number: {next_page[:20]!r}",
                          "partial_failure")
                return None
            page = int(next_page)


def pick(record: Dict[str, Any], fields: Tuple[str, ...]) -> Dict[str, Any]:
    """The named keys of `record`. A key that GitLab did not return is null."""
    return {name: record.get(name) for name in fields}


def access_list(value: Any, fields: Tuple[str, ...]) -> Optional[List[Dict[str, Any]]]:
    return [pick(e, fields) for e in value if isinstance(e, dict)] if isinstance(value, list) else None


def describe_branch(branch: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": branch.get("name"),
        "push_access_levels": access_list(branch.get("push_access_levels"), BRANCH_ACCESS_FIELDS),
        "merge_access_levels": access_list(branch.get("merge_access_levels"), BRANCH_ACCESS_FIELDS),
        "unprotect_access_levels": access_list(branch.get("unprotect_access_levels"), BRANCH_ACCESS_FIELDS),
        "allow_force_push": branch.get("allow_force_push"),
        "code_owner_approval_required": branch.get("code_owner_approval_required"),
        "inherited": branch.get("inherited"),
    }


def usernames(value: Any) -> Optional[List[Any]]:
    return [u.get("username") for u in value if isinstance(u, dict)] if isinstance(value, list) else None


def describe_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    groups, branches = rule.get("groups"), rule.get("protected_branches")
    return {
        "name": rule.get("name"),
        "rule_type": rule.get("rule_type"),
        "report_type": rule.get("report_type"),
        "approvals_required": rule.get("approvals_required"),
        "eligible_approvers": usernames(rule.get("eligible_approvers")),
        "users": usernames(rule.get("users")),
        "groups": [g.get("full_path") for g in groups if isinstance(g, dict)] if isinstance(groups, list) else None,
        "contains_hidden_groups": rule.get("contains_hidden_groups"),
        "applies_to_all_protected_branches": rule.get("applies_to_all_protected_branches"),
        "protected_branches": [b.get("name") for b in branches if isinstance(b, dict)]
        if isinstance(branches, list) else None,
    }


def describe_environment(environment: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "name": environment.get("name"),
        "deploy_access_levels": access_list(environment.get("deploy_access_levels"), DEPLOY_ACCESS_FIELDS),
        "required_approval_count": environment.get("required_approval_count"),
        "approval_rules": access_list(environment.get("approval_rules"), ENV_RULE_FIELDS),
    }


def describe_approval_setting(answer: Dict[str, Any]) -> Dict[str, Any]:
    return {
        name: pick(value, ("value", "locked", "inherited_from")) if isinstance(value, dict) else value
        for name, value in answer.items()
    }


def token_is_maintainer(project: Optional[Dict[str, Any]]) -> Optional[bool]:
    """True if the token's project or group role is Maintainer or higher, False if lower, None if GitLab did not say.
    Both roles are null for a role from a group shared with the project, and for an administrator: then None."""
    permissions = (project or {}).get("permissions")
    if not isinstance(permissions, dict):
        return None
    levels = [(permissions.get(k) or {}).get("access_level") for k in ("project_access", "group_access")]
    levels = [lv for lv in levels if isinstance(lv, int)]
    return max(levels) >= MAINTAINER if levels else None


def tier_signals(project: Optional[Dict[str, Any]]) -> Dict[str, Optional[bool]]:
    return {feature: (key in project) if project else None for feature, key in TIER_SIGNALS.items()}


def section(status: str, value: Any = None, reason: Optional[str] = None, key: str = "items") -> Dict[str, Any]:
    """A section of the evidence. `key` is "items" for a list and "settings" for an object; it is null unless read."""
    return {"read_status": status, "reason": reason, key: value}


class Collector:
    """Reads each section, and decides what a refused call means."""

    def __init__(self, client: Client, project: Optional[Dict[str, Any]]) -> None:
        self.client = client
        self.project = project
        self.maintainer = token_is_maintainer(project)
        self.signals = tier_signals(project)

    def turned_off(self, access_levels: Tuple[str, ...]) -> bool:
        """True if one of the project's named access levels is "disabled". GitLab's project policy then refuses
        the calls that need the feature, for every role."""
        project = self.project or {}
        return "disabled" in tuple(project.get(name) for name in access_levels)

    def refused(self, operation: str, status: int, feature: str, tier: str, key: str,
                missing_in_old_versions: bool) -> Dict[str, Any]:
        """A 403 or 404 means the tier lacks the feature, or the token lacks the role. GitLab adds a TIER_SIGNALS key
        to the project's own answer when the tier has the feature, and the answer gives the token's role."""
        licensed = self.signals.get(feature)
        if licensed is False and self.maintainer:
            return section("not_available_on_tier", key=key, reason=f"GitLab answered {status}; the project's tier "
                           f"does not have {feature} ({tier}), and the token has the Maintainer role")
        if licensed and self.maintainer and status == 404 and missing_in_old_versions:
            return section("not_in_this_gitlab_version", key=key,
                           reason="GitLab answered 404; this GitLab version does not have the endpoint")
        if licensed and self.maintainer:
            message = f"{status}: the project's tier has {feature} and the token has the Maintainer role, but " \
                      "GitLab refused; check that the token has the read_api scope"
        elif licensed:
            message = f"{status}: the project's tier has {feature}, so the token lacks permission; it needs the " \
                      "Maintainer role"
        elif self.maintainer is None:
            message = f"{status}: either the tier does not have {feature} ({tier}) or the token lacks the Maintainer " \
                      "role; GitLab did not give the token's role, so the fetcher cannot tell which"
        else:
            message = f"{status}: either the tier does not have {feature} ({tier}) or the token lacks the Maintainer " \
                      "role; the token's role is below Maintainer, so the fetcher cannot tell which"
        self.client.fail(operation, "Forbidden" if status == 403 else "NotFound", message, "not_authorized")
        return section("failed", key=key, reason=message)

    def read(self, path: str, operation: str, describe: Any, quote_body: bool = True, feature: Optional[str] = None,
             tier: str = "", paged: bool = True, missing_in_old_versions: bool = False,
             needs: Optional[str] = None) -> Dict[str, Any]:
        """`needs` is "ci_cd" or "repository": a refusal while that project feature is turned off is a normal
        result."""
        key = "items" if paged else "settings"
        try:
            answer = self.client.get(path, operation, quote_body=quote_body,
                                     refusable=feature is not None or needs is not None, paged=paged)
        except OutOfTime as stopped:
            return section("failed", key=key, reason=str(stopped))
        except Refused as refusal:
            if needs and self.turned_off(NEEDED_ACCESS_LEVELS[needs]):
                what = "CI/CD or the repository" if needs == "ci_cd" else "the repository"
                return section(f"{needs}_disabled", key=key, reason=f"GitLab answered {refusal.status}; {what} is "
                               "turned off for the project, and GitLab then refuses this call for every role")
            if feature is None:
                message = f"{refusal.status}: the token lacks permission; it needs the Maintainer role"
                self.client.fail(operation, "Forbidden" if refusal.status == 403 else "NotFound", message,
                                 "not_authorized")
                return section("failed", key=key, reason=message)
            return self.refused(operation, refusal.status, feature, tier, key, missing_in_old_versions)
        if answer is None:
            return section("failed", key=key, reason=self.client.failures[-1]["message"])
        return section("read", [describe(item) for item in answer] if paged else describe(answer), key=key)


def count(items: Optional[List[Dict[str, Any]]], test: Any) -> Optional[int]:
    return None if items is None else sum(1 for item in items if test(item))


def branch_matches(pattern: str, branch: str) -> bool:
    """GitLab reads only * as a wildcard in a protected branch name. ? and [ ] are plain characters."""
    return re.fullmatch(".*".join(re.escape(part) for part in pattern.split("*")), branch, re.DOTALL) is not None


def default_branch_protected(default_branch: Any, branches: Optional[List[Dict[str, Any]]]) -> Optional[bool]:
    """True if a protected branch name, or its * wildcard, matches the default branch."""
    if branches is None or not isinstance(default_branch, str):
        return None
    return any(isinstance(b["name"], str) and branch_matches(b["name"], default_branch) for b in branches)


def needs_approval(environment: Dict[str, Any]) -> bool:
    rules = environment.get("approval_rules") or []
    return (environment.get("required_approval_count") or 0) > 0 or any(
        (r.get("required_approvals") or 0) > 0 for r in rules)


def summarize(evidence: Dict[str, Any]) -> Dict[str, Any]:
    branches = evidence["protected_branches"]["items"]
    rules = evidence["approval_rules"]["items"]
    environments = evidence["protected_environments"]["items"]
    variables = evidence["ci_variables"]["items"]
    sections = ("merge_settings", "protected_branches", "approval_settings", "approval_rules",
                "merge_request_approval_setting", "protected_environments", "ci_variables")
    return {
        "protected_branches": None if branches is None else len(branches),
        "protected_branches_allowing_force_push": count(branches, lambda b: b["allow_force_push"] is True),
        "protected_branches_requiring_code_owner_approval":
            count(branches, lambda b: b["code_owner_approval_required"] is True),
        "default_branch_protected":
            default_branch_protected((evidence["merge_settings"]["settings"] or {}).get("default_branch"), branches),
        "approval_rules": None if rules is None else len(rules),
        "approval_rules_requiring_approvals": count(rules, lambda r: (r["approvals_required"] or 0) > 0),
        "protected_environments": None if environments is None else len(environments),
        "protected_environments_requiring_approval": count(environments, needs_approval),
        "ci_variables": None if variables is None else len(variables),
        "ci_variables_protected": count(variables, lambda v: v["protected"] is True),
        "ci_variables_masked": count(variables, lambda v: v["masked"] is True),
        "ci_variables_hidden": count(variables, lambda v: v["hidden"] is True),
        "sections_not_available": [s for s in sections if evidence[s]["read_status"] not in ("read", "failed")],
        "sections_failed": [s for s in sections if evidence[s]["read_status"] == "failed"],
    }


def collect(client: Client) -> Dict[str, Any]:
    try:
        project = client.get("", "get project")
    except OutOfTime:
        project = None
    collector = Collector(client, project)
    merge_settings = section("read", pick(project, MERGE_SETTING_FIELDS), key="settings") if project else section(
        "failed", key="settings", reason=client.failures[-1]["message"])
    evidence = {
        "merge_settings": merge_settings,
        "protected_branches": collector.read("protected_branches", "list protected branches", describe_branch,
                                             needs="repository"),
        "approval_settings": collector.read(
            "approvals", "get approval settings", lambda a: pick(a, APPROVAL_SETTING_FIELDS),
            feature="merge_request_approvers", tier="Premium", paged=False),
        "approval_rules": collector.read(
            "approval_rules", "list approval rules", describe_rule, feature="merge_request_approvers", tier="Premium"),
        "merge_request_approval_setting": collector.read(
            "merge_request_approval_setting", "get merge request approval setting", describe_approval_setting,
            feature="merge_request_approvers", tier="Premium", paged=False, missing_in_old_versions=True),
        "protected_environments": collector.read(
            "protected_environments", "list protected environments", describe_environment,
            feature="protected_environments", tier="Premium", needs="ci_cd"),
        "ci_variables": collector.read(
            "variables", "list CI/CD variables", lambda v: pick(v, VARIABLE_FIELDS), quote_body=False,
            needs="ci_cd"),
    }
    rules = evidence["approval_rules"]
    if collector.signals["merge_request_approvers"] is False and rules["read_status"] == "read":
        # GitLab.com checks the instance license for this call, and a project that moved from Premium to Free keeps
        # its old rules. The tier does not enforce them, so they must not count as approvals.
        found = len(rules["items"])
        evidence["approval_rules"] = section("not_available_on_tier", reason=f"GitLab returned {found} approval "
                                             f"rule{'' if found == 1 else 's'}, but the project's tier does not "
                                             "have merge_request_approvers (Premium), so it does not enforce them")
    evidence["tier_signals"] = collector.signals
    evidence["token_is_maintainer"] = collector.maintainer
    return evidence


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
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

    client = Client(gitlab_url, api_token, project_id)
    collected = collect(client)
    evidence = {
        "metadata": {
            "project_id": project_id,
            "gitlab_url": gitlab_url,
            "scan_timestamp": current_timestamp(),
            "tier_signals": collected.pop("tier_signals"),
            "token_is_maintainer": collected.pop("token_is_maintainer"),
            "partial_failure": bool(client.failures),
            "api_failures": client.failures,
        },
        **collected,
    }
    evidence["summary"] = summarize(evidence)

    output_path = output_dir / f"gitlab_project_settings_{sanitize_for_filename(project_id)}.json"
    output_path.write_text(json.dumps(evidence, indent=2, default=str))
    logger.info("Evidence saved to %s", output_path)

    if client.failures:
        first = client.failures[0]
        more = f"; {len(client.failures) - 1} more in metadata.api_failures" if len(client.failures) > 1 else ""
        report_failure(f"GitLab {first['operation']} failed: {first['message']}{more}", client.codes[0])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
