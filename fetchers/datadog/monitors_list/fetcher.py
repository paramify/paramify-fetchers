#!/usr/bin/env python3
"""
DataDog Monitors Retrieval

Purpose: Retrieve monitor configurations to prove persistent alerting is defined for infrastructure and security events.

Inherited rules (shared code; see each module):
- datadog_paging: a failure on the first page is a failure, coded 401
  auth_failed, 403 not_authorized, 429 rate_limited (after 3 retries),
  connection error or timeout target_unreachable, anything else no code. A
  failure on a later page is partial_failure: the records read are kept and the
  summary counts are null. A page whose body is null (no monitor list) is a
  failed page, never "no monitors".
- The downtimes read is the one exception: a 403 there is a named gap
  (metadata.not_readable), because monitors_downtime also allows muting and the
  Datadog Read Only role leaves it out. Its figures are null; the run passes.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

# The shared run step (fetcher_run) lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
# Paging shared by the Datadog fetchers lives in the category's _shared/.
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))

from datadog_client import current_timestamp, get_base_url, get_dd_headers  # noqa: E402
from datadog_paging import (  # noqa: E402
    PagedRecords,
    PagingError,
    error_result,
    failure_result,
    paginate_page_number,
    records_at,
    request_json,
    walk,
    with_paging_status,
)
from fetcher_run import run_fetcher  # noqa: E402

logger = logging.getLogger("datadog_monitors_list")


def fetch_all_monitors(base_url: str, headers: Dict[str, str]) -> List[Dict[str, Any]]:
    """Every monitor. GET /api/v1/monitor pages with `page` (from 0) and
    `page_size` and returns a bare JSON list. Raises PagingError if the first
    page fails; a later failure comes back on the returned list's `.error`."""
    return paginate_page_number(
        f"{base_url}/api/v1/monitor",
        headers,
        operation="Datadog list monitors",
        page_size=100,
        size_param="page_size",
        number_param="page",
        records_key=None,
        params={"with_downtimes": "true"},
    )


DOWNTIMES_PATH = "/api/v2/downtime"
NOTIFICATION_RULES_PATH = "/api/v2/monitor/notification_rule"
POLICIES_PATH = "/api/v2/monitor/policy"
DOWNTIME_PAGE = 100


def fetch_active_downtimes(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    """Every downtime active now, read until the total the API reports."""

    def fetch(offset: int) -> Tuple[List[Dict[str, Any]], Optional[int]]:
        payload = request_json("GET", f"{base_url}{DOWNTIMES_PATH}", headers, params={
            "current_only": "true", "page[limit]": DOWNTIME_PAGE, "page[offset]": offset})
        data = records_at(payload, "data")
        total = ((payload.get("meta") or {}).get("page") or {}).get("total_filtered_count")
        read = offset + len(data)
        if not isinstance(total, int):
            return data, (read if len(data) >= DOWNTIME_PAGE else None)
        if read < total and not data:
            raise ValueError(f"the list ended after {read} of the {total} downtimes it reports")
        return data, (read if read < total else None)

    return walk("Datadog list active downtimes", fetch, 0, lambda offset: f"page[offset]={offset}")


def fetch_notification_rules(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    return paginate_page_number(
        f"{base_url}{NOTIFICATION_RULES_PATH}", headers, operation="Datadog list monitor notification rules",
        page_size=100, size_param="per_page", number_param="page")


def fetch_policies(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    try:
        return PagedRecords(records_at(request_json("GET", f"{base_url}{POLICIES_PATH}", headers), "data"))
    except (requests.exceptions.RequestException, ValueError) as e:
        raise PagingError("Datadog list monitor policies", "single request", 0, [], e) from e


# An @-mention in a monitor message names a notification target, for example
# @pagerduty-Service, @slack-channel, @webhook-name or @user@example.com. Often
# it sits inside a template block, as in {{#is_alert}}@pagerduty-Infra{{/is_alert}}.
# The @ must not follow a word character or an email local-part character, so
# the domain of a plain email address in the text is not read as a target.
_MENTION = re.compile(r"(?<![\w@.+\-])@([^\s{}()<>\[\],;'\"`]+)")
_MENTION_TRAILING = ".:!?"


def extract_notification_targets(message: str) -> List[str]:
    """The distinct @-mentions in a monitor message, in the order they appear."""
    targets: List[str] = []
    for match in _MENTION.finditer(message or ""):
        target = match.group(1).rstrip(_MENTION_TRAILING)
        if target and target not in targets:
            targets.append(target)
    return targets


def _option(monitor: Dict[str, Any], key: str) -> Any:
    """A v1 monitor option. The API nests these under ``options``; a top-level
    key is read only as a fallback for older payloads."""
    options = monitor.get("options") or {}
    if key in options:
        return options[key]
    return monitor.get(key)


def extract_monitor_fields(monitor: Dict[str, Any]) -> Dict[str, Any]:
    message = monitor.get("message", "") or ""
    return {
        "id": monitor.get("id"),
        "name": monitor.get("name"),
        "type": monitor.get("type"),
        "overall_state": monitor.get("overall_state"),
        # Kept whole: a cut message drops the @-mentions that name who is paged.
        "query": monitor.get("query") or "",
        "message": message,
        "notification_targets": extract_notification_targets(message),
        "tags": monitor.get("tags", []),
        "thresholds": _option(monitor, "thresholds"),
        "notify_no_data": _option(monitor, "notify_no_data"),
        "no_data_timeframe": _option(monitor, "no_data_timeframe"),
        "priority": monitor.get("priority"),
        "draft_status": monitor.get("draft_status"),
        "created": monitor.get("created"),
        "modified": monitor.get("modified"),
        "renotify_interval": _option(monitor, "renotify_interval"),
    }


def utc_iso(value: Any) -> Optional[str]:
    """An ISO or epoch-seconds time as UTC, so ends from both downtime APIs compare; None for no time."""
    if value is None:
        return None
    moment = datetime.fromisoformat(value) if isinstance(value, str) else datetime.fromtimestamp(value, timezone.utc)
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_downtime(item: Dict[str, Any]) -> Dict[str, Any]:
    """One active downtime: which monitors it silences, for which groups, and until when (None: no end)."""
    attrs = item.get("attributes") or {}
    target = attrs.get("monitor_identifier") or {}
    if target.get("monitor_id") is None and not target.get("monitor_tags"):
        raise ValueError(f"downtime {item.get('id')} doesn't say which monitors it silences")
    schedule = attrs.get("schedule") or {}
    times = schedule.get("current_downtime") or schedule
    return {
        "id": item.get("id"),
        "monitor_id": target.get("monitor_id"),
        "monitor_tags": list(target.get("monitor_tags") or []),
        "scope": attrs.get("scope"),
        "start": utc_iso(times.get("start")),
        "end": utc_iso(times.get("end")),
        "created": attrs.get("created"),
        "modified": attrs.get("modified"),
    }


def silences(downtime: Dict[str, Any], monitor: Dict[str, Any]) -> bool:
    if downtime["monitor_id"] is not None:
        return downtime["monitor_id"] == monitor.get("id")
    return downtime["monitor_tags"] == ["*"] or set(downtime["monitor_tags"]) <= set(monitor.get("tags") or [])


def mute_fields(monitor: Dict[str, Any], downtimes: List[Dict[str, Any]], complete: bool, now: datetime) -> Dict[str, Any]:
    """Whether the monitor is silenced now: unknown, not "not_muted", when the downtimes were not all read."""
    active: List[Dict[str, Any]] = []
    for old in monitor.get("matching_downtimes") or []:
        active.append({"id": old.get("id"), "scope": ",".join(old.get("scope") or ["*"]), "end": utc_iso(old.get("end"))})
    for scope, end in (_option(monitor, "silenced") or {}).items():
        if end is None or end > now.timestamp():
            active.append({"id": None, "scope": scope, "end": utc_iso(end)})
    for downtime in downtimes:
        if silences(downtime, monitor):
            active.append({k: downtime[k] for k in ("id", "scope", "end")})
    whole = [d for d in active if (d["scope"] or "*").strip() == "*"]
    if whole:
        state: Optional[str] = "muted"
    elif active:
        state = "scoped_downtime"
    else:
        state = "not_muted" if complete else None
    ends = [d["end"] for d in whole]
    return {
        "mute_state": state,
        "muted_until": (None if not whole else "no_end" if None in ends else max(ends)),
        "active_downtimes": active,
    }


def scope_tags(expression: str) -> Optional[List[str]]:
    """The tags a rule scope requires, when it is only key:value terms joined by AND; None for any other expression."""
    terms = [t for t in expression.split() if t != "AND"]
    plain = all(re.fullmatch(r"[A-Za-z][^\s():\"]*:[^\s()\"]+", t) for t in terms)
    return terms if terms and plain else None


def extract_notification_rule(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    match = attrs.get("filter") or {}
    conditional = attrs.get("conditional_recipients") or {}
    dynamic = attrs.get("dynamic_recipients") or {}
    always = [*(attrs.get("recipients") or []), *(conditional.get("fallback_recipients") or []),
              *(dynamic.get("fallback_recipients") or [])]
    sometimes = [r for c in conditional.get("conditions") or [] for r in c.get("recipients") or []]
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "filter_tags": match.get("tags"),
        "filter_scope": match.get("scope"),
        "recipients": always,
        "conditional_recipients": sometimes,
        "dynamic_recipients": dynamic.get("type"),
        "created": attrs.get("created"),
        "modified": attrs.get("modified"),
    }


def rule_reach(rule: Dict[str, Any], monitor: Dict[str, Any]) -> str:
    """Whether a rule sends this monitor's alerts to someone: yes, no, or possible.

    A rule matches the monitor's own tags plus, for a multi-alert monitor, those of the group that fired."""
    if not (rule["recipients"] or rule["conditional_recipients"] or rule["dynamic_recipients"]):
        return "no"
    wanted = rule["filter_tags"] or scope_tags(rule["filter_scope"] or "")
    if not wanted:
        return "possible"
    own = set(monitor.get("tags") or [])
    met = all(any(t.startswith(w[:-1]) for t in own) if w.endswith(":*") else w in own for w in wanted)
    if not met:
        return "no" if monitor.get("multi") is False else "possible"
    return "yes" if rule["recipients"] else "possible"


def target_fields(monitor: Dict[str, Any], rules: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Where the monitor's alerts go. `rules` is None when the notification rules could not be read."""
    escalation = extract_notification_targets(_option(monitor, "escalation_message") or "")
    reach = [(rule["name"] or rule["id"], rule_reach(rule, monitor)) for rule in rules or []]
    found = {answer for _, answer in reach}
    if extract_notification_targets(monitor.get("message") or "") or escalation:
        target: Optional[str] = "message"
    elif rules is None:
        target = None
    else:
        target = "notification_rule" if "yes" in found else "possible_rule" if "possible" in found else "none"
    return {
        "alert_target": target,
        "escalation_targets": escalation,
        "matching_notification_rules": None if rules is None else [name for name, answer in reach if answer == "yes"],
    }


def extract_policy(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    policy = attrs.get("policy") or {}
    return {
        "id": item.get("id"),
        "type": attrs.get("policy_type"),
        "tag_key": policy.get("tag_key"),
        "tag_key_required": policy.get("tag_key_required"),
        "valid_tag_values": policy.get("valid_tag_values"),
        "max_downtime_hours": policy["max_duration_ms"] / 3_600_000 if policy.get("max_duration_ms") else None,
    }


def modified_since(monitors: List[Dict[str, Any]], cutoff: datetime) -> Optional[int]:
    """Monitors edited since `cutoff`, or None when one has no readable modified date."""
    try:
        return sum(1 for m in monitors if datetime.fromisoformat(m["modified"]) >= cutoff)
    except (TypeError, ValueError):
        return None


class MonitorExtras:
    """The reads beside the monitor list: active downtimes, notification rules and policies."""

    def __init__(self, base_url: str, headers: Dict[str, str]) -> None:
        self.now = datetime.now(timezone.utc)
        self.failures: List[Dict[str, Any]] = []
        self.not_readable: List[Dict[str, Any]] = []
        self.downtimes_state = "read"
        try:
            walked = fetch_active_downtimes(base_url, headers)
            self.downtimes = [extract_downtime(d) for d in walked]
            if walked.error is not None:
                raise walked.error
        except (PagingError, ValueError) as e:
            self.downtimes = getattr(self, "downtimes", [])
            if isinstance(e, PagingError) and e.status_code == 403 and e.pages_completed == 0:
                self.downtimes_state = "not_permitted"
                self.not_readable.append({
                    "operation": "Datadog list active downtimes", "status_code": 403, "permission": "monitors_downtime"})
            else:
                self.downtimes_state = "failed"
                self._fail("Datadog list active downtimes", e)
        self.downtimes_complete = self.downtimes_state == "read"
        rules = self._read("Datadog list monitor notification rules", fetch_notification_rules, extract_notification_rule,
                           base_url, headers)
        self.rules = None if rules is None else list({r["id"]: r for r in rules}.values())
        self.policies = self._read("Datadog list monitor policies", fetch_policies, extract_policy, base_url, headers)

    def _fail(self, operation: str, error: Exception) -> None:
        cause = error if isinstance(error, PagingError) else PagingError(operation, "a record", 1, [], error)
        self.failures.append(cause.api_failure())

    def _read(self, operation: str, fetch: Callable[[str, Dict[str, str]], PagedRecords],
              extract: Callable[[Dict[str, Any]], Dict[str, Any]], base_url: str, headers: Dict[str, str],
              ) -> Optional[List[Dict[str, Any]]]:
        """Every record, or None (with the failure noted) when the list was not read in full."""
        try:
            walked = fetch(base_url, headers)
            if walked.error is not None:
                raise walked.error
            return [extract(item) for item in walked]
        except PagingError as e:
            self._fail(operation, e)
            return None

    def summarize(self, monitors: List[Dict[str, Any]]) -> Dict[str, Any]:
        def tally(field: str, values: Tuple[str, ...]) -> Dict[str, int]:
            counts = Counter(m[field] if m[field] in values else "unknown" for m in monitors)
            return {v: counts[v] for v in values}

        muted = [m for m in monitors if m["mute_state"] == "muted"]
        rules, policies, complete = self.rules, self.policies, self.downtimes_complete
        return {
            "monitors_by_draft_status": tally("draft_status", ("published", "draft", "unknown")),
            "downtimes_read": self.downtimes_state,
            "monitors_by_mute_state": tally("mute_state", ("muted", "scoped_downtime", "not_muted")) if complete else None,
            "muted_monitors": (
                [{k: m[k] for k in ("id", "name", "muted_until")} for m in muted] if complete else None),
            "monitors_muted_without_end": (
                sum(1 for m in muted if m["muted_until"] == "no_end") if complete else None),
            "monitors_by_alert_target": (
                None if rules is None
                else tally("alert_target", ("message", "notification_rule", "possible_rule", "none"))),
            "monitors_without_alert_target": (
                None if rules is None else [m["name"] for m in monitors if m["alert_target"] == "none"]),
            "total_notification_rules": None if rules is None else len(rules),
            "notification_rules_without_recipients": None if rules is None else [
                r["name"] for r in rules
                if not (r["recipients"] or r["conditional_recipients"] or r["dynamic_recipients"])],
            "total_monitor_policies": None if policies is None else len(policies),
            "monitor_policies_by_type": (
                None if policies is None
                else {t: sum(1 for p in policies if p["type"] == t) for t in ("tag", "downtime")}),
            "monitors_modified_last_90_days": modified_since(monitors, self.now - timedelta(days=90)),
        }


def get_monitors_list() -> Dict[str, Any]:
    try:
        base_url = get_base_url()
        headers = get_dd_headers()
    except RuntimeError as e:
        return error_result(str(e), current_timestamp(), "bad_config")
    endpoint = f"{base_url}/api/v1/monitor"

    try:
        monitors = fetch_all_monitors(base_url, headers)
        extras = MonitorExtras(base_url, headers)
        extracted = [
            {**extract_monitor_fields(m), **mute_fields(m, extras.downtimes, extras.downtimes_complete, extras.now),
             **target_fields(m, extras.rules)}
            for m in monitors
        ]

        status_counts: Dict[str, int] = dict(Counter(
            m.get("overall_state", "Unknown") or "Unknown" for m in extracted
        ))
        type_counts: Dict[str, int] = dict(Counter(
            m.get("type", "unknown") or "unknown" for m in extracted
        ))

        monitors_in_alert = sum(1 for m in extracted if m.get("overall_state") == "Alert")

        summary: Dict[str, Any] = {
            "total_monitors": len(extracted),
            "monitors_by_status": status_counts,
            "monitors_by_type": type_counts,
            "monitors_in_alert_count": monitors_in_alert,
            **extras.summarize(extracted),
        }
        return with_paging_status(
            {
                "status": "success" if extracted else "partial_or_empty",
                "api_endpoint": endpoint,
                "api_endpoints_additional": [
                    f"{base_url}{p}" for p in (DOWNTIMES_PATH, NOTIFICATION_RULES_PATH, POLICIES_PATH)],
                "record_count": len(extracted),
                "data": extracted,
                "downtimes": extras.downtimes if extras.downtimes or extras.downtimes_complete else None,
                "notification_rules": extras.rules,
                "monitor_policies": extras.policies,
                "summary": summary,
                "metadata": {"not_readable": extras.not_readable} if extras.not_readable else {},
                "retrieved_at": current_timestamp(),
            },
            monitors,
            # A figure that depends on a failed extra read is already null; a cut monitor list nulls them all.
            keep_summary=() if getattr(monitors, "error", None) else tuple(summary),
            other_failures=extras.failures,
        )

    except PagingError as e:
        return failure_result(e, endpoint, current_timestamp())
    except Exception as e:
        return error_result(str(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_monitors_list.json", get_monitors_list, logger)


if __name__ == "__main__":
    sys.exit(main())
