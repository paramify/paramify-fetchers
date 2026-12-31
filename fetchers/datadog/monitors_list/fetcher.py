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
- datadog_records: one record in an unexpected shape fails the run as partial;
  the figures that need it are null, and the other records stay.
- fetcher_run / failure_rules: exit 0 only for success or partial_or_empty with
  nothing failed; otherwise exit 1, with that code (if any) in the status file.
"""

import logging
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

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
    ShortWalk,
    error_result,
    failure_result,
    records_at,
    request_json,
    walk,
    with_paging_status,
)
from datadog_records import OddRecord, in_shape, read_each, text, texts  # noqa: E402
from fetcher_run import run_fetcher  # noqa: E402
from fetcher_status import error_text  # noqa: E402

logger = logging.getLogger("datadog_monitors_list")


MONITOR_PAGE = 100
MONITOR_TIMEOUT = 120  # seconds: Datadog documents page_size only with `page`, so one answer can hold every monitor


def monitors_after(payload: Any, last_id: int) -> List[Dict[str, Any]]:
    """One page of monitors. Each must have a higher id than the one before, or the next page could skip or repeat one."""
    page = records_at(payload, None)
    for monitor in page:
        found = monitor.get("id") if isinstance(monitor, dict) else None
        if not isinstance(found, int) or found <= last_id:
            raise ValueError("the monitors did not come back in the order of their ids, so one may be missing or repeated")
        last_id = found
    return page


def fetch_all_monitors(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    """Every monitor. Each page starts after the last id read, so one added or deleted meanwhile moves no other.

    Raises PagingError if the first page fails; a later failure comes back on the returned list's `.error`."""
    def fetch(last_id: int) -> Tuple[List[Dict[str, Any]], Optional[int]]:
        page = monitors_after(request_json("GET", f"{base_url}/api/v1/monitor", headers, params={
            "with_downtimes": "true", "id_offset": last_id, "page_size": MONITOR_PAGE}, timeout=MONITOR_TIMEOUT), last_id)
        return page, (page[-1]["id"] if page else None)  # only an empty page is the end

    return walk("Datadog list monitors", fetch, 0, lambda last_id: f"id_offset={last_id}")


DOWNTIMES_PATH = "/api/v2/downtime"
NOTIFICATION_RULES_PATH = "/api/v2/monitor/notification_rule"
POLICIES_PATH = "/api/v2/monitor/policy"
DOWNTIMES_READ = "Datadog list active downtimes"
RULES_READ = "Datadog list monitor notification rules"
POLICIES_READ = "Datadog list monitor policies"
DOWNTIME_PAGE = 100
RULE_PAGE = 1000  # the most Datadog allows, and its default limit of rules per organization
MAX_READS = 3
NO_END = "no_end"

# One page: its records, the next page (None for the last) and the total the API reports, if it does.
Page = Tuple[List[Dict[str, Any]], Optional[int], Optional[int]]


def read_settled(operation: str, fetch: Callable[[int], Page], describe: Callable[[int], str]) -> PagedRecords:
    """The whole list. One that takes more than one page is read until two reads in a row agree.

    A list that changes between two pages skips a record, often with no repeat and the same total."""
    before: Optional[Set[str]] = None
    walked, pages = PagedRecords(), 0
    for _ in range(MAX_READS):
        filled, totals = [], set()

        def one_page(state: int) -> Tuple[List[Dict[str, Any]], Optional[int]]:
            nonlocal pages
            records, following, total = fetch(state)
            pages += 1
            filled.append(bool(records))
            totals.add(total or 0)
            return records, following

        try:
            walked = walk(operation, one_page, 0, describe)
        except PagingError as e:
            raise PagingError(operation, e.page, pages, [], e.cause) from e
        if walked.error is not None:
            return walked
        ids = [str(r["id"]) if isinstance(r, dict) and r.get("id") else f"record {n}" for n, r in enumerate(walked)]
        whole = len(set(ids)) == len(ids) and len(ids) >= max(totals)
        if whole and (sum(filled) < 2 or set(ids) == before):
            return walked
        before = set(ids)
    walked.error = PagingError(operation, "the last read", pages, list(walked), ShortWalk(
        f"the list changed between its pages in {MAX_READS} reads, so a record may be missing"))
    return walked


def downtime_page(payload: Any, offset: int) -> Page:
    data = records_at(payload, "data")
    total = ((payload.get("meta") or {}).get("page") or {}).get("total_filtered_count")
    if total is None and not data and not offset:
        total = 0  # an empty first page: no downtime is active
    if not isinstance(total, int):
        raise ValueError("a page of downtimes came without its total, so a list cut short would look complete")
    read = offset + len(data)
    if read < total and not data:
        raise ValueError(f"the list ended after {read} of the {total} downtimes it reports")
    return data, (read if read < total else None), total


def fetch_active_downtimes(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    def fetch(offset: int) -> Page:
        payload = request_json("GET", f"{base_url}{DOWNTIMES_PATH}", headers, params={
            "current_only": "true", "page[limit]": DOWNTIME_PAGE, "page[offset]": offset})
        return in_shape(lambda body: downtime_page(body, offset), payload)

    return read_settled(DOWNTIMES_READ, fetch, lambda offset: f"page[offset]={offset}")


def fetch_notification_rules(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    def fetch(page: int) -> Page:
        data = records_at(request_json("GET", f"{base_url}{NOTIFICATION_RULES_PATH}", headers,
                                       params={"per_page": RULE_PAGE, "page": page}), "data")
        # Whole hundreds: a server that caps per_page at its default of 100 can have more.
        return data, (page + 1 if data and len(data) % 100 == 0 else None), None

    return read_settled(RULES_READ, fetch, lambda page: f"page {page}")


def fetch_policies(base_url: str, headers: Dict[str, str]) -> PagedRecords:
    try:
        return PagedRecords(records_at(request_json("GET", f"{base_url}{POLICIES_PATH}", headers), "data"))
    except (requests.exceptions.RequestException, ValueError) as e:
        raise PagingError(POLICIES_READ, "single request", 0, [], e) from e


# An @-mention in a monitor message names a notification target, for example
# @pagerduty-Service, @slack-channel, @webhook-name or @user@example.com. Often
# it sits inside a template block, as in {{#is_alert}}@pagerduty-Infra{{/is_alert}}.
# The @ must not follow a word character or an email local-part character, so
# the domain of a plain email address in the text is not read as a target.
_MENTION = re.compile(r"(?<![\w@.+\-])@([^\s{}()<>\[\],;'\"`]+)")
_MENTION_TRAILING = ".:!?"
# Parts of a message that the first alert leaves out: Datadog sends them only when it re-notifies, or on recovery.
_LATER_BLOCK = re.compile(r"\{\{\s*#(is_renotify|is_\w*recovery)\s*\}\}(.*?)\{\{\s*/\1\s*\}\}", re.DOTALL)


def extract_notification_targets(message: str) -> List[str]:
    """The distinct @-mentions in a monitor message, in the order they appear."""
    targets: List[str] = []
    for match in _MENTION.finditer(message or ""):
        target = match.group(1).rstrip(_MENTION_TRAILING)
        if target and target not in targets:
            targets.append(target)
    return targets


def first_alert_targets(message: str) -> List[str]:
    """The @-mentions the first alert reaches: not the ones named only for a re-notification or a recovery."""
    return extract_notification_targets(_LATER_BLOCK.sub(" ", message))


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
        "notification_targets": first_alert_targets(message),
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
    try:
        moment = datetime.fromisoformat(value) if isinstance(value, str) else datetime.fromtimestamp(value, timezone.utc)
    except (OSError, OverflowError, TypeError, ValueError) as e:
        raise OddRecord("a time can't be read") from e
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def extract_downtime(item: Dict[str, Any]) -> Dict[str, Any]:
    """One active downtime: which monitors it silences, for which groups, and until when (None: not stated)."""
    attrs = item.get("attributes") or {}
    target = attrs.get("monitor_identifier") or {}
    monitor_id, tags = target.get("monitor_id"), texts(target.get("monitor_tags")) or []
    if not isinstance(monitor_id, int) and (monitor_id is not None or not tags):
        raise OddRecord("a downtime doesn't say which monitors it silences")
    schedule = attrs.get("schedule") or {}
    recurring = "recurrences" in schedule
    times = (schedule.get("current_downtime") or {}) if recurring else schedule
    start, end = utc_iso(times.get("start")), utc_iso(times.get("end"))
    return {
        "id": item.get("id"),
        "monitor_id": monitor_id,
        "monitor_tags": tags,
        "scope": text(attrs.get("scope")),
        "start": start,
        # A one-time downtime always has a start, and no end when it never ends.
        "end": end or (NO_END if start and not recurring else None),
        "created": attrs.get("created"),
        "modified": attrs.get("modified"),
    }


def silences(downtime: Dict[str, Any], monitor: Dict[str, Any]) -> Optional[bool]:
    """Whether the downtime covers the monitor; None when it goes by tags and the monitor came without them."""
    if downtime["monitor_id"] is not None:
        return downtime["monitor_id"] == monitor["id"]
    if downtime["monitor_tags"] == ["*"]:
        return True
    tags = monitor.get("tags")
    return None if tags is None else set(downtime["monitor_tags"]) <= set(tags)


def older_downtimes(monitor: Dict[str, Any], now: datetime) -> List[Dict[str, Any]]:
    """The v1 downtimes the monitor itself carries."""
    found = []
    for old in monitor.get("matching_downtimes") or []:
        scope = texts(old.get("scope"))
        found.append({"id": old.get("id"), "scope": None if scope is None else ",".join(scope) or "*",
                      "end": utc_iso(old.get("end")) or (NO_END if "end" in old else None)})
    for scope, end in (_option(monitor, "silenced") or {}).items():
        if end is None or end > now.timestamp():
            found.append({"id": None, "scope": scope, "end": utc_iso(end) or NO_END})
    return found


def mute_fields(monitor: Dict[str, Any], downtimes: List[Dict[str, Any]], complete: bool, now: datetime) -> Dict[str, Any]:
    """Whether the monitor is silenced now: null, not "not_muted", when that isn't known."""
    covers = [(d, silences(d, monitor)) for d in downtimes]
    active = older_downtimes(monitor, now) + [{k: d[k] for k in ("id", "scope", "end")} for d, answer in covers if answer]
    whole = [d for d in active if (d["scope"] or "").strip() == "*"]
    unsure = not complete or any(answer is None for _, answer in covers) or any(not d["scope"] for d in active)
    ends = [d["end"] for d in whole]
    until = NO_END if NO_END in ends else "unknown" if None in ends else max(ends, default=None)
    return {
        "mute_state": "muted" if whole else None if unsure else "scoped_downtime" if active else "not_muted",
        "muted_until": until,
        "active_downtimes": active,
    }


def scope_tags(expression: str) -> Optional[List[str]]:
    """The tags a rule scope requires, when it is only key:value terms joined by AND; None for any other expression."""
    terms = [t for t in expression.split() if t != "AND"]
    plain = all(re.fullmatch(r"[A-Za-z][^\s():\"]*:[^\s()\"]+", t) for t in terms)
    return terms if terms and plain else None


def rule_time(attrs: Dict[str, Any], name: str) -> Optional[str]:
    """Datadog's spec says `created` and `modified`; its API sends `created_at` and `modified_at`, and 1970 for never modified."""
    value = text(attrs.get(name) or attrs.get(f"{name}_at"))
    return None if value and value.startswith("1970-01-01") else value


def extract_notification_rule(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    match = attrs.get("filter") or {}
    conditional = attrs.get("conditional_recipients") or {}
    dynamic = attrs.get("dynamic_recipients") or {}
    always = [r for source, key in ((attrs, "recipients"), (conditional, "fallback_recipients"), (dynamic, "fallback_recipients"))
              for r in texts(source.get(key)) or []]
    sometimes = [r for c in conditional.get("conditions") or [] for r in texts(c.get("recipients")) or []]
    stated = any(attrs.get(k) is not None for k in ("recipients", "conditional_recipients", "dynamic_recipients"))
    return {
        "id": item.get("id"),
        "name": attrs.get("name"),
        "filter_tags": texts(match.get("tags")),
        "filter_scope": text(match.get("scope")),
        "recipients": always,
        "conditional_recipients": sometimes,
        "dynamic_recipients": dynamic.get("type"),
        "names_a_recipient": bool(always or sometimes or dynamic) if stated else None,
        "created": rule_time(attrs, "created"),
        "modified": rule_time(attrs, "modified"),
    }


def rule_reach(rule: Dict[str, Any], monitor: Dict[str, Any]) -> str:
    """Whether a rule sends this monitor's alerts to someone: yes, no, or possible.

    A rule matches the monitor's own tags plus, for a multi-alert monitor, those of the group that fired."""
    if rule["names_a_recipient"] is False:
        return "no"
    wanted, own = rule["filter_tags"] or scope_tags(rule["filter_scope"] or ""), monitor.get("tags")
    if not wanted or own is None:
        return "possible"
    met = all(any(t.startswith(w[:-1]) for t in own) if w.endswith(":*") else w in own for w in wanted)
    if not met:
        return "no" if monitor.get("multi") is False else "possible"
    return "yes" if rule["recipients"] else "possible"


def target_fields(monitor: Dict[str, Any], rules: List[Dict[str, Any]], complete: bool) -> Dict[str, Any]:
    """Where the monitor's alerts go: null when that isn't known. `complete` is whether every rule was read."""
    message = monitor.get("message") or ""
    later = [block for kind, block in _LATER_BLOCK.findall(message) if kind == "is_renotify"]
    escalation = extract_notification_targets(" ".join([_option(monitor, "escalation_message") or "", *later]))
    reach = [(rule["name"] or rule["id"], rule_reach(rule, monitor)) for rule in rules]
    found = {answer for _, answer in reach}
    if first_alert_targets(message):
        target: Optional[str] = "message"
    elif "yes" in found:
        target = "notification_rule"
    elif not complete or "message" not in monitor:
        target = None
    elif "possible" in found:
        target = "possible_rule"
    else:  # Datadog sends an escalation message only when the monitor re-notifies
        target = "escalation_only" if escalation and _option(monitor, "renotify_interval") else "none"
    return {
        "alert_target": target,
        "escalation_targets": escalation,
        "matching_notification_rules": [name for name, answer in reach if answer == "yes"] if complete else None,
    }


def extract_policy(item: Dict[str, Any]) -> Dict[str, Any]:
    attrs = item.get("attributes") or {}
    policy = attrs.get("policy") or {}
    return {
        "id": item.get("id"),
        "type": text(attrs.get("policy_type")),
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


MONITOR_EXTRA_FIELDS = ("mute_state", "muted_until", "active_downtimes", "alert_target", "escalation_targets",
                        "matching_notification_rules")
ALERT_TARGETS = ("message", "notification_rule", "possible_rule", "escalation_only", "none")


class MonitorExtras:
    """The reads beside the monitor list: active downtimes, notification rules and policies."""

    def __init__(self, base_url: str, headers: Dict[str, str]) -> None:
        self.now = datetime.now(timezone.utc)
        self.base_url, self.headers = base_url, headers
        self.failures: List[Dict[str, Any]] = []
        self.not_readable: List[Dict[str, Any]] = []
        self.downtimes, self.downtimes_complete = self._read(DOWNTIMES_READ, fetch_active_downtimes, extract_downtime)
        self.rules, self.rules_complete = self._read(RULES_READ, fetch_notification_rules, extract_notification_rule)
        self.policies, self.policies_complete = self._read(POLICIES_READ, fetch_policies, extract_policy)

    def _read(self, operation: str, fetch: Callable[[str, Dict[str, str]], PagedRecords],
              extract: Callable[[Dict[str, Any]], Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], bool]:
        """The records that could be read, and whether that is all of them. What failed is noted."""
        try:
            walked = fetch(self.base_url, self.headers)
        except PagingError as e:
            if operation == DOWNTIMES_READ and e.status_code == 403 and e.pages_completed == 0:
                self.not_readable.append({"operation": operation, "status_code": 403, "permission": "monitors_downtime"})
            else:
                self.failures.append(e.api_failure())
            return [], False
        if walked.error is not None:
            self.failures.append(walked.error.api_failure())
        records = read_each(operation, walked, extract, self.failures)
        known = [r for r in records if r is not None]
        return known, walked.error is None and len(known) == len(records)

    def monitor_fields(self, monitors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        def read(monitor: Dict[str, Any]) -> Dict[str, Any]:
            return {**mute_fields(monitor, self.downtimes, self.downtimes_complete, self.now),
                    **target_fields(monitor, self.rules, self.rules_complete)}

        found = read_each("Datadog read each monitor's muting and alert target", monitors, read, self.failures)
        return [dict.fromkeys(MONITOR_EXTRA_FIELDS) if fields is None else fields for fields in found]

    def summarize(self, monitors: List[Dict[str, Any]]) -> Dict[str, Any]:
        def tally(field: str, values: Tuple[str, ...]) -> Dict[str, int]:
            counts = Counter(m[field] if m[field] in values else "unknown" for m in monitors)
            return {v: counts[v] for v in values}

        muted = [m for m in monitors if m["mute_state"] == "muted"]
        mute_known = self.downtimes_complete and all(m["mute_state"] for m in monitors)
        ends_known = mute_known and all(m["muted_until"] != "unknown" for m in muted)
        target_known = self.rules_complete and all(m["alert_target"] for m in monitors)
        recipients_known = self.rules_complete and all(r["names_a_recipient"] is not None for r in self.rules)
        policy_types = Counter(p["type"] or "unknown" for p in self.policies)
        return {
            "monitors_by_draft_status": tally("draft_status", ("published", "draft", "unknown")),
            "downtimes_read": (
                "read" if self.downtimes_complete else "not_permitted" if self.not_readable else "failed"),
            "monitors_by_mute_state": (
                tally("mute_state", ("muted", "scoped_downtime", "not_muted")) if mute_known else None),
            "muted_monitors": (
                [{k: m[k] for k in ("id", "name", "muted_until")} for m in muted] if mute_known else None),
            "monitors_muted_without_end": (
                sum(1 for m in muted if m["muted_until"] == NO_END) if ends_known else None),
            "monitors_by_alert_target": tally("alert_target", ALERT_TARGETS) if target_known else None,
            "monitors_without_alert_target": (
                [m["name"] for m in monitors if m["alert_target"] == "none"] if target_known else None),
            "total_notification_rules": len(self.rules) if self.rules_complete else None,
            "notification_rules_without_recipients": (
                [r["name"] for r in self.rules if not r["names_a_recipient"]] if recipients_known else None),
            "total_monitor_policies": len(self.policies) if self.policies_complete else None,
            "monitor_policies_by_type": (
                {"tag": 0, "downtime": 0, **policy_types} if self.policies_complete else None),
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
            {**extract_monitor_fields(m), **more}
            for m, more in zip(monitors, extras.monitor_fields(monitors), strict=True)]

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
                "downtimes": extras.downtimes if extras.downtimes_complete else extras.downtimes or None,
                "notification_rules": extras.rules if extras.rules_complete else extras.rules or None,
                "monitor_policies": extras.policies if extras.policies_complete else extras.policies or None,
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
        return error_result(error_text(e), current_timestamp())


def main() -> int:
    return run_fetcher("datadog_monitors_list.json", get_monitors_list, logger)


if __name__ == "__main__":
    sys.exit(main())
