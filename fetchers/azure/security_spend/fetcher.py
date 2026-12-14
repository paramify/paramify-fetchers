#!/usr/bin/env python3
"""The resources carrying a configured security tag, from Resource Graph, and their monthly actual cost from Cost Management."""

import logging
import os
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import tag_index  # noqa: E402
from azure_common import Collector, basename, resource_group_from_id  # noqa: E402
from azure_rest import ArmError, bounded_int_config, parse_time, run_subscription  # noqa: E402
from resource_exclusions import has_tag, tag_name_value  # noqa: E402

NAME = "azure_security_spend"
TAG_ENV = "SECURITY_SPEND_TAG"
MONTHS_ENV = "SECURITY_SPEND_LOOKBACK_MONTHS"
DEFAULT_MONTHS = 3
# Cost Management charges one query unit per month queried, and allows 12 per 10 seconds per tenant.
MAX_MONTHS = 12
COST_API = "2025-03-01"
# A guard, not a cap: reaching it means Cost Management kept handing back nextLinks.
MAX_PAGES = 1000
# Microsoft documents no date column for Monthly granularity; Daily's is UsageDate, a yyyymmdd number.
DATE_COLUMNS = ("BillingMonth", "UsageMonth", "UsageDate")
COST_COLUMNS = ("Cost", "totalCost", "PreTaxCost")
GLOB_CHARS = frozenset("*?[")

READ, NOT_CONFIGURED, NOT_AUTHORIZED, NOT_READ = "read", "not_configured", "not_authorized", "not_read"
RESOURCE_READ_OPERATION = "resourcegraph.resources (resources carrying the security tag)"
COST_OPERATION = "costmanagement.query (cost by resource, filtered on the security tag)"

logger = logging.getLogger(NAME)


def configured_tag(collector: Collector) -> Optional[Tuple[str, str, str]]:
    """(name, value, the setting as written); None when unset or malformed, either of which fails the run as bad_config."""
    raw = (os.environ.get(TAG_ENV) or "").strip()
    if not raw:
        collector.record(f"config {TAG_ENV}", ValueError(
            f"invalid setting {TAG_ENV}: not set, so no resource or cost was read (expected name=value)"))
        return None
    parsed = tag_name_value(raw)
    if parsed is None or not parsed[1] or GLOB_CHARS & set(parsed[1]):
        collector.record(f"config {TAG_ENV}", ValueError(
            f"invalid setting {TAG_ENV}={raw!r}: expected name=value, with one exact value (no * ? or [)"))
        return None
    return parsed[0], parsed[1], raw


def month_start(day: date, back: int) -> date:
    index = day.year * 12 + day.month - 1 - back
    return date(index // 12, index % 12 + 1, 1)


def query_body(name: str, values: List[str], start: date, end: date) -> Dict[str, Any]:
    return {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": f"{start.isoformat()}T00:00:00Z", "to": f"{end.isoformat()}T23:59:59Z"},
        "dataset": {
            "granularity": "Monthly",
            "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
            "grouping": [{"type": "Dimension", "name": "ResourceId"}],
            "filter": {"tags": {"name": name, "operator": "In", "values": values}},
        },
    }


def month_of(value: Any) -> str:
    text = str(value).strip()
    if text.isdigit() and len(text) == 8:
        return f"{text[:4]}-{text[4:6]}"
    parsed = parse_time(text)
    if parsed is None:
        raise ValueError(f"Cost Management returned an unreadable month {value!r}")
    return parsed.strftime("%Y-%m")


def cost_rows(props: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One page's rows as {month, resource_id (lowercase, None when blank), cost, currency}."""
    if not props["rows"]:
        return []
    names = [c.get("name") for c in props["columns"] if isinstance(c, dict)]
    date_col = next((c for c in DATE_COLUMNS if c in names), None)
    cost_col = next((c for c in COST_COLUMNS if c in names), None)
    if date_col is None or cost_col is None or "ResourceId" not in names:
        raise ValueError(f"Cost Management returned columns {names}; expected a month, a cost and ResourceId")
    out = []
    for row in props["rows"]:
        record = dict(zip(names, row))
        out.append({
            "month": month_of(record[date_col]),
            "resource_id": str(record.get("ResourceId") or "").strip().lower().rstrip("/") or None,
            "cost": float(record[cost_col]),
            "currency": record.get("Currency") or None,
        })
    return out


def query_cost(client, subscription_id: str, body: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    """Every page of the query: Cost Management serves the next page when the same body is posted to nextLink."""
    page = client.post_json(f"/subscriptions/{subscription_id}/providers/Microsoft.CostManagement/query", body, COST_API)
    rows: List[Dict[str, Any]] = []
    pages, seen = 0, set()
    while True:
        pages += 1
        props = page.get("properties") if isinstance(page, dict) else None
        if not isinstance(props, dict) or not isinstance(props.get("rows"), list) \
                or not isinstance(props.get("columns"), list):
            raise ValueError(f"Cost Management query page {pages} has no columns and rows")
        rows.extend(cost_rows(props))
        link = props.get("nextLink")
        if not link:
            return rows, pages
        if link in seen or pages >= MAX_PAGES:
            raise RuntimeError(f"Cost Management paging did not terminate after {pages} page(s)")
        seen.add(link)
        page = client.post_json(link, body)


def refused(exc: ArmError) -> bool:
    """A missing cost role: 403, or the 401 RBACAccessDenied Cost Management answers with."""
    return exc.status == 403 or (exc.status == 401 and str(exc.code).lower() == "rbacaccessdenied")


def resource_type(resource_id: str) -> Optional[str]:
    """namespace/type[/child type] after the id's last providers segment."""
    parts = resource_id.split("/")
    if "providers" not in parts:
        return None
    rest = parts[len(parts) - parts[::-1].index("providers"):]
    return "/".join([rest[0], *rest[1::2]]) if len(rest) >= 3 else None


def money(value: Optional[float]) -> Optional[float]:
    return None if value is None else round(value, 2)


def collect(client, subscription_id: str, collector: Collector,
            loader: Optional[Callable[..., Dict[str, Any]]] = None, today: Optional[date] = None) -> tuple:
    months, _ = bounded_int_config(collector, MONTHS_ENV, DEFAULT_MONTHS, MAX_MONTHS)
    end = today or datetime.now(timezone.utc).date()
    start = month_start(end, months - 1)
    labels = [month_start(end, back).strftime("%Y-%m") for back in range(months - 1, -1, -1)]
    tag = configured_tag(collector)
    summary: Dict[str, Any] = {
        "security_tag": None if tag is None else f"{tag[0]}={tag[1]}",
        "resource_read": NOT_CONFIGURED,
        "cost_query": NOT_CONFIGURED,
        "lookback_months": months,
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "tagged_resources": None,
        "tagged_containers": None,
        "tagged_resources_with_cost": None,
        "tagged_resources_without_cost": None,
        "tagged_resources_with_cost_percentage": None,
        "cost_resources_not_tagged_now": None,
        "tagged_cost_total": None,
        "cost_currency": None,
        "monthly_cost": None,
    }
    results: Dict[str, Any] = {"tag_name": None, "tag_values_queried": None, "tagged_resources": None,
                               "tagged_containers": None, "cost_resources_not_tagged_now": None,
                               "cost_without_resource_id": None, "cost_query_pages": None}
    if tag is None:
        return results, summary
    name, value, raw = tag
    results["tag_name"] = name

    held = collector.guard(RESOURCE_READ_OPERATION,
                           lambda: (loader or tag_index.load_subscription)(subscription_id, client.cred))
    tagged: List[str] = []
    containers: List[str] = []
    values = {value}
    for rid, (tags, _) in sorted((held or {}).items()):
        if has_tag(tags, raw):
            (containers if tag_index.CONTAINER.match(rid) else tagged).append(rid)
            if tags.get(name.lower()) is not None:
                values.add(str(tags[name.lower()]))
    summary["resource_read"] = NOT_READ if held is None else READ

    body = query_body(name, sorted(values), start, end)
    results["tag_values_queried"] = body["dataset"]["filter"]["tags"]["values"]
    rows: Optional[List[Dict[str, Any]]] = None
    try:
        rows, results["cost_query_pages"] = query_cost(client, subscription_id, body)
        summary["cost_query"] = READ
    except ArmError as exc:
        summary["cost_query"] = NOT_AUTHORIZED if refused(exc) else NOT_READ
        collector.record(COST_OPERATION, PermissionError(f"not authorized to read cost: {exc}")
                         if refused(exc) else exc)
    except Exception as exc:  # noqa: BLE001 — recorded; the cost figures stay null
        summary["cost_query"] = NOT_READ
        collector.record(COST_OPERATION, exc)

    by_resource: Dict[str, Dict[str, float]] = {}
    for row in rows or []:
        if row["resource_id"]:
            months_cost = by_resource.setdefault(row["resource_id"], {})
            months_cost[row["month"]] = months_cost.get(row["month"], 0.0) + row["cost"]

    if held is not None:
        results["tagged_containers"] = containers
        results["tagged_resources"] = [{
            "id": rid,
            "name": basename(rid),
            "type": resource_type(rid),
            "resource_group": resource_group_from_id(rid),
            "cost_by_month": None if rows is None else {m: money(c) for m, c in sorted(by_resource.get(rid, {}).items())},
            "has_cost": None if rows is None else rid in by_resource,
        } for rid in tagged]
        summary["tagged_resources"] = len(tagged)
        summary["tagged_containers"] = len(containers)

    if rows is None:
        return results, summary
    currencies = {row["currency"] for row in rows if row["currency"]}
    single = len(currencies) <= 1
    summary["cost_currency"] = next(iter(currencies)) if len(currencies) == 1 else None
    summary["tagged_cost_total"] = money(sum((row["cost"] for row in rows), 0.0)) if single else None
    # A billing period that starts before the window comes back under its own month, so list every month returned.
    summary["monthly_cost"] = [{"month": m, "cost": money(sum((r["cost"] for r in rows if r["month"] == m), 0.0))
                                if single else None} for m in sorted(set(labels) | {r["month"] for r in rows})]
    results["cost_without_resource_id"] = money(sum((row["cost"] for row in rows if not row["resource_id"]), 0.0))
    if held is not None:
        not_tagged = sorted(set(by_resource) - set(tagged))
        results["cost_resources_not_tagged_now"] = [
            {"resource_id": rid, "cost": money(sum(by_resource[rid].values(), 0.0))} for rid in not_tagged]
        summary["cost_resources_not_tagged_now"] = len(not_tagged)
        with_cost = sum(1 for rid in tagged if rid in by_resource)
        summary["tagged_resources_with_cost"] = with_cost
        summary["tagged_resources_without_cost"] = len(tagged) - with_cost
        summary["tagged_resources_with_cost_percentage"] = with_cost * 100 // len(tagged) if tagged else None
    return results, summary


def main() -> int:
    return run_subscription(fetcher=NAME, logger=logger, collect=collect)


if __name__ == "__main__":
    sys.exit(main())
