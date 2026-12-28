#!/usr/bin/env python3
"""Every resource Cloud Asset Inventory lists in one project, one record each, for a Paramify inventory pipeline.

All or nothing: a failed call or page, an asset without a name or a repeated name withholds every record
(`data: []`, `records_included: false`) and exits non-zero.
"""

import fnmatch
import logging
import os
import sys
from collections import Counter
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
    resolve_project,
    rest_service,
    sanitize_for_filename,
    write_evidence,
    report_failure,
)

NAME = "gcp_cloud_asset_inventory"
logger = logging.getLogger(NAME)

# searchAllResources and feeds.list accept no narrower scope (cloudasset v1 API description).
SCOPES = [CLOUD_PLATFORM_SCOPE]

# The largest pages each method documents.
LIST_PAGE_SIZE = 1000
SEARCH_PAGE_SIZE = 500
# A read that has not ended by here fails; it is never cut short.
MAX_PAGES = 2000

# Cloud Asset Inventory always returns a type; this only keeps asset_type non-empty if an asset ever comes without one.
DEFAULT_ASSET_TYPE = "gcp_resource"

ASSETS_LIST = "cloudasset.assets.list"
SEARCH = "cloudasset.searchAllResources"
FEEDS_LIST = "cloudasset.feeds.list"


class Incomplete(Exception):
    """What was read cannot stand for the whole project."""


# --- pure transforms ---

def exclusion_patterns(raw) -> list[str]:
    """The asset type patterns in a comma or space separated list, once each, in the order given."""
    return list(dict.fromkeys(str(raw or "").replace(",", " ").split()))


def excluded_by(asset_type: str, patterns: list[str]) -> str | None:
    """The first pattern that matches the asset type, without regard to case; None when it is in scope."""
    lowered = (asset_type or "").lower()
    return next((p for p in patterns if fnmatch.fnmatchcase(lowered, p.lower())), None)


def hierarchy(ancestors, found: dict | None = None) -> dict:
    """The project, folders and organization in an asset's ancestor list (nearest first), else as search names them."""
    ancestors = [a for a in ancestors or [] if isinstance(a, str)]
    return {
        "project": next((a for a in ancestors if a.startswith("projects/")), None) or first(found, "project"),
        "folders": [a for a in ancestors if a.startswith("folders/")] or list(first(found, "folders") or []),
        "organization": next((a for a in ancestors if a.startswith("organizations/")), None)
        or first(found, "organization"),
    }


def project_ancestors(assets: list[dict]) -> list[str] | None:
    """The folders and organization above the project, nearest first; None when no asset names its project."""
    for asset in assets:
        ancestors = [a for a in first(asset, "ancestors") or [] if isinstance(a, str)]
        for index, ancestor in enumerate(ancestors):
            if ancestor.startswith("projects/"):
                return [a for a in ancestors[index + 1:] if a.startswith(("folders/", "organizations/"))]
    return None


def record(asset: dict, found: dict | None = None, *, owner_key: str | None = None,
           criticality_key: str | None = None) -> dict:
    """One inventory record. Every record has the same keys, with None for a value that was not read.

    `asset` is the assets.list Asset; `found` is the searchAllResources result with the same name, or None.
    Nothing is read from resource.data, which is the resource's whole configuration.
    """
    name = first(asset, "name")
    if not name or not isinstance(name, str):
        raise Incomplete(f"Cloud Asset Inventory returned an asset without a name (type {first(asset, 'assetType')!r})")
    asset_type = first(asset, "assetType") or first(found, "assetType") or DEFAULT_ASSET_TYPE
    if not isinstance(asset_type, str):
        raise Incomplete(f"Cloud Asset Inventory returned an asset type that is not text for {name}")
    labels = None if found is None else dict(first(found, "labels") or {})
    return {
        "unique_asset_identifier": name,
        "asset_type": asset_type,
        "name": basename(name),
        "display_name": first(found, "displayName"),
        "service": asset_type.split("/", 1)[0] if "/" in asset_type else None,
        "location": dig(asset, "resource", "location") or first(found, "location"),
        **hierarchy(first(asset, "ancestors"), found),
        "parent_full_resource_name": dig(asset, "resource", "parent") or first(found, "parentFullResourceName"),
        "parent_asset_type": first(found, "parentAssetType"),
        "create_time": first(found, "createTime"),
        "update_time": first(asset, "updateTime") or first(found, "updateTime"),
        "state": first(found, "state"),
        "in_search_results": found is not None,
        "labels": labels,
        "owner_label": (labels or {}).get(owner_key) or None if owner_key else None,
        "criticality_label": (labels or {}).get(criticality_key) or None if criticality_key else None,
    }


def records_from(assets: list[dict], search_results: list[dict], *, owner_key: str | None = None,
                 criticality_key: str | None = None) -> list[dict]:
    """Every listed asset as a record, sorted by unique_asset_identifier. Raises Incomplete on a gap or a repeated name."""
    found: dict[str, list[dict]] = {}
    for result in search_results:
        if first(result, "name"):
            found.setdefault(first(result, "name"), []).append(result)

    def _same_resource(asset: dict) -> dict | None:
        """The search result for this asset: the same name, and not another asset type."""
        rows = found.get(first(asset, "name")) or []
        asset_type = first(asset, "assetType")
        typed = [r for r in rows if first(r, "assetType") == asset_type]
        untyped = [r for r in rows if not first(r, "assetType") or not asset_type]
        return next(iter(typed or untyped), None)

    records = [record(a, _same_resource(a), owner_key=owner_key, criticality_key=criticality_key) for a in assets]
    ids = [r["unique_asset_identifier"] for r in records]
    repeated = len(ids) - len(set(ids))
    if repeated:
        raise Incomplete(f"{repeated} asset name(s) came back more than once")
    return sorted(records, key=lambda r: r["unique_asset_identifier"])


def split_scope(records: list[dict], patterns: list[str]) -> tuple[list[dict], list[dict], list[str]]:
    """(records in scope, what was left out per asset type and pattern, patterns that matched nothing)."""
    in_scope: list[dict] = []
    left_out: Counter = Counter()
    for item in records:
        pattern = excluded_by(item["asset_type"], patterns)
        if pattern is None:
            in_scope.append(item)
        else:
            left_out[(item["asset_type"], pattern)] += 1
    excluded = [{"asset_type": asset_type, "pattern": pattern, "resources": count}
                for (asset_type, pattern), count in sorted(left_out.items())]
    # A pattern is unmatched when it fits no asset type at all, not when an earlier pattern took its resources.
    types = {item["asset_type"] for item in records}
    unmatched = [p for p in patterns if not any(excluded_by(t, [p]) for t in types)]
    return in_scope, excluded, unmatched


def feed_record(feed: dict, scope: str = "project") -> dict:
    """One Cloud Asset Inventory feed. `scope` is "project", or the ancestor the feed is set on."""
    return {
        "name": first(feed, "name"),
        "feed_id": basename(first(feed, "name")),
        "scope": scope,
        "asset_types": sorted(first(feed, "assetTypes") or []),
        "asset_names": sorted(first(feed, "assetNames") or []),
        "content_type": first(feed, "contentType"),
        "pubsub_topic": dig(feed, "feedOutputConfig", "pubsubDestination", "topic"),
        "condition": dig(feed, "condition", "expression"),
    }


def summarize(records: list[dict] | None, excluded: list[dict] | None = None, feeds: list[dict] | None = None, *,
              patterns: list[str] | None = None, unmatched: list[str] | None = None, search_only: int | None = None,
              owner_key: str | None = None, criticality_key: str | None = None,
              ancestor_feeds_readable: bool | None = None) -> dict:
    """`records` are the in-scope records; None when the inventory is incomplete, and every count is then None."""
    complete = records is not None
    records = records or []

    def count(test) -> int | None:
        return sum(1 for r in records if test(r)) if complete else None

    def types(test) -> list[str] | None:
        return sorted({r["asset_type"] for r in records if test(r)}) if complete else None

    def labelled(key, field) -> tuple:
        """(resources with the label, resources without, asset types without); None each when no key is set."""
        if not key:
            return None, None, None
        return (count(lambda r: r[field] is not None), count(lambda r: r[field] is None),
                types(lambda r: r[field] is None))

    with_owner, without_owner, types_without_owner = labelled(owner_key, "owner_label")
    with_criticality, _, _ = labelled(criticality_key, "criticality_label")
    left_out = sum(e["resources"] for e in excluded or [])
    by_criticality = None
    if complete and criticality_key:
        by_criticality = dict(sorted(Counter(r["criticality_label"] for r in records if r["criticality_label"]).items()))
    feeds = feeds or []
    return {
        "inventory_complete": complete,
        "total_resources": len(records) + left_out if complete else None,
        "in_scope_resources": len(records) if complete else None,
        "excluded_resources": left_out if complete else None,
        "asset_type_exclusion_patterns": list(patterns or []),
        "asset_type_exclusion_patterns_unmatched": list(unmatched or []) if complete else None,
        "asset_types": len({r["asset_type"] for r in records}) if complete else None,
        "resources_by_asset_type": dict(sorted(Counter(r["asset_type"] for r in records).items())) if complete else None,
        "resource_locations": sorted({r["location"] for r in records if r["location"]}) if complete else None,
        "resources_without_location": count(lambda r: not r["location"]),
        "resources_not_in_search_results": count(lambda r: not r["in_search_results"]),
        "asset_types_not_in_search_results": types(lambda r: not r["in_search_results"]),
        "search_results_not_listed": search_only if complete else None,
        "labeled_resources": count(lambda r: bool(r["labels"])),
        "unlabeled_resources": count(lambda r: r["in_search_results"] and not r["labels"]),
        "label_keys_in_use": sorted({k for r in records for k in r["labels"] or {}}) if complete else None,
        "owner_label_key": owner_key or None,
        "resources_with_owner_label": with_owner,
        "resources_without_owner_label": without_owner,
        "asset_types_without_owner_label": types_without_owner,
        "criticality_label_key": criticality_key or None,
        "resources_with_criticality_label": with_criticality,
        "resources_by_criticality_label": by_criticality,
        "total_feeds": len(feeds) if complete else None,
        "project_feeds": sum(1 for f in feeds if f["scope"] == "project") if complete else None,
        "ancestor_feeds": sum(1 for f in feeds if f["scope"] != "project") if complete else None,
        "ancestor_feeds_readable": ancestor_feeds_readable if complete else None,
        "feeds_with_resource_content": sum(1 for f in feeds if f["content_type"] == "RESOURCE") if complete else None,
        "feed_pubsub_topics": sorted({f["pubsub_topic"] for f in feeds if f["pubsub_topic"]}) if complete else None,
    }


# --- collection ---

def read_pages(request_for_page, items_key: str, what: str) -> tuple[list[dict], list[dict]]:
    """(every item, every page's response without its items) of a paged method. Raises Incomplete past MAX_PAGES."""
    items: list[dict] = []
    pages: list[dict] = []
    token = None
    for _ in range(MAX_PAGES):
        response = gcp_common.execute(request_for_page(token)) or {}
        items.extend(response.get(items_key) or [])
        pages.append({k: v for k, v in response.items() if k != items_key})
        token = response.get("nextPageToken")
        if not token:
            return items, pages
    raise Incomplete(f"{what} did not end within {MAX_PAGES} pages")


def _denied_above_project(exc: BaseException) -> bool:
    """A 403, by HTTP status only: an error that is not an HTTP answer is never taken for a denial."""
    return getattr(exc, "status_code", None) == 403


def collect_feeds(api, parent: str, ancestors: list[str] | None, collector: Collector) -> dict | None:
    """Feeds on the project and on each ancestor; None when the project's own feeds could not be listed."""

    def _lister(feed_parent, scope):
        def _call():
            response = gcp_common.execute(api.feeds().list(parent=feed_parent)) or {}
            return [feed_record(f, scope) for f in response.get("feeds") or []]
        return _call

    feeds = collector.guard(FEEDS_LIST, _lister(parent, "project"))
    if feeds is None:
        return None
    readable = None if ancestors is None else True
    for ancestor in ancestors or []:
        above = collector.guard(f"{FEEDS_LIST} ({ancestor})", _lister(ancestor, ancestor), tolerate=_denied_above_project)
        if above is None:
            readable = False
        else:
            feeds += above
    return {"feeds": sorted(feeds, key=lambda f: (f["scope"], f["name"] or "")), "ancestor_feeds_readable": readable}


def collect(project, creds, collector: Collector, *, owner_key: str | None, criticality_key: str | None) -> dict | None:
    """Every asset as a record, with the feeds; None when anything the inventory needs failed (the failure is recorded)."""
    parent = f"projects/{project}"
    api = collector.guard("cloudasset (client)", lambda: rest_service("cloudasset", "v1", creds))
    if api is None:
        return None
    # assets.list is the inventory: a snapshot of every asset type. An API that is not enabled is a failure here,
    # because the project has resources either way and a tolerated call would write a file that says it has none.
    listed = collector.guard(ASSETS_LIST, lambda: read_pages(
        lambda token: api.assets().list(parent=parent, contentType="RESOURCE", pageSize=LIST_PAGE_SIZE, pageToken=token),
        "assets", ASSETS_LIST))
    if listed is None:
        return None
    # Search adds what Google normalizes per type (labels, create time, state). It covers fewer types and lags the
    # list, so a listed asset it lacks keeps its record with those fields None.
    searched = collector.guard(SEARCH, lambda: read_pages(
        lambda token: api.v1().searchAllResources(scope=parent, pageSize=SEARCH_PAGE_SIZE, pageToken=token),
        "results", SEARCH))
    if searched is None:
        return None
    assets, list_pages = listed
    search_results, search_pages = searched
    # Guarded as a whole: a gap, a repeated name, or a value in a shape this code cannot read withholds the inventory.
    records = collector.guard("inventory records", lambda: records_from(
        assets, search_results, owner_key=owner_key, criticality_key=criticality_key))
    if records is None:
        return None
    feeds = collect_feeds(api, parent, project_ancestors(assets), collector)
    if feeds is None:
        return None
    listed_names = {r["unique_asset_identifier"] for r in records}
    read_times = sorted(p["readTime"] for p in list_pages if p.get("readTime"))
    return {
        "records": records,
        "search_only": len({first(r, "name") for r in search_results} - listed_names - {None}),
        "list_pages": len(list_pages),
        "search_pages": len(search_pages),
        "read_time": read_times[0] if read_times else None,
        "read_time_last": read_times[-1] if read_times else None,
        **feeds,
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)
    patterns = exclusion_patterns(os.environ.get("GCP_ASSET_TYPE_EXCLUSIONS"))
    owner_key = (os.environ.get("GCP_ASSET_OWNER_LABEL_KEY") or "").strip() or None
    criticality_key = (os.environ.get("GCP_ASSET_CRITICALITY_LABEL_KEY") or "").strip() or None

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    collected = None
    if project and creds is not None:
        collected = collect(project, creds, collector, owner_key=owner_key, criticality_key=criticality_key)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    complete = collected is not None and collector.ok
    records: list[dict] = []
    excluded: list[dict] = []
    unmatched: list[str] = []
    if complete:
        records, excluded, unmatched = split_scope(collected["records"], patterns)
    collected = collected or {}

    payload = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "inventory_source": "cloud_asset_inventory",
            "parent": f"projects/{project}" if project else None,
            "snapshot_read_time": collected.get("read_time") if complete else None,
            "snapshot_read_time_last_page": collected.get("read_time_last") if complete else None,
            "list_pages_read": collected.get("list_pages") if complete else None,
            "search_pages_read": collected.get("search_pages") if complete else None,
            "excluded": excluded,
            "feeds": collected.get("feeds", []) if complete else [],
        },
        summary=summarize(
            records if complete else None, excluded, collected.get("feeds"), patterns=patterns, unmatched=unmatched,
            search_only=collected.get("search_only"), owner_key=owner_key, criticality_key=criticality_key,
            ancestor_feeds_readable=collected.get("ancestor_feeds_readable"),
        ),
    )
    # The inventory contract (framework/schemas/inventory_schema.json): the records, withheld on any failure.
    payload["record_count"] = len(records)
    payload["records_included"] = complete
    payload["data"] = records if complete else []

    filename = f"{NAME}_{sanitize_for_filename(project or 'unknown')}.json"
    try:
        path = write_evidence(output_dir, filename, payload)
    except OSError as exc:
        report_failure(f"could not write the inventory: {exc}", "internal_error")
        return 1

    if not complete:
        reason, code = collector.failure_report()
        report_failure("inventory incomplete, records withheld: " + reason, code)
        return 1
    if not records:
        logger.warning("no resource is in scope; the uploader does not send an empty inventory")
    logger.info("Inventory saved to %s (%d records)", path, len(records))
    return 0


if __name__ == "__main__":
    sys.exit(main())
